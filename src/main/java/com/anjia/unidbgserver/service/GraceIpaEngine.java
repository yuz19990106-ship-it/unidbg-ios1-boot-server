package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import unicorn.UnicornConst;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.hook.ReplaceCallback;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.hook.hookzz.HookZz;
import com.github.unidbg.hook.hookzz.IHookZz;
import com.github.unidbg.ios.MachOLoader;
import com.github.unidbg.ios.MachOModule;
import com.github.unidbg.ios.ipa.EmulatorConfigurator;
import com.github.unidbg.ios.ipa.IpaLoader64;
import com.github.unidbg.ios.ipa.LoadedIpa;
import com.github.unidbg.ios.objc.NSData;
import com.github.unidbg.ios.objc.NSString;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcClass;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Shared single-threaded unidbg iOS 16.0.0 IPA runtime engine with rich trace instrumentation.
 *
 * Root cause resolved for 16.0.0 IPA:
 * Modern Xcode builds place ObjC metadata in __DATA_CONST,__objc_classlist with relative method lists.
 * Calling IpaLoader64.useOverrideResolver() loads ios/override/usr/lib/libobjc.A.dylib instead of ios/7.1,
 * allowing ObjC classes in Grace 16.0.0 (BDTGAES256GCM, BDLEncryptUtil, TTTopSignature, FlowMSManager, MSManagerML)
 * to register and execute natively inside unidbg.
 */
@Component
public class GraceIpaEngine implements Closeable, DisposableBean {
    private static final Logger log = LoggerFactory.getLogger(GraceIpaEngine.class);

    private static final AtomicInteger ENGINE_SEQ = new AtomicInteger(0);
    private static final String DEFAULT_APP_ID = "482431";
    private static final String DEFAULT_CHANNEL = "App Store";

    // Legacy (v11/v14) floors for device-bound headers: real x-argus was 216 chars, x-ladon 28..48.
    // v16.0.0 实测（真机 Reqable 抓包）x-argus / x-ladon 恒为 8 字符，长度不再区分退化；
    // 退化信号改为 argus 4 字节中 flag 字节的 0x10 位（真机已注册 0x20 / 离线未注册 0x30），见 isDegradedSignature。
    public static final int EXPECTED_ARGUS_MIN_LEN = 64;
    public static final int EXPECTED_LADON_MIN_LEN = 20;

    private final UnidbgProperties props;
    private final File ipaFile;
    private final File workDir;
    private final int engineId;
    private final ExecutorService emulatorExecutor;
    private final SecureRandom secureRandom = new SecureRandom();
    private final AtomicLong callSeq = new AtomicLong(0);
    private final AtomicLong nativeSuccessCount = new AtomicLong(0);
    private final AtomicLong nativeNullOrFallbackCount = new AtomicLong(0);
    private final AtomicLong aesEncryptCalls = new AtomicLong(0);
    private final AtomicLong aesDecryptCalls = new AtomicLong(0);
    private final AtomicLong msHeaderCalls = new AtomicLong(0);
    private final AtomicLong bdlLocationCalls = new AtomicLong(0);
    private final AtomicLong topSignatureCalls = new AtomicLong(0);
    private final AtomicLong degradedHeaderCalls = new AtomicLong(0);
    private final AtomicBoolean degradedWarnLogged = new AtomicBoolean(false);
    private final Map<String, Boolean> resolvedObjcClasses = new ConcurrentHashMap<>();
    private final Map<String, ObjcClass> objcClassCache = new ConcurrentHashMap<>();

    private volatile Emulator<DarwinFileIO> emulator;
    private volatile LoadedIpa loadedIpa;
    private volatile Module graceModule;
    private Symbol autoreleasePoolPush;
    private Symbol autoreleasePoolPop;
    private volatile ObjcObject msManagerInstance;
    // 失败后允许有限次重试（瞬时 OOM / 初始化异常不应让引擎永久不可用）；仅在模拟器线程内读写。
    private static final int MAX_LOAD_ATTEMPTS = 2;
    private static final int MAX_MS_INIT_ATTEMPTS = 3;
    private int loadAttempts = 0;
    private int msInitAttempts = 0;
    private volatile long lastLoadTimeMs = -1L;
    private volatile String loadedBundleId;
    private volatile String loadedBundleVersion;

    @Autowired
    public GraceIpaEngine(UnidbgProperties props) {
        if (props == null) {
            throw new IllegalArgumentException("UnidbgProperties must not be null");
        }
        this.props = props.copy();
        this.engineId = ENGINE_SEQ.incrementAndGet();
        String ipaPath = props.getIpaPath();
        this.ipaFile = (ipaPath != null && !ipaPath.trim().isEmpty()) ? new File(ipaPath) : null;
        this.workDir = new File(System.getProperty("java.io.tmpdir"), "unidbg-grace16-engine-" + engineId);
        this.emulatorExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "unidbg-grace16-" + engineId);
            t.setDaemon(true);
            return t;
        });

        log.info("[UNIDBG-TRACE][Engine#{}][INIT] ipaPath={}, exists={}, sizeMB={}, dynarmic={}, verbose={}, async={}, preload={}, os={}/{} java={}",
            engineId,
            ipaFile != null ? ipaFile.getAbsolutePath() : "<null>",
            ipaFile != null && ipaFile.isFile(),
            (ipaFile != null && ipaFile.isFile()) ? (ipaFile.length() / (1024 * 1024)) : 0,
            this.props.isDynarmic(),
            this.props.isVerbose(),
            this.props.isAsync(),
            this.props.isPreload(),
            System.getProperty("os.name"),
            System.getProperty("os.arch"),
            System.getProperty("java.version"));
    }

    @PostConstruct
    public void preloadIfConfigured() {
        if (!props.isPreload() || props.isAsync() || !isIpaAvailable()) {
            log.info("[UNIDBG-TRACE][Engine#{}][PRELOAD-SKIP] preload={} async={} ipaAvailable={}",
                engineId, props.isPreload(), props.isAsync(), isIpaAvailable());
            return;
        }
        long t0 = System.currentTimeMillis();
        log.info("[UNIDBG-TRACE][Engine#{}][PRELOAD-START] Warming up 16.0.0 IPA runtime and MSManagerML...", engineId);
        try {
            executeOnEmulatorThread("Engine.preloadWarmup", () -> {
                Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
                if (emu == null) {
                    return Boolean.FALSE;
                }
                long pool = pushAutoreleasePool(emu);
                try {
                    ObjC objc = ObjC.getInstance(emu);
                    ObjcObject mgr = ensureMsManagerInitialized(emu, objc);
                    return mgr != null;
                } finally {
                    popAutoreleasePool(emu, pool);
                }
            });
            Runtime rt = Runtime.getRuntime();
            long usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
            long maxMb = rt.maxMemory() / (1024 * 1024);
            log.info("[UNIDBG-TRACE][Engine#{}][PRELOAD-DONE] bundleId={} bundleVersion={} msReady={} warmupMs={} heapUsedMB={}/{}",
                engineId, loadedBundleId, loadedBundleVersion, msManagerInstance != null,
                System.currentTimeMillis() - t0, usedMb, maxMb);
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][PRELOAD-WARN] Preload encountered error: {}", engineId, e.getMessage(), e);
        }
    }

    public int getEngineId() {
        return engineId;
    }

    public boolean isEmulatorLoaded() {
        return emulator != null;
    }

    public String getLoadedBundleVersion() {
        return loadedBundleVersion;
    }

    public boolean isIpaAvailable() {
        return ipaFile != null && ipaFile.isFile();
    }

    public boolean needsRestart() {
        return props.getMaxRequests() > 0 && callSeq.get() >= props.getMaxRequests();
    }

    public boolean isReady() {
        // 健康检查只验证 emulator 加载状态，MSManagerML 延迟初始化到首次真实调用
        return isEmulatorLoaded() && !needsRestart();
    }

    private ObjcClass lookupCachedClass(ObjC objc, String className) {
        ObjcClass cached = objcClassCache.get(className);
        if (cached != null) {
            return cached;
        }
        ObjcClass cls = objc.lookUpClass(className);
        if (cls != null) {
            objcClassCache.put(className, cls);
        }
        return cls;
    }

    public <T> T executeOnEmulatorThread(String opName, Callable<T> task) {
        long reqId = callSeq.incrementAndGet();
        long submitAt = System.currentTimeMillis();
        log.debug("[UNIDBG-TRACE][Engine#{}][REQ#{}][SUBMIT] op={} callerThread={}",
            engineId, reqId, opName, Thread.currentThread().getName());
        try {
            return emulatorExecutor.submit(() -> {
                long startAt = System.currentTimeMillis();
                long queueMs = startAt - submitAt;
                log.debug("[UNIDBG-TRACE][Engine#{}][REQ#{}][START] op={} queueWaitMs={}",
                    engineId, reqId, opName, queueMs);
                try {
                    T res = task.call();
                    long execMs = System.currentTimeMillis() - startAt;
                    if (res != null) {
                        nativeSuccessCount.incrementAndGet();
                    } else {
                        nativeNullOrFallbackCount.incrementAndGet();
                    }
                    if (execMs > 1000L) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][REQ#{}][SLOW] op={} execMs={} queueWaitMs={} success={}",
                            engineId, reqId, opName, execMs, queueMs, res != null);
                    } else {
                        log.debug("[UNIDBG-TRACE][Engine#{}][REQ#{}][DONE] op={} execMs={} success={}",
                            engineId, reqId, opName, execMs, res != null);
                    }
                    return res;
                } catch (Throwable t) {
                    long execMs = System.currentTimeMillis() - startAt;
                    logEmulatorFailureContext(opName, reqId, execMs, t);
                    if (t instanceof Exception) {
                        throw (Exception) t;
                    }
                    throw new RuntimeException(t);
                }
            }).get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException("Interrupted on unidbg engine thread during " + opName, e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new RuntimeException(cause != null ? cause.getMessage() : e.getMessage(), cause);
        }
    }

    private void logEmulatorFailureContext(String opName, long reqId, long execMs, Throwable t) {
        if (emulator != null) {
            try {
                EditableArm64RegisterContext ctx = emulator.getContext();
                long pc = ctx.getPCPointer() != null ? ctx.getPCPointer().peer : 0L;
                long lr = ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L;
                long sp = ctx.getStackPointer() != null ? ctx.getStackPointer().peer : 0L;
                long x0 = ctx.getXLong(0);
                long x1 = ctx.getXLong(1);
                Module pcMod = emulator.getMemory().findModuleByAddress(pc);
                Module lrMod = emulator.getMemory().findModuleByAddress(lr);
                String pcDesc = pcMod != null
                    ? String.format("%s+0x%x", pcMod.name, pc - pcMod.base)
                    : "unmapped";
                String lrDesc = lrMod != null
                    ? String.format("%s+0x%x", lrMod.name, lr - lrMod.base)
                    : "unmapped";
                log.error("[UNIDBG-TRACE][Engine#{}][REQ#{}][ERROR] op={} execMs={} PC=0x{}({}) LR=0x{}({}) SP=0x{} X0=0x{} X1=0x{} err={}",
                    engineId, reqId, opName, execMs,
                    Long.toHexString(pc), pcDesc,
                    Long.toHexString(lr), lrDesc,
                    Long.toHexString(sp),
                    Long.toHexString(x0),
                    Long.toHexString(x1),
                    t.getMessage());
                return;
            } catch (Throwable ignored) {
            }
        }
        log.error("[UNIDBG-TRACE][Engine#{}][REQ#{}][ERROR] op={} execMs={} err={}",
            engineId, reqId, opName, execMs, t.getMessage(), t);
    }

    public Emulator<DarwinFileIO> ensureEmulatorLoaded() {
        if (emulator != null || loadAttempts >= MAX_LOAD_ATTEMPTS) {
            return emulator;
        }
        loadAttempts++;
        if (!isIpaAvailable()) {
            loadAttempts = MAX_LOAD_ATTEMPTS; // IPA 不存在时重试没有意义
            log.warn("[UNIDBG-TRACE][Engine#{}][LOAD-SKIP] IPA file unavailable: {}",
                engineId, ipaFile != null ? ipaFile.getAbsolutePath() : "<null>");
            return null;
        }

        long t0 = System.currentTimeMillis();
        try {
            workDir.mkdirs();
            log.info("[UNIDBG-TRACE][Engine#{}][LOAD-BEGIN] Loading IPA={} workDir={} useOverrideResolver=true",
                engineId, ipaFile.getAbsolutePath(), workDir.getAbsolutePath());

            IpaLoader64 loader = new IpaLoader64(ipaFile, workDir);
            // CRITICAL for 16.0.0 IPA: enables ios/override/usr/lib/libobjc.A.dylib (__DATA_CONST support)
            loader.useOverrideResolver();
            if (props.isDynarmic()) {
                loader.addBackendFactory(new DynarmicFactory(true));
            } else {
                loader.addBackendFactory(new Unicorn2Factory(true));
            }

            loadedIpa = loader.load(new EmulatorConfigurator() {
                @Override
                public void configure(Emulator<DarwinFileIO> emu, String executableBundlePath,
                                      File rootDir, String bundleIdentifier) {
                    emu.getSyscallHandler().setEnableThreadDispatcher(true);
                    try {
                        emu.getBackend().registerEmuCountHook(10_000_000L);
                    } catch (UnsupportedOperationException e) {
                        log.debug("[UNIDBG-TRACE][Engine#{}][CONFIGURE] Backend {} does not support registerEmuCountHook, skipping",
                            engineId, props.isDynarmic() ? "dynarmic" : "unicorn2");
                    }
                    MachOLoader mem = (MachOLoader) emu.getMemory();
                    mem.setObjcRuntime(true);
                    mem.setCallInitFunction(true);
                    installBindSymbolShims(mem);
                    log.info("[UNIDBG-TRACE][Engine#{}][CONFIGURE] bundleId={} bundlePath={} rootDir={} threadDispatcher=true",
                        engineId, bundleIdentifier, executableBundlePath, rootDir.getAbsolutePath());
                }

                @Override
                public void onExecutableLoaded(Emulator<DarwinFileIO> emu, MachOModule executable) {
                    ((MachOLoader) emu.getMemory()).setCallInitFunction(false);
                    log.info("[UNIDBG-TRACE][Engine#{}][EXEC-LOADED] module={} slide=0x{} machHeader=0x{} size=0x{}",
                        engineId,
                        executable.name,
                        Long.toHexString(executable.base),
                        Long.toHexString(executable.getBaseHeader()),
                        Long.toHexString(executable.size));
                }
            }, "boringssl", "isecgm", "LogTransport");

            emulator = loadedIpa.getEmulator();
            graceModule = loadedIpa.getExecutable();

            Module libobjc = emulator.getMemory().findModule("libobjc.A.dylib");
            if (libobjc != null) {
                autoreleasePoolPush = libobjc.findSymbolByName("_objc_autoreleasePoolPush");
                autoreleasePoolPop = libobjc.findSymbolByName("_objc_autoreleasePoolPop");
                log.info("[UNIDBG-TRACE][Engine#{}][OBJC-RUNTIME] libobjc={} path={} push=0x{} pop=0x{}",
                    engineId,
                    libobjc.name,
                    libobjc instanceof MachOModule ? ((MachOModule) libobjc).getPath() : "unknown",
                    autoreleasePoolPush != null ? Long.toHexString(autoreleasePoolPush.getAddress()) : "null",
                    autoreleasePoolPop != null ? Long.toHexString(autoreleasePoolPop.getAddress()) : "null");
            }

            installUnmappedMemoryDiagnostics(emulator);
            installRandomHooks(emulator);
            // NOTE: a _SecItemCopyMatching keychain-registration shim used to live here. It was
            // removed: it would inject captured real-device keychain material (device_id / AES key /
            // safeguard plist) to forge device-registered signatures, and unidbg 0.9.9 returns nil
            // from ObjC.newData()/newString() at load stage anyway. Do not re-add one.

            ObjC objc = ObjC.getInstance(emulator);
            installObjcTelemetryBypasses(emulator, objc);
            probeKeyObjcClasses(objc);

            long costMs = System.currentTimeMillis() - t0;
            lastLoadTimeMs = costMs;
            loadedBundleId = loadedIpa.getBundleIdentifier();
            loadedBundleVersion = loadedIpa.getBundleVersion();
            int loadedModuleCount = emulator.getMemory().getLoadedModules().size();
            log.info("[UNIDBG-TRACE][Engine#{}][LOAD-READY] bundleId={} bundleVersion={} loadedModules={} loadTimeMs={}",
                engineId, loadedBundleId, loadedBundleVersion, loadedModuleCount, costMs);
        } catch (Throwable e) {
            long costMs = System.currentTimeMillis() - t0;
            log.error("[UNIDBG-TRACE][Engine#{}][LOAD-FAIL] attempt={}/{} loadTimeMs={} error={}",
                engineId, loadAttempts, MAX_LOAD_ATTEMPTS, costMs, e.getMessage(), e);
            // 加载中途失败：关闭已创建的半成品模拟器，避免重试时泄漏内存
            Emulator<DarwinFileIO> partial = emulator;
            emulator = null;
            graceModule = null;
            loadedIpa = null;
            objcClassCache.clear();
            if (partial != null) {
                try {
                    partial.close();
                } catch (Throwable ignored) {
                }
            }
        }
        return emulator;
    }

    /**
     * Bridges C++17 std::shared_mutex symbols (missing from unidbg's older libc++.1.dylib)
     * and lightweight BTD_* helper functions from unloaded FlowBasicDynamic.framework.
     */
    private void installBindSymbolShims(MachOLoader mem) {
        final java.util.Map<String, Long> cachedStubs = new java.util.HashMap<>();
        mem.addHookListener(new HookListener() {
            @Override
            public long hook(SvcMemory svcMemory, String libraryName, String symbolName, long old) {
                if (symbolName == null) {
                    return 0L;
                }

                // Prevent headless server / Docker container from blocking on interactive console debugger on abort()
                if ("_abort".equals(symbolName) || "___abort_with_payload".equals(symbolName)) {
                    return cachedStubs.computeIfAbsent(symbolName, sym -> {
                        long peer = svcMemory.registerSvc(new Arm64Svc("non_interactive_" + sym) {
                            @Override
                            public long handle(Emulator<?> emu) {
                                log.error("[UNIDBG-TRACE][Engine#{}][ABORT-INTERCEPT] Native {} invoked, stopping current call cleanly",
                                    engineId, sym);
                                emu.getBackend().emu_stop();
                                return 0L;
                            }
                        }).peer;
                        log.info("[UNIDBG-TRACE][Engine#{}][SYM-SHIM] Overrode non-blocking {} -> 0x{}",
                            engineId, sym, Long.toHexString(peer));
                        return peer;
                    });
                }

                if (old != 0L && old != HookListener.WEAK_BIND && old != HookListener.FIXUP_BIND) {
                    return 0L;
                }

                // C++17 std::__1::__shared_mutex_base (single-threaded emulator safe shims)
                if (symbolName.startsWith("__ZNSt3__119__shared_mutex_base")
                        || symbolName.startsWith("__ZNSt3__118shared_timed_mutex")) {
                    return cachedStubs.computeIfAbsent(symbolName, sym -> {
                        final boolean isCtor = sym.endsWith("C1Ev") || sym.endsWith("C2Ev");
                        final boolean isTryLock = sym.contains("try_lock");
                        long peer = svcMemory.registerSvc(new Arm64Svc("cxx_shared_mutex_" + sym) {
                            @Override
                            public long handle(Emulator<?> emu) {
                                if (isCtor) {
                                    return emu.getContext().getLongArg(0);
                                }
                                return isTryLock ? 1L : 0L;
                            }
                        }).peer;
                        log.info("[UNIDBG-TRACE][Engine#{}][SYM-SHIM] Bound C++17 {} -> 0x{}",
                            engineId, sym, Long.toHexString(peer));
                        return peer;
                    });
                }

                // FlowBasicDynamic lightweight Foundation helpers (_BTD_isEmptyString / Array / Dictionary)
                // Avoid nested emulator.eFunc inside Arm64Svc.handle so outer Unicorn emulation context stays intact.
                if ("_BTD_isEmptyString".equals(symbolName)
                        || "_BTD_isEmptyArray".equals(symbolName)
                        || "_BTD_isEmptyDictionary".equals(symbolName)) {
                    return cachedStubs.computeIfAbsent(symbolName, sym -> {
                        long peer = svcMemory.registerSvc(new Arm64Svc("btd_helper_" + sym) {
                            @Override
                            public long handle(Emulator<?> emu) {
                                UnidbgPointer arg0 = emu.getContext().getPointerArg(0);
                                return (arg0 == null || arg0.peer == 0L) ? 1L : 0L;
                            }
                        }).peer;
                        log.info("[UNIDBG-TRACE][Engine#{}][SYM-SHIM] Bound FlowBasicDynamic {} -> 0x{}",
                            engineId, sym, Long.toHexString(peer));
                        return peer;
                    });
                }

                return 0L;
            }
        });
    }

    private void installObjcTelemetryBypasses(Emulator<DarwinFileIO> emu, ObjC objc) {
        installModernFoundationShims(emu, objc);
        try {
            ObjcClass hmdMonitor = objc.lookUpClass("BDUGLocationHMDMonitor");
            if (hmdMonitor != null) {
                IHookZz hookZz = HookZz.getInstance(emu);
                ObjcClass meta = hmdMonitor.getMeta();
                String[] monitorSels = {
                    "monitorLocationWithJsonToData:status:errCode:errMsg:",
                    "monitorLocationWithDataToJson:status:errCode:errMsg:"
                };
                for (String sel : monitorSels) {
                    if (objc.respondsToSelector(meta, sel)) {
                        UnidbgPointer imp = objc.getMethodImplementation(meta, sel);
                        if (imp != null && imp.peer != 0L) {
                            hookZz.replace(imp.peer, new ReplaceCallback() {
                                @Override
                                public HookStatus onCall(Emulator<?> e, long originFunction) {
                                    return HookStatus.LR(e, 0L);
                                }
                            });
                            log.info("[UNIDBG-TRACE][Engine#{}][HOOK-INSTALLED] +[BDUGLocationHMDMonitor {}] @ 0x{}",
                                engineId, sel, Long.toHexString(imp.peer));
                        }
                    }
                }
            }
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][HOOK-WARN] Telemetry bypass setup warning: {}",
                engineId, e.getMessage());
        }
    }

    /**
     * Registers iOS 11+ NSKeyedArchiver / NSKeyedUnarchiver secure-coding convenience selectors
     * onto unidbg's Foundation classes by forwarding to legacy archivedDataWithRootObject: / unarchiveObjectWithData:.
     */
    private void installModernFoundationShims(Emulator<DarwinFileIO> emu, ObjC objc) {
        try {
            Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
            Symbol classAddMethod = libobjc != null ? libobjc.findSymbolByName("_class_addMethod") : null;
            if (classAddMethod == null) {
                return;
            }

            // 1) +[NSKeyedArchiver archivedDataWithRootObject:requiringSecureCoding:error:]
            //    args: x0=cls, x1=_cmd, x2=rootObject, x3=requiringSecureCoding, x4=errorPtr
            //    Forward directly to +[NSKeyedArchiver archivedDataWithRootObject:x2] (which ignores x3/x4!)
            ObjcClass archiverCls = objc.lookUpClass("NSKeyedArchiver");
            if (archiverCls != null) {
                ObjcClass archiverMeta = archiverCls.getMeta();
                UnidbgPointer legacyArchiveImp = objc.getMethodImplementation(archiverMeta, "archivedDataWithRootObject:");
                com.sun.jna.Pointer newArchiveSel = objc.registerName("archivedDataWithRootObject:requiringSecureCoding:error:");
                if (legacyArchiveImp != null && newArchiveSel != null) {
                    com.github.unidbg.memory.MemoryBlock typesBlock = emu.getMemory().malloc(16, true);
                    typesBlock.getPointer().setString(0, "@40@0:8@16B24^@32");
                    int added = classAddMethod.call(emu, archiverMeta.getPointer(), newArchiveSel, legacyArchiveImp, typesBlock.getPointer()).intValue();
                    log.info("[UNIDBG-TRACE][Engine#{}][FOUNDATION-SHIM] Added +[NSKeyedArchiver archivedDataWithRootObject:requiringSecureCoding:error:] -> 0x{} (added={})",
                        engineId, Long.toHexString(legacyArchiveImp.peer), added);
                }
            }

            // 2) +[NSKeyedUnarchiver unarchivedObjectOfClass:fromData:error:] & unarchivedObjectOfClasses:fromData:error:
            //    args: x0=cls, x1=_cmd, x2=clsOrSet, x3=data, x4=errorPtr
            //    Trampoline shifts x2 <- x3 and jumps to +[NSKeyedUnarchiver unarchiveObjectWithData:]
            ObjcClass unarchiverCls = objc.lookUpClass("NSKeyedUnarchiver");
            if (unarchiverCls != null) {
                ObjcClass unarchiverMeta = unarchiverCls.getMeta();
                final UnidbgPointer legacyUnarchiveImp = objc.getMethodImplementation(unarchiverMeta, "unarchiveObjectWithData:");
                if (legacyUnarchiveImp != null) {
                    // Tiny ARM64 machine code stub: mov x2, x3 (0xe20303aa); movz/movk x16, legacyImp; br x16
                    // Even simpler: register via SvcMemory or keystone! Let's allocate 20 bytes in SvcMemory with mov x2, x3 + ldr x16, #8 + br x16 + .quad target!
                    UnidbgPointer stub = emu.getSvcMemory().allocate(24, "NSKeyedUnarchiver_shim");
                    stub.setInt(0, 0xaa0303e2); // mov x2, x3
                    stub.setInt(4, 0x58000050); // ldr x16, #8 (pc + 8 -> offset 12? 4 + 8 = 12, align 8 -> offset 16: imm19=3 -> 0x58000070)
                    stub.setInt(4, 0x58000070); // ldr x16, [pc, #12] -> loads 8-byte literal at offset 16
                    stub.setInt(8, 0xd61f0200); // br x16
                    stub.setInt(12, 0xd503201f); // nop
                    stub.setLong(16, legacyUnarchiveImp.peer);

                    com.github.unidbg.memory.MemoryBlock typesBlock = emu.getMemory().malloc(24, true);
                    typesBlock.getPointer().setString(0, "@40@0:8@16@24^@32");
                    for (String selName : new String[]{
                        "unarchivedObjectOfClass:fromData:error:",
                        "unarchivedObjectOfClasses:fromData:error:"
                    }) {
                        com.sun.jna.Pointer sel = objc.registerName(selName);
                        int added = classAddMethod.call(emu, unarchiverMeta.getPointer(), sel, stub, typesBlock.getPointer()).intValue();
                        log.info("[UNIDBG-TRACE][Engine#{}][FOUNDATION-SHIM] Added +[NSKeyedUnarchiver {}] -> 0x{} (added={})",
                            engineId, selName, Long.toHexString(stub.peer), added);
                    }
                }
            }
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][FOUNDATION-SHIM-WARN] {}", engineId, e.getMessage());
        }
    }

    private void probeKeyObjcClasses(ObjC objc) {
        String[] keyClasses = {
            "BDTGAES256GCM",
            "BDLEncryptUtil",
            "TTTopSignature",
            "FlowMSManager",
            "MSManagerML",
            "MSConfigML",
            "BDTuring"
        };
        for (String clsName : keyClasses) {
            ObjcClass cls = lookupCachedClass(objc, clsName);
            resolvedObjcClasses.put(clsName, cls != null);
            log.info("[UNIDBG-TRACE][Engine#{}][CLASS-PROBE] class={} resolved={} ptr={}",
                engineId, clsName, cls != null, cls != null ? cls.getPointer() : "null");
        }
    }

    private void installUnmappedMemoryDiagnostics(Emulator<DarwinFileIO> emu) {
        try {
            emu.getBackend().hook_add_new(new EventMemHook() {
                @Override
                public boolean hook(Backend backend, long address, int size, long value, Object user, UnmappedType unmappedType) {
                    EditableArm64RegisterContext ctx = emu.getContext();
                    long pc = ctx.getPCPointer() != null ? ctx.getPCPointer().peer : 0L;
                    long lr = ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L;
                    long x16 = ctx.getXLong(16);
                    long x17 = ctx.getXLong(17);
                    Module lrMod = emu.getMemory().findModuleByAddress(lr);
                    String lrDesc = lrMod != null
                        ? String.format("%s+0x%x(vma=0x%x)", lrMod.name, lr - lrMod.base, lr)
                        : "unmapped";
                    log.error("[UNIDBG-TRACE][Engine#{}][UNMAPPED-TRAP] type={} addr=0x{} size={} PC=0x{} LR=0x{} [{}] X0=0x{} X1=0x{} X16=0x{} X17=0x{}",
                        engineId, unmappedType, Long.toHexString(address), size,
                        Long.toHexString(pc), Long.toHexString(lr), lrDesc,
                        Long.toHexString(ctx.getXLong(0)),
                        Long.toHexString(ctx.getXLong(1)),
                        Long.toHexString(x16),
                        Long.toHexString(x17));
                    return false;
                }

                @Override
                public void onAttach(UnHook unHook) {
                }

                @Override
                public void detach() {
                }
            }, UnicornConst.UC_HOOK_MEM_READ_UNMAPPED | UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED | UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, null);
        } catch (Throwable e) {
            log.debug("[UNIDBG-TRACE][Engine#{}][DIAG-HOOK-SKIP] {}", engineId, e.getMessage());
        }
    }

    private void installRandomHooks(Emulator<DarwinFileIO> emu) {
        try {
            IHookZz hookZz = HookZz.getInstance(emu);
            Module security = emu.getMemory().findModule("Security");
            Symbol secRandom = security != null ? security.findSymbolByName("_SecRandomCopyBytes") : null;
            if (secRandom != null) {
                hookZz.replace(secRandom, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, long originFunction) {
                        EditableArm64RegisterContext ctx = e.getContext();
                        int count = ctx.getIntArg(1);
                        UnidbgPointer bytesPtr = ctx.getPointerArg(2);
                        if (bytesPtr != null && count > 0 && count <= 65536) {
                            byte[] rnd = new byte[count];
                            secureRandom.nextBytes(rnd);
                            bytesPtr.write(rnd);
                        }
                        log.debug("[UNIDBG-TRACE][Engine#{}][HOOK] _SecRandomCopyBytes count={}", engineId, count);
                        ctx.setXLong(0, 0L);
                        return HookStatus.LR(e, 0L);
                    }
                });
                log.info("[UNIDBG-TRACE][Engine#{}][HOOK-INSTALLED] _SecRandomCopyBytes @ 0x{}",
                    engineId, Long.toHexString(secRandom.getAddress()));
            }
            Module boringssl = emu.getMemory().findModule("boringssl");
            Symbol randBytes = boringssl != null ? boringssl.findSymbolByName("_RAND_bytes") : null;
            if (randBytes != null) {
                hookZz.replace(randBytes, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, long originFunction) {
                        EditableArm64RegisterContext ctx = e.getContext();
                        UnidbgPointer bufPtr = ctx.getPointerArg(0);
                        int len = ctx.getIntArg(1);
                        if (bufPtr != null && len > 0 && len <= 65536) {
                            byte[] rnd = new byte[len];
                            secureRandom.nextBytes(rnd);
                            bufPtr.write(rnd);
                        }
                        log.debug("[UNIDBG-TRACE][Engine#{}][HOOK] boringssl._RAND_bytes len={}", engineId, len);
                        ctx.setXLong(0, 1L);
                        return HookStatus.LR(e, 1L);
                    }
                });
                log.info("[UNIDBG-TRACE][Engine#{}][HOOK-INSTALLED] boringssl._RAND_bytes @ 0x{}",
                    engineId, Long.toHexString(randBytes.getAddress()));
            }
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][HOOK-WARN] RNG hook setup warning: {}", engineId, e.getMessage());
        }
    }

    public long pushAutoreleasePool(Emulator<DarwinFileIO> emu) {
        if (autoreleasePoolPush != null) {
            return autoreleasePoolPush.call(emu).longValue();
        }
        return 0L;
    }

    public void popAutoreleasePool(Emulator<DarwinFileIO> emu, long pool) {
        if (pool != 0L && autoreleasePoolPop != null) {
            try {
                autoreleasePoolPop.call(emu, pool);
            } catch (Throwable e) {
                log.debug("[UNIDBG-TRACE][Engine#{}][POOL-POP-WARN] {}", engineId, e.getMessage());
            }
        }
    }

    /**
     * Native +[BDTGAES256GCM encryptData:key:error:] in Grace 16.0.0.
     */
    public byte[] aes256GcmEncrypt(byte[] plaintext, byte[] key32) {
        if (plaintext == null || plaintext.length == 0) {
            return null;
        }
        aesEncryptCalls.incrementAndGet();
        return executeOnEmulatorThread("BDTGAES256GCM.encryptData", () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            if (emu == null) {
                return null;
            }
            long pool = pushAutoreleasePool(emu);
            try {
                ObjC objc = ObjC.getInstance(emu);
                ObjcClass cls = lookupCachedClass(objc, "BDTGAES256GCM");
                if (cls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][BDTGAES256GCM] Class not found", engineId);
                    return null;
                }
                NSData inData = objc.newData(plaintext);
                NSData keyData = objc.newData(key32);
                ObjcObject res = cls.callObjc("encryptData:key:error:", inData, keyData, null);
                if (res == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][BDTGAES256GCM] encryptData returned nil (inLen={})",
                        engineId, plaintext.length);
                    return null;
                }
                NSData outData = res.toNSData();
                byte[] outBytes = outData != null ? outData.getBytes() : null;
                log.debug("[UNIDBG-TRACE][Engine#{}][BDTGAES256GCM] encryptData ok: inLen={} outLen={} magic=0x{}{}",
                    engineId,
                    plaintext.length,
                    outBytes != null ? outBytes.length : -1,
                    (outBytes != null && outBytes.length >= 2) ? String.format("%02x", outBytes[0] & 0xFF) : "--",
                    (outBytes != null && outBytes.length >= 2) ? String.format("%02x", outBytes[1] & 0xFF) : "--");
                return outBytes;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        });
    }

    /**
     * Native +[BDTGAES256GCM decryptData:key:error:] in Grace 16.0.0.
     */
    public byte[] aes256GcmDecrypt(byte[] encrypted, byte[] key32) {
        if (encrypted == null || encrypted.length == 0) {
            return null;
        }
        aesDecryptCalls.incrementAndGet();
        return executeOnEmulatorThread("BDTGAES256GCM.decryptData", () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            if (emu == null) {
                return null;
            }
            long pool = pushAutoreleasePool(emu);
            try {
                ObjC objc = ObjC.getInstance(emu);
                ObjcClass cls = lookupCachedClass(objc, "BDTGAES256GCM");
                if (cls == null) {
                    return null;
                }
                NSData encData = objc.newData(encrypted);
                NSData keyData = objc.newData(key32);
                ObjcObject res = cls.callObjc("decryptData:key:error:", encData, keyData, null);
                if (res == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][BDTGAES256GCM] decryptData returned nil (encLen={})",
                        engineId, encrypted.length);
                    return null;
                }
                NSData outData = res.toNSData();
                byte[] plain = outData != null ? outData.getBytes() : null;
                log.debug("[UNIDBG-TRACE][Engine#{}][BDTGAES256GCM] decryptData ok: encLen={} plainLen={}",
                    engineId, encrypted.length, plain != null ? plain.length : -1);
                return plain;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        });
    }

    /**
     * Native +[BDLEncryptUtil base64StringWithDictionary:] in Grace 16.0.0 via NSJSONSerialization.
     */
    public String bdlEncryptLocationJson(String jsonData) {
        if (jsonData == null || jsonData.trim().isEmpty()) {
            return null;
        }
        bdlLocationCalls.incrementAndGet();
        return executeOnEmulatorThread("BDLEncryptUtil.base64StringWithDictionary", () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            if (emu == null) {
                return null;
            }
            long pool = pushAutoreleasePool(emu);
            try {
                ObjC objc = ObjC.getInstance(emu);
                ObjcClass bdlCls = lookupCachedClass(objc, "BDLEncryptUtil");
                ObjcClass jsonCls = lookupCachedClass(objc, "NSJSONSerialization");
                if (bdlCls == null || jsonCls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][BDLEncryptUtil] Missing class bdl={} json={}",
                        engineId, bdlCls != null, jsonCls != null);
                    return null;
                }
                NSData rawJson = objc.newData(jsonData.getBytes(StandardCharsets.UTF_8));
                ObjcObject dictObj = jsonCls.callObjc("JSONObjectWithData:options:error:", rawJson, 0L, null);
                if (dictObj == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][BDLEncryptUtil] Input is not a JSON object, fallback to XOR",
                        engineId);
                    return null;
                }
                ObjcObject encodedObj = bdlCls.callObjc("base64StringWithDictionary:", dictObj);
                if (encodedObj == null) {
                    return null;
                }
                NSString nsStr = encodedObj.toNSString();
                String encoded = nsStr != null ? nsStr.getString() : null;
                log.debug("[UNIDBG-TRACE][Engine#{}][BDLEncryptUtil] base64StringWithDictionary ok: inLen={} outLen={}",
                    engineId, jsonData.length(), encoded != null ? encoded.length() : -1);
                return encoded;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        });
    }

    /**
     * Native -[TTTopSignature signerHeaders] / -[TTTopSignature tsa_calculateSignature:] in Grace 16.0.0.
     */
    public Map<String, String> generateNativeTopSignatureHeaders(
            String method,
            String uri,
            Map<String, String> queryParams,
            Map<String, String> headers,
            String payload,
            String dateTime,
            String accessKey,
            String secretKey,
            String regionName,
            String serviceName) {
        topSignatureCalls.incrementAndGet();
        return executeOnEmulatorThread("TTTopSignature.signerHeaders", () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            if (emu == null) {
                return null;
            }
            long pool = pushAutoreleasePool(emu);
            ObjcObject signer = null;
            ObjC objc = null;
            try {
                objc = ObjC.getInstance(emu);
                ObjcClass cls = lookupCachedClass(objc, "TTTopSignature");
                if (cls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][TTTopSignature] Class not found", engineId);
                    return null;
                }
                ObjcObject alloc = cls.callObjc("alloc");
                signer = alloc != null ? alloc.callObjc("init") : null;
                if (signer == null) {
                    return null;
                }

                long httpMethodEnum = "GET".equalsIgnoreCase(method) ? 0L : 1L;
                signer.callObjc("setAccessKey:", objc.newString(accessKey));
                signer.callObjc("setSecretKey:", objc.newString(secretKey));
                signer.callObjc("setRegionName:", objc.newString(regionName));
                signer.callObjc("setServiceName:", objc.newString(serviceName));
                signer.callObjc("setHttpMethod:", httpMethodEnum);
                signer.callObjc("setCanonicalURI:", objc.newString(uri != null && !uri.isEmpty() ? uri : "/"));
                signer.callObjc("setPayload:", objc.newString(payload != null ? payload : ""));
                if (dateTime != null && !dateTime.isEmpty()) {
                    signer.callObjc("setCurrDateString:", objc.newString(dateTime));
                }
                if (queryParams != null && !queryParams.isEmpty()) {
                    signer.callObjc("setRequestParameters:", mapToNSDictionary(objc, queryParams));
                }
                if (headers != null && !headers.isEmpty()) {
                    signer.callObjc("setRequestHeaders:", mapToNSDictionary(objc, headers));
                }

                ObjcObject outDict = signer.callObjc("signerHeaders");
                if (outDict == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][TTTopSignature] signerHeaders returned nil", engineId);
                    return null;
                }
                Map<String, String> signedMap = nsDictionaryToMap(objc, outDict);
                log.debug("[UNIDBG-TRACE][Engine#{}][TTTopSignature] signerHeaders ok: keys={}",
                    engineId, signedMap.keySet());
                return signedMap.isEmpty() ? null : signedMap;
            } finally {
                if (objc != null && signer != null) {
                    try {
                        objc.release(signer);
                    } catch (Throwable ignored) {
                    }
                }
                popAutoreleasePool(emu, pool);
            }
        });
    }

    private ObjcObject mapToNSDictionary(ObjC objc, Map<String, String> map) {
        ObjcClass dictCls = lookupCachedClass(objc, "NSMutableDictionary");
        ObjcObject dict = dictCls.callObjc("dictionaryWithCapacity:", (long) map.size());
        for (Map.Entry<String, String> e : map.entrySet()) {
            if (e.getKey() != null && e.getValue() != null) {
                dict.callObjc("setObject:forKey:", objc.newString(e.getValue()), objc.newString(e.getKey()));
            }
        }
        return dict;
    }

    /**
     * Native FlowMSManager / MSManagerML initialization and -[MSManagerML getFeatureHash:Body:] call
     * to generate real 16.0.0 anti-spam headers (x-gorgon, x-khronos, x-argus, x-ladon, etc.).
     */
    public Map<String, String> generateNativeSecurityHeaders(String url, byte[] body) {
        if (url == null || url.length() < 8) {
            return null;
        }
        msHeaderCalls.incrementAndGet();
        final byte[] safeBody = body != null ? body : new byte[0];
        return executeOnEmulatorThread("MSManagerML.getFeatureHash", () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            if (emu == null) {
                return null;
            }
            long pool = pushAutoreleasePool(emu);
            try {
                ObjC objc = ObjC.getInstance(emu);
                ObjcObject mgr = ensureMsManagerInitialized(emu, objc);
                if (mgr == null) {
                    return null;
                }

                NSString urlStr = objc.newString(url);
                NSData bodyData = safeBody.length > 0 ? objc.newData(safeBody) : null;
                ObjcObject dictObj = mgr.callObjc("getFeatureHash:Body:", urlStr, bodyData);
                if (dictObj == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][MSManagerML] getFeatureHash:Body: returned nil for url={}",
                        engineId, url);
                    return null;
                }

                Map<String, String> headers = nsDictionaryToMap(objc, dictObj);
                String gorgonPreview = headers.get("x-gorgon");
                if (gorgonPreview != null && gorgonPreview.length() > 16) {
                    gorgonPreview = gorgonPreview.substring(0, 16) + "...";
                }
                log.debug("[UNIDBG-TRACE][Engine#{}][MSManagerML] getFeatureHash:Body: ok keys={} x-gorgon={} x-khronos={} bodyBytes={}",
                    engineId, headers.keySet(), gorgonPreview, headers.get("x-khronos"), safeBody.length);

                // Degraded-signature detection uses the v16 registration flag and legacy header
                // lengths. Keep the original native headers unchanged; callers can inspect the
                // diagnostic counter/log if the SDK emits its offline stub form.
                String argus = headers.get("x-argus");
                String ladon = headers.get("x-ladon");
                int argusLen = argus == null ? -1 : argus.length();
                int ladonLen = ladon == null ? -1 : ladon.length();
                if (isDegradedSignature(headers)) {
                    degradedHeaderCalls.incrementAndGet();
                    if (degradedWarnLogged.compareAndSet(false, true)) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][DEGRADED] device-bound headers are stubs: x-argus.len={} (expect>={}), x-ladon.len={} (expect>={}); MSManagerML offline init has no device identity (further occurrences logged at DEBUG)",
                            engineId, argusLen, EXPECTED_ARGUS_MIN_LEN, ladonLen, EXPECTED_LADON_MIN_LEN);
                    } else {
                        log.debug("[UNIDBG-TRACE][Engine#{}][DEGRADED] device-bound headers are stubs: x-argus.len={} (expect>={}), x-ladon.len={} (expect>={})",
                            engineId, argusLen, EXPECTED_ARGUS_MIN_LEN, ladonLen, EXPECTED_LADON_MIN_LEN);
                    }
                }
                return headers.isEmpty() ? null : headers;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        });
    }

    /**
     * True when the native SDK returned device-bound headers in offline (unregistered) form.
     *
     * v16.0.0 实测（真机 Reqable 抓包）：
     *   - x-argus 恒为 8 字符（base64 的 4 字节）[khronos&0xFF, flag, 0x18, 0x6B]，
     *     真机已注册设备 flag=0x20，离线未注册 flag=0x30~0x3F —— flag 的 0x10 位即离线标记。
     *   - x-ladon 恒为 "AAAAAA=="（4 个零字节），真机与离线相同，不能作为退化信号。
     *   - x-medusa 真机 680 字符（509 字节）、离线 596/616/636 字符（约 446~477 字节，缺约 64 字节设备注册令牌）。
     * 因此 v16 不能用长度判断退化；对旧版本（v11/v14，argus 216 字符）保留长度判断。
     */
    public static boolean isDegradedSignature(Map<String, String> headers) {
        if (headers == null) {
            return false;
        }
        String argus = headers.get("x-argus");
        if (argus != null && !argus.isEmpty()) {
            byte[] a = decodeBase64Quiet(argus);
            if (a != null && a.length == 4) {
                // v16：4 字节 argus，flag 字节的 0x10 位 = 离线/未注册
                return (a[1] & 0x10) != 0;
            }
            // 旧版本：完整 argus 为 216 字符（162 字节），低于下限视为 stub
            return argus.length() < EXPECTED_ARGUS_MIN_LEN;
        }
        String ladon = headers.get("x-ladon");
        // v16 ladon 恒为 "AAAAAA=="（正常）；仅对旧版本的非零 ladon 做长度判断
        if (ladon != null && !ladon.isEmpty() && !"AAAAAA==".equals(ladon)) {
            return ladon.length() < EXPECTED_LADON_MIN_LEN;
        }
        return false;
    }

    private static byte[] decodeBase64Quiet(String s) {
        try {
            return java.util.Base64.getDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private ObjcObject ensureMsManagerInitialized(Emulator<DarwinFileIO> emu, ObjC objc) {
        if (msManagerInstance != null) {
            return msManagerInstance;
        }
        // 每次调用都尝试初始化，捕获 ConcurrentModificationException 并重试最多 10 次
        int maxRetries = 10;
        for (int attempt = 1; attempt <= maxRetries; attempt++) {
            try {
                installIdentityGetterOverrides(emu, objc);
                ObjcClass flowMsCls = objc.lookUpClass("FlowMSManager");
                ObjcClass msMgrCls = objc.lookUpClass("MSManagerML");
                if (attempt == 1) {
                    log.info("[UNIDBG-TRACE][Engine#{}][MS-INIT] FlowMSManager={} MSManagerML={}",
                        engineId, flowMsCls != null, msMgrCls != null);
                }

                // 使用 FlowMSManager 初始化路径（已验证可用）
                if (flowMsCls != null) {
                    NSString appId = objc.newString(DEFAULT_APP_ID);
                    NSString channel = objc.newString(DEFAULT_CHANNEL);
                    NSString sessionId = objc.newString(UUID.randomUUID().toString().replace("-", ""));
                    log.info("[UNIDBG-TRACE][Engine#{}][MS-INIT] appId ptr=0x{} channel ptr=0x{} sessionId ptr=0x{}",
                        engineId,
                        appId != null ? Long.toHexString(Pointer.nativeValue(appId.getPointer())) : "null",
                        channel != null ? Long.toHexString(Pointer.nativeValue(channel.getPointer())) : "null",
                        sessionId != null ? Long.toHexString(Pointer.nativeValue(sessionId.getPointer())) : "null");
                    ObjcObject mgr = flowMsCls.callObjc(
                        "configWithAppId:channel:sessionId:", appId, channel, sessionId
                    );
                    if (mgr != null) {
                        msManagerInstance = objc.retain(mgr);
                        log.info("[UNIDBG-TRACE][Engine#{}][MS-INIT] FlowMSManager initialized MSManagerML ptr={}",
                            engineId, msManagerInstance.getPointer());
                        return msManagerInstance;
                    }
                }
            } catch (java.util.ConcurrentModificationException cme) {
                // UniThreadDispatcher 并发修改异常，重试
                log.debug("[UNIDBG-TRACE][Engine#{}][MS-INIT-CME] attempt {} hit ConcurrentModificationException, retrying",
                    engineId, attempt);
                if (attempt >= maxRetries) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][MS-INIT-CME] Failed after {} attempts",
                        engineId, maxRetries);
                }
                // 短暂延迟后重试
                try { Thread.sleep(10); } catch (InterruptedException ignored) {}
            } catch (Throwable e) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-INIT-WARN] MSManagerML init failed on attempt {}: {}",
                    engineId, attempt, e.getMessage(), e);
                break; // 非 CME 异常，停止重试
            }
        }
        return null;
    }

    private volatile boolean identityOverridesInstalled = false;
    // 保存 NSString 引用，避免被释放（getter 返回的是同一个对象）。
    private final java.util.List<ObjcObject> identityValues = new java.util.ArrayList<>();

    /**
     * 把真机设备身份注入离线签名流程。
     *
     * 实测（见 docs/GORGON_NATIVE_ANALYSIS.md“身份来源追踪”）：签名流程向 {@code MSConfigML}
     * 读取 deviceID / BDDeviceID / installID / sessionID / channel / appID；{@code MSManagerML}
     * 上没有对应的带参 setter，所以这里替换 {@code MSConfigML} 的 getter 实现，让它返回配置的值。
     * 必须在 MSManagerML 初始化之前安装，因为初始化阶段就会读取这些值。
     *
     * 身份来源：环境变量优先，其次 -D 系统属性。没有配置任何值时不安装任何 hook，行为不变。
     * 注意：目前只确认注入会影响 x-gorgon；x-argus / x-ladon 仍是 8 字节 stub（可能还缺注册数据）。
     */
    private void installIdentityGetterOverrides(Emulator<DarwinFileIO> emu, ObjC objc) {
        if (identityOverridesInstalled) {
            return;
        }
        String[][] mapping = {
            { "UNIDBG_MS_DEVICE_ID", "deviceID" },
            { "UNIDBG_MS_BD_DEVICE_ID", "BDDeviceID" },
            { "UNIDBG_MS_INSTALL_ID", "installID" },
            { "UNIDBG_MS_SESSION_ID", "sessionID" },
            { "UNIDBG_MS_CHANNEL", "channel" },
        };
        boolean any = false;
        for (String[] pair : mapping) {
            String v = envOrProperty(pair[0]);
            if (v != null && !v.trim().isEmpty()) {
                any = true;
            }
        }
        if (!any) {
            identityOverridesInstalled = true;
            return;
        }
        ObjcClass cfgCls = objc.lookUpClass("MSConfigML");
        if (cfgCls == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-IDENTITY-NOT-APPLIED] MSConfigML class not found; configured identity NOT injected", engineId);
            return;
        }
        IHookZz hookZz = HookZz.getInstance(emu);
        for (String[] pair : mapping) {
            String value = envOrProperty(pair[0]);
            if (value == null || value.trim().isEmpty()) {
                continue;
            }
            try {
                NSString ns = objc.newString(value.trim());
                ObjcObject val = objc.retain(ObjcObject.create(emu, ns.getPointer()));
                identityValues.add(val);
                final long valPtr = UnidbgPointer.nativeValue(val.getPointer());
                UnidbgPointer imp = objc.getMethodImplementation(cfgCls, pair[1]);
                if (imp == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][MS-IDENTITY-NOT-APPLIED] {} configured via {} but MSConfigML has no -{}; value NOT injected",
                        engineId, pair[0], pair[0], pair[1]);
                    continue;
                }
                hookZz.replace(imp.peer, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, long originFunction) {
                        return HookStatus.LR(e, valPtr);
                    }
                });
                log.info("[UNIDBG-TRACE][Engine#{}][MS-IDENTITY] -[MSConfigML {}] overridden via {} (len={})",
                    engineId, pair[1], pair[0], value.trim().length());
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-IDENTITY-WARN] override of {} failed: {}",
                    engineId, pair[1], t.getMessage());
            }
        }
        identityOverridesInstalled = true;
    }

    private static String envOrProperty(String key) {
        String v = System.getenv(key);
        if (v != null && !v.trim().isEmpty()) {
            return v;
        }
        return System.getProperty(key);
    }

    private Map<String, String> nsDictionaryToMap(ObjC objc, ObjcObject dict) {
        Map<String, String> map = new LinkedHashMap<>();
        ObjcObject allKeys = dict.callObjc("allKeys");
        if (allKeys == null) {
            return map;
        }
        long count = allKeys.callObjcInt("count") & 0xFFFFFFFFL;
        for (long i = 0; i < count; i++) {
            ObjcObject keyObj = allKeys.callObjc("objectAtIndex:", i);
            if (keyObj == null) {
                continue;
            }
            ObjcObject valObj = dict.callObjc("objectForKey:", keyObj);
            NSString kStr = keyObj.toNSString();
            NSString vStr = valObj != null ? valObj.toNSString() : null;
            if (kStr != null && vStr != null) {
                map.put(kStr.getString().toLowerCase(), vStr.getString());
            }
        }
        return map;
    }

    public Map<String, Object> getRuntimeDiagnostics() {
        Map<String, Object> diag = new LinkedHashMap<>();
        diag.put("engineId", engineId);
        diag.put("ipaPath", ipaFile != null ? ipaFile.getAbsolutePath() : null);
        diag.put("ipaAvailable", isIpaAvailable());
        diag.put("emulatorLoaded", emulator != null);
        diag.put("msManagerInitialized", msManagerInstance != null);
        diag.put("ready", isReady());
        diag.put("needsRestart", needsRestart());
        diag.put("maxRequests", props.getMaxRequests());
        diag.put("bundleIdentifier", loadedBundleId);
        diag.put("bundleVersion", loadedBundleVersion);
        diag.put("backend", props.isDynarmic() ? "dynarmic" : "unicorn2");
        diag.put("useOverrideResolver", true);
        diag.put("lastLoadTimeMs", lastLoadTimeMs);
        diag.put("totalRequests", callSeq.get());
        diag.put("nativeSuccessCount", nativeSuccessCount.get());
        diag.put("nativeNullOrFallbackCount", nativeNullOrFallbackCount.get());
        diag.put("degradedHeaderCount", degradedHeaderCalls.get());

        Map<String, Long> opCounts = new LinkedHashMap<>();
        opCounts.put("BDTGAES256GCM.encrypt", aesEncryptCalls.get());
        opCounts.put("BDTGAES256GCM.decrypt", aesDecryptCalls.get());
        opCounts.put("MSManagerML.getFeatureHash", msHeaderCalls.get());
        opCounts.put("BDLEncryptUtil.base64", bdlLocationCalls.get());
        opCounts.put("TTTopSignature.signerHeaders", topSignatureCalls.get());
        diag.put("operationCounts", opCounts);
        diag.put("resolvedObjcClasses", Collections.unmodifiableMap(new LinkedHashMap<>(resolvedObjcClasses)));
        return diag;
    }

    @Override
    public void destroy() {
        close();
    }

    @Override
    public void close() {
        if (!emulatorExecutor.isShutdown()) {
            try {
                emulatorExecutor.submit(() -> {
                    if (emulator != null) {
                        try {
                            log.info("[UNIDBG-TRACE][Engine#{}][CLOSE] Closing Grace 16.0.0 emulator", engineId);
                            emulator.close();
                        } catch (IOException e) {
                            log.warn("[UNIDBG-TRACE][Engine#{}][CLOSE-WARN] {}", engineId, e.getMessage());
                        } finally {
                            emulator = null;
                            objcClassCache.clear();
                        }
                    }
                }).get();
            } catch (Exception e) {
                log.warn("[UNIDBG-TRACE][Engine#{}][CLOSE-ERR] {}", engineId, e.getMessage());
            } finally {
                emulatorExecutor.shutdown();
            }
        }
        FileUtils.deleteQuietly(workDir);
    }
}
