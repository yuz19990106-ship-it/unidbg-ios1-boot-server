package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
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
import lombok.SneakyThrows;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Calls [BDTuring getSignatureWithUrl:body:] via unidbg ObjC runtime
 * to generate a fresh x-argus token bound to the current device state.
 */
public class TuringService {
    private static final Logger log = LoggerFactory.getLogger(TuringService.class);

    private static final AtomicInteger INSTANCE_SEQ = new AtomicInteger(0);
    private static final String TURING_CLASS = "BDTuring";
    private static final String TURING_SEL = "getSignatureWithUrl:body:";

    private final UnidbgProperties props;
    private final File ipaFile;
    private final File workDir;
    private final int instanceId;
    private final ExecutorService emulatorExecutor;

    private Emulator<DarwinFileIO> emulator;
    private Symbol autoreleasePoolPush;
    private Symbol autoreleasePoolPop;
    private boolean loadAttempted = false;

    @SneakyThrows
    public TuringService(UnidbgProperties props) {
        if (props == null) {
            throw new IllegalArgumentException("props must not be null");
        }
        String ipaPath = props.getIpaPath();
        if (ipaPath == null || ipaPath.trim().isEmpty()) {
            throw new IllegalArgumentException("IPA path must not be empty");
        }
        this.props = props.copy();
        this.ipaFile = new File(ipaPath);
        if (!ipaFile.isFile()) {
            throw new IllegalArgumentException("IPA not found: " + ipaFile.getAbsolutePath());
        }
        this.instanceId = INSTANCE_SEQ.incrementAndGet();
        this.workDir = new File(System.getProperty("java.io.tmpdir"), "unidbg-turing-" + instanceId);
        this.emulatorExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "unidbg-turing-" + instanceId);
            t.setDaemon(true);
            return t;
        });
        log.info("TuringService[{}] initialized (IPA: {}, lazy load enabled)", instanceId, ipaFile.getName());
    }

    private <T> T runOnEmulatorThread(Callable<T> task) {
        try {
            return emulatorExecutor.submit(task).get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException("Turing emulator task interrupted", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new RuntimeException(cause != null ? cause.getMessage() : e.getMessage(), cause);
        }
    }

    private Emulator<DarwinFileIO> ensureEmulator() {
        if (emulator != null || loadAttempted) {
            return emulator;
        }
        loadAttempted = true;
        try {
            workDir.mkdirs();
            IpaLoader64 loader = new IpaLoader64(ipaFile, workDir);
            if (props.isDynarmic()) {
                loader.addBackendFactory(new DynarmicFactory(true));
            } else {
                loader.addBackendFactory(new Unicorn2Factory(true));
            }

            LoadedIpa loaded = loader.load(new EmulatorConfigurator() {
                @Override
                public void configure(Emulator<DarwinFileIO> emulator, String executableBundlePath,
                                      File rootDir, String bundleIdentifier) {
                    MachOLoader mem = (MachOLoader) emulator.getMemory();
                    mem.setObjcRuntime(true);
                    mem.setCallInitFunction(true);
                }

                @Override
                public void onExecutableLoaded(Emulator<DarwinFileIO> emulator, MachOModule executable) {
                    ((MachOLoader) emulator.getMemory()).setCallInitFunction(false);
                    log.info("Grace loaded for TuringService[{}], base=0x{}",
                        instanceId, Long.toHexString(executable.base));
                }
            }, "boringssl", "isecgm", "LogTransport");

            emulator = loaded.getEmulator();
            Module libobjc = emulator.getMemory().findModule("libobjc.A.dylib");
            if (libobjc != null) {
                autoreleasePoolPush = libobjc.findSymbolByName("_objc_autoreleasePoolPush");
                autoreleasePoolPop = libobjc.findSymbolByName("_objc_autoreleasePoolPop");
            }
            log.info("TuringService[{}] ready (version={})", instanceId, loaded.getBundleVersion());
        } catch (Exception e) {
            log.error("TuringService[{}] failed to load IPA: {}", instanceId, e.getMessage(), e);
            emulator = null;
        }
        return emulator;
    }

    /**
     * Generates x-argus for the given URL and request body.
     */
    public String getArgus(String url, byte[] body) {
        if (url == null || url.isEmpty()) {
            return null;
        }
        final byte[] safeBody = body != null ? body : new byte[0];
        return runOnEmulatorThread(() -> getArgusInternal(url, safeBody));
    }

    private String getArgusInternal(String url, byte[] body) {
        Emulator<DarwinFileIO> emu = ensureEmulator();
        if (emu == null) {
            return null;
        }

        long pool = 0L;
        ObjC objc = null;
        ObjcObject instance = null;
        try {
            if (autoreleasePoolPush != null) {
                pool = autoreleasePoolPush.call(emu).longValue();
            }

            objc = ObjC.getInstance(emu);
            ObjcClass cls = objc.getClass(TURING_CLASS);
            if (cls == null) {
                log.error("{} class not found in ObjC runtime", TURING_CLASS);
                return null;
            }

            ObjcObject alloc = cls.callObjc("alloc");
            instance = alloc != null ? alloc.callObjc("init") : null;
            if (instance == null) {
                log.warn("[{} alloc/init] returned nil", TURING_CLASS);
                return null;
            }

            NSString urlNS = objc.newString(url);
            NSData bodyNS = objc.newData(body);

            ObjcObject result = instance.callObjc(TURING_SEL, urlNS, bodyNS);
            if (result == null) {
                log.warn("getSignatureWithUrl:body: returned null");
                return null;
            }

            NSString resultStr = result.toNSString();
            String argus = resultStr != null ? resultStr.getString() : null;
            log.info("✓ argus generated, len={}", argus != null ? argus.length() : 0);
            return argus;
        } catch (Exception e) {
            log.error("Failed to generate argus: {}", e.getMessage(), e);
            return null;
        } finally {
            if (objc != null && instance != null) {
                try {
                    objc.release(instance);
                } catch (Exception ignored) {
                }
            }
            if (pool != 0L && autoreleasePoolPop != null) {
                try {
                    autoreleasePoolPop.call(emu, pool);
                } catch (Exception ignored) {
                }
            }
        }
    }

    public void destroy() throws IOException {
        if (!emulatorExecutor.isShutdown()) {
            try {
                emulatorExecutor.submit(() -> {
                    if (emulator != null) {
                        try {
                            emulator.close();
                        } catch (IOException e) {
                            log.warn("Failed to close Turing emulator", e);
                        } finally {
                            emulator = null;
                        }
                    }
                }).get();
            } catch (Exception e) {
                log.warn("Error while closing TuringService[{}]", instanceId, e);
            } finally {
                emulatorExecutor.shutdown();
            }
        }
        FileUtils.deleteQuietly(workDir);
    }
}
