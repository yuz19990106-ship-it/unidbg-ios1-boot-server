package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Svc;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import unicorn.Arm64Const;
import unicorn.UnicornConst;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.hook.DispatchAsyncCallback;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.hook.HookLoader;
import com.github.unidbg.hook.ReplaceCallback;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.hook.hookzz.HookZz;
import com.github.unidbg.hook.hookzz.IHookZz;
import com.github.unidbg.ios.ARM64SyscallHandler;
import com.github.unidbg.ios.DarwinARM64Emulator;
import com.github.unidbg.ios.MachOLoader;
import com.github.unidbg.ios.MachOModule;
import com.github.unidbg.ios.ipa.EmulatorConfigurator;
import com.github.unidbg.ios.ipa.IpaLoader64;
import com.github.unidbg.ios.ipa.LoadedIpa;
import com.github.unidbg.ios.objc.NSData;
import com.github.unidbg.ios.objc.NSString;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.github.unidbg.ios.struct.objc.ObjcClass;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixSyscallHandler;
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
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentLinkedQueue;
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

    /** 当前 JVM 进程号（Java 8 兼容：RuntimeMXBean name 形如 "12345@host"）。 */
    private static String currentProcessId() {
        try {
            String name = java.lang.management.ManagementFactory.getRuntimeMXBean().getName();
            int at = name.indexOf('@');
            return at > 0 ? name.substring(0, at) : name;
        } catch (Throwable t) {
            return "0";
        }
    }

    private static final AtomicInteger ENGINE_SEQ = new AtomicInteger(0);
    private static final String DEFAULT_APP_ID = "482431";
    private static final String DEFAULT_CHANNEL = "App Store";

    // Legacy (v11/v14) floors for device-bound headers: real x-argus was 216 chars, x-ladon 28..48.
    // v16.0.0 实测（api-normal.doubao.com HAR 109 条）x-argus 恒为 4 字节 = khronos 小端 uint32，
    // 不存在「注册态 flag」；退化改按结构不变量判定（见 isDegradedSignature）。
    public static final int EXPECTED_ARGUS_MIN_LEN = 64;
    public static final int EXPECTED_LADON_MIN_LEN = 20;

    /** v16 x-helios 恒为 36 字节（48 个 base64 字符），109/109。 */
    public static final int V16_HELIOS_BYTE_LENGTH = 36;

    /**
     * v16 x-medusa 长度随设备/会话状态分档，不是固定枚举：老设备 445/493/509/701，
     * 新注册游客设备实测 461~462（2026-12-10）。服务端不按长度校验（462 字节被接受，
     * 单比特翻转则被拒），故只做下界判定，避免白名单误报退化。
     */
    public static final int V16_MEDUSA_MIN_BYTE_LENGTH = 400;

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
    private final AtomicLong msReportRawCalls = new AtomicLong(0);
    private final AtomicLong bdlLocationCalls = new AtomicLong(0);
    private final AtomicLong topSignatureCalls = new AtomicLong(0);
    private final AtomicLong degradedHeaderCalls = new AtomicLong(0);
    private final AtomicLong dtraitCalls = new AtomicLong(0);
    static final int MAX_DEVICE_CACHE_ENTRIES = 1000;
    static final int MAX_CONSTANT_ENUMERATORS = 2048;
    static final int MAX_STUB_CALLER_ENTRIES = 256;

    static <K, V> Map<K, V> newBoundedLruMap(int maxEntries) {
        return Collections.synchronizedMap(new LinkedHashMap<K, V>(64, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
                return size() > maxEntries;
            }
        });
    }

    static <E> java.util.Set<E> newBoundedLruSet(int maxEntries) {
        return Collections.newSetFromMap(newBoundedLruMap(maxEntries));
    }

    /** Security 兼容层：dtrait 用的 RSA 公钥（DER SPKI）、按数据/句柄隔离表与调用计数。 */
    private volatile byte[] securityPublicKeyDer;
    private volatile long securityKeyHandlePeer;
    private volatile long securityKeyHandlePeer2;
    private final Map<Long, byte[]> securityPublicKeyDerByDataPtr =
        newBoundedLruMap(MAX_DEVICE_CACHE_ENTRIES);
    private final java.util.concurrent.ConcurrentHashMap<Long, byte[]> securityPublicKeyDerByHandle =
        new java.util.concurrent.ConcurrentHashMap<>();
    private final AtomicBoolean poisoned = new AtomicBoolean(false);
    private final AtomicLong securityCreateKeyCalls = new AtomicLong(0);
    private final AtomicLong securityGetBlockSizeCalls = new AtomicLong(0);
    private final AtomicLong securityEncryptCalls = new AtomicLong(0);
    private final AtomicLong securityDeleteCalls = new AtomicLong(0);
    /** stats_collect 下发的加密 GF 采集配置（base64 串），由上层按需注入；null 表示不注入。 */
    /** Badger 采集链(scene=23)真实载荷是否已由原生回调产出并登记；BDInstall 链(type=0/1)不置位。 */
    private volatile boolean badgerReportDataReady;
    /** BadgerHandler / 上下文类名（sinr 采集链，见 BadgerBaselineProbeTest 静态确认）。 */
    private static final String BADGER_HANDLER_CLASS = "UcKmLDIQJOfnwibvJ7Gb0YFj0X74";
    private static final String BADGER_COLLECT_SELECTOR = "exuwSGorKOFqAp1s4YFQc:completion:";
    private static final String BADGER_CONTEXT_CLASS = "HwDLUgiDdcaDRdJzDMmv52P4ddgd";
    /** 真机 sinr 信封解码后约 1205B（含 RSA-2048 块）；降级 nil-cert 产物仅 ~475–517B，以此下界判有效。 */
    private static final int BADGER_REAL_PAYLOAD_BYTES = 1205;
    /** 按设备登记的已校验 Badger reportData（base64 NSString 原文），仅校验通过时写入。 */
    private final Map<String, String> badgerPayloadByDevice = newBoundedLruMap(MAX_DEVICE_CACHE_ENTRIES);
    /** Badger scene=23 已校验通过的设备集合（按设备判定 ready，避免全局单布尔串扰）。 */
    private final java.util.Set<String> badgerReadyDevices = newBoundedLruSet(MAX_DEVICE_CACHE_ENTRIES);
    /** 按设备登记的回调 arg1 真实 signal（cached 复用时回传生成时值，不合成时间戳）；未登记返回 null。 */
    private final Map<String, Long> badgerSignalByDevice = newBoundedLruMap(MAX_DEVICE_CACHE_ENTRIES);
    /** @deprecated 全局单值已弃用：多设备响应请以 getBadgerPayload(deviceId) 现场计算长度。保留字段仅为兼容旧诊断。 */
    private volatile int badgerPayloadDecodedLen;
    private volatile String badgerPayloadHead8Hex;
    /**
     * Badger completion stub 的 svc 代码块：SvcMemory.allocate 无 free 接口（javap 0.9.9 确认），
     * 每次 collect 新 allocate 会泄漏 112B。故按 emu 缓存一份代码块并复用（代码为位置无关的
     * 字面量加载 scratch/retain 地址，运行时仅改写 0x60/0x68 两槽），总量上界 = 每 emulator 一块。
     */
    private volatile UnidbgPointer badgerCompletionStubCode;
    private volatile Emulator<DarwinFileIO> badgerCompletionStubEmulator;
    /** Badger s_ts_v2 callback stub (base+0xf8 = int64_t (*)(void)) cached per emulator. */
    private volatile UnidbgPointer badgerSecTsV2ProviderPtr;
    private volatile Emulator<DarwinFileIO> badgerSecTsV2ProviderEmulator;
    private volatile long activeBadgerSecTsV2;
    /** Badger +p_b_init / f_config / +heB1Baq2esRZogpPcQ37V7xkc 是否已在该 emulator 上完成一次初始化。 */
    private volatile boolean badgerBootstrapped;
    private static final String DEFAULT_BADGER_F_CONFIG =
        "dbdLE+h+0ky88Hxf6xoEu1pAQBjRfy1+hEhE/F2dqHLQKknfZHtuFDwLXmuwezPCOG7G2rEK8rF8AoDkaUMw9EE=";
    private volatile String gfCollectConfigCipher;
    /** 上次成功装入的 GF 配置密文：相同密文只装一次，避免每次 generate 重置原生延迟采集计时。 */
    private volatile String gfCollectConfigInstalledCipher;
    /** 已安装 BDInstallGFConfig 的 version 字段（供 stats_collect 第二段外层 version 使用）。 */
    private volatile Long gfCollectConfigVersion;
    /** {@code -[BDInstallGFManager delayCollectGFAfterRegisterSuccess]} 是否已为当前配置触发过。 */
    private volatile String gfDelayCollectTriggeredCipher;
    /** 上一次 dtrait 生成对应的 deviceId；用于检测并清理 BDInstallGFManager 单例里的跨设备 secDtrait 缓存。 */
    private volatile String lastDtraitDeviceId;

    /**
     * 按设备隔离的时间上下文（mb_time / sys_install_sec / boot_time_sec / 纳秒尾数）。
     * 模拟器 syscall hook 读取当前激活设备上下文，避免 JVM 进程级常量导致所有设备
     * 算出完全相同的 (d_m1, d_c0, d_o0, d_b0) 与 20B secDtrait 摘要。
     */
    public static final class DeviceTiming {
        public final String deviceId;
        public final long sysInstallSec;
        public final long bootTimeSec;
        public final long mcmetaNsec;
        public final long carrierNsec;
        public final long overlayNsec;
        public final long bootUsec;

        public DeviceTiming(String deviceId, long sysInstallSec, long bootTimeSec,
                            long mcmetaNsec, long carrierNsec, long overlayNsec, long bootUsec) {
            this.deviceId = deviceId != null ? deviceId : "";
            this.sysInstallSec = sysInstallSec;
            this.bootTimeSec = bootTimeSec;
            this.mcmetaNsec = mcmetaNsec;
            this.carrierNsec = carrierNsec;
            this.overlayNsec = overlayNsec;
            this.bootUsec = bootUsec;
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("device_id", deviceId);
            m.put("sys_install_sec", sysInstallSec);
            m.put("boot_time_sec", bootTimeSec);
            m.put("mcmeta_nsec", mcmetaNsec);
            m.put("carrier_nsec", carrierNsec);
            m.put("overlay_nsec", overlayNsec);
            m.put("boot_usec", bootUsec);
            return m;
        }
    }

    /** deviceId → 设备时间上下文（LRU 上限防内存泄漏）。 */
    private final Map<String, DeviceTiming> deviceTimings = newBoundedLruMap(MAX_DEVICE_CACHE_ENTRIES);
    /** deviceId → 真实 vendor_id (IDFV) 绑定表（per-device 隔离，LRU 上限防内存泄漏）。 */
    private final Map<String, String> vendorIdByDevice = newBoundedLruMap(MAX_DEVICE_CACHE_ENTRIES);
    /** emulator 线程级隔离上下文，避免并发请求在入队前覆盖全局字段造成串号。 */
    private final ThreadLocal<DeviceTiming> threadLocalTiming = new ThreadLocal<>();
    private final ThreadLocal<String> threadLocalDeviceId = new ThreadLocal<>();
    private final ThreadLocal<String> threadLocalVendorId = new ThreadLocal<>();
    /** 当前 emulator 线程正在执行的设备时间上下文（由各设备级入口激活，兼容旧单线程调用）。 */
    private volatile DeviceTiming activeTiming;
    /** 当前捕获/签名线程激活的 deviceId（worker 场景兜底）与真实 vendor_id (IDFV)。 */
    private volatile String activeCaptureDeviceId;
    private volatile String activeVendorId;
    /** 未注册设备时的进程级兜底时间上下文（保持旧行为）。 */
    private volatile DeviceTiming legacyTiming;
    /** deviceId → 该设备专属 .iphonems 种子目录（MetaSec 激活态回流，LRU 上限防泄漏）。 */
    private final Map<String, String> msSeedDirByDevice = newBoundedLruMap(MAX_DEVICE_CACHE_ENTRIES);
    /** 已把种子目录灌入沙盒的设备（仅首次 MSManagerML 初始化前灌入才真正生效）。 */
    private final java.util.Set<String> msSeedAppliedDevices = newBoundedLruSet(MAX_DEVICE_CACHE_ENTRIES);
    /** dispatch_after 泵：HookZz 拦 {@code _dispatch_after} 时入队的 block 指针（when, blockAddr）。 */
    private final ConcurrentLinkedQueue<long[]> pendingAfterBlocks = new ConcurrentLinkedQueue<>();
    private volatile Emulator<DarwinFileIO> afterPumpEmulator;
    private final AtomicBoolean degradedWarnLogged = new AtomicBoolean(false);
    private final Map<String, Boolean> resolvedObjcClasses = new ConcurrentHashMap<>();
    private final Map<String, ObjcClass> objcClassCache = new ConcurrentHashMap<>();
    /** 一次性初始化分配的常驻原生内存块（kSec 常量、NXArchInfo、运动传感器数组），绝不随 LRU 淘汰。 */
    private final java.util.List<com.github.unidbg.memory.MemoryBlock> permanentNativeBlocks =
        Collections.synchronizedList(new ArrayList<>());
    /** 运行期 NSConstantDictionary 枚举器原生内存块（带安全 LRU 上限，淘汰时释放避免泄漏）。 */
    private final Map<Long, com.github.unidbg.memory.MemoryBlock> constantEnumerators =
        Collections.synchronizedMap(new LinkedHashMap<Long, com.github.unidbg.memory.MemoryBlock>(64, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<Long, com.github.unidbg.memory.MemoryBlock> eldest) {
                if (size() > MAX_CONSTANT_ENUMERATORS) {
                    com.github.unidbg.memory.MemoryBlock blk = eldest.getValue();
                    if (blk != null) {
                        try {
                            blk.free();
                        } catch (Throwable ignored) {
                        }
                    }
                    return true;
                }
                return false;
            }
        });
    private volatile long constantDictionaryEnumeratorIsa;

    private volatile Emulator<DarwinFileIO> emulator;
    private volatile LoadedIpa loadedIpa;
    private volatile Module graceModule;
    private Symbol autoreleasePoolPush;
    private Symbol autoreleasePoolPop;
    /** f4 缺口诊断：未解析导入桩命中统计 symbol -> 次数，以及 symbol -> 调用方 LR -> 次数。 */
    private final Map<String, AtomicLong> stubCallCounts = new ConcurrentHashMap<>();
    private final Map<String, Map<String, AtomicLong>> stubCallerCounts = newBoundedLruMap(MAX_DEVICE_CACHE_ENTRIES);
    /** f4 缺口诊断：sysctl/sysctlbyname 未处理或失败的键（mib/name）计数。 */
    private final Map<String, AtomicLong> sysctlUnhandledCounts = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> sysctlFailedCounts = new ConcurrentHashMap<>();
    /** f4 缺口诊断："!notset!" 字符串读触发点 PC/LR 计数（key = pc -> caller 链描述）。 */
    private final Map<String, AtomicLong> notSetReadCounts = new ConcurrentHashMap<>();
    /** MetaSec 内部 HTTP POST (Grace+0x134d5fbc) 捕获结果：供 /api/mssdk/report 与 /get-token 获取原生完整 protobuf 载荷。 */
    public static final class CapturedMsHttpRequest {
        public final String url;
        public final byte[] body;
        public final long capturedAtMs;
        public final int relayStatus;
        public final int relayRespLen;

        public CapturedMsHttpRequest(String url, byte[] body, long capturedAtMs) {
            this(url, body, capturedAtMs, 0, 0);
        }

        public CapturedMsHttpRequest(String url, byte[] body, long capturedAtMs, int relayStatus, int relayRespLen) {
            this.url = url;
            this.body = body;
            this.capturedAtMs = capturedAtMs;
            this.relayStatus = relayStatus;
            this.relayRespLen = relayRespLen;
        }
    }

    /** 隔离捕获子进程完整输出（含可选回灌后的 .iphonems 文件清单与签名长度诊断）。 */
    public static final class MsCaptureOutcome {
        public final java.util.List<CapturedMsHttpRequest> requests;
        public final Map<String, Integer> iphonemsFiles;
        public final String exportedIphonemsDir;
        public final int postMedusaChars;
        public final int iflistHits;

        public MsCaptureOutcome(
            java.util.List<CapturedMsHttpRequest> requests,
            Map<String, Integer> iphonemsFiles,
            String exportedIphonemsDir,
            int postMedusaChars
        ) {
            this(requests, iphonemsFiles, exportedIphonemsDir, postMedusaChars, 0);
        }

        public MsCaptureOutcome(
            java.util.List<CapturedMsHttpRequest> requests,
            Map<String, Integer> iphonemsFiles,
            String exportedIphonemsDir,
            int postMedusaChars,
            int iflistHits
        ) {
            this.requests = requests != null ? requests : java.util.Collections.emptyList();
            this.iphonemsFiles = iphonemsFiles != null ? iphonemsFiles : java.util.Collections.emptyMap();
            this.exportedIphonemsDir = exportedIphonemsDir;
            this.postMedusaChars = postMedusaChars;
            this.iflistHits = Math.max(0, iflistHits);
        }
    }

    private final java.util.List<CapturedMsHttpRequest> capturedMsHttpRequests =
        new java.util.concurrent.CopyOnWriteArrayList<>();

    public java.util.List<CapturedMsHttpRequest> getCapturedMsHttpRequests() {
        return new java.util.ArrayList<>(capturedMsHttpRequests);
    }

    public void clearCapturedMsHttpRequests() {
        capturedMsHttpRequests.clear();
    }

    private volatile ObjcObject msManagerInstance;
    // 失败后允许有限次重试（瞬时 OOM / 初始化异常不应让引擎永久不可用）；仅在模拟器线程内读写。
    private static final int MAX_LOAD_ATTEMPTS = 2;
    private static final int MAX_MS_INIT_ATTEMPTS = 3;
    private int loadAttempts = 0;
    private int msInitAttempts = 0;
    private volatile long lastLoadTimeMs = -1L;
    private volatile String loadedBundleId;
    private volatile String loadedBundleVersion;
    private volatile GraceBinaryProfile binaryProfile = GraceBinaryProfile.V16_3_0;
    private volatile MachOChainedFixupsIndex machOIndex;
    private volatile long resolvedBadgerSecTsV2Slot;
    private volatile long resolvedBadgerSecTsSlot;

    private final boolean msHttpCaptureMode;
    private final boolean msSkipSeed;
    private final String msRelayUrl;
    private final Object msCaptureLock = new Object();

    @Autowired
    public GraceIpaEngine(UnidbgProperties props) {
        this(props, false, false, null);
    }

    private GraceIpaEngine(UnidbgProperties props, boolean msHttpCaptureMode, boolean msSkipSeed, String msRelayUrl) {
        if (props == null) {
            throw new IllegalArgumentException("UnidbgProperties must not be null");
        }
        this.props = props.copy();
        this.msHttpCaptureMode = msHttpCaptureMode;
        this.msSkipSeed = msSkipSeed;
        this.msRelayUrl = (msRelayUrl != null && !msRelayUrl.trim().isEmpty()) ? msRelayUrl.trim() : null;
        this.engineId = ENGINE_SEQ.incrementAndGet();
        String ipaPath = props.getIpaPath();
        this.ipaFile = (ipaPath != null && !ipaPath.trim().isEmpty()) ? new File(ipaPath) : null;
        // 必须把 JVM PID 拼进 workDir：主服务进程与 MetaSec 独立捕获子进程都会以 engineId=1 起引擎，
        // 而 close() 会 deleteQuietly(workDir)；若目录同名，子进程退出时会把主进程正在用的沙盒
        //（Applications / Carrier Bundles / MCMeta.plist / .iphonems）整个删空，导致 Badger fid 全毁。
        this.workDir = new File(
            System.getProperty("java.io.tmpdir"),
            "unidbg-grace16-engine-" + engineId + "-" + currentProcessId());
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
        log.info("[UNIDBG-TRACE][Engine#{}][PRELOAD-START] Warming up Grace IPA runtime and MSManagerML...", engineId);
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
                    if (mgr != null && shouldRunSeededMsWarmup(
                        msSkipSeed,
                        System.getProperty("unidbg.ms.seedDir"),
                        System.getProperty("unidbg.ms.seedWarmup")
                    )) {
                        runSeededMsPreloadWarmup(emu, objc, mgr);
                    }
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

    /** 判断带 .iphonems 种子启动的 Phase-2 进程是否应执行启动预热（默认开启，unidbg.ms.seedWarmup=false 可关）。 */
    static boolean shouldRunSeededMsWarmup(boolean skipSeed, String seedDirProp, String warmupProp) {
        if (skipSeed || seedDirProp == null || seedDirProp.trim().isEmpty()) {
            return false;
        }
        return warmupProp == null || !"false".equalsIgnoreCase(warmupProp.trim());
    }

    /** Phase-2 种子进程预热：在 /api/unified/ready 返回 200 前排空前 2 次 mssdk 签名的 1044 冷启瞬态。 */
    private void runSeededMsPreloadWarmup(Emulator<DarwinFileIO> emu, ObjC objc, ObjcObject mgr) {
        GraceBinaryProfile prof = activeBinaryProfile();
        String warmupUrl = "https://mssdk.bytedance.com/sdi/get_token?lc_id=183875662&platform=iOS"
            + "&device_platform=ios&sdk_ver=v04.10.05-ml-iOS&sdk_ver_code=67765505"
            + "&app_ver=" + prof.appVersion + "&version_code=" + prof.bundleVersion + "&aid=482431";
        try {
            installIdentityGetterOverrides(emu, objc);
            NSString urlStr = objc.newString(warmupUrl);
            int[] medusaLens = new int[2];
            for (int i = 0; i < 2; i++) {
                ObjcObject dictObj = mgr.callObjc("getFeatureHash:Body:", urlStr, null);
                if (dictObj != null) {
                    Map<String, String> h = nsDictionaryToMap(objc, dictObj);
                    String m = h != null ? h.get("x-medusa") : null;
                    medusaLens[i] = m != null ? m.length() : 0;
                }
            }
            log.info("[UNIDBG-TRACE][Engine#{}][PRELOAD-WARMUP] seeded Phase-2 warmup done (2 calls, medusaChars={},{})",
                engineId, medusaLens[0], medusaLens[1]);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][PRELOAD-WARMUP] warmup failed (ignored): {}", engineId, t.toString());
        }
    }

    public static GraceIpaEngine forMsCapture(UnidbgProperties baseProps) {
        return forMsCapture(baseProps, false, null);
    }

    public static GraceIpaEngine forMsCapture(UnidbgProperties baseProps, boolean skipSeed, String relayUrl) {
        UnidbgProperties capProps = baseProps.copy();
        capProps.setPreload(false);
        capProps.setAsync(false);
        if (capProps.getOpTimeoutMs() <= 0L || capProps.getOpTimeoutMs() < 45_000L) {
            capProps.setOpTimeoutMs(45_000L);
        }
        return new GraceIpaEngine(capProps, true, skipSeed, relayUrl);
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

    public GraceBinaryProfile getBinaryProfile() {
        return activeBinaryProfile();
    }

    private GraceBinaryProfile activeBinaryProfile() {
        GraceBinaryProfile p = this.binaryProfile;
        return p != null ? p : GraceBinaryProfile.V16_3_0;
    }

    private String activeBundleVersion() {
        String v = this.loadedBundleVersion;
        if (v != null && !v.isEmpty()) {
            return v;
        }
        return activeBinaryProfile().bundleVersion;
    }

    private String activeFsTopDir() {
        return System.getProperty("unidbg.fsTopDir", activeBundleVersion());
    }

    private long graceSlide() {
        return graceBase() - 0x100000000L;
    }

    private long resolveFixupZeroSlot(String symbolName, long fallback160) {
        MachOChainedFixupsIndex idx = this.machOIndex;
        if (idx != null) {
            long addr = idx.getFirstZeroAddendSlot(symbolName);
            if (addr != 0L) {
                return addr + graceSlide();
            }
        }
        return (activeBinaryProfile() == GraceBinaryProfile.V16_0_0 && fallback160 != 0L)
            ? fallback160 + graceSlide()
            : 0L;
    }

    private java.util.List<Long> resolveFixupAllZeroSlots(String symbolName, long... fallback160) {
        MachOChainedFixupsIndex idx = this.machOIndex;
        long slide = graceSlide();
        if (idx != null) {
            java.util.List<Long> raw = idx.getAllZeroAddendSlots(symbolName);
            if (!raw.isEmpty()) {
                java.util.List<Long> out = new java.util.ArrayList<>(raw.size());
                for (Long a : raw) {
                    out.add(a + slide);
                }
                return out;
            }
        }
        java.util.List<Long> fb = new java.util.ArrayList<>();
        if (activeBinaryProfile() == GraceBinaryProfile.V16_0_0 && fallback160 != null) {
            for (long a : fallback160) {
                if (a != 0L) {
                    fb.add(a + slide);
                }
            }
        }
        return fb;
    }

    public boolean isIpaAvailable() {
        return ipaFile != null && ipaFile.isFile();
    }

    static long resolveGraceBase(long moduleBase) {
        return moduleBase >= 0x100000000L ? moduleBase : 0x100000000L;
    }

    long graceBase() {
        return resolveGraceBase(graceModule != null ? graceModule.base : 0L);
    }

    public boolean isPoisoned() {
        return poisoned.get();
    }

    static boolean isUnrecoverableNativeError(Throwable t) {
        Throwable cur = t;
        int depth = 0;
        while (cur != null && depth++ < 16) {
            if (cur instanceof Error) {
                return true;
            }
            if (cur instanceof com.github.unidbg.arm.backend.BackendException) {
                return true;
            }
            String cls = cur.getClass().getName();
            if ("unicorn.UnicornException".equals(cls)
                    || cls.endsWith(".BackendException")
                    || cls.endsWith(".UnicornException")) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    public boolean needsRestart() {
        if (poisoned.get()) {
            return true;
        }
        return props.getMaxRequests() > 0 && callSeq.get() >= props.getMaxRequests();
    }

    public boolean isReady() {
        // 健康检查只验证 emulator 加载状态，MSManagerML 延迟初始化到首次真实调用
        return isEmulatorLoaded() && !needsRestart();
    }

    private static String ptrHex(ObjcObject obj) {
        if (obj == null) {
            return "nil";
        }
        Pointer p = obj.getPointer();
        if (p == null) {
            return "nullptr";
        }
        // UnidbgPointer 屏蔽了 JNA 的 peer 字段，Pointer.nativeValue 对它恒为 0
        return Long.toHexString(p instanceof UnidbgPointer ? ((UnidbgPointer) p).peer : Pointer.nativeValue(p));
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
            java.util.concurrent.Future<T> future = emulatorExecutor.submit(() -> {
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
                    if (isUnrecoverableNativeError(t)) {
                        poisoned.set(true);
                        log.error("[UNIDBG-TRACE][Engine#{}][REQ#{}][POISONED] op={} unrecoverable native error: {}",
                            engineId, reqId, opName, t.toString());
                    }
                    logEmulatorFailureContext(opName, reqId, execMs, t);
                    if (t instanceof Exception) {
                        throw (Exception) t;
                    }
                    throw new RuntimeException(t);
                }
            });
            long timeoutMs = props.getOpTimeoutMs();
            if (timeoutMs <= 0L) {
                return future.get();
            }
            try {
                return future.get(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.TimeoutException e) {
                poisoned.set(true);
                boolean cancelled = future.cancel(true);
                log.error("[UNIDBG-TRACE][Engine#{}][REQ#{}][TIMEOUT] op={} timeoutMs={} cancelled={} "
                        + "(emulator thread may be stuck in native abort; engine poisoned & needs restart)",
                    engineId, reqId, opName, timeoutMs, cancelled);
                // 超时时把当前寄存器/PC 打出来，便于定位挂在哪段原生代码（如 dispatch_sync / 自旋锁）
                logEmulatorFailureContext(opName, reqId, timeoutMs, e);
                throw new RuntimeException("Timed out after " + timeoutMs + "ms on unidbg engine thread during " + opName, e);
            }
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
        if (isUnrecoverableNativeError(t)) {
            poisoned.set(true);
        }
        if (emulator != null) {
            try {
                EditableArm64RegisterContext ctx = emulator.getContext();
                long pc = ctx.getPCPointer() != null ? ctx.getPCPointer().peer : 0L;
                long lr = ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L;
                long sp = ctx.getStackPointer() != null ? ctx.getStackPointer().peer : 0L;
                long x0 = ctx.getXLong(0);
                long x1 = ctx.getXLong(1);
                long x2 = ctx.getXLong(2);
                long x16 = ctx.getXLong(16);
                long x17 = ctx.getXLong(17);
                String x1Str = tryReadAsciiString(emulator, x1, 96);
                Module pcMod = emulator.getMemory().findModuleByAddress(pc);
                Module lrMod = emulator.getMemory().findModuleByAddress(lr);
                String pcDesc = pcMod != null
                    ? String.format("%s+0x%x", pcMod.name, pc - pcMod.base)
                    : "unmapped";
                String lrDesc = lrMod != null
                    ? String.format("%s+0x%x", lrMod.name, lr - lrMod.base)
                    : "unmapped";
                log.error("[UNIDBG-TRACE][Engine#{}][REQ#{}][ERROR] op={} execMs={} PC=0x{}({}) LR=0x{}({}) SP=0x{} X0=0x{} X1=0x{}({}) X2=0x{} X16=0x{} X17=0x{} err={}",
                    engineId, reqId, opName, execMs,
                    Long.toHexString(pc), pcDesc,
                    Long.toHexString(lr), lrDesc,
                    Long.toHexString(sp),
                    Long.toHexString(x0),
                    Long.toHexString(x1), x1Str,
                    Long.toHexString(x2),
                    Long.toHexString(x16),
                    Long.toHexString(x17),
                    t.getMessage());
                return;
            } catch (Throwable ignored) {
            }
        }
        log.error("[UNIDBG-TRACE][Engine#{}][REQ#{}][ERROR] op={} execMs={} err={}",
            engineId, reqId, opName, execMs, t.getMessage(), t);
    }

    private static String tryReadAsciiString(Emulator<DarwinFileIO> emu, long addr, int maxLen) {
        if (addr <= 0x10000L || addr == -1L) {
            return "";
        }
        try {
            UnidbgPointer p = UnidbgPointer.pointer(emu, addr);
            if (p == null) {
                return "";
            }
            byte[] raw = p.getByteArray(0, maxLen);
            StringBuilder sb = new StringBuilder();
            for (byte b : raw) {
                if (b == 0) {
                    break;
                }
                if (b < 0x20 || b > 0x7e) {
                    return "";
                }
                sb.append((char) b);
            }
            return sb.length() >= 3 ? sb.toString() : "";
        } catch (Throwable ignored) {
            return "";
        }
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

            IpaLoader64 loader = new IpaLoader64(ipaFile, workDir) {
                @Override
                protected Emulator<DarwinFileIO> createEmulator(File rootDir, boolean is64Bit) throws IOException {
                    if (!is64Bit) {
                        return super.createEmulator(rootDir, false);
                    }
                    final String hwMachine = System.getProperty("dtrait.hwMachine",
                        DoubaoV16RequestSupport.DEFAULT_DEVICE_MODEL);
                    final String hwModel = System.getProperty("dtrait.hwModel", "D53gAP");
                    final String hostname = System.getProperty("dtrait.hostname", "iPhone");
                    final String osVersion = System.getProperty("dtrait.osVersion", "16.1.1");
                    final String osBuild = System.getProperty("dtrait.osBuild", "20B101");
                    final String osRelease = System.getProperty("dtrait.osRelease", "22.1.0");
                    final int hwNcpu = Integer.getInteger("dtrait.hwNcpu", 6);
                    final long hwMemSize = Long.getLong("dtrait.hwMemSize", 4L * 1024L * 1024L * 1024L);
                    final long hwPhysMem = 0x80000000L;
                    final String bootSessionUuid = deterministicUuidV4(
                        System.getProperty("dtrait.bootSessionSeed",
                            System.getProperty("dtrait.deviceId", workDir.getAbsolutePath())));
                    // 历史系统激活/开机时间不再写死为进程级 final：改由 currentTiming() 按设备读取
                    // （见 registerDeviceTiming / DeviceTiming），syscall hook 每次动态取值。
                    return new DarwinARM64Emulator(executableBundlePath, rootDir, backendFactories, getEnvs(rootDir)) {
                        @Override
                        protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
                            return new ARM64SyscallHandler(svcMemory) {
                                @Override
                                protected String getHwMachine() {
                                    return hwMachine;
                                }

                                @Override
                                protected int getHwNcpu() {
                                    return hwNcpu;
                                }

                                @Override
                                protected String getKernelOsRelease() {
                                    return "22.1.0";
                                }

                                @Override
                                protected String getBuildVersion() {
                                    return "20B101";
                                }

                                @Override
                                protected String getKernelVersion() {
                                    // iPhone13,2 (A14/T8101) iOS 16.1.1 20B101 的真实 uname -v
                                    return "Darwin Kernel Version 22.1.0: Thu Oct 6 19:32:38 PDT 2022; root:xnu-8792.42.7~1/RELEASE_ARM64_T8101";
                                }

                                @Override
                                protected String getKernelHostName() {
                                    return hostname;
                                }

                                @Override
                                protected int statfs64(Emulator<DarwinFileIO> emuRef) {
                                    UnidbgPointer buf = emuRef.getContext().getPointerArg(1);
                                    UnidbgPointer pathPtr = emuRef.getContext().getPointerArg(0);
                                    String sfPath = pathPtr != null ? pathPtr.getString(0) : null;
                                    if (fillStatFsBuf(buf, sfPath)) {
                                        return 0;
                                    }
                                    return super.statfs64(emuRef);
                                }

                                private boolean fillStatFsBuf(UnidbgPointer buf) {
                                    return fillStatFsBuf(buf, "/");
                                }

                                /**
                                 * 填标准 iOS 16 APFS statfs（MetaSec f4 1.2000/1.2001/1.2002、1.116/1.117 来源）。
                                 * f_mntfromname: 系统卷 "com.apple.os.update-<96hex>@/dev/disk1s1"，
                                 * 数据卷 "com.apple.os.update-<96hex>@/dev/disk1s2"。
                                 */
                                private boolean fillStatFsBuf(UnidbgPointer buf, String path) {
                                    try {
                                        if (buf != null) {
                                            boolean dataVol = path != null && !path.isEmpty()
                                                && !"/".equals(path) && !path.startsWith("/System/")
                                                && !path.startsWith("/usr/") && !path.startsWith("/private/preboot");
                                            StatFS statFS = new StatFS(buf);
                                            statFS.f_bsize = 4096;
                                            statFS.f_iosize = 1048576;
                                            statFS.f_blocks = 31218432L; // 121947 MB (matches real iPhone13,2 128GB APFS)
                                            statFS.f_bfree = 1972088L;   // ~7.5 GB free (real 1.117=8077672448 / 4096)
                                            statFS.f_bavail = 1393728L;  // ~5.3 GB avail (real 1.116=5708709888 / 4096)
                                            statFS.f_files = 125000000L;
                                            statFS.f_ffree = 124800000L;
                                            statFS.f_type = 22;
                                            statFS.f_flags = 0x04809000;
                                            statFS.setFsTypeName("apfs");
                                            statFS.setMntOnName("/");
                                            statFS.setMntFromName(apfsMntFromName(dataVol));
                                            statFS.pack();
                                            return true;
                                        }
                                    } catch (Throwable ignored) {
                                    }
                                    return false;
                                }

                                /** "com.apple.os.update-<96hex>@/dev/disk1s1|s2"，96hex 按 deviceId 确定性派生（SHA-384）。 */
                                private String apfsMntFromName(boolean dataVol) {
                                    String dev = "apfs";
                                    try {
                                        DeviceTiming t = currentTiming();
                                        if (t != null && t.deviceId != null && !t.deviceId.isEmpty()) {
                                            dev = t.deviceId;
                                        }
                                    } catch (Throwable ignored) {
                                    }
                                    String hex = sha384HexUpper("com.apple.os.update:" + dev);
                                    return "com.apple.os.update-" + hex + (dataVol ? "@/dev/disk1s2" : "@/dev/disk1s1");
                                }

                                @Override
                                public void hook(Backend backend, int intno, int swi, Object user) {
                                    // DarwinResolver 的 _clock_gettime / _clock_gettime_nsec_np 走 svc（swi != 0x80）。
                                    // unidbg 默认：clk_id 0/8 返回 currentTimeMillis*1e6，4/6 返回 nanoTime-引擎起点，
                                    // 其它直接抛异常 -> SDK 得到 epoch 微秒/18s 这类异常值（f4 10.10 d18/d26/d27）。
                                    // 这里统一：REALTIME(0) 给 epoch，其余单调时钟给 now - bootTimeSec（与 d14 对齐）。
                                    if (intno == 2 && swi != 0x80) {
                                        try {
                                            com.github.unidbg.Svc svc = svcMemory.getSvc(swi);
                                            String svcName = svc != null ? svc.getName() : null;
                                            if (svcName != null && svcName.contains("clock_gettime")) {
                                                EditableArm64RegisterContext c = getContext();
                                                int clkId = c.getIntArg(0);
                                                long nowMs = System.currentTimeMillis();
                                                long nowSec = nowMs / 1000L;
                                                if (svcName.contains("nsec_np")) {
                                                    long ns;
                                                    if (clkId == 0) {
                                                        ns = nowMs * 1000000L;
                                                    } else {
                                                        long upSec = Math.max(0L, nowSec - currentTiming().bootTimeSec);
                                                        ns = upSec * 1000000000L + (nowMs % 1000L) * 1000000L;
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, ns);
                                                    return;
                                                }
                                                UnidbgPointer tp = c.getPointerArg(1);
                                                long sec;
                                                long nsec = (nowMs % 1000L) * 1000000L + (System.nanoTime() % 1000000L);
                                                if (clkId == 0) {
                                                    sec = nowSec;
                                                } else {
                                                    sec = Math.max(0L, nowSec - currentTiming().bootTimeSec);
                                                }
                                                if (tp != null) {
                                                    tp.setLong(0, sec);
                                                    tp.setLong(8, nsec);
                                                }
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                return;
                                            }
                                        } catch (Throwable ignored) {
                                        }
                                    }
                                    if (intno == 2 && swi == 0x80) {
                                        EditableArm64RegisterContext ctx = getContext();
                                        int x16 = (int) ctx.getXLong(16);
                                        int nr = x16;
                                        int argBase = 0;
                                        if (x16 == 0) {
                                            // Indirect syscall ABI (syscall(2)): x16=0, x0=NR, args shifted by one (x1..)
                                            nr = (int) ctx.getXLong(0);
                                            argBase = 1;
                                        }
                                        // SYS_getppid(39): unidbg 默认返回 emulator.getPid()（自身 pid），
                                        // 真机父进程为 launchd(1)，f4 top.8.8 实测为 1。
                                        if (nr == 39) {
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 1L);
                                            long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                            return;
                                        }
                                        // Deny writes outside iOS app sandbox (e.g. fopen("/var/mobile/com.apple.mobileInfo", "ab+")):
                                        // real iOS sandbox returns EPERM/EACCES -> fopen returns NULL; allowing writes triggers MetaSec x-gorgon bit 5 (0x20).
                                        if (nr == 5 || nr == 398 || nr == 463 || nr == 464) {
                                            boolean isAt = (nr == 463 || nr == 464);
                                            UnidbgPointer openPathPtr = ctx.getPointerArg(argBase + (isAt ? 1 : 0));
                                            int oflags = ctx.getIntArg(argBase + (isAt ? 2 : 1));
                                            boolean wantsWrite = (oflags & (1 | 2 | 0x8 | 0x200 | 0x400)) != 0;
                                            if (wantsWrite && openPathPtr != null) {
                                                String openPath = openPathPtr.getString(0);
                                                if (openPath != null && openPath.startsWith("/")
                                                        && !openPath.contains("/Containers/Data/Application/")
                                                        && !openPath.startsWith("/dev/")
                                                        && !openPath.startsWith("/tmp/")
                                                        && !openPath.startsWith("/private/tmp/")) {
                                                    getMemory().setErrno(13); // EACCES
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 13);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv | (1L << 29));
                                                    return;
                                                }
                                            }
                                        }
                                        // Deny W_OK on read-only system paths outside app container so fid=1003.8 == "-1"
                                        if (nr == 33) {
                                            int mode = ctx.getIntArg(argBase + 1);
                                            UnidbgPointer pathPtr = ctx.getPointerArg(argBase);
                                            String path = pathPtr != null ? pathPtr.getString(0) : null;
                                            if (path != null && (mode & 2) != 0 && !path.contains("/Containers/Data/Application/")) {
                                                getMemory().setErrno(13); // EACCES
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 13);
                                                long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv | (1L << 29)); // Set C flag
                                                return;
                                            }
                                            if (argBase == 1) {
                                                // unidbg ARM64SyscallHandler.handleIndirect() has no case 33 (SYS_access).
                                                // Emulate access(path, mode); on error x0=errno + carry set (Darwin ABI).
                                                int rc = -1;
                                                int err = 2; // ENOENT
                                                FileResult<DarwinFileIO> res = null;
                                                try {
                                                    @SuppressWarnings("unchecked")
                                                    Emulator<DarwinFileIO> emuRef = (Emulator<DarwinFileIO>) user;
                                                    if (path != null) {
                                                        res = resolve(emuRef, path, 0);
                                                    }
                                                } catch (Throwable ignored) {
                                                }
                                                if (res != null && res.isSuccess()) {
                                                    rc = 0;
                                                } else if (res != null && res.errno > 0) {
                                                    err = res.errno;
                                                }
                                                if (res != null && res.io != null) {
                                                    try {
                                                        res.io.close();
                                                    } catch (Throwable ignored) {
                                                    }
                                                }
                                                if (rc == 0) {
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                } else {
                                                    getMemory().setErrno(err);
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, err);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv | (1L << 29));
                                                }
                                                return;
                                            }
                                        }
                                        // SYS_statfs64(345) / fstatfs64(346) / getfsstat64(347)：
                                        // MetaSec 采集磁盘信息（f4 1.2000/1.2001/1.2002 与 1.116/1.117）走这三条；
                                        // unidbg 默认只填 f_iosize，f_mntfromname 等留栈垃圾（1.2000="999"）。
                                        // 在 syscall 出口直接覆盖为标准 iOS 16 APFS statfs。
                                        if (nr == 345 || nr == 346 || nr == 347) {
                                            try {
                                                String sfPath = null;
                                                UnidbgPointer sfBuf;
                                                if (nr == 347) {
                                                    sfBuf = ctx.getPointerArg(argBase);
                                                    int buflen = ctx.getIntArg(argBase + 1);
                                                    if (sfBuf == null || buflen < 2000) {
                                                        backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 1L);
                                                        long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                        backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                        return;
                                                    }
                                                } else {
                                                    sfBuf = ctx.getPointerArg(argBase + 1);
                                                    if (nr == 345) {
                                                        UnidbgPointer pp = ctx.getPointerArg(argBase);
                                                        if (pp != null) {
                                                            sfPath = pp.getString(0);
                                                        }
                                                    }
                                                }
                                                if (fillStatFsBuf(sfBuf, sfPath)) {
                                                    long seen = statfsLogCount.incrementAndGet();
                                                    if (seen <= 12L) {
                                                        log.info("[UNIDBG-TRACE][Engine#{}][STATFS] nr={} argBase={} path={} mnt={}",
                                                            engineId, nr, argBase, sfPath,
                                                            apfsMntFromName(sfPath != null && !"/".equals(sfPath)));
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, nr == 347 ? 1L : 0L);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                            } catch (Throwable ignored) {
                                            }
                                        }
                                        // Mach traps missing in unidbg ARM64SyscallHandler:
                                        // -17 = _kernelrpc_mach_port_destroy_trap, -92 = mk_timer_destroy_trap -> KERN_SUCCESS(0)
                                        if (argBase == 0 && (nr == -17 || nr == -92)) {
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0L);
                                            return;
                                        }
                                        // SYS_mach_absolute_time(-3)：unidbg 返回宿主 System.nanoTime()（宿主开机纳秒），
                                        // 使 f4 1.29/1.30（ms）与 1.140/1.141（ns）成为宿主 uptime。
                                        // 改为与 clock_gettime 单调时钟同源：now - bootTimeSec。
                                        if (nr == -3) {
                                            long nowMs = System.currentTimeMillis();
                                            long upSec = Math.max(0L, nowMs / 1000L - currentTiming().bootTimeSec);
                                            long ns = upSec * 1000000000L + (nowMs % 1000L) * 1000000L
                                                + (System.nanoTime() % 1000000L);
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, ns);
                                            return;
                                        }
                                        // SYS_psynch_cvsignal (304): 直接返回 0（不抛 ThreadContextSwitchException，
                                        // 避免主线程初始化阶段被提前切走导致死锁）
                                        if (argBase == 0 && nr == 304) {
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                            long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                            return;
                                        }
                                        // SYS___semwait_signal (334): 后台线程驱动期间将长 sleep/timed-wait 压缩至 5ms
                                        if (argBase == 0 && nr == 334 && suppressAutoreleasePopForBgThreads) {
                                            int timeout = ctx.getIntArg(2);
                                            int relative = ctx.getIntArg(3);
                                            long tvSec = ctx.getLongArg(4);
                                            int tvNsec = ctx.getIntArg(5);
                                            if (timeout == 1 && relative == 1 && (tvSec > 0 || tvNsec > 5_000_000)) {
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X4, 0L);
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X5, 5_000_000L);
                                            }
                                        }
                                        // mach_msg_trap (-31): unidbg 对 mach_vm_region (msgh_id=4816) 仅支持 flavor=9，
                                        // 收到 flavor=10 (VM_REGION_BASIC_INFO) 会抛 UnsupportedOperationException 杀死
                                        // MetaSec /ri/report 采集线程；按 MIG 错误回包返回 KERN_INVALID_ADDRESS(1) 跳过。
                                        if (argBase == 0 && nr == -31) {
                                            UnidbgPointer msg = ctx.getPointerArg(0);
                                            if (msg != null && msg.getInt(0x14) == 4816 && msg.getInt(0x28) != 9) {
                                                msg.setInt(0x04, 36);          // msgh_size = sizeof(mig_reply_error_t)
                                                msg.setInt(0x14, 4816 + 100);  // reply msgh_id
                                                msg.setInt(0x20, 1);           // RetCode = KERN_INVALID_ADDRESS
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0L);
                                                return;
                                            }
                                        }
                                        // SYS_getattrlist(220): unidbg BaseDarwinFileIO.getattrlist 对 ATTR_CMN_CRTIME(0x200)
                                        // 误用未填值的 TimeSpec32(8B) 导致 NSFileCreationDate 恒为 1970-01-01 (d_m1="0.000000")。
                                        // Foundation -[NSFileManager attributesOfItemAtPath:error:] 固定以 common=0x4200
                                        // (ATTR_CMN_CRTIME|ATTR_CMN_FNDRINFO, bufSize=52) 或 0x200(bufSize=20) 查询；
                                        // 按 Darwin ARM64 ABI 写入 [uint32 len][int64 tv_sec][int64 tv_nsec][可选 32B FinderInfo=0]。
                                        if (argBase == 0 && nr == 220) {
                                            UnidbgPointer pathPtr = ctx.getPointerArg(0);
                                            UnidbgPointer attrListPtr = ctx.getPointerArg(1);
                                            UnidbgPointer attrBuf = ctx.getPointerArg(2);
                                            int attrBufSize = ctx.getIntArg(3);
                                            if (pathPtr != null && attrListPtr != null && attrBuf != null) {
                                                short bitmapCount = attrListPtr.getShort(0);
                                                int commonAttr = attrListPtr.getInt(4);
                                                int volAttr = attrListPtr.getInt(8);
                                                int dirAttr = attrListPtr.getInt(12);
                                                int fileAttr = attrListPtr.getInt(16);
                                                int forkAttr = attrListPtr.getInt(20);
                                                int needLen = (commonAttr == 0x4200) ? 52 : (commonAttr == 0x200 ? 20 : -1);
                                                if (bitmapCount == 5 && needLen > 0 && attrBufSize >= needLen
                                                    && volAttr == 0 && dirAttr == 0 && fileAttr == 0 && forkAttr == 0) {
                                                    String path = pathPtr.getString(0);
                                                    FileResult<DarwinFileIO> res = null;
                                                    try {
                                                        @SuppressWarnings("unchecked")
                                                        Emulator<DarwinFileIO> emuRef = (Emulator<DarwinFileIO>) user;
                                                        if (path != null) {
                                                            res = resolve(emuRef, path, 0);
                                                        }
                                                        if (res != null && res.isSuccess() && res.io != null) {
                                                            com.github.unidbg.ios.struct.kernel.Stat64 st =
                                                                new com.github.unidbg.ios.struct.kernel.Stat64(new byte[256]);
                                                            st.unpack();
                                                            if (res.io.fstat(emuRef, st) == 0) {
                                                                long tvSec = st.st_birthtimespec != null && st.st_birthtimespec.tv_sec > 0
                                                                    ? st.st_birthtimespec.tv_sec
                                                                    : (st.st_mtimespec != null ? st.st_mtimespec.tv_sec : 0L);
                                                                long tvNsec = st.st_birthtimespec != null && st.st_birthtimespec.tv_sec > 0
                                                                    ? st.st_birthtimespec.tv_nsec
                                                                    : (st.st_mtimespec != null ? st.st_mtimespec.tv_nsec : 0L);
                                                                long[] histTs = resolveHistoricalSystemTimestamp(path);
                                                                if (histTs != null) {
                                                                    tvSec = histTs[0];
                                                                    tvNsec = histTs[1];
                                                                }
                                                                if (tvSec > 0) {
                                                                    attrBuf.setInt(0, needLen);
                                                                    attrBuf.setLong(4, tvSec);
                                                                    attrBuf.setLong(12, tvNsec);
                                                                    if (needLen == 52) {
                                                                        attrBuf.write(20, new byte[32], 0, 32);
                                                                    }
                                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                                    return;
                                                                }
                                                            }
                                                        }
                                                    } catch (Throwable t) {
                                                        log.warn("[UNIDBG-TRACE][Engine#{}][GETATTRLIST] fallback for path={}: {}",
                                                            engineId, path, t.toString());
                                                    } finally {
                                                        if (res != null && res.io != null) {
                                                            try {
                                                                res.io.close();
                                                            } catch (Throwable ignored) {
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        // SYS_stat64(338): 对齐关键系统目录的历史创建时间（fid=11/3003/3004），避免暴露现造沙盒时间戳
                                        if (argBase == 0 && nr == 338) {
                                            UnidbgPointer stPathPtr = ctx.getPointerArg(0);
                                            UnidbgPointer stBufPtr = ctx.getPointerArg(1);
                                            String stPath = stPathPtr != null ? stPathPtr.getString(0) : null;
                                            long[] histTs = resolveHistoricalSystemTimestamp(stPath);
                                            if (histTs != null && stBufPtr != null) {
                                                super.hook(backend, intno, swi, user);
                                                long retX0 = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                                                long retC = (backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue() >> 29) & 1L;
                                                if (retX0 == 0L && retC == 0L) {
                                                    com.github.unidbg.ios.struct.kernel.Stat64 st =
                                                        new com.github.unidbg.ios.struct.kernel.Stat64(stBufPtr);
                                                    st.unpack();
                                                    if (st.st_atimespec != null) { st.st_atimespec.tv_sec = histTs[0]; st.st_atimespec.tv_nsec = histTs[1]; }
                                                    if (st.st_mtimespec != null) { st.st_mtimespec.tv_sec = histTs[0]; st.st_mtimespec.tv_nsec = histTs[1]; }
                                                    if (st.st_ctimespec != null) { st.st_ctimespec.tv_sec = histTs[0]; st.st_ctimespec.tv_nsec = histTs[1]; }
                                                    if (st.st_birthtimespec != null) { st.st_birthtimespec.tv_sec = histTs[0]; st.st_birthtimespec.tv_nsec = histTs[1]; }
                                                    st.st_ino = apfsInodeForPath(stPath);
                                                    st.pack();
                                                }
                                                return;
                                            }
                                        }
                                        // Override sysctl KERN_BOOTTIME, hw.model, hw.memsize, KERN_HOSTNAME and CTL_NET NET_RT_IFLIST cleanly without HookZz
                                        // 注意：libc 的 sysctlbyname/sysctl 包装有时走 indirect ABI（x16=0, x0=202, 参数从 x1 起），
                                        // 所以必须用 argBase 偏移取参，否则会漏拦截、落到 unidbg 默认的 hw.model=N53AP / hostname=unidbg.local。
                                        // csops(169) / csops_audittoken(170): MetaSec 通过 CS_OPS_ENTITLEMENTS_BLOB(7)
                                        // 取 Code Signature Entitlements（f4 8.14 / 8.70 各 2252B base64 的 XML plist 来源）。
                                        // 两段式：usersize 不够时写 0xfade7171 + 大端总长度并返回 ERANGE(34)，调用方据此扩容重试。
                                        if (nr == 169 || nr == 170) {
                                            int op = ctx.getIntArg(argBase + 1);
                                            UnidbgPointer addr = ctx.getPointerArg(argBase + 2);
                                            int usersize = ctx.getIntArg(argBase + 3);
                                            long csopsHits = csopsOpCounts.computeIfAbsent("op" + op, k -> new AtomicLong()).incrementAndGet();
                                            if (csopsHits <= 3L) {
                                                log.info("[UNIDBG-TRACE][Engine#{}][CSOPS] nr={} op={} addr=0x{} usersize={} count={}",
                                                    engineId, nr, op, addr != null ? Long.toHexString(addr.peer) : "0", usersize, csopsHits);
                                            }
                                            if (op == 0 && addr != null && usersize >= 4) {
                                                // CS_VALID(0x1)|CS_HARD(0x100)|CS_KILL(0x200)|CS_RESTRICT(0x800)
                                                // |CS_ENFORCEMENT(0x1000)|CS_REQUIRE_LV(0x2000)|CS_ENTITLEMENTS_VALIDATED(0x04000000)|CS_SIGNED(0x20000000)
                                                addr.setInt(0, 0x24003b01);
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                return;
                                            }
                                            if (op == 5 && addr != null && usersize >= 20) {
                                                byte[] cdhash = new byte[20];
                                                try {
                                                    byte[] dig = java.security.MessageDigest.getInstance("SHA-256")
                                                        .digest(("com.bot.doubao:" + activeBundleVersion()).getBytes(StandardCharsets.UTF_8));
                                                    System.arraycopy(dig, 0, cdhash, 0, 20);
                                                } catch (Throwable ignored) {
                                                    for (int ci = 0; ci < 20; ci++) cdhash[ci] = (byte) (0x10 + ci);
                                                }
                                                addr.write(0, cdhash, 0, 20);
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                return;
                                            }
                                            if (op == 7) {
                                                byte[] ent = loadEntitlementsBlob();
                                                if (ent != null && addr != null && usersize > 0) {
                                                    int blobLen = 8 + ent.length;
                                                    byte[] hdr = new byte[8];
                                                    hdr[0] = (byte) 0xfa; hdr[1] = (byte) 0xde; hdr[2] = 0x71; hdr[3] = 0x71;
                                                    hdr[4] = (byte) (blobLen >>> 24); hdr[5] = (byte) (blobLen >>> 16);
                                                    hdr[6] = (byte) (blobLen >>> 8); hdr[7] = (byte) blobLen;
                                                    if (usersize < blobLen) {
                                                        int n = Math.min(8, usersize);
                                                        addr.write(0, hdr, 0, n);
                                                        getMemory().setErrno(34); // ERANGE
                                                        backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 34);
                                                        long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                        backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv | (1L << 29));
                                                        return;
                                                    }
                                                    addr.write(0, hdr, 0, 8);
                                                    addr.write(8, ent, 0, ent.length);
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                            }
                                        }
                                        // Indirect syscalls missing in unidbg ARM64SyscallHandler.handleIndirect:
                                        // 24=getuid, 25=geteuid, 43=getegid, 47=getgid -> iOS mobile user 501
                                        if (argBase == 1 && (nr == 24 || nr == 25 || nr == 43 || nr == 47)) {
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 501L);
                                            long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                            return;
                                        }
                                        // Indirect SYS_shared_region_check_np(294): 写入合法映射的 DyldCacheHeader 指针
                                        if (argBase == 1 && nr == 294) {
                                            UnidbgPointer outPtr = ctx.getPointerArg(1);
                                            if (outPtr != null) {
                                                try {
                                                    @SuppressWarnings("unchecked")
                                                    Emulator<DarwinFileIO> srEmu = (Emulator<DarwinFileIO>) user;
                                                    if (indirectSharedRegionPtr == null) {
                                                        indirectSharedRegionPtr = srEmu.getMemory().mmap(srEmu.getPageAlign(), 1);
                                                        com.github.unidbg.ios.struct.kernel.DyldCacheHeader hdr =
                                                            new com.github.unidbg.ios.struct.kernel.DyldCacheHeader(indirectSharedRegionPtr);
                                                        hdr.pack();
                                                    }
                                                    outPtr.setPointer(0, indirectSharedRegionPtr);
                                                } catch (Throwable ignored) {
                                                }
                                            }
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                            long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                            backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                            return;
                                        }
                                        // SYS_bind(104): unidbg ARM64SyscallHandler 未实现 bind，标准 BSD 行为下非特权端口/0 端口返回 0，
                                        // 特权端口 (<1024) 返回 EACCES(13)。
                                        if (nr == 104) {
                                            int bindErr = 0;
                                            try {
                                                UnidbgPointer sa = ctx.getPointerArg(argBase + 1);
                                                int saLen = ctx.getIntArg(argBase + 2);
                                                if (sa != null && saLen >= 4) {
                                                    int family = sa.getByte(1) & 0xFF;
                                                    if (family == 2 || family == 30) { // AF_INET / AF_INET6
                                                        int port = ((sa.getByte(2) & 0xFF) << 8) | (sa.getByte(3) & 0xFF);
                                                        if (isPrivilegedBindPort(port)) {
                                                            bindErr = 13; // EACCES
                                                        }
                                                    }
                                                }
                                            } catch (Throwable ignored) {
                                            }
                                            if (bindErr == 0) {
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                            } else {
                                                getMemory().setErrno(bindErr);
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, bindErr);
                                                long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv | (1L << 29));
                                            }
                                            return;
                                        }
                                        // Indirect SYS_fstat64(339): MetaSec 大量以 syscall(339, fd, &st) 采集文件元信息，
                                        // unidbg handleIndirect 未实现 case 339；复用父类 fstat(emu, fd, stBuf) 并重写 APFS inode。
                                        if (argBase == 1 && nr == 339) {
                                            int fd = ctx.getIntArg(1);
                                            UnidbgPointer stBuf = ctx.getPointerArg(2);
                                            @SuppressWarnings("unchecked")
                                            Emulator<DarwinFileIO> fsEmu = (Emulator<DarwinFileIO>) user;
                                            int rc = -1;
                                            if (stBuf != null) {
                                                try {
                                                    rc = fstat(fsEmu, fd, stBuf);
                                                } catch (Throwable ignored) {
                                                }
                                            }
                                            if (rc == 0) {
                                                try {
                                                    com.github.unidbg.ios.struct.kernel.Stat64 st =
                                                        new com.github.unidbg.ios.struct.kernel.Stat64(stBuf);
                                                    st.unpack();
                                                    long oldIno = st.st_ino;
                                                    st.st_ino = 0x0FFFFFFF00000000L | (oldIno & 0xFFFFL);
                                                    st.pack();
                                                } catch (Throwable ignored) {
                                                }
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                            } else {
                                                int err = 9; // EBADF
                                                getMemory().setErrno(err);
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, err);
                                                long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv | (1L << 29));
                                            }
                                            return;
                                        }
                                        if (nr == 202) {
                                            UnidbgPointer namePtr = ctx.getPointerArg(argBase);
                                            int namelen = ctx.getIntArg(argBase + 1);
                                            UnidbgPointer oldp = ctx.getPointerArg(argBase + 2);
                                            UnidbgPointer oldlenp = ctx.getPointerArg(argBase + 3);
                                            if (namePtr != null && namelen >= 2) {
                                                int mib0 = namePtr.getInt(0);
                                                int mib1 = namePtr.getInt(4);
                                                // [0,3] = sysctl.name2oid（sysctlnametomib / sysctlbyname 底层）：
                                                // newp = 键名字符串，oldp = 输出 mib int 数组。失败即该 sysctlbyname 键不存在。
                                                if (mib0 == 0 && mib1 == 3) {
                                                    try {
                                                        @SuppressWarnings("unchecked")
                                                        Emulator<DarwinFileIO> n2oEmu = (Emulator<DarwinFileIO>) user;
                                                        UnidbgPointer newpPtr = ctx.getPointerArg(argBase + 4);
                                                        long newlen = ctx.getLongArg(argBase + 5);
                                                        String key = newpPtr != null && newlen > 0
                                                            ? tryReadCString(n2oEmu, newpPtr.peer, (int) Math.min(newlen, 96))
                                                            : "?";
                                                        long seen = name2oidKeys.computeIfAbsent(key, k -> new AtomicLong()).incrementAndGet();
                                                        if (seen <= 2L) {
                                                            log.info("[UNIDBG-TRACE][Engine#{}][NAME2OID] key={} newlen={} oldlenCap={} count={}",
                                                                engineId, key, newlen,
                                                                oldlenp != null ? oldlenp.getLong(0) : -1L, seen);
                                                        }
                                                        // 补齐 unidbg 默认 name2oid 表缺失/需覆写的全部 sysctlbyname 键（直接走 syscall，
                                                        // 避免 Inline Hook _sysctlbyname 触发 0x113420538 扫描置位 x-gorgon bit 6 / 0x40）
                                                        int customMib0 = -1;
                                                        int customMib1 = -1;
                                                        if ("hw.machine".equals(key)) { customMib0 = 6; customMib1 = 1; }
                                                        else if ("hw.model".equals(key)) { customMib0 = 6; customMib1 = 2; }
                                                        else if ("hw.ncpu".equals(key)) { customMib0 = 6; customMib1 = 3; }
                                                        else if ("hw.byteorder".equals(key)) { customMib0 = 6; customMib1 = 4; }
                                                        else if ("hw.physmem".equals(key)) { customMib0 = 6; customMib1 = 5; }
                                                        else if ("hw.usermem".equals(key)) { customMib0 = 6; customMib1 = 6; }
                                                        else if ("hw.pagesize".equals(key)) { customMib0 = 6; customMib1 = 7; }
                                                        else if ("hw.l1dcachesize".equals(key)) { customMib0 = 6; customMib1 = 15; }
                                                        else if ("hw.l2cachesize".equals(key)) { customMib0 = 6; customMib1 = 16; }
                                                        else if ("hw.memsize".equals(key)) { customMib0 = 6; customMib1 = 24; }
                                                        else if ("hw.activecpu".equals(key)) { customMib0 = 6; customMib1 = 25; }
                                                        else if ("hw.physicalcpu".equals(key)) { customMib0 = 6; customMib1 = 101; }
                                                        else if ("hw.physicalcpu_max".equals(key)) { customMib0 = 6; customMib1 = 102; }
                                                        else if ("hw.logicalcpu".equals(key)) { customMib0 = 6; customMib1 = 103; }
                                                        else if ("hw.logicalcpu_max".equals(key)) { customMib0 = 6; customMib1 = 104; }
                                                        else if ("hw.cputype".equals(key)) { customMib0 = 6; customMib1 = 105; }
                                                        else if ("hw.cpusubtype".equals(key)) { customMib0 = 6; customMib1 = 106; }
                                                        else if ("hw.tbfrequency".equals(key)) { customMib0 = 6; customMib1 = 32768; }
                                                        else if ("hw.availcpu".equals(key)) { customMib0 = 6; customMib1 = 9003; }
                                                        else if ("kern.osrelease".equals(key)) { customMib0 = 1; customMib1 = 2; }
                                                        else if ("kern.hostname".equals(key)) { customMib0 = 1; customMib1 = 10; }
                                                        else if ("kern.osversion".equals(key)) { customMib0 = 1; customMib1 = 65; }
                                                        else if ("kern.osproductversion".equals(key)) { customMib0 = 1; customMib1 = 9001; }
                                                        else if ("kern.bootsessionuuid".equals(key)) { customMib0 = 1; customMib1 = 9002; }
                                                        else if ("unidbg.debug".equals(key)) { customMib0 = 1; customMib1 = 9004; }
                                                        else if ("security.mac.sandbox.sentinel".equals(key)) {
                                                            // 标准 iOS 上该键不存在；按 Darwin ABI 置 ENOENT(2)+carry，
                                                            // 防止 sysctlnametomib 返回脏值后调用方继续拿 mib=[0,0,0,0] 调 sysctl。
                                                            getMemory().setErrno(2); // ENOENT
                                                            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 2);
                                                            long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                            backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv | (1L << 29));
                                                            return;
                                                        }
                                                        if (customMib0 >= 0 && oldp != null && oldlenp != null
                                                                && oldlenp.getLong(0) >= 8) {
                                                            oldp.setInt(0, customMib0);
                                                            oldp.setInt(4, customMib1);
                                                            oldlenp.setLong(0, 8L);
                                                            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                            long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                            backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                            return;
                                                        }
                                                    } catch (Throwable ignored) {
                                                    }
                                                }
                                                // CTL_KERN(1) string keys: ostype(1), osrelease(2), version(4), hostname(10), osversion(65), osproductversion(9001), bootsessionuuid(9002)
                                                if (mib0 == 1 && (mib1 == 1 || mib1 == 2 || mib1 == 4 || mib1 == 10 || mib1 == 65 || mib1 == 9001 || mib1 == 9002)) {
                                                    String kernStr;
                                                    if (mib1 == 1) kernStr = "Darwin";
                                                    else if (mib1 == 2) kernStr = osRelease;
                                                    else if (mib1 == 4) kernStr = "Darwin Kernel Version 22.1.0: Thu Oct 6 19:32:38 PDT 2022; root:xnu-8792.42.7~1/RELEASE_ARM64_T8101";
                                                    else if (mib1 == 10) kernStr = hostname;
                                                    else if (mib1 == 65) kernStr = osBuild;
                                                    else if (mib1 == 9001) kernStr = osVersion;
                                                    else kernStr = bootSessionUuid;
                                                    byte[] bytes = (kernStr + "\0").getBytes(StandardCharsets.UTF_8);
                                                    if (oldlenp != null) {
                                                        long cap = oldlenp.getLong(0);
                                                        if (oldp != null && cap > 0) {
                                                            int n = (int) Math.min(cap, bytes.length);
                                                            oldp.write(0, bytes, 0, n);
                                                        }
                                                        oldlenp.setLong(0, bytes.length);
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                                // CTL_KERN(1), KERN_PROC(14), KERN_PROC_PID(1), pid -> standard 648B ARM64 kinfo_proc
                                                if (mib0 == 1 && mib1 == 14 && namelen >= 4 && namePtr.getInt(8) == 1) {
                                                    int reqPid = namePtr.getInt(12);
                                                    long procStartSec = Math.max(1_600_000_000L, (System.currentTimeMillis() / 1000L) - 5L);
                                                    byte[] kinfo = buildDarwinArm64KinfoProc(reqPid, procStartSec, 123456, "Grace");
                                                    if (oldlenp != null) {
                                                        long cap = oldlenp.getLong(0);
                                                        if (oldp != null && cap > 0) {
                                                            int n = (int) Math.min(cap, kinfo.length);
                                                            oldp.write(0, kinfo, 0, n);
                                                        }
                                                        oldlenp.setLong(0, kinfo.length);
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                                // CTL_KERN(1), KERN_USRSTACK64(59) -> 必须返回当前模拟器真实栈顶（getStackBase()），
                                                // 否则 libsystem_pthread 初始化主线程栈边界错位会触发 Badger invalid scene id 失败。
                                                if (mib0 == 1 && mib1 == 59) {
                                                    long realStackBase = resolveUsrStack64(getMemory().getStackBase());
                                                    if (oldlenp != null) {
                                                        long cap = oldlenp.getLong(0);
                                                        if (oldp != null && cap >= 8) {
                                                            oldp.setLong(0, realStackBase);
                                                        }
                                                        oldlenp.setLong(0, 8L);
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                                // unidbg.debug -> 0
                                                if (mib0 == 1 && mib1 == 9004) {
                                                    if (oldlenp != null) {
                                                        long cap = oldlenp.getLong(0);
                                                        if (oldp != null && cap >= 4) {
                                                            oldp.setInt(0, 0);
                                                        }
                                                        oldlenp.setLong(0, 4L);
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                                // CTL_KERN(1), KERN_BOOTTIME(21) -> realistic historical boot time (fid=12)，按设备上下文取值
                                                if (mib0 == 1 && mib1 == 21) {
                                                    DeviceTiming timing = currentTiming();
                                                    if (oldlenp != null) {
                                                        long cap = oldlenp.getLong(0);
                                                        if (oldp != null && cap >= 16) {
                                                            oldp.setLong(0, timing.bootTimeSec);
                                                            oldp.setLong(8, timing.bootUsec);
                                                        }
                                                        oldlenp.setLong(0, 16L);
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                                // CTL_HW(6) int/int64 keys: ncpu(3), byteorder(4), physmem(5), usermem(6),
                                                // pagesize(7), l1dcachesize(15), l2cachesize(16), memsize(24), activecpu(25),
                                                // physicalcpu(101), physicalcpu_max(102), logicalcpu(103), logicalcpu_max(104),
                                                // cputype(105), cpusubtype(106), tbfrequency(32768), availcpu(9003)
                                                if (mib0 == 6 && (mib1 == 3 || mib1 == 4 || mib1 == 5 || mib1 == 6
                                                        || mib1 == 7 || mib1 == 15 || mib1 == 16 || mib1 == 24
                                                        || mib1 == 25 || mib1 == 101 || mib1 == 102 || mib1 == 103
                                                        || mib1 == 104 || mib1 == 105 || mib1 == 106
                                                        || mib1 == 32768 || mib1 == 9003)) {
                                                    long val;
                                                    boolean prefer64 = (mib1 == 5 || mib1 == 6 || mib1 == 7
                                                        || mib1 == 15 || mib1 == 16 || mib1 == 24 || mib1 == 32768);
                                                    if (mib1 == 3 || mib1 == 25 || mib1 == 101 || mib1 == 102
                                                            || mib1 == 103 || mib1 == 104 || mib1 == 9003) val = hwNcpu;
                                                    else if (mib1 == 105) val = 16777228L;
                                                    else if (mib1 == 106) val = 2L;
                                                    else if (mib1 == 7) val = 16384L;
                                                    else if (mib1 == 4) val = 1234L;
                                                    else if (mib1 == 5) val = hwPhysMem;
                                                    else if (mib1 == 6) val = hwMemSize * 3L / 4L;
                                                    else if (mib1 == 15) val = 131072L;
                                                    else if (mib1 == 16) val = 4194304L;
                                                    else if (mib1 == 24) val = hwMemSize;
                                                    else val = 24000000L; // 32768: hw.tbfrequency = 24MHz
                                                    if (oldlenp != null) {
                                                        long cap = oldlenp.getLong(0);
                                                        if (oldp == null) {
                                                            oldlenp.setLong(0, prefer64 ? 8L : 4L);
                                                        } else if (prefer64 && cap >= 8) {
                                                            oldp.setLong(0, val);
                                                            oldlenp.setLong(0, 8L);
                                                        } else if (!prefer64 && cap >= 4) {
                                                            if (cap >= 8) {
                                                                oldp.setLong(0, val);
                                                                oldlenp.setLong(0, 8L);
                                                            } else {
                                                                oldp.setInt(0, (int) val);
                                                                oldlenp.setLong(0, 4L);
                                                            }
                                                        } else if (cap >= 4) {
                                                            oldp.setInt(0, (int) val);
                                                            oldlenp.setLong(0, 4L);
                                                        } else {
                                                            oldlenp.setLong(0, prefer64 ? 8L : 4L);
                                                        }
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                                // CTL_HW(6), HW_MACHINE(1) -> iPhone13,2; HW_MODEL(2) -> D53gAP
                                                if (mib0 == 6 && (mib1 == 1 || mib1 == 2)) {
                                                    byte[] bytes = ((mib1 == 1 ? hwMachine : hwModel) + "\0").getBytes(StandardCharsets.UTF_8);
                                                    if (oldlenp != null) {
                                                        long cap = oldlenp.getLong(0);
                                                        if (oldp != null && cap > 0) {
                                                            int n = (int) Math.min(cap, bytes.length);
                                                            oldp.write(0, bytes, 0, n);
                                                        }
                                                        oldlenp.setLong(0, bytes.length);
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                                // CTL_NET(4), PF_ROUTE(17), ..., NET_RT_IFLIST(3) -> 合成 lo0/en0/pdp_ip0 接口列表
                                                // （避免 unidbg 直接桥接宿主网卡 bridge100 造成溢出；同时补齐 MetaSec f4 网络特征）
                                                if (mib0 == 4 && mib1 == 17 && namelen >= 5 && namePtr.getInt(16) == 3) {
                                                    iflistHitCount.incrementAndGet();
                                                    long total;
                                                    try {
                                                        @SuppressWarnings("unchecked")
                                                        Emulator<DarwinFileIO> ifEmu = (Emulator<DarwinFileIO>) user;
                                                        total = writeSyntheticIfList(ifEmu, oldp, oldlenp);
                                                    } catch (Throwable t) {
                                                        log.warn("[UNIDBG-TRACE][Engine#{}][IFLIST] synthetic list failed: {}",
                                                            engineId, t.toString());
                                                        if (oldlenp != null) {
                                                            oldlenp.setLong(0, 0L);
                                                        }
                                                        total = 0L;
                                                    }
                                                    if (total < 0) {
                                                        // Darwin sysctl 规范：缓冲区不足返回 ENOMEM(12) 并置 carry 标志位
                                                        // （writeSyntheticIfList 已把所需长度写回 *oldlenp）
                                                        backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 12);
                                                        long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                        backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv | (1L << 29));
                                                        return;
                                                    }
                                                    if (oldlenp != null) {
                                                        oldlenp.setLong(0, total);
                                                    }
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                                                    long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                                    backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, nzcv & ~(1L << 29));
                                                    return;
                                                }
                                                // 诊断：记录未由本引擎处理的 sysctl 键（交给 unidbg 默认实现，结果可能失败）
                                                recordSysctlUnhandled(namePtr, namelen);
                                            }
                                        }
                                        // 交给 unidbg 默认实现后检查 sysctl 失败返回（记录返回失败的键）
                                        super.hook(backend, intno, swi, user);
                                        if (nr == 202) {
                                            long ret = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                                            if (ret != 0L) {
                                                try {
                                                    UnidbgPointer failNamePtr = ctx.getPointerArg(argBase);
                                                    int failNamelen = ctx.getIntArg(argBase + 1);
                                                    recordSysctlFailure(failNamePtr, failNamelen, ret);
                                                } catch (Throwable ignored) {
                                                }
                                            }
                                        }
                                        // 诊断：capture 窗口内所有 carry 置位（失败）的 syscall Top 统计
                                        try {
                                            long nzcv = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue();
                                            if (((nzcv >> 29) & 1L) == 1L) {
                                                long retVal = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                                                String pathHint = "";
                                                try {
                                                    UnidbgPointer p = ctx.getPointerArg(argBase);
                                                    if (p != null) {
                                                        byte[] raw = backend.mem_read(p.peer, 256);
                                                        int end = 0;
                                                        while (end < raw.length && raw[end] != 0
                                                            && raw[end] >= 0x20 && raw[end] < 0x7f) {
                                                            end++;
                                                        }
                                                        if (end >= 3) {
                                                            pathHint = new String(raw, 0, end,
                                                                StandardCharsets.ISO_8859_1);
                                                        }
                                                    }
                                                } catch (Throwable ignored) {
                                                }
                                                recordSyscallFailure(nr, retVal, pathHint);
                                            }
                                        } catch (Throwable ignored) {
                                        }
                                        // 10.11 s0..s11：unidbg SimpleFileIO.fstat 硬编码 st_ino=7，
                                        // stat(338)/fstat(339)/lstat(340) 成功后按路径重写为稳定 APFS inode。
                                        if (nr == 338 || nr == 339 || nr == 340) {
                                            try {
                                                long retVal = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                                                long carry = (backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).longValue() >> 29) & 1L;
                                                if (retVal == 0L && carry == 0L) {
                                                    UnidbgPointer stBuf = ctx.getPointerArg(argBase + 1);
                                                    String stPath = null;
                                                    if (nr != 339) {
                                                        UnidbgPointer p = ctx.getPointerArg(argBase);
                                                        if (p != null) stPath = p.getString(0);
                                                    }
                                                    if (stBuf != null) {
                                                        com.github.unidbg.ios.struct.kernel.Stat64 st =
                                                            new com.github.unidbg.ios.struct.kernel.Stat64(stBuf);
                                                        st.unpack();
                                                        long oldIno = st.st_ino;
                                                        long newIno = stPath != null
                                                            ? apfsInodeForPath(stPath)
                                                            : (0x0FFFFFFF00000000L | (oldIno & 0xFFFFL));
                                                        st.st_ino = newIno;
                                                        st.pack();
                                                        if (statInoLogCount.incrementAndGet() <= 24L) {
                                                            log.info("[UNIDBG-TRACE][Engine#{}][STAT-INO] nr={} path={} ino {} -> {}",
                                                                engineId, nr, stPath, oldIno, newIno);
                                                        }
                                                    }
                                                }
                                            } catch (Throwable ignored) {
                                            }
                                        }
                                        return;
                                    }
                                    super.hook(backend, intno, swi, user);
                                }
                            };
                        }
                    };
                }
            };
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
                    installNotSetReadHook(emu);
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
            loadedBundleId = loadedIpa.getBundleIdentifier();
            loadedBundleVersion = loadedIpa.getBundleVersion();
            binaryProfile = GraceBinaryProfile.forBundleVersion(loadedBundleVersion);
            resolvedBadgerSecTsV2Slot = binaryProfile.badgerSecTsV2SlotAddr;
            resolvedBadgerSecTsSlot = binaryProfile.badgerSecTsSlotAddr;
            try {
                machOIndex = MachOChainedFixupsIndex.loadForIpa(ipaFile, loadedBundleVersion);
            } catch (Throwable idxEx) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MACH-O-INDEX] parse failed: {}", engineId, idxEx.toString());
            }
            log.info("[UNIDBG-TRACE][Engine#{}][PROFILE] bundleId={} bundleVersion={} profile={} fixupSymbols={}",
                engineId, loadedBundleId, loadedBundleVersion, binaryProfile.appVersion,
                machOIndex != null ? machOIndex.getIndexedSymbolCount() : -1);

            seedMsAppContainerFiles();
            seedCarrierBundlesDirs();
            seedBadgerContainerDirs();
            seedSystemBaselineFiles();
            seedLoadedModulePaths(emulator);
            installSystemVersionPlistResolver(emulator);
            scrubSyntheticEnvironVars(emulator);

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
            installMsF4DumpHook(emulator);
            installNotSetReadHook(emulator);
            installSysctlNameTraceHook(emulator);
            installSysctlByNameRouter(emulator);
            installRandomHooks(emulator);
            // NOTE: a _SecItemCopyMatching keychain-registration shim used to live here. It was
            // removed: it would inject captured real-device keychain material (device_id / AES key /
            // safeguard plist) to forge device-registered signatures, and unidbg 0.9.9 returns nil
            // from ObjC.newData()/newString() at load stage anyway. Do not re-add one.

            ObjC objc = ObjC.getInstance(emulator);
            installObjcTelemetryShims(emulator, objc);
            installUnresolvedImportStubs(emulator);
            patchCNCopyCurrentNetworkInfoToNull(emulator);
            installSecurityCompatShims(emulator);
            installTicketGuardSecurityShims(emulator, objc);
            installConstantFoundationShims(emulator, objc);
            installBtdCategoryShims(emulator, objc);
            installUIKitScreenShims(emulator, objc);
            installDyldImageFilter(emulator);
            installBadgerProfileShims(emulator, objc);
            if (msHttpCaptureMode) {
                installMsHttpCaptureHook(emulator);
            }
            installDispatchTraceHooks(emulator);
            installDispatchAfterPumpHook(emulator);
            installCxxThrowTraceHook(emulator);
            installKeychainTraceHook(emulator, objc);
            installFilePathTraceHook(emulator);
            installObjcMessageTraceHook(emulator, objc);
            probeKeyObjcClasses(objc);
            installDtraitCollectorDiagHooks(emulator, objc);

            long costMs = System.currentTimeMillis() - t0;
            lastLoadTimeMs = costMs;
            int loadedModuleCount = emulator.getMemory().getLoadedModules().size();
            // Grace 主二进制持久化稀疏缓存 + IOResolver 双路径映射（MetaSec 取 Code Signature Entitlements）
            installGraceBinaryResolver(emulator);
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

    /**
     * 主二进制 __got 里有些导入符号在当前加载集里根本不存在（例如 _bd_log_write_OC 由字节内部库提供，
     * IPA 内没有任何 framework 导出它）。unidbg 解析失败时会把 chained-fixup 的 bind 槽留成 0，
     * 一旦被调用就 br 到 0 → UC_ERR_FETCH_UNMAPPED(PC=0) → NSException / 线程挂死。
     * 这里在加载完成后把这些已知的未绑定槽改写成“返回 0”的空实现。
     */
    /**
     * 从模拟器的 environ 数组里移除 unidbg 自带的 6 个环境变量（MallocCorruptionAbort / OBJC_*），
     * 保留 CFFIXED_USER_HOME 等正常系统变量。MetaSec f4 8.47 枚举 environ 时会原样带出这 6 项，
     * 是明显的模拟器穿帮特征。放在 IPA 加载完成（runtime 已初始化）之后再处理，不影响 ObjC 初始化期需求。
     */
    private void scrubSyntheticEnvironVars(Emulator<DarwinFileIO> emu) {
        try {
            Module dyld = emu.getMemory().findModule("libdyld.dylib");
            Symbol envSym = dyld != null ? dyld.findSymbolByName("_environ", false) : null;
            if (envSym == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][ENV-SCRUB] _environ symbol not found", engineId);
                return;
            }
            UnidbgPointer envSlot = UnidbgPointer.pointer(emu, envSym.getAddress());
            if (envSlot == null) {
                return;
            }
            long arrAddr = envSlot.getLong(0);
            if (arrAddr == 0L) {
                return;
            }
            java.util.List<Long> kept = new java.util.ArrayList<>();
            int removed = 0;
            for (int i = 0; i < 256; i++) {
                long entry = UnidbgPointer.pointer(emu, arrAddr + i * 8L).getLong(0);
                if (entry == 0L) {
                    break;
                }
                UnidbgPointer s = UnidbgPointer.pointer(emu, entry);
                String kv = s != null ? s.getString(0) : "";
                boolean drop = kv.startsWith("OBJC_") || kv.startsWith("MallocCorruptionAbort=");
                if (drop) {
                    removed++;
                } else {
                    kept.add(entry);
                }
            }
            if (removed == 0) {
                return;
            }
            // 依序重写 environ 数组并 NULL 结尾
            for (int i = 0; i < kept.size(); i++) {
                UnidbgPointer.pointer(emu, arrAddr + i * 8L).setLong(0, kept.get(i));
            }
            UnidbgPointer.pointer(emu, arrAddr + kept.size() * 8L).setLong(0, 0L);
            log.info("[UNIDBG-TRACE][Engine#{}][ENV-SCRUB] removed {} synthetic env vars (kept {})",
                engineId, removed, kept.size());
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][ENV-SCRUB] failed: {}", engineId, t.toString());
        }
    }

    /**
     * CNCopyCurrentNetworkInfo 返回 @{SSID: @"SSID", BSSID: @"00:00:00:00:00:01"}（unidbg 内置
     * SystemConfiguration stub），MetaSec f4 12.1.1.38/39 会照抄。让它返回 NULL，与"无 Wi-Fi 信息"真机一致。
     */
    private void patchCNCopyCurrentNetworkInfoToNull(Emulator<DarwinFileIO> emu) {
        try {
            Module sc = emu.getMemory().findModule("SystemConfiguration");
            Symbol sym = sc != null ? sc.findSymbolByName("_CNCopyCurrentNetworkInfo", false) : null;
            if (sym == null) {
                log.info("[UNIDBG-TRACE][Engine#{}][NET-SHIM] _CNCopyCurrentNetworkInfo not found", engineId);
                return;
            }
            UnidbgPointer fn = UnidbgPointer.pointer(emu, sym.getAddress());
            if (fn != null) {
                fn.setInt(0, 0xd2800000); // mov x0, #0
                fn.setInt(4, 0xd65f03c0); // ret
                log.info("[UNIDBG-TRACE][Engine#{}][NET-SHIM] _CNCopyCurrentNetworkInfo -> NULL patched at 0x{}",
                    engineId, Long.toHexString(sym.getAddress()));
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][NET-SHIM] patch failed: {}", engineId, t.toString());
        }
    }

    private void installUnresolvedImportStubs(Emulator<DarwinFileIO> emu) {
        // 所有槽位均由 MachOChainedFixupsIndex 按符号名动态定位（兼容 16.0.0 与 16.3.0）
        long bdLogSlot = resolveFixupZeroSlot("_bd_log_write_OC", 0x11dd1f6f8L);
        if (bdLogSlot != 0L) {
            patchBdLogWriteOcSlot(emu, bdLogSlot);
        }
        // Security.framework 的 SecKey* 在 unidbg 的 iOS 7.1 stub 里没有导出；
        // _SecKeyCreateWithData / _SecKeyEncrypt / _SecKeyGetBlockSize
        // 由 installSecurityCompatShims 统一安装完整 RSA 兼容桩，此处不再重复注册浪费 SvcMemory。
        long decSlot = resolveFixupZeroSlot("_SecKeyDecrypt", 0x11dd27508L);
        if (decSlot != 0L) {
            patchSecKeySlot(emu, decSlot, "_SecKeyDecrypt");
        }
        long rngSlot = resolveFixupZeroSlot("_SecRandomCopyBytes", 0x11dd27568L);
        if (rngSlot != 0L) {
            patchSecKeySlot(emu, rngSlot, "_SecRandomCopyBytes");
        }
        // iOS 7.1 libSystem（unidbg 内置）不导出 _fstatat / _faccessat / _unlinkat，
        // 未绑定时直接 br 0 崩溃并锁死 __cxa_guard_acquire。用 ARM64 尾调用桩转给真实 _stat / _lstat。
        installPosixAtShims(emu);
    }

    private void installPosixAtShims(Emulator<DarwinFileIO> emu) {
        try {
            Module libsys = emu.getMemory().findModule("libsystem_kernel.dylib");
            if (libsys == null) {
                libsys = emu.getMemory().findModule("libSystem.B.dylib");
            }
            if (libsys == null) {
                return;
            }
            Symbol statSym = libsys.findSymbolByName("_stat");
            Symbol lstatSym = libsys.findSymbolByName("_lstat");
            if (statSym == null) {
                statSym = libsys.findSymbolByName("_stat$INODE64");
            }
            if (lstatSym == null) {
                lstatSym = libsys.findSymbolByName("_lstat$INODE64");
            }
            if (statSym != null) {
                long statAddr = statSym.getAddress();
                long lstatAddr = lstatSym != null ? lstatSym.getAddress() : statAddr;
                UnidbgPointer tramp = emu.getSvcMemory().allocate(48, "posix_fstatat_tramp");
                tramp.setInt(0x00, 0xaa0103e0); // mov x0, x1
                tramp.setInt(0x04, 0xaa0203e1); // mov x1, x2
                tramp.setInt(0x08, 0x37280063); // tbnz w3, #5, +12 (AT_SYMLINK_NOFOLLOW)
                tramp.setInt(0x0c, 0x580000b0); // ldr x16, [pc, #0x14] -> 0x20
                tramp.setInt(0x10, 0xd61f0200); // br x16
                tramp.setInt(0x14, 0x580000b0); // ldr x16, [pc, #0x14] -> 0x28
                tramp.setInt(0x18, 0xd61f0200); // br x16
                tramp.setInt(0x1c, 0xd503201f); // nop
                tramp.setLong(0x20, statAddr);
                tramp.setLong(0x28, lstatAddr);
                int patched = 0;
                for (long slotAddr : resolveFixupAllZeroSlots("_fstatat", 0x11dd28680L, 0x120b3b580L)) {
                    UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddr);
                    if (slot != null && slot.getLong(0) == 0L) {
                        slot.setLong(0, tramp.peer);
                        patched++;
                    }
                }
                if (patched > 0) {
                    log.info("[UNIDBG-TRACE][Engine#{}][SYM-STUB] patched _fstatat slots={} -> 0x{} (stat=0x{}, lstat=0x{})",
                        engineId, patched, Long.toHexString(tramp.peer),
                        Long.toHexString(statAddr), Long.toHexString(lstatAddr));
                    installStubHitProbe(emu, tramp.peer, "_fstatat");
                }
            }
            Symbol accessSym = libsys.findSymbolByName("_access");
            if (accessSym != null) {
                long faccessatSlot = resolveFixupZeroSlot("_faccessat", 0x11dd28508L);
                UnidbgPointer slot = faccessatSlot != 0L ? UnidbgPointer.pointer(emu, faccessatSlot) : null;
                if (slot != null && slot.getLong(0) == 0L) {
                    UnidbgPointer tramp = emu.getSvcMemory().allocate(24, "posix_faccessat_tramp");
                    tramp.setInt(0x00, 0xaa0103e0); // mov x0, x1
                    tramp.setInt(0x04, 0xaa0203e1); // mov x1, x2
                    tramp.setInt(0x08, 0x58000050); // ldr x16, [pc, #8] -> 0x10
                    tramp.setInt(0x0c, 0xd61f0200); // br x16
                    tramp.setLong(0x10, accessSym.getAddress());
                    slot.setLong(0, tramp.peer);
                    installStubHitProbe(emu, tramp.peer, "_faccessat");
                }
            }
            Symbol unlinkSym = libsys.findSymbolByName("_unlink");
            if (unlinkSym != null) {
                long unlinkatSlot = resolveFixupZeroSlot("_unlinkat", 0x11dd292d8L);
                UnidbgPointer slot = unlinkatSlot != 0L ? UnidbgPointer.pointer(emu, unlinkatSlot) : null;
                if (slot != null && slot.getLong(0) == 0L) {
                    UnidbgPointer tramp = emu.getSvcMemory().allocate(24, "posix_unlinkat_tramp");
                    tramp.setInt(0x00, 0xaa0103e0); // mov x0, x1
                    tramp.setInt(0x04, 0xd503201f); // nop
                    tramp.setInt(0x08, 0x58000050); // ldr x16, [pc, #8] -> 0x10
                    tramp.setInt(0x0c, 0xd61f0200); // br x16
                    tramp.setLong(0x10, unlinkSym.getAddress());
                    slot.setLong(0, tramp.peer);
                    installStubHitProbe(emu, tramp.peer, "_unlinkat");
                }
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SYM-STUB] installPosixAtShims failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * Apple Security.framework ABI: {@code int SecRandomCopyBytes(SecRandomRef rnd, size_t count, void *bytes)}
     * 即 x0=rnd, x1=count, x2=bytes。
     */
    static long fillSecRandomCopyBytes(long rnd, long count, long bytesPtr,
                                       SecureRandom rng,
                                       java.util.function.BiConsumer<Long, byte[]> writer) {
        if (count == 0L) {
            return 0L;
        }
        if (count < 0L || count > 65536L || bytesPtr == 0L || writer == null) {
            return -1L;
        }
        byte[] random = new byte[(int) count];
        (rng != null ? rng : new SecureRandom()).nextBytes(random);
        writer.accept(bytesPtr, random);
        return 0L;
    }

    /**
     * 给 Security 的未绑定导入槽装桩：
     * SecKeyGetBlockSize 返回 RSA-2048 的 256（dtrait 信封里固定 256B 密文块），
     * SecRandomCopyBytes 按 Apple ABI (x0=rnd, x1=count, x2=bytes) 用 SecureRandom 真填充缓冲区，
     * 其余只记录调用并返回 0，便于在日志里看出原生链路实际用到哪些 SecKey API。
     */
    private void patchSecKeySlot(Emulator<DarwinFileIO> emu, long slotAddress, String symbolName) {
        try {
            UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddress);
            if (slot == null || slot.getLong(0) != 0L) {
                return;
            }
            long peer = emu.getSvcMemory().registerSvc(new Arm64Svc("seckey_stub") {
                @Override
                public long handle(Emulator<?> e) {
                    com.github.unidbg.arm.context.EditableArm64RegisterContext ctx = e.getContext();
                    long a0 = ctx.getLongArg(0);
                    long a1 = ctx.getLongArg(1);
                    long a2 = ctx.getLongArg(2);
                    long a3 = ctx.getLongArg(3);
                    recordStubCall(e, symbolName, ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L,
                        "seckey_stub");
                    log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] {} called arg0=0x{} arg1=0x{} arg2=0x{} arg3=0x{}",
                        engineId, symbolName, Long.toHexString(a0), Long.toHexString(a1),
                        Long.toHexString(a2), Long.toHexString(a3));
                    if ("_SecKeyGetBlockSize".equals(symbolName)) {
                        return 256L;
                    }
                    if ("_SecRandomCopyBytes".equals(symbolName)) {
                        try {
                            return fillSecRandomCopyBytes(a0, a1, a2, secureRandom, (ptr, random) -> {
                                UnidbgPointer buf = UnidbgPointer.pointer(emu, ptr);
                                if (buf == null) {
                                    throw new IllegalStateException("unmapped bytes pointer 0x" + Long.toHexString(ptr));
                                }
                                buf.write(0, random, 0, random.length);
                            });
                        } catch (Throwable t) {
                            log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] SecRandomCopyBytes fill failed: {}",
                                engineId, t.getMessage());
                        }
                        return -1L;
                    }
                    return 0L;
                }
            }).peer;
            slot.setLong(0, peer);
            log.info("[UNIDBG-TRACE][Engine#{}][SYM-STUB] patched unbound slot 0x{} -> 0x{} ({})",
                engineId, Long.toHexString(slotAddress), Long.toHexString(peer), symbolName);
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SYM-STUB] failed to patch {} at 0x{}: {}",
                engineId, symbolName, Long.toHexString(slotAddress), e.getMessage());
        }
    }

    private void patchBdLogWriteOcSlot(Emulator<DarwinFileIO> emu, long slotAddress) {
        try {
            UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddress);
            if (slot == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][SYM-STUB] slot 0x{} not mapped for _bd_log_write_OC",
                    engineId, Long.toHexString(slotAddress));
                return;
            }
            long current = slot.getLong(0);
            if (current != 0L) {
                return;
            }
            long peer = emu.getSvcMemory().registerSvc(new Arm64Svc("bd_log_write_OC_stub") {
                @Override
                public long handle(Emulator<?> e) {
                    EditableArm64RegisterContext ctx = e.getContext();
                    recordStubCall(e, "_bd_log_write_OC",
                        ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L, "bd_log_stub");
                    if (Boolean.getBoolean("dtrait.traceDispatch")) {
                        String file = tryReadAsciiString(emu, ctx.getLongArg(0), 128);
                        String func = tryReadAsciiString(emu, ctx.getLongArg(1), 128);
                        long level = ctx.getLongArg(3);
                        long line = ctx.getLongArg(4);
                        long msgPtr = ctx.getLongArg(5);
                        String msg = tryReadCFStringUtf8(emu, msgPtr);
                        log.info("[UNIDBG-TRACE][Engine#{}][BD-LOG] {}:{} {} lv={} msg={}",
                            engineId, file, line, func, level, msg);
                    }
                    return 0L;
                }
            }).peer;
            slot.setLong(0, peer);
            log.info("[UNIDBG-TRACE][Engine#{}][SYM-STUB] patched unbound goto slot 0x{} -> 0x{} (_bd_log_write_OC)",
                engineId, Long.toHexString(slotAddress), Long.toHexString(peer));
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SYM-STUB] failed to patch _bd_log_write_OC at 0x{}: {}",
                engineId, Long.toHexString(slotAddress), e.getMessage());
        }
    }

    /**
     * iOS 7.1 版 Security.framework（unidbg 自带）不导出 SecKeyGetBlockSize / SecKeyEncrypt，
     * App 的 __got 槽在加载后仍为 0，调用即 br x0 跳到 0 崩溃（实测 Grace+0x4d2c44）。
     * 这里把这两个槽改写成 SVC 桩：GetBlockSize 返回模长，Encrypt 用寄存器里的
     * (padding, 明文指针, 明文长度, 密文缓冲, &长度) 做 RSA PKCS#1 v1.5，密钥取注册下发的 dtrait 公钥。
     * 只补系统 API，不替换 SDK 自身的加密流程。
     */
    private void installSecurityCompatShims(Emulator<DarwinFileIO> emu) {
        // SecKeyCreateWithData 在 iOS 7.1 版实现里解析不了这套公钥数据，返回 nil，
        // 调用方随后带着 nil key 走异常分支。这里直接返回一个真实的 CFData 对象当 key 句柄：
        // 后续 SecKeyGetBlockSize / SecKeyEncrypt 都由本层接管，句柄内容不会被读取。
        long createKeySlot = resolveFixupZeroSlot("_SecKeyCreateWithData", 0x11dd27500L);
        if (createKeySlot != 0L) {
            patchSecuritySlot(emu, "SecKeyCreateWithData", createKeySlot, new Arm64Svc("SecKeyCreateWithData_stub") {
                @Override
                public long handle(Emulator<?> e) {
                    long data = e.getContext().getLongArg(0);
                    long handle = resolveSecurityKeyHandle(
                        securityPublicKeyDerByDataPtr,
                        securityPublicKeyDerByHandle,
                        data,
                        securityKeyHandlePeer,
                        securityKeyHandlePeer2,
                        securityPublicKeyDer
                    );
                    recordStubCall(e, "SecKeyCreateWithData",
                        e.getContext().getLRPointer() != null ? e.getContext().getLRPointer().peer : 0L, "compat_stub");
                    if (securityCreateKeyCalls.incrementAndGet() <= 5) {
                        byte[] bound = securityPublicKeyDerByHandle.get(handle);
                        log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] SecKeyCreateWithData(data=0x{}) -> key=0x{} (derLen={})",
                            engineId, Long.toHexString(data), Long.toHexString(handle),
                            bound != null ? bound.length : -1);
                    }
                    return handle;
                }
            });
        }
        long blockSizeSlot = resolveFixupZeroSlot("_SecKeyGetBlockSize", 0x11dd27518L);
        if (blockSizeSlot != 0L) {
            patchSecuritySlot(emu, "SecKeyGetBlockSize", blockSizeSlot, new Arm64Svc("SecKeyGetBlockSize_stub") {
                @Override
                public long handle(Emulator<?> e) {
                    long key = e.getContext().getLongArg(0);
                    recordStubCall(e, "SecKeyGetBlockSize",
                        e.getContext().getLRPointer() != null ? e.getContext().getLRPointer().peer : 0L, "compat_stub");
                    if (securityGetBlockSizeCalls.incrementAndGet() <= 3) {
                        log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] SecKeyGetBlockSize(key=0x{}) -> 256",
                            engineId, Long.toHexString(key));
                    }
                    return 256L;
                }
            });
        }
        long encryptSlot = resolveFixupZeroSlot("_SecKeyEncrypt", 0x11dd27510L);
        if (encryptSlot != 0L) {
            patchSecuritySlot(emu, "SecKeyEncrypt", encryptSlot, new Arm64Svc("SecKeyEncrypt_stub") {
            @Override
            public long handle(Emulator<?> e) {
                EditableArm64RegisterContext ctx = e.getContext();
                recordStubCall(e, "SecKeyEncrypt",
                    ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L, "compat_stub");
                long key = ctx.getLongArg(0);
                long padding = ctx.getLongArg(1);
                long inPtr = ctx.getLongArg(2);
                long inLen = ctx.getLongArg(3);
                long outPtr = ctx.getLongArg(4);
                long outLenPtr = ctx.getLongArg(5);
                long call = securityEncryptCalls.incrementAndGet();
                try {
                    UnidbgPointer in = UnidbgPointer.pointer(emu, inPtr);
                    UnidbgPointer out = UnidbgPointer.pointer(emu, outPtr);
                    if (in == null || out == null || inLen <= 0 || inLen > 512) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] SecKeyEncrypt bad args key=0x{} in=0x{} len={}",
                            engineId, Long.toHexString(key), Long.toHexString(inPtr), inLen);
                        return -1L;
                    }
                    byte[] plain = in.getByteArray(0, (int) inLen);
                    byte[] keyDer = resolveSecurityPublicKeyDer(securityPublicKeyDerByHandle, key, securityPublicKeyDer);
                    byte[] cipher = rsaPkcs1Encrypt(keyDer, plain);
                    if (cipher == null) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] SecKeyEncrypt rsa failed (key=0x{} pubkeyLen={})",
                            engineId, Long.toHexString(key), keyDer != null ? keyDer.length : -1);
                        return -1L;
                    }
                    out.write(0, cipher, 0, cipher.length);
                    if (outLenPtr != 0L) {
                        UnidbgPointer outLen = UnidbgPointer.pointer(emu, outLenPtr);
                        if (outLen != null) {
                            outLen.setInt(0, cipher.length);
                        }
                    }
                    if (call <= 20 && Boolean.getBoolean("dtrait.traceEncrypt")) {
                        StringBuilder hex = new StringBuilder();
                        for (int i = 0; i < plain.length && i < 64; i++) {
                            hex.append(String.format("%02x", plain[i] & 0xFF));
                        }
                        long lr = ctx.getLR();
                        Module lrMod = emu.getMemory().findModuleByAddress(lr);
                        String lrDesc = lrMod != null
                            ? String.format("%s+0x%x", lrMod.name, lr - lrMod.base)
                            : String.format("0x%x(unmapped)", lr);
                        StringBuilder fpChain = new StringBuilder();
                        try {
                            long fp = ctx.getFp();
                            for (int f = 0; f < 8 && fp != 0L; f++) {
                                UnidbgPointer fpPtr = UnidbgPointer.pointer(emu, fp);
                                if (fpPtr == null) {
                                    break;
                                }
                                long savedLr = fpPtr.getLong(8);
                                Module m = emu.getMemory().findModuleByAddress(savedLr);
                                fpChain.append(String.format(" [%d]%s+0x%x",
                                    f, m != null ? m.name : "?", m != null ? (savedLr - m.base) : savedLr));
                                fp = fpPtr.getLong(0);
                            }
                        } catch (Throwable ignored) {
                        }
                        log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] SecKeyEncrypt ok call#{} key=0x{} padding={} inLen={} plain={} -> {}B LR=0x{} [{}] FPC={}",
                            engineId, call, Long.toHexString(key), padding, inLen, hex, cipher.length,
                            Long.toHexString(lr), lrDesc, fpChain);
                    }
                    return 0L;
                } catch (Throwable ex) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] SecKeyEncrypt failed: {}", engineId, ex.getMessage());
                    return -1L;
                }
            }
        });
        }
        log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] Security compat installed (pubKey={})", engineId,
            securityPublicKeyDer != null ? (securityPublicKeyDer.length + "B DER") : "absent");
    }

    private void patchSecuritySlot(Emulator<DarwinFileIO> emu, String name, long slotAddress, Arm64Svc svc) {
        try {
            UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddress);
            if (slot == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] slot 0x{} not mapped for {}",
                    engineId, Long.toHexString(slotAddress), name);
                return;
            }
            long peer = emu.getSvcMemory().registerSvc(svc).peer;
            slot.setLong(0, peer);
            log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] patched {} slot 0x{} -> 0x{}",
                engineId, name, Long.toHexString(slotAddress), Long.toHexString(peer));
        } catch (Throwable ex) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] failed to patch {}: {}", engineId, name, ex.getMessage());
        }
    }

    /**
     * TicketGuard（bd-ticket-guard-* 头）依赖的 Security.framework 常量与函数补齐。
     *
     * unidbg 自带 iOS 7.1 Security 框架不导出这些符号，主二进制 __DATA_CONST 里的 chained-fixup
     * bind 槽加载后保持 0。静态反汇编已定位：
     *   - {@code -[BDSecTeeMeta deleteKeypair:]} @ 0x112CF8F64，在 0x112cf8ffc 执行
     *     {@code ldr x10,[x10]}，x10 来自槽 0x11dd27628 (_kSecAttrApplicationTag)，为 0 时即 NULL 解引用崩溃。
     *   - 该函数随后用 _kSecClass/_kSecClassKey/_kSecAttrKeyType/_kSecAttrKeyTypeEC 构造
     *     SecItemDelete 查询字典，调用 _SecItemDelete。
     *
     * 这里把这些 _kSec* 槽位绑定成真实的 __NSCFConstantString 对象，把缺失的 SecKey/SecItem
     * 函数槽绑成空桩（SecItemDelete 返回 0 表示删除成功，其余 no-op 返回 0），消除 NULL 解引用。
     * 只补系统 API，不写入 keychain 内容。
     */
    private void installTicketGuardSecurityShims(Emulator<DarwinFileIO> emu, ObjC objc) {
        // _kSec* 与 Notification 常量槽：由 MachOChainedFixupsIndex 按符号名动态定位（兼容 16.0.0 与 16.3.0）。
        String[] kSecSymbols = new String[]{
            "_kSecAttrAccessControl",
            "_kSecAttrAccessibleAfterFirstUnlock",
            "_kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
            "_kSecAttrApplicationTag",
            "_kSecAttrIsPermanent",
            "_kSecAttrKeyClass",
            "_kSecAttrKeyClassPrivate",
            "_kSecAttrKeyClassPublic",
            "_kSecAttrKeySizeInBits",
            "_kSecAttrKeyType",
            "_kSecAttrKeyTypeEC",
            "_kSecAttrKeyTypeECSECPrimeRandom",
            "_kSecAttrKeyTypeRSA",
            "_kSecAttrTokenID",
            "_kSecAttrTokenIDSecureEnclave",
            "_kSecClass",
            "_kSecClassGenericPassword",
            "_kSecClassIdentity",
            "_kSecClassInternetPassword",
            "_kSecClassKey",
            "_kSecKeyAlgorithmECDHKeyExchangeStandard",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA1",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA224",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA256",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA384",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA512",
            "_kSecKeyAlgorithmECIESEncryptionCofactorX963SHA256AESGCM",
            "_kSecPrivateKeyAttrs",
            "_kTTNetServerConfigChangeNotification",
            "_UIApplicationDidBecomeActiveNotification",
            "_UIApplicationDidFinishLaunchingNotification",
            "_UIApplicationWillEnterForegroundNotification",
        };
        int kSecPatched = 0;
        for (String sym : kSecSymbols) {
            for (long slotAddr : resolveFixupAllZeroSlots(sym)) {
                patchKSecConstantSlot(emu, objc, slotAddr, sym);
                kSecPatched++;
            }
        }

        // Pre-allocate P-256 ECDSA key/pub/sig & SecAccessControl ObjC objects outside Arm64Svc.handle
        // so background BsdThread calls never re-enter Unicorn emulation.
        Module cfMod = emu.getMemory().findModule("CoreFoundation");
        Symbol cfRetain = cfMod != null ? cfMod.findSymbolByName("_CFRetain", false) : null;
        NSData acObj = objc.newData(new byte[]{65, 67, 0, 1});
        final long acPeer = acObj != null ? UnidbgPointer.nativeValue(acObj.getPointer()) : 0L;
        NSString privKeyObj = objc.newString("SecPrivKeyP256");
        NSString pubKeyObj = objc.newString("SecPubKeyP256");
        final long fakePrivKeyPeer = privKeyObj != null ? UnidbgPointer.nativeValue(privKeyObj.getPointer()) : 0L;
        final long fakePubKeyPeer = pubKeyObj != null ? UnidbgPointer.nativeValue(pubKeyObj.getPointer()) : 0L;
        long pubKeyDataPeerTmp = 0L;
        long sigDataPeerTmp = 0L;
        try {
            java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("EC");
            kpg.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
            java.security.KeyPair kp = kpg.generateKeyPair();
            java.security.interfaces.ECPublicKey ecPub = (java.security.interfaces.ECPublicKey) kp.getPublic();
            byte[] xRaw = ecPub.getW().getAffineX().toByteArray();
            byte[] yRaw = ecPub.getW().getAffineY().toByteArray();
            byte[] unc = new byte[65];
            unc[0] = 4;
            System.arraycopy(xRaw, Math.max(0, xRaw.length - 32), unc, 1 + Math.max(0, 32 - xRaw.length), Math.min(32, xRaw.length));
            System.arraycopy(yRaw, Math.max(0, yRaw.length - 32), unc, 33 + Math.max(0, 32 - yRaw.length), Math.min(32, yRaw.length));
            NSData pubData = objc.newData(unc);
            pubKeyDataPeerTmp = pubData != null ? UnidbgPointer.nativeValue(pubData.getPointer()) : 0L;

            java.security.Signature ecdsa = java.security.Signature.getInstance("SHA256withECDSA");
            ecdsa.initSign(kp.getPrivate());
            ecdsa.update("badger-p256-init".getBytes(StandardCharsets.UTF_8));
            byte[] derSig = ecdsa.sign();
            NSData sigData = objc.newData(derSig);
            sigDataPeerTmp = sigData != null ? UnidbgPointer.nativeValue(sigData.getPointer()) : 0L;
            if (cfRetain != null) {
                for (long p : new long[]{acPeer, fakePrivKeyPeer, fakePubKeyPeer, pubKeyDataPeerTmp, sigDataPeerTmp}) {
                    if (p != 0L) {
                        for (int r = 0; r < 16; r++) {
                            cfRetain.call(emu, p);
                        }
                    }
                }
            }
        } catch (Throwable ex) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] P-256 prealloc failed: {}", engineId, ex.getMessage());
        }
        final long pubKeyDataPeer = pubKeyDataPeerTmp;
        final long sigDataPeer = sigDataPeerTmp;

        // Patch Security GOT slots for SecItem* (overrides unidbg iOS 7.1 SecItemDelete+0xb4 null deref)
        Module sec = emu.getMemory().findModule("Security");
        if (sec != null) {
            for (final String symName : new String[]{"_SecItemDelete", "_SecItemAdd", "_SecItemUpdate", "_SecItemCopyMatching"}) {
                Symbol s = sec.findSymbolByName(symName);
                if (s == null) continue;
                long targetAddr = s.getAddress();
                long stubPeer = emu.getSvcMemory().registerSvc(new Arm64Svc("badger_" + symName) {
                    @Override
                    public long handle(Emulator<?> e) {
                        long qPtr = e.getContext().getLongArg(0);
                        long rPtr = e.getContext().getLongArg(1);
                        String sig = keychainQuerySignature(e, qPtr);
                        recordStubCall(e, symName,
                            e.getContext().getLRPointer() != null ? e.getContext().getLRPointer().peer : 0L,
                            "secitem_stub sig=" + sig);
                        // x0 字典内容（前 2 次打印，便于定位 Keychain 缺口根因）
                        try {
                            long seen = secitemDumpCalls.computeIfAbsent(symName, k -> new AtomicLong()).incrementAndGet();
                            if (seen <= 2L) {
                                String ascii = extractAscii(e.getBackend().mem_read(qPtr, 512), 300);
                                log.info("[UNIDBG-TRACE][Engine#{}][SECITEM] {} query=0x{} resultPtr=0x{} ascii={}",
                                    engineId, symName, Long.toHexString(qPtr), Long.toHexString(rPtr), ascii);
                                for (long p1 : readPointers(e, qPtr, 512)) {
                                    String s1 = extractAscii(e.getBackend().mem_read(p1, 256), 160);
                                    if (!s1.isEmpty()) {
                                        log.info("[UNIDBG-TRACE][Engine#{}][SECITEM-PTR] {} -> 0x{} ascii={}",
                                            engineId, symName, Long.toHexString(p1), s1);
                                    }
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                        // 内存 Keychain 诊断记录：仅在 Java 侧深拷贝 NSData 字节（禁止缓存原生堆裸指针，
                        // 防止 Arm64Svc 无法 CFRetain 导致调用方 CFRelease 时 UAF / 堆损坏）。
                        if ("_SecItemDelete".equals(symName)) {
                            if (sig != null && !sig.isEmpty() && !"?".equals(sig)) {
                                memKeychainStore.remove(sig);
                            }
                            return 0L;
                        }
                        if ("_SecItemAdd".equals(symName) || "_SecItemUpdate".equals(symName)) {
                            java.util.List<long[]> cands = readPointersRaw(e, qPtr, 64);
                            for (long[] pArr : cands) {
                                try {
                                    long p = pArr[0];
                                    byte[] hdr = e.getBackend().mem_read(p, 32);
                                    long len = readLittleEndian(hdr, 16);
                                    long dataPtr = readLittleEndian(hdr, 24);
                                    if (len > 0 && len < 4096 && dataPtr > 0x100000000L && dataPtr < 0x200000000L) {
                                        byte[] copy = e.getBackend().mem_read(dataPtr, (int) len);
                                        memKeychainStore.put(sig, copy);
                                        log.info("[UNIDBG-TRACE][Engine#{}][SECITEM] stored copy sig={} len={}",
                                            engineId, sig, copy.length);
                                        break;
                                    }
                                } catch (Throwable ignored) {
                                }
                            }
                            return 0L;
                        }
                        if ("_SecItemCopyMatching".equals(symName)) {
                            if (rPtr != 0L) {
                                try {
                                    UnidbgPointer rp = UnidbgPointer.pointer(emu, rPtr);
                                    if (rp != null) {
                                        rp.setLong(0, 0L);
                                    }
                                } catch (Throwable ignored) {
                                }
                            }
                            return -25300L; // errSecItemNotFound
                        }
                        return 0L;
                    }
                }).peer;
                for (long slotAddr : resolveFixupAllZeroSlots(symName)) {
                    UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddr);
                    if (slot != null && (slot.getLong(0) == targetAddr || slot.getLong(0) == 0L)) {
                        slot.setLong(0, stubPeer);
                    }
                }
            }
        }

        overwriteGotSlots(emu, "_SecAccessControlCreateWithFlags", new Arm64Svc("badger_sec_ac") {
            @Override public long handle(Emulator<?> e) { return acPeer; }
        });
        overwriteGotSlots(emu, "_SecItemDelete", new Arm64Svc("badger_sec_item_delete") {
            @Override public long handle(Emulator<?> e) { return 0L; }
        });
        overwriteGotSlots(emu, "_SecKeyCreateRandomKey", new Arm64Svc("badger_sec_random_key") {
            @Override public long handle(Emulator<?> e) { return fakePrivKeyPeer; }
        });
        overwriteGotSlots(emu, "_SecKeyCopyPublicKey", new Arm64Svc("badger_sec_copy_pub") {
            @Override public long handle(Emulator<?> e) { return fakePubKeyPeer; }
        });
        overwriteGotSlots(emu, "_SecKeyCopyExternalRepresentation", new Arm64Svc("badger_sec_copy_ext") {
            @Override public long handle(Emulator<?> e) { return pubKeyDataPeer; }
        });
        overwriteGotSlots(emu, "_SecKeyCreateSignature", new Arm64Svc("badger_sec_sign") {
            @Override public long handle(Emulator<?> e) { return sigDataPeer; }
        });
        for (long slotAddr : resolveFixupAllZeroSlots("_SecKeyCopyKeyExchangeResult", 0x11dd274d0L)) {
            patchTicketGuardSecuritySlot(emu, slotAddr, "_SecKeyCopyKeyExchangeResult");
        }
        for (long slotAddr : resolveFixupAllZeroSlots("_SecKeyVerifySignature", 0x11dd27540L)) {
            patchTicketGuardSecuritySlot(emu, slotAddr, "_SecKeyVerifySignature");
        }

        // Patch Badger fid=1005 chained-fixup addend slots (+0x102a330 & +0x23453c) for
        // SecKeyCreateRandomKey & SecKeyCopyPublicKey dynamically from MachOChainedFixupsIndex.
        if (sec != null && machOIndex != null) {
            Symbol cleanSym1 = sec.findSymbolByName("_SecKeyGetTypeID", false);
            Symbol cleanSym2 = sec.findSymbolByName("_SecCertificateGetTypeID", false);
            long cleanAddr1 = cleanSym1 != null ? cleanSym1.getAddress() : sec.base + 0x1000L;
            long cleanAddr2 = cleanSym2 != null ? cleanSym2.getAddress() : cleanAddr1;
            long slide = graceSlide();
            int addendPatched = 0;
            for (MachOChainedFixupsIndex.BindSlot bs : machOIndex.getNonZeroAddendSlots("_SecKeyCreateRandomKey")) {
                UnidbgPointer p = UnidbgPointer.pointer(emu, bs.vmAddr + slide);
                if (p != null) {
                    p.setLong(0, cleanAddr1 + bs.addend);
                    addendPatched++;
                }
            }
            for (MachOChainedFixupsIndex.BindSlot bs : machOIndex.getNonZeroAddendSlots("_SecKeyCopyPublicKey")) {
                UnidbgPointer p = UnidbgPointer.pointer(emu, bs.vmAddr + slide);
                if (p != null) {
                    p.setLong(0, cleanAddr2 + bs.addend);
                    addendPatched++;
                }
            }
            log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] patched {} fid=1005 SecKey addend slots -> 0x{} / 0x{}",
                engineId, addendPatched, Long.toHexString(cleanAddr1), Long.toHexString(cleanAddr2));
        }

        log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] TicketGuard + Badger P-256 Security shims installed (kSec={})",
            engineId, kSecPatched);
    }

    private void overwriteGotSlots(Emulator<DarwinFileIO> emu, String symbolName, Arm64Svc svc) {
        java.util.List<Long> slots = resolveFixupAllZeroSlots(symbolName);
        if (slots.isEmpty()) {
            return;
        }
        long peer = emu.getSvcMemory().registerSvc(svc).peer;
        for (long slotAddress : slots) {
            try {
                UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddress);
                if (slot != null) {
                    slot.setLong(0, peer);
                    log.debug("[UNIDBG-TRACE][Engine#{}][SEC-STUB] overwrote GOT 0x{} ({}) -> 0x{}",
                        engineId, Long.toHexString(slotAddress), symbolName, Long.toHexString(peer));
                }
            } catch (Throwable ex) {
                log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] overwrite GOT 0x{} ({}) failed: {}",
                    engineId, Long.toHexString(slotAddress), symbolName, ex.getMessage());
            }
        }
    }

    /** 把 _kSec* / Notification 空槽绑定成指针指向真实 CFString 常量的全局变量（`NSString * const` 二级解引用语义）。 */
    private void patchKSecConstantSlot(Emulator<DarwinFileIO> emu, ObjC objc, long slotAddress, String symbolName) {
        try {
            UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddress);
            if (slot == null || slot.getLong(0) != 0L) {
                return;
            }
            String name = symbolName != null ? symbolName : "kSec";
            NSString cfStr = objc.newString(name);
            if (cfStr == null) {
                return;
            }
            long strPeer = UnidbgPointer.nativeValue(cfStr.getPointer());
            if (strPeer == 0L) {
                return;
            }
            com.github.unidbg.memory.MemoryBlock cell = emu.getMemory().malloc(8, true);
            UnidbgPointer cellPtr = cell.getPointer();
            cellPtr.setLong(0, strPeer);
            long cellPeer = UnidbgPointer.nativeValue(cellPtr);
            permanentNativeBlocks.add(cell);
            slot.setLong(0, cellPeer);
            log.debug("[UNIDBG-TRACE][Engine#{}][SEC-STUB] bound const slot 0x{} -> &0x{} -> 0x{} ({})",
                engineId, Long.toHexString(slotAddress), Long.toHexString(cellPeer), Long.toHexString(strPeer), name);
        } catch (Throwable ex) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] failed to bind kSec slot 0x{}: {}",
                engineId, Long.toHexString(slotAddress), ex.getMessage());
        }
    }

    private void patchTicketGuardSecuritySlot(Emulator<DarwinFileIO> emu, long slotAddress, String symbolName) {
        try {
            UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddress);
            if (slot == null || slot.getLong(0) != 0L) {
                return;
            }
            final String name = symbolName;
            long peer = emu.getSvcMemory().registerSvc(new Arm64Svc("ticketguard_security_stub") {
                @Override
                public long handle(Emulator<?> e) {
                    if (securityDeleteCalls.incrementAndGet() <= 3) {
                        log.info("[UNIDBG-TRACE][Engine#{}][SEC-STUB] TicketGuard Security {} called (no-op)",
                            engineId, name == null ? "?" : name);
                    }
                    // SecItemDelete 与其它缺失函数统一返回 0：errSecSuccess / 空结果。
                    return 0L;
                }
            }).peer;
            slot.setLong(0, peer);
            log.debug("[UNIDBG-TRACE][Engine#{}][SEC-STUB] patched TicketGuard Security slot 0x{} -> 0x{} ({})",
                engineId, Long.toHexString(slotAddress), Long.toHexString(peer), name);
        } catch (Throwable ex) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SEC-STUB] failed to patch TicketGuard Security slot 0x{}: {}",
                engineId, Long.toHexString(slotAddress), ex.getMessage());
        }
    }

    /**
     * 修复主二进制 __DATA_CONST 里的 NSConstant* 常量容器在 unidbg iOS 7.1 下 isa=0 的问题。
     *
     * 背景：16.0.0 主二进制里有数千个 NSConstantArray/NSConstantDictionary/NSConstantIntegerNumber/
     * NSConstantDoubleNumber/NSConstantFloatNumber 静态对象，它们的 isa 字段是 chained-fixup 的
     * bind（ordinal 指向 _OBJC_CLASS_$_NSConstant*），但 unidbg 的 CoreFoundation/Foundation
     * （iOS 7.1）根本不导出这些类。bind 失败 → isa 槽保持 0 → 任何对这些对象发消息都会在
     * msgSend 解引用 isa 时读 0 → mem_read 崩溃 / unrecognized selector。
     *
     * 这些常量对象大多是只读的：数组只有 count + 元素指针、字典只有 count + keys/objects 指针、
     * 数字只有 typeEncoding + 值。因此不 fake 任何业务数据，只把它们的 isa 槽补成等价的可信类：
     *   - NSConstantArray   -> Foundation NSArray
     *   - NSConstantDictionary -> Foundation NSDictionary
     *   - NSConstantIntegerNumber / Double / Float -> Foundation NSNumber
     * 三个基类在 unidbg Foundation 里已实现 objectAtIndex:/objectForKey:/xxxValue 核心原语，
     * 布局也与常量对象兼容（数组 +0x08=count、+0x10=items；字典 +0x10=count、+0x18=keys、+0x20=objs）。
     *
     * 常量对象是只读的，所以不会把可变容器类（NSMutableArray/NSMutableDictionary）挂上去，
     * 避免原生代码对常量对象发可变方法时写入只读内存。
     */
    private void installConstantFoundationShims(Emulator<DarwinFileIO> emu, ObjC objc) {
        // __DATA_CONST 各常量 section 的精确边界（chained-fixup rebase 目标 = image_base + vmoffset）。
        // 步长已按 tg_agent 静态分析固定：int/double/float/array/dict 对象按固定 24/16/16/24/40 字节排布。
        // 原生运行时已正确注册 NSConstantArray / NSConstantIntegerNumber；不要把它们覆盖为抽象基类。
        // 只有 NSDictionary 常量类缺失，后续由专用 concrete class 提供 count/objectForKey:。
        ObjcClass constDict = ensureConstantDictionaryClass(emu, objc);
        long dictIsa = constDict == null ? 0L : UnidbgPointer.nativeValue(constDict.getPointer());
        if (dictIsa != 0L) {
            MachOChainedFixupsIndex.SectionRange dictSec =
                machOIndex != null ? machOIndex.getSection("__DATA_CONST", "__objc_dictobj") : null;
            long slide = graceSlide();
            long dictStart = dictSec != null ? (dictSec.vmAddr + slide)
                : (activeBinaryProfile() == GraceBinaryProfile.V16_0_0 ? 0x11dc632b8L + slide : 0L);
            long dictEnd = dictSec != null ? (dictSec.endVmAddr() + slide)
                : (activeBinaryProfile() == GraceBinaryProfile.V16_0_0 ? 0x11dcb3060L + slide : 0L);
            if (dictStart != 0L && dictEnd > dictStart) {
                patchConstantIsaRangeToClass(emu, dictStart, dictEnd, 40, dictIsa, "NSConstantDictionary");
            }
        }

        // 按 chained-fixups 精确符号补齐 ___NSArray0__struct / ___NSDictionary0__struct / ___kCFBooleanTrue / ___kCFBooleanFalse，
        // 避免 iOS 7.1 CoreFoundation 缺失现代静态常量符号导致 NSConstantDictionary 出现 nil 值抛 NSInvalidArgumentException。
        patchFoundationConstantObjectSlots(emu, objc);

        log.info("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] NSConstantDictionary class installed at 0x{}",
            engineId, Long.toHexString(dictIsa));
    }

    private void patchFoundationConstantObjectSlots(Emulator<DarwinFileIO> emu, ObjC objc) {
        if (machOIndex == null) {
            return;
        }
        try {
            Module cfMod = emu.getMemory().findModule("CoreFoundation");
            Symbol cfRetain = cfMod != null ? cfMod.findSymbolByName("_CFRetain", false) : null;
            ObjcClass nsArrayCls = objc.lookUpClass("NSArray");
            ObjcClass nsDictCls = objc.lookUpClass("NSDictionary");
            ObjcClass nsNumCls = objc.lookUpClass("NSNumber");

            ObjcObject emptyArr = nsArrayCls != null ? nsArrayCls.callObjc("array") : null;
            ObjcObject emptyDict = nsDictCls != null ? nsDictCls.callObjc("dictionary") : null;
            ObjcObject boolTrue = nsNumCls != null ? nsNumCls.callObjc("numberWithBool:", 1L) : null;
            ObjcObject boolFalse = nsNumCls != null ? nsNumCls.callObjc("numberWithBool:", 0L) : null;

            long emptyArrPeer = emptyArr != null ? UnidbgPointer.nativeValue(emptyArr.getPointer()) : 0L;
            long emptyDictPeer = emptyDict != null ? UnidbgPointer.nativeValue(emptyDict.getPointer()) : 0L;
            long boolTruePeer = boolTrue != null ? UnidbgPointer.nativeValue(boolTrue.getPointer()) : 0L;
            long boolFalsePeer = boolFalse != null ? UnidbgPointer.nativeValue(boolFalse.getPointer()) : 0L;
            if (cfRetain != null) {
                for (long p : new long[]{emptyArrPeer, emptyDictPeer, boolTruePeer, boolFalsePeer}) {
                    if (p != 0L) {
                        for (int i = 0; i < 16; i++) {
                            cfRetain.call(emu, p);
                        }
                    }
                }
            }
            int arrCnt = patchZeroSlotsWithPeer(emu, "___NSArray0__struct", emptyArrPeer);
            int dictCnt = patchZeroSlotsWithPeer(emu, "___NSDictionary0__struct", emptyDictPeer);
            int trueCnt = patchZeroSlotsWithPeer(emu, "___kCFBooleanTrue", boolTruePeer);
            int falseCnt = patchZeroSlotsWithPeer(emu, "___kCFBooleanFalse", boolFalsePeer);
            if (arrCnt + dictCnt + trueCnt + falseCnt > 0) {
                log.info("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] patched constant singleton slots: NSArray0={} NSDict0={} CFBoolTrue={} CFBoolFalse={}",
                    engineId, arrCnt, dictCnt, trueCnt, falseCnt);
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] patchFoundationConstantObjectSlots failed: {}",
                engineId, t.getMessage());
        }
    }

    private int patchZeroSlotsWithPeer(Emulator<DarwinFileIO> emu, String symbolName, long peer) {
        if (peer == 0L) {
            return 0;
        }
        int patched = 0;
        for (long slotAddr : resolveFixupAllZeroSlots(symbolName)) {
            UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddr);
            if (slot != null && slot.getLong(0) == 0L) {
                slot.setLong(0, peer);
                patched++;
            }
        }
        return patched;
    }

    /**
     * 动态注册 concrete NSConstantDictionary 类：保留静态对象原有 +0x08=1、+0x10=count、
     * +0x18=keys、+0x20=objects 布局，不重写只读常量区，只提供字典读取原语和不可变生命周期方法。
     */
    private ObjcClass ensureConstantDictionaryClass(Emulator<DarwinFileIO> emu, ObjC objc) {
        ObjcClass existing = objc.lookUpClass("NSConstantDictionary");
        if (existing != null && objc.respondsToSelector(existing, "objectForKey:")) {
            installConstantDictionaryEnumeratorClass(emu, objc);
            installConstantDictionaryEnumeratorMethods(emu, objc, existing);
            return existing;
        }
        Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
        if (libobjc == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] libobjc not loaded", engineId);
            return null;
        }
        Symbol allocate = libobjc.findSymbolByName("_objc_allocateClassPair", true);
        Symbol register = libobjc.findSymbolByName("_objc_registerClassPair", true);
        Symbol addMethod = libobjc.findSymbolByName("_class_addMethod", true);
        if (allocate == null || register == null || addMethod == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] ObjC class registration APIs unavailable", engineId);
            return null;
        }
        try {
            installConstantDictionaryEnumeratorClass(emu, objc);
            ObjcClass dictBase = objc.lookUpClass("NSDictionary");
            if (dictBase == null) return null;
            com.github.unidbg.memory.MemoryBlock nameBlock = emu.getMemory().malloc(32, true);
            nameBlock.getPointer().setString(0, "NSConstantDictionary");
            Number allocated = allocate.call(emu, dictBase.getPointer(), nameBlock.getPointer(), 0);
            long clsPtr = allocated == null ? 0L : allocated.longValue();
            if (clsPtr == 0L) return objc.lookUpClass("NSConstantDictionary");
            ObjcClass cls = ObjcClass.create(emu, UnidbgPointer.pointer(emu, clsPtr));
            int methods = addConstantDictionaryMethods(emu, objc, addMethod, cls);
            register.call(emu, clsPtr);
            ObjcClass registered = objc.lookUpClass("NSConstantDictionary");
            ObjcClass dictClass = registered != null ? registered : cls;
            installConstantDictionaryEnumeratorClass(emu, objc);
            installConstantDictionaryEnumeratorMethods(emu, objc, dictClass);
            log.info("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] registered NSConstantDictionary=0x{} methods={}",
                engineId, Long.toHexString(clsPtr), methods);
            return dictClass;
        } catch (Throwable ex) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] failed to register NSConstantDictionary: {}",
                engineId, ex.toString());
            return null;
        }
    }

    private int addConstantDictionaryMethods(Emulator<DarwinFileIO> emu, ObjC objc, Symbol addMethod, ObjcClass cls) {
        int count = 0;
        com.github.unidbg.memory.MemoryBlock types = emu.getMemory().malloc(32, true);
        types.getPointer().setString(0, "Q16@0:8");
        count += addMethod.call(emu, cls.getPointer(), objc.registerName("count"),
            constantDictionaryCountImp(emu), types.getPointer()).intValue();
        com.github.unidbg.memory.MemoryBlock objectTypes = emu.getMemory().malloc(32, true);
        objectTypes.getPointer().setString(0, "@24@0:8@");
        count += addMethod.call(emu, cls.getPointer(), objc.registerName("objectForKey:"),
            constantDictionaryObjectForKeyImp(emu, objc), objectTypes.getPointer()).intValue();
        com.github.unidbg.memory.MemoryBlock selfTypes = emu.getMemory().malloc(32, true);
        selfTypes.getPointer().setString(0, "@16@0:8");
        count += addMethod.call(emu, cls.getPointer(), objc.registerName("keyEnumerator"),
            constantDictionaryEnumeratorFactoryImp(emu, objc, 0L), selfTypes.getPointer()).intValue();
        count += addMethod.call(emu, cls.getPointer(), objc.registerName("objectEnumerator"),
            constantDictionaryEnumeratorFactoryImp(emu, objc, 1L), selfTypes.getPointer()).intValue();
        UnidbgPointer retSelf = constantDictionaryRetSelf(emu);
        for (String sel : new String[]{"retain", "autorelease", "copyWithZone:"}) {
            count += addMethod.call(emu, cls.getPointer(), objc.registerName(sel), retSelf, selfTypes.getPointer()).intValue();
        }
        com.github.unidbg.memory.MemoryBlock voidTypes = emu.getMemory().malloc(32, true);
        voidTypes.getPointer().setString(0, "v16@0:8");
        count += addMethod.call(emu, cls.getPointer(), objc.registerName("release"),
            constantDictionaryRetVoid(emu), voidTypes.getPointer()).intValue();
        com.github.unidbg.memory.MemoryBlock countTypes = emu.getMemory().malloc(32, true);
        countTypes.getPointer().setString(0, "Q16@0:8");
        count += addMethod.call(emu, cls.getPointer(), objc.registerName("retainCount"),
            constantDictionaryRetainCount(emu), countTypes.getPointer()).intValue();
        return count;
    }

    private UnidbgPointer constantDictionaryCountImp(Emulator<DarwinFileIO> emu) {
        UnidbgPointer code = emu.getSvcMemory().allocate(16, "nsconstantdict_count");
        code.setInt(0, 0xf9400800); // ldr x0,[x0,#0x10]
        code.setInt(4, 0xd65f03c0);
        return code;
    }

    private UnidbgPointer constantDictionaryObjectForKeyImp(Emulator<DarwinFileIO> emu, ObjC objc) {
        Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
        Symbol msgSend = libobjc == null ? null : libobjc.findSymbolByName("_objc_msgSend", true);
        if (msgSend == null) {
            throw new IllegalStateException("_objc_msgSend unavailable for NSConstantDictionary key comparison");
        }
        long equalsSel = UnidbgPointer.nativeValue(objc.registerName("isEqual:"));
        UnidbgPointer code = emu.getSvcMemory().allocate(160, "nsconstantdict_objectForKey");
        int o = 0;
        code.setInt(o, 0xd10103ff); o += 4; // sub sp,sp,#64
        code.setInt(o, 0xa90053f3); o += 4; // stp x19,x20,[sp]
        code.setInt(o, 0xa9015bf5); o += 4; // stp x21,x22,[sp,#16]
        code.setInt(o, 0xa90263f7); o += 4; // stp x23,x24,[sp,#32]
        code.setInt(o, 0xf9001bfe); o += 4; // str x30,[sp,#48]
        code.setInt(o, 0xaa0003f3); o += 4; // mov x19,x0 self
        code.setInt(o, 0xaa0203f4); o += 4; // mov x20,x2 query key
        code.setInt(o, 0xf9400a75); o += 4; // ldr x21,[x19,#0x10] count
        code.setInt(o, 0xf9400e76); o += 4; // ldr x22,[x19,#0x18] keys
        code.setInt(o, 0xf9401277); o += 4; // ldr x23,[x19,#0x20] objects
        code.setInt(o, 0xd2800018); o += 4; // mov x24,#0 index
        int loop = o;
        code.setInt(o, 0xeb15031f); o += 4; // cmp x24,x21
        int bge = o; code.setInt(o, 0); o += 4;
        code.setInt(o, 0xf8787ac0); o += 4; // ldr x0,[x22,x24,lsl #3]
        code.setInt(o, 0xd2800001); o += 4; // mov x1,#0 (patched by selector literal load)
        int ldrSel = o; code.setInt(o, 0); o += 4;
        code.setInt(o, 0xaa1403e2); o += 4; // mov x2,x20
        int ldrMsg = o; code.setInt(o, 0); o += 4;
        code.setInt(o, 0xd63f0200); o += 4; // blr x16 (_objc_msgSend -> isEqual:)
        int cbnz = o; code.setInt(o, 0); o += 4;
        code.setInt(o, 0x91000718); o += 4; // add x24,x24,#1
        int back = o; code.setInt(o, 0); o += 4;
        int miss = o;
        code.setInt(o, 0xaa1f03e0); o += 4; // mov x0,xzr
        int missToEpilogue = o; code.setInt(o, 0); o += 4;
        int hit = o;
        code.setInt(o, 0xf8787ae0); o += 4; // ldr x0,[x23,x24,lsl #3]
        int epilogue = o;
        code.setInt(o, 0xf9401bfe); o += 4; // ldr x30,[sp,#48]
        code.setInt(o, 0xa94263f7); o += 4; // ldp x23,x24,[sp,#32]
        code.setInt(o, 0xa9415bf5); o += 4; // ldp x21,x22,[sp,#16]
        code.setInt(o, 0xa94053f3); o += 4; // ldp x19,x20,[sp]
        code.setInt(o, 0x910103ff); o += 4; // add sp,sp,#64
        code.setInt(o, 0xd65f03c0); o += 4;
        int litSel = o; o += 8;
        int litMsg = o; o += 8;
        code.setInt(ldrSel, a64LdrLiteral(1, ldrSel, litSel));
        code.setInt(ldrMsg, a64LdrLiteral(16, ldrMsg, litMsg));
        code.setLong(litSel, equalsSel);
        code.setLong(litMsg, msgSend.getAddress());
        code.setInt(bge, a64BCond(bge, miss, 0xa));
        code.setInt(cbnz, a64Cbnz(0, cbnz, hit));
        code.setInt(back, a64B(back, loop));
        code.setInt(missToEpilogue, a64B(missToEpilogue, epilogue));
        return code;
    }

    private UnidbgPointer constantDictionaryRetSelf(Emulator<DarwinFileIO> emu) {
        UnidbgPointer code = emu.getSvcMemory().allocate(16, "nsconstantdict_retself");
        code.setInt(0, 0xd65f03c0);
        return code;
    }

    private UnidbgPointer constantDictionaryRetVoid(Emulator<DarwinFileIO> emu) {
        UnidbgPointer code = emu.getSvcMemory().allocate(16, "nsconstantdict_release");
        code.setInt(0, 0xd65f03c0);
        return code;
    }

    private UnidbgPointer constantDictionaryRetainCount(Emulator<DarwinFileIO> emu) {
        UnidbgPointer code = emu.getSvcMemory().allocate(16, "nsconstantdict_retainCount");
        code.setInt(0, 0x92800000); // movn x0,#0 => NSUIntegerMax
        code.setInt(4, 0xd65f03c0);
        return code;
    }

    private ObjcClass installConstantDictionaryEnumeratorClass(Emulator<DarwinFileIO> emu, ObjC objc) {
        ObjcClass existing = objc.lookUpClass("NSConstantDictionaryEnumerator");
        if (existing != null && objc.respondsToSelector(existing, "nextObject")) {
            constantDictionaryEnumeratorIsa = UnidbgPointer.nativeValue(existing.getPointer());
            return existing;
        }
        Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
        if (libobjc == null) return null;
        Symbol allocate = libobjc.findSymbolByName("_objc_allocateClassPair", true);
        Symbol register = libobjc.findSymbolByName("_objc_registerClassPair", true);
        Symbol addMethod = libobjc.findSymbolByName("_class_addMethod", true);
        if (allocate == null || register == null || addMethod == null) return null;
        try {
            ObjcClass base = objc.lookUpClass("NSEnumerator");
            if (base == null) base = objc.lookUpClass("NSObject");
            if (base == null) return null;
            com.github.unidbg.memory.MemoryBlock nameBlock = emu.getMemory().malloc(36, true);
            nameBlock.getPointer().setString(0, "NSConstantDictionaryEnumerator");
            Number allocated = allocate.call(emu, base.getPointer(), nameBlock.getPointer(), 24);
            long clsPtr = allocated == null ? 0L : allocated.longValue();
            if (clsPtr == 0L) return objc.lookUpClass("NSConstantDictionaryEnumerator");
            ObjcClass cls = ObjcClass.create(emu, UnidbgPointer.pointer(emu, clsPtr));
            com.github.unidbg.memory.MemoryBlock selfTypes = emu.getMemory().malloc(32, true);
            selfTypes.getPointer().setString(0, "@16@0:8");
            addMethod.call(emu, cls.getPointer(), objc.registerName("nextObject"),
                constantDictionaryEnumeratorNextObjectImp(emu), selfTypes.getPointer());
            UnidbgPointer retSelf = constantDictionaryRetSelf(emu);
            for (String sel : new String[]{"retain", "autorelease"}) {
                addMethod.call(emu, cls.getPointer(), objc.registerName(sel), retSelf, selfTypes.getPointer());
            }
            com.github.unidbg.memory.MemoryBlock voidTypes = emu.getMemory().malloc(32, true);
            voidTypes.getPointer().setString(0, "v16@0:8");
            addMethod.call(emu, cls.getPointer(), objc.registerName("release"),
                constantDictionaryRetVoid(emu), voidTypes.getPointer());
            register.call(emu, clsPtr);
            ObjcClass registered = objc.lookUpClass("NSConstantDictionaryEnumerator");
            ObjcClass result = registered != null ? registered : cls;
            constantDictionaryEnumeratorIsa = UnidbgPointer.nativeValue(result.getPointer());
            return result;
        } catch (Throwable ex) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] failed to register NSConstantDictionaryEnumerator: {}",
                engineId, ex.toString());
            return null;
        }
    }

    private void installConstantDictionaryEnumeratorMethods(Emulator<DarwinFileIO> emu, ObjC objc, ObjcClass dictCls) {
        if (dictCls == null || objc.respondsToSelector(dictCls, "keyEnumerator")) return;
        Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
        Symbol addMethod = libobjc == null ? null : libobjc.findSymbolByName("_class_addMethod", true);
        if (addMethod == null) return;
        com.github.unidbg.memory.MemoryBlock selfTypes = emu.getMemory().malloc(32, true);
        selfTypes.getPointer().setString(0, "@16@0:8");
        addMethod.call(emu, dictCls.getPointer(), objc.registerName("keyEnumerator"),
            constantDictionaryEnumeratorFactoryImp(emu, objc, 0L), selfTypes.getPointer());
        addMethod.call(emu, dictCls.getPointer(), objc.registerName("objectEnumerator"),
            constantDictionaryEnumeratorFactoryImp(emu, objc, 1L), selfTypes.getPointer());
    }

    private UnidbgPointer constantDictionaryEnumeratorFactoryImp(Emulator<DarwinFileIO> emu, ObjC objc, long mode) {
        return emu.getSvcMemory().registerSvc(new Arm64Svc("nsconstantdict_enumerator_" + mode) {
            @Override
            public long handle(Emulator<?> e) {
                long dictPeer = e.getContext().getLongArg(0);
                long isa = constantDictionaryEnumeratorIsa;
                if (dictPeer == 0L || isa == 0L) return 0L;
                com.github.unidbg.memory.MemoryBlock mem = emu.getMemory().malloc(32, true);
                UnidbgPointer block = mem.getPointer();
                block.setLong(0, isa);
                block.setLong(8, dictPeer);
                block.setLong(16, 0L);
                block.setLong(24, mode);
                long peer = UnidbgPointer.nativeValue(block);
                constantEnumerators.put(peer, mem);
                return peer;
            }
        });
    }

    private UnidbgPointer constantDictionaryEnumeratorNextObjectImp(Emulator<DarwinFileIO> emu) {
        return emu.getSvcMemory().registerSvc(new Arm64Svc("nsconstantdict_enum_next") {
            @Override
            public long handle(Emulator<?> e) {
                long selfPeer = e.getContext().getLongArg(0);
                if (selfPeer == 0L) return 0L;
                UnidbgPointer self = UnidbgPointer.pointer(emu, selfPeer);
                if (self == null) return 0L;
                long dictPeer = self.getLong(8);
                long index = self.getLong(16);
                long mode = self.getLong(24);
                if (dictPeer == 0L || index < 0L) return 0L;
                UnidbgPointer dict = UnidbgPointer.pointer(emu, dictPeer);
                if (dict == null) return 0L;
                long count = dict.getLong(0x10);
                if (index >= count) return 0L;
                long arrayPeer = dict.getLong(mode == 0L ? 0x18 : 0x20);
                if (arrayPeer == 0L) return 0L;
                UnidbgPointer items = UnidbgPointer.pointer(emu, arrayPeer);
                if (items == null) return 0L;
                self.setLong(16, index + 1L);
                return items.getLong(index * 8L);
            }
        });
    }

    private void patchConstantIsaRangeToClass(Emulator<DarwinFileIO> emu, long begin, long end, int stride,
                                              long isa, String label) {
        try {
            UnidbgPointer p = UnidbgPointer.pointer(emu, begin);
            if (p == null) return;
            long total = (end - begin) / stride;
            int patched = 0;
            for (long i = 0; i < total; i++) {
                long offset = i * stride;
                if (p.getLong(offset) == 0L) {
                    p.setLong(offset, isa);
                    patched++;
                }
            }
            log.info("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] {} range total={} patched={} isa=0x{}",
                engineId, label, total, patched, Long.toHexString(isa));
        } catch (Throwable ex) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] {} isa patch failed: {}", engineId, label, ex.getMessage());
        }
    }

    private static int a64BCond(int from, int to, int cond) {
        return ((((to - from) >> 2) & 0x7ffff) << 5) | (cond & 0xf) | 0x54000000;
    }


    /**
     * 未解析的 arraydata bind 不能按统一值回填：其中混有 true/false/空数组/空字典，
     * 因此仅记录诊断，不改写元素语义。
     */
    private void patchConstantElementBinds(Emulator<DarwinFileIO> emu, ObjC objc) {
        log.debug("[UNIDBG-TRACE][Engine#{}][CONST-SHIM] arraydata bind repair disabled (ordinal unavailable)", engineId);
    }

    /** RSA/ECB/PKCS1Padding；公钥可能是 SPKI DER，也可能是 PEM 里的 PKCS#1 RSAPublicKey。 */
    private static byte[] rsaPkcs1Encrypt(byte[] keyDer, byte[] plain) {
        if (keyDer == null || plain == null || plain.length == 0) {
            return null;
        }
        try {
            java.security.PublicKey pub = decodeRsaPublicKey(keyDer);
            if (pub == null) {
                log.warn("[UNIDBG-TRACE][SEC-STUB] rsaPkcs1Encrypt: unsupported key DER len={}", keyDer.length);
                return null;
            }
            javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("RSA/ECB/PKCS1Padding");
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, pub);
            return c.doFinal(plain);
        } catch (Exception ex) {
            log.warn("[UNIDBG-TRACE][SEC-STUB] rsaPkcs1Encrypt failed: {}", ex.toString());
            return null;
        }
    }

    /** SPKI 或 PKCS#1（-----BEGIN RSA PUBLIC KEY-----）公钥 DER → PublicKey。 */
    private static java.security.PublicKey decodeRsaPublicKey(byte[] der) {
        java.security.KeyFactory kf;
        try {
            kf = java.security.KeyFactory.getInstance("RSA");
        } catch (Exception ex) {
            return null;
        }
        try {
            return kf.generatePublic(new java.security.spec.X509EncodedKeySpec(der));
        } catch (Exception ignored) {
            // 继续尝试 PKCS#1
        }
        try {
            // PKCS#1 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            int[] pos = {0};
            if (der.length < 4 || (der[0] & 0xff) != 0x30) {
                return null;
            }
            pos[0] = 1;
            derReadLength(der, pos);
            if ((der[pos[0]] & 0xff) != 0x02) {
                return null;
            }
            pos[0]++;
            int modLen = derReadLength(der, pos);
            java.math.BigInteger modulus = new java.math.BigInteger(
                1, java.util.Arrays.copyOfRange(der, pos[0], pos[0] + modLen));
            pos[0] += modLen;
            if ((der[pos[0]] & 0xff) != 0x02) {
                return null;
            }
            pos[0]++;
            int expLen = derReadLength(der, pos);
            java.math.BigInteger exponent = new java.math.BigInteger(
                1, java.util.Arrays.copyOfRange(der, pos[0], pos[0] + expLen));
            return kf.generatePublic(new java.security.spec.RSAPublicKeySpec(modulus, exponent));
        } catch (Exception ex) {
            log.warn("[UNIDBG-TRACE][SEC-STUB] decodeRsaPublicKey pkcs1 failed: {}", ex.toString());
            return null;
        }
    }

    /** 读 DER 长度字段，推进 pos 到内容起点，返回内容长度。 */
    private static int derReadLength(byte[] der, int[] pos) {
        int first = der[pos[0]++] & 0xff;
        if ((first & 0x80) == 0) {
            return first;
        }
        int n = first & 0x7f;
        int len = 0;
        for (int i = 0; i < n; i++) {
            len = (len << 8) | (der[pos[0]++] & 0xff);
        }
        return len;
    }

    /** 把注册下发的 dtrait 公钥字符串（base64 或 PEM）解析成 DER SPKI。 */
    private static byte[] decodePublicKeyDer(String keyText) {
        if (keyText == null || keyText.isEmpty()) {
            return null;
        }
        try {
            String body = keyText;
            int begin = body.indexOf("-----BEGIN");
            if (begin >= 0) {
                int headEnd = body.indexOf('\n', begin);
                int end = body.indexOf("-----END", headEnd);
                if (headEnd > 0 && end > headEnd) {
                    body = body.substring(headEnd + 1, end);
                }
            }
            body = body.replaceAll("\\s+", "");
            byte[] der = java.util.Base64.getMimeDecoder().decode(body);
            if (der.length > 0 && der[0] == 0x30) {
                return der;
            }
            // 外层可能又是 base64(PEM 文本)
            String text = new String(der, StandardCharsets.US_ASCII);
            if (text.contains("BEGIN")) {
                return decodePublicKeyDer(text);
            }
            return null;
        } catch (Exception ex) {
            log.warn("[UNIDBG-TRACE][SEC-STUB] decode public key failed: {}", ex.toString());
            return null;
        }
    }


    /** 不触发嵌套 eFunc，直接从 CFString / NSTaggedPointerString 内存布局提取 ASCII/UTF-8 文本用于诊断日志。 */
    private static String tryReadCFStringUtf8(Emulator<DarwinFileIO> emu, long ptr) {
        if (ptr == 0L || (ptr & 0x8000000000000000L) != 0L) {
            return ptr == 0L ? "nil" : ("tagged:0x" + Long.toHexString(ptr));
        }
        try {
            UnidbgPointer p = UnidbgPointer.pointer(emu, ptr);
            if (p == null) return "0x" + Long.toHexString(ptr);
            // 常见 __NSCFConstantString: +0x10 = char*, +0x18 = len
            long dataPtr = p.getLong(0x10);
            long len = p.getLong(0x18);
            if (len > 0 && len < 512 && dataPtr > 0x10000L) {
                UnidbgPointer dp = UnidbgPointer.pointer(emu, dataPtr);
                if (dp != null) {
                    byte[] raw = dp.getByteArray(0, (int) len);
                    return new String(raw, StandardCharsets.UTF_8);
                }
            }
            // __NSCFString (inline ASCII): +0x10 = byte len, +0x11 = chars (或 +0x18 偏移)
            byte[] hdr = p.getByteArray(0, 64);
            int b16 = hdr[16] & 0xFF;
            if (b16 > 0 && b16 < 48) {
                boolean ascii = true;
                for (int i = 0; i < b16; i++) {
                    int c = hdr[17 + i] & 0xFF;
                    if (c < 0x20 || c > 0x7e) { ascii = false; break; }
                }
                if (ascii) {
                    return new String(hdr, 17, b16, StandardCharsets.UTF_8);
                }
            }
            // __NSCFString (not inline): +0x10 = len (or flags), +0x18 = char*
            long p2 = p.getLong(0x18);
            if (p2 > 0x10000L) {
                String s2 = tryReadAsciiString(emu, p2, 256);
                if (!s2.isEmpty()) return s2;
            }
        } catch (Throwable ignored) {
        }
        return "0x" + Long.toHexString(ptr);
    }

    private void patchUnboundGotoSlot(Emulator<DarwinFileIO> emu, long slotAddress, String symbolName) {
        try {
            UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddress);
            if (slot == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][SYM-STUB] slot 0x{} not mapped for {}",
                    engineId, Long.toHexString(slotAddress), symbolName);
                return;
            }
            long current = slot.getLong(0);
            if (current != 0L) {
                log.debug("[UNIDBG-TRACE][Engine#{}][SYM-STUB] slot 0x{} already bound (0x{}) for {}",
                    engineId, Long.toHexString(slotAddress), Long.toHexString(current), symbolName);
                return;
            }
            UnidbgPointer stub = emu.getSvcMemory().allocate(16, symbolName + "-stub");
            stub.setInt(0, 0xd2800000); // mov x0, #0
            stub.setInt(4, 0xd65f03c0); // ret
            slot.setLong(0, stub.peer);
            log.info("[UNIDBG-TRACE][Engine#{}][SYM-STUB] patched unbound goto slot 0x{} -> 0x{} ({})",
                engineId, Long.toHexString(slotAddress), Long.toHexString(stub.peer), symbolName);
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SYM-STUB] failed to patch {} at 0x{}: {}",
                engineId, symbolName, Long.toHexString(slotAddress), e.getMessage());
        }
    }

    /**
     * 诊断用：-Ddtrait.traceDispatch=true 时给 libdispatch 的 async/semaphore_wait 打入 trace。
     * 背景：encryptDtraitWithType 会在 libdispatch 的 __dispatch_semaphore_wait_slow 里挂住
     * （PC=libdispatch+0x43b0，LR=libdispatch+0xbae8），怀疑是 dispatch_async 的 block
     * 在 unidbg 里永远不会被执行 → 信号量永远等不到。这里把 async 调用点和 wait 调用点都打出来。
     */
    /** -Ddtrait.traceThrow=true 时记录 libc++abi 抛出的 C++ 异常类型与消息，用于定位原生 abort。 */
    private void installCxxThrowTraceHook(Emulator<DarwinFileIO> emu) {
        if (!Boolean.getBoolean("dtrait.traceThrow")) {
            return;
        }
        Module abi = emu.getMemory().findModule("libc++abi.dylib");
        if (abi == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CXX] libc++abi.dylib not loaded", engineId);
            return;
        }
        Symbol throwSym = abi.findSymbolByName("___cxa_throw", false);
        if (throwSym == null) {
            throwSym = abi.findSymbolByName("__cxa_throw", false);
        }
        if (throwSym == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CXX] __cxa_throw not found", engineId);
            return;
        }
        IHookZz hookZz = HookZz.getInstance(emu);
        hookZz.replace(throwSym, new ReplaceCallback() {
            @Override
            public HookStatus onCall(Emulator<?> e, long originFunction) {
                long obj = e.getContext().getLongArg(0);
                String typeName = "?";
                String message = "?";
                try {
                    UnidbgPointer o = UnidbgPointer.pointer(emu, obj);
                    if (o != null) {
                        long vtable = o.getLong(0);
                        UnidbgPointer vt = UnidbgPointer.pointer(emu, vtable);
                        if (vt != null) {
                            long ti = vt.getLong(-8);
                            UnidbgPointer tip = UnidbgPointer.pointer(emu, ti);
                            if (tip != null) {
                                long namePtr = tip.getLong(8);
                                typeName = tryReadAsciiString(emu, namePtr, 128);
                            }
                        }
                        // std::runtime_error: vptr + std::string 消息（libc++ 短串位于 +0x10）
                        message = tryReadAsciiString(emu, obj + 0x10, 128);
                    }
                } catch (Throwable t) {
                    typeName = "read-failed:" + t;
                }
                log.info("[UNIDBG-TRACE][Engine#{}][CXX] __cxa_throw obj=0x{} type={} msg={}",
                    engineId, Long.toHexString(obj), typeName, message);
                try {
                    long lr = e.getContext().getLRPointer() != null ? e.getContext().getLRPointer().peer : 0L;
                    UnidbgPointer o = UnidbgPointer.pointer(emu, obj);
                    StringBuilder dump = new StringBuilder();
                    if (o != null) {
                        byte[] head = o.getByteArray(0, 48);
                        for (byte b : head) {
                            dump.append(String.format("%02x", b & 0xFF));
                        }
                    }
                    log.info("[UNIDBG-TRACE][Engine#{}][CXX] throw caller={} objHead={}",
                        engineId, describeAddress(emu, lr), dump);
                    // objc_exception_throw → __cxa_throw，obj 通常是 NSException：+0x8 name / +0x10 reason
                    log.info("[UNIDBG-TRACE][Engine#{}][CXX] exc[0x8]={} exc[0x10]={} exc[0x18]={}",
                        engineId,
                        o != null ? tryReadCFStringUtf8(emu, o.getLong(8)) : "-",
                        o != null ? tryReadCFStringUtf8(emu, o.getLong(0x10)) : "-",
                        o != null ? tryReadCFStringUtf8(emu, o.getLong(0x18)) : "-");
                    // 扫描栈里的返回地址，定位抛出点调用链
                    UnidbgPointer sp = e.getContext().getStackPointer();
                    StringBuilder chain = new StringBuilder();
                    if (sp != null) {
                        for (int off = 0; off < 0x600; off += 8) {
                            long v = sp.getLong(off);
                            if (v >= 0x100000000L && v < 0x11e000000L) {
                                chain.append(describeAddress(emu, v)).append(" <- ");
                                if (chain.length() > 600) break;
                            }
                        }
                    }
                    log.info("[UNIDBG-TRACE][Engine#{}][CXX] stackChain={}", engineId, chain);
                } catch (Throwable ignored) {
                    // 诊断日志失败不影响原生流程
                }
                return HookStatus.RET(e, originFunction);
            }
        });
        log.info("[UNIDBG-TRACE][Engine#{}][CXX] __cxa_throw trace installed", engineId);
    }

    /**
     * dtrait 崩溃诊断：默认关闭，-Ddtrait.traceObjc=true 时追踪少量敏感 selector。
     * unidbg 的 objc_msgSend 入口可能由内置分发器拦截，故同时挂钩 _objc_msgSend 与 _objc_msgSend_uncached。
     */
    private void installObjcMessageTraceHook(Emulator<DarwinFileIO> emu, ObjC objc) {
        if (!Boolean.getBoolean("dtrait.traceObjc")) {
            return;
        }
        try {
            Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
            if (libobjc == null) {
                return;
            }
            IHookZz hookZz = HookZz.getInstance(emu);
            for (String symbolName : new String[]{"_objc_msgSend", "_objc_msgSend_uncached"}) {
                Symbol symbol = libobjc.findSymbolByName(symbolName, false);
                if (symbol == null) {
                    continue;
                }
                hookZz.replace(symbol, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, long originFunction) {
                        long receiver = e.getContext().getLongArg(0);
                        long selector = e.getContext().getLongArg(1);
                        String sel = "?";
                        String clsName = "?";
                        try {
                            UnidbgPointer s = UnidbgPointer.pointer(emu, selector);
                            if (s != null) sel = s.getString(0);
                            UnidbgPointer r = UnidbgPointer.pointer(emu, receiver);
                            if (r != null) {
                                UnidbgPointer isa = UnidbgPointer.pointer(emu, r.getLong(0));
                                if (isa != null) clsName = tryReadAsciiString(emu, isa.getLong(0x10), 96);
                            }
                        } catch (Throwable ignored) { }
                        if ("length".equals(sel) || "dataUsingEncoding:".equals(sel)
                            || "objectAtIndex:".equals(sel) || sel.startsWith("btd_")
                            || matchesTraceSelector(sel)
                            || Boolean.getBoolean("dtrait.traceObjcAll")) {
                            long lr = e.getContext().getLRPointer() != null ? e.getContext().getLRPointer().peer : 0L;
                            log.info("[UNIDBG-TRACE][Engine#{}][OBJC-MSG] {} thread={} receiver=0x{} class={} selector={} caller={} x1=0x{} x2=0x{} x3=0x{} x4=0x{}",
                                engineId, symbolName, Thread.currentThread().getId(), Long.toHexString(receiver), clsName, sel, describeAddress(emu, lr),
                                Long.toHexString(e.getContext().getLongArg(1)), Long.toHexString(e.getContext().getLongArg(2)),
                                Long.toHexString(e.getContext().getLongArg(3)), Long.toHexString(e.getContext().getLongArg(4)));
                        }
                        return HookStatus.RET(e, originFunction);
                    }
                });
            }
            log.info("[UNIDBG-TRACE][Engine#{}][OBJC-MSG] diagnostic hooks installed", engineId);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][OBJC-MSG] hook install failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * 诊断用：-Ddtrait.traceObjcSelectors=foo:,bar 可把任意 selector 子串加入 OBJC-MSG 打印白名单，
     * 便于在不改代码的情况下追某条链路（例如 badger / sinr）。
     */
    private boolean matchesTraceSelector(String selector) {
        if (selector == null || selector.isEmpty()) {
            return false;
        }
        String configured = System.getProperty("dtrait.traceObjcSelectors", "");
        if (configured.isEmpty()) {
            return false;
        }
        for (String part : configured.split(",")) {
            String needle = part.trim();
            if (!needle.isEmpty() && selector.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private void installDispatchTraceHooks(Emulator<DarwinFileIO> emu) {
        final boolean trace = Boolean.getBoolean("dtrait.traceDispatch");
        // dtrait 生成的 dispatch_async + semaphore 模式是生产链路必需的（非仅诊断）：
        // 默认开启 thread_run + 原生 semaphore_wait（forceWaitSuccess=false），确保主任务阻塞等待
        // thread_run 异步块完成并 _dispatch_semaphore_signal 唤醒，避免 forceWaitSuccess=true 时
        // 异步块尚未调度就提前返回 nil。可用 -Ddtrait.forceSemaphoreSuccess=true 按需切回旧行为对照。
        final boolean directRun = !"false".equalsIgnoreCase(System.getProperty("dtrait.dispatchDirectRun", "true"));
        final boolean forceWaitSuccess = "true".equalsIgnoreCase(System.getProperty("dtrait.forceSemaphoreSuccess", "false"));
        if (!trace && !directRun && !forceWaitSuccess) {
            return;
        }
        try {
            if (directRun) {
                // unidbg 默认把 libdispatch 的 dispatch_async 变成「只返回不执行」（Result.skip）：
                // SDK 里 dispatch_async + dispatch_semaphore_wait 的组合就会永久挂住。
                // direct_run 在调用点同步跑 block，但会在 UniThreadDispatcher 迭代中再嵌套
                // emulateFunction，实测触发 java.util.ConcurrentModificationException；
                // thread_run 让 block 走独立 emulator 线程，规避嵌套（-Ddtrait.dispatchMode=thread_run）。
                final String mode = System.getProperty("dtrait.dispatchMode", "thread_run");
                final DispatchAsyncCallback.Result asyncResult = "thread_run".equalsIgnoreCase(mode)
                    ? DispatchAsyncCallback.Result.thread_run
                    : ("skip".equalsIgnoreCase(mode) ? DispatchAsyncCallback.Result.skip
                        : DispatchAsyncCallback.Result.direct_run);
                HookLoader.load(emu).hookDispatchAsync(new DispatchAsyncCallback() {
                    @Override
                    public Result canDispatch(Emulator<?> emulator, Pointer queue, Pointer function, boolean nested) {
                        if (trace) {
                            log.info("[UNIDBG-TRACE][Engine#{}][DISPATCH] async thread={} queue=0x{} block=0x{} nested={} -> {}",
                                engineId, Thread.currentThread().getId(),
                                queue != null ? Long.toHexString(UnidbgPointer.nativeValue(queue)) : "nil",
                                function != null ? Long.toHexString(UnidbgPointer.nativeValue(function)) : "nil",
                                nested, asyncResult);
                        }
                        return asyncResult;
                    }
                });
                log.info("[UNIDBG-TRACE][Engine#{}][DISPATCH] dispatch_async -> {} installed", engineId, asyncResult);
            }
            if (trace || forceWaitSuccess) {
                Module libdispatch = emu.getMemory().findModule("libdispatch.dylib");
                if (libdispatch == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DISPATCH] libdispatch.dylib not loaded", engineId);
                    return;
                }
                IHookZz hookZz = HookZz.getInstance(emu);
                Symbol waitSym = libdispatch.findSymbolByName("_dispatch_semaphore_wait");
                if (waitSym != null) {
                    hookZz.replace(waitSym, new ReplaceCallback() {
                        @Override
                        public HookStatus onCall(Emulator<?> e, long originFunction) {
                            long lr = e.getContext().getLRPointer() != null ? e.getContext().getLRPointer().peer : 0L;
                            log.info("[UNIDBG-TRACE][Engine#{}][DISPATCH] dispatch_semaphore_wait thread={} sem=0x{} timeout=0x{} caller={} forceSuccess={}",
                                engineId, Thread.currentThread().getId(), Long.toHexString(e.getContext().getLongArg(0)),
                                Long.toHexString(e.getContext().getLongArg(1)),
                                describeAddress(e, lr), forceWaitSuccess);
                            // HookStatus.RET(e, originFunction) 继续原生实现；forceWaitSuccess 时用 LR(e, 0L) 直接返回 0
                            return forceWaitSuccess ? HookStatus.LR(e, 0L) : HookStatus.RET(e, originFunction);
                        }
                    });
                }
                if (trace) {
                    Symbol sigSym = libdispatch.findSymbolByName("_dispatch_semaphore_signal");
                    if (sigSym != null) {
                        hookZz.replace(sigSym, new ReplaceCallback() {
                            @Override
                            public HookStatus onCall(Emulator<?> e, long originFunction) {
                                long lr = e.getContext().getLRPointer() != null ? e.getContext().getLRPointer().peer : 0L;
                                log.info("[UNIDBG-TRACE][Engine#{}][DISPATCH] _dispatch_semaphore_signal arg0=0x{} caller={}",
                                    engineId,
                                    Long.toHexString(e.getContext().getLongArg(0)),
                                    describeAddress(e, lr));
                                return HookStatus.RET(e, originFunction);
                            }
                        });
                    }
                }
                log.info("[UNIDBG-TRACE][Engine#{}][DISPATCH] trace hooks installed @0x{}", engineId, Long.toHexString(libdispatch.base));
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DISPATCH] hook install failed: {}", engineId, t.getMessage());
        }
    }

    private static String describeAddress(Emulator<?> emu, long address) {
        Module mod = emu.getMemory().findModuleByAddress(address);
        return mod != null
            ? String.format("0x%x(%s+0x%x)", address, mod.name, address - mod.base)
            : String.format("0x%x(unmapped)", address);
    }

    // ===== f4 缺口诊断（UNIDBG_MS_DIAG=1 或 -Dunidbg.ms.diag=true 时启用） =====
    private static boolean msDiagEnabled() {
        return "1".equals(System.getenv("UNIDBG_MS_DIAG")) || Boolean.getBoolean("unidbg.ms.diag");
    }

    /** 记录一次未解析导入桩命中（符号名 + 调用方 LR 偏移 + 次数）；同一调用方仅首次打日志。 */
    private void recordStubCall(Emulator<?> emu, String symbolName, long lr, String detail) {
        if (!msDiagEnabled()) {
            return;
        }
        try {
            stubCallCounts.computeIfAbsent(symbolName, k -> new AtomicLong()).incrementAndGet();
            String caller = describeAddress(emu, lr);
            Map<String, AtomicLong> callers = stubCallerCounts.computeIfAbsent(symbolName,
                k -> newBoundedLruMap(MAX_STUB_CALLER_ENTRIES));
            AtomicLong counter;
            synchronized (callers) {
                counter = callers.computeIfAbsent(caller, k -> new AtomicLong());
            }
            long n = counter.incrementAndGet();
            if (n == 1L) {
                log.info("[UNIDBG-TRACE][Engine#{}][STUB-HIT] {} caller={} detail={}",
                    engineId, symbolName, caller, detail);
            }
        } catch (Throwable ignored) {
        }
    }

    /** 在桩/跳板地址上挂只读 CodeHook，用于统计命中（不修改被 Hook 的代码）。 */
    private void installStubHitProbe(Emulator<DarwinFileIO> emu, long addr, String symbolName) {
        if (!msDiagEnabled() || addr == 0L) {
            return;
        }
        try {
            emu.getBackend().hook_add_new(new CodeHook() {
                @Override
                public void onAttach(UnHook unHook) {
                }

                @Override
                public void detach() {
                }

                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    try {
                        EditableArm64RegisterContext ctx = emu.getContext();
                        long lr = ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L;
                        String detail = "tramp@0x" + Long.toHexString(address);
                        try {
                            long pathArg = ctx.getLongArg(1);
                            if (pathArg != 0L) {
                                String p = tryReadAsciiString(emu, pathArg, 160);
                                if (!p.isEmpty()) {
                                    detail += " path=" + p;
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                        recordStubCall(emu, symbolName, lr, detail);
                    } catch (Throwable ignored) {
                    }
                }
            }, addr, addr + 4, null);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][STUB-PROBE] install failed for {} @0x{}: {}",
                engineId, symbolName, Long.toHexString(addr), t.getMessage());
        }
    }

    private static String mibKey(UnidbgPointer namePtr, int namelen) {
        if (namePtr == null || namelen <= 0) {
            return "?";
        }
        try {
            int words = namelen; // Darwin sysctl namelen 是 int 个数，不是字节数
            int n = Math.min(words, 8);
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < n; i++) {
                if (i > 0) sb.append(',');
                sb.append(namePtr.getInt(i * 4L));
            }
            if (words > n) sb.append("...(namelen=").append(namelen).append(')');
            sb.append(']');
            return sb.toString();
        } catch (Throwable t) {
            return "[unreadable namelen=" + namelen + "]";
        }
    }

    private void recordSysctlUnhandled(UnidbgPointer namePtr, int namelen) {
        if (!msDiagEnabled()) {
            return;
        }
        String key = mibKey(namePtr, namelen);
        long n = sysctlUnhandledCounts.computeIfAbsent(key, k -> new AtomicLong()).incrementAndGet();
        if (n <= 3L) {
            log.info("[UNIDBG-TRACE][Engine#{}][SYSCTL] unhandled mib={} namelen={} count={}", engineId, key, namelen, n);
        }
    }

    private void recordSysctlFailure(UnidbgPointer namePtr, int namelen, long ret) {
        if (!msDiagEnabled()) {
            return;
        }
        String key = mibKey(namePtr, namelen);
        long n = sysctlFailedCounts.computeIfAbsent(key, k -> new AtomicLong()).incrementAndGet();
        if (n <= 3L) {
            log.info("[UNIDBG-TRACE][Engine#{}][SYSCTL] failed mib={} ret={} count={}", engineId, key, ret, n);
        }
    }

    /** 诊断：capture 窗口内失败 syscall（carry 置位）的 Top 统计，key=nr/path 摘要。 */
    private final Map<String, AtomicLong> syscallFailCounts = new ConcurrentHashMap<>();
    /** 内存 Keychain 存储：query 签名 -> CFData peer/len（SecItemAdd 写入，CopyMatching 回放）。 */
    private final Map<String, byte[]> memKeychainStore = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> secitemDumpCalls = new ConcurrentHashMap<>();
    /** sysctl.name2oid（[0,3]）请求的键名计数：sysctlbyname 失败键的全量清单来源。 */
    private final Map<String, AtomicLong> name2oidKeys = new ConcurrentHashMap<>();
    /** stat/fstat/lstat 重写 inode 的日志计数。 */
    private final AtomicLong statInoLogCount = new AtomicLong();
    /** statfs64/fstatfs64/getfsstat64 磁盘信息重写的日志计数。 */
    private final AtomicLong statfsLogCount = new AtomicLong();
    private final Map<String, AtomicLong> sysctlNameHits = new ConcurrentHashMap<>();
    /** DYLD 画像：_dyld_image_count / _dyld_get_image_name 调用统计（诊断 8.67 只露出 8 个 dylib）。 */
    private final AtomicLong dyldCountCalls = new AtomicLong();
    /** 只读 C 字符串池（普通堆内存，不消耗 64KB 可执行 SvcMemory）：用于 dyld_get_image_name 与 dladdr 路径缓存。 */
    private volatile com.github.unidbg.memory.MemoryBlock roStrPoolBlock;
    private volatile int roStrPoolOffset;
    private final Object roStrPoolLock = new Object();

    private long allocReadOnlyCString(Emulator<?> emu, String text) {
        byte[] bytes = (text + "\0").getBytes(StandardCharsets.UTF_8);
        synchronized (roStrPoolLock) {
            if (roStrPoolBlock == null || roStrPoolOffset + bytes.length > 65536) {
                roStrPoolBlock = emu.getMemory().malloc(Math.max(65536, bytes.length + 16), true);
                permanentNativeBlocks.add(roStrPoolBlock);
                roStrPoolOffset = 0;
            }
            int off = roStrPoolOffset;
            UnidbgPointer ptr = roStrPoolBlock.getPointer();
            ptr.write(off, bytes, 0, bytes.length);
            roStrPoolOffset = (off + bytes.length + 7) & ~7;
            return ptr.peer + off;
        }
    }

    /** dyld_get_image_name 路径字符串缓存：使用普通堆字符串池，避免消耗 64KB SvcMemory。 */
    private final Map<String, Long> dyldPathCache = new ConcurrentHashMap<>();
    private final AtomicLong dyldNameCalls = new AtomicLong();
    private final java.util.Set<Integer> dyldNameIndexes =
        java.util.Collections.synchronizedSet(new java.util.HashSet<>());
    /** dyld image name 样本（诊断 8.67 / 2003.oc）。 */
    private final java.util.List<String> dyldNameSamples =
        java.util.Collections.synchronizedList(new java.util.ArrayList<>());

    /** dladdr 日志计数（只打前 N 条）。 */
    private final java.util.concurrent.atomic.AtomicInteger dladdrLogCount =
        new java.util.concurrent.atomic.AtomicInteger();

    /**
     * 持久化 Grace 稀疏镜像缓存（Mach-O 头 + LC_CODE_SIGNATURE 段，其余为空洞），只生成一次。
     * unidbg 只从 zip 加载 IPA，落盘的 Grace.app/Grace 占位是 0 字节；MetaSec 取
     * Code Signature Entitlements（f4 8.14/8.70）会 open 该二进制，0 字节读不出 -> !noperm!。
     */
    private File ensureGraceCacheFile() {
        try {
            if (ipaFile == null || !ipaFile.isFile()) {
                return null;
            }
            File cacheDir = new File(System.getProperty("unidbg.graceCacheDir",
                new File(System.getProperty("user.home"), ".unidbg-cache").getAbsolutePath()));
            String verTag = activeBundleVersion();
            File cache = new File(cacheDir, "Grace-" + verTag + ".sparse");
            // 优先使用完整解压文件（存在即用，零拷贝）——稀疏文件只有头+签名段，
            // 若 SDK 做页哈希/整体校验会失败（8.14 仍 !noperm!），故用完整副本。
            File full = new File(cacheDir, "Grace-" + verTag + ".full");
            if (full.isFile() && full.length() > 0) {
                log.info("[UNIDBG-TRACE][Engine#{}][CODESIG] using full Grace cache {} ({}B)",
                    engineId, full.getAbsolutePath(), full.length());
                return full;
            }
            if (cache.isFile() && cache.length() > 0) {
                return cache;
            }
            final String entry = "Payload/Grace.app/Grace";
            long totalSize;
            long sigOff = -1L;
            long sigSize = -1L;
            byte[] head;
            byte[] sig;
            try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(ipaFile)) {
                java.util.zip.ZipEntry ze = zf.getEntry(entry);
                if (ze == null) {
                    return null;
                }
                totalSize = ze.getSize();
                try (java.io.InputStream in = zf.getInputStream(ze)) {
                    head = in.readNBytes(0x20000);
                    if (head.length < 32) {
                        return null;
                    }
                    int ncmds = leIntAt(head, 16);
                    int off = 32;
                    for (int i = 0; i < ncmds && off + 8 <= head.length; i++) {
                        int cmd = leIntAt(head, off);
                        int cmdsize = leIntAt(head, off + 4);
                        if (cmdsize <= 0) {
                            break;
                        }
                        if (cmd == 0x1d) { // LC_CODE_SIGNATURE
                            sigOff = leIntAt(head, off + 8) & 0xffffffffL;
                            sigSize = leIntAt(head, off + 12) & 0xffffffffL;
                            break;
                        }
                        off += cmdsize;
                    }
                    if (sigOff <= 0) {
                        return null;
                    }
                    long skipped = 0;
                    while (skipped < sigOff - head.length) {
                        long s = in.skip(sigOff - head.length - skipped);
                        if (s <= 0) {
                            break;
                        }
                        skipped += s;
                    }
                    sig = in.readNBytes((int) sigSize);
                }
            }
            if (sig == null || sig.length == 0) {
                return null;
            }
            if (!cacheDir.exists() && !cacheDir.mkdirs()) {
                return null;
            }
            File tmp = new File(cacheDir, "Grace-" + verTag + ".sparse.tmp");
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(tmp, "rw")) {
                raf.setLength(totalSize);
                raf.seek(0);
                raf.write(head);
                raf.seek(sigOff);
                raf.write(sig);
            }
            if (!tmp.renameTo(cache)) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
                return null;
            }
            log.info("[UNIDBG-TRACE][Engine#{}][CODESIG] built Grace sparse cache {} (sigOff={} sigSize={} total={})",
                engineId, cache.getAbsolutePath(), sigOff, sig.length, totalSize);
            return cache;
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CODESIG] build cache failed: {}", engineId, t.getMessage());
            return null;
        }
    }

    /**
     * IOResolver：把 /var/containers/... 与 /private/var/containers/... 两条 Grace 主二进制路径
     * 都映射到持久化稀疏缓存（零拷贝），并打印命中日志。
     */
    private void installGraceBinaryResolver(Emulator<DarwinFileIO> emu) {
        try {
            final File cache = ensureGraceCacheFile();
            if (cache == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][CODESIG] no Grace cache, resolver skipped", engineId);
                return;
            }
            // CONFIGURE 里 mainBundle 路径是 /var/containers/...（非 private 侧），
            // 而 IPA 解出来的 Grace.app 实体只在 /private/var/containers/... 下。
            // 在 /var 侧补齐同结构（目录 + Info.plist 等），否则 SDK 按 mainBundle 路径访问会 ENOENT。
            mirrorBundleToVarSide();

            emu.getSyscallHandler().addIOResolver(new com.github.unidbg.file.IOResolver<DarwinFileIO>() {
                @Override
                public com.github.unidbg.file.FileResult<DarwinFileIO> resolve(
                        Emulator<DarwinFileIO> e, String pathname, int oflags) {
                    if (pathname != null && pathname.endsWith("/Grace.app/Grace")) {
                        long n = graceBinaryHits.incrementAndGet();
                        if (n <= 5L) {
                            String lr = "?";
                            try {
                                EditableArm64RegisterContext c = e.getContext();
                                if (c != null && c.getLRPointer() != null) {
                                    lr = "0x" + Long.toHexString(c.getLRPointer().peer);
                                }
                            } catch (Throwable ignored) {
                            }
                            log.info("[UNIDBG-TRACE][Engine#{}][CODESIG] hit#{} open {} -> {} lr={}",
                                engineId, n, pathname, cache.getAbsolutePath(), lr);
                        }
                        return com.github.unidbg.file.FileResult.success(
                            new TracingGraceFileIO(oflags, cache, pathname, "Engine#" + engineId));
                    }
                    return null;
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][CODESIG] Grace resolver installed -> {}",
                engineId, cache.getAbsolutePath());
            verifyAndMapCodeSignature(emu, cache);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CODESIG] resolver install failed: {}", engineId, t.getMessage());
        }
    }


    /**
     * 验证并（必要时）补齐 LC_CODE_SIGNATURE 在 unidbg 内存里的可读性：
     * MetaSec 只 fstat 之后便从已加载镜像解析签名段，若 __LINKEDIT 尾部未映射（或未写入文件内容），
     * 它解析不到 0xfade7171 entitlements -> f4 8.14/8.70 回落 !noperm!。
     */
    private void verifyAndMapCodeSignature(Emulator<DarwinFileIO> emu, File cache) {
        try {
            byte[] head = new byte[0x20000];
            long sigOff = -1L;
            long sigSize = -1L;
            long segVm = 0L;
            long segFileOff = 0L;
            long textVm = 0L;
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(cache, "r")) {
                raf.readFully(head);
                int ncmds = leIntAt(head, 16);
                int off = 32;
                for (int i = 0; i < ncmds && off + 8 <= head.length; i++) {
                    int cmd = leIntAt(head, off);
                    int cmdsize = leIntAt(head, off + 4);
                    if (cmdsize <= 0) {
                        break;
                    }
                    if (cmd == 0x19) { // LC_SEGMENT_64
                        String name = new String(head, off + 8, 16, StandardCharsets.ISO_8859_1).replace("\u0000", "");
                        long vmaddr = readLongLe(head, off + 24);
                        long fileoff = readLongLe(head, off + 40);
                        if (name.trim().equals("__TEXT") && textVm == 0L) {
                            textVm = vmaddr;
                        }
                        if (name.trim().equals("__LINKEDIT")) {
                            segVm = vmaddr;
                            segFileOff = fileoff;
                        }
                    }
                    if (cmd == 0x1d) {
                        sigOff = leIntAt(head, off + 8) & 0xffffffffL;
                        sigSize = leIntAt(head, off + 12) & 0xffffffffL;
                    }
                    off += cmdsize;
                }
            }
            if (sigOff < 0 || segVm == 0L) {
                log.warn("[UNIDBG-TRACE][Engine#{}][CODESIG] cannot locate LC_CODE_SIGNATURE (sigOff={} segVm={})",
                    engineId, sigOff, Long.toHexString(segVm));
                return;
            }
            long base = textVm >= 0x100000000L ? textVm : 0x100000000L; // Grace slide=0, textVm from file header
            long memAddr = base + (segVm - textVm) + (sigOff - segFileOff);
            byte[] probe = null;
            String state;
            try {
                probe = emu.getBackend().mem_read(memAddr, 16);
                state = "readable";
            } catch (Throwable t) {
                state = "unmapped(" + t.getMessage() + ")";
            }
            String magic = probe != null ? hex(probe, 8) : "-";
            log.info("[UNIDBG-TRACE][Engine#{}][CODESIG] sig mem @0x{} state={} magic={} (expect faded0cc0)",
                engineId, Long.toHexString(memAddr), state, magic);
            boolean needMap = probe == null || !(probe[0] == (byte) 0xfa && probe[1] == (byte) 0xde
                && probe[2] == 0x0c && probe[3] == (byte) 0xc0);
            if (!needMap) {
                return;
            }
            long pageAddr = memAddr & ~0xfffL;
            long pageOff = memAddr - pageAddr;
            long mapSize = ((pageOff + sigSize + 0xfffL) / 0x1000L) * 0x1000L;
            try {
                emu.getBackend().mem_map(pageAddr, mapSize, 1 | 2); // PROT_READ|PROT_WRITE
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][CODESIG] mem_map failed @0x{} size=0x{}: {}",
                    engineId, Long.toHexString(pageAddr), Long.toHexString(mapSize), t.getMessage());
                return;
            }
            byte[] sig = new byte[(int) sigSize];
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(cache, "r")) {
                raf.seek(sigOff);
                raf.readFully(sig);
            }
            emu.getBackend().mem_write(memAddr, sig);
            byte[] after = emu.getBackend().mem_read(memAddr, 8);
            log.info("[UNIDBG-TRACE][Engine#{}][CODESIG] mapped sig @0x{} size=0x{} now magic={}",
                engineId, Long.toHexString(memAddr), Long.toHexString(sigSize), hex(after, 8));
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CODESIG] verify/map failed: {}", engineId, t.getMessage());
        }
    }

    private static long readLongLe(byte[] b, int off) {
        return (leIntAt(b, off) & 0xffffffffL) | ((long) leIntAt(b, off + 4) << 32);
    }

    private static String hex(byte[] b, int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(n, b.length); i++) {
            sb.append(String.format("%02x", b[i]));
        }
        return sb.toString();
    }

    /** SHA-384 大写十六进制（96 位 hex），用于 iOS 16 APFS 卷名 "com.apple.os.update-<96hex>@/dev/disk1s1"。 */
    private static String sha384HexUpper(String s) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-384");
            byte[] dig = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte x : dig) {
                sb.append(String.format("%02X", x));
            }
            return sb.toString();
        } catch (Throwable t) {
            return hex(new byte[48], 48).toUpperCase(java.util.Locale.ROOT);
        }
    }

    /** 把 /private/var/containers/.../Grace.app 的目录结构与关键文件镜像到 /var/containers/... 侧。 */
    private void mirrorBundleToVarSide() {
        try {
            String rel = activeFsTopDir();
            File priv = new File(workDir, rel + "/private/var/containers/Bundle/Application");
            File varSide = new File(workDir, rel + "/var/containers/Bundle/Application");
            File[] apps = priv.isDirectory() ? priv.listFiles(File::isDirectory) : null;
            if (apps == null) {
                return;
            }
            int mirrored = 0;
            for (File app : apps) {
                File[] inner = app.listFiles(File::isDirectory);
                if (inner == null) {
                    continue;
                }
                for (File bundle : inner) {
                    if (!bundle.getName().endsWith(".app")) {
                        continue;
                    }
                    File dst = new File(new File(varSide, app.getName()), bundle.getName());
                    if (!dst.exists() && !dst.mkdirs()) {
                        continue;
                    }
                    // Info.plist 是 SDK 读 bundle 元信息的必需品；Grace 由 IOResolver 提供
                    for (String fname : new String[]{"Info.plist", "PkgInfo", "embedded.mobileprovision"}) {
                        File src = new File(bundle, fname);
                        File d = new File(dst, fname);
                        if (src.isFile() && !d.exists()) {
                            try {
                                java.nio.file.Files.copy(src.toPath(), d.toPath(),
                                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                    mirrored++;
                }
            }
            log.info("[UNIDBG-TRACE][Engine#{}][CODESIG] mirrored {} app bundles to /var/containers side",
                engineId, mirrored);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CODESIG] mirror failed: {}", engineId, t.getMessage());
        }
    }


    private static int leIntAt(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
            | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }

    /** Grace 主二进制 open 命中计数（诊断 8.14/8.70 是否走文件读）。 */
    private final AtomicLong graceBinaryHits = new AtomicLong();
    /** "!noperm!" 读触发点 PC/LR 计数（定位 8.14/8.70 生成点）。 */
    private final Map<String, AtomicLong> nopermReadCounts = new ConcurrentHashMap<>();
    /** csops op 命中统计（诊断是否走 CS_OPS_ENTITLEMENTS_BLOB）。 */
    private final Map<String, AtomicLong> csopsOpCounts = new ConcurrentHashMap<>();
    /** indirect SYS_shared_region_check_np(294) 复用的 DyldCacheHeader 映射页。 */
    private volatile UnidbgPointer indirectSharedRegionPtr;
    /** dladdr NOT FOUND 诊断日志计数。 */
    private final java.util.concurrent.atomic.AtomicInteger dladdrMissLogCount =
        new java.util.concurrent.atomic.AtomicInteger();
    /** Code Signature Entitlements XML 缓存（供 csops op=7 回放）。 */
    private volatile byte[] entitlementsBlobXml;

    private byte[] loadEntitlementsBlob() {
        byte[] b = entitlementsBlobXml;
        if (b != null) {
            return b;
        }
        try (java.io.InputStream in = getClass().getResourceAsStream("/ms-baseline/entitlements.xml")) {
            if (in == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][CSOPS] resource /ms-baseline/entitlements.xml missing", engineId);
                return null;
            }
            b = in.readAllBytes();
            entitlementsBlobXml = b;
            log.info("[UNIDBG-TRACE][Engine#{}][CSOPS] loaded entitlements xml {}B", engineId, b.length);
            return b;
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CSOPS] load failed: {}", engineId, t.getMessage());
            return null;
        }
    }

    /** 由 seed 派生稳定的 UUID v4 大写串（版本位=4，变体位=8..b），同 seed 恒定且合法。 */
    private static String deterministicUuidV4(String seed) {
        try {
            String base = UUID.nameUUIDFromBytes(("bootsession-" + (seed == null ? "default" : seed))
                .getBytes(StandardCharsets.UTF_8)).toString().toUpperCase();
            // nameUUIDFromBytes 生成 v3（版本位=3）；改写版本位与变体位得到合法 v4 形态
            char[] ch = base.toCharArray();
            ch[14] = '4';
            int variantBits = Integer.parseInt(String.valueOf(ch[19]), 16);
            ch[19] = "89AB".charAt(variantBits & 3);
            return new String(ch);
        } catch (Throwable t) {
            return UUID.randomUUID().toString().toUpperCase();
        }
    }

    /**
     * 把模块裸名/相对路径映射成真机 dyld image name 形态：
     *   libsystem_*.dylib   -> /usr/lib/system/<name>
     *   其它 lib*.dylib     -> /usr/lib/<name>
     *   <Fw>（无扩展名）    -> /System/Library/Frameworks/<Fw>.framework/<Fw>
     *   Grace 主可执行      -> /private/var/containers/Bundle/Application/<UUID>/Grace.app/Grace
     * 已带绝对路径的原样返回（/var/containers 前缀补 /private）。
     */
    private static String mapDyldImagePath(String rawPath, String name) {
        String p = rawPath != null ? rawPath : name;
        if (p == null || p.isEmpty()) {
            return p;
        }
        if (p.startsWith("/private/")) {
            return p;
        }
        if (p.startsWith("/var/containers/Bundle/Application/")) {
            return "/private" + p;
        }
        if (p.startsWith("/")) {
            return p;
        }
        String tail = p.substring(p.lastIndexOf('/') + 1);
        if (tail.endsWith(".dylib")) {
            if (tail.startsWith("libsystem_")) {
                return "/usr/lib/system/" + tail;
            }
            return "/usr/lib/" + tail;
        }
        if ("Grace".equals(tail)) {
            return "/private/var/containers/Bundle/Application/ED4E0DC9-902A-3666-8199-9E461B89C35A/Grace.app/Grace";
        }
        // 系统框架（CoreFoundation / Foundation / UIKit ...）
        return "/System/Library/Frameworks/" + tail + ".framework/" + tail;
    }

    /** 按已加载模块的映射后路径在虚拟 FS 里创建空存根，保证 access()/fstatat() 能通过。 */
    private void seedLoadedModulePaths(Emulator<DarwinFileIO> emu) {
        try {
            String rel = activeFsTopDir();
            File root = new File(workDir, rel);
            int seeded = 0;
            for (Module m : emu.getMemory().getLoadedModules()) {
                if (!(m instanceof MachOModule)) {
                    continue;
                }
                MachOModule mm = (MachOModule) m;
                String mapped = mapDyldImagePath(mm.getPath(), mm.name);
                if (mapped == null || !mapped.startsWith("/")) {
                    continue;
                }
                File out = new File(root, mapped);
                if (out.exists()) {
                    continue;
                }
                File parent = out.getParentFile();
                if (parent != null && !parent.exists() && !parent.mkdirs()) {
                    continue;
                }
                try {
                    out.createNewFile();
                    seeded++;
                } catch (Throwable ignored) {
                }
            }
            log.info("[UNIDBG-TRACE][Engine#{}][DYLD-SEED] created {} module path stubs under {}",
                engineId, seeded, root.getAbsolutePath());
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DYLD-SEED] failed: {}", engineId, t.getMessage());
        }
    }

    private static String tryReadCString(Emulator<DarwinFileIO> emu, long addr, int maxLen) {
        try {
            byte[] raw = emu.getBackend().mem_read(addr, maxLen);
            int end = 0;
            while (end < raw.length && raw[end] != 0) {
                end++;
            }
            return new String(raw, 0, end, StandardCharsets.ISO_8859_1);
        } catch (Throwable t) {
            return "?";
        }
    }

    private static long readLittleEndian(byte[] b, int off) {
        long v = 0L;
        for (int j = 0; j < 8 && off + j < b.length; j++) {
            v |= (long) (b[off + j] & 0xff) << (8 * j);
        }
        return v;
    }

    /** 读取一段内存里所有疑似指针（宽过滤，不做堆区间收敛，供 CFData 探测）。 */
    private static java.util.List<long[]> readPointersRaw(Emulator<?> e, long addr, int len) {
        java.util.List<long[]> out = new java.util.ArrayList<>();
        byte[] raw;
        try {
            raw = e.getBackend().mem_read(addr, len);
        } catch (Throwable t) {
            return out;
        }
        for (int i = 0; i + 8 <= raw.length; i += 8) {
            long p = readLittleEndian(raw, i);
            if (p > 0x100000000L && p < 0x300000000L && (p & 7) == 0) {
                out.add(new long[]{p});
            }
        }
        return out;
    }

    /** 从 Keychain query CFDictionary 原始内存提取 ASCII 签名（含 service/account/value 特征）。 */
    static boolean isPrivilegedBindPort(int port) {
        return port > 0 && port < 1024;
    }

    static String extractKeychainKey(String rawAscii) {
        if (rawAscii == null || rawAscii.isEmpty()) {
            return "";
        }
        java.util.List<String> tokens = new java.util.ArrayList<>();
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z0-9_-]+){2,}|\\b\\d{10,20}\\b")
            .matcher(rawAscii);
        while (m.find() && tokens.size() < 4) {
            String tok = m.group();
            if (!tokens.contains(tok)) {
                tokens.add(tok);
            }
        }
        return String.join("|", tokens);
    }

    private String keychainQuerySignature(Emulator<?> e, long qPtr) {
        try {
            StringBuilder sb = new StringBuilder();
            String head = extractAscii(e.getBackend().mem_read(qPtr, 64), 120);
            if (!head.isEmpty()) {
                sb.append(head);
            }
            for (long p1 : readPointers(e, qPtr, 64)) {
                String s1 = extractAscii(e.getBackend().mem_read(p1, 128), 120);
                if (!s1.isEmpty()) {
                    sb.append('|').append(s1);
                }
            }
            String structured = extractKeychainKey(sb.toString());
            if (!structured.isEmpty()) {
                return structured;
            }
            String fallback = sb.toString().replaceAll("[^A-Za-z0-9_:\\-/=+\\.]", "");
            return fallback.length() > 80 ? fallback.substring(0, 80) : fallback;
        } catch (Throwable t) {
            return "?";
        }
    }

    private void recordSyscallFailure(int nr, long ret, String pathHint) {
        if (!msDiagEnabled()) {
            return;
        }
        String key = "nr=" + nr + (pathHint != null && !pathHint.isEmpty() ? " path=" + pathHint : "");
        long n = syscallFailCounts.computeIfAbsent(key, k -> new AtomicLong()).incrementAndGet();
        if (n <= 2L) {
            log.info("[UNIDBG-TRACE][Engine#{}][SYSCALL-FAIL] {} ret={} count={}", engineId, key, ret, n);
        }
    }

    /**
     * 诊断：在 "!notset!" 字符串常量（Grace+0x20b3a9c0 -> 运行地址 0x120b3a9c0）上挂只读 ReadHook，
     * 打印所有读取该占位符的 PC/LR 偏移（去重 + 计数），用于定位哪些采集器在模拟器里取不到值。
     */
    private final AtomicBoolean notSetHookInstalled = new AtomicBoolean(false);
    private final AtomicBoolean notSetCopyScanDone = new AtomicBoolean(false);

    private void installNotSetReadHook(Emulator<DarwinFileIO> emu) {
        if (!msDiagEnabled()) {
            return;
        }
        if (!notSetHookInstalled.compareAndSet(false, true)) {
            return;
        }
        try {
            long base = graceBase();
            final long target = base + 0x20b3a9c0L;
            String probe = "";
            try {
                byte[] b = emu.getBackend().mem_read(target, 9);
                probe = new String(b, StandardCharsets.ISO_8859_1);
            } catch (Throwable ignored) {
            }
            if (!probe.isEmpty() && !probe.startsWith("!notset!")) {
                log.warn("[UNIDBG-TRACE][Engine#{}][NOTSET] probe@0x{} unexpected='{}' (expect !notset!), skip",
                    engineId, Long.toHexString(target), probe);
                return;
            }
            emu.getBackend().hook_add_new(new ReadHook() {
                @Override
                public void onAttach(UnHook unHook) {
                }

                @Override
                public void detach() {
                }

                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    try {
                        long pc = 0L;
                        long lr = 0L;
                        try {
                            Number pcNum = backend.reg_read(Arm64Const.UC_ARM64_REG_PC);
                            Number lrNum = backend.reg_read(Arm64Const.UC_ARM64_REG_LR);
                            pc = pcNum != null ? pcNum.longValue() : 0L;
                            lr = lrNum != null ? lrNum.longValue() : 0L;
                        } catch (Throwable t) {
                            log.info("[UNIDBG-TRACE][Engine#{}][NOTSET] reg_read failed: {}", engineId, t.toString());
                        }
                        String key = "pc=0x" + Long.toHexString(pc) + " lr=0x" + Long.toHexString(lr);
                        long n = notSetReadCounts.computeIfAbsent(key, k -> new AtomicLong()).incrementAndGet();
                        if (n == 1L) {
                            log.info("[UNIDBG-TRACE][Engine#{}][NOTSET] read@0x{} size={} {}",
                                engineId, Long.toHexString(address), size, key);
                        }
                    } catch (Throwable t) {
                        log.info("[UNIDBG-TRACE][Engine#{}][NOTSET] hook error: {}", engineId, t.toString());
                    }
                }
            }, target, target + 8, null);
            log.info("[UNIDBG-TRACE][Engine#{}][NOTSET] read hook installed at 0x{} (probe='{}')",
                engineId, Long.toHexString(target), probe);
            // 同时给 "!noperm!" 挂读钩（Grace+0x20b3a9d8）：定位 8.14/8.70 的 !noperm! 生成点
            final long nopermTarget = base + 0x20b3a9d8L;
            String nopermProbe = "";
            try {
                byte[] b = emu.getBackend().mem_read(nopermTarget, 9);
                nopermProbe = new String(b, StandardCharsets.ISO_8859_1);
            } catch (Throwable ignored) {
            }
            if (!nopermProbe.isEmpty() && !nopermProbe.startsWith("!noperm!")) {
                log.warn("[UNIDBG-TRACE][Engine#{}][NOPERM] probe@0x{} unexpected='{}' skip",
                    engineId, Long.toHexString(nopermTarget), nopermProbe);
            } else {
                emu.getBackend().hook_add_new(new ReadHook() {
                    @Override
                    public void onAttach(UnHook unHook) {
                    }

                    @Override
                    public void detach() {
                    }

                    @Override
                    public void hook(Backend backend, long address, int size, Object user) {
                        try {
                            long pc = 0L;
                            long lr = 0L;
                            try {
                                Number pcNum = backend.reg_read(Arm64Const.UC_ARM64_REG_PC);
                                Number lrNum = backend.reg_read(Arm64Const.UC_ARM64_REG_LR);
                                pc = pcNum != null ? pcNum.longValue() : 0L;
                                lr = lrNum != null ? lrNum.longValue() : 0L;
                            } catch (Throwable ignored) {
                            }
                            String key = "pc=0x" + Long.toHexString(pc) + " lr=0x" + Long.toHexString(lr);
                            long n = nopermReadCounts.computeIfAbsent(key, k -> new AtomicLong()).incrementAndGet();
                            if (n == 1L) {
                                log.info("[UNIDBG-TRACE][Engine#{}][NOPERM] read@0x{} size={} {}",
                                    engineId, Long.toHexString(address), size, key);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }, nopermTarget, nopermTarget + 8, null);
                log.info("[UNIDBG-TRACE][Engine#{}][NOPERM] read hook installed at 0x{} (probe='{}')",
                    engineId, Long.toHexString(nopermTarget), nopermProbe);
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][NOTSET] install failed: {}", engineId, t.toString());
        }
    }

    /** 诊断：在可写内存（堆/数据段）里搜 "!notset!" 副本，判断占位符是否来自 init 期拷贝。 */
    private void scanNotSetCopies(Emulator<DarwinFileIO> emu) {
        if (!msDiagEnabled() || !notSetCopyScanDone.compareAndSet(false, true)) {
            return;
        }
        try {
            final byte[] needle = "!notset!".getBytes(StandardCharsets.ISO_8859_1);
            int found = 0;
            StringBuilder hits = new StringBuilder();
            for (com.github.unidbg.memory.MemoryMap map : emu.getMemory().getMemoryMap()) {
                if ((map.prot & 2) == 0 || map.size <= 0 || map.size > 512L * 1024 * 1024) {
                    continue;
                }
                long step = 1024L * 1024;
                for (long off = 0; off < map.size && found < 40; off += step) {
                    int chunk = (int) Math.min(step, map.size - off);
                    byte[] data;
                    try {
                        data = emu.getBackend().mem_read(map.base + off, chunk);
                    } catch (Throwable t) {
                        break;
                    }
                    for (int i = 0; i + needle.length <= data.length && found < 40; i++) {
                        boolean ok = true;
                        for (int j = 0; j < needle.length; j++) {
                            if (data[i + j] != needle[j]) {
                                ok = false;
                                break;
                            }
                        }
                        if (ok) {
                            long addr = map.base + off + i;
                            hits.append(String.format(" 0x%x", addr));
                            found++;
                        }
                    }
                }
            }
            log.info("[UNIDBG-TRACE][Engine#{}][NOTSET-SCAN] writable copies={}{}", engineId, found,
                found > 0 ? hits.toString() : "");
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][NOTSET-SCAN] failed: {}", engineId, t.toString());
        }
    }

    /** 诊断：在 libc _sysctlbyname 入口挂只读 CodeHook，记录被查询的键名（含失败键）。 */
    private void installSysctlNameTraceHook(Emulator<DarwinFileIO> emu) {
        if (!msDiagEnabled()) {
            return;
        }
        try {
            for (Module m : emu.getMemory().getLoadedModules()) {
                Symbol sym = m.findSymbolByName("_sysctlbyname", false);
                if (sym == null) {
                    continue;
                }
                final long addr = sym.getAddress();
                emu.getBackend().hook_add_new(new CodeHook() {
                    @Override
                    public void onAttach(UnHook unHook) {
                    }

                    @Override
                    public void detach() {
                    }

                    @Override
                    public void hook(Backend backend, long address, int size, Object user) {
                        try {
                            EditableArm64RegisterContext ctx = emu.getContext();
                            long namePtr = ctx.getLongArg(0);
                            String name = tryReadAsciiString(emu, namePtr, 64);
                            if (name != null && !name.isEmpty()) {
                                long n = sysctlNameHits.computeIfAbsent(name, k -> new AtomicLong()).incrementAndGet();
                                if (n == 1L) {
                                    log.info("[UNIDBG-TRACE][Engine#{}][SYSCTL-NAME] {} caller={}",
                                        engineId, name,
                                        describeAddress(emu, ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L));
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }, addr, addr + 4, null);
                log.info("[UNIDBG-TRACE][Engine#{}][SYSCTL-NAME] _sysctlbyname trace installed @0x{} ({})",
                    engineId, Long.toHexString(addr), m.name);
                break;
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SYSCTL-NAME] install failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * sysctlbyname 名字路由已整体迁移至 ARM64SyscallHandler 的 SYS___sysctl(202) NAME2OID + OID 应答：
     * 避免对 libsystem_c.dylib 的 _sysctlbyname 使用 Inline Hook（会覆写入口指令为 ldr x17,#8; br x17，
     * 导致 0x113420538 扫描置位 x-gorgon bit 6 / 0x40）。
     */
    private void installSysctlByNameRouter(Emulator<DarwinFileIO> emu) {
        log.info("[UNIDBG-TRACE][Engine#{}][SYSCTL-BYNAME] routed via clean SYS___sysctl(202) NAME2OID (no inline hook)",
            engineId);
    }

    /** 打印本轮诊断全量清单（未解析桩命中 / sysctl 未处理与失败键 / "!notset!" 读触发点）。 */
    public void logDiagSummary(String reason) {
        if (!msDiagEnabled()) {
            return;
        }
        try {
            StringBuilder sb = new StringBuilder();
            if (!stubCallCounts.isEmpty()) {
                sb.append("\n[STUB-HITS]");
                for (Map.Entry<String, AtomicLong> e : stubCallCounts.entrySet()) {
                    sb.append("\n  ").append(e.getKey()).append(" x").append(e.getValue().get());
                    Map<String, AtomicLong> callers = stubCallerCounts.get(e.getKey());
                    if (callers != null) {
                        synchronized (callers) {
                            for (Map.Entry<String, AtomicLong> c : callers.entrySet()) {
                                sb.append("\n    caller=").append(c.getKey()).append(" x").append(c.getValue().get());
                            }
                        }
                    }
                }
            }
            if (!sysctlUnhandledCounts.isEmpty() || !sysctlFailedCounts.isEmpty() || !sysctlNameHits.isEmpty()) {
                sb.append("\n[SYSCTL]");
                if (!sysctlNameHits.isEmpty()) {
                    sb.append("\n  names=").append(sysctlNameHits);
                }
                if (!sysctlUnhandledCounts.isEmpty()) {
                    sb.append("\n  unhandled=").append(sysctlUnhandledCounts);
                }
                if (!sysctlFailedCounts.isEmpty()) {
                    sb.append("\n  failed=").append(sysctlFailedCounts);
                }
            }
            if (!notSetReadCounts.isEmpty()) {
                sb.append("\n[NOTSET-READS]");
                for (Map.Entry<String, AtomicLong> e : notSetReadCounts.entrySet()) {
                    sb.append("\n  ").append(e.getKey()).append(" x").append(e.getValue().get());
                }
            }
            if (!name2oidKeys.isEmpty()) {
                sb.append("\n[NAME2OID] ").append(name2oidKeys);
            }
            if (dyldCountCalls.get() > 0 || dyldNameCalls.get() > 0) {
                sb.append("\n[DYLD] count_calls=").append(dyldCountCalls.get())
                    .append(" name_calls=").append(dyldNameCalls.get())
                    .append(" unique_indexes=").append(dyldNameIndexes.size())
                    .append(" samples=").append(dyldNameSamples.subList(0, Math.min(50, dyldNameSamples.size())));
            }
            log.info("[UNIDBG-TRACE][Engine#{}][DIAG-SUMMARY] {} {}", engineId, reason,
                sb.length() == 0 ? "(no hits)" : sb.toString());
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DIAG-SUMMARY] failed: {}", engineId, t.toString());
        }
    }

    private void installObjcTelemetryShims(Emulator<DarwinFileIO> emu, ObjC objc) {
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
            log.warn("[UNIDBG-TRACE][Engine#{}][HOOK-WARN] Telemetry stub setup warning: {}",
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

    /**
     * iOS 8+ UIScreen 属性：MetaSec 后台指纹采集线程会调用 -[UIScreen nativeBounds] / -[UIScreen nativeScale]，
     * unidbg 内置 iOS 7.1 UIKit 没有这两个 selector，缺实现会抛 NSInvalidArgumentException → abort，
     * 同时屏幕指纹采集残缺（到不了真机 x-medusa 稳态长度）。
     * 返回值对齐真机 iPhone13,2：nativeBounds = CGRect(0,0,1170,2532)，nativeScale = 3.0。
     * 注意 arm64 Apple ABI：CGRect 是 4 个 double 的 HFA，按 d0..d3 返回（不是 x8 间接返回）。
     */
    private void installUIKitScreenShims(Emulator<DarwinFileIO> emu, ObjC objc) {
        try {
            Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
            Symbol classAddMethod = libobjc != null ? libobjc.findSymbolByName("_class_addMethod") : null;
            ObjcClass uiScreenCls = objc.lookUpClass("UIScreen");
            if (classAddMethod == null || uiScreenCls == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][UIKIT-SHIM] UIScreen/class_addMethod unavailable (cls={}, addMethod={})",
                    engineId, uiScreenCls != null, classAddMethod != null);
                return;
            }

            // -[UIScreen nativeBounds] -> {0, 0, 1170, 2532} in d0..d3
            UnidbgPointer nativeBoundsImp = emu.getSvcMemory().allocate(48, "uiscreen_nativeBounds");
            nativeBoundsImp.setInt(0, 0x2f00e400);  // movi d0, #0        (origin.x)
            nativeBoundsImp.setInt(4, 0x2f00e401);  // movi d1, #0        (origin.y)
            nativeBoundsImp.setInt(8, 0x5c000082);  // ldr d2, [pc, #16]  (size.width  = 1170.0 @ +0x18)
            nativeBoundsImp.setInt(12, 0x5c0000a3); // ldr d3, [pc, #20]  (size.height = 2532.0 @ +0x20)
            nativeBoundsImp.setInt(16, 0xd65f03c0); // ret
            nativeBoundsImp.setInt(20, 0xd503201f); // nop
            nativeBoundsImp.setLong(24, Double.doubleToRawLongBits(1170.0));
            nativeBoundsImp.setLong(32, Double.doubleToRawLongBits(2532.0));
            com.github.unidbg.memory.MemoryBlock boundsTypes = emu.getMemory().malloc(48, true);
            boundsTypes.getPointer().setString(0, "{CGRect={CGPoint=dd}{CGSize=dd}}16@0:8");
            int addedBounds = classAddMethod.call(emu, uiScreenCls.getPointer(),
                objc.registerName("nativeBounds"), nativeBoundsImp, boundsTypes.getPointer()).intValue();

            // -[UIScreen nativeScale] -> 3.0 in d0
            UnidbgPointer nativeScaleImp = emu.getSvcMemory().allocate(24, "uiscreen_nativeScale");
            nativeScaleImp.setInt(0, 0x5c000080);  // ldr d0, [pc, #16]  (3.0 @ +0x10)
            nativeScaleImp.setInt(4, 0xd65f03c0);  // ret
            nativeScaleImp.setInt(8, 0xd503201f);  // nop
            nativeScaleImp.setInt(12, 0xd503201f); // nop
            nativeScaleImp.setLong(16, Double.doubleToRawLongBits(3.0));
            com.github.unidbg.memory.MemoryBlock scaleTypes = emu.getMemory().malloc(16, true);
            scaleTypes.getPointer().setString(0, "d16@0:8");
            int addedScale = classAddMethod.call(emu, uiScreenCls.getPointer(),
                objc.registerName("nativeScale"), nativeScaleImp, scaleTypes.getPointer()).intValue();

            // -[UIScreen brightness] -> 0.5 in d0（MetaSec 采集线程紧接着 nativeBounds 之后采集屏幕亮度，
            // 缺失同样会 NSInvalidArgumentException -> abort；真机亮度范围 0..1，取中间值 0.5）
            UnidbgPointer brightnessImp = emu.getSvcMemory().allocate(24, "uiscreen_brightness");
            brightnessImp.setInt(0, 0x5c000080);  // ldr d0, [pc, #16]  (0.5 @ +0x10)
            brightnessImp.setInt(4, 0xd65f03c0);  // ret
            brightnessImp.setInt(8, 0xd503201f);  // nop
            brightnessImp.setInt(12, 0xd503201f); // nop
            brightnessImp.setLong(16, Double.doubleToRawLongBits(0.5));
            com.github.unidbg.memory.MemoryBlock brightnessTypes = emu.getMemory().malloc(16, true);
            brightnessTypes.getPointer().setString(0, "d16@0:8");
            int addedBrightness = classAddMethod.call(emu, uiScreenCls.getPointer(),
                objc.registerName("brightness"), brightnessImp, brightnessTypes.getPointer()).intValue();

            // -[UIScreen bounds] -> {0, 0, 390, 844}（unidbg iOS 7.1 UIKit 默认返回 768x1024 -> MetaSec f4 2.16/12.1.1.7 露馅）
            UnidbgPointer boundsImp = emu.getSvcMemory().allocate(48, "uiscreen_bounds");
            boundsImp.setInt(0, 0x2f00e400);  // movi d0, #0
            boundsImp.setInt(4, 0x2f00e401);  // movi d1, #0
            boundsImp.setInt(8, 0x5c000082);  // ldr d2, [pc, #16]
            boundsImp.setInt(12, 0x5c0000a3); // ldr d3, [pc, #20]
            boundsImp.setInt(16, 0xd65f03c0); // ret
            boundsImp.setInt(20, 0xd503201f); // nop
            boundsImp.setLong(24, Double.doubleToRawLongBits(390.0));
            boundsImp.setLong(32, Double.doubleToRawLongBits(844.0));
            // NOTE: bounds = {0,0,390,844} matches iPhone 12 (iPhone12,1) logical resolution (390×844pt @3x = 1170×2532px).
            Symbol classReplaceScreen = libobjc != null ? libobjc.findSymbolByName("_class_replaceMethod") : null;
            int replacedBounds = classReplaceScreen != null
                ? classReplaceScreen.call(emu, uiScreenCls.getPointer(), objc.registerName("bounds"),
                    boundsImp, boundsTypes.getPointer()).intValue()
                : classAddMethod.call(emu, uiScreenCls.getPointer(), objc.registerName("bounds"),
                    boundsImp, boundsTypes.getPointer()).intValue();

            // -[UIScreen scale] -> 3.0
            UnidbgPointer scaleImp = emu.getSvcMemory().allocate(24, "uiscreen_scale");
            scaleImp.setInt(0, 0x5c000080);  // ldr d0, [pc, #16]  (3.0 @ +0x10)
            scaleImp.setInt(4, 0xd65f03c0);  // ret
            scaleImp.setInt(8, 0xd503201f);  // nop
            scaleImp.setInt(12, 0xd503201f); // nop
            scaleImp.setLong(16, Double.doubleToRawLongBits(3.0));
            int replacedScale = classReplaceScreen != null
                ? classReplaceScreen.call(emu, uiScreenCls.getPointer(), objc.registerName("scale"),
                    scaleImp, scaleTypes.getPointer()).intValue()
                : classAddMethod.call(emu, uiScreenCls.getPointer(), objc.registerName("scale"),
                    scaleImp, scaleTypes.getPointer()).intValue();

            log.info("[UNIDBG-TRACE][Engine#{}][UIKIT-SHIM] UIScreen nativeBounds={} nativeScale={} brightness={} added(bounds={}, scale={}, brightness={}) replacedBounds={} replacedScale={}",
                engineId, "{0,0,1170,2532}", 3.0, 0.5, addedBounds, addedScale, addedBrightness, replacedBounds, replacedScale);

            // +[UIScreen screens] -> @[[UIScreen mainScreen]]，以及 -[UIScreen isCaptured] / mirroredScreen
            // MetaSec 后台采集线程 (0x113466010 -> 0x1133e66bc) 查询屏幕数量与录屏/投屏状态
            ObjcClass uiScreenMeta = uiScreenCls.getMeta();
            ObjcClass nsArrayCls = objc.lookUpClass("NSArray");
            Module cfMod = emu.getMemory().findModule("CoreFoundation");
            Symbol cfRetain = cfMod != null ? cfMod.findSymbolByName("_CFRetain", false) : null;
            if (uiScreenMeta != null && nsArrayCls != null) {
                ObjcObject mainScr = uiScreenCls.callObjc("mainScreen");
                ObjcObject scrArr = mainScr != null ? nsArrayCls.callObjc("arrayWithObject:", mainScr) : nsArrayCls.callObjc("array");
                if (scrArr != null) {
                    long arrPeer = UnidbgPointer.nativeValue(scrArr.getPointer());
                    if (cfRetain != null) {
                        for (int i = 0; i < 8; i++) cfRetain.call(emu, arrPeer);
                    }
                    UnidbgPointer screensImp = emu.getSvcMemory().allocate(24, "uiscreen_screens");
                    screensImp.setInt(0, 0x58000040); // ldr x0, [pc, #8]
                    screensImp.setInt(4, 0xd65f03c0); // ret
                    screensImp.setLong(8, arrPeer);
                    com.github.unidbg.memory.MemoryBlock objTypes = emu.getMemory().malloc(16, true);
                    objTypes.getPointer().setString(0, "@16@0:8");
                    int addedScreens = classAddMethod.call(emu, uiScreenMeta.getPointer(),
                        objc.registerName("screens"), screensImp, objTypes.getPointer()).intValue();
                    log.info("[UNIDBG-TRACE][Engine#{}][UIKIT-SHIM] +[UIScreen screens] added={}", engineId, addedScreens);
                }
            }
            // -[UIScreen isCaptured] -> NO (0), -[UIScreen mirroredScreen] -> nil (0)
            UnidbgPointer retZeroImp = emu.getSvcMemory().allocate(16, "uikit_ret_zero");
            retZeroImp.setInt(0, 0xd2800000); // mov x0, #0
            retZeroImp.setInt(4, 0xd65f03c0); // ret
            com.github.unidbg.memory.MemoryBlock zeroTypes = emu.getMemory().malloc(16, true);
            zeroTypes.getPointer().setString(0, "@16@0:8");
            classAddMethod.call(emu, uiScreenCls.getPointer(), objc.registerName("isCaptured"), retZeroImp, zeroTypes.getPointer());
            classAddMethod.call(emu, uiScreenCls.getPointer(), objc.registerName("mirroredScreen"), retZeroImp, zeroTypes.getPointer());

            // -[CTCarrier allowsVOIP] -> YES (1)：MetaSec 后台上报采集线程 (0x1134bebb8 -> 0x1134beee4 -> 0x113495838)
            // 组装 /ri/report 采集体时调用 -[CTCarrier allowsVOIP]，unidbg 内置 CoreTelephony 缺该 selector 会抛 NSException abort。
            ObjcClass ctCarrierCls = objc.lookUpClass("CTCarrier");
            if (ctCarrierCls != null) {
                UnidbgPointer allowsVoipImp = emu.getSvcMemory().allocate(16, "ctcarrier_allowsVOIP");
                allowsVoipImp.setInt(0, 0x52800020); // mov w0, #1 (YES)
                allowsVoipImp.setInt(4, 0xd65f03c0); // ret
                com.github.unidbg.memory.MemoryBlock boolTypes = emu.getMemory().malloc(16, true);
                boolTypes.getPointer().setString(0, "B16@0:8");
                int addedVoip = classAddMethod.call(emu, ctCarrierCls.getPointer(),
                    objc.registerName("allowsVOIP"), allowsVoipImp, boolTypes.getPointer()).intValue();
                // 对齐无 SIM 卡设备基线（Query 中 carrier=&mcc_mnc=&sim_region= 且 fid=31 == 0）
                Symbol ctReplace = libobjc.findSymbolByName("_class_replaceMethod");
                if (ctReplace != null && !"false".equalsIgnoreCase(System.getProperty("dtrait.emptySim", "true"))) {
                    ctReplace.call(emu, ctCarrierCls.getPointer(), objc.registerName("carrierName"), retZeroImp, zeroTypes.getPointer());
                    ctReplace.call(emu, ctCarrierCls.getPointer(), objc.registerName("mobileCountryCode"), retZeroImp, zeroTypes.getPointer());
                    ctReplace.call(emu, ctCarrierCls.getPointer(), objc.registerName("mobileNetworkCode"), retZeroImp, zeroTypes.getPointer());
                    ctReplace.call(emu, ctCarrierCls.getPointer(), objc.registerName("isoCountryCode"), retZeroImp, zeroTypes.getPointer());
                }
                log.info("[UNIDBG-TRACE][Engine#{}][UIKIT-SHIM] CTCarrier allowsVOIP=YES added={} emptySim=true", engineId, addedVoip);
            }
            // -[UIDevice isMultitaskingSupported] 等设备属性：MetaSec /ri/report 采集线程查询，
            // class_addMethod 仅在缺失时补充，不会覆盖 unidbg 已有实现。
            ObjcClass uiDeviceCls = objc.lookUpClass("UIDevice");
            if (uiDeviceCls != null) {
                UnidbgPointer yesImp = emu.getSvcMemory().allocate(16, "uidevice_yes");
                yesImp.setInt(0, 0x52800020); // mov w0, #1
                yesImp.setInt(4, 0xd65f03c0); // ret
                UnidbgPointer noImp = emu.getSvcMemory().allocate(16, "uidevice_no");
                noImp.setInt(0, 0x52800000); // mov w0, #0
                noImp.setInt(4, 0xd65f03c0); // ret
                UnidbgPointer noopImp = emu.getSvcMemory().allocate(16, "uidevice_noop");
                noopImp.setInt(0, 0xd65f03c0); // ret
                com.github.unidbg.memory.MemoryBlock boolTypes = emu.getMemory().malloc(16, true);
                boolTypes.getPointer().setString(0, "B16@0:8");
                com.github.unidbg.memory.MemoryBlock voidBoolTypes = emu.getMemory().malloc(16, true);
                voidBoolTypes.getPointer().setString(0, "v20@0:8B16");
                int addedMulti = classAddMethod.call(emu, uiDeviceCls.getPointer(),
                    objc.registerName("isMultitaskingSupported"), yesImp, boolTypes.getPointer()).intValue();
                classAddMethod.call(emu, uiDeviceCls.getPointer(),
                    objc.registerName("isProximityMonitoringEnabled"), noImp, boolTypes.getPointer());
                classAddMethod.call(emu, uiDeviceCls.getPointer(),
                    objc.registerName("proximityState"), noImp, boolTypes.getPointer());
                classAddMethod.call(emu, uiDeviceCls.getPointer(),
                    objc.registerName("isGeneratingDeviceOrientationNotifications"), noImp, boolTypes.getPointer());
                classAddMethod.call(emu, uiDeviceCls.getPointer(),
                    objc.registerName("setProximityMonitoringEnabled:"), noopImp, voidBoolTypes.getPointer());
                classAddMethod.call(emu, uiDeviceCls.getPointer(),
                    objc.registerName("setBatteryMonitoringEnabled:"), noopImp, voidBoolTypes.getPointer());
                // 对齐真机 iPhone 12 电池状态（UIDeviceBatteryStateFull=3，匹配 fid=17 {"1":3,"2":1.0}）
                // 及真实 iOS 版本 16.1.1（避免 unidbg 默认返回 iOS 7.1.2）
                UnidbgPointer batteryStateImp = emu.getSvcMemory().allocate(16, "uidevice_battery_state");
                batteryStateImp.setInt(0, 0x52800060); // mov w0, #3
                batteryStateImp.setInt(4, 0xd65f03c0); // ret
                com.github.unidbg.memory.MemoryBlock longTypes = emu.getMemory().malloc(16, true);
                longTypes.getPointer().setString(0, "q16@0:8");
                Symbol classReplace = libobjc.findSymbolByName("_class_replaceMethod");
                if (classReplace != null) {
                    classReplace.call(emu, uiDeviceCls.getPointer(),
                        objc.registerName("batteryState"), batteryStateImp, longTypes.getPointer());
                    String targetOsVer = System.getProperty("dtrait.osVersion", "16.1.1");
                    NSString osVerStr = objc.newString(targetOsVer);
                    NSString sysNameStr = objc.newString("iOS");
                    NSString modelStr = objc.newString("iPhone");
                    if (osVerStr != null && sysNameStr != null && modelStr != null) {
                        long osVerPeer = UnidbgPointer.nativeValue(osVerStr.getPointer());
                        long sysNamePeer = UnidbgPointer.nativeValue(sysNameStr.getPointer());
                        long modelPeer = UnidbgPointer.nativeValue(modelStr.getPointer());
                        if (cfRetain != null) {
                            for (int r = 0; r < 8; r++) {
                                cfRetain.call(emu, osVerPeer);
                                cfRetain.call(emu, sysNamePeer);
                                cfRetain.call(emu, modelPeer);
                            }
                        }
                        com.github.unidbg.memory.MemoryBlock objTypes = emu.getMemory().malloc(16, true);
                        objTypes.getPointer().setString(0, "@16@0:8");
                        UnidbgPointer osVerImp = emu.getSvcMemory().allocate(24, "uidevice_system_version");
                        osVerImp.setInt(0, 0x58000040);
                        osVerImp.setInt(4, 0xd65f03c0);
                        osVerImp.setLong(8, osVerPeer);
                        UnidbgPointer sysNameImp = emu.getSvcMemory().allocate(24, "uidevice_system_name");
                        sysNameImp.setInt(0, 0x58000040);
                        sysNameImp.setInt(4, 0xd65f03c0);
                        sysNameImp.setLong(8, sysNamePeer);
                        UnidbgPointer modelImp = emu.getSvcMemory().allocate(24, "uidevice_model");
                        modelImp.setInt(0, 0x58000040);
                        modelImp.setInt(4, 0xd65f03c0);
                        modelImp.setLong(8, modelPeer);
                        classReplace.call(emu, uiDeviceCls.getPointer(),
                            objc.registerName("systemVersion"), osVerImp, objTypes.getPointer());
                        classReplace.call(emu, uiDeviceCls.getPointer(),
                            objc.registerName("systemName"), sysNameImp, objTypes.getPointer());
                        classReplace.call(emu, uiDeviceCls.getPointer(),
                            objc.registerName("model"), modelImp, objTypes.getPointer());
                        // -[UIDevice name] -> "iPhone"（unidbg iOS 7.1 UIKit 默认 "iPhone5S" -> f4 12.1.1.4 露馅）
                        NSString nameStr = objc.newString("iPhone");
                        if (nameStr != null) {
                            long namePeer = UnidbgPointer.nativeValue(nameStr.getPointer());
                            if (cfRetain != null) {
                                for (int r = 0; r < 8; r++) cfRetain.call(emu, namePeer);
                            }
                            UnidbgPointer nameImp = emu.getSvcMemory().allocate(24, "uidevice_name");
                            nameImp.setInt(0, 0x58000040);
                            nameImp.setInt(4, 0xd65f03c0);
                            nameImp.setLong(8, namePeer);
                            classReplace.call(emu, uiDeviceCls.getPointer(),
                                objc.registerName("name"), nameImp, objTypes.getPointer());
                        }
                        // -[UIDevice batteryLevel] -> 1.0f（ARM64 float 返回值在 s0；fmov s0, #1.0 = 0x1E2E1000）
                        UnidbgPointer batteryLevelImp = emu.getSvcMemory().allocate(16, "uidevice_battery_level");
                        batteryLevelImp.setInt(0, 0x1e2e1000); // fmov s0, #1.0
                        batteryLevelImp.setInt(4, 0xd65f03c0); // ret
                        com.github.unidbg.memory.MemoryBlock floatTypes = emu.getMemory().malloc(16, true);
                        floatTypes.getPointer().setString(0, "f16@0:8");
                        classReplace.call(emu, uiDeviceCls.getPointer(),
                            objc.registerName("batteryLevel"), batteryLevelImp, floatTypes.getPointer());
                        // -[UIDevice identifierForVendor] -> 自定义 _DTrIDFV 实例（section 3 占位符根因）
                        // 注意：不能全局 replace [NSUUID UUIDString]——MetaSec 内部大量使用 NSUUID 生成 session/request ID，
                        // 全局替换会让所有 UUID 返回固定值，导致 SDK 认为是重复请求而跳过 /ri/report 上报。
                        // 正确做法：创建 _DTrIDFV 子类，只在该类上添加 UUIDString，返回其实例。
                        String idfvStr = System.getProperty("dtrait.idfv",
                            UUID.nameUUIDFromBytes(("idfv-" + workDir.getAbsolutePath()).getBytes(StandardCharsets.UTF_8))
                                .toString().toUpperCase());
                        NSString idfvNS = objc.newString(idfvStr);
                        if (idfvNS != null && classAddMethod != null) {
                            long idfvPeer = UnidbgPointer.nativeValue(idfvNS.getPointer());
                            if (cfRetain != null) {
                                for (int r = 0; r < 8; r++) cfRetain.call(emu, idfvPeer);
                            }
                            // 创建私有子类 _DTrIDFV : NSObject，只给该类添加 UUIDString 方法
                            ObjcClass nsObj2 = objc.lookUpClass("NSObject");
                            Symbol allocPairS = libobjc.findSymbolByName("_objc_allocateClassPair");
                            Symbol regPairS = libobjc.findSymbolByName("_objc_registerClassPair");
                            if (allocPairS != null && regPairS != null && nsObj2 != null) {
                                com.github.unidbg.memory.MemoryBlock nameBlk = emu.getMemory().malloc(32, true);
                                nameBlk.getPointer().setString(0, "_DTrIDFV");
                                long fakeCls = allocPairS.call(emu, nsObj2.getPointer(), nameBlk.getPointer(), 0L).longValue();
                                if (fakeCls != 0L) {
                                    regPairS.call(emu, fakeCls);
                                    ObjcClass idfvCls = objc.lookUpClass("_DTrIDFV");
                                    if (idfvCls != null) {
                                        // -[_DTrIDFV UUIDString] -> 固定 NSString（只影响 _DTrIDFV 实例）
                                        UnidbgPointer uuidStrImp = emu.getSvcMemory().allocate(24, "dtridfv_uuidstring");
                                        uuidStrImp.setInt(0, 0x58000040);  // ldr x0, [pc, #8]
                                        uuidStrImp.setInt(4, 0xd65f03c0);  // ret
                                        uuidStrImp.setLong(8, idfvPeer);
                                        classAddMethod.call(emu, idfvCls.getPointer(),
                                            objc.registerName("UUIDString"), uuidStrImp, objTypes.getPointer());
                                        // 实例化 _DTrIDFV，以 idfv-alloc 保活
                                        ObjcObject idfvInst = idfvCls.callObjc("alloc");
                                        if (idfvInst != null) {
                                            long instPeer = UnidbgPointer.nativeValue(idfvInst.getPointer());
                                            if (cfRetain != null) {
                                                for (int r = 0; r < 8; r++) cfRetain.call(emu, instPeer);
                                            }
                                            UnidbgPointer idfvImp = emu.getSvcMemory().allocate(24, "uidevice_idfv");
                                            idfvImp.setInt(0, 0x58000040);
                                            idfvImp.setInt(4, 0xd65f03c0);
                                            idfvImp.setLong(8, instPeer);
                                            classReplace.call(emu, uiDeviceCls.getPointer(),
                                                objc.registerName("identifierForVendor"), idfvImp, objTypes.getPointer());
                                            log.info("[UNIDBG-TRACE][Engine#{}][UIKIT-SHIM] UIDevice identifierForVendor -> _DTrIDFV(UUIDString={})",
                                                engineId, idfvStr);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                log.info("[UNIDBG-TRACE][Engine#{}][UIKIT-SHIM] UIDevice isMultitaskingSupported=YES added={}", engineId, addedMulti);
            }
            // -[NSProcessInfo isiOSAppOnMac] 等 iOS 14+ 属性：覆写 SystemVersion.plist 为 16.1.1 后，
            // MetaSec /ri/report 采集线程会进入真实 iOS 14+ 路径并查询这些属性；unidbg 内置 iOS 7.1 Foundation 缺失会导致崩溃。
            ObjcClass procInfoCls = objc.lookUpClass("NSProcessInfo");
            if (procInfoCls != null) {
                UnidbgPointer piNoImp = emu.getSvcMemory().allocate(16, "procinfo_no");
                piNoImp.setInt(0, 0x52800000); // mov w0, #0
                piNoImp.setInt(4, 0xd65f03c0); // ret
                UnidbgPointer piZeroLongImp = emu.getSvcMemory().allocate(16, "procinfo_zero_q");
                piZeroLongImp.setInt(0, 0xd2800000); // mov x0, #0
                piZeroLongImp.setInt(4, 0xd65f03c0); // ret
                com.github.unidbg.memory.MemoryBlock piBoolTypes = emu.getMemory().malloc(16, true);
                piBoolTypes.getPointer().setString(0, "B16@0:8");
                com.github.unidbg.memory.MemoryBlock piLongTypes = emu.getMemory().malloc(16, true);
                piLongTypes.getPointer().setString(0, "q16@0:8");
                classAddMethod.call(emu, procInfoCls.getPointer(),
                    objc.registerName("isiOSAppOnMac"), piNoImp, piBoolTypes.getPointer());
                classAddMethod.call(emu, procInfoCls.getPointer(),
                    objc.registerName("isMacCatalystApp"), piNoImp, piBoolTypes.getPointer());
                classAddMethod.call(emu, procInfoCls.getPointer(),
                    objc.registerName("isLowPowerModeEnabled"), piNoImp, piBoolTypes.getPointer());
                classAddMethod.call(emu, procInfoCls.getPointer(),
                    objc.registerName("thermalState"), piZeroLongImp, piLongTypes.getPointer());
                // operatingSystemVersion -> {16, 1, 1} (ARM64 24B struct returned via x8)
                UnidbgPointer osStructImp = emu.getSvcMemory().allocate(40, "procinfo_os_ver");
                osStructImp.setInt(0x00, 0xb40000e8); // cbz x8, +0x1c (ret)
                osStructImp.setInt(0x04, 0xd2800209); // mov x9, #16
                osStructImp.setInt(0x08, 0xd280002a); // mov x10, #1
                osStructImp.setInt(0x0c, 0xf9000109); // str x9, [x8]
                osStructImp.setInt(0x10, 0xf900050a); // str x10, [x8, #8]
                osStructImp.setInt(0x14, 0xf900090a); // str x10, [x8, #16]
                osStructImp.setInt(0x18, 0xd65f03c0); // ret
                com.github.unidbg.memory.MemoryBlock piStructTypes = emu.getMemory().malloc(24, true);
                piStructTypes.getPointer().setString(0, "{?=qqq}16@0:8");
                classAddMethod.call(emu, procInfoCls.getPointer(),
                    objc.registerName("operatingSystemVersion"), osStructImp, piStructTypes.getPointer());
                // isOperatingSystemAtLeastVersion: -> 兼容按值(x2=major)与按指针(x2=&struct)两种传递，避免非法解引用
                UnidbgPointer atLeastImp = emu.getSvcMemory().allocate(40, "procinfo_os_at_least");
                atLeastImp.setInt(0x00, 0xd2a00029); // mov x9, #0x10000
                atLeastImp.setInt(0x04, 0xeb09005f); // cmp x2, x9
                atLeastImp.setInt(0x08, 0x54000063); // b.lo +0x0c -> 0x14 (treat x2 as major directly)
                atLeastImp.setInt(0x0c, 0xf9400049); // ldr x9, [x2]
                atLeastImp.setInt(0x10, 0x14000002); // b +0x08 -> 0x18
                atLeastImp.setInt(0x14, 0xaa0203e9); // mov x9, x2
                atLeastImp.setInt(0x18, 0xf100413f); // cmp x9, #16
                atLeastImp.setInt(0x1c, 0x9a9fc7e0); // cset x0, le
                atLeastImp.setInt(0x20, 0xd65f03c0); // ret
                com.github.unidbg.memory.MemoryBlock piAtLeastTypes = emu.getMemory().malloc(32, true);
                piAtLeastTypes.getPointer().setString(0, "B40@0:8{?=qqq}16");
                classAddMethod.call(emu, procInfoCls.getPointer(),
                    objc.registerName("isOperatingSystemAtLeastVersion:"), atLeastImp, piAtLeastTypes.getPointer());
                // operatingSystemVersionString -> "Version 16.1.1 (Build 20B101)"
                NSString osVerDesc = objc.newString("Version " + System.getProperty("dtrait.osVersion", "16.1.1")
                    + " (Build " + System.getProperty("dtrait.buildVersion", "20B101") + ")");
                Symbol piReplace = libobjc.findSymbolByName("_class_replaceMethod");
                if (piReplace != null) {
                    // physicalMemory -> 4GB (hw.memsize 对齐), processorCount / activeProcessorCount -> 6
                    UnidbgPointer physMemImp = emu.getSvcMemory().allocate(24, "procinfo_phys_mem");
                    physMemImp.setInt(0, 0x58000040); // ldr x0, [pc, #8]
                    physMemImp.setInt(4, 0xd65f03c0); // ret
                    physMemImp.setLong(8, 4076863488L);
                    UnidbgPointer cpuCntImp = emu.getSvcMemory().allocate(16, "procinfo_cpu_cnt");
                    cpuCntImp.setInt(0, 0xd28000c0); // mov x0, #6
                    cpuCntImp.setInt(4, 0xd65f03c0); // ret
                    com.github.unidbg.memory.MemoryBlock piUlongTypes = emu.getMemory().malloc(16, true);
                    piUlongTypes.getPointer().setString(0, "Q16@0:8");
                    piReplace.call(emu, procInfoCls.getPointer(),
                        objc.registerName("physicalMemory"), physMemImp, piUlongTypes.getPointer());
                    piReplace.call(emu, procInfoCls.getPointer(),
                        objc.registerName("processorCount"), cpuCntImp, piUlongTypes.getPointer());
                    piReplace.call(emu, procInfoCls.getPointer(),
                        objc.registerName("activeProcessorCount"), cpuCntImp, piUlongTypes.getPointer());
                }
                if (osVerDesc != null && piReplace != null) {
                    long descPeer = UnidbgPointer.nativeValue(osVerDesc.getPointer());
                    if (cfRetain != null) {
                        for (int r = 0; r < 8; r++) cfRetain.call(emu, descPeer);
                    }
                    UnidbgPointer descImp = emu.getSvcMemory().allocate(24, "procinfo_os_ver_str");
                    descImp.setInt(0, 0x58000040);
                    descImp.setInt(4, 0xd65f03c0);
                    descImp.setLong(8, descPeer);
                    com.github.unidbg.memory.MemoryBlock piObjTypes = emu.getMemory().malloc(16, true);
                    piObjTypes.getPointer().setString(0, "@16@0:8");
                    piReplace.call(emu, procInfoCls.getPointer(),
                        objc.registerName("operatingSystemVersionString"), descImp, piObjTypes.getPointer());
                }
                log.info("[UNIDBG-TRACE][Engine#{}][UIKIT-SHIM] NSProcessInfo iOS 16.1.1 shims installed", engineId);
            }

            // _NXGetLocalArchInfo (GOT 动态解析): unidbg 默认返回 NULL，导致读取 info->description 时崩溃。
            // 构造真实 iPhone 12 (A14 arm64e) NXArchInfo 结构体并覆写 GOT 槽。
            long nxArchSlot = resolveFixupZeroSlot("_NXGetLocalArchInfo", 0x11dd27d30L);
            UnidbgPointer nxArchGot = nxArchSlot != 0L ? UnidbgPointer.pointer(emu, nxArchSlot) : null;
            if (nxArchGot != null) {
                com.github.unidbg.memory.MemoryBlock archNameBlk = emu.getMemory().malloc(16, true);
                archNameBlk.getPointer().setString(0, "arm64e");
                com.github.unidbg.memory.MemoryBlock archInfoBlk = emu.getMemory().malloc(32, true);
                long namePeer = UnidbgPointer.nativeValue(archNameBlk.getPointer());
                archInfoBlk.getPointer().setLong(0x00, namePeer);   // name
                archInfoBlk.getPointer().setInt(0x08, 0x0100000c);  // CPU_TYPE_ARM64
                archInfoBlk.getPointer().setInt(0x0c, 2);           // CPU_SUBTYPE_ARM64E
                archInfoBlk.getPointer().setInt(0x10, 1);           // NX_LittleEndian
                archInfoBlk.getPointer().setLong(0x18, namePeer);   // description
                long infoPeer = UnidbgPointer.nativeValue(archInfoBlk.getPointer());
                permanentNativeBlocks.add(archNameBlk);
                permanentNativeBlocks.add(archInfoBlk);
                UnidbgPointer nxStub = emu.getSvcMemory().allocate(24, "nx_get_local_arch_info");
                nxStub.setInt(0, 0x58000040); // ldr x0, [pc, #8]
                nxStub.setInt(4, 0xd65f03c0); // ret
                nxStub.setLong(8, infoPeer);
                nxArchGot.setLong(0, nxStub.peer);
                log.info("[UNIDBG-TRACE][Engine#{}][SYM-STUB] patched _NXGetLocalArchInfo GOT 0x{} -> 0x{} (arm64e)",
                    engineId, Long.toHexString(nxArchSlot), Long.toHexString(nxStub.peer));
            }
            // _res_9_ninit (GOT 动态解析): 离线 unidbg 下尝试通过 dnsinfo XPC 联系 mDNSResponder，
            // 会永久死锁在 semaphore_wait_trap (-36)，直接卡死后台采集线程。
            // 填充真实可用 DNS 服务器（223.5.5.5:53）到 struct __res_9_state（nscount@+0x10, nsaddr_list[0]@+0x18）并返回 0。
            long resNinitSlot = resolveFixupZeroSlot("_res_9_ninit", 0x11dd29c30L);
            UnidbgPointer resNinitGot = resNinitSlot != 0L ? UnidbgPointer.pointer(emu, resNinitSlot) : null;
            if (resNinitGot != null) {
                UnidbgPointer resStub = emu.getSvcMemory().registerSvc(new com.github.unidbg.arm.Arm64Svc("res_9_ninit") {
                    @Override
                    public long handle(Emulator<?> e) {
                        UnidbgPointer statp = e.getContext().getPointerArg(0);
                        if (statp != null) {
                            statp.setInt(0x10, 1); // nscount = 1
                            // struct sockaddr_in @ +0x18: len=16, family=AF_INET(2), port=htons(53), addr=223.5.5.5
                            byte[] sin = new byte[]{
                                16, 2, 0, 53,
                                (byte) 223, 5, 5, 5,
                                0, 0, 0, 0, 0, 0, 0, 0
                            };
                            statp.write(0x18, sin, 0, sin.length);
                        }
                        return 0L;
                    }
                });
                resNinitGot.setLong(0, resStub.peer);
                log.info("[UNIDBG-TRACE][Engine#{}][SYM-STUB] patched _res_9_ninit GOT 0x{} -> 0x{} (DNS 223.5.5.5)",
                    engineId, Long.toHexString(resNinitSlot), Long.toHexString(resStub.peer));
            }
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][UIKIT-SHIM-WARN] {}", engineId, e.toString());
        }
    }

    /**
     * dtrait 的 dispatch_async block 里用到字节内部的 btd_* 分类方法（实现不在 IPA 任何已加载模块中）。
     * 这里给 Foundation 集合类补上等价的实现：btd_xxx: → 原生 xxx:，nil 参数直接忽略。
     */
    private void installBtdCategoryShims(Emulator<DarwinFileIO> emu, ObjC objc) {
        if (Boolean.getBoolean("dtrait.skipBtdShims")) {
            log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] skipped by dtrait.skipBtdShims=true", engineId);
            return;
        }
        try {
            Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
            Symbol classAddMethod = libobjc != null ? libobjc.findSymbolByName("_class_addMethod") : null;
            if (classAddMethod == null) {
                return;
            }
            // 数值型 btd getter 的取值必须走 _objc_msgSend 按对象真实类分发：
            // 配置里的数值既可能是 NSNumber 也可能是 NSString（JSON 里的 "3"），
            // 直接按 NSNumber 的 IMP 调用会在 NSString 实例上读到错误的内部布局并崩溃。
            Symbol objcMsgSend = libobjc.findSymbolByName("_objc_msgSend", false);
            if (objcMsgSend == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] _objc_msgSend not resolvable, numeric btd getters disabled", engineId);
            }
            ObjcClass mutableArrayCls = objc.lookUpClass("NSMutableArray");
            ObjcClass arrayMCls = objc.lookUpClass("__NSArrayM");
            UnidbgPointer addObjectImp = arrayMCls != null
                ? objc.getMethodImplementation(arrayMCls, "addObject:")
                : null;
            if (mutableArrayCls == null || addObjectImp == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] NSMutableArray/__NSArrayM addObject: not resolvable", engineId);
                return;
            }
            // ARM64 stub: cbz x2, +16 ; ldr x16,[pc,#20] ; br x16 ; nop ; ret ; nop ; .quad addObjectImp
            boolean noop = Boolean.getBoolean("dtrait.btdAddObjectNoop");
            UnidbgPointer stub = emu.getSvcMemory().allocate(32, "btd_addObject-_shim");
            if (noop) {
                stub.setInt(0, 0xd2800000); // mov x0, #0
                stub.setInt(4, 0xd65f03c0); // ret
            } else {
                stub.setInt(0, 0xb4000082); // cbz x2, +16 (参数为 nil 直接返回)
                stub.setInt(4, 0x580000b0); // ldr x16, [pc, #20] -> 0x18 (Rt=x16=16, imm19=5)
                stub.setInt(8, 0xd61f0200); // br x16
                stub.setInt(12, 0xd503201f); // nop
                stub.setInt(16, 0xd65f03c0); // ret
                stub.setInt(20, 0xd503201f); // nop (8 字节对齐填充)
                stub.setLong(24, addObjectImp.peer);
            }

            com.sun.jna.Pointer sel = objc.registerName("btd_addObject:");
            com.github.unidbg.memory.MemoryBlock typesBlock = emu.getMemory().malloc(16, true);
            typesBlock.getPointer().setString(0, "v24@0:8@16");
            int added = classAddMethod.call(emu, mutableArrayCls.getPointer(), sel, stub, typesBlock.getPointer()).intValue();
            log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] Added -[NSMutableArray btd_addObject:] -> __NSArrayM.addObject: 0x{} (added={})",
                engineId, Long.toHexString(addObjectImp.peer), added);

            // NSDictionary btd_*ValueForKey: 分类方法：对象型真实转发 -objectForKey:（缺失回退 default/nil），
            // 数值型再调用一次 NSNumber 取值方法；恒返 0/default 的空桩会把 dtraitFields 读成 {}。
            // 注意：必须同时注册到字典类簇的具体类上。SDK 解析配置时的容器往往是
            // __NSCFDictionary/__NSDictionaryM（桥接/JSON 反序列化产物），只注册 NSDictionary
            // 在部分运行时里查不到分类方法，会抛 unrecognized selector 直接 abort 模拟器。
            // 另外 IMP 必须逐类解析：把 __NSDictionaryM 的 objectForKey: IMP 拿去调用
            // __NSCFDictionary 实例会读到错误的内部结构（实测 CoreFoundation 内 mem_read 崩溃）。
            com.github.unidbg.memory.MemoryBlock oneArgTypes = emu.getMemory().malloc(16, true);
            oneArgTypes.getPointer().setString(0, "@24@0:8@16");
            com.github.unidbg.memory.MemoryBlock defTypes = emu.getMemory().malloc(16, true);
            defTypes.getPointer().setString(0, "@32@0:8@16@24");
            long objectForKeySel = UnidbgPointer.nativeValue(objc.registerName("objectForKey:"));
            long msgSendAddr = objcMsgSend != null ? objcMsgSend.getAddress() : 0L;
            UnidbgPointer sharedObjWithDefault = msgSendAddr != 0L
                ? buildBtdDictObjectStub(emu, msgSendAddr, objectForKeySel, true) : null;
            UnidbgPointer sharedObjNoDefault = msgSendAddr != 0L
                ? buildBtdDictObjectStub(emu, msgSendAddr, objectForKeySel, false) : null;
            Map<String, UnidbgPointer> sharedNumberStubs = msgSendAddr != 0L
                ? buildBtdNumberForKeyStubs(emu, msgSendAddr, msgSendAddr, objectForKeySel)
                : java.util.Collections.emptyMap();
            int registered = 0;
            for (String className : new String[]{"NSDictionary", "NSConstantDictionary", "__NSCFDictionary",
                "__NSDictionaryM", "__NSDictionaryI", "NSMutableDictionary"}) {
                ObjcClass dictCls = objc.lookUpClass(className);
                if (dictCls == null) {
                    continue;
                }
                UnidbgPointer objWithDefault = sharedObjWithDefault;
                UnidbgPointer objNoDefault = sharedObjNoDefault;
                Map<String, UnidbgPointer> numberStubs = sharedNumberStubs;
                if (objWithDefault == null || objNoDefault == null) {
                    UnidbgPointer classObjectForKeyImp = objc.getMethodImplementation(dictCls, "objectForKey:");
                    if (classObjectForKeyImp == null) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] -[{} objectForKey:] not resolvable, skip btd getters",
                            engineId, className);
                        continue;
                    }
                    objWithDefault = buildBtdDictObjectStub(emu, classObjectForKeyImp.peer, objectForKeySel, true);
                    objNoDefault = buildBtdDictObjectStub(emu, classObjectForKeyImp.peer, objectForKeySel, false);
                }
                for (String sName : new String[]{
                    "btd_dictionaryValueForKey:",
                    "btd_stringValueForKey:",
                    "btd_arrayValueForKey:",
                    "btd_numberValueForKey:",
                    "btd_objectForKey:"
                }) {
                    classAddMethod.call(emu, dictCls.getPointer(), objc.registerName(sName), objNoDefault, oneArgTypes.getPointer());
                }
                for (String sName : new String[]{
                    "btd_dictionaryValueForKey:default:",
                    "btd_stringValueForKey:default:",
                    "btd_arrayValueForKey:default:",
                    "btd_numberValueForKey:default:",
                    "btd_objectForKey:default:"
                }) {
                    classAddMethod.call(emu, dictCls.getPointer(), objc.registerName(sName), objWithDefault, defTypes.getPointer());
                }
                for (String[] spec : BTD_NUMBER_KEY_SPECS) {
                    UnidbgPointer numStub = numberStubs.get(spec[0]);
                    if (numStub == null) {
                        continue;
                    }
                    com.github.unidbg.memory.MemoryBlock types = emu.getMemory().malloc(16, true);
                    types.getPointer().setString(0, spec[2]);
                    registered += classAddMethod.call(emu, dictCls.getPointer(), objc.registerName(spec[0]),
                        numStub, types.getPointer()).intValue();
                }
            }
            log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] Added NSDictionary btd_*ValueForKey passthrough (registered={})",
                engineId, registered);

            // NSArray btd_objectAtIndex: / btd_objectAtIndex:class: -> -objectAtIndex:
            installBtdArrayObjectAtIndexShims(emu, objc, libobjc);

            // 字符串类上的 btd_*ValueForKey: 取值为 0（配置里可能出现字符串形态的数值字段）
            UnidbgPointer retZeroStub = emu.getSvcMemory().allocate(16, "btd_str_num_zero");
            retZeroStub.setInt(0, 0xd2800000); // mov x0, #0
            retZeroStub.setInt(4, 0xd65f03c0); // ret

            // 字符串类上的 btd_*ValueForKey: 取值为 0（配置里可能出现字符串形态的数值字段）
            for (String className : new String[]{"NSString", "__NSCFString", "__NSCFConstantString", "NSMutableString"}) {
                ObjcClass strCls = objc.lookUpClass(className);
                if (strCls == null) {
                    continue;
                }
                for (String sName : new String[]{
                    "btd_boolValueForKey:",
                    "btd_intValueForKey:",
                    "btd_integerValueForKey:",
                    "btd_longLongValueForKey:",
                    "btd_longValueForKey:",
                    "btd_doubleValueForKey:",
                    "btd_floatValueForKey:"
                }) {
                    classAddMethod.call(emu, strCls.getPointer(), objc.registerName(sName), retZeroStub, oneArgTypes.getPointer());
                }
            }

            // +[UIDevice btd_platformString] 类方法：字节内部的分类方法，无实现时会让
            // dtrait handleCollectGF 的 async 采集块直接报 unrecognized selector 崩溃，
            // 采集永远返回空。HAR 真机是 iPhone13,2（build_common_params 的 doubao_device_type），
            // 用 -Ddtrait.platformString 覆盖成其他机型。
            ObjcClass uiDeviceCls = objc.lookUpClass("UIDevice");
            if (uiDeviceCls != null) {
                String platform = System.getProperty("dtrait.platformString",
                    DoubaoV16RequestSupport.DEFAULT_DEVICE_MODEL);
                com.github.unidbg.ios.objc.NSString platformStr = objc.newString(platform);
                ObjcClass uiDeviceMeta = uiDeviceCls.getMeta();
                long uiDeviceMetaPeer = uiDeviceMeta != null ? UnidbgPointer.nativeValue(uiDeviceMeta.getPointer()) : 0L;
                if (uiDeviceMetaPeer != 0L && platformStr != null) {
                UnidbgPointer retPlatform = emu.getSvcMemory().allocate(24, "btd_platform_string");
                retPlatform.setInt(0, 0x58000040); // ldr x0, [pc, #8]
                retPlatform.setInt(4, 0xd65f03c0); // ret
                retPlatform.setLong(8, UnidbgPointer.nativeValue(platformStr.getPointer()));
                com.github.unidbg.memory.MemoryBlock noArgTypesUi = emu.getMemory().malloc(16, true);
                noArgTypesUi.getPointer().setString(0, "@16@0:8");
                int addedPlatform = classAddMethod.call(emu, uiDeviceMetaPeer,
                    objc.registerName("btd_platformString"), retPlatform, noArgTypesUi.getPointer()).intValue();
                log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] Added +[UIDevice btd_platformString] -> {} (added={})",
                    engineId, platform, addedPlatform);
                } else {
                    log.warn("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] UIDevice metaclass unavailable, btd_platformString not installed", engineId);
                }
            }

            // 原生 -[__NSDictionaryM setObject:forKey:] 对象为 nil 时抛
            // NSInvalidArgumentException；dtrait 采集块直接调原生方法（未走上面的
            // btd_setObject:forKey: nil 检查桩）时会因此 abort 整个采集。HookZz 拦一下：
            // x2(obj) 或 x3(key) 为 nil 时直接返回（void），其余照常执行原实现。
            try {
                IHookZz hookZzDict = HookZz.getInstance(emu);
                for (String dictImplName : new String[]{"__NSDictionaryM", "__NSCFDictionary"}) {
                    ObjcClass dictImplCls = objc.lookUpClass(dictImplName);
                    if (dictImplCls == null) {
                        continue;
                    }
                    UnidbgPointer setObjImp2 = objc.getMethodImplementation(dictImplCls, "setObject:forKey:");
                    if (setObjImp2 == null || setObjImp2.peer == 0L) {
                        continue;
                    }
                    hookZzDict.replace(setObjImp2.peer, new ReplaceCallback() {
                        @Override
                        public HookStatus onCall(Emulator<?> e, long originFunction) {
                            long objArg = e.getContext().getLongArg(2);
                            long keyArg = e.getContext().getLongArg(3);
                            if (objArg == 0L || keyArg == 0L) {
                                if (Boolean.getBoolean("dtrait.traceDispatch")) {
                                    log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] dropped nil setObject:forKey: obj=0x{} key=0x{}",
                                        engineId, Long.toHexString(objArg), Long.toHexString(keyArg));
                                }
                                return HookStatus.LR(e, 0L);
                            }
                            return HookStatus.RET(e, originFunction);
                        }
                    });
                    log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] nil-guarded -[{} setObject:forKey:] @ 0x{}",
                        engineId, dictImplName, Long.toHexString(setObjImp2.peer));
                }
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] nil-guard setObject:forKey: failed: {}", engineId, t.getMessage());
            }

            ObjcClass dictCls = objc.lookUpClass("NSDictionary");
            if (dictCls != null) {
                // Real native ARM64 btd_jsonStringEncoded via NSJSONSerialization + NSString.initWithData:encoding:4
                // (falls back to "{}" / "[]" if serialization fails or returns nil)
                com.github.unidbg.ios.objc.NSString emptyJsonObj = objc.newString("{}");
                com.github.unidbg.ios.objc.NSString emptyJsonArr = objc.newString("[]");
                com.github.unidbg.memory.MemoryBlock noArgTypes = emu.getMemory().malloc(16, true);
                noArgTypes.getPointer().setString(0, "@16@0:8");
                UnidbgPointer dictJsonImp = buildNativeJsonStringEncodedStub(emu, objc, objcMsgSend, emptyJsonObj);
                UnidbgPointer arrJsonImp = buildNativeJsonStringEncodedStub(emu, objc, objcMsgSend, emptyJsonArr);
                if (dictJsonImp != null) {
                    for (String clsName : new String[]{"NSDictionary", "__NSCFDictionary", "__NSDictionaryM",
                        "__NSDictionaryI", "NSMutableDictionary"}) {
                        ObjcClass c = objc.lookUpClass(clsName);
                        if (c == null) continue;
                        classAddMethod.call(emu, c.getPointer(), objc.registerName("btd_jsonStringEncoded"), dictJsonImp, noArgTypes.getPointer());
                        classAddMethod.call(emu, c.getPointer(), objc.registerName("btd_jsonStringEncoded:"), dictJsonImp, oneArgTypes.getPointer());
                        classAddMethod.call(emu, c.getPointer(), objc.registerName("btd_jsonStringPrettyEncoded"), dictJsonImp, noArgTypes.getPointer());
                    }
                }
                if (arrJsonImp != null) {
                    for (String clsName : new String[]{"NSArray", "__NSArrayI", "__NSArrayM", "__NSCFArray", "NSMutableArray"}) {
                        ObjcClass c = objc.lookUpClass(clsName);
                        if (c == null) continue;
                        classAddMethod.call(emu, c.getPointer(), objc.registerName("btd_jsonStringEncoded"), arrJsonImp, noArgTypes.getPointer());
                        classAddMethod.call(emu, c.getPointer(), objc.registerName("btd_jsonStringEncoded:"), arrJsonImp, oneArgTypes.getPointer());
                    }
                }
                log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] Added native NSJSONSerialization btd_jsonStringEncoded shims", engineId);
            }

            // NSMutableDictionary btd_setObject:forKey: -> __NSDictionaryM.setObject:forKey: (x2==nil || x3==nil 时忽略)
            ObjcClass mutableDictCls = objc.lookUpClass("NSMutableDictionary");
            ObjcClass dictMCls = objc.lookUpClass("__NSDictionaryM");
            UnidbgPointer setObjImp = dictMCls != null ? objc.getMethodImplementation(dictMCls, "setObject:forKey:") : null;
            if (mutableDictCls != null && setObjImp != null) {
                // cbz x2, +20 (offset 20: ret)
                // cbz x3, +16 (offset 20: ret)
                // ldr x16, [pc, #16] -> offset 24
                // br x16
                // nop
                // ret
                // .quad setObjImp
                UnidbgPointer setStub = emu.getSvcMemory().allocate(32, "btd_setObject_forKey_shim");
                setStub.setInt(0, 0xb40000a2); // cbz x2, +20 (-> 0x14)
                setStub.setInt(4, 0xb4000083); // cbz x3, +16 (-> 0x14)
                setStub.setInt(8, 0x58000090); // ldr x16, [pc, #16] (-> 0x18)
                setStub.setInt(12, 0xd61f0200); // br x16
                setStub.setInt(16, 0xd503201f); // nop
                setStub.setInt(20, 0xd65f03c0); // ret
                setStub.setLong(24, setObjImp.peer);

                com.github.unidbg.memory.MemoryBlock setTypes = emu.getMemory().malloc(16, true);
                setTypes.getPointer().setString(0, "v32@0:8@16@24");
                classAddMethod.call(emu, mutableDictCls.getPointer(), objc.registerName("btd_setObject:forKey:"), setStub, setTypes.getPointer());
                classAddMethod.call(emu, mutableDictCls.getPointer(), objc.registerName("btd_setValue:forKey:"), setStub, setTypes.getPointer());
                log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] Added -[NSMutableDictionary btd_setObject:forKey:] -> 0x{}",
                    engineId, Long.toHexString(setObjImp.peer));
            }

            // NSObject btd_attachObject:forKey:[isWeak:] / btd_getAttachedObjectForKey:[isWeak:]
            // FlowBasicDynamic.framework 未加载；通过 libobjc 的 objc_setAssociatedObject / objc_getAssociatedObject 实现。
            ObjcClass nsObjectCls = objc.lookUpClass("NSObject");
            com.github.unidbg.Symbol setAssocSym = libobjc.findSymbolByName("_objc_setAssociatedObject", true);
            com.github.unidbg.Symbol getAssocSym = libobjc.findSymbolByName("_objc_getAssociatedObject", true);
            com.github.unidbg.Symbol msgSendSym = libobjc.findSymbolByName("_objc_msgSend", true);
            if (nsObjectCls != null && setAssocSym != null && getAssocSym != null && msgSendSym != null) {
                long hashSel = ((UnidbgPointer) objc.registerName("hash")).peer;
                long msgSendPeer = msgSendSym.getAddress();
                // attach: (x0=self, x1=_cmd, x2=value, x3=key[, x4=isWeak])
                // stp x29, x30, [sp, #-32]!; stp x19, x20, [sp, #16]; mov x19, x0; mov x20, x2;
                // cbz x3, done; mov x0, x3; ldr x1, hashSel; ldr x16, msgSend; blr x16;
                // mov x1, x0; mov x0, x19; mov x2, x20; mov w3, #0x301; ldr x16, setAssoc; blr x16;
                // done: ldp x19, x20, [sp, #16]; ldp x29, x30, [sp], #32; ret
                UnidbgPointer attachStub = emu.getSvcMemory().allocate(112, "btd_attachObject_shim");
                int[] attachCode = {
                    0xa9be7bfd, // 0x00: stp x29, x30, [sp, #-32]!
                    0xa90153f3, // 0x04: stp x19, x20, [sp, #16]
                    0xaa0003f3, // 0x08: mov x19, x0
                    0xaa0203f4, // 0x0c: mov x20, x2
                    0xb4000183, // 0x10: cbz x3, +48 (-> 0x40)
                    0xaa0303e0, // 0x14: mov x0, x3
                    0x580001c1, // 0x18: ldr x1, [pc, #56] (-> 0x50: hashSel)
                    0x580001f0, // 0x1c: ldr x16, [pc, #60] (-> 0x58: msgSendPeer)
                    0xd63f0200, // 0x20: blr x16
                    0xaa0003e1, // 0x24: mov x1, x0
                    0xaa1303e0, // 0x28: mov x0, x19
                    0xaa1403e2, // 0x2c: mov x2, x20
                    0x52806023, // 0x30: mov w3, #0x301
                    0x58000170, // 0x34: ldr x16, [pc, #44] (-> 0x60: setAssocPeer)
                    0xd63f0200, // 0x38: blr x16
                    0xd503201f, // 0x3c: nop
                    0xa94153f3, // 0x40: ldp x19, x20, [sp, #16]
                    0xa8c27bfd, // 0x44: ldp x29, x30, [sp], #32
                    0xd65f03c0, // 0x48: ret
                    0xd503201f  // 0x4c: nop
                };
                for (int i = 0; i < attachCode.length; i++) {
                    attachStub.setInt(i * 4L, attachCode[i]);
                }
                attachStub.setLong(0x50, hashSel);
                attachStub.setLong(0x58, msgSendPeer);
                attachStub.setLong(0x60, setAssocSym.getAddress());

                // getAttached: (x0=self, x1=_cmd, x2=key[, x3=isWeak]) -> x0=associated object
                UnidbgPointer getAttachStub = emu.getSvcMemory().allocate(112, "btd_getAttachedObject_shim");
                int[] getAttachCode = {
                    0xa9be7bfd, // 0x00: stp x29, x30, [sp, #-32]!
                    0xa90153f3, // 0x04: stp x19, x20, [sp, #16]
                    0xaa0003f3, // 0x08: mov x19, x0
                    0xd2800000, // 0x0c: mov x0, #0
                    0xb4000162, // 0x10: cbz x2, +44 (-> 0x3c)
                    0xaa0203e0, // 0x14: mov x0, x2
                    0x580001c1, // 0x18: ldr x1, [pc, #56] (-> 0x50: hashSel)
                    0x580001f0, // 0x1c: ldr x16, [pc, #60] (-> 0x58: msgSendPeer)
                    0xd63f0200, // 0x20: blr x16
                    0xaa0003e1, // 0x24: mov x1, x0
                    0xaa1303e0, // 0x28: mov x0, x19
                    0x580001b0, // 0x2c: ldr x16, [pc, #52] (-> 0x60: getAssocPeer)
                    0xd63f0200, // 0x30: blr x16
                    0xd503201f, // 0x34: nop
                    0xd503201f, // 0x38: nop
                    0xa94153f3, // 0x3c: ldp x19, x20, [sp, #16]
                    0xa8c27bfd, // 0x40: ldp x29, x30, [sp], #32
                    0xd65f03c0, // 0x44: ret
                    0xd503201f, // 0x48: nop
                    0xd503201f  // 0x4c: nop
                };
                for (int i = 0; i < getAttachCode.length; i++) {
                    getAttachStub.setInt(i * 4L, getAttachCode[i]);
                }
                getAttachStub.setLong(0x50, hashSel);
                getAttachStub.setLong(0x58, msgSendPeer);
                getAttachStub.setLong(0x60, getAssocSym.getAddress());

                com.github.unidbg.memory.MemoryBlock attachTypes = emu.getMemory().malloc(32, true);
                attachTypes.getPointer().setString(0, "v32@0:8@16@24");
                attachTypes.getPointer().setString(16, "@24@0:8@16");
                classAddMethod.call(emu, nsObjectCls.getPointer(), objc.registerName("btd_attachObject:forKey:"), attachStub, attachTypes.getPointer());
                classAddMethod.call(emu, nsObjectCls.getPointer(), objc.registerName("btd_attachObject:forKey:isWeak:"), attachStub, attachTypes.getPointer());
                classAddMethod.call(emu, nsObjectCls.getPointer(), objc.registerName("btd_getAttachedObjectForKey:"), getAttachStub, attachTypes.getPointer().share(16));
                classAddMethod.call(emu, nsObjectCls.getPointer(), objc.registerName("btd_getAttachedObjectForKey:isWeak:"), getAttachStub, attachTypes.getPointer().share(16));
                log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] Added -[NSObject btd_attachObject:forKey:] & btd_getAttachedObjectForKey: shims", engineId);
            }
        } catch (Throwable e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][BTD-SHIM-WARN] {}", engineId, e.getMessage());
        }
    }

    /**
     * btd_*ValueForKey: 数值型 getter 规格表：{selector, NSNumber 取值 selector, ObjC 类型编码}。
     */
    private static final String[][] BTD_NUMBER_KEY_SPECS = {
        {"btd_boolValueForKey:", "boolValue", "B24@0:8@16"},
        {"btd_boolValueForKey:default:", "boolValue", "B32@0:8@16B24"},
        {"btd_intValueForKey:", "intValue", "i24@0:8@16"},
        {"btd_intValueForKey:default:", "intValue", "i32@0:8@16i24"},
        {"btd_integerValueForKey:", "integerValue", "q24@0:8@16"},
        {"btd_integerValueForKey:default:", "integerValue", "q32@0:8@16q24"},
        {"btd_longValueForKey:", "longValue", "q24@0:8@16"},
        {"btd_longValueForKey:default:", "longValue", "q32@0:8@16q24"},
        {"btd_longlongValueForKey:", "longLongValue", "q24@0:8@16"},
        {"btd_longLongValueForKey:default:", "longLongValue", "q32@0:8@16q24"},
        {"btd_unsignedIntValueForKey:", "unsignedIntValue", "I24@0:8@16"},
        {"btd_unsignedIntValueForKey:default:", "unsignedIntValue", "I32@0:8@"},
        {"btd_unsignedIntegerValueForKey:", "unsignedIntegerValue", "Q24@0:8@16"},
        {"btd_unsignedIntegerValueForKey:default:", "unsignedIntegerValue", "Q32@0:8@16Q24"},
        {"btd_unsignedLongValueForKey:default:", "unsignedLongValue", "Q32@0:8@16Q24"},
        {"btd_unsignedLongLongValueForKey:default:", "unsignedLongLongValue", "Q32@0:8@16Q24"},
        {"btd_doubleValueForKey:", "doubleValue", "d24@0:8@16"},
        {"btd_doubleValueForKey:default:", "doubleValue", "d32@0:8@16d24"},
        {"btd_floatValueForKey:", "floatValue", "f24@0:8@16"},
        {"btd_floatValueForKey:default:", "floatValue", "f32@0:8@16f24"}
    };

    private static int a64LdrLiteral(int rt, int instrOffset, int literalOffset) {
        return 0x58000000 | (((literalOffset - instrOffset) / 4) << 5) | (rt & 0x1f);
    }

    private static int a64Cbnz(int rt, int instrOffset, int targetOffset) {
        return 0xb5000000 | (((targetOffset - instrOffset) / 4) << 5) | (rt & 0x1f);
    }

    private static int a64B(int instrOffset, int targetOffset) {
        return 0x14000000 | (((targetOffset - instrOffset) / 4) & 0x3ffffff);
    }

    /**
     * 生成 btd_*ValueForKey:[default:] 对象型 getter 的 ARM64 桩：
     * <pre>
     *   sub sp, sp, #32 ; str x30,[sp,#16] ; [str x3,[sp,#24]]
     *   ldr x16,=objectForKey:IMP ; ldr x1,="objectForKey:" ; blr x16
     *   [ldr x3,[sp,#24]] ; ldr x30,[sp,#16] ; add sp,sp,#32
     *   cbnz x0, +8 ; mov x0, x3|#0 ; ret
     * </pre>
     * 即键存在时返回真实对象，缺失时返回 default 或 nil（而非恒返 0）。
     */
    private UnidbgPointer buildBtdDictObjectStub(Emulator<DarwinFileIO> emu, long impPeer, long selPeer,
                                                 boolean withDefault) {
        UnidbgPointer stub = emu.getSvcMemory().allocate(64, withDefault ? "btd_dict_obj_def" : "btd_dict_obj");
        int o = 0;
        stub.setInt(o, 0xd10083ff); o += 4; // sub sp, sp, #32
        stub.setInt(o, 0xf9000bfe); o += 4; // str x30, [sp, #16]
        if (withDefault) {
            stub.setInt(o, 0xf9000fe3); o += 4; // str x3, [sp, #24]
        }
        int ldrImp = o; stub.setInt(o, 0); o += 4;
        int ldrSel = o; stub.setInt(o, 0); o += 4;
        stub.setInt(o, 0xd63f0200); o += 4; // blr x16
        if (withDefault) {
            stub.setInt(o, 0xf9400fe3); o += 4; // ldr x3, [sp, #24]
        }
        stub.setInt(o, 0xf9400bfe); o += 4; // ldr x30, [sp, #16]
        stub.setInt(o, 0x910083ff); o += 4; // add sp, sp, #32
        int cbnz = o; stub.setInt(o, 0); o += 4;
        stub.setInt(o, withDefault ? 0xaa0303e0 : 0xd2800000); o += 4; // mov x0, x3 / mov x0, #0
        stub.setInt(o, 0xd65f03c0); o += 4; // ret
        int litImp = o; o += 8;
        int litSel = o; o += 8;
        stub.setInt(ldrImp, a64LdrLiteral(16, ldrImp, litImp));
        stub.setInt(ldrSel, a64LdrLiteral(1, ldrSel, litSel));
        stub.setInt(cbnz, a64Cbnz(0, cbnz, cbnz + 8));
        stub.setLong(litImp, impPeer);
        stub.setLong(litSel, selPeer);
        return stub;
    }

    /**
     * btd_*ValueForKey: 数值型 getter 分发用的 selector 名。
     * 统一映射到 NSString/NSNumber 都实现的取值方法，再经 _objc_msgSend 按真实类分发。
     */
    private static String btdNumberDispatchSelector(String valueSelector) {
        switch (valueSelector) {
            case "longValue":
            case "unsignedLongValue":
            case "unsignedLongLongValue":
                return "longLongValue";
            case "unsignedIntValue":
                return "intValue";
            case "unsignedIntegerValue":
                return "integerValue";
            default:
                return valueSelector;
        }
    }

    /**
     * 生成数值型 btd_*ValueForKey:[default:] 的 ARM64 桩：键存在时把对象交给 NSNumber 的取值方法，
     * 缺失时返回 default。所有 selector 的桩在此一次性建好，供各字典类簇共用。
     */
    private Map<String, UnidbgPointer> buildBtdNumberForKeyStubs(Emulator<DarwinFileIO> emu, long msgSendPeer,
                                                                long objImpPeer, long objSelPeer) {
        Map<String, UnidbgPointer> stubs = new LinkedHashMap<>();
        for (String[] spec : BTD_NUMBER_KEY_SPECS) {
            String dispatchSelector = btdNumberDispatchSelector(spec[1]);
            long valueSel = UnidbgPointer.nativeValue(ObjC.getInstance(emu).registerName(dispatchSelector));
            boolean withDefault = spec[0].endsWith(":default:");
            stubs.put(spec[0], buildBtdDictNumberStub(emu, objImpPeer, objSelPeer, msgSendPeer, valueSel, withDefault));
        }
        return stubs;
    }

    private UnidbgPointer buildBtdDictNumberStub(Emulator<DarwinFileIO> emu, long objImpPeer, long objSelPeer,
                                                  long valueImpPeer, long valueSelPeer, boolean withDefault) {
        UnidbgPointer stub = emu.getSvcMemory().allocate(96, "btd_dict_num");
        int o = 0;
        stub.setInt(o, 0xd10083ff); o += 4; // sub sp, sp, #32
        stub.setInt(o, 0xf9000bfe); o += 4; // str x30, [sp, #16]
        if (withDefault) {
            stub.setInt(o, 0xf9000fe3); o += 4; // str x3, [sp, #24]
        }
        int ldrObjImp = o; stub.setInt(o, 0); o += 4;
        int ldrObjSel = o; stub.setInt(o, 0); o += 4;
        stub.setInt(o, 0xd63f0200); o += 4; // blr x16 -> objectForKey:
        int cbnz = o; stub.setInt(o, 0); o += 4;
        if (withDefault) {
            stub.setInt(o, 0xf9400fe3); o += 4; // ldr x3, [sp, #24]
        }
        stub.setInt(o, withDefault ? 0xaa0303e0 : 0xd2800000); o += 4; // mov x0, x3 / mov x0, #0
        int bEpilogue = o; stub.setInt(o, 0); o += 4;
        int lookupOk = o;
        int ldrValImp = o; stub.setInt(o, 0); o += 4;
        int ldrValSel = o; stub.setInt(o, 0); o += 4;
        stub.setInt(o, 0xd63f0200); o += 4; // blr x16 -> -[NSNumber xxxValue]
        int epilogue = o;
        stub.setInt(o, 0xf9400bfe); o += 4; // ldr x30, [sp, #16]
        stub.setInt(o, 0x910083ff); o += 4; // add sp, sp, #32
        stub.setInt(o, 0xd65f03c0); o += 4; // ret
        int litObjImp = o; o += 8;
        int litObjSel = o; o += 8;
        int litValImp = o; o += 8;
        int litValSel = o; o += 8;
        stub.setInt(ldrObjImp, a64LdrLiteral(16, ldrObjImp, litObjImp));
        stub.setInt(ldrObjSel, a64LdrLiteral(1, ldrObjSel, litObjSel));
        stub.setInt(ldrValImp, a64LdrLiteral(16, ldrValImp, litValImp));
        stub.setInt(ldrValSel, a64LdrLiteral(1, ldrValSel, litValSel));
        stub.setInt(cbnz, a64Cbnz(0, cbnz, lookupOk));
        stub.setInt(bEpilogue, a64B(bEpilogue, epilogue));
        stub.setLong(litObjImp, objImpPeer);
        stub.setLong(litObjSel, objSelPeer);
        stub.setLong(litValImp, valueImpPeer);
        stub.setLong(litValSel, valueSelPeer);
        return stub;
    }

    /**
     * NSArray/NSMutableArray 的 btd_objectAtIndex:[class:] 分类方法：转发到 -objectAtIndex:。
     *
     * 踩过的坑：
     * 1) 不能把某个具体类的 objectAtIndex: IMP 挂到别的类簇类上（__NSArrayI/__NSArrayM 内部布局不同，会读到野指针）；
     * 2) 只注册固定类名不够——JSON 反序列化产物可能是 __NSCFArray，未注册时直接抛 unrecognized selector；
     * 3) unidbg 的 libobjc 不支持 objc_getClassList / objc_copyClassList（返回 -1 或野指针），无法枚举子类；
     * 4) NSArray 本身没有这两个分类方法（class_getInstanceMethod 查不到），只能逐类 class_addMethod。
     *
     * 因此：对已知的具体类各注册一个「动态派发桩」——桩内用 _objc_msgSend 以对象真实类调 objectAtIndex:，
     * 这样即使类簇内部布局不同也不会读错。
     */
    private void installBtdArrayObjectAtIndexShims(Emulator<DarwinFileIO> emu, ObjC objc, Module libobjc) {
        Symbol msgSend = libobjc.findSymbolByName("_objc_msgSend", false);
        Symbol classAddMethod = libobjc.findSymbolByName("_class_addMethod", true);
        Symbol objcGetClass = libobjc.findSymbolByName("_objc_getClass", true);
        if (msgSend == null || classAddMethod == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] libobjc API unavailable, skip array shims", engineId);
            return;
        }
        long objectAtIndexSel = UnidbgPointer.nativeValue(objc.registerName("objectAtIndex:"));
        UnidbgPointer stub = buildBtdArrayDispatchStub(emu, msgSend.getAddress(), objectAtIndexSel);
        com.sun.jna.Pointer idxSel = objc.registerName("btd_objectAtIndex:");
        com.sun.jna.Pointer idxClassSel = objc.registerName("btd_objectAtIndex:class:");
        com.github.unidbg.memory.MemoryBlock oneIdxTypes = emu.getMemory().malloc(16, true);
        oneIdxTypes.getPointer().setString(0, "@24@0:8Q16");
        com.github.unidbg.memory.MemoryBlock classIdxTypes = emu.getMemory().malloc(16, true);
        classIdxTypes.getPointer().setString(0, "@32@0:8Q16#24");
        int registered = 0;
        StringBuilder found = new StringBuilder();
        for (String clsName : new String[]{"NSArray", "NSMutableArray", "__NSArrayI", "__NSArrayM", "__NSArray0",
            "__NSSingleObjectArrayI", "__NSCFArray", "NSCFArray", "__NSFrozenArrayM", "__NSArrayI_Transfer"}) {
            long cls = 0;
            ObjcClass objcCls = objc.lookUpClass(clsName);
            if (objcCls != null) {
                cls = UnidbgPointer.nativeValue(objcCls.getPointer());
            } else if (objcGetClass != null) {
                com.github.unidbg.memory.MemoryBlock nameBlock = emu.getMemory().malloc(clsName.length() + 1, true);
                nameBlock.getPointer().setString(0, clsName);
                Number p = objcGetClass.call(emu, UnidbgPointer.nativeValue(nameBlock.getPointer()));
                cls = p == null ? 0 : p.longValue();
            }
            if (cls == 0) {
                continue;
            }
            found.append(clsName).append(' ');
            registered += classAddMethod.call(emu, cls, idxSel, stub, oneIdxTypes.getPointer()).intValue();
            registered += classAddMethod.call(emu, cls, idxClassSel, stub, classIdxTypes.getPointer()).intValue();
        }
        log.info("[UNIDBG-TRACE][Engine#{}][BTD-SHIM] NSArray btd_objectAtIndex dyn-stub registered={} classes=[{}]",
            engineId, registered, found.toString().trim());
    }

    /**
     * 动态派发桩：blr _objc_msgSend(self, @selector(objectAtIndex:), idx)。
     * 保存/恢复 x30，多余参数（btd_objectAtIndex:class: 的 class）不影响调用。
     */
    private UnidbgPointer buildBtdArrayDispatchStub(Emulator<DarwinFileIO> emu, long msgSendPeer, long objAtIndexSelPeer) {
        UnidbgPointer stub = emu.getSvcMemory().allocate(64, "btd_array_dispatch");
        int o = 0;
        stub.setInt(o, 0xd10043ff); o += 4; // sub sp, sp, #16
        stub.setInt(o, 0xf90007fe); o += 4; // str x30, [sp, #8]
        int ldrSel = o; stub.setInt(o, 0); o += 4;
        int ldrMsg = o; stub.setInt(o, 0); o += 4;
        stub.setInt(o, 0xd63f0200); o += 4; // blr x16
        stub.setInt(o, 0xf94007fe); o += 4; // ldr x30, [sp, #8]
        stub.setInt(o, 0x910043ff); o += 4; // add sp, sp, #16
        stub.setInt(o, 0xd65f03c0); o += 4; // ret
        int litSel = o; o += 8;
        int litMsg = o;
        stub.setInt(ldrSel, a64LdrLiteral(1, ldrSel, litSel));
        stub.setInt(ldrMsg, a64LdrLiteral(16, ldrMsg, litMsg));
        stub.setLong(litSel, objAtIndexSelPeer);
        stub.setLong(litMsg, msgSendPeer);
        return stub;
    }

    private long impOf(Symbol getInstanceMethod, Symbol methodGetImp, Emulator<DarwinFileIO> emu, long cls, long selPtr) {
        Number method = getInstanceMethod.call(emu, cls, selPtr);
        if (method == null || method.longValue() == 0) {
            return 0;
        }
        Number imp = methodGetImp.call(emu, method.longValue());
        return imp == null ? 0 : imp.longValue();
    }

    private boolean isSubclassOf(Symbol getSuperclass, Emulator<DarwinFileIO> emu, long cls, long baseCls) {
        long cur = cls;
        for (int depth = 0; depth < 64 && cur != 0; depth++) {
            if (cur == baseCls) {
                return true;
            }
            Number sup = getSuperclass.call(emu, cur);
            if (sup == null) {
                return false;
            }
            cur = sup.longValue();
        }
        return false;
    }

    private String classNameOf(Emulator<DarwinFileIO> emu, Module libobjc, long cls) {
        Symbol getName = libobjc.findSymbolByName("_class_getName", true);
        if (getName == null) {
            return "0x" + Long.toHexString(cls);
        }
        Number namePtr = getName.call(emu, cls);
        if (namePtr == null || namePtr.longValue() == 0) {
            return "0x" + Long.toHexString(cls);
        }
        UnidbgPointer p = emu.getMemory().pointer(namePtr.longValue());
        return p == null ? "0x" + Long.toHexString(cls) : p.getString(0);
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
        if ("true".equalsIgnoreCase(System.getProperty("dtrait.dumpClasses", "false"))) {
            for (String clsName : new String[]{"BDInstallGFManager", "BDInstallGFCollector",
                    "BDInstallCacheDtrait", "BDInstallDtraitBizUtil", "BDInstallDtraitConfig"}) {
                dumpObjcMethodNames(objc, clsName);
            }
        }
    }

    /** 诊断：打印指定 ObjC 类（实例 + 元类）的方法名列表，用于定位 dtrait 原生链路 selector。 */
    private void dumpObjcMethodNames(ObjC objc, String className) {
        try {
            Emulator<DarwinFileIO> emu = emulator;
            if (emu == null) {
                return;
            }
            ObjcClass cls = lookupCachedClass(objc, className);
            if (cls == null) {
                log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT-CLASS] {} not found", engineId, className);
                return;
            }
            Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
            Symbol copyList = libobjc != null ? libobjc.findSymbolByName("_class_copyMethodList") : null;
            Symbol methodGetName = libobjc != null ? libobjc.findSymbolByName("_method_getName") : null;
            Symbol selGetName = libobjc != null ? libobjc.findSymbolByName("_sel_getName") : null;
            if (copyList == null || methodGetName == null || selGetName == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT-CLASS] libobjc symbols missing for {}", engineId, className);
                return;
            }
            for (ObjcClass target : new ObjcClass[]{cls, cls.getMeta()}) {
                if (target == null) {
                    continue;
                }
                StringBuilder sb = new StringBuilder();
                com.github.unidbg.memory.MemoryBlock cnt = emu.getMemory().malloc(8, true);
                try {
                    cnt.getPointer().setInt(0, 0);
                    Number arrNum = copyList.call(emu, target.getPointer(), cnt.getPointer());
                    long arr = arrNum != null ? arrNum.longValue() : 0L;
                    int n = cnt.getPointer().getInt(0);
                    UnidbgPointer arrPtr = arr != 0L ? UnidbgPointer.pointer(emu, arr) : null;
                    for (int i = 0; i < n && i < 300 && arrPtr != null; i++) {
                        long method = arrPtr.getLong(i * 8L);
                        if (method == 0L) {
                            continue;
                        }
                        Number selNum = methodGetName.call(emu, method);
                        long sel = selNum != null ? selNum.longValue() : 0L;
                        if (sel == 0L) {
                            continue;
                        }
                        Number cstrNum = selGetName.call(emu, sel);
                        long cstr = cstrNum != null ? cstrNum.longValue() : 0L;
                        UnidbgPointer cstrPtr = cstr != 0L ? UnidbgPointer.pointer(emu, cstr) : null;
                        if (cstrPtr != null) {
                            sb.append(cstrPtr.getString(0)).append(' ');
                        }
                    }
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT-CLASS] {}{} n={} methods=[{}]",
                        engineId, target.isMetaClass() ? "+" : "-", className, n, sb);
                } finally {
                    cnt.free();
                }
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT-CLASS] dump {} failed: {}", engineId, className, t.getMessage());
        }
    }

    /**
     * 诊断：Hook BDInstallGFCollector 的 feature/setFeature:，打印 dtrait 采集到的原始字段值
     * （generateOriginDtrait 用 [feature UTF8String] 做 hash 生成 20B secDtrait 因子）。
     * 可用 -Ddtrait.diagFeature=false 关闭。
     */
    private void installDtraitCollectorDiagHooks(Emulator<DarwinFileIO> emu, ObjC objc) {
        if (!"true".equalsIgnoreCase(System.getProperty("dtrait.diagFeature", "false"))) {
            return;
        }
        try {
            ObjcClass collectorCls = lookupCachedClass(objc, "BDInstallGFCollector");
            if (collectorCls == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][GFCOLL] BDInstallGFCollector class not found", engineId);
                return;
            }
            IHookZz hookZz = HookZz.getInstance(emu);
            UnidbgPointer impSet = objc.getMethodImplementation(collectorCls, "setFeature:");
            if (impSet != null && impSet.peer != 0L) {
                hookZz.replace(impSet.peer, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, com.github.unidbg.hook.HookContext context, long originFunction) {
                        long x2 = e.getContext().getLongArg(2);
                        log.info("[UNIDBG-TRACE][Engine#{}][GFCOLL] setFeature: obj=0x{} arg=0x{} '{}'",
                            engineId, Long.toHexString(e.getContext().getLongArg(0)), Long.toHexString(x2),
                            tryReadCFStringUtf8(emu, x2));
                        return HookStatus.RET(e, originFunction);
                    }
                }, true);
                log.info("[UNIDBG-TRACE][Engine#{}][GFCOLL] hooked setFeature: @0x{}", engineId, Long.toHexString(impSet.peer));
            }
            UnidbgPointer impGet = objc.getMethodImplementation(collectorCls, "feature");
            if (impGet != null && impGet.peer != 0L) {
                hookZz.replace(impGet.peer, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, com.github.unidbg.hook.HookContext context, long originFunction) {
                        return HookStatus.RET(e, originFunction);
                    }

                    @Override
                    public void postCall(Emulator<?> e, com.github.unidbg.hook.HookContext context) {
                        long ret = e.getContext().getLongArg(0);
                        log.info("[UNIDBG-TRACE][Engine#{}][GFCOLL] feature obj=0x{} -> 0x{} '{}'",
                            engineId, Long.toHexString(context.getLongArg(0)), Long.toHexString(ret),
                            tryReadCFStringUtf8(emu, ret));
                    }
                }, true);
                log.info("[UNIDBG-TRACE][Engine#{}][GFCOLL] hooked feature @0x{}", engineId, Long.toHexString(impGet.peer));
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][GFCOLL] hook install failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * 10.11 s0..s11 inode：按路径生成稳定的 APFS 风格 st_ino（真机系统卷 inode 形如 0x0FFFFFFF000xxxxx，
     * 数据卷为小整数）。unidbg SimpleFileIO.fstat 把 st_ino 硬编码为 7，需在 stat/fstat/lstat 后重写。
     */
    private static long apfsInodeForPath(String path) {
        if (path == null || path.isEmpty()) {
            return -1L;
        }
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < path.length(); i++) {
            h ^= (long) path.charAt(i);
            h *= 0x100000001b3L;
        }
        boolean systemVol = path.startsWith("/System/") || path.startsWith("/usr/")
            || path.startsWith("/private/preboot/") || path.startsWith("/private/var/containers/Shared/")
            || path.startsWith("/var/containers/Shared/") || path.startsWith("/private/var/db/")
            || path.startsWith("/var/db/") || path.startsWith("/AppleInternal")
            || path.startsWith("/sbin/") || path.startsWith("/bin/");
        if (systemVol) {
            return 0x0FFFFFFF00000000L | (h & 0xFFFFFFFFL);
        }
        return (h & 0x7FFFFFFL) + 2L;
    }

    private static long[] readVarintAt(byte[] b, int off) {
        long v = 0L;
        int shift = 0;
        int i = off;
        while (i < b.length) {
            int x = b[i++] & 0xFF;
            v |= (long) (x & 0x7F) << shift;
            if ((x & 0x80) == 0) {
                return new long[]{v, i};
            }
            shift += 7;
        }
        return new long[]{-1L, i};
    }

    private static byte[] writeVarint(long v) {
        byte[] tmp = new byte[10];
        int n = 0;
        do {
            int x = (int) (v & 0x7F);
            v >>>= 7;
            if (v != 0) x |= 0x80;
            tmp[n++] = (byte) x;
        } while (v != 0);
        byte[] out = new byte[n];
        System.arraycopy(tmp, 0, out, 0, n);
        return out;
    }

    /**
     * 解析 f4 明文 protobuf，找到顶层 field 8（sec8）内的 field 14（!noperm!）和 field 70（2128B XML），
     * 用 field 70 的值替换 field 14 的值并重编码长度。
     * @return 新明文或 null（未命中）
     */
    private static byte[] patchF4Sec8Field14Bytes(byte[] data) {
        try {
            // top-level scan for field 8 (wiretype 2)
            int sec8TagStart = -1, sec8ValStart = -1, sec8ValEnd = -1;
            int i = 0;
            while (i < data.length) {
                int tagStart = i;
                long[] kr = readVarintAt(data, i);
                long key = kr[0];
                if (key < 0) return null;
                int f = (int) (key >>> 3), wt = (int) (key & 7);
                i = (int) kr[1];
                int valStart = i;
                int valEnd;
                if (wt == 0) {
                    valEnd = (int) readVarintAt(data, i)[1];
                } else if (wt == 2) {
                    long[] lr = readVarintAt(data, i);
                    if (lr[0] < 0 || lr[0] > data.length) return null;
                    valStart = (int) lr[1];
                    valEnd = valStart + (int) lr[0];
                } else if (wt == 1) {
                    valEnd = i + 8;
                } else if (wt == 5) {
                    valEnd = i + 4;
                } else {
                    return null;
                }
                if (f == 8 && wt == 2) {
                    sec8TagStart = tagStart;
                    sec8ValStart = valStart;
                    sec8ValEnd = valEnd;
                    break;
                }
                i = valEnd;
            }
            if (sec8TagStart < 0 || sec8ValEnd > data.length) return null;

            // scan sec8 for field 14 and field 70
            int f14TagStart = -1, f14ValStart = -1, f14ValEnd = -1;
            int f70ValStart = -1, f70Len = -1;
            int j = sec8ValStart;
            while (j < sec8ValEnd) {
                int tagStart = j;
                long[] kr = readVarintAt(data, j);
                long key = kr[0];
                if (key < 0) return null;
                int f = (int) (key >>> 3), wt = (int) (key & 7);
                j = (int) kr[1];
                int valStart, valEnd;
                if (wt == 0) {
                    valStart = j;
                    valEnd = (int) readVarintAt(data, j)[1];
                } else if (wt == 2) {
                    long[] lr = readVarintAt(data, j);
                    if (lr[0] < 0) return null;
                    valStart = (int) lr[1];
                    valEnd = valStart + (int) lr[0];
                } else if (wt == 1) {
                    valStart = j; valEnd = j + 8;
                } else if (wt == 5) {
                    valStart = j; valEnd = j + 4;
                } else {
                    return null;
                }
                if (f == 14 && wt == 2) {
                    f14TagStart = tagStart; f14ValStart = valStart; f14ValEnd = valEnd;
                } else if (f == 70 && wt == 2) {
                    f70ValStart = valStart; f70Len = valEnd - valStart;
                }
                j = valEnd;
            }
            if (f14TagStart < 0 || f70ValStart < 0 || f70Len <= 8) return null;

            // build new sec8: [sec8 head .. f14 val end) with f14 length replaced by varint(f70Len)
            // 简化：field 14 tag 与 field 70 tag 同为 wiretype2；构造 [sec8ValStart .. f14TagStart)
            //   + tag bytes [f14TagStart .. f14ValStart-lenVarint) 不可直接得知，改为重写 tag+len：
            //   由于 tag 只占 1..2 字节，这里用原始 f14 的 tag 起始，重建 "tag + varint(f70Len)".
            int f14TagLen = 0;
            {
                // 从 f14TagStart 走到 f14ValStart 之前为 tag + 原 len varint：重新编码 f14 key
                long[] kr = readVarintAt(data, f14TagStart);
                f14TagLen = (int) kr[1] - f14TagStart;
            }
            byte[] f14TagBytes = new byte[f14TagLen];
            System.arraycopy(data, f14TagStart, f14TagBytes, 0, f14TagLen);
            byte[] newLenVarint = writeVarint(f70Len);

            int sec8HeadLen = f14TagStart - sec8ValStart; // sec8 中 f14 之前的字节数
            int sec8TailStart = f14ValEnd;
            int sec8TailLen = sec8ValEnd - sec8TailStart;
            int newSec8Len = sec8HeadLen + f14TagLen + newLenVarint.length + f70Len + sec8TailLen;

            // build full new message
            byte[] topPrefix = new byte[sec8TagStart];
            System.arraycopy(data, 0, topPrefix, 0, sec8TagStart);
            byte[] topKeyBytes = new byte[sec8ValStart - sec8TagStart]; // tag + old length varint? no: tag only
            // note: sec8ValStart is after length varint; compute top key length separately:
            int topKeyLen = 0;
            {
                long[] kr = readVarintAt(data, sec8TagStart);
                topKeyLen = (int) kr[1] - sec8TagStart;
            }
            byte[] topKey = new byte[topKeyLen];
            System.arraycopy(data, sec8TagStart, topKey, 0, topKeyLen);
            byte[] newTopLenVarint = writeVarint(newSec8Len);
            int tailLen = data.length - sec8ValEnd;

            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(
                sec8TagStart + topKeyLen + newTopLenVarint.length + newSec8Len + tailLen);
            out.write(topPrefix, 0, topPrefix.length);
            out.write(topKey, 0, topKey.length);
            out.write(newTopLenVarint, 0, newTopLenVarint.length);
            out.write(data, sec8ValStart, sec8HeadLen);
            out.write(f14TagBytes, 0, f14TagBytes.length);
            out.write(newLenVarint, 0, newLenVarint.length);
            out.write(data, f70ValStart, f70Len);
            out.write(data, sec8TailStart, sec8TailLen);
            out.write(data, sec8ValEnd, tailLen);
            return out.toByteArray();
        } catch (Throwable t) {
            return null;
        }
    }

    /** protobuf 叶子/消息容器（保留原始字节，便于无损重排）。 */
    static final class PbField {
        int field;
        int wire;
        long varint;
        byte[] bytes;

        PbField(int field, int wire, long varint, byte[] bytes) {
            this.field = field;
            this.wire = wire;
            this.varint = varint;
            this.bytes = bytes;
        }
    }

    static java.util.List<PbField> pbParseFields(byte[] b) {
        java.util.List<PbField> out = new java.util.ArrayList<>();
        int i = 0;
        while (i < b.length) {
            long[] kr = readVarintAt(b, i);
            if (kr[0] <= 0 || kr[1] <= i) return null;
            int f = (int) (kr[0] >>> 3);
            int wt = (int) (kr[0] & 7);
            i = (int) kr[1];
            if (wt == 0) {
                long[] vr = readVarintAt(b, i);
                if (vr[1] <= i) return null;
                i = (int) vr[1];
                out.add(new PbField(f, 0, vr[0], null));
            } else if (wt == 2) {
                long[] lr = readVarintAt(b, i);
                if (lr[0] < 0 || lr[1] + lr[0] > b.length) return null;
                int start = (int) lr[1];
                int len = (int) lr[0];
                out.add(new PbField(f, 2, 0, java.util.Arrays.copyOfRange(b, start, start + len)));
                i = start + len;
            } else if (wt == 1) {
                if (i + 8 > b.length) return null;
                out.add(new PbField(f, 1, 0, java.util.Arrays.copyOfRange(b, i, i + 8)));
                i += 8;
            } else if (wt == 5) {
                if (i + 4 > b.length) return null;
                out.add(new PbField(f, 5, 0, java.util.Arrays.copyOfRange(b, i, i + 4)));
                i += 4;
            } else {
                return null;
            }
        }
        return out;
    }

    static byte[] pbSerializeFields(java.util.List<PbField> fs) {
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        for (PbField f : fs) {
            writeVarintTo(bo, ((long) f.field << 3) | f.wire);
            if (f.wire == 0) {
                writeVarintTo(bo, f.varint);
            } else if (f.wire == 2) {
                writeVarintTo(bo, f.bytes == null ? 0 : f.bytes.length);
                if (f.bytes != null) {
                    bo.write(f.bytes, 0, f.bytes.length);
                }
            } else if (f.bytes != null) {
                bo.write(f.bytes, 0, f.bytes.length);
            }
        }
        return bo.toByteArray();
    }

    private static void writeVarintTo(java.io.ByteArrayOutputStream bo, long v) {
        while ((v & ~0x7FL) != 0L) {
            bo.write((int) ((v & 0x7FL) | 0x80L));
            v >>>= 7;
        }
        bo.write((int) v);
    }

    private static long zigzagEncode(long v) {
        return (v << 1) ^ (v >> 63);
    }

    /**
     * mode=2（/sdi/get_token 顶层 1）与 mode=3（/ri/report 嵌套 12.1.1）快速补全：
     * 把设备画像 submessage 里的剩余缺口字段
     * （1.29/1.30/1.140/1.141、1.116/1.117、1.109–1.111、1.137–1.139、1.26、1.50、1.20==1.47）
     * 替换为当前设备按 device_id / vendor_id 确定性派生的值，整数字段按 Protobuf sint64 ZigZag 编码。
     * 仅 UNIDBG_MS_FILL_MODE2=1 时启用。
     */
    static boolean shouldPatchMsF4Mode(long mode) {
        return mode == 0L || mode == 2L;
    }

    private static boolean patchDeviceProfileFields(
        java.util.List<PbField> inner, java.util.Map<Integer, Object> subs
    ) {
        if (inner == null || inner.isEmpty() || subs == null || subs.isEmpty()) {
            return false;
        }
        boolean changed = false;
        java.util.Set<Integer> present = new java.util.HashSet<>();
        for (PbField c : inner) {
            if (c.wire == 0 && (c.field == 107 || c.field == 108)
                && Long.compareUnsigned(c.varint, 0xFFFF_FFFF_0000_0000L) >= 0) {
                c.varint = zigzagEncode(-999999L);
                changed = true;
            }
            Object v = subs.get(c.field);
            if (v == null) continue;
            present.add(c.field);
            if (v instanceof Long) {
                c.wire = 0;
                c.varint = zigzagEncode((Long) v);
                c.bytes = null;
            } else {
                c.wire = 2;
                c.varint = 0;
                c.bytes = ((String) v).getBytes(StandardCharsets.UTF_8);
            }
            changed = true;
        }
        for (java.util.Map.Entry<Integer, Object> e : subs.entrySet()) {
            if (present.contains(e.getKey())) continue;
            Object v = e.getValue();
            inner.add(v instanceof Long
                ? new PbField(e.getKey(), 0, zigzagEncode((Long) v), null)
                : new PbField(e.getKey(), 2, 0, ((String) v).getBytes(StandardCharsets.UTF_8)));
            changed = true;
        }
        return changed;
    }

    byte[] patchMode2Gaps(byte[] data) {
        try {
            java.util.List<PbField> top = pbParseFields(data);
            if (top == null) return null;
            java.util.Map<Integer, Object> all = buildMode2FieldValues(currentDeviceId());
            java.util.Map<Integer, Object> subs = all;
            String only = System.getenv("UNIDBG_MS_FILL_MODE2_FIELDS");
            if (only != null && !only.trim().isEmpty()) {
                subs = new java.util.LinkedHashMap<>();
                for (String s : only.split(",")) {
                    try {
                        int k = Integer.parseInt(s.trim());
                        if (all.containsKey(k)) subs.put(k, all.get(k));
                    } catch (Throwable ignored) {
                    }
                }
            }
            boolean changed = false;
            for (PbField f : top) {
                if (f.field == 1 && f.wire == 2 && f.bytes != null && f.bytes.length > 0) {
                    // /sdi/get_token 明文：顶层 field 1 即设备画像
                    java.util.List<PbField> inner = pbParseFields(f.bytes);
                    if (patchDeviceProfileFields(inner, subs)) {
                        f.bytes = pbSerializeFields(inner);
                        changed = true;
                    }
                } else if (f.field == 12 && f.wire == 2 && f.bytes != null && f.bytes.length > 0) {
                    // /ri/report 明文：嵌套在 field 12 -> field 1 -> field 1 的设备画像
                    java.util.List<PbField> sec12 = pbParseFields(f.bytes);
                    if (sec12 == null) continue;
                    boolean sec12Changed = false;
                    for (PbField s12f : sec12) {
                        if (s12f.field != 1 || s12f.wire != 2 || s12f.bytes == null || s12f.bytes.length == 0) {
                            continue;
                        }
                        java.util.List<PbField> s12inner = pbParseFields(s12f.bytes);
                        if (s12inner == null) continue;
                        boolean s12InnerChanged = false;
                        for (PbField prof : s12inner) {
                            if (prof.field != 1 || prof.wire != 2 || prof.bytes == null || prof.bytes.length == 0) {
                                continue;
                            }
                            java.util.List<PbField> profFields = pbParseFields(prof.bytes);
                            if (patchDeviceProfileFields(profFields, subs)) {
                                prof.bytes = pbSerializeFields(profFields);
                                s12InnerChanged = true;
                            }
                        }
                        if (s12InnerChanged) {
                            s12f.bytes = pbSerializeFields(s12inner);
                            sec12Changed = true;
                        }
                    }
                    if (sec12Changed) {
                        f.bytes = pbSerializeFields(sec12);
                        changed = true;
                    }
                } else if (f.field == 4 && f.wire == 2 && f.bytes != null && f.bytes.length > 0) {
                    // /ri/report sec4: 补全豆包官方 Apple Team ID (4.15 = b64("96L78H6LMH"))
                    java.util.List<PbField> sec4 = pbParseFields(f.bytes);
                    if (sec4 != null && patchSec4Fields(sec4)) {
                        f.bytes = pbSerializeFields(sec4);
                        changed = true;
                    }
                } else if (f.field == 6 && f.wire == 2 && f.bytes != null && f.bytes.length > 0) {
                    // /ri/report sec6: 补全真机 dyld_v1 标识 (6.7)、按设备派生的系统/缓存 UUID (6.19/6.20/6.21)
                    // 以及开机相对秒/纳秒 (6.18 / 6.2002)。
                    java.util.List<PbField> sec6 = pbParseFields(f.bytes);
                    if (sec6 != null) {
                        String baseId = (currentDeviceId() == null || currentDeviceId().isEmpty())
                            ? "default-device" : currentDeviceId();
                        DeviceTiming t6 = currentTiming();
                        long nowMs = System.currentTimeMillis();
                        long upMs = (t6 != null && t6.bootTimeSec > 1_600_000_000L)
                            ? Math.max(0L, nowMs - t6.bootTimeSec * 1000L) : 0L;
                        if (patchSec6Fields(sec6, baseId, upMs)) {
                            f.bytes = pbSerializeFields(sec6);
                            changed = true;
                        }
                    }
                } else if ((f.field == 8 || f.field == 10) && f.wire == 2 && f.bytes != null && f.bytes.length > 0) {
                    // /ri/report sec8 (8.47/8.56/8.61/8.64/8.20) & sec10 (10.1/10.10/10.11/10.12)
                    java.util.List<PbField> secFields = pbParseFields(f.bytes);
                    if (secFields == null) continue;
                    String baseId = (currentDeviceId() == null || currentDeviceId().isEmpty())
                        ? "default-device" : currentDeviceId();
                    String perBundleUuid = derivedUuid(baseId, 861);
                    String perContainerUuid = derivedUuid(baseId, 847);
                    DeviceTiming timing = currentTiming();
                    long appInstallSec = (timing != null && timing.sysInstallSec > 1_600_000_000L)
                        ? (timing.sysInstallSec + 120L)
                        : (System.currentTimeMillis() / 1000L - 86400L * 30L);
                    // 10.1 的 tf_i / dyn_feature 需要真机 App 安装路径；从同一 sec10 的 10.12.a101 取当前运行的真实 bundle 路径
                    String bundleDir = null;
                    long d26 = 0L;
                    long d27 = 0L;
                    if (f.field == 10) {
                        bundleDir = extractBundleDirFromSec10(secFields);
                        if (bundleDir == null || bundleDir.isEmpty()) {
                            bundleDir = "/private/var/containers/Bundle/Application/"
                                + perContainerUuid + "/Grace.app";
                        }
                        // 10.10.d26/d27 与 /sdi/get_token 1.140/1.141 同源（真机 16.3.0 实测完全相等）
                        Object v140 = all.get(140);
                        Object v141 = all.get(141);
                        if (v140 instanceof Long) d26 = (Long) v140;
                        if (v141 instanceof Long) d27 = (Long) v141;
                    }
                    boolean secChanged = false;
                    if (f.field == 8 && patchSec8ExtraFields(secFields, baseId, perContainerUuid)) {
                        secChanged = true;
                    }
                    for (PbField sf : secFields) {
                        if (sf.wire != 2 || sf.bytes == null || sf.bytes.length == 0) continue;
                        if (f.field == 8 && sf.field == 5) {
                            String orig = new String(sf.bytes, StandardCharsets.UTF_8);
                            String upd = patchSec8Field5Json(orig, appInstallSec);
                            if (!upd.equals(orig)) {
                                sf.bytes = upd.getBytes(StandardCharsets.UTF_8);
                                secChanged = true;
                            }
                        } else if ((f.field == 8 && (sf.field == 47 || sf.field == 61))
                            || (f.field == 10 && sf.field == 12)) {
                            String orig = new String(sf.bytes, StandardCharsets.UTF_8);
                            String upd = orig
                                .replace("ED4E0DC9-902A-3666-8199-9E461B89C35A", perBundleUuid)
                                .replace("B4947DAE-CF0F-32D8-8142-40E7F97FE5DC", perContainerUuid);
                            if (f.field == 10 && sf.field == 12) {
                                upd = patchSec10Field12Json(upd, appInstallSec);
                            }
                            if (!upd.equals(orig)) {
                                sf.bytes = upd.getBytes(StandardCharsets.UTF_8);
                                secChanged = true;
                            }
                        } else if (f.field == 10 && sf.field == 1) {
                            String orig = new String(sf.bytes, StandardCharsets.UTF_8);
                            String upd = patchSec10Field1Json(orig, baseId, bundleDir, appInstallSec);
                            if (!upd.equals(orig)) {
                                sf.bytes = upd.getBytes(StandardCharsets.UTF_8);
                                secChanged = true;
                            }
                        } else if (f.field == 10 && sf.field == 10) {
                            String orig = new String(sf.bytes, StandardCharsets.UTF_8);
                            String upd = patchSec10Field10Json(orig, timing, baseId, d26, d27);
                            if (!upd.equals(orig)) {
                                sf.bytes = upd.getBytes(StandardCharsets.UTF_8);
                                secChanged = true;
                            }
                        } else if (f.field == 10 && sf.field == 11) {
                            String orig = new String(sf.bytes, StandardCharsets.UTF_8);
                            String upd = patchSec10Field11Json(orig, appInstallSec, baseId);
                            if (!upd.equals(orig)) {
                                sf.bytes = upd.getBytes(StandardCharsets.UTF_8);
                                secChanged = true;
                            }
                        }
                    }
                    if (secChanged) {
                        f.bytes = pbSerializeFields(secFields);
                        changed = true;
                    }
                }
            }
            return changed ? pbSerializeFields(top) : null;
        } catch (Throwable t) {
            return null;
        }
    }

    /** 把 JSON 文本中形如 "key":123 或 "key":123.0 的数值字段替换为 value（找不到则原样返回）。 */
    private static String replaceJsonIntField(String json, String key, long value) {
        if (json == null || json.isEmpty()) {
            return json;
        }
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("\"" + key + "\"\\s*:\\s*(-?[0-9]+(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)")
            .matcher(json);
        if (!m.find()) {
            return json;
        }
        return json.substring(0, m.start(1)) + value + json.substring(m.end(1));
    }

    /** 仅在 JSON 数值字段当前值为 0 时写入 value。 */
    private static String replaceJsonIntFieldIfZero(String json, String key, long value) {
        if (json == null || json.isEmpty()) {
            return json;
        }
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("\"" + key + "\"\\s*:\\s*(-?[0-9]+(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)")
            .matcher(json);
        if (!m.find()) {
            return json;
        }
        try {
            if (Double.parseDouble(m.group(1)) != 0.0) {
                return json;
            }
        } catch (NumberFormatException e) {
            return json;
        }
        return json.substring(0, m.start(1)) + value + json.substring(m.end(1));
    }

    /** 把 JSON 文本中形如 "key":"old" 的字符串字段替换为 value（找不到则原样返回）。 */
    private static String replaceJsonStringField(String json, String key, String value) {
        if (json == null || json.isEmpty()) {
            return json;
        }
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"")
            .matcher(json);
        if (!m.find()) {
            return json;
        }
        return json.substring(0, m.start(1)) + value + json.substring(m.end(1));
    }

    static String patchSec10Field10Json(String orig, DeviceTiming timing) {
        return patchSec10Field10Json(orig, timing, null, 0L, 0L);
    }

    static String patchSec10Field10Json(String orig, DeviceTiming timing, String baseId) {
        return patchSec10Field10Json(orig, timing, baseId, 0L, 0L);
    }

    /**
     * 10.10 补丁（对照真机 16.3.0 实测）：
     * <ul>
     * <li>d26 / d27 与 /sdi/get_token 的 1.140 / 1.141 同源（实测完全相等），由调用方传入；</li>
     * <li>d20 / d21 真机为 false / false，原实现把它们由 false 反转为 true 是错误方向，已移除；</li>
     * <li>d23 / d24 / d25 仅在 native 留空或 !noperm! 时补全。</li>
     * </ul>
     */
    static String patchSec10Field10Json(String orig, DeviceTiming timing, String baseId, long d26, long d27) {
        if (orig == null || orig.isEmpty()) {
            return orig;
        }
        String out = orig;
        if (d26 > 0L) {
            out = replaceJsonIntField(out, "d26", d26);
        }
        if (d27 > 0L) {
            out = replaceJsonIntField(out, "d27", d27);
        }
        if (baseId == null || baseId.isEmpty()) {
            return out;
        }
        if (out.contains("\"d23\":\"!noperm!\"")) {
            out = out.replace("\"d23\":\"!noperm!\"", "\"d23\":\"" + sha384HexUpper(baseId + ":1010:d23") + "\"");
        }
        if (out.contains("\"d24\":\"!noperm!\"")) {
            out = out.replace("\"d24\":\"!noperm!\"", "\"d24\":\"" + derivedUuidStatic(baseId, 101024) + "\"");
        }
        if (out.contains("\"d25\":\"\"")) {
            out = out.replace("\"d25\":\"\"", "\"d25\":\"" + derivedUuidStatic(baseId, 101025) + "\"");
        }
        return out;
    }

    static String patchSec10Field11Json(String orig) {
        return patchSec10Field11Json(orig, 0L);
    }

    /**
     * 10.11 补丁（对照真机 16.3.0 实测）：
     * s100=-1, s101=-1, s102=1, s111="45", s115=1, s118=79, s119=987。
     * 原实现把 s100..s102 归零、把 s111 改写为安装时间，方向均与真机相反。
     */
    static String patchSec10Field11Json(String orig, long appInstallSec) {
        if (orig == null || orig.isEmpty()) {
            return orig;
        }
        String out = orig;
        out = replaceJsonIntField(out, "s100", -1L);
        out = replaceJsonIntField(out, "s101", -1L);
        out = replaceJsonIntField(out, "s102", 1L);
        out = replaceJsonStringField(out, "s111", "45");
        out = replaceJsonIntFieldIfZero(out, "s115", 1L);
        out = replaceJsonIntFieldIfZero(out, "s118", 79L);
        out = replaceJsonIntFieldIfZero(out, "s119", 987L);
        return out;
    }

    static String patchSec10Field11Json(String orig, long appInstallSec, String baseId) {
        String out = patchSec10Field11Json(orig, appInstallSec);
        if (out == null || out.isEmpty() || baseId == null || baseId.isEmpty()) {
            return out;
        }
        if (out.contains("\"s109\":\"\"")) {
            out = out.replace("\"s109\":\"\"", "\"s109\":\"" + derivedUuidStatic(baseId, 101109) + "\"");
        }
        if (out.contains("\"s110\":\"\"")) {
            out = out.replace("\"s110\":\"\"", "\"s110\":\"" + derivedUuidStatic(baseId, 101110) + "\"");
        }
        return out;
    }

    static String patchSec8Field5Json(String orig, long appInstallSec) {
        if (orig == null || orig.isEmpty() || appInstallSec <= 1_600_000_000L) {
            return orig;
        }
        long nowSec = System.currentTimeMillis() / 1000L;
        String out = orig;
        for (String key : new String[]{"m", "c", "b"}) {
            java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + key + "\"\\s*:\\s*([0-9]{9,12})")
                .matcher(out);
            if (m.find()) {
                try {
                    long cur = Long.parseLong(m.group(1));
                    if (Math.abs(nowSec - cur) <= 600L) {
                        out = out.substring(0, m.start(1)) + appInstallSec + out.substring(m.end(1));
                    }
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return out;
    }

    static String patchSec10Field12Json(String orig, long appInstallSec) {
        if (orig == null || orig.isEmpty() || appInstallSec <= 1_600_000_000L) {
            return orig;
        }
        String out = orig
            .replace("1796297688", Long.toString(appInstallSec))
            .replace("1796297689", Long.toString(appInstallSec + 1L));
        long nowSec = System.currentTimeMillis() / 1000L;
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("\"a105\"\\s*:\\s*\"([0-9]{9,12})\\|([0-9]{9,12})\\|([0-9]{9,12})\"")
            .matcher(out);
        if (m.find()) {
            // 真机 16.3.0 实测 a105 为当前秒（now-1|now+1|now-1），而非安装时间
            String rep = (nowSec - 1L) + "|" + (nowSec + 1L) + "|" + (nowSec - 1L);
            out = out.substring(0, m.start(1)) + rep + out.substring(m.end(3));
        }
        return out;
    }

    static String patchSec10Field1Json(String orig) {
        if (orig == null || orig.isEmpty()) {
            return orig;
        }
        // 真机 16.3.0 的 dyn_feature.2003.oc 保留 /usr/lib/libobjc.A.dylib，
        // 原实现把它替换成空串属于反向清理，这里不再改写。
        return orig;
    }

    /** 真机 16.3.0（iOS 16.2 / arm64e）top.10.1.fc 实测 6 段 ARM64 指令 hex。 */
    private static final String REAL_IOS16_FC_PROLOGUES =
        "[\"1031a6f000021fd6030100547f2303d5\","
        + "\"7f2303d5ff8300d1fd7b01a9fd430091\","
        + "\"300480d2011000d4030100547f2303d5\","
        + "\"e10b40a9e31341a9e51b42a9e71b40f9\","
        + "\"e20301aae10300aa089c1ad0008545f9\","
        + "\"7f2303d5ff0303d1f85f08a9f65709a9\"]";

    /** 真机 16.3.0 top.8.69 证书 Subject base64（解码为 com.bot.doubaosubject.CN*Hcdqq）。 */
    private static final String REAL_IOS16_CERT_SUBJECT_B64 = "Y29tLmJvdC5kb3ViYW9zdWJqZWN0LkNOKkhjZHFx";

    private static final String[] TF_I_FRAMEWORKS = new String[]{
        "FlowBasicDynamic.framework",
        "HWBLEDevicesSDK.framework",
        "boringssl.framework",
        "frame_selector.framework",
        "isecgm.framework"
    };

    /**
     * 构造真机 16.3.0 top.10.1.tf_i（嵌套 JSON 字符串）：
     * a/d/f=true，h 为 5 个内嵌 framework 路径 → 安装时间，j 为同一批 framework 的团队标识。
     */
    static String buildRealTfIJson(String bundleDir, long installSec) {
        String dir = bundleDir != null ? bundleDir : "";
        StringBuilder h = new StringBuilder();
        StringBuilder j = new StringBuilder();
        for (int i = 0; i < TF_I_FRAMEWORKS.length; i++) {
            String p = dir + "/Frameworks/" + TF_I_FRAMEWORKS[i];
            if (i > 0) {
                h.append(',');
                j.append(',');
            }
            h.append('"').append(p).append("\":").append(installSec);
            j.append('"').append(p).append("\":{\"i\":\"com.icraze.gtatracker\",\"t\":\"T8ALTGMVXN\"}");
        }
        return "{\"a\":true,\"b\":false,\"c\":false,\"d\":true,\"e\":false,\"f\":true,\"g\":{},\"h\":{"
            + h + "},\"i\":[],\"j\":{" + j + "}}";
    }

    /** 构造真机 16.3.0 top.10.1.dyn_feature.2003（oc 15 项 + c 6 项）。 */
    static String buildRealDynFeature2003Json(String bundleDir) {
        String dir = bundleDir != null ? bundleDir : "";
        String app = dir + "/Grace";
        String fw = dir + "/Frameworks/FlowBasicDynamic.framework/FlowBasicDynamic;";
        return "{\"oc\":["
            + "\"/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture\","
            + "\"/System/Library/Frameworks/CoreLocation.framework/CoreLocation\","
            + "\"/System/Library/Frameworks/CoreLocation.framework/CoreLocation\","
            + "\"" + app + "\","
            + "\"" + fw + "\","
            + "\"/System/Library/PrivateFrameworks/AVFCore.framework/AVFCore\","
            + "\"/System/Library/PrivateFrameworks/AVFCore.framework/AVFCore\","
            + "\"/usr/lib/libobjc.A.dylib\","
            + "\"/usr/lib/libobjc.A.dylib\","
            + "\"/usr/lib/libobjc.A.dylib\","
            + "\"/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture\","
            + "\"/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture\","
            + "\"/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture\","
            + "\"/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture\","
            + "\"\"],"
            + "\"c\":[true,true,true,true,true,false],\"ver\":2}";
    }

    /** 构造真机 16.3.0 top.10.1.dyn_feature.2004（两段 ARM64 指令 hex）。 */
    static String buildRealDynFeature2004Json() {
        return "{\"results\":[[0,\"503a80d2011000d4030100547f2303d5\"],"
            + "[0,\"1035c1f000021fd6fd030091080040b9\"]],\"ver\":1}";
    }

    /** 从 10.12 JSON 的 a101 提取当前运行 App 的 bundle 目录（/private/var/.../Grace.app）。 */
    static String extractBundleDirFromSec10(java.util.List<PbField> sec10) {
        if (sec10 == null) {
            return null;
        }
        for (PbField sf : sec10) {
            if (sf.field == 12 && sf.wire == 2 && sf.bytes != null) {
                String json = new String(sf.bytes, StandardCharsets.UTF_8);
                String a101 = jsonStringFieldValue(json, "a101");
                if (a101 != null) {
                    int g = a101.indexOf("/Grace.app");
                    if (g > 0) {
                        String dir = a101.substring(0, g + "/Grace.app".length());
                        if (dir.startsWith("/var/")) {
                            dir = "/private" + dir;
                        }
                        return dir;
                    }
                }
            }
        }
        return null;
    }

    /** 读取 JSON 文本中 "key":"value" 的原始字符串值（未反转义）。 */
    private static String jsonStringFieldValue(String json, String key) {
        if (json == null || json.isEmpty()) {
            return null;
        }
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"")
            .matcher(json);
        return m.find() ? m.group(1) : null;
    }

    /** 替换 JSON 文本中 "key":"<escaped string>" 的字符串值，rawValue 会按 JSON 规则转义。 */
    private static String replaceJsonStringValueEscaped(String json, String key, String rawValue) {
        if (json == null || json.isEmpty()) {
            return json;
        }
        String marker = "\"" + key + "\":\"";
        int idx = json.indexOf(marker);
        if (idx < 0) {
            return json;
        }
        int start = idx + marker.length();
        int i = start;
        while (i < json.length()) {
            char c = json.charAt(i);
            if (c == '\\') {
                i += 2;
                continue;
            }
            if (c == '"') {
                break;
            }
            i++;
        }
        if (i >= json.length()) {
            return json;
        }
        String escaped = rawValue.replace("\\", "\\\\").replace("\"", "\\\"");
        return json.substring(0, start) + escaped + json.substring(i);
    }

    /** 提取 JSON 文本中 "key":{...} 的对象原文（含花括号）。 */
    private static String jsonObjectValue(String json, String key) {
        if (json == null || json.isEmpty()) {
            return null;
        }
        String marker = "\"" + key + "\":{";
        int idx = json.indexOf(marker);
        if (idx < 0) {
            return null;
        }
        int start = idx + marker.length() - 1;
        int depth = 0;
        boolean inStr = false;
        for (int i = start; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inStr) {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    inStr = false;
                }
            } else if (c == '"') {
                inStr = true;
            } else if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return json.substring(start, i + 1);
                }
            }
        }
        return null;
    }

    /** 替换 JSON 文本中 "key":{...} 的整个对象。 */
    private static String replaceJsonObjectValue(String json, String key, String newObjectJson) {
        String cur = jsonObjectValue(json, key);
        if (cur == null) {
            return json;
        }
        String marker = "\"" + key + "\":{";
        int idx = json.indexOf(marker);
        int start = idx + marker.length() - 1;
        return json.substring(0, start) + newObjectJson + json.substring(start + cur.length());
    }

    static String patchSec10Field1Json(String orig, String baseId) {
        return patchSec10Field1Json(orig, baseId, null, 0L);
    }

    /**
     * 对照真机 16.3.0 实测修正 top.10.1：
     * <ul>
     * <li>fc：真机为嵌套转义 JSON 字符串（6 段 16B ARM64 hex），原 replace 匹配的是未转义形态导致 0 次命中；</li>
     * <li>tf_i：补全 5 个内嵌 framework 的 mtime 与团队标识；</li>
     * <li>dyn_feature.2003.oc / c 与 2004.results：补全 15 项镜像路径与 2 段指令 hex；</li>
     * <li>opps / cpps：真机为空串，不再反向补值；</li>
     * <li>2002.dylibs / regionfns 保持 native 的 !empty!（真机那串是测试机 RootHide 注入库，不照抄）。</li>
     * </ul>
     */
    static String patchSec10Field1Json(String orig, String baseId, String bundleDir, long appInstallSec) {
        String out = patchSec10Field1Json(orig);
        if (out == null || out.isEmpty()) {
            return out;
        }
        if (baseId != null && !baseId.isEmpty()) {
            long h = java.util.UUID.nameUUIDFromBytes((baseId + ":1001").getBytes(StandardCharsets.UTF_8))
                .getLeastSignificantBits() & Long.MAX_VALUE;
            if (out.contains("\"psrusg\":\"\"")) {
                double baseCpu = 0.21 + ((h % 70) / 1000.0);
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 6; i++) {
                    if (i > 0) sb.append(' ');
                    double v = Math.max(0.05, baseCpu - i * 0.018);
                    sb.append(String.format(java.util.Locale.US, "%.17f", v));
                }
                out = out.replace("\"psrusg\":\"\"", "\"psrusg\":\"" + sb + "\"");
            }
        }
        // fc：替换嵌套转义 JSON 字符串
        if (out.contains("\"fc\":\"[\\\"\\\",\\\"\\\",\\\"\\\",\\\"\\\",\\\"\\\",\\\"\\\"]\"")) {
            out = replaceJsonStringValueEscaped(out, "fc", REAL_IOS16_FC_PROLOGUES);
        }
        // tf_i：真机为嵌套 JSON 字符串，仅当 native 全 false/空时补全
        if (out.contains("\"tf_i\":\"{\\\"a\\\":false,\\\"b\\\":false,\\\"c\\\":false,\\\"d\\\":false,\\\"e\\\":false,\\\"f\\\":false,\\\"g\\\":{},\\\"h\\\":{},\\\"i\\\":[],\\\"j\\\":{}}\"")) {
            String tfI = buildRealTfIJson(bundleDir, appInstallSec > 1_600_000_000L
                ? appInstallSec : System.currentTimeMillis() / 1000L);
            out = replaceJsonStringValueEscaped(out, "tf_i", tfI);
        }
        // dyn_feature：仅重写 2003 / 2004，保留 2001/2002 原样（2002 保持 !empty!）
        String dyn = jsonObjectValue(out, "dyn_feature");
        if (dyn != null) {
            String newDyn = replaceJsonObjectValue(dyn, "2003", buildRealDynFeature2003Json(bundleDir));
            newDyn = replaceJsonObjectValue(newDyn, "2004", buildRealDynFeature2004Json());
            if (!newDyn.equals(dyn)) {
                out = replaceJsonObjectValue(out, "dyn_feature", newDyn);
            }
        }
        return out;
    }

    static boolean patchSec6Fields(java.util.List<PbField> sec6, String baseId) {
        return patchSec6Fields(sec6, baseId, 0L);
    }

    /**
     * 6.18 / 6.2002 真机为 CLOCK_UPTIME_RAW 活跃时长（秒 / 纳秒），远小于 d18（含睡眠的总开机时长，
     * real163 为 2748s vs d18≈8 天）；native 在 Unidbg 下落成 Unix 纪元秒/纳秒。
     * 这里按设备派生一个严格小于 d18/1000 的活跃时长，并补上非零微秒位，避免 6.2002 末尾 6 个 0。
     */
    static boolean patchSec6Fields(java.util.List<PbField> sec6, String baseId, long upMs) {
        if (sec6 == null || baseId == null || baseId.isEmpty()) {
            return false;
        }
        java.util.Set<Integer> present = new java.util.HashSet<>();
        for (PbField sf : sec6) {
            present.add(sf.field);
        }
        boolean changed = false;
        if (upMs > 0L) {
            long totalUpSec = upMs / 1000L;
            if (totalUpSec > 1L) {
                java.util.UUID u = java.util.UUID.nameUUIDFromBytes(
                    (baseId + ":uptime_raw").getBytes(StandardCharsets.UTF_8));
                long h = u.getLeastSignificantBits() & Long.MAX_VALUE;
                long activeSec = 600L + (h % 6600L);
                long maxActive = totalUpSec - 1L;
                if (activeSec >= maxActive) {
                    activeSec = Math.max(1L, maxActive);
                }
                long fracMicros = 100_000L + ((h >>> 20) % 900_000L);
                long activeNs = activeSec * 1_000_000_000L + fracMicros * 1000L;
                for (PbField sf : sec6) {
                    if (sf.field == 18 && sf.wire == 0) {
                        long zz = zigzagEncode(activeSec);
                        if (sf.varint != zz) {
                            sf.varint = zz;
                            changed = true;
                        }
                    } else if (sf.field == 2002 && sf.wire == 2) {
                        byte[] nb = Long.toString(activeNs).getBytes(StandardCharsets.UTF_8);
                        if (!java.util.Arrays.equals(sf.bytes, nb)) {
                            sf.bytes = nb;
                            changed = true;
                        }
                    }
                }
            }
        }
        for (PbField sf : sec6) {
            if (sf.field == 3 && sf.wire == 2 && sf.bytes != null
                && "zh".equals(new String(sf.bytes, StandardCharsets.UTF_8))) {
                sf.bytes = "zh-Hans-CN".getBytes(StandardCharsets.UTF_8);
                changed = true;
            } else if (sf.field == 8 && sf.wire == 2 && sf.bytes != null
                && "arm64e".equals(new String(sf.bytes, StandardCharsets.UTF_8))) {
                sf.bytes = "ARM64E".getBytes(StandardCharsets.UTF_8);
                changed = true;
            }
        }
        if (!present.contains(6)) {
            // 真机 6.6 为 kern.bootsessionuuid（36 字节标准 UUID）
            sec6.add(new PbField(6, 2, 0, derivedUuidStatic(baseId, 606).getBytes(StandardCharsets.UTF_8)));
            changed = true;
        }
        if (!present.contains(7)) {
            sec6.add(new PbField(7, 2, 0, "ZHlsZF92MSAgYXJtNjRl".getBytes(StandardCharsets.UTF_8)));
            changed = true;
        }
        for (int fld : new int[]{19, 20, 21}) {
            if (!present.contains(fld)) {
                sec6.add(new PbField(fld, 2, 0, derivedUuidStatic(baseId, 600 + fld).getBytes(StandardCharsets.UTF_8)));
                changed = true;
            }
        }
        return changed;
    }

    /** 真机 16.3.0 /ri/report top.4.15：豆包官方 Apple Team ID（base64("96L78H6LMH")）。 */
    private static final String REAL_IOS16_TEAM_ID_B64 = "b64-OTZMNzhINkxNSA==";

    static boolean patchSec4Fields(java.util.List<PbField> sec4) {
        if (sec4 == null) {
            return false;
        }
        boolean changed = false;
        boolean has15 = false;
        java.util.Iterator<PbField> it = sec4.iterator();
        while (it.hasNext()) {
            PbField sf = it.next();
            if (sf.field == 15) {
                has15 = true;
            } else if (sf.field == 23 && sf.wire == 0) {
                // 真机 16.3.0 /ri/report top.4 不存在 4.23（本地多出的安装时间戳）
                it.remove();
                changed = true;
            }
        }
        if (!has15) {
            sec4.add(new PbField(15, 2, 0, REAL_IOS16_TEAM_ID_B64.getBytes(StandardCharsets.UTF_8)));
            changed = true;
        }
        return changed;
    }

    static boolean patchSec8ExtraFields(
        java.util.List<PbField> sec8, String baseId, String perContainerUuid
    ) {
        if (sec8 == null || baseId == null || baseId.isEmpty()) {
            return false;
        }
        boolean changed = false;
        // 1) 移除 8.20 残留的 1999997 占位整型（真机无此字段）
        java.util.Iterator<PbField> it = sec8.iterator();
        int envCount = 0;
        int idx64 = 0;
        while (it.hasNext()) {
            PbField sf = it.next();
            if (sf.field == 20 && sf.wire == 0 && sf.varint == 1999997L) {
                it.remove();
                changed = true;
                continue;
            }
            if ((sf.field == 13 || sf.field == 73) && sf.wire == 0) {
                // 真机 16.3.0 实测不存在 8.13 / 8.73（本地多出的异常标志位）
                it.remove();
                changed = true;
                continue;
            }
            if (sf.field == 69 && sf.wire == 2 && sf.bytes != null) {
                // 真机 16.3.0 证书 Subject base64 固定为 "com.bot.doubaosubject.CN*Hcdqq"；
                // 本地 native 拼接顺序错乱为 "*Hcdcom.bot.doubaoqqC"，按真机值归一化。
                String cur = new String(sf.bytes, StandardCharsets.UTF_8);
                if (!REAL_IOS16_CERT_SUBJECT_B64.equals(cur)) {
                    sf.bytes = REAL_IOS16_CERT_SUBJECT_B64.getBytes(StandardCharsets.UTF_8);
                    changed = true;
                }
            } else if (sf.field == 47 && sf.wire == 2) {
                envCount++;
            } else if (sf.field == 56 && sf.wire == 2 && sf.bytes != null
                && "!notset!".equals(new String(sf.bytes, StandardCharsets.UTF_8))) {
                String md5Like = sha384HexUpper(baseId + ":856").substring(0, 32).toLowerCase();
                sf.bytes = md5Like.getBytes(StandardCharsets.UTF_8);
                changed = true;
            } else if (sf.field == 64 && sf.wire == 2 && sf.bytes != null
                && "0".equals(new String(sf.bytes, StandardCharsets.UTF_8))) {
                long h64 = java.util.UUID.nameUUIDFromBytes((baseId + ":864:" + idx64).getBytes(StandardCharsets.UTF_8))
                    .getLeastSignificantBits() & 0xFFFF_FFFFL;
                if (h64 < 100_000_000L) h64 += 400_000_000L;
                sf.bytes = Long.toString(h64).getBytes(StandardCharsets.UTF_8);
                idx64++;
                changed = true;
            }
        }
        // 2) 若 8.47 环境变量仅有 CFFIXED_USER_HOME（1 条），补齐标准 iOS UIKitApp 其余 10 条环境变量
        if (envCount == 1 && perContainerUuid != null && !perContainerUuid.isEmpty()) {
            String dataDir = "/private/var/mobile/Containers/Data/Application/" + perContainerUuid;
            String xpcTag = sha384HexUpper(baseId + ":xpc").substring(0, 4).toLowerCase();
            String[] extraEnvs = new String[]{
                "HOME=" + dataDir,
                "CLASSIC_OVERRIDE=0",
                "TMPDIR=" + dataDir + "/tmp/",
                "XPC_SERVICE_NAME=UIKitApplication:com.bot.doubao[" + xpcTag + "][rb-legacy]",
                "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                "XPC_FLAGS=0x0",
                "LOGNAME=mobile",
                "USER=mobile",
                "SHELL=/bin/sh",
                "__CF_USER_TEXT_ENCODING=0x1F5:0:0"
            };
            for (String envLine : extraEnvs) {
                sec8.add(new PbField(47, 2, 0, envLine.getBytes(StandardCharsets.UTF_8)));
            }
            changed = true;
        }
        return changed;
    }

    private static String derivedUuidStatic(String base, int field) {
        return java.util.UUID.nameUUIDFromBytes((base + ":" + field).getBytes(StandardCharsets.UTF_8))
            .toString().toUpperCase();
    }

    static long resolveUsrStack64(long emulatorStackBase) {
        return emulatorStackBase > 0L ? emulatorStackBase : 0x16fdff000L;
    }

    /**
     * 构造标准 Darwin ARM64 648 字节 struct kinfo_proc（用于 CTL_KERN/KERN_PROC/KERN_PROC_PID）。
     * p_flag 不含 P_TRACED(0x800)，填真实进程名、启动时间、PID 与父进程 launchd(1)。
     */
    static byte[] buildDarwinArm64KinfoProc(int pid, long startSec, int startUsec, String procName) {
        byte[] buf = new byte[648];
        java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(buf).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        bb.putLong(0x00, startSec);
        bb.putInt(0x08, startUsec);
        bb.putInt(0x20, 0x00004004); // P_LP64 | P_EXEC (no P_TRACED)
        buf[0x24] = 2;               // SRUN
        bb.putInt(0x28, pid);
        if (procName != null && !procName.isEmpty()) {
            byte[] nb = procName.getBytes(StandardCharsets.US_ASCII);
            int n = Math.min(nb.length, 16);
            System.arraycopy(nb, 0, buf, 0xf3, n);
        }
        bb.putInt(0x188, 501); // kp_eproc.e_pcred.p_ruid = mobile
        bb.putInt(0x1a4, 501); // kp_eproc.e_ucred.cr_uid = mobile
        bb.putInt(0x230, 1);   // e_ppid = launchd
        return buf;
    }

    /**
     * 当前 emulator 线程激活的设备 ID（优先读线程隔离上下文，避免多设备并发串号）。
     */
    private String currentDeviceId() {
        String tlDid = threadLocalDeviceId.get();
        if (tlDid != null && !tlDid.isEmpty()) {
            return tlDid;
        }
        DeviceTiming tlTiming = threadLocalTiming.get();
        if (tlTiming != null && tlTiming.deviceId != null && !tlTiming.deviceId.isEmpty()) {
            return tlTiming.deviceId;
        }
        DeviceTiming t = activeTiming;
        if (t != null && t.deviceId != null && !t.deviceId.isEmpty()) {
            return t.deviceId;
        }
        return activeCaptureDeviceId;
    }

    /** 按设备绑定真实 vendor_id (IDFV)，多设备并发不互相覆盖。 */
    public void setDeviceVendorId(String deviceId, String vendorId) {
        if (deviceId != null && !deviceId.trim().isEmpty() && vendorId != null && !vendorId.trim().isEmpty()) {
            vendorIdByDevice.put(deviceId.trim(), vendorId.trim().toUpperCase(java.util.Locale.ROOT));
        }
    }

    /** 查询某设备已绑定的 vendor_id (IDFV)；未绑定返回 null。 */
    public String getDeviceVendorId(String deviceId) {
        if (deviceId == null || deviceId.trim().isEmpty()) {
            return null;
        }
        return vendorIdByDevice.get(deviceId.trim());
    }

    /** 兼容旧签名：设置全局兜底 vendor_id（推荐多设备场景使用 {@link #setDeviceVendorId(String, String)}）。 */
    public void setActiveVendorId(String vendorId) {
        if (vendorId != null && !vendorId.trim().isEmpty()) {
            this.activeVendorId = vendorId.trim().toUpperCase(java.util.Locale.ROOT);
        }
    }

    String resolveVendorIdForDevice(String deviceId) {
        String tlVendor = threadLocalVendorId.get();
        if (tlVendor != null && tlVendor.length() == 36 && tlVendor.contains("-")) {
            return tlVendor;
        }
        if (deviceId != null && !deviceId.trim().isEmpty()) {
            String bound = vendorIdByDevice.get(deviceId.trim());
            if (bound != null && bound.length() == 36 && bound.contains("-")) {
                return bound;
            }
        }
        String fallback = activeVendorId;
        if (fallback != null && fallback.length() == 36 && fallback.contains("-")) {
            return fallback;
        }
        String propIdfv = System.getProperty("dtrait.idfv");
        if (propIdfv != null && propIdfv.trim().length() == 36 && propIdfv.contains("-")) {
            return propIdfv.trim().toUpperCase(java.util.Locale.ROOT);
        }
        String base = (deviceId == null || deviceId.isEmpty()) ? "default-device" : deviceId;
        return derivedUuid(base, 20);
    }

    /**
     * 在 emulator 单线程内原子绑定设备上下文（deviceId / timing / vendorId / gfConfigOverride），
     * 并在退出时恢复先前状态，消除 HTTP 线程入队前写共享字段导致的并发串号。
     */
    <T> T runWithDeviceContextOnEmulatorThread(
            String deviceId, String vendorId, String gfConfigOverride, Callable<T> body) throws Exception {
        DeviceTiming prevTlTiming = threadLocalTiming.get();
        String prevTlDid = threadLocalDeviceId.get();
        String prevTlVendor = threadLocalVendorId.get();
        DeviceTiming prevTiming = this.activeTiming;
        String prevCaptureDid = this.activeCaptureDeviceId;
        String prevVendorId = this.activeVendorId;
        String prevGfCipher = this.gfCollectConfigCipher;
        boolean hasGfOverride = gfConfigOverride != null && !gfConfigOverride.trim().isEmpty();
        try {
            if (deviceId != null && !deviceId.trim().isEmpty()) {
                String cleanDid = deviceId.trim();
                threadLocalDeviceId.set(cleanDid);
                this.activeCaptureDeviceId = cleanDid;
                DeviceTiming t = deviceTimings.get(cleanDid);
                if (t != null) {
                    threadLocalTiming.set(t);
                    this.activeTiming = t;
                }
                String boundVendor = vendorIdByDevice.get(cleanDid);
                if (boundVendor != null && !boundVendor.isEmpty()) {
                    threadLocalVendorId.set(boundVendor);
                    this.activeVendorId = boundVendor;
                }
            }
            if (vendorId != null && !vendorId.trim().isEmpty()) {
                String normVendor = vendorId.trim().toUpperCase(java.util.Locale.ROOT);
                threadLocalVendorId.set(normVendor);
                this.activeVendorId = normVendor;
            }
            if (hasGfOverride) {
                this.gfCollectConfigCipher = gfConfigOverride.trim();
            }
            return body.call();
        } finally {
            if (prevTlTiming != null) {
                threadLocalTiming.set(prevTlTiming);
            } else {
                threadLocalTiming.remove();
            }
            if (prevTlDid != null) {
                threadLocalDeviceId.set(prevTlDid);
            } else {
                threadLocalDeviceId.remove();
            }
            if (prevTlVendor != null) {
                threadLocalVendorId.set(prevTlVendor);
            } else {
                threadLocalVendorId.remove();
            }
            this.activeTiming = prevTiming;
            this.activeCaptureDeviceId = prevCaptureDid;
            this.activeVendorId = prevVendorId;
            if (hasGfOverride) {
                this.gfCollectConfigCipher = prevGfCipher;
            }
        }
    }

    /**
     * 为 mode=2 补全构建 per-device 的确定性字段值（严格按真机 HAR 基准物理语义）：
     * <ul>
     * <li>1.20 / 1.47 / 1.139 — 36 位标准大写 UUID（优先与真实 vendor_id / IDFV 对齐，三者相等）</li>
     * <li>1.137 — 96 位大写 SHA-384 hex</li>
     * <li>1.26 / 1.109 / 1.110 / 1.111 / 1.138 — per-device 36 位大写 UUID</li>
     * <li>1.29 / 1.30 — 开机相对秒数（对齐真机 6880 / 6872，29 > 30）</li>
     * <li>1.140 / 1.141 — 开机相对微秒数（对齐真机 146549694 / 78547682，140 > 141）</li>
     * <li>1.116 / 1.117 — 合理磁盘空间字节数（对齐真机 5.7GB / 8.0GB，4096 对齐且 116 < 117）</li>
     * <li>1.50 — 应用沙盒后缀 ".sb-<8位小写hex>"</li>
     * </ul>
     */
    private java.util.Map<Integer, Object> buildMode2FieldValues(String deviceId) {
        java.util.Map<Integer, Object> all = new java.util.LinkedHashMap<>();
        String base = (deviceId == null || deviceId.isEmpty()) ? "default-device" : deviceId;

        // 1.20 / 1.47 / 1.139 — 必须是 36 位标准大写 UUID（优先 per-device 真实 vendor_id，确保与 device_register / _DTrIDFV 同源）
        String idfv = resolveVendorIdForDevice(deviceId);
        all.put(20, idfv);
        all.put(47, idfv);
        all.put(139, idfv);

        // 1.137 — 96 位大写 SHA-384 hex
        all.put(137, sha384HexUpper(base + ":137"));

        // 1.26 / 1.109 / 1.110 / 1.111 / 1.138 — per-device 36 位大写 UUID
        all.put(26, derivedUuid(base, 26));
        all.put(109, derivedUuid(base, 109));
        all.put(110, derivedUuid(base, 110));
        all.put(111, derivedUuid(base, 111));
        all.put(138, derivedUuid(base, 138));

        // 1.29 / 1.30 — 开机相对秒数（真机 ~6880 / 6872，单位：秒；29 > 30）
        long nowSec = System.currentTimeMillis() / 1000L;
        DeviceTiming timing = currentTiming();
        long bootSec = timing != null ? timing.bootTimeSec : 0L;
        long upSec = (bootSec > 1_600_000_000L && nowSec > bootSec) ? (nowSec - bootSec) : 0L;
        if (upSec < 600L || upSec > 864_000L) {
            long h = java.util.UUID.nameUUIDFromBytes((base + ":upSec").getBytes(StandardCharsets.UTF_8))
                .getLeastSignificantBits() & Long.MAX_VALUE;
            upSec = 3600L + (h % 18000L);
        }
        all.put(29, upSec);
        all.put(30, Math.max(1L, upSec - 8L));

        // 1.140 / 1.141 — 开机相对微秒数（真机 146549694 / 78547682，单位：微秒；140 > 141）
        java.util.UUID uTime = java.util.UUID.nameUUIDFromBytes((base + ":usec").getBytes(StandardCharsets.UTF_8));
        long baseUsec = 65_000_000L + ((uTime.getLeastSignificantBits() & Long.MAX_VALUE) % 45_000_000L);
        long deltaUsec = 55_000_000L + ((uTime.getMostSignificantBits() & Long.MAX_VALUE) % 35_000_000L);
        all.put(140, baseUsec + deltaUsec);
        all.put(141, baseUsec);

        // 1.116 / 1.117 — 磁盘可用/空闲字节数（真机 5708709888 / 8077672448，4096 字节对齐且 116 < 117）
        long diskJitter = (((uTime.getLeastSignificantBits() >>> 16) & Long.MAX_VALUE) % 262_144L) * 4096L; // 0 ~ 1GB
        all.put(116, 5_708_709_888L + diskJitter);
        all.put(117, 8_077_672_448L + diskJitter);

        // 1.50 — 应用标识后缀 ".sb-<8位小写hex>"
        all.put(50, ".sb-" + sha384HexUpper(base + ":50").substring(0, 8).toLowerCase());

        // 1.125 — App 安装毫秒时间戳（与 10.12 同源，替换跨设备静态 IPA 构建时间 1796297688000）
        long appInstallSec = (timing != null && timing.sysInstallSec > 1_600_000_000L)
            ? (timing.sysInstallSec + 120L)
            : (nowSec - 86400L * 30L);
        all.put(125, appInstallSec * 1000L);

        return all;
    }

    private String derivedUuid(String base, int field) {
        return java.util.UUID.nameUUIDFromBytes((base + ":" + field).getBytes(StandardCharsets.UTF_8))
            .toString().toUpperCase();
    }

    private void installMsF4DumpHook(Emulator<DarwinFileIO> emu) {
        boolean dumpEnabled = "1".equals(System.getenv("UNIDBG_MS_DUMP_F4"));
        boolean fillMode2Enabled = "1".equals(System.getenv("UNIDBG_MS_FILL_MODE2"));
        boolean fill814Enabled = "1".equals(System.getenv("UNIDBG_MS_FILL_814"));
        if ((!dumpEnabled && !fillMode2Enabled && !fill814Enabled) || graceModule == null) {
            return;
        }
        try {
            long base = graceBase();
            final long target = base + activeBinaryProfile().msF4EntryOffset;
            final java.io.File dir = dumpEnabled
                ? new java.io.File(System.getenv().getOrDefault("UNIDBG_MS_DUMP_F4_DIR", "/tmp/ms_f4_dumps"))
                : null;
            if (dir != null) {
                //noinspection ResultOfMethodCallIgnored
                dir.mkdirs();
            }
            // 预分配原生 libsystem_malloc 堆块池供 CodeHook 扩容使用：
            // Unicorn CodeHook 内不可重入调用原生 _malloc，若误用 emu.getMemory().malloc()（unidbg mmap 区）
            // 写入 obj->dataPtr，在双场景（cold_start,after_launch）第二轮复用/析构对象时，
            // 原生 libsystem_malloc._free() 会触发 "pointer being freed was not allocated" -> abort。
            // 池容量与单块大小均有固定上限（24 x 64KB = 1.5MB），耗尽时安全跳过扩容绝不把 unidbg mmap 指针交给原生 _free。
            final int nativePoolBlockBytes = 65536;
            final int nativePoolMaxBlocks = 24;
            final java.util.concurrent.ConcurrentLinkedQueue<Long> nativeHeapPool =
                new java.util.concurrent.ConcurrentLinkedQueue<>();
            if (fillMode2Enabled || fill814Enabled) {
                Module mallocMod = emu.getMemory().findModule("libsystem_malloc.dylib");
                if (mallocMod == null) {
                    mallocMod = emu.getMemory().findModule("libsystem_c.dylib");
                }
                Symbol mallocSym = mallocMod != null ? mallocMod.findSymbolByName("_malloc", true) : null;
                if (mallocSym != null) {
                    for (int i = 0; i < nativePoolMaxBlocks; i++) {
                        try {
                            Number ret = mallocSym.call(emu, nativePoolBlockBytes);
                            long p = ret != null ? ret.longValue() : 0L;
                            if (p != 0L) {
                                nativeHeapPool.add(p);
                            }
                        } catch (Throwable ignored) {
                            break;
                        }
                    }
                    log.info("[UNIDBG-TRACE][Engine#{}][MS-F4] pre-allocated {} native heap blocks ({}B each)",
                        engineId, nativeHeapPool.size(), nativePoolBlockBytes);
                }
            }
            final java.util.concurrent.atomic.AtomicInteger seq = new java.util.concurrent.atomic.AtomicInteger();
            emu.getBackend().hook_add_new(new CodeHook() {
                @Override
                public void onAttach(UnHook unHook) {
                }

                @Override
                public void detach() {
                }

                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    try {
                        EditableArm64RegisterContext ctx = emu.getContext();
                        long mode = ctx.getXLong(2);
                        long sp3 = ctx.getXLong(3);
                        if (sp3 == 0L) {
                            return;
                        }
                        byte[] spBytes = backend.mem_read(sp3, 16);
                        long obj = leLong(spBytes, 0);
                        if (obj == 0L) {
                            return;
                        }
                        byte[] hdr = backend.mem_read(obj, 24);
                        int cap = leInt(hdr, 8);
                        int len = leInt(hdr, 12);
                        long dataPtr = leLong(hdr, 16);
                        if (len <= 0 || len > 4 * 1024 * 1024 || dataPtr == 0L) {
                            return;
                        }
                        byte[] data = backend.mem_read(dataPtr, len);
                        int n = seq.incrementAndGet();
                        java.io.File out = null;
                        if (dumpEnabled && dir != null) {
                            if (n <= 8) {
                                log.info("[UNIDBG-TRACE][Engine#{}][MS-F4] buffer obj=0x{} capacity={} length={} data=0x{}",
                                    engineId, Long.toHexString(obj), cap, len, Long.toHexString(dataPtr));
                            }
                            out = new java.io.File(dir,
                                String.format("%d-%02d-mode%d-len%d.bin", System.currentTimeMillis(), n, mode, len));
                            java.nio.file.Files.write(out.toPath(), data);
                            log.info("[UNIDBG-TRACE][Engine#{}][MS-F4] mode={} len={} -> {}",
                                engineId, mode, len, out.getAbsolutePath());
                        }
                        byte[] patched = null;
                        StringBuilder patchTags = new StringBuilder();
                        byte[] cur = data;
                        if ("1".equals(System.getenv("UNIDBG_MS_FILL_814"))) {
                            byte[] p814 = patchF4Sec8Field14Bytes(cur);
                            if (p814 != null) {
                                cur = p814;
                                patched = cur;
                                patchTags.append("FILL-814");
                            }
                        }
                        if (shouldPatchMsF4Mode(mode)
                            && "1".equals(System.getenv("UNIDBG_MS_FILL_MODE2"))) {
                            byte[] pm2 = patchMode2Gaps(cur);
                            if (pm2 != null) {
                                cur = pm2;
                                patched = cur;
                                if (patchTags.length() > 0) patchTags.append("+");
                                patchTags.append("FILL-MODE2");
                            }
                        }
                        String patchTag = patchTags.toString();
                        if (dumpEnabled && dir != null && out != null && patched != null) {
                            try {
                                java.nio.file.Files.write(
                                    new java.io.File(dir, out.getName() + ".patched.bin").toPath(), patched);
                            } catch (Throwable ignored) {
                            }
                        }
                        if (patched != null && !java.util.Arrays.equals(patched, data)) {
                            int newLen = patched.length;
                            long newPtr = 0L;
                            int newCap = Math.max(cap, newLen);
                            if (newLen <= cap) {
                                newPtr = dataPtr;
                            } else {
                                Long pooled = (newLen <= nativePoolBlockBytes) ? nativeHeapPool.poll() : null;
                                if (pooled != null && pooled.longValue() != 0L) {
                                    newPtr = pooled.longValue();
                                    newCap = nativePoolBlockBytes;
                                } else {
                                    // 严禁把 emu.getMemory().malloc()（unidbg mmap 区）指针写入 obj->dataPtr，
                                    // 否则原生 _free() 会直接 abort；池耗尽或超限时安全跳过本次扩容补丁。
                                    log.warn("[UNIDBG-TRACE][Engine#{}][MS-F4] skip out-of-cap patch: newLen={} cap={} poolRemaining={} maxBlock={}",
                                        engineId, newLen, cap, nativeHeapPool.size(), nativePoolBlockBytes);
                                }
                            }
                            if (newPtr != 0L) {
                                UnidbgPointer newData = UnidbgPointer.pointer(emu, newPtr);
                                newData.write(0, patched, 0, newLen);
                                UnidbgPointer objPtr = UnidbgPointer.pointer(emu, obj);
                                objPtr.setInt(8, newCap);
                                objPtr.setInt(12, newLen);
                                objPtr.setLong(16, newPtr);
                                log.info("[UNIDBG-TRACE][Engine#{}][MS-F4] {} patched mode={} len {} -> {} (cap={} ptr=0x{})",
                                    engineId, patchTag, mode, len, newLen, newCap, Long.toHexString(newPtr));
                            }
                        }
                        if (dumpEnabled) {
                            scanNotSetCopies(emu);
                        }
                    } catch (Throwable t) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][MS-F4] dump failed: {}", engineId, t.toString());
                    }
                }
            }, target, target, null);
            log.info("[UNIDBG-TRACE][Engine#{}][MS-F4] hook installed at 0x{} dump={} fillMode2={} fill814={} dir={}",
                engineId, Long.toHexString(target), dumpEnabled, fillMode2Enabled, fill814Enabled,
                dir != null ? dir.getAbsolutePath() : "<disabled>");
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-F4] install failed: {}", engineId, t.toString());
        }
    }

    private static long leLong(byte[] b, int off) {
        long v = 0L;
        for (int i = 0; i < 8; i++) {
            v |= (long) (b[off + i] & 0xFF) << (8 * i);
        }
        return v;
    }

    private static int leInt(byte[] b, int off) {
        return (b[off] & 0xFF) | (b[off + 1] & 0xFF) << 8 | (b[off + 2] & 0xFF) << 16 | (b[off + 3] & 0xFF) << 24;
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
                    Module pcMod = emu.getMemory().findModuleByAddress(pc);
                    String pcDesc = pcMod != null
                        ? String.format("%s+0x%x", pcMod.name, pc - pcMod.base)
                        : "unmapped";
                    Module addrMod = emu.getMemory().findModuleByAddress(address);
                    String addrDesc = addrMod != null
                        ? String.format("%s+0x%x", addrMod.name, address - addrMod.base)
                        : "unmapped";
                    log.error("[UNIDBG-TRACE][Engine#{}][MEM-TRAP] type={} addr=0x{} [{}] size={} PC=0x{} [{}] LR=0x{} [{}] X0=0x{} X1=0x{} X16=0x{} X17=0x{}",
                        engineId, unmappedType, Long.toHexString(address), addrDesc, size,
                        Long.toHexString(pc), pcDesc, Long.toHexString(lr), lrDesc,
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
            }, UnicornConst.UC_HOOK_MEM_READ_UNMAPPED
                | UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED
                | UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED
                | UnicornConst.UC_HOOK_MEM_FETCH_PROT
                | UnicornConst.UC_HOOK_MEM_READ_PROT
                | UnicornConst.UC_HOOK_MEM_WRITE_PROT, null);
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

    /**
     * 临时 trace：记录 SDK 在签名期间对 _SecItemCopyMatching 的查询指针。
     * 只保存原始指针到 lastKeychainQueryPtr，不在 hook 里做任何 ObjC 调用
     * （hook 回调里 objc_msgSend 会重入 emulator 抛 "running"）。
     * 查询内容在 Java 侧（getFeatureHash 返回后）用 dumpKeychainQuery() 解析。
     */
    private volatile long lastKeychainQueryPtr;

    /**
     * 把 -Dunidbg.ms.seedDir 指定的文件树预置到模拟 App 容器的 Library 目录。
     * metasec 的 iOS "keychain" 实际落盘在 &lt;container&gt;/Library/.iphonems/mssdk/ml/ 下的
     * .mss_/.msfs_/.msf3_/.msp_ 文件，SDK 在 MSManagerML 初始化时读它决定 x-medusa 是否
     * 带设备注册状态。预置真机导出的这批文件即可让引擎产出「已注册」形态的 medusa。
     */
    private void seedMsAppContainerFiles() {
        if (msSkipSeed) {
            log.info("[UNIDBG-TRACE][Engine#{}][MS-SEED] skipped (freshSeed=true, blank .iphonems container)", engineId);
            return;
        }
        String seedPath = System.getProperty("unidbg.ms.seedDir");
        if (seedPath == null || seedPath.trim().isEmpty()) {
            return;
        }
        File src = new File(seedPath);
        if (!src.isDirectory()) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-SEED] seedDir not a directory: {}", engineId, seedPath);
            return;
        }
        File appsDir = new File(workDir, workDirRelativeContainersPath());
        if (!appsDir.isDirectory()) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-SEED] container dir not found: {}", engineId, appsDir.getAbsolutePath());
            return;
        }
        File[] apps = appsDir.listFiles();
        if (apps == null || apps.length == 0) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-SEED] no app containers under {}", engineId, appsDir.getAbsolutePath());
            return;
        }
        for (File app : apps) {
            File lib = new File(app, "Library");
            File dst = new File(lib, ".iphonems");
            try {
                copyDirectory(src, dst);
                log.info("[UNIDBG-TRACE][Engine#{}][MS-SEED] seeded {} -> {}", engineId, src.getAbsolutePath(), dst.getAbsolutePath());
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-SEED-WARN] {}", engineId, t.getMessage());
            }
        }
    }

    /**
     * 登记某设备专属的 MetaSec 激活态 .iphonems 目录（由 /api/mssdk/capture 导出后自动登记）。
     * 仅当本进程尚未初始化 MSManagerML 时，下一次该设备调用签名前灌入沙盒才会生效；
     * 已初始化后无法热切换（按设备种子需走独立 worker 进程 -Dunidbg.ms.seedDir）。
     */
    public void registerMsSeedDir(String deviceId, String seedDir) {
        if (deviceId == null || deviceId.trim().isEmpty() || seedDir == null || seedDir.trim().isEmpty()) {
            return;
        }
        String key = deviceId.trim();
        String dir = seedDir.trim();
        String prev = msSeedDirByDevice.put(key, dir);
        if (!dir.equals(prev)) {
            msSeedAppliedDevices.remove(key);
        }
        log.info("[UNIDBG-TRACE][Engine#{}][MS-SEED-DEVICE] registered device={} dir={} (changed={})",
            engineId, key, dir, !dir.equals(prev));
    }

    /** 供控制器/服务查询某设备登记的种子目录。 */
    public String getMsSeedDir(String deviceId) {
        if (deviceId == null) {
            return null;
        }
        return msSeedDirByDevice.get(deviceId.trim());
    }

    /**
     * 把某设备专属 .iphonems 灌入沙盒（仅在 emulator 线程调用）。
     *
     * 注意：原生 MSManagerML C++ 单例一旦在本进程初始化，清空 Java 字段并不能重置它；
     * 因此这里不再假装“重置单例”，只在首次初始化前灌入才真正生效。按设备切换种子
     * 必须走独立 worker 进程（每个进程各自冷启动加载 -Dunidbg.ms.seedDir）。
     */
    private void applyMsSeedForDevice(String deviceId) {
        if (deviceId == null || deviceId.trim().isEmpty()) {
            return;
        }
        String key = deviceId.trim();
        String dir = msSeedDirByDevice.get(key);
        if (dir == null || dir.isEmpty() || msSeedAppliedDevices.contains(key)) {
            return;
        }
        File src = new File(dir);
        if (!src.isDirectory()) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-SEED-DEVICE] seed dir not found: {}", engineId, dir);
            return;
        }
        File appsDir = new File(workDir, workDirRelativeContainersPath());
        File[] apps = appsDir.isDirectory() ? appsDir.listFiles(File::isDirectory) : null;
        if (apps == null || apps.length == 0) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-SEED-DEVICE] no app containers under {}", engineId, appsDir);
            return;
        }
        int applied = 0;
        for (File app : apps) {
            File lib = new File(app, "Library");
            File dst = new File(lib, ".iphonems");
            try {
                if (dst.exists()) {
                    FileUtils.deleteQuietly(dst);
                }
                copyDirectory(src, dst);
                applied++;
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-SEED-DEVICE] apply failed {} -> {}: {}",
                    engineId, src.getAbsolutePath(), dst.getAbsolutePath(), t.getMessage());
            }
        }
        msSeedAppliedDevices.add(key);
        if (msManagerInstance == null) {
            log.info("[UNIDBG-TRACE][Engine#{}][MS-SEED-DEVICE] applied {} for device={} containers={} (pre-init, will be read on first MSManagerML init)",
                engineId, dir, key, applied);
        } else {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-SEED-DEVICE] copied {} for device={} containers={} but MSManagerML is already initialized in this process; in-process reload is unsupported — use a per-device worker process (-Dunidbg.ms.seedDir={}) for activation state",
                engineId, dir, key, applied, dir);
        }
    }

    /**
     * 为关键系统只读目录与配置文件返回一致的合理历史创建时间（秒 + 纳秒），
     * 对齐真机 iPhone 12 中 fid=11 / 3003 / 3004 以及 stats_collect d_c0 / d_o0 / d_m1 的时间结构。
     * 时间值取自当前激活的设备时间上下文（见 {@link #registerDeviceTiming}），按设备隔离。
     */
    private long[] resolveHistoricalSystemTimestamp(String path) {
        if (path == null) {
            return null;
        }
        String norm = path.endsWith("/") && path.length() > 1 ? path.substring(0, path.length() - 1) : path;
        if (norm.startsWith("/private/")) {
            norm = norm.substring("/private".length());
        }
        DeviceTiming t = currentTiming();
        if ("/var/mobile/Library".equals(norm) || "/var/mobile/Library/Carrier Bundles".equals(norm)) {
            return new long[]{t.sysInstallSec, t.carrierNsec};
        }
        if ("/var/mobile/Library/Carrier Bundles/Overlay".equals(norm)) {
            return new long[]{t.sysInstallSec + 26L, t.overlayNsec};
        }
        if ("/var/mobile/Library/UserConfigurationProfiles/PublicInfo/MCMeta.plist".equals(norm)) {
            // MCMeta.plist 时间戳恒等于 mb_time = sysInstallSec + 25 + mcmetaNsec/1e9
            return new long[]{t.sysInstallSec + 25L, t.mcmetaNsec};
        }
        return null;
    }

    /**
     * 注册/更新某设备的时间上下文（Python 设备 JSON 的 mb_time/sys_install_sec/boot_time_sec/
     * 纳秒尾数经 POST /api/enhanced/device-timing 传回）。所有缺省字段按 mb_time 或 deviceId 确定性派生。
     */
    public DeviceTiming registerDeviceTiming(String deviceId, String mbTime, Long sysInstallSec,
                                             Long bootTimeSec, Long mcmetaNsec, Long carrierNsec,
                                             Long overlayNsec, Long bootUsec) {
        String key = deviceId != null ? deviceId.trim() : "";
        long nowSec = System.currentTimeMillis() / 1000L;
        long mbSec = -1L;
        long mbFracNsec = -1L;
        if (mbTime != null && !mbTime.trim().isEmpty()) {
            try {
                java.math.BigDecimal bd = new java.math.BigDecimal(mbTime.trim());
                long sec = bd.longValue();
                long ns = bd.subtract(java.math.BigDecimal.valueOf(sec))
                    .multiply(java.math.BigDecimal.valueOf(1_000_000_000L))
                    .longValue();
                if (ns < 0) {
                    sec -= 1L;
                    ns += 1_000_000_000L;
                }
                mbSec = sec;
                mbFracNsec = ns;
            } catch (NumberFormatException ignored) {
                log.warn("[UNIDBG-TRACE][Engine#{}][TIMING] invalid mbTime={}", engineId, mbTime);
            }
        }
        long effSysInstall = sysInstallSec != null ? sysInstallSec
            : (mbSec >= 0 ? mbSec - 25L
            : Long.getLong("dtrait.sysInstallSec", nowSec - 282L * 86400L - 8143L));
        long effMcmetaNsec = mcmetaNsec != null ? mcmetaNsec
            : (mbFracNsec >= 0 ? mbFracNsec : hashNsec(key, "mcmeta", 1_000_000_000L));
        long effCarrierNsec = carrierNsec != null ? carrierNsec : hashNsec(key, "carrier", 1_000_000_000L);
        long effOverlayNsec = overlayNsec != null ? overlayNsec : hashNsec(key, "overlay", 1_000_000_000L);
        long effBootUsec = bootUsec != null ? bootUsec : hashNsec(key, "boot", 1_000_000L);
        long effBoot = bootTimeSec != null ? bootTimeSec
            : Long.getLong("dtrait.bootTimeSec", nowSec - 5L * 86400L - 17321L);
        if (effBoot <= effSysInstall) {
            effBoot = effSysInstall + 86400L;
        }
        DeviceTiming t = new DeviceTiming(key, effSysInstall, effBoot,
            effMcmetaNsec, effCarrierNsec, effOverlayNsec, effBootUsec);
        if (!key.isEmpty()) {
            deviceTimings.put(key, t);
        }
        activeTiming = t;
        log.info("[UNIDBG-TRACE][Engine#{}][TIMING] registered device={} sysInstall={} bootTime={} mcmetaNs={} carrierNs={} overlayNs={} bootUsec={}",
            engineId, key, effSysInstall, effBoot, effMcmetaNsec, effCarrierNsec, effOverlayNsec, effBootUsec);
        return t;
    }

    /** 查询已注册的设备时间上下文；未注册返回 null。 */
    public DeviceTiming getDeviceTiming(String deviceId) {
        if (deviceId == null) {
            return null;
        }
        return deviceTimings.get(deviceId.trim());
    }

    /** NET_RT_IFLIST 合成路径命中次数（供集成烟测确认分支被实际执行）。 */
    public int getIflistHitCount() {
        return iflistHitCount.get();
    }

    /** 把 emulator 线程当前激活的时间上下文切换到指定设备（未注册则保持当前值）。 */
    public void activateDeviceTiming(String deviceId) {
        if (deviceId == null || deviceId.trim().isEmpty()) {
            return;
        }
        DeviceTiming t = deviceTimings.get(deviceId.trim());
        if (t != null) {
            activeTiming = t;
        }
    }

    /** 当前 emulator 线程读取到的时间上下文（优先读线程隔离上下文，避免多设备并发串号）。 */
    private DeviceTiming currentTiming() {
        DeviceTiming tl = threadLocalTiming.get();
        if (tl != null) {
            return tl;
        }
        DeviceTiming t = activeTiming;
        if (t != null) {
            return t;
        }
        DeviceTiming lt = legacyTiming;
        if (lt == null) {
            synchronized (this) {
                lt = legacyTiming;
                if (lt == null) {
                    long nowSec = System.currentTimeMillis() / 1000L;
                    long sysInstall = Long.getLong("dtrait.sysInstallSec", nowSec - 282L * 86400L - 8143L);
                    long boot = Long.getLong("dtrait.bootTimeSec", nowSec - 5L * 86400L - 17321L);
                    lt = new DeviceTiming("", sysInstall, boot, 841990000L, 426448763L, 987448333L, 314159L);
                    legacyTiming = lt;
                }
            }
        }
        return lt;
    }

    private static long hashNsec(String deviceId, String label, long mod) {
        String seed = (deviceId == null ? "" : deviceId) + ":" + label;
        long h = 1125899906842597L;
        for (int i = 0; i < seed.length(); i++) {
            h = 31L * h + seed.charAt(i);
        }
        return Math.floorMod(h, mod);
    }

    /** 合成网卡条目（含可选 IPv6 link-local 条目），用于 sysctl NET_RT_IFLIST 回包。 */
    static final class SyntheticIf {
        final String name;
        final int flags;
        final byte[] mac;
        final byte[] ipv4;
        final byte[] netmask;
        final byte[] broadcast;
        /** 是否追加一条 RTM_NEWADDR(AF_INET6, fe80::/64) 地址消息（真机 f4 7.13 的 ipv6 键）。 */
        final boolean ipv6LinkLocal;

        SyntheticIf(String name, int flags, byte[] mac, byte[] ipv4, byte[] netmask, byte[] broadcast) {
            this(name, flags, mac, ipv4, netmask, broadcast, false);
        }

        SyntheticIf(String name, int flags, byte[] mac, byte[] ipv4, byte[] netmask, byte[] broadcast,
                    boolean ipv6LinkLocal) {
            this.name = name;
            this.flags = flags;
            this.mac = mac;
            this.ipv4 = ipv4;
            this.netmask = netmask;
            this.broadcast = broadcast;
            this.ipv6LinkLocal = ipv6LinkLocal;
        }

        /** 纯 IPv6 条目（无 IPv4 地址块）。 */
        static SyntheticIf ipv6Only(String name, int flags) {
            return new SyntheticIf(name, flags, new byte[0], null, null, null, true);
        }
    }

    /**
     * 合成接口清单：对齐标准 f4 7.13 的接口集合（不含 utun5 代理网卡与 en3 USB 共享网口）。
     */
    static final SyntheticIf[] SYNTHETIC_IFS = new SyntheticIf[]{
        // 真机 iOS 上 lo0（环回）与 pdp_ip0（蜂窝点对点）没有 6 字节以太网 MAC（sdl_alen=0）；
        // 且 SockAddrDL.sdl_data 固定 12B，pdp_ip0 名字 7B + MAC 6B = 13B 会越界，必须留空。
        new SyntheticIf("lo0", 0x1 | 0x8 | 0x40, new byte[0],
            new byte[]{127, 0, 0, 1}, new byte[]{(byte) 255, 0, 0, 0},
            new byte[]{127, (byte) 255, (byte) 255, (byte) 255}),
        new SyntheticIf("en0", 0x1 | 0x2 | 0x40 | 0x8000, new byte[0],
            new byte[]{(byte) 192, (byte) 168, 1, 100}, new byte[]{(byte) 255, (byte) 255, (byte) 255, 0},
            new byte[]{(byte) 192, (byte) 168, 1, (byte) 255}, true),
        new SyntheticIf("pdp_ip0", 0x1 | 0x10 | 0x40 | 0x8000, new byte[0],
            new byte[]{10, 0, 0, 1}, new byte[]{(byte) 255, (byte) 255, (byte) 255, 0},
            new byte[]{10, 0, 0, (byte) 255}),
        // 真机标准 IPv6 link-local 接口（f4 7.13 的 anpi0/awdl0/llw0/utun0..3 键）
        SyntheticIf.ipv6Only("anpi0", 0x1 | 0x40 | 0x8000),
        SyntheticIf.ipv6Only("awdl0", 0x1 | 0x2 | 0x40 | 0x8000),
        SyntheticIf.ipv6Only("llw0", 0x1 | 0x2 | 0x40 | 0x8000),
        SyntheticIf.ipv6Only("utun0", 0x1 | 0x40 | 0x8000),
        SyntheticIf.ipv6Only("utun1", 0x1 | 0x40 | 0x8000),
        SyntheticIf.ipv6Only("utun2", 0x1 | 0x40 | 0x8000),
        SyntheticIf.ipv6Only("utun3", 0x1 | 0x40 | 0x8000),
    };

    /** sockaddr_in6 固定 28B（len+family+port+flowinfo+16B addr+scope_id），unidbg 无对应结构，手写布局。 */
    private static final int SA_IN6_SIZE = 28;

    /** 每个合成接口占用的字节数（if_msghdr+sdl_dl，IPv4 地址块，IPv6 地址块按需）。 */
    static int syntheticIfPerIfBytes(SyntheticIf sif) {
        final int ifMsgSize = com.github.unidbg.pointer.UnidbgStructure.calculateSize(
            com.github.unidbg.ios.struct.sysctl.IfMsgHeader.class);
        final int sdlSize = com.github.unidbg.pointer.UnidbgStructure.calculateSize(
            com.github.unidbg.ios.struct.sysctl.SockAddrDL.class);
        final int ifaSize = com.github.unidbg.pointer.UnidbgStructure.calculateSize(
            com.github.unidbg.ios.struct.sysctl.IfaMsgHeader.class);
        final int saInSize = com.github.unidbg.pointer.UnidbgStructure.calculateSize(
            com.github.unidbg.ios.struct.sysctl.SockAddrIN.class);
        int n = ifMsgSize + sdlSize;
        if (sif.ipv4 != null) {
            n += ifaSize + 3 * saInSize;
        }
        if (sif.ipv6LinkLocal) {
            n += ifaSize + SA_IN6_SIZE;
        }
        return n;
    }

    /** 由接口名 + 设备种子确定性派生 fe80::/64 的 8 字节接口标识（避开全零）。 */
    static byte[] deriveIpv6InterfaceId(String ifName, String deviceSeed, byte[] en0Mac) {
        if ("en0".equals(ifName) && en0Mac != null && en0Mac.length == 6) {
            // 与真机一致：Wi-Fi 接口用 MAC 的 EUI-64（翻转 U/L 位 + ff:fe 中缀）
            return new byte[]{
                (byte) (en0Mac[0] ^ 0x02), en0Mac[1], en0Mac[2],
                (byte) 0xff, (byte) 0xfe,
                en0Mac[3], en0Mac[4], en0Mac[5],
            };
        }
        String seed = (deviceSeed == null ? "" : deviceSeed) + ":v6:" + ifName;
        long h = 1125899906842597L;
        for (int i = 0; i < seed.length(); i++) {
            h = 31L * h + seed.charAt(i);
        }
        byte[] out = new byte[8];
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) ((h >>> (8 * (7 - i))) & 0xFF);
        }
        out[0] |= 0x02; // locally administered，避免与真实网卡冲突的全零
        return out;
    }

    /** 按设备派生 en0 的 locally-administered MAC（02:xx:xx:xx:xx:xx），避免跨设备同一哑值。 */
    static byte[] deriveEn0Mac(String deviceId) {
        String key = deviceId == null ? "" : deviceId;
        long h1 = hashNsec(key, "en0:mac0", 1L << 32);
        long h2 = hashNsec(key, "en0:mac1", 1L << 16);
        return new byte[]{
            0x02,
            (byte) ((h1 >>> 24) & 0xFF),
            (byte) ((h1 >>> 16) & 0xFF),
            (byte) ((h1 >>> 8) & 0xFF),
            (byte) (h1 & 0xFF),
            (byte) (h2 & 0xFF),
        };
    }

    private byte[] syntheticEn0Mac() {
        String deviceId = "";
        DeviceTiming t = currentTiming();
        if (t != null && t.deviceId != null) {
            deviceId = t.deviceId;
        }
        return deriveEn0Mac(deviceId);
    }

    /** 合成 NET_RT_IFLIST 总字节数（10 个接口：lo0/en0/pdp_ip0 的 IPv4 + en0 及 7 个系统接口的 IPv6 link-local）。 */
    static int syntheticIfListTotalSize() {
        int total = 0;
        for (SyntheticIf sif : SYNTHETIC_IFS) {
            total += syntheticIfPerIfBytes(sif);
        }
        return total;
    }

    static byte[] buildSyntheticIfListBytes(byte[] en0Mac) {
        return buildSyntheticIfListBytes(en0Mac, "");
    }

    /**
     * 纯函数构造合成 NET_RT_IFLIST 字节。
     * 每条接口：if_msghdr+sockaddr_dl，然后按需 IPv4 地址块 (ifa_msghdr+3×sockaddr_in)
     * 和/或 IPv6 link-local 地址块 (ifa_msghdr+sockaddr_in6)。
     * （IfMsgHeader 内嵌 IfData，共 112B，ifi_type 位于 +16）。
     */
    static byte[] buildSyntheticIfListBytes(byte[] en0Mac, String deviceSeed) {
        final int ifMsgSize = com.github.unidbg.pointer.UnidbgStructure.calculateSize(
            com.github.unidbg.ios.struct.sysctl.IfMsgHeader.class);
        final int sdlSize = com.github.unidbg.pointer.UnidbgStructure.calculateSize(
            com.github.unidbg.ios.struct.sysctl.SockAddrDL.class);
        final int ifaSize = com.github.unidbg.pointer.UnidbgStructure.calculateSize(
            com.github.unidbg.ios.struct.sysctl.IfaMsgHeader.class);
        final int saInSize = com.github.unidbg.pointer.UnidbgStructure.calculateSize(
            com.github.unidbg.ios.struct.sysctl.SockAddrIN.class);
        final int total = syntheticIfListTotalSize();
        java.nio.ByteBuffer buf = java.nio.ByteBuffer.allocate(total)
            .order(java.nio.ByteOrder.LITTLE_ENDIAN);
        int off = 0;
        int idx = 0;
        // device seed for deterministic IPv6 interface IDs
        String devSeed = deviceSeed == null ? "" : deviceSeed;
        for (SyntheticIf sif : SYNTHETIC_IFS) {
            idx++;
            byte[] mac = "en0".equals(sif.name) && en0Mac != null ? en0Mac : sif.mac;
            // if_msghdr（内嵌 ifm_data: IfData，共 ifMsgSize 字节；其余字段保持 0）
            buf.putShort(off, (short) (ifMsgSize + sdlSize)); // ifm_msglen
            buf.put(off + 2, (byte) 5);                       // ifm_version
            buf.put(off + 3, (byte) 14);                      // ifm_type = RTM_IFINFO
            buf.putInt(off + 4, 16);                          // ifm_addrs
            buf.putInt(off + 8, sif.flags);                   // ifm_flags
            buf.putShort(off + 12, (short) idx);              // ifm_index
            buf.put(off + 16, (byte) 6);                      // ifm_data.ifi_type = IFT_ETHER
            off += ifMsgSize;

            // sockaddr_dl
            byte[] nameBytes = sif.name.getBytes(StandardCharsets.UTF_8);
            int nameLen = nameBytes.length;
            int macLen = mac.length;
            // sdl_data 固定 12B：nameLen+macLen 越界时截断 MAC（pdp_ip0 7B 名字已无余量）
            if (nameLen + macLen > 12) {
                macLen = Math.max(0, 12 - nameLen);
            }
            buf.put(off, (byte) sdlSize);      // sdl_len
            buf.put(off + 1, (byte) 18);       // sdl_family = AF_LINK
            buf.putShort(off + 2, (short) idx); // sdl_index
            buf.put(off + 4, (byte) 6);        // sdl_type = IFT_ETHER
            buf.put(off + 5, (byte) nameLen);  // sdl_nlen
            buf.put(off + 6, (byte) macLen);   // sdl_alen
            buf.put(off + 7, (byte) 0);        // sdl_slen
            System.arraycopy(nameBytes, 0, buf.array(), off + 8, nameLen);
            if (macLen > 0) {
                System.arraycopy(mac, 0, buf.array(), off + 8 + nameLen, macLen);
            }
            off += sdlSize;

            // IPv4 地址块：ifa_msghdr + 3×sockaddr_in (netmask/ifa/broadcast)
            if (sif.ipv4 != null) {
                buf.putShort(off, (short) (ifaSize + 3 * saInSize)); // ifam_msglen
                buf.put(off + 2, (byte) 5);                          // ifam_version
                buf.put(off + 3, (byte) 12);                         // ifam_type = RTM_NEWADDR
                buf.putInt(off + 4, 164);                            // ifam_addrs = NETMASK|IFA|BRD
                buf.putInt(off + 8, sif.flags);                      // ifam_flags
                buf.putShort(off + 12, (short) idx);                 // ifam_index
                buf.putInt(off + 16, 0);                             // ifam_metric
                off += ifaSize;

                // RTA_NETMASK(0x04) -> RTA_IFA(0x20) -> RTA_BRD(0x80) 的位序
                byte[][] addrs = new byte[][]{sif.netmask, sif.ipv4, sif.broadcast};
                for (int k = 0; k < 3; k++) {
                    buf.put(off, (byte) saInSize);    // sin_len
                    buf.put(off + 1, (byte) 2);       // sin_family = AF_INET
                    buf.putShort(off + 2, (short) 0); // sin_port
                    System.arraycopy(addrs[k], 0, buf.array(), off + 4, 4);
                    off += saInSize;
                }
            }

            // IPv6 link-local 地址块：ifa_msghdr + sockaddr_in6 (fe80::EUI-64/scope)
            if (sif.ipv6LinkLocal) {
                buf.putShort(off, (short) (ifaSize + SA_IN6_SIZE)); // ifam_msglen
                buf.put(off + 2, (byte) 5);                        // ifam_version
                buf.put(off + 3, (byte) 12);                       // ifam_type = RTM_NEWADDR
                buf.putInt(off + 4, 0x20);                         // ifam_addrs = RTA_IFA only
                buf.putInt(off + 8, sif.flags);                    // ifam_flags
                buf.putShort(off + 12, (short) idx);               // ifam_index
                buf.putInt(off + 16, 0);                           // ifam_metric
                off += ifaSize;

                // sockaddr_in6: len(1) + family(1=AF_INET6=30) + port(2) + flowinfo(4) + addr(16) + scope_id(4)
                byte[] ifid = deriveIpv6InterfaceId(sif.name, devSeed, en0Mac);
                buf.put(off, (byte) SA_IN6_SIZE);  // sin6_len = 28
                buf.put(off + 1, (byte) 30);        // sin6_family = AF_INET6
                buf.putShort(off + 2, (short) 0);  // sin6_port
                buf.putInt(off + 4, 0);            // sin6_flowinfo
                // sin6_addr: fe80:: + 8B interface ID
                buf.put(off + 8, (byte) 0xfe);
                buf.put(off + 9, (byte) 0x80);
                // bytes 10-15 = 0
                System.arraycopy(ifid, 0, buf.array(), off + 16, 8);
                buf.putInt(off + 24, idx);          // sin6_scope_id = interface index
                off += SA_IN6_SIZE;
            }
        }
        return buf.array();
    }

    /**
     * 写入合成的 Darwin NET_RT_IFLIST 路由消息（if_msghdr+sockaddr_dl + addr 块）。
     * @return 需要的总字节数；oldp 非空且容量不足时把所需长度写回 *oldlenp 并返回 -1（ENOMEM）
     */
    private long writeSyntheticIfList(Emulator<DarwinFileIO> emu, UnidbgPointer oldp, UnidbgPointer oldlenp) {
        final long total = syntheticIfListTotalSize();
        if (oldp == null) {
            return total;
        }
        long cap = oldlenp != null ? oldlenp.getLong(0) : 0L;
        if (oldlenp != null && cap < total) {
            oldlenp.setLong(0, total);
            return -1L;
        }
        byte[] bytes = buildSyntheticIfListBytes(syntheticEn0Mac(), currentDeviceId());
        oldp.write(0, bytes, 0, bytes.length);
        return total;
    }

    /**
     * 在 workDir 文件根下补齐真机必然存在的运营商目录 {@code var/mobile/Library/Carrier Bundles{,/Overlay}}。
     * GF 采集字段 d_c0/d_o0 读这两个目录，容器里此前整个 /var/mobile/Library 都不存在，采集恒为空。
     * 空目录即可让 contentsOfDirectoryAtPath: 返回空数组而非 nil；-Ddtrait.seedCarrierBundles=false 可关闭。
     */
    private void seedCarrierBundlesDirs() {
        if ("false".equalsIgnoreCase(System.getProperty("dtrait.seedCarrierBundles", "true"))) {
            return;
        }
        try {
            String rel = activeFsTopDir();
            // 真机 iOS 必存在只读 /Applications 目录；缺失会导致 fid=1003 access("/Applications", R_OK) 失败并触发 1003.7="1"
            File appsDir = new File(workDir, rel + "/Applications");
            if (!appsDir.exists()) {
                appsDir.mkdirs();
            }
            File base = new File(workDir, rel + "/var/mobile/Library/Carrier Bundles").toPath()
                .toFile();
            File overlay = new File(base, "Overlay");
            if (!base.exists() && !base.mkdirs()) {
                log.warn("[UNIDBG-TRACE][Engine#{}][CARRIER] mkdirs failed: {}", engineId, base.getAbsolutePath());
                return;
            }
            if (!overlay.exists() && !overlay.mkdirs()) {
                log.warn("[UNIDBG-TRACE][Engine#{}][CARRIER] mkdirs failed: {}", engineId, overlay.getAbsolutePath());
                return;
            }
            new File(base, "BundleLinks").mkdirs();
            new File(base, "Library").mkdirs();
            // Seed authentic iPhone Carrier Bundle Overlay plists (matching real iPhone device layout)
            String hwModel = System.getProperty("dtrait.hwModel", "D53gAP");
            String boardPrefix = hwModel.endsWith("AP") ? hwModel.substring(0, hwModel.length() - 2) : hwModel;
            String[] overlayNames = new String[]{
                "device+carrier+46000+" + boardPrefix + "+53.0.plist",
                "device+carrier+46001+" + boardPrefix + "+53.0.plist",
                "device+carrier+46011+" + boardPrefix + "+53.0.plist",
                "device+carrier+Default.bundle+" + boardPrefix + "+53.0.plist"
            };
            String plistBody = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                + "<plist version=\"1.0\"><dict>"
                + "<key>DataIndicatorOverrideForLTE</key><string>LTE</string>"
                + "<key>DerPriFileName</key><string>overrides_" + boardPrefix + ".der.pri</string>"
                + "<key>Enable4GByDefault</key><true/>"
                + "</dict></plist>\n";
            byte[] plistBytes = plistBody.getBytes(StandardCharsets.UTF_8);
            int seededOverlay = 0;
            for (String fn : overlayNames) {
                File pf = new File(overlay, fn);
                if (!pf.exists()) {
                    java.nio.file.Files.write(pf.toPath(), plistBytes);
                    seededOverlay++;
                }
            }
            log.info("[UNIDBG-TRACE][Engine#{}][CARRIER] seeded {} (+Overlay plists={})",
                engineId, base.getAbsolutePath(), seededOverlay);
            // d_m1 采集经 getMB0 读 MCMeta.plist 的文件属性：路径由两段 base64 拼成
            // /var/mobile/Library/UserConfigurationProfiles/PublicInfo/MCMeta.plist（反汇编 0x10038a468），
            // 文件缺失时 attributesOfItemAtPath: 返回 nil，DM1 结果恒 nil。补一个最小 plist 使属性查询成功。
            File mcDir = new File(workDir, rel + "/var/mobile/Library/UserConfigurationProfiles/PublicInfo");
            File mcFile = new File(mcDir, "MCMeta.plist");
            if (!mcFile.exists()) {
                if (!mcDir.mkdirs()) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][MCMETA] mkdirs failed: {}", engineId, mcDir.getAbsolutePath());
                } else {
                    java.nio.file.Files.write(mcFile.toPath(),
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict/></plist>\n"
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    log.info("[UNIDBG-TRACE][Engine#{}][MCMETA] seeded {}", engineId, mcFile.getAbsolutePath());
                }
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][CARRIER] seed failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * 通过高优先级内存 ByteArrayFileIO IOResolver 覆写 /System/Library/CoreServices/SystemVersion.plist
     * 为真实 iOS 16.1.1 (20B101)，彻底替换 unidbg 内置的 iOS 7.1.2 (11D257) 占位文件，
     * 且不依赖磁盘临时目录（避免并发引擎清理 workDir 导致 file not exists）。
     */
    private void installSystemVersionPlistResolver(Emulator<DarwinFileIO> emu) {
        try {
            String osVer = System.getProperty("dtrait.osVersion", "16.1.1");
            String buildVer = System.getProperty("dtrait.buildVersion", "20B101");
            String plistContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                + "<plist version=\"1.0\">\n"
                + "<dict>\n"
                + "\t<key>ProductBuildVersion</key>\n"
                + "\t<string>" + buildVer + "</string>\n"
                + "\t<key>ProductCopyright</key>\n"
                + "\t<string>1983-2022 Apple Inc.</string>\n"
                + "\t<key>ProductName</key>\n"
                + "\t<string>iPhone OS</string>\n"
                + "\t<key>ProductVersion</key>\n"
                + "\t<string>" + osVer + "</string>\n"
                + "</dict>\n"
                + "</plist>\n";
            final byte[] plistBytes = plistContent.getBytes(StandardCharsets.UTF_8);
            emu.getSyscallHandler().addIOResolver(new com.github.unidbg.file.IOResolver<DarwinFileIO>() {
                @Override
                public com.github.unidbg.file.FileResult<DarwinFileIO> resolve(
                        Emulator<DarwinFileIO> e, String pathname, int oflags) {
                    if ("/System/Library/CoreServices/SystemVersion.plist".equals(pathname)) {
                        return com.github.unidbg.file.FileResult.success(
                            new com.github.unidbg.ios.file.ByteArrayFileIO(oflags, pathname, plistBytes));
                    }
                    return null;
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][SYSVER] SystemVersion.plist overridden (in-memory) -> iOS {} ({})",
                engineId, osVer, buildVer);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SYSVER] override failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * 系统基线文件：补齐 SYS_access(nr=338/open) 实测缺失的真机文件（hosts / 系统 plist / 容器元数据），
     * 让 MetaSec 沙盒与环境采集不再拿到 ENOENT（对应 f4 section 8 / section 6 占位符）。
     */
    private void seedSystemBaselineFiles() {
        try {
            String rel = activeFsTopDir();
            File root = new File(workDir, rel);
            String hosts = "127.0.0.1\tlocalhost\n::1\tlocalhost\n";
            String plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                + "<plist version=\"1.0\"><dict/></plist>\n";
            String[][] files = new String[][]{
                {"/etc/hosts", hosts},
                {"/private/etc/hosts", hosts},
                {"/var/mobile/Library/UserConfigurationProfiles/PublicInfo/PublicEffectiveUserSettings.plist", plist},
                {"/var/mobile/Library/Preferences/com.apple.carrier.plist", plist},
                {"/private/var/mobile/Library/Caches/GeoServices/networkDefaults.plist", plist},
                {"/System/Library/ApplePTP/PTPDeviceInfoDataset.plist", plist},
                {"/var/containers/Data/System/com.apple.geod/.com.apple.mobile_container_manager.metadata.plist", plist},
                {"/var/containers/Shared/SystemGroup/systemgroup.com.apple.lsd.iconscache/.com.apple.mobile_container_manager.metadata.plist", plist},
                {"/var/containers/Shared/SystemGroup/systemgroup.com.apple.lsd.iconscache/Library/Caches/com.apple.IconsCache/store-source-registry.map", ""},
            };
            int seeded = 0;
            for (String[] f : files) {
                // 同一文件同时落 /var/... 与 /private/var/... 两份
                // （emulator 里的 /var 与 /private/var 是两个独立目录树，MetaSec 两种前缀都会读）
                String[] targets = f[0].startsWith("/var/")
                    ? new String[]{f[0], "/private" + f[0]}
                    : new String[]{f[0]};
                for (String target : targets) {
                    File out = new File(root, target);
                    if (out.exists()) {
                        continue;
                    }
                    File parent = out.getParentFile();
                    if (parent != null && !parent.exists() && !parent.mkdirs()) {
                        continue;
                    }
                    try {
                        java.nio.file.Files.write(out.toPath(), f[1].getBytes(StandardCharsets.UTF_8));
                        seeded++;
                    } catch (Throwable ignored) {
                    }
                }
            }
            // 8.67 dylib 列表根因：MetaSec 对 _dyld_get_image_name 返回的路径还会调 access()/fstatat() 验证存在性。
            // 只有虚拟 FS 里真实存在的路径才通过第二道过滤。把真机常规系统框架路径作为 0 字节存根 seed 进去。
            seeded += seedDylibPathStubs(root);
            // MobileGestalt plist：SDK 读取 /var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist
            // 来填充 f4 sec6 (6.39 MSSI JSON / 6.19-21 UUIDs / 6.2000 PH hash)。
            // 双路径：/var/... 与 /private/var/...（emulator 两个目录树均需存在）。
            seedMobileGestaltPlist(root);
            log.info("[UNIDBG-TRACE][Engine#{}][SYSBASE] seeded {} baseline files under {}",
                engineId, seeded, root.getAbsolutePath());
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][SYSBASE] seed failed: {}", engineId, t.getMessage());
        }
    }

    private static final byte[] MG_DEFAULT_SIID = "D9445696-AE95-4BE0-BB4D-B25803F49D92".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MG_DEFAULT_BID = "79DC07EB-BA41-4D48-9ADF-354B00C8B7C7".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MG_DEFAULT_CACHE_UUID = "113D1E7E-F608-433D-95CA-D090AD96469D".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MG_DEFAULT_PH = new byte[]{
        (byte) 0x53, (byte) 0xA2, (byte) 0xD7, (byte) 0x87, (byte) 0xB6,
        (byte) 0xD6, (byte) 0x99, (byte) 0xE5, (byte) 0xCE, (byte) 0x0A,
        (byte) 0xE6, (byte) 0x0B, (byte) 0x40, (byte) 0xB7, (byte) 0x63,
        (byte) 0xA6, (byte) 0x20, (byte) 0xD4, (byte) 0x13, (byte) 0x7E
    };

    /**
     * 按设备种子对 binary plist（MobileGestalt.plist）中的 4 个硬件唯一 ID 原地等长替换
     * （SIID / BID / CacheUUID 各 36B ASCII，PH 为 20B SHA-1 字节），避免跨设备指纹碰撞且不破坏 bplist00 偏移表。
     */
    static byte[] personalizeMobileGestaltPlist(byte[] raw, String deviceSeed) {
        if (raw == null || raw.length == 0) {
            return raw;
        }
        String seed = (deviceSeed == null || deviceSeed.trim().isEmpty()) ? "default-mg" : deviceSeed.trim();
        byte[] out = java.util.Arrays.copyOf(raw, raw.length);
        byte[] siid = java.util.UUID.nameUUIDFromBytes((seed + ":mg:siid").getBytes(StandardCharsets.UTF_8))
            .toString().toUpperCase(java.util.Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        byte[] bid = java.util.UUID.nameUUIDFromBytes((seed + ":mg:bid").getBytes(StandardCharsets.UTF_8))
            .toString().toUpperCase(java.util.Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        byte[] cacheUuid = java.util.UUID.nameUUIDFromBytes((seed + ":mg:cacheUuid").getBytes(StandardCharsets.UTF_8))
            .toString().toUpperCase(java.util.Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        byte[] ph;
        try {
            java.security.MessageDigest sha1 = java.security.MessageDigest.getInstance("SHA-1");
            ph = sha1.digest((seed + ":mg:ph").getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            ph = java.util.Arrays.copyOf(MG_DEFAULT_PH, MG_DEFAULT_PH.length);
        }
        replaceBytesInPlace(out, MG_DEFAULT_SIID, siid);
        replaceBytesInPlace(out, MG_DEFAULT_BID, bid);
        replaceBytesInPlace(out, MG_DEFAULT_CACHE_UUID, cacheUuid);
        replaceBytesInPlace(out, MG_DEFAULT_PH, ph);
        return out;
    }

    private static int replaceBytesInPlace(byte[] buf, byte[] target, byte[] replacement) {
        if (buf == null || target == null || replacement == null
            || target.length == 0 || target.length != replacement.length || buf.length < target.length) {
            return 0;
        }
        int hits = 0;
        int limit = buf.length - target.length;
        for (int i = 0; i <= limit; i++) {
            boolean match = true;
            for (int j = 0; j < target.length; j++) {
                if (buf[i + j] != target[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                System.arraycopy(replacement, 0, buf, i, replacement.length);
                hits++;
                i += target.length - 1;
            }
        }
        return hits;
    }

    /**
     * 把 ms-baseline/MobileGestalt.plist（iPhone13,2 / iOS 16.1.1 画像，按当前设备种子派生 SIID/PH/BID/CacheUUID）
     * 写入虚拟 FS 的 /var 与 /private/var 双路径，供 SDK sec6 6.39/6.19-21/6.2000 与 sec10.11 s107 采集读取。
     */
    private void seedMobileGestaltPlist(File root) {
        byte[] bytes;
        try (java.io.InputStream in = getClass().getResourceAsStream("/ms-baseline/MobileGestalt.plist")) {
            if (in == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MG-SEED] resource /ms-baseline/MobileGestalt.plist missing", engineId);
                return;
            }
            bytes = readAllBytesCompat(in);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MG-SEED] read failed: {}", engineId, t.toString());
            return;
        }
        String mgSeed = System.getProperty("dtrait.deviceId");
        if (mgSeed == null || mgSeed.trim().isEmpty()) {
            mgSeed = System.getProperty("dtrait.idfv");
        }
        if (mgSeed == null || mgSeed.trim().isEmpty()) {
            mgSeed = currentDeviceId();
        }
        if (mgSeed == null || mgSeed.trim().isEmpty()) {
            mgSeed = workDir.getAbsolutePath();
        }
        bytes = personalizeMobileGestaltPlist(bytes, mgSeed);
        String relPath = "/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist";
        int written = 0;
        for (String target : new String[]{relPath, "/private" + relPath}) {
            try {
                File out = new File(root, target);
                File parent = out.getParentFile();
                if (parent != null && !parent.exists()) {
                    parent.mkdirs();
                }
                java.nio.file.Files.write(out.toPath(), bytes);
                written++;
            } catch (Throwable ignored) {
            }
        }
        log.info("[UNIDBG-TRACE][Engine#{}][MG-SEED] wrote MobileGestalt.plist {}B to {} path(s) (seed={})",
            engineId, bytes.length, written, mgSeed);
    }

    private static byte[] readAllBytesCompat(java.io.InputStream in) throws java.io.IOException {
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    /** 把真机常规系统框架/dylib 路径作为空文件存根 seed 进虚拟 FS，让 MetaSec access() 检测通过。 */
    private int seedDylibPathStubs(File root) {
        // 真机 iOS 16.x 豆包 8.67 收录路径（从真机 HAR f4 解码后提取的 190 条子集，按类型分组）
        String[] paths = new String[]{
            // /usr/lib - libsystem_* 已由 unidbg 内置虚拟 FS 覆盖，重点补 Frameworks
            "/System/Library/Frameworks/Foundation.framework/Foundation",
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
            "/System/Library/Frameworks/UIKit.framework/UIKit",
            "/System/Library/Frameworks/Security.framework/Security",
            "/System/Library/Frameworks/CFNetwork.framework/CFNetwork",
            "/System/Library/Frameworks/CoreData.framework/CoreData",
            "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
            "/System/Library/Frameworks/CoreImage.framework/CoreImage",
            "/System/Library/Frameworks/CoreServices.framework/CoreServices",
            "/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony",
            "/System/Library/Frameworks/CoreText.framework/CoreText",
            "/System/Library/Frameworks/ImageIO.framework/ImageIO",
            "/System/Library/Frameworks/MediaPlayer.framework/MediaPlayer",
            "/System/Library/Frameworks/MessageUI.framework/MessageUI",
            "/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices",
            "/System/Library/Frameworks/QuartzCore.framework/QuartzCore",
            "/System/Library/Frameworks/StoreKit.framework/StoreKit",
            "/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",
            "/System/Library/Frameworks/UserNotifications.framework/UserNotifications",
            "/System/Library/Frameworks/WebKit.framework/WebKit",
            "/System/Library/Frameworks/AVFoundation.framework/AVFoundation",
            "/System/Library/Frameworks/ARKit.framework/ARKit",
            "/System/Library/Frameworks/Accelerate.framework/Accelerate",
            "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox",
            "/System/Library/Frameworks/AuthenticationServices.framework/AuthenticationServices",
            "/System/Library/Frameworks/Contacts.framework/Contacts",
            "/System/Library/Frameworks/ContactsUI.framework/ContactsUI",
            "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth",
            "/System/Library/Frameworks/CoreLocation.framework/CoreLocation",
            "/System/Library/Frameworks/CoreMotion.framework/CoreMotion",
            "/System/Library/Frameworks/CoreNFC.framework/CoreNFC",
            "/System/Library/Frameworks/CoreVideo.framework/CoreVideo",
            "/System/Library/Frameworks/EventKit.framework/EventKit",
            "/System/Library/Frameworks/FileProvider.framework/FileProvider",
            "/System/Library/Frameworks/GameKit.framework/GameKit",
            "/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication",
            "/System/Library/Frameworks/MapKit.framework/MapKit",
            "/System/Library/Frameworks/Metal.framework/Metal",
            "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension",
            "/System/Library/Frameworks/PassKit.framework/PassKit",
            "/System/Library/Frameworks/Photos.framework/Photos",
            "/System/Library/Frameworks/PhotosUI.framework/PhotosUI",
            "/System/Library/Frameworks/SafariServices.framework/SafariServices",
            "/System/Library/Frameworks/SpriteKit.framework/SpriteKit",
            "/System/Library/Frameworks/VideoSubscriberAccount.framework/VideoSubscriberAccount",
            "/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox",
            "/System/Library/Frameworks/WatchConnectivity.framework/WatchConnectivity",
            // /usr/lib - 额外系统库
            "/usr/lib/libicucore.A.dylib",
            "/usr/lib/libc++.1.dylib",
            "/usr/lib/libc++abi.dylib",
            "/usr/lib/libobjc.A.dylib",
            "/usr/lib/libz.1.dylib",
            "/usr/lib/libsqlite3.dylib",
            "/usr/lib/libxml2.2.dylib",
            "/usr/lib/libbz2.1.0.dylib",
            "/usr/lib/libnetwork.dylib",
            "/usr/lib/libMobileGestalt.dylib",
            "/usr/lib/libAccessibility.dylib",
            "/usr/lib/swift/libswiftCore.dylib",
            "/usr/lib/swift/libswiftFoundation.dylib",
            "/usr/lib/swift/libswiftObjectiveC.dylib",
            "/usr/lib/swift/libswift_Concurrency.dylib",
            "/usr/lib/swift/libswiftUIKit.dylib",
            "/usr/lib/swift/libswiftCoreFoundation.dylib",
            "/usr/lib/swift/libswiftCoreGraphics.dylib",
            "/usr/lib/swift/libswiftDarwin.dylib",
            "/usr/lib/swift/libswiftDispatch.dylib",
            "/usr/lib/swift/libswiftos.dylib",
            "/usr/lib/swift/libswiftXPC.dylib",
        };
        int seeded = 0;
        for (String path : paths) {
            File out = new File(root, path);
            if (out.exists()) continue;
            File parent = out.getParentFile();
            if (parent != null && !parent.exists() && !parent.mkdirs()) continue;
            try {
                out.createNewFile();
                seeded++;
            } catch (Throwable ignored) {
            }
        }
        return seeded;
    }

    private void seedBadgerContainerDirs() {
        try {
            File appsDir = new File(workDir, workDirRelativeContainersPath());
            if (!appsDir.isDirectory()) return;
            File[] apps = appsDir.listFiles(File::isDirectory);
            if (apps == null) return;
            for (File app : apps) {
                File bboxDir = new File(new File(app, "Documents"), "bbox_acc");
                if (!bboxDir.exists() && bboxDir.mkdirs()) {
                    log.info("[UNIDBG-TRACE][Engine#{}][BADGER-DIR] created {}", engineId, bboxDir.getAbsolutePath());
                }
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][BADGER-DIR] seed failed: {}", engineId, t.getMessage());
        }
    }

    /** Build a thread-safe native ARM64 method calling NSJSONSerialization -> NSString(UTF-8). */
    private UnidbgPointer buildNativeJsonStringEncodedStub(Emulator<DarwinFileIO> emu, ObjC objc,
                                                           Symbol objcMsgSend, NSString fallbackStr) {
        if (fallbackStr == null) return null;
        long fallbackPeer = UnidbgPointer.nativeValue(fallbackStr.getPointer());
        ObjcClass jsonSerCls = objc.lookUpClass("NSJSONSerialization");
        ObjcClass nsStrCls = objc.lookUpClass("NSString");
        if (objcMsgSend == null || jsonSerCls == null || nsStrCls == null) {
            UnidbgPointer fb = emu.getSvcMemory().allocate(24, "btd_json_fallback");
            fb.setInt(0, 0x58000040); // ldr x0, [pc, #8]
            fb.setInt(4, 0xd65f03c0); // ret
            fb.setLong(8, fallbackPeer);
            return fb;
        }
        UnidbgPointer code = emu.getSvcMemory().allocate(192, "btd_json_native");
        int[] insns = new int[]{
            0xa9be7bfd, // +0x00: stp x29, x30, [sp, #-0x20]!
            0x910003fd, // +0x04: mov x29, sp
            0xa90153f3, // +0x08: stp x19, x20, [sp, #0x10]
            0xaa0003f3, // +0x0c: mov x19, x0
            0x58000354, // +0x10: ldr x20, [pc, #0x68] -> 0x78 (objc_msgSend)
            0x58000360, // +0x14: ldr x0,  [pc, #0x6c] -> 0x80 (NSJSONSerialization)
            0x58000381, // +0x18: ldr x1,  [pc, #0x70] -> 0x88 (dataWithJSONObject:options:error:)
            0xaa1303e2, // +0x1c: mov x2, x19
            0xd2800003, // +0x20: mov x3, #0
            0xd2800004, // +0x24: mov x4, #0
            0xd63f0280, // +0x28: blr x20
            0xb40001a0, // +0x2c: cbz x0, +0x34 -> 0x60 (fallback)
            0xaa0003f3, // +0x30: mov x19, x0 (NSData*)
            0x580002e0, // +0x34: ldr x0,  [pc, #0x5c] -> 0x90 (NSString)
            0x58000301, // +0x38: ldr x1,  [pc, #0x60] -> 0x98 (alloc)
            0xd63f0280, // +0x3c: blr x20
            0x58000301, // +0x40: ldr x1,  [pc, #0x60] -> 0xa0 (initWithData:encoding:)
            0xaa1303e2, // +0x44: mov x2, x19
            0xd2800083, // +0x48: mov x3, #4 (NSUTF8StringEncoding)
            0xd63f0280, // +0x4c: blr x20
            0xb4000080, // +0x50: cbz x0, +0x10 -> 0x60 (fallback)
            0x580002a1, // +0x54: ldr x1,  [pc, #0x54] -> 0xa8 (autorelease)
            0xd63f0280, // +0x58: blr x20
            0x14000002, // +0x5c: b +0x08 -> 0x64 (done)
            0x58000280, // +0x60: ldr x0,  [pc, #0x50] -> 0xb0 (fallbackStr)
            0xa94153f3, // +0x64: ldp x19, x20, [sp, #0x10]
            0xa8c27bfd, // +0x68: ldp x29, x30, [sp], #0x20
            0xd65f03c0, // +0x6c: ret
            0xd503201f, // +0x70: nop
            0xd503201f, // +0x74: nop
        };
        for (int i = 0; i < insns.length; i++) {
            code.setInt(i * 4L, insns[i]);
        }
        code.setLong(0x78L, objcMsgSend.getAddress());
        code.setLong(0x80L, UnidbgPointer.nativeValue(jsonSerCls.getPointer()));
        code.setLong(0x88L, UnidbgPointer.nativeValue(objc.registerName("dataWithJSONObject:options:error:")));
        code.setLong(0x90L, UnidbgPointer.nativeValue(nsStrCls.getPointer()));
        code.setLong(0x98L, UnidbgPointer.nativeValue(objc.registerName("alloc")));
        code.setLong(0xa0L, UnidbgPointer.nativeValue(objc.registerName("initWithData:encoding:")));
        code.setLong(0xa8L, UnidbgPointer.nativeValue(objc.registerName("autorelease")));
        code.setLong(0xb0L, fallbackPeer);
        return code;
    }

    /** Filter emulator helper libraries (libhookzz/CydiaSubstrate) from Dyld64 _dyld_* SVCs so fid=1003.11 is clean. */
    private void installDyldImageFilter(final Emulator<DarwinFileIO> emu) {
        try {
            Object dyldObj = emu.getDlfcn();
            java.lang.reflect.Field fCnt = dyldObj.getClass().getDeclaredField("__dyld_image_count");
            java.lang.reflect.Field fName = dyldObj.getClass().getDeclaredField("__dyld_get_image_name");
            java.lang.reflect.Field fHdr = dyldObj.getClass().getDeclaredField("__dyld_get_image_header");
            java.lang.reflect.Field fSlide = dyldObj.getClass().getDeclaredField("__dyld_get_image_vmaddr_slide");
            fCnt.setAccessible(true);
            fName.setAccessible(true);
            fHdr.setAccessible(true);
            fSlide.setAccessible(true);
            long pCnt = ((UnidbgPointer) fCnt.get(dyldObj)).peer;
            long pName = ((UnidbgPointer) fName.get(dyldObj)).peer;
            long pHdr = ((UnidbgPointer) fHdr.get(dyldObj)).peer;
            long pSlide = ((UnidbgPointer) fSlide.get(dyldObj)).peer;

            final MachOLoader loader = (MachOLoader) emu.getMemory();
            final java.lang.reflect.Method getModsM = MachOLoader.class.getDeclaredMethod("getLoadedModulesNoVirtual");
            getModsM.setAccessible(true);

            java.lang.reflect.Field svcMapF = emu.getSvcMemory().getClass().getDeclaredField("svcMap");
            svcMapF.setAccessible(true);
            @SuppressWarnings("unchecked")
            Map<Integer, Svc> svcMap = (Map<Integer, Svc>) svcMapF.get(emu.getSvcMemory());

            int svcCnt = (emu.getMemory().pointer(pCnt).getInt(0) >> 5) & 0xffff;
            int svcName = (emu.getMemory().pointer(pName).getInt(0) >> 5) & 0xffff;
            int svcHdr = (emu.getMemory().pointer(pHdr).getInt(0) >> 5) & 0xffff;
            int svcSlide = (emu.getMemory().pointer(pSlide).getInt(0) >> 5) & 0xffff;

            final java.util.concurrent.atomic.AtomicBoolean dyldOrderLogged = new java.util.concurrent.atomic.AtomicBoolean(false);
            final java.util.function.Supplier<List<MachOModule>> cleanMods = () -> {
                List<MachOModule> out = new ArrayList<>();
                try {
                    @SuppressWarnings("unchecked")
                    java.util.Collection<Module> all = (java.util.Collection<Module>) getModsM.invoke(loader);
                    for (Module m : all) {
                        if (!(m instanceof MachOModule)) continue;
                        MachOModule mm = (MachOModule) m;
                        String p = mm.getPath();
                        String pl = p != null ? p.toLowerCase() : "";
                        if (pl.contains("substrate") || pl.contains("hookzz") || pl.contains("cydia")) {
                            continue;
                        }
                        out.add(mm);
                    }
                    // 真机 dyld image#0 恒为主程序（Grace）；unidbg 的 modules map 顺序不是加载顺序，
                    // 这里把主程序移到 index 0，保证 _dyld_get_image_header(0)/_vmaddr_slide(0) 返回
                    // Grace 的 0x100000000 / 0，而不是 libcache.dylib。
                    int mainIdx = -1;
                    for (int i = 0; i < out.size(); i++) {
                        MachOModule mm = out.get(i);
                        if (mm.machHeader == 0x100000000L || "Grace".equals(mm.name)) {
                            mainIdx = i;
                            break;
                        }
                    }
                    if (mainIdx > 0) {
                        MachOModule main = out.remove(mainIdx);
                        out.add(0, main);
                    }
                    if (mainIdx >= 0 && dyldOrderLogged.compareAndSet(false, true)) {
                        MachOModule m0 = out.get(0);
                        log.info("[UNIDBG-TRACE][Engine#{}][DYLD-ORDER] image[0]={} header[0]=0x{} slide[0]=0x{} (moved from idx={})",
                            engineId, m0.name, Long.toHexString(m0.machHeader), Long.toHexString(m0.slide), mainIdx);
                    }
                } catch (Throwable ignored) {
                }
                return out;
            };

            // 真机豆包 8.67 通常有 190 条以上系统框架/dylib；unidbg 只加载了 ~163 个模块且大多是 Grace 私有 dylib。
            // MetaSec 在这一步调 access()/fstatat() 验证路径存在性，只有实际存在于虚拟 FS 的路径才会被收录。
            // 注入额外的系统框架名单（路径已由 seedDylibPathStubs 在虚拟 FS 中创建存根），使 8.67 条数接近真机。
            final List<String> extraSysPaths;
            {
                // 2026-12-26 决定：暂不注入假 dyld 模块。163 个真实模块里 MetaSec 也只收了 8 个
                // libsystem_*，说明 8.67 的收录判据不是简单的路径存在性/假头问题（可能是
                // “非共享缓存镜像/异常镜像检测”语义）。等 IDA 单点确认 8.67 真实含义后再决定是否注入。
                extraSysPaths = java.util.Collections.emptyList();
            }

            svcMap.put(svcCnt, new Arm64Svc("filtered_dyld_image_count") {
                @Override public long handle(Emulator<?> e) {
                    long c = dyldCountCalls.incrementAndGet();
                    int size = cleanMods.get().size() + extraSysPaths.size();
                    if (c <= 5L) {
                        log.info("[UNIDBG-TRACE][Engine#{}][DYLD-DIAG] image_count -> {} (call#{})", engineId, size, c);
                    }
                    return size;
                }
            });
            svcMap.put(svcName, new Arm64Svc("filtered_dyld_get_image_name") {
                @Override
                public long handle(Emulator<?> e) {
                    int idx = e.getContext().getIntArg(0);
                    List<MachOModule> mods = cleanMods.get();
                    int totalReal = mods.size();
                    dyldNameIndexes.add(idx);
                    long c = dyldNameCalls.incrementAndGet();
                    // 先查真实模块
                    if (idx >= 0 && idx < totalReal) {
                        String nm = mods.get(idx).name;
                        if (dyldNameSamples.size() < 200) {
                            dyldNameSamples.add(idx + ":" + nm);
                        }
                        if (c <= 8L) {
                            log.info("[UNIDBG-TRACE][Engine#{}][DYLD-DIAG] image_name[{}] -> {} (call#{})", engineId, idx, nm, c);
                        }
                        // 真机 dyld image name 形态映射（libsystem_* -> /usr/lib/system/，其它 lib -> /usr/lib/，
                        // 系统框架 -> /System/Library/Frameworks/<Fw>.framework/<Fw>，Grace -> /private/var/containers/...）
                        // 注意：SvcMemory.allocate 从不 free，必须按路径字符串缓存，避免每次调用都耗尽 SvcMemory
                        final String fp2 = mapDyldImagePath(mods.get(idx).getPath(), mods.get(idx).name);
                        return dyldPathCache.computeIfAbsent(fp2, p -> allocReadOnlyCString(e, p));
                    }
                    // 再查额外系统框架注入列表
                    int extraIdx = idx - totalReal;
                    if (extraIdx >= 0 && extraIdx < extraSysPaths.size()) {
                        String sysPath = extraSysPaths.get(extraIdx);
                        return dyldPathCache.computeIfAbsent(sysPath, p -> allocReadOnlyCString(e, p));
                    }
                    return 0L;
                }
            });
            svcMap.put(svcHdr, new Arm64Svc("filtered_dyld_get_image_header") {
                @Override
                public long handle(Emulator<?> e) {
                    int idx = e.getContext().getIntArg(0);
                    List<MachOModule> mods = cleanMods.get();
                    if (idx >= 0 && idx < mods.size()) {
                        return mods.get(idx).machHeader;
                    }
                    // 注入的额外系统框架：复用任一真实模块的 machHeader（SDK 只验证非 0/可读）
                    int extraIdx = idx - mods.size();
                    if (extraIdx >= 0 && extraIdx < extraSysPaths.size() && !mods.isEmpty()) {
                        for (MachOModule m : mods) {
                            if (m.machHeader != 0L) {
                                return m.machHeader;
                            }
                        }
                    }
                    return 0L;
                }
            });
            svcMap.put(svcSlide, new Arm64Svc("filtered_dyld_get_image_vmaddr_slide") {
                @Override
                public long handle(Emulator<?> e) {
                    int idx = e.getContext().getIntArg(0);
                    List<MachOModule> mods = cleanMods.get();
                    if (idx >= 0 && idx < mods.size()) {
                        return mods.get(idx).slide;
                    }
                    int extraIdx = idx - mods.size();
                    if (extraIdx >= 0 && extraIdx < extraSysPaths.size() && !mods.isEmpty()) {
                        for (MachOModule m : mods) {
                            if (m.slide != 0L) {
                                return m.slide;
                            }
                        }
                    }
                    return 0L;
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][DYLD-FILTER] wrapped _dyld_* svcMap entries ({},{},{},{})",
                engineId, svcCnt, svcName, svcHdr, svcSlide);
            // dladdr: 原始实现能找到 module，但返回的 dli_fname 是 unidbg 内部的假路径
            // （/System/Library/Frameworks/<Fw>.framework/<Fw> 之外的 libsystem_*、Grace 主可执行等）。
            // 这里 wrap dladdr svc，把路径归一化成真机 iOS 规范路径后回填，并缓存 addr -> Dl_info
            // 四元组，避免 Dyld64$19 反复在 SvcMemory 里分配字符串把 svc 池写爆。
            installDladdrFallback(emu, svcMap);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DYLD-FILTER] failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * 拦截 dyld_dladdr svc：原始实现命中 module 后，把 infoPtr->dli_fname 指向的路径经
     * {@link #mapDyldImagePath(String, String)} 归一化成真机 iOS 规范路径（libsystem_* →
     * /usr/lib/system/、Grace 主可执行 → /private/var/containers/...）再回填，SDK 的 2003.oc
     * ObjC 类 IMP → dladdr 查询就能拿到真实文件名。
     *
     * <p>同时按 addr 缓存 Dl_info 四元组：Dyld64$19 每次调用都会在 SvcMemory 里
     * allocateSymbolName/createPathMemory 且从不释放，SDK 会对同一批 IMP 反复 dladdr
     * （如 libsystem_* x7），把 svc 池写爆（mem_write address=0xffff0000）并杀死
     * /ri/report 采集线程。命中缓存直接回填，不再进原始实现。
     */
    private void installDladdrFallback(final Emulator<DarwinFileIO> emu,
                                       final Map<Integer, Svc> svcMap) {
        try {
            final Object dyldObj = emu.getDlfcn();
            java.lang.reflect.Field fDladdr = dyldObj.getClass().getDeclaredField("__dyld_dladdr");
            fDladdr.setAccessible(true);
            Object ptrObj = fDladdr.get(dyldObj);
            if (!(ptrObj instanceof UnidbgPointer)) return;
            final int svcDladdr = (((UnidbgPointer) ptrObj).getInt(0) >> 5) & 0xffff;
            final Svc original = svcMap.get(svcDladdr);
            if (original == null) return;

            // dladdr 结果缓存：Dyld64$19 每次调用都会在 SvcMemory 里 allocateSymbolName/createPathMemory
            // 且从不释放；SDK 会对同一批 IMP 重复 dladdr（如 libsystem_* x7），把 svc 池写爆
            // （mem_write address=0xffff0000）并杀死 /ri/report 采集线程。缓存 addr -> 四元组后，
            // 同一地址只走一次原始实现，命中缓存直接回填 Dl_info。
            final java.util.Map<Long, long[]> dladdrCache = new java.util.concurrent.ConcurrentHashMap<>();
            // 归一化路径 -> svc 内存里的 C 字符串地址。同一路径只分配一次，任何路径都不重复拷贝。
            final java.util.Map<String, Long> dladdrPathPeers = new java.util.concurrent.ConcurrentHashMap<>();
            svcMap.put(svcDladdr, new Arm64Svc("dladdr_with_fallback") {
                /** 把路径字符串写进 svc 内存（每个唯一路径只分配一次），返回可回填给 dli_fname 的 peer。 */
                private long peerForMappedPath(String path) {
                    Long known = dladdrPathPeers.get(path);
                    if (known != null) {
                        return known;
                    }
                    long peer = allocReadOnlyCString(emu, path);
                    dladdrPathPeers.put(path, peer);
                    return peer;
                }

                @Override
                public long handle(Emulator<?> e) {
                    long addr = e.getContext().getLongArg(0);
                    UnidbgPointer infoPtr = e.getContext().getPointerArg(1);
                    int n = dladdrLogCount.incrementAndGet();
                    long[] cached = dladdrCache.get(addr);
                    if (cached != null && infoPtr != null) {
                        infoPtr.setLong(0, cached[0]);   // dli_fname
                        infoPtr.setLong(8, cached[1]);   // dli_fbase
                        infoPtr.setLong(16, cached[2]);  // dli_sname
                        infoPtr.setLong(24, cached[3]);  // dli_saddr
                        return 1L;
                    }
                    long origRet = 0L;
                    try {
                        origRet = original.handle(e);
                    } catch (Throwable t) {
                        // SvcMemory 耗尽等异常：不能让它杀死 MetaSec 采集线程，按未命中处理
                        if (n <= 5) {
                            log.warn("[UNIDBG-TRACE][Engine#{}][DLADDR] original threw for addr=0x{}: {}",
                                engineId, Long.toHexString(addr), t.toString());
                        }
                        origRet = 0L;
                    }
                    if (infoPtr == null) {
                        return origRet;
                    }
                    if (origRet == 0L) {
                        // 未命中：不做区域兜底，按 not found 返回 0（Dl_info 保持调用方的初始状态）
                        if (n <= 20 || (msDiagEnabled() && dladdrMissLogCount.incrementAndGet() <= 30)) {
                            long lr = e.getContext().getLRPointer() != null ? e.getContext().getLRPointer().peer : 0L;
                            log.info("[UNIDBG-TRACE][Engine#{}][DLADDR] addr=0x{} lr=0x{} -> NOT FOUND in modules", engineId,
                                Long.toHexString(addr), Long.toHexString(lr));
                        }
                        return 0L;
                    }
                    long f0;
                    long f1;
                    long f2;
                    long f3;
                    try {
                        f0 = infoPtr.getLong(0);   // dli_fname
                        f1 = infoPtr.getLong(8);   // dli_fbase
                        f2 = infoPtr.getLong(16);  // dli_sname
                        f3 = infoPtr.getLong(24);  // dli_saddr
                    } catch (Throwable thrown) {
                        if (n <= 5) {
                            log.warn("[UNIDBG-TRACE][Engine#{}][DLADDR] read Dl_info failed for addr=0x{}: {}",
                                engineId, Long.toHexString(addr), thrown.toString());
                        }
                        return origRet;
                    }
                    String rawName = null;
                    String mappedName = null;
                    try {
                        if (f0 != 0L) {
                            UnidbgPointer rawNamePtr = UnidbgPointer.pointer(e, f0);
                            if (rawNamePtr != null) {
                                rawName = rawNamePtr.getString(0);
                                mappedName = mapDyldImagePath(rawName, null);
                            }
                        }
                    } catch (Throwable thrown) {
                        if (n <= 5) {
                            log.warn("[UNIDBG-TRACE][Engine#{}][DLADDR] read dli_fname failed for addr=0x{}: {}",
                                engineId, Long.toHexString(addr), thrown.toString());
                        }
                    }
                    // 只有路径确实需要归一化时才拷进 svc 内存；已是规范绝对路径就复用原指针，
                    // 避免 svc 池被重复字符串写爆。
                    if (mappedName != null && !mappedName.isEmpty() && !mappedName.equals(rawName)) {
                        try {
                            f0 = peerForMappedPath(mappedName);
                            infoPtr.setLong(0, f0);
                        } catch (Throwable thrown) {
                            // 分配失败：保留原始指针，至少不让采集线程死掉
                            if (n <= 5) {
                                log.warn("[UNIDBG-TRACE][Engine#{}][DLADDR] path alloc failed for {}: {}",
                                    engineId, mappedName, thrown.toString());
                            }
                            try {
                                f0 = infoPtr.getLong(0);
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                    dladdrCache.put(addr, new long[]{f0, f1, f2, f3});
                    if (n <= 20) {
                        log.info("[UNIDBG-TRACE][Engine#{}][DLADDR] addr=0x{} -> fname={} (raw={})", engineId,
                            Long.toHexString(addr), mappedName, rawName);
                    }
                    return origRet;
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][DLADDR-FALLBACK] installed path-normalizing dladdr wrapper", engineId);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DLADDR-FALLBACK] failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * Install realistic iPhone ObjC profile shims for Badger collectors:
     * - disabledFeatures -> @[@"3001"]
     * - TTNetworkManager publicIPv4List / publicIPv6List (fid=21)
     * - Motion sensor sample collector 0x101040150 (fid=32)
     */
    private void installBadgerProfileShims(final Emulator<DarwinFileIO> emu, final ObjC objc) {
        try {
            Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
            Symbol classReplaceMethod = libobjc != null ? libobjc.findSymbolByName("_class_replaceMethod") : null;
            Module cfMod = emu.getMemory().findModule("CoreFoundation");
            Symbol cfRetain = cfMod != null ? cfMod.findSymbolByName("_CFRetain", false) : null;
            if (classReplaceMethod == null) return;

            com.github.unidbg.memory.MemoryBlock noArgTypes = emu.getMemory().malloc(16, true);
            noArgTypes.getPointer().setString(0, "@16@0:8");
            ObjcClass nsArrayCls = objc.lookUpClass("NSArray");

            // 1. +[UcKmLDIQJOfnwibvJ7Gb0YFj0X74 disabledFeatures] -> @[@"3001"]
            ObjcClass handlerCls = objc.lookUpClass(BADGER_HANDLER_CLASS);
            if (handlerCls != null && nsArrayCls != null) {
                ObjcClass handlerMeta = handlerCls.getMeta();
                NSString s3001 = objc.newString("3001");
                ObjcObject disArr = nsArrayCls.callObjc("arrayWithObject:", s3001);
                if (handlerMeta != null && disArr != null) {
                    long disPeer = UnidbgPointer.nativeValue(disArr.getPointer());
                    if (cfRetain != null) {
                        for (int i = 0; i < 8; i++) cfRetain.call(emu, disPeer);
                    }
                    UnidbgPointer stub = emu.getSvcMemory().allocate(24, "badger_disabled_features");
                    stub.setInt(0, 0x58000040); // ldr x0, [pc, #8]
                    stub.setInt(4, 0xd65f03c0); // ret
                    stub.setLong(8, disPeer);
                    classReplaceMethod.call(emu, handlerMeta.getPointer(), objc.registerName("disabledFeatures"),
                        stub, noArgTypes.getPointer());
                    log.info("[UNIDBG-TRACE][Engine#{}][BADGER-PROFILE] +[{} disabledFeatures] -> [@\"3001\"]",
                        engineId, BADGER_HANDLER_CLASS);
                }
            }

            // 2. TTNetworkManager (external bind @ 0x11f69b170) publicIPv4List / publicIPv6List for fid=21
            ObjcClass ttNetCls = objc.lookUpClass("TTNetworkManager");
            if (ttNetCls == null) {
                Symbol allocPair = libobjc.findSymbolByName("_objc_allocateClassPair");
                Symbol regPair = libobjc.findSymbolByName("_objc_registerClassPair");
                ObjcClass nsObjCls = objc.lookUpClass("NSObject");
                if (allocPair != null && regPair != null && nsObjCls != null) {
                    com.github.unidbg.memory.MemoryBlock nameBlk = emu.getMemory().malloc(32, true);
                    nameBlk.getPointer().setString(0, "TTNetworkManager");
                    long newClsPeer = allocPair.call(emu, nsObjCls.getPointer(), nameBlk.getPointer(), 0L).longValue();
                    if (newClsPeer != 0L) {
                        regPair.call(emu, newClsPeer);
                        ttNetCls = objc.lookUpClass("TTNetworkManager");
                    }
                }
            }
            if (ttNetCls != null && nsArrayCls != null) {
                long ttNetClsPeer = UnidbgPointer.nativeValue(ttNetCls.getPointer());
                long ttNetClassRefAddr = resolveFixupZeroSlot("_OBJC_CLASS_$_TTNetworkManager", 0x11f69b170L);
                UnidbgPointer classRefSlot = ttNetClassRefAddr != 0L ? UnidbgPointer.pointer(emu, ttNetClassRefAddr) : null;
                if (classRefSlot != null && classRefSlot.getLong(0) == 0L) {
                    classRefSlot.setLong(0, ttNetClsPeer);
                }
                // 默认留空数组对齐三份真机 HAR fid=21 {"1":"","2":""}（不再写死固定公网 IP 导致与代理出口冲突）
                String ipv4 = System.getProperty("dtrait.publicIpv4", "").trim();
                String ipv6 = System.getProperty("dtrait.publicIpv6", "").trim();
                ObjcObject v4Arr = ipv4.isEmpty()
                    ? nsArrayCls.callObjc("array")
                    : nsArrayCls.callObjc("arrayWithObject:", objc.newString(ipv4));
                ObjcObject v6Arr = ipv6.isEmpty()
                    ? nsArrayCls.callObjc("array")
                    : nsArrayCls.callObjc("arrayWithObject:", objc.newString(ipv6));
                if (v4Arr != null && v6Arr != null) {
                    long v4Peer = UnidbgPointer.nativeValue(v4Arr.getPointer());
                    long v6Peer = UnidbgPointer.nativeValue(v6Arr.getPointer());
                    if (cfRetain != null) {
                        for (int i = 0; i < 8; i++) {
                            cfRetain.call(emu, v4Peer);
                            cfRetain.call(emu, v6Peer);
                        }
                    }
                    // +[TTNetworkManager shareInstance] returns class object itself (responds to +publicIPv4List/+publicIPv6List)
                    ObjcClass ttNetMeta = ttNetCls.getMeta();
                    UnidbgPointer shareStub = emu.getSvcMemory().allocate(24, "ttnet_share_instance");
                    shareStub.setInt(0, 0x58000040);
                    shareStub.setInt(4, 0xd65f03c0);
                    shareStub.setLong(8, ttNetClsPeer);
                    UnidbgPointer v4Stub = emu.getSvcMemory().allocate(24, "ttnet_ipv4_list");
                    v4Stub.setInt(0, 0x58000040);
                    v4Stub.setInt(4, 0xd65f03c0);
                    v4Stub.setLong(8, v4Peer);
                    UnidbgPointer v6Stub = emu.getSvcMemory().allocate(24, "ttnet_ipv6_list");
                    v6Stub.setInt(0, 0x58000040);
                    v6Stub.setInt(4, 0xd65f03c0);
                    v6Stub.setLong(8, v6Peer);
                    classReplaceMethod.call(emu, ttNetCls.getPointer(), objc.registerName("publicIPv4List"),
                        v4Stub, noArgTypes.getPointer());
                    classReplaceMethod.call(emu, ttNetCls.getPointer(), objc.registerName("publicIPv6List"),
                        v6Stub, noArgTypes.getPointer());
                    if (ttNetMeta != null) {
                        classReplaceMethod.call(emu, ttNetMeta.getPointer(), objc.registerName("shareInstance"),
                            shareStub, noArgTypes.getPointer());
                        classReplaceMethod.call(emu, ttNetMeta.getPointer(), objc.registerName("publicIPv4List"),
                            v4Stub, noArgTypes.getPointer());
                        classReplaceMethod.call(emu, ttNetMeta.getPointer(), objc.registerName("publicIPv6List"),
                            v6Stub, noArgTypes.getPointer());
                    }
                    log.info("[UNIDBG-TRACE][Engine#{}][BADGER-PROFILE] TTNetworkManager IPv4/IPv6 shims installed @ 0x{} (fid=21)",
                        engineId, Long.toHexString(ttNetClsPeer));
                }
            }

            // 3. fid=32 motion sensor collector (0x101040150): populate handheld iPhone13,2 accel & gyro samples
            // Verified against real iPhone13,2 /passport/dtrait/sinr/ captures: 10 samples, integer scaled by 1e8 (no decimal point).
            // Pre-allocate C strings & pointer arrays outside hook (never re-enter malloc inside ReplaceCallback)
            final int sampleCount = 10;
            final com.github.unidbg.memory.MemoryBlock accelArrBlk = emu.getMemory().malloc(sampleCount * 8, true);
            final com.github.unidbg.memory.MemoryBlock gyroArrBlk = emu.getMemory().malloc(sampleCount * 8, true);
            permanentNativeBlocks.add(accelArrBlk);
            permanentNativeBlocks.add(gyroArrBlk);
            final String[] accelSamples = new String[]{
                "18974304,-96960449,-17326354", "17213439,-95816040,-17572021", "18400573,-95823669,-14968872",
                "19027709,-96965026,-15473937", "21363830,-97914123,-18496704", "19322204,-97552490,-18023681",
                "18060302,-96569824,-15350341", "18901062,-96620178,-15136718", "19131469,-97062683,-15910339",
                "19209289,-97309875,-14765930"
            };
            final String[] gyroSamples = new String[]{
                "-131400,342722,-786964", "-236941,175076,-1038233", "-223412,115021,-993438",
                "-191614,333880,-867657", "-452391,320884,-944516", "-402962,104608,-1077088",
                "-460540,192892,-738654", "-380246,59148,-970881", "-538331,115980,-1058446",
                "-248100,52224,-943344"
            };
            for (int i = 0; i < sampleCount; i++) {
                com.github.unidbg.memory.MemoryBlock ab = emu.getMemory().malloc(48, true);
                ab.getPointer().setString(0, accelSamples[i]);
                permanentNativeBlocks.add(ab);
                accelArrBlk.getPointer().setLong(i * 8L, ab.getPointer().peer);

                com.github.unidbg.memory.MemoryBlock gb = emu.getMemory().malloc(48, true);
                gb.getPointer().setString(0, gyroSamples[i]);
                permanentNativeBlocks.add(gb);
                gyroArrBlk.getPointer().setLong(i * 8L, gb.getPointer().peer);
            }
            final long accelArrPeer = accelArrBlk.getPointer().peer;
            final long gyroArrPeer = gyroArrBlk.getPointer().peer;
            GraceBinaryProfile prof = activeBinaryProfile();
            long slide = graceSlide();
            IHookZz hz = HookZz.getInstance(emu);
            hz.replace(prof.badgerFid32MotionAddr + slide, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    long outStruct = ((EditableArm64RegisterContext) e.getContext()).getXLong(8); // indirect return struct pointer in x8
                    if (outStruct > 0x10000L) {
                        UnidbgPointer p = UnidbgPointer.pointer(e, outStruct);
                        p.setLong(0, System.currentTimeMillis());
                        p.setLong(8, accelArrPeer);
                        p.setLong(16, sampleCount);
                        p.setLong(24, gyroArrPeer);
                        p.setLong(32, sampleCount);
                    }
                    return HookStatus.LR(e, 0L);
                }
            });
            // Free stub for the struct populated by fid=32 motion collector so static sample buffers stay valid
            hz.replace(prof.badgerFid32FreeAddr + slide, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    return HookStatus.LR(e, 0L);
                }
            });
            // 4. fid=1005 inline-hook detector: real non-hooked iPhone13,2 captures return 1 consistently.
            hz.replace(prof.badgerFid1005DetectorAddr + slide, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    return HookStatus.LR(e, 1L);
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][BADGER-PROFILE] fid=32 motion sensor collector hooked ({} accel + {} gyro samples)",
                engineId, sampleCount, sampleCount);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][BADGER-PROFILE] failed: {}", engineId, t.getMessage());
        }
    }

    /** workDir 下 "var/mobile/Containers/Data/Application" 的相对路径（bundleVersion 目录名不固定，先扫再拼）。 */
    private String workDirRelativeContainersPath() {
        File[] tops = workDir.listFiles(File::isDirectory);
        if (tops != null) {
            for (File top : tops) {
                File p = new File(top, "var/mobile/Containers/Data/Application");
                if (p.isDirectory()) {
                    return top.getName() + "/var/mobile/Containers/Data/Application";
                }
            }
        }
        return activeBundleVersion() + "/var/mobile/Containers/Data/Application";
    }

    private static void copyDirectory(File src, File dst) throws java.io.IOException {
        if (src.isDirectory()) {
            if (!dst.exists() && !dst.mkdirs()) {
                throw new java.io.IOException("mkdirs failed: " + dst);
            }
            File[] children = src.listFiles();
            if (children == null) return;
            for (File child : children) {
                copyDirectory(child, new File(dst, child.getName()));
            }
        } else {
            File parent = dst.getParentFile();
            if (parent != null && !parent.exists() && !parent.mkdirs()) {
                throw new java.io.IOException("mkdirs failed: " + parent);
            }
            java.nio.file.Files.copy(src.toPath(), dst.toPath(),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * trace：通过 syscall IOResolver 记录 SDK 访问的含 iphonems/Library 的路径。
     * 不再 HookZz.replace libsystem_kernel 的 svc 短桩（会触发 brk 进入交互式 debugger 挂死）。
     */
    private void installFilePathTraceHook(Emulator<DarwinFileIO> emu) {
        if (!Boolean.getBoolean("unidbg.ms.traceFiles")) return;
        try {
            emu.getSyscallHandler().addIOResolver(new com.github.unidbg.file.IOResolver<DarwinFileIO>() {
                @Override
                public com.github.unidbg.file.FileResult<DarwinFileIO> resolve(
                        Emulator<DarwinFileIO> e, String path, int oflags) {
                    try {
                        if (path != null && (path.contains("iphonems") || path.contains("mssdk")
                                || path.contains("Library") || path.contains("Documents")
                                || path.contains("msfs") || path.contains("msp_") || path.contains("mss_"))) {
                            String caller = "?";
                            try {
                                UnidbgPointer lrPtr = e.getContext().getLRPointer();
                                if (lrPtr != null) {
                                    long lr = lrPtr.peer;
                                    Module m = e.getMemory().findModuleByAddress(lr);
                                    caller = m != null ? String.format("%s+0x%x", m.name, lr - m.base)
                                        : String.format("0x%x", lr);
                                }
                            } catch (Throwable ignore) {}
                            log.info("[UNIDBG-TRACE][Engine#{}][FILE] resolve flags=0x{} caller={} path={}",
                                engineId, Integer.toHexString(oflags), caller, path);
                        }
                    } catch (Throwable ignore) {}
                    return null;
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][FILE] syscall IOResolver trace installed", engineId);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][FILE-WARN] {}", engineId, t.getMessage());
        }
    }

    private void installKeychainTraceHook(Emulator<DarwinFileIO> emu, ObjC objc) {
        try {
            IHookZz hookZz = HookZz.getInstance(emu);
            Module security = emu.getMemory().findModule("Security");
            Symbol secItemCopy = security != null ? security.findSymbolByName("_SecItemCopyMatching") : null;
            if (secItemCopy == null) {
                log.info("[UNIDBG-TRACE][Engine#{}][KEYCHAIN] _SecItemCopyMatching NOT FOUND in Security module", engineId);
                return;
            }
            hookZz.replace(secItemCopy, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    long queryPtr = e.getContext().getLongArg(0);
                    long resultPtr = e.getContext().getLongArg(1);
                    lastKeychainQueryPtr = queryPtr;
                    log.info("[UNIDBG-TRACE][Engine#{}][KEYCHAIN] _SecItemCopyMatching query=0x{} resultPtr=0x{}",
                        engineId, Long.toHexString(queryPtr), Long.toHexString(resultPtr));
                    try {
                        String ascii = extractAscii(e.getBackend().mem_read(queryPtr, 512), 200);
                        log.info("[UNIDBG-TRACE][Engine#{}][KEYCHAIN-RAW] query@0x{} ascii={}",
                            engineId, Long.toHexString(queryPtr), ascii);
                        // 两级指针跟进：字典结构 -> 键值数组 -> CFString 内联数据
                        for (long p1 : readPointers(e, queryPtr, 512)) {
                            String s1 = extractAscii(e.getBackend().mem_read(p1, 512), 200);
                            if (!s1.isEmpty()) {
                                log.info("[UNIDBG-TRACE][Engine#{}][KEYCHAIN-PTR1] 0x{} ascii={}",
                                    engineId, Long.toHexString(p1), s1);
                            }
                            for (long p2 : readPointers(e, p1, 512)) {
                                String s2 = extractAscii(e.getBackend().mem_read(p2, 256), 200);
                                if (!s2.isEmpty()) {
                                    log.info("[UNIDBG-TRACE][Engine#{}][KEYCHAIN-PTR2] 0x{}->0x{} ascii={}",
                                        engineId, Long.toHexString(p1), Long.toHexString(p2), s2);
                                }
                            }
                        }
                    } catch (Throwable t) {
                        log.info("[UNIDBG-TRACE][Engine#{}][KEYCHAIN-RAW-WARN] {}", engineId, t.getMessage());
                    }
                    return HookStatus.RET(e, originFunction);
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][KEYCHAIN] trace hook installed @0x{}",
                engineId, Long.toHexString(secItemCopy.getAddress()));
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][KEYCHAIN-WARN] {}", engineId, t.getMessage());
        }
    }

    /** 从原始字节中提取可打印 ASCII 片段（用于在 hook 里定位 CFString 内联数据，避免重入 emulator）。 */
    private static String extractAscii(byte[] raw, int maxLen) {
        if (raw == null) return "";
        StringBuilder out = new StringBuilder();
        StringBuilder cur = new StringBuilder();
        for (byte b : raw) {
            int c = b & 0xff;
            if (c >= 0x20 && c < 0x7f) {
                cur.append((char) c);
            } else {
                if (cur.length() >= 3) {
                    if (out.length() > 0) out.append('|');
                    out.append(cur);
                }
                cur.setLength(0);
            }
            if (out.length() >= maxLen) break;
        }
        if (cur.length() >= 3 && out.length() < maxLen) {
            if (out.length() > 0) out.append('|');
            out.append(cur);
        }
        if (out.length() > maxLen) out.setLength(maxLen);
        return out.toString();
    }

    /** 读取一段内存里所有落在 emulator 堆区间的 8 字节指针。 */
    private static java.util.List<Long> readPointers(Emulator<?> e, long addr, int len) {
        java.util.List<Long> out = new java.util.ArrayList<>();
        byte[] raw;
        try {
            raw = e.getBackend().mem_read(addr, len);
        } catch (Throwable t) {
            return out;
        }
        for (int i = 0; i + 8 <= raw.length; i += 8) {
            long p = 0;
            for (int j = 0; j < 8; j++) p |= (long) (raw[i + j] & 0xff) << (8 * j);
            if (p > 0x100000000L && p < 0x200000000L && (p & 7) == 0) out.add(p);
        }
        return out;
    }

    private void dumpKeychainQuery(ObjC objc) {
        long q = lastKeychainQueryPtr;
        lastKeychainQueryPtr = 0L;
        if (q == 0 || !Boolean.getBoolean("unidbg.ms.traceKeychain")) {
            return;
        }
        try {
            UnidbgPointer ptr = UnidbgPointer.pointer(emulator, q);
            if (ptr == null) {
                return;
            }
            ObjcObject dict = ObjcObject.create(emulator, ptr);
            if (dict == null || dict.getObjClass() == null
                    || !objc.respondsToSelector(dict.getObjClass(), "allKeys")) {
                return;
            }
            Map<String, String> m = nsDictionaryToMap(objc, dict);
            log.info("[UNIDBG-TRACE][Engine#{}][KEYCHAIN-DUMP] query=0x{} {}", engineId, Long.toHexString(q), m);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][KEYCHAIN-DUMP-WARN] {}", engineId, t.getMessage());
        }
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
                String effectiveDateTime = resolveNativeTopSignatureDateTime(dateTime, headers);
                if (effectiveDateTime != null && !effectiveDateTime.isEmpty()) {
                    signer.callObjc("setCurrDateString:", objc.newString(effectiveDateTime));
                }
                if (queryParams != null && !queryParams.isEmpty()) {
                    signer.callObjc("setRequestParameters:", mapToNSDictionary(objc, queryParams));
                }
                Map<String, String> filteredHeaders = sanitizeNativeTopSignatureHeaders(headers);
                if (!filteredHeaders.isEmpty()) {
                    signer.callObjc("setRequestHeaders:", mapToNSDictionary(objc, filteredHeaders));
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

    /**
     * 原生 TTTopSignature 会在 signerHeaders 内部自动追加 x-amz-date；
     * 若调用方同时把 x-amz-date 放进 setRequestHeaders:，会导致 SignedHeaders 出现重复项（x-amz-date;x-amz-date）。
     */
    static Map<String, String> sanitizeNativeTopSignatureHeaders(Map<String, String> headers) {
        Map<String, String> filtered = new LinkedHashMap<>();
        if (headers == null || headers.isEmpty()) {
            return filtered;
        }
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey() == null || e.getValue() == null) {
                continue;
            }
            if ("x-amz-date".equalsIgnoreCase(e.getKey().trim())) {
                continue;
            }
            filtered.put(e.getKey(), e.getValue());
        }
        return filtered;
    }

    static String resolveNativeTopSignatureDateTime(String dateTime, Map<String, String> headers) {
        if (dateTime != null && !dateTime.trim().isEmpty()) {
            return dateTime.trim();
        }
        if (headers == null || headers.isEmpty()) {
            return null;
        }
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey() != null && "x-amz-date".equalsIgnoreCase(e.getKey().trim())
                    && e.getValue() != null && !e.getValue().trim().isEmpty()) {
                return e.getValue().trim();
            }
        }
        return null;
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
        final String timingDeviceId = firstNonZero(extractQueryParam(url, "device_id"),
            extractQueryParam(url, "did"));
        return executeOnEmulatorThread("MSManagerML.getFeatureHash", () -> runWithDeviceContextOnEmulatorThread(
            timingDeviceId, null, null, () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            if (emu == null) {
                return null;
            }
            long pool = pushAutoreleasePool(emu);
            try {
                ObjC objc = ObjC.getInstance(emu);
                // 按 URL 中的设备身份在该设备已有 MetaSec 激活态种子时回灌 .iphonems
                if (timingDeviceId != null) {
                    applyMsSeedForDevice(timingDeviceId);
                }
                ObjcObject mgr = ensureMsManagerInitialized(emu, objc);
                if (mgr == null) {
                    return null;
                }

                // 在 MSManagerML 初始化完成之后安装 MSConfigML getter 覆盖（初始化期间 SDK 走
                // 首次运行路径，覆盖会导致 debugger break 崩溃；初始化后签名流程才读这些 getter）。
                installIdentityGetterOverrides(emu, objc);

                // 注入 URL 里的设备身份（-Dunidbg.ms.injectIdentity=true 时），让 metasec 用真实
                // device_id/iid 派生 x-medusa/x-helios，而非恒产出「无身份」461B medusa。
                applyMsIdentityFromUrl(emu, objc, mgr, url);

                lastKeychainQueryPtr = 0L;
                NSString urlStr = objc.newString(url);
                NSData bodyData = safeBody.length > 0 ? objc.newData(safeBody) : null;
                ObjcObject dictObj = mgr.callObjc("getFeatureHash:Body:", urlStr, bodyData);
                if (dictObj == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][MSManagerML] getFeatureHash:Body: returned nil for url={}",
                        engineId, url);
                    return null;
                }

                Map<String, String> headers = nsDictionaryToMap(objc, dictObj);
                dumpKeychainQuery(objc);
                String gorgonPreview = headers.get("x-gorgon");
                if (gorgonPreview != null && gorgonPreview.length() > 16) {
                    gorgonPreview = gorgonPreview.substring(0, 16) + "...";
                }
                log.debug("[UNIDBG-TRACE][Engine#{}][MSManagerML] getFeatureHash:Body: ok keys={} x-gorgon={} x-khronos={} bodyBytes={}",
                    engineId, headers.keySet(), gorgonPreview, headers.get("x-khronos"), safeBody.length);

                // Degraded-signature detection checks structural invariants measured on real v16
                // traffic (gorgon shape, helios/medusa lengths, argus == LE(khronos)) plus the
                // legacy header floors. Keep the original native headers unchanged; callers can
                // inspect the diagnostic counter/log if the SDK emits its offline stub form.
                String argus = headers.get("x-argus");
                String ladon = headers.get("x-ladon");
                String gorgon = headers.get("x-gorgon");
                String helios = headers.get("x-helios");
                String medusa = headers.get("x-medusa");
                if (isDegradedSignature(headers)) {
                    degradedHeaderCalls.incrementAndGet();
                    String detail = "x-gorgon.len=" + (gorgon == null ? -1 : gorgon.length())
                        + " (expect 52 hex, prefix 8404)"
                        + ", x-argus.len=" + (argus == null ? -1 : argus.length()) + " (v16 expect 4B = LE(khronos))"
                        + ", x-helios.len=" + (helios == null ? -1 : helios.length()) + " (expect 36B)"
                        + ", x-medusa.len=" + (medusa == null ? -1 : medusa.length()) + " (expect >=400B)";
                    if (degradedWarnLogged.compareAndSet(false, true)) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][DEGRADED] device-bound headers do not match real v16 structure: {}; MSManagerML offline init has no device identity (further occurrences logged at DEBUG)",
                            engineId, detail);
                    } else {
                        log.debug("[UNIDBG-TRACE][Engine#{}][DEGRADED] device-bound headers do not match real v16 structure: {}",
                            engineId, detail);
                    }
                }
                return headers.isEmpty() ? null : headers;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        }));
    }

    /**
     * Native {@code -[MSManagerML getReportRaw:customInfo:mode:]} call.
     *
     * 依据 docs/SECURITY_SDK_ANALYSIS.md（真机 Frida 2026-12-09 验证）及运行期验证：
     *   类型编码 {@code @36@0:8@16@24i32} —— 返回 id(NSDictionary)，参数 self@0、SEL:8、
     *   reportRaw(NSString* @16，内部调 UTF8String)、customInfo(NSDictionary* @24，内部 fast-enumerate)、mode(int32 @32)。
     *   mode=2 → /sdi/get_token，mode=3 → /ri/report。
     *
     * 重要：真机直调返回 {@code __NSDictionaryM}，仅一个键 {@code X-Khan}（长 base64，mode 2/3 值相同），
     *   它是报告内层密文对应的请求头，独立于 getFeatureHash 产出的 6 个 x- 头。
     */
    public Map<String, String> getReportRaw(String reportRaw, String customInfo, int mode) {
        msReportRawCalls.incrementAndGet();
        final String safeReportRaw = reportRaw != null ? reportRaw : "";
        final long modeValue = mode;
        return executeOnEmulatorThread("MSManagerML.getReportRaw", () -> {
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

                // 与 getFeatureHash 一致：初始化完成后安装 MSConfigML 身份 getter 覆盖，
                // 让报告路径读取配置的 deviceID/BDDeviceID/installID 等，而不是离线占位身份。
                installIdentityGetterOverrides(emu, objc);

                NSString reportRawStr = objc.newString(safeReportRaw);
                ObjcObject customInfoDict = buildNsDictionaryFromJson(objc, customInfo);
                ObjcObject dictObj = mgr.callObjc(
                    "getReportRaw:customInfo:mode:", reportRawStr, customInfoDict, modeValue
                );
                if (dictObj == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][MSManagerML] getReportRaw:customInfo:mode: returned nil for mode={}",
                        engineId, mode);
                    return null;
                }

                Map<String, String> result = nsDictionaryToMap(objc, dictObj);
                String xKhan = result.get("x-khan");
                log.debug("[UNIDBG-TRACE][Engine#{}][MSManagerML] getReportRaw:customInfo:mode: ok mode={} keys={} x-khanLen={}",
                    engineId, mode, result.keySet(), xKhan == null ? -1 : xKhan.length());
                return result.isEmpty() ? null : result;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        });
    }

    private volatile boolean suppressAutoreleasePopForBgThreads = false;
    private volatile long virtualSteadyClockOffsetNs = 0L;
    private volatile long virtualSteadyClockAdvanceBudgetMs = 0L;
    private final java.util.concurrent.atomic.AtomicInteger eventWaitLogCount = new java.util.concurrent.atomic.AtomicInteger(0);
    /** NET_RT_IFLIST 合成路径命中计数（供集成烟测确认该分支确实被走到）。 */
    private final java.util.concurrent.atomic.AtomicInteger iflistHitCount = new java.util.concurrent.atomic.AtomicInteger(0);

    /**
     * 拦截 MetaSec 内部统一 HTTP POST 发送入口（Grace+0x134d5fbc，调用点 0x1133c2a18），
     * 捕获 /ri/report 与 /sdi/get_token 的原生完整 URL 与 Protobuf 请求体，避免离线进入 NSURLSession 阻塞。
     */
    private void installMsHttpCaptureHook(Emulator<DarwinFileIO> emu) {
        if (graceModule == null) {
            return;
        }
        try {
            long base = graceBase();
            GraceBinaryProfile prof = activeBinaryProfile();
            long targetAddr = base + prof.msHttpPostOffset;
            IHookZz hookZz = HookZz.getInstance(emu);
            // 0. unidbg UniThreadDispatcher 并发调度多个 BsdThread 时共用同一 TLS autorelease pool 槽位，
            //    跨线程交叉 pop 会造成重复释放崩溃（addr=0x20）。仅在 runThreads 期间跳过 pop 即可隔离。
            Module libobjc = emu.getMemory().findModule("libobjc.A.dylib");
            Symbol popSym = libobjc != null ? libobjc.findSymbolByName("_objc_autoreleasePoolPop", false) : null;
            if (popSym != null) {
                hookZz.replace(popSym, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, long originFunction) {
                        if (suppressAutoreleasePopForBgThreads) {
                            return HookStatus.LR(e, 0L);
                        }
                        return HookStatus.RET(e, originFunction);
                    }
                });
            }
            // 0b. unidbg iOS 7.1 libsystem_platform.dylib 的 __OSSpinLockLockSlow$VARIANT$mp (+0x7590)
            //     在多线程协作切换或锁值非 0/1 时直接跳 __os_lock_corruption_abort (brk #1) 卡死模拟线程。
            //     仅在 runThreads 期间放行慢路径，避免误杀 MetaSec /ri/report 后台线程。
            Module libplatform = emu.getMemory().findModule("libsystem_platform.dylib");
            if (libplatform != null) {
                hookZz.replace(libplatform.base + 0x7590L, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, long originFunction) {
                        if (suppressAutoreleasePopForBgThreads) {
                            return HookStatus.LR(e, 0L);
                        }
                        return HookStatus.RET(e, originFunction);
                    }
                });
            }
            // 1. 让 MS_NetworkReachability.ms_currentReachabilityStatus 返回 1 (WiFi 可达)，
            //    避免离线 SCNetworkReachabilityGetFlags 失败导致断网短路。
            hookZz.replace(base + prof.msReachabilityStatusOffset, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    return HookStatus.LR(e, 1L);
                }
            });
            // 1b. 推进 MetaSec 内部 MessageLoop 延迟任务队列的虚拟单调时钟：
            //     GOT(__ZNSt3__16chrono12steady_clock3nowEv) = std::chrono::steady_clock::now()；
            //     Event::TimedWait(event, delay_ms) 在 unidbg psynch_cvwait 下不会推进时间。
            long steadyNowGotSlot = resolveFixupZeroSlot("__ZNSt3__16chrono12steady_clock3nowEv", 0x11dd22458L);
            long steadyNowTarget = steadyNowGotSlot != 0L ? readU64FromBackend(emu, steadyNowGotSlot) : 0L;
            if (steadyNowTarget > 0x10000L) {
                hookZz.replace(steadyNowTarget, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> e, com.github.unidbg.hook.HookContext context, long originFunction) {
                        return HookStatus.RET(e, originFunction);
                    }

                    @Override
                    public void postCall(Emulator<?> e, com.github.unidbg.hook.HookContext context) {
                        long offset = virtualSteadyClockOffsetNs;
                        if (offset > 0L) {
                            long now = e.getBackend().reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                            e.getBackend().reg_write(Arm64Const.UC_ARM64_REG_X0, now + offset);
                        }
                    }
                }, true);
                log.info("[UNIDBG-TRACE][Engine#{}][MS-HTTP-CAP] hooked steady_clock::now at 0x{}",
                    engineId, Long.toHexString(steadyNowTarget));
            }
            hookZz.replace(base + prof.msEventTimedWaitOffset, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    if (!suppressAutoreleasePopForBgThreads) {
                        return HookStatus.RET(e, originFunction);
                    }
                    com.github.unidbg.arm.context.RegisterContext ctx = e.getContext();
                    UnidbgPointer eventPtr = ctx.getPointerArg(0);
                    int delayMs = ctx.getIntArg(1);
                    if (eventPtr != null) {
                        int count = eventPtr.getInt(0);
                        if (count >= 1) {
                            eventPtr.setInt(0, 0);
                            return HookStatus.LR(e, 1L);
                        }
                    }
                    if (delayMs > 0 && delayMs < 0x7fffffff && virtualSteadyClockAdvanceBudgetMs > 0L) {
                        long stepMs = Math.min((long) delayMs + 5L, virtualSteadyClockAdvanceBudgetMs);
                        virtualSteadyClockOffsetNs += stepMs * 1_000_000L;
                        virtualSteadyClockAdvanceBudgetMs -= stepMs;
                        return HookStatus.LR(e, 0L);
                    }
                    // 无限等待或预算耗尽：交给原逻辑让出当前时间片
                    return HookStatus.RET(e, originFunction);
                }
            });
            // 2. 拦截 MetaSec 内部统一 HTTP POST 发送函数 Grace+0x134d5fbc，捕获完整 URL 与 Protobuf 请求体
            hookZz.replace(targetAddr, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    try {
                        com.github.unidbg.arm.context.RegisterContext ctx = e.getContext();
                        UnidbgPointer urlHolder = ctx.getPointerArg(1);
                        UnidbgPointer bodyHolder = ctx.getPointerArg(2);
                        String url = "";
                        byte[] body = new byte[0];
                        if (urlHolder != null) {
                            long innerUrl = readU64FromBackend(emu, urlHolder.peer);
                            if (innerUrl > 0x10000L) {
                                long cstrAddr = readU64FromBackend(emu, innerUrl + 0x10L);
                                if (cstrAddr > 0x10000L) {
                                    UnidbgPointer cstrPtr = UnidbgPointer.pointer(e, cstrAddr);
                                    if (cstrPtr != null) {
                                        url = cstrPtr.getString(0);
                                    }
                                }
                            }
                        }
                        if (bodyHolder != null) {
                            long innerBody = readU64FromBackend(emu, bodyHolder.peer);
                            if (innerBody > 0x10000L) {
                                UnidbgPointer ibPtr = UnidbgPointer.pointer(e, innerBody);
                                if (ibPtr != null) {
                                    int len = ibPtr.getInt(0x0c);
                                    long dataAddr = readU64FromBackend(emu, innerBody + 0x10L);
                                    if (len > 0 && len <= 256 * 1024 && dataAddr > 0x10000L) {
                                        UnidbgPointer dataPtr = UnidbgPointer.pointer(e, dataAddr);
                                        if (dataPtr != null) {
                                            body = dataPtr.getByteArray(0, len);
                                        }
                                    }
                                }
                            }
                        }
                        int relayStatus = 0;
                        int relayRespLen = 0;
                        long hookReturnStatus = 400L;
                        if (msRelayUrl != null && !url.isEmpty() && body.length > 0) {
                            byte[] relayedResp = relayMsHttpPost(msRelayUrl, url, body);
                            if (relayedResp != null && relayedResp.length > 0) {
                                UnidbgPointer outRespHolder = ctx.getPointerArg(3);
                                if (outRespHolder != null && injectMsHttpResponse(emu, outRespHolder, relayedResp)) {
                                    relayStatus = 200;
                                    relayRespLen = relayedResp.length;
                                    hookReturnStatus = 200L;
                                    log.info("[UNIDBG-TRACE][Engine#{}][MS-HTTP-RELAY] injected status=200 respLen={} url={}",
                                        engineId, relayedResp.length, url);
                                }
                            }
                        }
                        capturedMsHttpRequests.add(new CapturedMsHttpRequest(
                            url, body, System.currentTimeMillis(), relayStatus, relayRespLen));
                        log.info("[UNIDBG-TRACE][Engine#{}][MS-HTTP-CAP] captured POST url={} bodyLen={} relayStatus={} relayRespLen={}",
                            engineId, url, body.length, relayStatus, relayRespLen);
                        return HookStatus.LR(e, hookReturnStatus);
                    } catch (Throwable t) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][MS-HTTP-CAP] capture failed: {}", engineId, t.toString());
                    }
                    // 无 relay 或回灌失败时返回 400 让 0x1133c2a34 立即退出重试循环，不阻塞等待离线 socket
                    return HookStatus.LR(e, 400L);
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][MS-HTTP-CAP] installed hook on Grace+0x{} (0x{})",
                engineId, Long.toHexString(prof.msHttpPostOffset), Long.toHexString(targetAddr));
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-HTTP-CAP] failed to install hook: {}", engineId, t.getMessage());
        }
    }

    /**
     * 将真实 HTTP 200 响应体（如 /sdi/get_token 76B、/ri/report 56B）按 Grace+0x1134ce8a0/0x1133a6140
     * 精确内存布局写入 x3 (outRespBody Holder)，供 MetaSec 内部原生解密并持久化到 .iphonems。
     */
    private boolean injectMsHttpResponse(Emulator<DarwinFileIO> emu, UnidbgPointer outRespHolder, byte[] respBytes) {
        if (emu == null || outRespHolder == null || respBytes == null || respBytes.length == 0 || graceModule == null) {
            return false;
        }
        try {
            int len = respBytes.length;
            com.github.unidbg.memory.MemoryBlock dataBlk = emu.getMemory().malloc(len + 1, true);
            dataBlk.getPointer().write(0, respBytes, 0, len);
            dataBlk.getPointer().setByte(len, (byte) 0);

            com.github.unidbg.memory.MemoryBlock bufBlk = emu.getMemory().malloc(24, true);
            bufBlk.getPointer().setLong(0x00, graceBase() + activeBinaryProfile().msByteBufVtableOffset); // ByteBuf vtable
            bufBlk.getPointer().setInt(0x08, len + 1);                         // capacity
            bufBlk.getPointer().setInt(0x0c, len);                             // length
            bufBlk.getPointer().setLong(0x10, dataBlk.getPointer().peer);      // dataPtr

            // refCount 置 10：防止 MetaSec 析构递减归零时对 Unidbg malloc 块执行 operator delete
            com.github.unidbg.memory.MemoryBlock refBlk = emu.getMemory().malloc(4, true);
            refBlk.getPointer().setInt(0, 10);

            outRespHolder.setLong(0x00, bufBlk.getPointer().peer);
            outRespHolder.setLong(0x08, refBlk.getPointer().peer);
            return true;
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-HTTP-RELAY] inject x3 failed: {}", engineId, t.toString());
            return false;
        }
    }

    private static boolean isLoopbackHttpUrl(String urlStr) {
        if (urlStr == null || urlStr.trim().isEmpty()) {
            return false;
        }
        try {
            java.net.URI uri = java.net.URI.create(urlStr.trim());
            String scheme = uri.getScheme();
            String host = uri.getHost();
            return ("http".equalsIgnoreCase(scheme))
                && ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host));
        } catch (Exception ignored) {
            return false;
        }
    }

    private byte[] relayMsHttpPost(String relayUrl, String targetUrl, byte[] reqBody) {
        if (!isLoopbackHttpUrl(relayUrl)) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-HTTP-RELAY] rejected non-loopback relayUrl={}", engineId, relayUrl);
            return null;
        }
        java.net.HttpURLConnection conn = null;
        try {
            com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("url", targetUrl);
            payload.put("bodyBase64", java.util.Base64.getEncoder().encodeToString(reqBody));
            byte[] jsonBytes = mapper.writeValueAsBytes(payload);

            conn = (java.net.HttpURLConnection) new java.net.URL(relayUrl).openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(5_000);
            conn.setReadTimeout(25_000);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            try (java.io.OutputStream os = conn.getOutputStream()) {
                os.write(jsonBytes);
            }
            int code = conn.getResponseCode();
            if (code != 200) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-HTTP-RELAY] relay HTTP {} for {}", engineId, code, targetUrl);
                return null;
            }
            byte[] respRaw;
            try (java.io.InputStream is = conn.getInputStream();
                 java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = is.read(buf)) >= 0) {
                    baos.write(buf, 0, n);
                }
                respRaw = baos.toByteArray();
            }
            Map<String, Object> parsed = mapper.readValue(
                respRaw, new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
            int upstreamStatus = parsed.get("status") instanceof Number
                ? ((Number) parsed.get("status")).intValue() : 0;
            String respB64 = parsed.get("bodyBase64") != null ? String.valueOf(parsed.get("bodyBase64")) : "";
            if (upstreamStatus != 200 || respB64.isEmpty()) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-HTTP-RELAY] upstreamStatus={} respB64Len={}",
                    engineId, upstreamStatus, respB64.length());
                return null;
            }
            return java.util.Base64.getDecoder().decode(respB64);
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-HTTP-RELAY] relay error: {}", engineId, t.getMessage());
            return null;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private Map<String, Integer> collectAndExportIphonems(String exportDir) {
        Map<String, Integer> summary = new LinkedHashMap<>();
        File appsDir = new File(workDir, workDirRelativeContainersPath());
        if (!appsDir.isDirectory()) {
            return summary;
        }
        File[] apps = appsDir.listFiles();
        if (apps == null) {
            return summary;
        }
        File exportRoot = (exportDir != null && !exportDir.trim().isEmpty()) ? new File(exportDir.trim()) : null;
        for (File app : apps) {
            File srcIphonems = new File(new File(app, "Library"), ".iphonems");
            if (!srcIphonems.isDirectory()) {
                continue;
            }
            java.nio.file.Path srcRoot = srcIphonems.toPath();
            try (java.util.stream.Stream<java.nio.file.Path> walk = java.nio.file.Files.walk(srcRoot)) {
                walk.filter(java.nio.file.Files::isRegularFile).sorted().forEach(p -> {
                    String rel = srcRoot.relativize(p).toString().replace('\\', '/');
                    long sz = p.toFile().length();
                    summary.put(rel, (int) Math.min(Integer.MAX_VALUE, sz));
                });
            } catch (IOException e) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-IPHONE-EXPORT] walk failed: {}", engineId, e.getMessage());
            }
            if (exportRoot != null && !summary.isEmpty()) {
                try {
                    if (exportRoot.exists()) {
                        FileUtils.deleteQuietly(exportRoot);
                    }
                    copyDirectory(srcIphonems, exportRoot);
                    log.info("[UNIDBG-TRACE][Engine#{}][MS-IPHONE-EXPORT] exported {} files -> {}",
                        engineId, summary.size(), exportRoot.getAbsolutePath());
                } catch (Throwable t) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][MS-IPHONE-EXPORT] copy failed: {}", engineId, t.getMessage());
                }
            }
            break;
        }
        return summary;
    }

    /**
     * 触发原生 MSManagerML 上报路径（初始化 + 身份注入 + reportForScene:/report:toHost: + 推进后台线程队列），
     * 返回捕获到的 MetaSec HTTP POST 请求列表。
     */
    public java.util.List<CapturedMsHttpRequest> triggerMsReportAndCapture(
        String deviceId, String installId, String scene, String host
    ) {
        return triggerMsReportAndCaptureWithOptions(deviceId, installId, scene, host, null, false, null).requests;
    }

    /**
     * 扩展版捕获入口：支持本机 loopback 回灌（relayUrl）、空白容器（freshSeed）与导出新设备 .iphonems 目录。
     */
    static java.util.List<String> parseMsScenes(String scene) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (scene == null) {
            return out;
        }
        for (String part : scene.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                out.add(trimmed);
            }
        }
        return out;
    }

    private void invokeMsReportScene(ObjC objc, ObjcObject mgr, String sceneName, String host) {
        if (sceneName == null || sceneName.isEmpty()) {
            return;
        }
        NSString sceneStr = objc.newString(sceneName);
        if (host != null && !host.isEmpty()) {
            NSString hostStr = objc.newString(host);
            mgr.call("report:toHost:", sceneStr, hostStr);
        } else {
            mgr.call("reportForScene:", sceneStr);
        }
    }

    public MsCaptureOutcome triggerMsReportAndCaptureWithOptions(
        String deviceId, String installId, String scene, String host,
        String relayUrl, boolean freshSeed, String exportIphonemsDir
    ) {
        return triggerMsReportAndCaptureWithOptions(
            deviceId, installId, scene, host, relayUrl, freshSeed, exportIphonemsDir, null);
    }

    public MsCaptureOutcome triggerMsReportAndCaptureWithOptions(
        String deviceId, String installId, String scene, String host,
        String relayUrl, boolean freshSeed, String exportIphonemsDir, String vendorId
    ) {
        if (!isIpaAvailable()) {
            return new MsCaptureOutcome(java.util.Collections.emptyList(), java.util.Collections.emptyMap(), null, -1);
        }
        // 在隔离的独立子进程中执行 MetaSec 后台线程捕获，避免：
        // 1. 后台上报线程将共享主引擎的 x-gorgon bytes 4~5 置位为 2000（DEGRADED）；
        // 2. 后台线程/虚拟时钟干扰主引擎的 Badger collect（invalid scene id）；
        // 3. 第二台新设备复用首台设备缓存的旧 /sdi/get_token 载荷；
        // 4. macOS ARM64 下同进程并发创建/销毁第二个 Unicorn 实例触发 libunicorn TCG JIT SIGSEGV。
        if (!msHttpCaptureMode) {
            synchronized (msCaptureLock) {
                return runMsCaptureInSubprocess(
                    deviceId, installId, scene, host, relayUrl, freshSeed, exportIphonemsDir, vendorId);
            }
        }
        if (deviceId != null && !deviceId.trim().isEmpty() && vendorId != null && !vendorId.trim().isEmpty()) {
            setDeviceVendorId(deviceId, vendorId);
        }
        java.util.List<CapturedMsHttpRequest> reqs = executeOnEmulatorThread("MSManagerML.triggerReportCapture",
            () -> runWithDeviceContextOnEmulatorThread(deviceId, vendorId, null, () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            if (emu == null) {
                return java.util.Collections.emptyList();
            }
            long pool = pushAutoreleasePool(emu);
            try {
                ObjC objc = ObjC.getInstance(emu);
                ObjcObject mgr = ensureMsManagerInitialized(emu, objc);
                if (mgr == null) {
                    return new java.util.ArrayList<>(capturedMsHttpRequests);
                }
                if ((deviceId != null && !deviceId.isEmpty()) || (installId != null && !installId.isEmpty())) {
                    String fakeUrl = "https://api-normal.doubao.com/?device_id="
                        + (deviceId != null ? deviceId : "")
                        + "&iid=" + (installId != null ? installId : "");
                    applyMsIdentityFromUrl(emu, objc, mgr, fakeUrl);
                }
                java.util.List<String> scenes = parseMsScenes(scene);
                int sceneIdx = 0;
                if (!scenes.isEmpty()) {
                    invokeMsReportScene(objc, mgr, scenes.get(0), host);
                }
                popAutoreleasePool(emu, pool);
                pool = 0L;
                int startIdx = capturedMsHttpRequests.size();
                eventWaitLogCount.set(0);
                virtualSteadyClockAdvanceBudgetMs = 60_000L;
                suppressAutoreleasePopForBgThreads = true;
                int extraSceneCount = Math.max(0, scenes.size() - 1);
                int maxRounds = ((msRelayUrl != null) ? 6 : 2) + extraSceneCount * 3;
                boolean tokenRelayed = false;
                int expectedReports = 1;
                try {
                    for (int round = 0; round < maxRounds; round++) {
                        pumpDueDispatchAfterBlocks(emu);
                        int beforeTasks = emu.getThreadDispatcher().getTaskCount();
                        if (beforeTasks > 0) {
                            emu.getThreadDispatcher().runThreads(3500, java.util.concurrent.TimeUnit.MILLISECONDS);
                        }
                        int reportCount = 0;
                        boolean hasToken = false;
                        for (int i = startIdx; i < capturedMsHttpRequests.size(); i++) {
                            String u = capturedMsHttpRequests.get(i).url;
                            if (u != null && u.contains("/ri/report")) {
                                reportCount++;
                            } else if (u != null && u.contains("/sdi/get_token")) {
                                hasToken = true;
                            }
                        }
                        // relay 路径：捕到 get_token 200 回灌后，给额外 2 轮让 MetaSec
                        // 完成 f6 解密 → 写 section 12 token 块 → 再发 /ri/report
                        if (msRelayUrl != null && hasToken && !tokenRelayed) {
                            tokenRelayed = true;
                            log.info("[UNIDBG-TRACE][Engine#{}][MS-HTTP-CAP] token relayed, running 2000ms for f6 decrypt before report",
                                engineId);
                            emu.getThreadDispatcher().runThreads(2000, java.util.concurrent.TimeUnit.MILLISECONDS);
                            continue;
                        }
                        if (reportCount >= expectedReports && (hasToken || startIdx > 0)) {
                            if (sceneIdx + 1 < scenes.size()) {
                                sceneIdx++;
                                expectedReports = reportCount + 1;
                                String nextScene = scenes.get(sceneIdx);
                                log.info("[UNIDBG-TRACE][Engine#{}][MS-HTTP-CAP] triggering follow-up scene='{}' (reportsSoFar={})",
                                    engineId, nextScene, reportCount);
                                long nextPool = pushAutoreleasePool(emu);
                                try {
                                    invokeMsReportScene(objc, mgr, nextScene, host);
                                } finally {
                                    popAutoreleasePool(emu, nextPool);
                                }
                                emu.getThreadDispatcher().runThreads(2000, java.util.concurrent.TimeUnit.MILLISECONDS);
                                continue;
                            }
                            if (msRelayUrl != null) {
                                // relay 路径：report 发出后推进线程确保 .iphonems 落盘
                                emu.getThreadDispatcher().runThreads(4000, java.util.concurrent.TimeUnit.MILLISECONDS);
                            }
                            break;
                        }
                    }
                } finally {
                    suppressAutoreleasePopForBgThreads = false;
                }
                return new java.util.ArrayList<>(capturedMsHttpRequests);
            } finally {
                if (pool != 0L) {
                    popAutoreleasePool(emu, pool);
                }
            }
        }));
        int postMedusaChars = -1;
        if (msRelayUrl != null || msSkipSeed) {
            try {
                String probeUrl = "https://api-normal.doubao.com/chat/completion?device_id="
                    + (deviceId != null ? deviceId : "")
                    + "&iid=" + (installId != null ? installId : "")
                    + "&aid=482431";
                Map<String, String> postSigns = generateNativeSecurityHeaders(probeUrl, new byte[]{1, 2, 3});
                if (postSigns != null && postSigns.get("x-medusa") != null) {
                    postMedusaChars = postSigns.get("x-medusa").length();
                }
                log.info("[UNIDBG-TRACE][Engine#{}][MS-POST-SIGN] freshSeed={} postMedusaChars={} gorgon={}",
                    engineId, msSkipSeed, postMedusaChars,
                    postSigns != null ? postSigns.get("x-gorgon") : "null");
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-POST-SIGN] probe failed: {}", engineId, t.getMessage());
            }
        }
        Map<String, Integer> iphonemsFiles = collectAndExportIphonems(exportIphonemsDir);
        String actualExport = (!iphonemsFiles.isEmpty() && exportIphonemsDir != null && !exportIphonemsDir.trim().isEmpty())
            ? new File(exportIphonemsDir.trim()).getAbsolutePath() : null;
        logDiagSummary("ms-capture-inproc");
        return new MsCaptureOutcome(reqs, iphonemsFiles, actualExport, postMedusaChars);
    }

    private MsCaptureOutcome runMsCaptureInSubprocess(
        String deviceId, String installId, String scene, String host,
        String relayUrl, boolean freshSeed, String exportIphonemsDir, String vendorId
    ) {
        long t0 = System.currentTimeMillis();
        java.nio.file.Path outFile = null;
        java.nio.file.Path logFile = null;
        try {
            if (relayUrl != null && !relayUrl.trim().isEmpty() && !isLoopbackHttpUrl(relayUrl)) {
                throw new IllegalArgumentException("relayUrl must be http://127.0.0.1 or http://localhost");
            }
            outFile = java.nio.file.Files.createTempFile("unidbg-ms-cap-out-", ".json");
            logFile = java.nio.file.Files.createTempFile("unidbg-ms-cap-log-", ".log");
            String javaBin = new File(System.getProperty("java.home"), "bin/java").getAbsolutePath();
            String classpath = System.getProperty("java.class.path", "");
            long workerOpTimeoutMs = Math.max(45_000L, props.getOpTimeoutMs());
            long waitTimeoutMs = Math.max(75_000L, workerOpTimeoutMs + 30_000L);

            java.util.List<String> cmd = new java.util.ArrayList<>();
            cmd.add(javaBin);
            // 子进程需要单独加载 IPA；默认给 2g 避免在容器限额下与主进程叠加 OOMKill，
            // 可用 -Dunidbg.ms.workerXmx / UNIDBG_MS_WORKER_XMX 覆盖（支持 "2g" 或 "-Xmx2g"）。
            String workerXmx = System.getProperty("unidbg.ms.workerXmx",
                System.getenv("UNIDBG_MS_WORKER_XMX"));
            if (workerXmx == null || workerXmx.trim().isEmpty()) {
                workerXmx = "2g";
            }
            String xmxTrimmed = workerXmx.trim();
            cmd.add(xmxTrimmed.startsWith("-Xmx") ? xmxTrimmed : ("-Xmx" + xmxTrimmed));
            String seedDir = System.getProperty("unidbg.ms.seedDir");
            if (!freshSeed && deviceId != null && !deviceId.trim().isEmpty()) {
                String deviceSeedDir = msSeedDirByDevice.get(deviceId.trim());
                if (deviceSeedDir != null && !deviceSeedDir.trim().isEmpty()) {
                    seedDir = deviceSeedDir.trim();
                }
            }
            if (!freshSeed && seedDir != null && !seedDir.trim().isEmpty()) {
                cmd.add("-Dunidbg.ms.seedDir=" + seedDir.trim());
            }
            String traceFiles = System.getProperty("unidbg.ms.traceFiles");
            if (traceFiles != null && !traceFiles.trim().isEmpty()) {
                cmd.add("-Dunidbg.ms.traceFiles=" + traceFiles.trim());
            }
            // 诊断开关（dtrait.*）透传给捕获子进程：ObjC/Keychain/File 等 trace 钩子在子进程里同样生效
            for (String propName : System.getProperties().stringPropertyNames()) {
                if (propName.startsWith("dtrait.")) {
                    String v = System.getProperty(propName);
                    if (v != null && !v.trim().isEmpty()) {
                        cmd.add("-D" + propName + "=" + v.trim());
                    }
                }
            }
            if (isSpringBootFatJar(classpath)) {
                cmd.add("-jar");
                cmd.add(classpath);
            } else {
                cmd.add("-cp");
                cmd.add(classpath);
                cmd.add("com.anjia.unidbgserver.UnidbgServerApplication");
            }
            cmd.add("--ms-capture-worker");
            cmd.add("--ipa");
            cmd.add(ipaFile.getAbsolutePath());
            cmd.add("--out");
            cmd.add(outFile.toAbsolutePath().toString());
            cmd.add("--device-id");
            cmd.add(deviceId != null ? deviceId : "");
            cmd.add("--install-id");
            cmd.add(installId != null ? installId : "");
            cmd.add("--scene");
            cmd.add(scene != null ? scene : "");
            cmd.add("--host");
            cmd.add(host != null ? host : "");
            cmd.add("--timeout-ms");
            cmd.add(String.valueOf(workerOpTimeoutMs));
            if (freshSeed) {
                cmd.add("--fresh-seed");
            }
            if (relayUrl != null && !relayUrl.trim().isEmpty()) {
                cmd.add("--relay-url");
                cmd.add(relayUrl.trim());
            }
            if (exportIphonemsDir != null && !exportIphonemsDir.trim().isEmpty()) {
                cmd.add("--export-iphonems-dir");
                cmd.add(exportIphonemsDir.trim());
            }
            if (vendorId != null && !vendorId.trim().isEmpty()) {
                cmd.add("--vendor-id");
                cmd.add(vendorId.trim());
            }
            DeviceTiming capTiming = (deviceId != null && !deviceId.trim().isEmpty())
                ? deviceTimings.get(deviceId.trim()) : null;
            if (capTiming != null) {
                cmd.add("--sys-install-sec");
                cmd.add(String.valueOf(capTiming.sysInstallSec));
                cmd.add("--boot-time-sec");
                cmd.add(String.valueOf(capTiming.bootTimeSec));
                cmd.add("--mcmeta-nsec");
                cmd.add(String.valueOf(capTiming.mcmetaNsec));
                cmd.add("--carrier-nsec");
                cmd.add(String.valueOf(capTiming.carrierNsec));
                cmd.add("--overlay-nsec");
                cmd.add(String.valueOf(capTiming.overlayNsec));
                cmd.add("--boot-usec");
                cmd.add(String.valueOf(capTiming.bootUsec));
            }

            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            pb.redirectOutput(logFile.toFile());
            // 透传 F4 dump / mode=2 补丁环境变量到子进程
            Map<String, String> pbEnv = pb.environment();
            for (String envKey : new String[]{
                "UNIDBG_MS_DUMP_F4",
                "UNIDBG_MS_DUMP_F4_DIR",
                "UNIDBG_MS_FILL_MODE2",
                "UNIDBG_MS_FILL_MODE2_FIELDS",
                "UNIDBG_MS_FILL_814"
            }) {
                String envVal = System.getenv(envKey);
                if (envVal != null && !envVal.trim().isEmpty()) {
                    pbEnv.put(envKey, envVal.trim());
                }
            }
            Process proc = pb.start();
            boolean finished = proc.waitFor(waitTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS);
            if (!finished) {
                proc.destroyForcibly();
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-CAPTURE-WORKER] timed out after {}ms; tail:\n{}",
                    engineId, waitTimeoutMs, readTailSnippet(logFile, 25));
                return new MsCaptureOutcome(java.util.Collections.emptyList(), java.util.Collections.emptyMap(), null, -1);
            }
            int exitCode = proc.exitValue();
            MsCaptureOutcome parsed = readCapturedOutcomeJsonFile(outFile);
            if (parsed.iflistHits > 0) {
                iflistHitCount.addAndGet(parsed.iflistHits);
            }
            long elapsedMs = System.currentTimeMillis() - t0;
            if (exitCode != 0 || parsed.requests.isEmpty()) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-CAPTURE-WORKER] exitCode={} captured={} elapsedMs={}; tail:\n{}",
                    engineId, exitCode, parsed.requests.size(), elapsedMs, readTailSnippet(logFile, 25));
            } else {
                log.info("[UNIDBG-TRACE][Engine#{}][MS-CAPTURE-WORKER] exitCode={} captured={} iphonemsFiles={} postMedusaChars={} elapsedMs={}",
                    engineId, exitCode, parsed.requests.size(), parsed.iphonemsFiles.size(), parsed.postMedusaChars, elapsedMs);
            }
            return parsed;
        } catch (Exception e) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-CAPTURE-WORKER] failed: {}", engineId, e.getMessage());
            return new MsCaptureOutcome(java.util.Collections.emptyList(), java.util.Collections.emptyMap(), null, -1);
        } finally {
            if (outFile != null) {
                try {
                    java.nio.file.Files.deleteIfExists(outFile);
                } catch (IOException ignored) {
                }
            }
            if (logFile != null) {
                try {
                    String keepPath = System.getenv("UNIDBG_MS_WORKER_LOG");
                    if (keepPath != null && !keepPath.trim().isEmpty()) {
                        java.nio.file.Files.copy(logFile, java.nio.file.Paths.get(keepPath.trim()),
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                        log.info("[UNIDBG-TRACE][Engine#{}][MS-CAPTURE-WORKER] kept worker log -> {}",
                            engineId, keepPath.trim());
                    } else {
                        java.nio.file.Files.deleteIfExists(logFile);
                    }
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static boolean isSpringBootFatJar(String classpath) {
        if (classpath == null || classpath.trim().isEmpty() || classpath.contains(File.pathSeparator)) {
            return false;
        }
        File f = new File(classpath.trim());
        if (!f.isFile() || !f.getName().endsWith(".jar")) {
            return false;
        }
        try (java.util.jar.JarFile jf = new java.util.jar.JarFile(f)) {
            java.util.jar.Manifest mf = jf.getManifest();
            if (mf == null) {
                return false;
            }
            String startClass = mf.getMainAttributes().getValue("Start-Class");
            return startClass != null && !startClass.trim().isEmpty();
        } catch (Exception ignored) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    private static MsCaptureOutcome readCapturedOutcomeJsonFile(java.nio.file.Path outFile) {
        if (outFile == null || !java.nio.file.Files.isRegularFile(outFile)) {
            return new MsCaptureOutcome(java.util.Collections.emptyList(), java.util.Collections.emptyMap(), null, -1);
        }
        try {
            byte[] raw = java.nio.file.Files.readAllBytes(outFile);
            if (raw.length == 0) {
                return new MsCaptureOutcome(java.util.Collections.emptyList(), java.util.Collections.emptyMap(), null, -1);
            }
            com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
            Map<String, Object> root = mapper.readValue(
                raw, new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
            if (root == null) {
                return new MsCaptureOutcome(java.util.Collections.emptyList(), java.util.Collections.emptyMap(), null, -1);
            }
            java.util.List<CapturedMsHttpRequest> reqs = new java.util.ArrayList<>();
            Object reqsObj = root.get("requests");
            if (reqsObj instanceof java.util.List) {
                for (Object elem : (java.util.List<?>) reqsObj) {
                    if (!(elem instanceof Map)) {
                        continue;
                    }
                    Map<String, Object> row = (Map<String, Object>) elem;
                    String url = row.get("url") != null ? String.valueOf(row.get("url")) : null;
                    String b64 = row.get("bodyBase64") != null ? String.valueOf(row.get("bodyBase64")) : "";
                    byte[] body = !b64.isEmpty() ? java.util.Base64.getDecoder().decode(b64) : new byte[0];
                    long ts = row.get("capturedAtMs") instanceof Number ? ((Number) row.get("capturedAtMs")).longValue() : 0L;
                    int relayStatus = row.get("relayStatus") instanceof Number ? ((Number) row.get("relayStatus")).intValue() : 0;
                    int relayRespLen = row.get("relayRespLen") instanceof Number ? ((Number) row.get("relayRespLen")).intValue() : 0;
                    reqs.add(new CapturedMsHttpRequest(url, body, ts, relayStatus, relayRespLen));
                }
            }
            Map<String, Integer> iphonemsFiles = new LinkedHashMap<>();
            Object filesObj = root.get("iphonemsFiles");
            if (filesObj instanceof Map) {
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) filesObj).entrySet()) {
                    if (entry.getKey() != null && entry.getValue() instanceof Number) {
                        iphonemsFiles.put(String.valueOf(entry.getKey()), ((Number) entry.getValue()).intValue());
                    }
                }
            }
            String exportedDir = root.get("exportedIphonemsDir") != null ? String.valueOf(root.get("exportedIphonemsDir")) : null;
            int postMedusaChars = root.get("postMedusaChars") instanceof Number ? ((Number) root.get("postMedusaChars")).intValue() : -1;
            int workerIflistHits = root.get("iflistHits") instanceof Number ? ((Number) root.get("iflistHits")).intValue() : 0;
            return new MsCaptureOutcome(reqs, iphonemsFiles, exportedDir, postMedusaChars, workerIflistHits);
        } catch (Exception e) {
            log.warn("[UNIDBG-TRACE][MS-CAPTURE-WORKER] failed to parse output json: {}", e.getMessage());
            return new MsCaptureOutcome(java.util.Collections.emptyList(), java.util.Collections.emptyMap(), null, -1);
        }
    }

    private static String readTailSnippet(java.nio.file.Path logFile, int maxLines) {
        if (logFile == null || !java.nio.file.Files.isRegularFile(logFile)) {
            return "";
        }
        try {
            java.util.List<String> lines = java.nio.file.Files.readAllLines(logFile, StandardCharsets.UTF_8);
            int from = Math.max(0, lines.size() - maxLines);
            return String.join("\n", lines.subList(from, lines.size()));
        } catch (Exception ignored) {
            return "";
        }
    }

    /**
     * 独立子进程入口：由 {@code UnidbgServerApplication.main} 在检测到 {@code --ms-capture-worker} 时调用。
     * 在隔离进程中加载一次 IPA 并执行 MetaSec 上报捕获，结果写入 {@code --out} 指定 JSON 文件后退出。
     */
    public static int runMsCaptureWorkerCli(String[] args) {
        configureWorkerLogging();
        String ipaPath = null;
        String outPath = null;
        String deviceId = "";
        String installId = "";
        String scene = "did-iid-update";
        String host = "";
        String relayUrl = null;
        String exportIphonemsDir = null;
        String vendorId = null;
        boolean freshSeed = false;
        long timeoutMs = 45_000L;
        Long sysInstallSec = null;
        Long bootTimeSec = null;
        Long mcmetaNsec = null;
        Long carrierNsec = null;
        Long overlayNsec = null;
        Long bootUsec = null;
        for (int i = 1; i < args.length; i++) {
            String key = args[i];
            String val = (i + 1 < args.length) ? args[i + 1] : null;
            if ("--ipa".equals(key) && val != null) {
                ipaPath = val;
                i++;
            } else if ("--out".equals(key) && val != null) {
                outPath = val;
                i++;
            } else if ("--device-id".equals(key) && val != null) {
                deviceId = val;
                i++;
            } else if ("--install-id".equals(key) && val != null) {
                installId = val;
                i++;
            } else if ("--scene".equals(key) && val != null) {
                scene = val;
                i++;
            } else if ("--host".equals(key) && val != null) {
                host = val;
                i++;
            } else if ("--relay-url".equals(key) && val != null) {
                relayUrl = val;
                i++;
            } else if ("--export-iphonems-dir".equals(key) && val != null) {
                exportIphonemsDir = val;
                i++;
            } else if ("--vendor-id".equals(key) && val != null) {
                vendorId = val;
                i++;
            } else if ("--fresh-seed".equals(key)) {
                freshSeed = true;
            } else if ("--timeout-ms".equals(key) && val != null) {
                try {
                    timeoutMs = Long.parseLong(val);
                } catch (NumberFormatException ignored) {
                }
                i++;
            } else if ("--sys-install-sec".equals(key) && val != null) {
                sysInstallSec = parseLongOrNull(val);
                i++;
            } else if ("--boot-time-sec".equals(key) && val != null) {
                bootTimeSec = parseLongOrNull(val);
                i++;
            } else if ("--mcmeta-nsec".equals(key) && val != null) {
                mcmetaNsec = parseLongOrNull(val);
                i++;
            } else if ("--carrier-nsec".equals(key) && val != null) {
                carrierNsec = parseLongOrNull(val);
                i++;
            } else if ("--overlay-nsec".equals(key) && val != null) {
                overlayNsec = parseLongOrNull(val);
                i++;
            } else if ("--boot-usec".equals(key) && val != null) {
                bootUsec = parseLongOrNull(val);
                i++;
            }
        }
        if (ipaPath == null || ipaPath.trim().isEmpty() || outPath == null || outPath.trim().isEmpty()) {
            System.err.println("[MS-CAPTURE-WORKER] missing required --ipa or --out argument");
            return 2;
        }
        UnidbgProperties workerProps = new UnidbgProperties();
        workerProps.setIpaPath(ipaPath);
        workerProps.setPreload(false);
        workerProps.setAsync(false);
        workerProps.setOpTimeoutMs(Math.max(45_000L, timeoutMs));
        if (deviceId != null && !deviceId.trim().isEmpty()) {
            System.setProperty("dtrait.deviceId", deviceId.trim());
        }
        if (vendorId != null && !vendorId.trim().isEmpty()) {
            System.setProperty("dtrait.idfv", vendorId.trim().toUpperCase());
        }
        try (GraceIpaEngine worker = GraceIpaEngine.forMsCapture(workerProps, freshSeed, relayUrl)) {
            if (sysInstallSec != null || bootTimeSec != null || mcmetaNsec != null
                || carrierNsec != null || overlayNsec != null || bootUsec != null) {
                worker.registerDeviceTiming(deviceId, null, sysInstallSec, bootTimeSec,
                    mcmetaNsec, carrierNsec, overlayNsec, bootUsec);
            }
            worker.activateDeviceTiming(deviceId);
            if (vendorId != null && !vendorId.trim().isEmpty()) {
                worker.setActiveVendorId(vendorId);
            }
            MsCaptureOutcome outcome = worker.triggerMsReportAndCaptureWithOptions(
                deviceId, installId, scene, host, relayUrl, freshSeed, exportIphonemsDir, vendorId);
            worker.logDiagSummary("ms-capture-worker");
            java.util.List<Map<String, Object>> rows = new java.util.ArrayList<>();
            for (CapturedMsHttpRequest req : outcome.requests) {
                if (req == null) {
                    continue;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("url", req.url);
                row.put("bodyBase64", req.body != null
                    ? java.util.Base64.getEncoder().encodeToString(req.body) : "");
                row.put("capturedAtMs", req.capturedAtMs);
                row.put("relayStatus", req.relayStatus);
                row.put("relayRespLen", req.relayRespLen);
                rows.add(row);
            }
            Map<String, Object> root = new LinkedHashMap<>();
            root.put("requests", rows);
            root.put("iphonemsFiles", outcome.iphonemsFiles);
            root.put("exportedIphonemsDir", outcome.exportedIphonemsDir);
            root.put("postMedusaChars", outcome.postMedusaChars);
            root.put("iflistHits", worker.getIflistHitCount());
            com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
            byte[] jsonBytes = mapper.writeValueAsBytes(root);
            java.nio.file.Files.write(java.nio.file.Paths.get(outPath), jsonBytes);
            return 0;
        } catch (Throwable t) {
            t.printStackTrace(System.err);
            return 1;
        }
    }

    private static Long parseLongOrNull(String val) {
        try {
            return Long.valueOf(val.trim());
        } catch (Exception ignored) {
            return null;
        }
    }

    private static void configureWorkerLogging() {
        // 独立子进程不走 Spring Boot，不会加载 logback-spring.xml；
        // 显式收敛 Logback 日志级别，避免 com.github.unidbg 回落到 DEBUG 狂打系统调用日志导致加载超时。
        try {
            org.slf4j.ILoggerFactory factory = org.slf4j.LoggerFactory.getILoggerFactory();
            if (factory instanceof ch.qos.logback.classic.LoggerContext) {
                ch.qos.logback.classic.LoggerContext ctx = (ch.qos.logback.classic.LoggerContext) factory;
                ctx.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME).setLevel(ch.qos.logback.classic.Level.INFO);
                ctx.getLogger("com.github.unidbg").setLevel(ch.qos.logback.classic.Level.WARN);
                ctx.getLogger("net.fornwall").setLevel(ch.qos.logback.classic.Level.ERROR);
                ctx.getLogger("com.anjia.unidbgserver").setLevel(ch.qos.logback.classic.Level.INFO);
            }
        } catch (Throwable ignored) {
        }
    }

    private ObjcObject buildNsDictionaryFromJson(ObjC objc, String jsonOrEmpty) {
        ObjcClass dictCls = lookupCachedClass(objc, "NSMutableDictionary");
        if (dictCls == null) {
            return null;
        }
        ObjcObject dict = dictCls.callObjc("dictionary");
        if (dict == null || jsonOrEmpty == null || jsonOrEmpty.trim().isEmpty()) {
            return dict;
        }
        String trimmed = jsonOrEmpty.trim();
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            try {
                com.alibaba.fastjson.JSONObject parsed = com.alibaba.fastjson.JSON.parseObject(trimmed);
                if (parsed != null) {
                    for (Map.Entry<String, Object> entry : parsed.entrySet()) {
                        if (entry.getKey() != null && entry.getValue() != null) {
                            dict.call("setObject:forKey:",
                                objc.newString(String.valueOf(entry.getValue())),
                                objc.newString(entry.getKey()));
                        }
                    }
                }
            } catch (Exception e) {
                log.debug("[UNIDBG-TRACE][Engine#{}] buildNsDictionaryFromJson ignored non-JSON input: {}",
                    engineId, e.getMessage());
            }
        }
        return dict;
    }

    /**
     * Native {@code +[BDInstallDtraitBizUtil encryptDtraitWithType:timtout:path:outError:]} call
     * to generate the BDInstallDtrait binding payload (type=0/1 only).
     *
     * 拆链后的契约（2026-12-13）：23 是 Badger scene、不是 BDInstallDtrait type。
     *   - 本方法只走 BDInstallDtrait 链：type 仅 0/1（sysprop {@code dtrait.type}，默认 0=bind-dtrait），
     *     timtout=超时 ms，path="/passport/dtrait/sinr/"（原生内部按 type 决定用途，非 sinr 信封保证）。
     *   - Badger(scene=23) 链须 BadgerHandler collect 回调产出 reportData，未就绪拒绝合成
     *     （入口已对 sysprop type=23 前置拦截返回 nil，不走 encryptDtraitWithType(23)）。
     *   - config 由 register 响应构造（snake_case → {@code BDInstallDtraitConfig.configWithJsonObj:}），
     *     键：dtrait_version / bind_dtrait / dtrait_pk1 / dtrait_pk2 / dtrait_pk1_version / dtrait_pk2_version。
     *   - 若 encryptDtraitWithType 内部依赖 {@code BDInstallGFManager} 单例状态，需先
     *     {@code +[BDInstallGFManager sharedInstance] saveDtraitConfig:}（二段式退回）。
     *   - 返回值按运行时类分发：NSData 读字节、BDInstallDtraitRequestParam 读字段（见调用点），
     *     不得在上层无条件当作 sinr badger_payload_data。
     *
     * 待实测前置（文档 6.3）：bind_dtrait 类型（当前按 NSString "1"/"0"）、SecRandomCopyBytes stub、
     * config 注入路径。当前实现先走「config 构造 + saveDtraitConfig 注入 + encryptDtraitWithType」完整序列，
     * 每步打日志以便实测定位。
     *
     * @param didDtrait    设备注册下发的 device_id（日志用；encryptDtraitWithType 内部可能经 GFManager 取 did）
     */
    /**
     * 注入 stats_collect 下发的加密采集配置（GF）。该配置决定 dtrait 采集字段（d_c0/d_o0/...）；
     * 未注入时 {@code -[BDInstallGFManager dtraitCollectConfigEmpty]} 为 1，原生 dtrait 生成会以
     * "GenerateDtrait fail, config empty" 失败。参数是 stats_collect 响应 data 字段的原始 base64 串。
     */
    public void setGfCollectConfig(String encryptedConfig) {
        String next = encryptedConfig != null && !encryptedConfig.isEmpty() ? encryptedConfig : null;
        if (next == null ? gfCollectConfigCipher == null : next.equals(gfCollectConfigCipher)) {
            return;
        }
        gfCollectConfigCipher = next;
        gfCollectConfigVersion = null;
        if (next == null) {
            gfCollectConfigInstalledCipher = null;
            gfDelayCollectTriggeredCipher = null;
        }
    }

    /** 登记 Badger 链(scene=23)已产出真实 reportData；探针/真机桥接拿到回调数据后调用。置位全局诊断标志与设备集合（deviceId 非空时）。 */
    public void markBadgerReportDataReady() {
        badgerReportDataReady = true;
    }
    public void markBadgerReportDataReady(String deviceId) {
        badgerReportDataReady = true;
        if (deviceId != null && !deviceId.trim().isEmpty()) {
            badgerReadyDevices.add(deviceId.trim());
        }
    }

    public boolean isBadgerReportDataReady() {
        return badgerReportDataReady;
    }

    /** 按设备判定 Badger 就绪：该设备已登记有效 payload 或显式置位过。deviceId 为空回退全局标志（旧调用兼容）。 */
    public boolean isBadgerReportDataReady(String deviceId) {
        if (deviceId == null || deviceId.trim().isEmpty()) {
            return badgerReportDataReady;
        }
        String key = deviceId.trim();
        return badgerReadyDevices.contains(key) || badgerPayloadByDevice.containsKey(key);
    }

    /** GF 采集配置是否已注入（dtrait type=23 前置条件之一）。 */
    public boolean hasGfCollectConfig() {
        return gfCollectConfigCipher != null && !gfCollectConfigCipher.isEmpty();
    }

    /** 最近一次成功安装的 BDInstallGFConfig.version（未安装时返回 null）。 */
    public Long getGfCollectConfigVersion() {
        return gfCollectConfigVersion;
    }

    /** Badger 原生 collect 的一次结果（未校验通过时 payload 为 null，decodedLen/head8 供诊断）。
     *  signal 为原生回调 arg1（status/signal）读回的真实值；回调未传或读不到时为 0，禁止合成。 */
    public static final class BadgerCollectResult {
        public final String payloadB64;
        public final int decodedLen;
        public final String head8Hex;
        public final boolean valid;
        public final String error;
        /** 原生回调 arg1 真实值（long），未捕获时 0；调用方不以时间戳替代。 */
        public final long signal;

        public BadgerCollectResult(String payloadB64, int decodedLen, String head8Hex, boolean valid, String error) {
            this(payloadB64, decodedLen, head8Hex, valid, error, 0L);
        }

        public BadgerCollectResult(String payloadB64, int decodedLen, String head8Hex, boolean valid, String error, long signal) {
            this.payloadB64 = payloadB64;
            this.decodedLen = decodedLen;
            this.head8Hex = head8Hex;
            this.valid = valid;
            this.error = error;
            this.signal = signal;
        }
    }

    /** 校验 Badger reportData 是否为真机形态信封：base64 解码后长度达标（含 RSA 块）。
     *  启发式分档：降级 nil-cert 产物仅 ~475–517B，真机 ~1205B，以 1000B 为下界；
     *  1000–1204B 的截断尾巴会被放行，属已知取舍。解码统一 trim + MIME 解码器（含换行的合法串不误杀）。 */
    public static boolean isValidBadgerPayload(String payloadB64) {
        if (payloadB64 == null || payloadB64.isEmpty()) {
            return false;
        }
        try {
            byte[] dec = java.util.Base64.getMimeDecoder().decode(payloadB64.trim());
            return dec.length >= 1000;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** 按设备取已校验通过的 Badger payload；未登记返回 null。 */
    public String getBadgerPayload(String deviceId) {
        return deviceId == null ? null : badgerPayloadByDevice.get(deviceId.trim());
    }

    /** 按设备取生成时登记的真实回调 signal；未登记返回 null。 */
    public Long getBadgerPayloadSignal(String deviceId) {
        return deviceId == null ? null : badgerSignalByDevice.get(deviceId.trim());
    }

    /** 按设备现场计算已登记 payload 的解码长度（避免全局单值多设备错位）；未登记或解码失败返回 0。 */
    public int getBadgerPayloadDecodedLen(String deviceId) {
        String p = getBadgerPayload(deviceId);
        if (p == null) {
            return 0;
        }
        try {
            return java.util.Base64.getMimeDecoder().decode(p.trim()).length;
        } catch (IllegalArgumentException e) {
            return 0;
        }
    }

    /** @deprecated 全局单值（最近一次成功长度），多设备场景勿用；请用 getBadgerPayloadDecodedLen(deviceId)。 */
    @Deprecated
    public int getBadgerPayloadDecodedLen() {
        return badgerPayloadDecodedLen;
    }

    /**
     * Badger 链(scene=23)：在 emulator 线程原生调用
     * {@code +[BadgerHandler collect:completion:]}（上下文按真机 scene-23 语义构造：
     * collectMode=5、needAsync=0、频控间隔 0、challengeOriginKey=deviceId），
     * 自建全局 block stub 捕获回调 x2(reportData NSString) 后读回。
     * 前置与 BDInstall 链一致：注入 dtrait_pk1/pk2 配置 + GF 采集配置 + SecKey 句柄备料。
     * 仅当解码长度达标（真机形态）才登记 payload 并置位 badgerReportDataReady；
     * 降级残缺产物只回诊断长度，不置位有效标志（调用方应回 501）。
     */
    public BadgerCollectResult generateBadgerPayload(String deviceId, String dtraitPk1, String dtraitPk2,
                                                     String pk1Version, String pk2Version,
                                                     int dtraitVersion, boolean bindDtrait, long timeoutMs) {
        return generateBadgerPayload(deviceId, dtraitPk1, dtraitPk2, pk1Version, pk2Version,
            dtraitVersion, bindDtrait, timeoutMs, null, null, null);
    }

    public BadgerCollectResult generateBadgerPayload(String deviceId, String dtraitPk1, String dtraitPk2,
                                                     String pk1Version, String pk2Version,
                                                     int dtraitVersion, boolean bindDtrait, long timeoutMs,
                                                     String secTs, Long secTsV2) {
        return generateBadgerPayload(deviceId, dtraitPk1, dtraitPk2, pk1Version, pk2Version,
            dtraitVersion, bindDtrait, timeoutMs, secTs, secTsV2, null);
    }

    public BadgerCollectResult generateBadgerPayload(String deviceId, String dtraitPk1, String dtraitPk2,
                                                     String pk1Version, String pk2Version,
                                                     int dtraitVersion, boolean bindDtrait, long timeoutMs,
                                                     String secTs, Long secTsV2, String gfConfigOverride) {
        if (!isIpaAvailable()) {
            return new BadgerCollectResult(null, 0, "", false, "IPA unavailable");
        }
        final long safeTimeout = timeoutMs > 0 ? timeoutMs : 15000L;
        try {
            return executeOnEmulatorThread("BadgerHandler.collect", () -> runWithDeviceContextOnEmulatorThread(
                deviceId, null, gfConfigOverride, () -> {
                Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
                if (emu == null) {
                    return new BadgerCollectResult(null, 0, "", false, "emulator not loaded");
                }
                long pool = pushAutoreleasePool(emu);
                com.github.unidbg.memory.MemoryBlock scratchBlock = null;
                com.github.unidbg.memory.MemoryBlock descBlock = null;
                com.github.unidbg.memory.MemoryBlock blkBlock = null;
                try {
                    ObjC objc = ObjC.getInstance(emu);
                    // --- cert 前置：dtrait config 注入 + GF 配置安装 + SecKey 句柄（与 generateBdInstallDtraitPayload 同序） ---
                    prepareBadgerCertConfig(emu, objc, deviceId, dtraitPk1, dtraitPk2, pk1Version, pk2Version,
                        dtraitVersion, bindDtrait);
                    installGfCollectConfigIfPresent(objc);
                    pumpDueDispatchAfterBlocks(emu);

                    ObjcClass globalBlockCls = objc.lookUpClass("_NSConcreteGlobalBlock");
                    if (globalBlockCls == null) {
                        globalBlockCls = objc.lookUpClass("__NSGlobalBlock__");
                    }
                    if (globalBlockCls == null) {
                        globalBlockCls = objc.lookUpClass("__NSGlobalBlock");
                    }
                    if (globalBlockCls == null) {
                        return new BadgerCollectResult(null, 0, "", false, "global block class not found");
                    }
                    scratchBlock = emu.getMemory().malloc(32, true);
                    UnidbgPointer scratch = scratchBlock.getPointer();
                    scratch.setLong(0, 0L);
                    scratch.setLong(8, 0L);
                    scratch.setInt(16, 0);
                    scratch.setInt(20, 0);
                    scratch.setInt(24, 0);
                    Module libobjcMod = emu.getMemory().findModule("libobjc.A.dylib");
                    Symbol retainSym = libobjcMod != null ? libobjcMod.findSymbolByName("_objc_retain", true) : null;
                    if (retainSym == null) {
                        return new BadgerCollectResult(null, 0, "", false, "libobjc _objc_retain unavailable");
                    }
                    long objcRetainPeer = retainSym.getAddress();
                    // SvcMemory.allocate 无 free：同 emu 复用一份 112B 代码块（每 emu 至多一块），
                    // 仅改写 0x60(scratch)/0x68(retain) 两槽，避免每次 collect 泄漏。
                    UnidbgPointer code;
                    if (badgerCompletionStubEmulator == emu && badgerCompletionStubCode != null) {
                        code = badgerCompletionStubCode;
                    } else {
                        code = emu.getSvcMemory().allocate(112, "badger_completion_stub");
                        int[] stubInsns = {
                            0xa9be7bfd, 0xa90153f3, 0x580002c9, 0xf9000121, 0xf9000522,
                            0x5280002a, 0xb900112a, 0xb900152a, 0xb40000c2, 0xaa0203e0,
                            0x58000210, 0xd63f0200, 0x58000189, 0x5280004a, 0xb900192a,
                            0xd2800000, 0xa94153f3, 0xa8c27bfd, 0xd65f03c0, 0xd503201f
                        };
                        for (int i = 0; i < stubInsns.length; i++) {
                            code.setInt(i * 4L, stubInsns[i]);
                        }
                        badgerCompletionStubCode = code;
                        badgerCompletionStubEmulator = emu;
                    }
                    code.setLong(0x60, scratch.peer);
                    code.setLong(0x68, objcRetainPeer);
                    descBlock = emu.getMemory().malloc(16, true);
                    UnidbgPointer desc = descBlock.getPointer();
                    desc.setLong(0, 0L);
                    desc.setLong(8, 48L);
                    blkBlock = emu.getMemory().malloc(48, true);
                    UnidbgPointer blk = blkBlock.getPointer();
                    blk.setLong(0, UnidbgPointer.nativeValue(globalBlockCls.getPointer()));
                    blk.setInt(8, 0x10000000);
                    blk.setInt(12, 0);
                    blk.setLong(16, code.peer);
                    blk.setLong(24, desc.peer);
                    ObjcObject blockObj = ObjcObject.create(emu, blk);

                    ObjcClass ctxCls = lookupCachedClass(objc, BADGER_CONTEXT_CLASS);
                    if (ctxCls == null) {
                        return new BadgerCollectResult(null, 0, "", false, "context class not found: " + BADGER_CONTEXT_CLASS);
                    }
                    ObjcObject ctx = ctxCls.callObjc("alloc");
                    if (ctx != null) {
                        ctx = ctx.callObjc("init");
                    }
                    if (ctx == null) {
                        return new BadgerCollectResult(null, 0, "", false, "context init returned nil");
                    }
                    ObjcClass handlerCls = lookupCachedClass(objc, BADGER_HANDLER_CLASS);
                    if (handlerCls == null) {
                        return new BadgerCollectResult(null, 0, "", false, "handler class not found: " + BADGER_HANDLER_CLASS);
                    }
                    GraceBinaryProfile prof = activeBinaryProfile();
                    long slide = graceSlide();
                    if (!badgerBootstrapped) {
                        objc.msgSend(emu, handlerCls, objc.registerName("p_b_init"));
                        String fConfig = System.getProperty("dtrait.fConfig", DEFAULT_BADGER_F_CONFIG);
                        if (fConfig != null && !fConfig.isEmpty()) {
                            com.github.unidbg.memory.MemoryBlock fcBlk = emu.getMemory().malloc(fConfig.length() + 16, true);
                            try {
                                fcBlk.getPointer().setString(0, fConfig);
                                emu.eFunc(prof.badgerSetFConfigAddr + slide, fcBlk.getPointer().peer);
                            } finally {
                                try { fcBlk.free(); } catch (Throwable ignored) {}
                            }
                        }
                        objc.msgSend(emu, handlerCls, objc.registerName("heB1Baq2esRZogpPcQ37V7xkc"));
                        badgerBootstrapped = true;
                        log.info("[BADGER][Engine#{}] bootstrapped +p_b_init -> f_config(0x{}) -> +heB1Baq2esRZogpPcQ37V7xkc",
                            engineId, Long.toHexString(prof.badgerSetFConfigAddr + slide));
                    }
                    ctx.callObjc("setBadgerScene:", 23L);
                    ctx.callObjc("setCollectMode:", 3L);
                    ctx.callObjc("setNeedAsync:", 0L);
                    ctx.callObjc("setIsCheckAppActivity:", 0L);
                    ctx.callObjc("setTriggerStage:", objc.newString("periodic_first"));
                    ctx.callObjc("setCollectStage:", objc.newString("collect_pre"));
                    ctx.callObjc("setSingleScenefrequencyControlInterval:", 0L);
                    ctx.callObjc("setFrequencyControlInterval:", 0L);
                    ctx.callObjc("setPath:", objc.newString("/passport/dtrait/sinr/"));
                    ctx.callObjc("setTimeout:", safeTimeout);
                    ctx.callObjc("setLogId:", objc.newString("unidbg-badger"));
                    if (deviceId != null && !deviceId.isEmpty()) {
                        ctx.callObjc("setDeviceId:", objc.newString(deviceId));
                        ctx.callObjc("setChallengeOriginKey:", objc.newString(deviceId));
                        // Sync device_id into Badger C++ global state (base+0x80)
                        // so HKDF-SHA256 info = device_id + hw_machine + u32_le(sid) matches server-side decryption.
                        com.github.unidbg.memory.MemoryBlock didBlk = emu.getMemory().malloc(deviceId.length() + 16, true);
                        try {
                            didBlk.getPointer().setString(0, deviceId);
                            emu.eFunc(prof.badgerSetDeviceIdAddr + slide, didBlk.getPointer().peer, 1L);
                        } finally {
                            try { didBlk.free(); } catch (Throwable ignored) {}
                        }
                        if (resolvedBadgerSecTsSlot == 0L && deviceId.length() >= 8) {
                            discoverBadgerSecTsSlotsInBss(emu, deviceId);
                        }
                    } else {
                        emu.eFunc(prof.badgerSetDeviceIdAddr + slide, 0L, 1L);
                    }
                    // Sync s_ts (base+0x100, char[64]) & s_ts_v2 callback (base+0xf8, int64_t(*)(void))
                    // from upstream bd-ticket-guard-sec-ts / bd-ticket-guard-ts response headers;
                    // always zero-fill when omitted so stale values never leak across reused emulator requests.
                    long stsV2Addr = resolvedBadgerSecTsV2Slot != 0L ? (resolvedBadgerSecTsV2Slot + slide) : 0L;
                    long stsAddr = resolvedBadgerSecTsSlot != 0L ? (resolvedBadgerSecTsSlot + slide) : 0L;
                    UnidbgPointer stsV2FnSlot = stsV2Addr != 0L ? UnidbgPointer.pointer(emu, stsV2Addr) : null;
                    UnidbgPointer stsPtr = stsAddr != 0L ? UnidbgPointer.pointer(emu, stsAddr) : null;
                    if (stsV2FnSlot != null && stsPtr != null) {
                        byte[] zero64 = new byte[64];
                        if (secTs != null && !secTs.isEmpty()) {
                            byte[] utf8 = secTs.getBytes(StandardCharsets.UTF_8);
                            int copyLen = Math.min(utf8.length, 63);
                            System.arraycopy(utf8, 0, zero64, 0, copyLen);
                        }
                        stsPtr.write(0, zero64, 0, 64);
                        if (secTsV2 != null && secTsV2.longValue() > 0L) {
                            if (badgerSecTsV2ProviderPtr == null || badgerSecTsV2ProviderEmulator != emu) {
                                badgerSecTsV2ProviderPtr = emu.getSvcMemory().registerSvc(new Arm64Svc("badger_sec_ts_v2") {
                                    @Override
                                    public long handle(Emulator<?> e) {
                                        return activeBadgerSecTsV2;
                                    }
                                });
                                badgerSecTsV2ProviderEmulator = emu;
                            }
                            activeBadgerSecTsV2 = secTsV2.longValue();
                            stsV2FnSlot.setLong(0, badgerSecTsV2ProviderPtr.peer);
                        } else {
                            activeBadgerSecTsV2 = 0L;
                            stsV2FnSlot.setLong(0, 0L);
                        }
                    }
                    long startedAt = System.nanoTime();
                    try {
                        objc.msgSend(emu, handlerCls, objc.registerName(BADGER_COLLECT_SELECTOR), ctx, blockObj);
                    } catch (Throwable t) {
                        return new BadgerCollectResult(null, 0, "", false, "collect threw: " + t.getMessage());
                    }
                    long elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt);
                    // 回调签名 (signal?, NSString*)：stub 将 arg1 写入 scratch+0、arg2 写入 scratch+8、called 写入 scratch+16。
                    // signal 取 arg1 真实值读回；回调未传 arg1 时 stub 槽位为 0（初始化清零），如实回 0。
                    long callbackSignal = scratch.getLong(0);
                    long arg2 = scratch.getLong(8);
                    int called = scratch.getInt(16);
                    if (called == 0 || arg2 == 0L) {
                        return new BadgerCollectResult(null, 0, "", false,
                            "callback not reached (elapsedMs=" + elapsedMs + ")", callbackSignal);
                    }
                    String rawStr;
                    try {
                        rawStr = ObjcObject.create(emu, UnidbgPointer.pointer(emu, arg2)).toNSString().getString();
                    } catch (Throwable t) {
                        return new BadgerCollectResult(null, 0, "", false, "callback data read failed: " + t.getMessage(), callbackSignal);
                    }
                    if (rawStr == null || rawStr.trim().isEmpty()) {
                        return new BadgerCollectResult(null, 0, "", false, "callback data empty (elapsedMs=" + elapsedMs + ")", callbackSignal);
                    }
                    String payloadB64 = rawStr.trim();
                    int decodedLen = 0;
                    String head8 = "";
                    try {
                        byte[] dec = java.util.Base64.getMimeDecoder().decode(payloadB64);
                        decodedLen = dec.length;
                        StringBuilder hex = new StringBuilder();
                        for (int i = 0; i < Math.min(8, dec.length); i++) {
                            hex.append(String.format("%02x", dec[i] & 0xFF));
                        }
                        head8 = hex.toString();
                    } catch (IllegalArgumentException ignored) {
                        // 非 base64 原文按无效处理，decodedLen 保持 0
                    }
                    boolean valid = isValidBadgerPayload(payloadB64);
                    log.info("[BADGER][Engine#{}] collect callback len={} decodedLen={} head8={} valid={} signal={} elapsedMs={}",
                        engineId, payloadB64.length(), decodedLen, head8, valid, callbackSignal, elapsedMs);
                    if (!valid) {
                        return new BadgerCollectResult(null, decodedLen, head8, false,
                            "degraded payload: decodedLen=" + decodedLen + " expected~" + BADGER_REAL_PAYLOAD_BYTES,
                            callbackSignal);
                    }
                    if (deviceId != null && !deviceId.trim().isEmpty()) {
                        String trimmedDid = deviceId.trim();
                        badgerPayloadByDevice.put(trimmedDid, payloadB64);
                        badgerReadyDevices.add(trimmedDid);
                        badgerSignalByDevice.put(trimmedDid, callbackSignal);
                    }
                    badgerPayloadDecodedLen = decodedLen;
                    badgerPayloadHead8Hex = head8;
                    markBadgerReportDataReady(deviceId);
                    return new BadgerCollectResult(payloadB64, decodedLen, head8, true, null, callbackSignal);
                } catch (Throwable t) {
                    logEmulatorFailureContext("BadgerHandler.collect", -1L, 0L, t);
                    return new BadgerCollectResult(null, 0, "", false, "collect failed: " + t.getMessage());
                } finally {
                    if (scratchBlock != null) {
                        try { scratchBlock.free(); } catch (Throwable ignored) { }
                    }
                    if (descBlock != null) {
                        try { descBlock.free(); } catch (Throwable ignored) { }
                    }
                    if (blkBlock != null) {
                        try { blkBlock.free(); } catch (Throwable ignored) { }
                    }
                    popAutoreleasePool(emu, pool);
                }
            }));
        } catch (Throwable t) {
            return new BadgerCollectResult(null, 0, "", false, "collect failed: " + t.getMessage());
        }
    }

    /** 按 SecKeyCreateWithData 传入的 NSData* 地址区分 pk1/pk2，返回各自独立句柄并写入句柄->DER 映射。 */
    static long resolveSecurityKeyHandle(Map<Long, byte[]> derByDataPtr, Map<Long, byte[]> derByHandle,
                                         long dataPtr, long primaryHandle, long secondaryHandle, byte[] primaryDer) {
        byte[] matched = (derByDataPtr != null && dataPtr != 0L) ? derByDataPtr.get(dataPtr) : null;
        if (matched != null && secondaryHandle != 0L && primaryDer != null
            && !java.util.Arrays.equals(matched, primaryDer)) {
            if (derByHandle != null) {
                derByHandle.put(secondaryHandle, matched);
            }
            return secondaryHandle;
        }
        if (matched != null && primaryHandle != 0L && derByHandle != null) {
            derByHandle.put(primaryHandle, matched);
        }
        return primaryHandle;
    }

    /** 按 SecKeyEncrypt 传入的 key 句柄查找对应公钥 DER，未命中时回退主公钥。 */
    static byte[] resolveSecurityPublicKeyDer(Map<Long, byte[]> derByHandle, long keyHandle, byte[] fallbackDer) {
        if (derByHandle != null && keyHandle != 0L) {
            byte[] found = derByHandle.get(keyHandle);
            if (found != null && found.length > 0) {
                return found;
            }
        }
        return fallbackDer;
    }

    /** 为 pk1/pk2 准备独立 retained CFData 句柄，并把 NSData* 地址绑定到对应 RSA 公钥 DER（零重入）。 */
    private void prepareSecurityKeyHandles(Emulator<DarwinFileIO> emu, ObjC objc,
                                           String dtraitPk1, String dtraitPk2,
                                           ObjcObject key1Obj, ObjcObject key2Obj,
                                           String tag) {
        byte[] pk1Der = decodePublicKeyDer(dtraitPk1);
        byte[] pk2Der = decodePublicKeyDer(dtraitPk2);
        byte[] primaryDer = pk1Der != null ? pk1Der : pk2Der;
        if (primaryDer != null) {
            securityPublicKeyDer = primaryDer;
        } else {
            log.warn("[{}][Engine#{}] pubkey der both null; keep existing securityPublicKeyDer len={}",
                tag, engineId, securityPublicKeyDer != null ? securityPublicKeyDer.length : -1);
        }
        if (key1Obj != null && pk1Der != null) {
            long p1 = UnidbgPointer.nativeValue(key1Obj.getPointer());
            if (p1 != 0L) {
                securityPublicKeyDerByDataPtr.put(p1, pk1Der);
            }
        }
        if (key2Obj != null && pk2Der != null) {
            long p2 = UnidbgPointer.nativeValue(key2Obj.getPointer());
            if (p2 != 0L) {
                securityPublicKeyDerByDataPtr.put(p2, pk2Der);
            }
        }
        try {
            Symbol cfRetain = emu.getMemory().findModule("CoreFoundation").findSymbolByName("_CFRetain", false);
            if (securityKeyHandlePeer == 0L) {
                com.github.unidbg.ios.objc.NSData handleData = objc.newData(new byte[]{1, 2, 3, 4});
                securityKeyHandlePeer = handleData != null
                    ? UnidbgPointer.nativeValue(handleData.getPointer()) : 0L;
                if (cfRetain != null && securityKeyHandlePeer != 0L) {
                    for (int i = 0; i < 3; i++) {
                        cfRetain.call(emu, securityKeyHandlePeer);
                    }
                }
            }
            if (securityKeyHandlePeer2 == 0L) {
                com.github.unidbg.ios.objc.NSData handleData2 = objc.newData(new byte[]{5, 6, 7, 8});
                securityKeyHandlePeer2 = handleData2 != null
                    ? UnidbgPointer.nativeValue(handleData2.getPointer()) : 0L;
                if (cfRetain != null && securityKeyHandlePeer2 != 0L) {
                    for (int i = 0; i < 3; i++) {
                        cfRetain.call(emu, securityKeyHandlePeer2);
                    }
                }
            }
        } catch (Throwable t) {
            log.warn("[{}][Engine#{}] key handle prepare failed: {}", tag, engineId, t.getMessage());
        }
        if (securityKeyHandlePeer != 0L && primaryDer != null) {
            securityPublicKeyDerByHandle.put(securityKeyHandlePeer, primaryDer);
        }
        if (securityKeyHandlePeer2 != 0L && pk2Der != null) {
            securityPublicKeyDerByHandle.put(securityKeyHandlePeer2, pk2Der);
        }
    }

    /** Badger cert 前置（emulator 线程内）：构造 BDInstallDtraitConfig 并注入 GFManager 单例，
     *  备好 SecKey 句柄，与 generateBdInstallDtraitPayload 的前置同序；pk 缺失时跳过 config 注入。 */
    private void prepareBadgerCertConfig(Emulator<DarwinFileIO> emu, ObjC objc, String deviceId,
                                         String dtraitPk1, String dtraitPk2, String pk1Version, String pk2Version,
                                         int dtraitVersion, boolean bindDtrait) {
        ObjcObject k1 = null;
        ObjcObject k2 = null;
        ObjcClass cfgCls = lookupCachedClass(objc, "BDInstallDtraitConfig");
        if (cfgCls != null && dtraitPk1 != null && !dtraitPk1.isEmpty()
                && dtraitPk2 != null && !dtraitPk2.isEmpty()) {
            ObjcObject alloc = cfgCls.callObjc("alloc");
            ObjcObject config = alloc != null ? alloc.callObjc("init") : null;
            if (config != null) {
                config.call("setNeedBindDtrait:", bindDtrait ? 1L : 0L);
                ObjcClass numCls = lookupCachedClass(objc, "NSNumber");
                if (numCls != null) {
                    ObjcObject v = numCls.callObjc("numberWithInt:", (long) dtraitVersion);
                    if (v != null) {
                        config.call("setDtraitVersion:", v);
                    }
                }
                String effPk1Ver = (pk1Version != null && !pk1Version.isEmpty()) ? pk1Version : "a0";
                String effPk2Ver = (pk2Version != null && !pk2Version.isEmpty()) ? pk2Version : "b0";
                config.call("setDtraitPublicKey1Version:", objc.newString(effPk1Ver));
                config.call("setDtraitPublicKey2Version:", objc.newString(effPk2Ver));
                k1 = cfgCls.callObjc("publicKeyWithBase64String:", objc.newString(dtraitPk1));
                if (k1 != null) {
                    config.call("setDtraitPublicKey1:", k1);
                }
                k2 = cfgCls.callObjc("publicKeyWithBase64String:", objc.newString(dtraitPk2));
                if (k2 != null) {
                    config.call("setDtraitPublicKey2:", k2);
                }
                ObjcClass gfCls = lookupCachedClass(objc, "BDInstallGFManager");
                if (gfCls != null) {
                    ObjcObject gf = gfCls.callObjc("sharedInstance");
                    if (gf != null) {
                        resetDtraitStateForDevice(emu, objc, gfCls, gf, deviceId,
                            "badger-device-change:" + deviceId);
                        if (objc.respondsToSelector(gfCls, "setLocalDtraitConfig:")) {
                            gf.call("setLocalDtraitConfig:", config);
                        } else if (objc.respondsToSelector(gfCls, "setDtraitConfig:")) {
                            gf.call("setDtraitConfig:", config);
                        } else {
                            gf.call("saveDtraitConfig:", config);
                        }
                        log.info("[BADGER][Engine#{}] dtrait config injected did={} collectEmpty={}",
                            engineId, deviceId,
                            objc.respondsToSelector(gfCls, "dtraitCollectConfigEmpty")
                                ? gf.callObjcLong("dtraitCollectConfigEmpty") : -1L);
                    }
                }
            }
        }
        prepareSecurityKeyHandles(emu, objc, dtraitPk1, dtraitPk2, k1, k2, "BADGER");
    }

    /**
     * 调用原生 {@code -[BDInstallGFManager swordData:]} 将明文 JSON 字节封装为
     * BDInstall Sword 帧（Base64 字符串，解码后以 {@code AC 00 14 00} 开头，对应
     * {@code /service/3/device_sdk/stats_collect/} 的两段式请求体与内层 {@code header}）。
     *
     * @param plainBytes 待封装明文字节（通常为 UTF-8 JSON）
     * @return Sword Base64 字符串；引擎未就绪或原生返回 nil 时返回 null
     */
    public String swordPack(byte[] plainBytes) {
        if (!isIpaAvailable() || plainBytes == null || plainBytes.length == 0) {
            return null;
        }
        return executeOnEmulatorThread("BDInstallGFManager.swordData", () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            ObjC objc = ObjC.getInstance(emu);
            long pool = pushAutoreleasePool(emu);
            try {
                ObjcClass gfCls = lookupCachedClass(objc, "BDInstallGFManager");
                if (gfCls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][SWORD] BDInstallGFManager class not found", engineId);
                    return null;
                }
                ObjcObject gf = gfCls.callObjc("sharedInstance");
                if (gf == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][SWORD] BDInstallGFManager.sharedInstance returned nil", engineId);
                    return null;
                }
                if (!objc.respondsToSelector(gfCls, "swordData:")) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][SWORD] swordData: selector missing", engineId);
                    return null;
                }
                // 优先按 NSData 调用（方法名 swordData:）；若返回 nil 再尝试 NSJSONSerialization -> NSDictionary 与 NSString。
                ObjcObject out = null;
                String usedInput = "NSData";
                NSData dataArg = objc.newData(plainBytes);
                if (dataArg != null) {
                    out = gf.callObjc("swordData:", dataArg);
                }
                if (out == null) {
                    ObjcClass jsonCls = lookupCachedClass(objc, "NSJSONSerialization");
                    if (jsonCls != null && dataArg != null) {
                        try {
                            ObjcObject parsed = jsonCls.callObjc("JSONObjectWithData:options:error:", dataArg, 0L, null);
                            if (parsed != null) {
                                usedInput = "NSDictionary";
                                out = gf.callObjc("swordData:", parsed);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
                if (out == null) {
                    String plainStr = new String(plainBytes, StandardCharsets.UTF_8);
                    usedInput = "NSString";
                    out = gf.callObjc("swordData:", objc.newString(plainStr));
                }
                if (out == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][SWORD] swordData: returned nil (inLen={})", engineId, plainBytes.length);
                    return null;
                }
                ObjcClass outCls = out.getObjClass();
                String outClsName = outCls != null ? outCls.getName() : "?";
                String b64Result;
                if (outClsName.contains("Data")) {
                    NSData outData = out.toNSData();
                    byte[] raw = outData != null ? outData.getBytes() : null;
                    b64Result = (raw != null && raw.length > 0) ? java.util.Base64.getEncoder().encodeToString(raw) : null;
                } else {
                    String desc = out.getDescription();
                    if (desc != null && !desc.isEmpty()) {
                        // iOS swordData: 可能带 Base64 换行符(\r\n)，规范化为单行标准 Base64（对齐 HAR #46/#43）
                        b64Result = desc.replace("\r", "").replace("\n", "").trim();
                    } else {
                        b64Result = null;
                    }
                }
                log.info("[UNIDBG-TRACE][Engine#{}][SWORD] swordData: ok input={} inLen={} outCls={} b64Len={} prefix={}",
                    engineId, usedInput, plainBytes.length, outClsName,
                    b64Result != null ? b64Result.length() : -1,
                    b64Result != null ? b64Result.substring(0, Math.min(16, b64Result.length())) : "nil");
                return b64Result;
            } catch (Throwable e) {
                logEmulatorFailureContext("BDInstallGFManager.swordData", -1L, 0L, e);
                log.warn("[UNIDBG-TRACE][Engine#{}][SWORD] swordPack failed: {}", engineId, e.getMessage(), e);
                return null;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        });
    }

    /**
     * 调用原生 {@code -[BDInstallGFManager generateGFCollectHeader:]}（类型 {@code @24@0:8@16}，
     * IMP 0x100475d4c，探针 GfCollectHeaderProbeTest 已实测）生成 stats_collect 第二段内层
     * header 基础字典，并经 NSJSONSerialization 序列化为 JSON 文本返回。
     *
     * <p>实测语义：入参对象被原样写入返回字典的 {@code encrypted_dtrait} 键，入参 nil 时
     * 整键省略；GF 配置是否安装不影响生成。返回 13 键
     * （aid/app_version/device_brand/device_model/device_platform/device_type/display_name/
     * encrypted_dtrait/os/os_version/package/sdk_version/version_code）。⚠️ 其中
     * aid/device_model/os_version/sdk_version 在 unidbg 占位环境下为不可靠值
     * （aid=0、iPhone6,2、7.1、每次调用变化的指针样值），调用方必须用设备指纹值覆写，
     * 本方法只负责原生基础字段生成，不做覆写、不臆造 sdk_version。
     *
     * @param encryptedDtrait 设备侧采集产出的真实 encrypted_dtrait 串；null 时原生省略该键
     * @return header 明文 JSON 文本；引擎未就绪/原生返回 nil/非字典时返回 null
     */
    public String generateGfCollectHeader(String encryptedDtrait) {
        return generateGfCollectHeader(null, encryptedDtrait);
    }

    public String generateGfCollectHeader(String deviceId, String encryptedDtrait) {
        if (!isIpaAvailable()) {
            return null;
        }
        return executeOnEmulatorThread("BDInstallGFManager.generateGFCollectHeader",
            () -> runWithDeviceContextOnEmulatorThread(deviceId, null, null, () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            ObjC objc = ObjC.getInstance(emu);
            long pool = pushAutoreleasePool(emu);
            try {
                ObjcClass gfCls = lookupCachedClass(objc, "BDInstallGFManager");
                if (gfCls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-HEADER] BDInstallGFManager class not found", engineId);
                    return null;
                }
                ObjcObject gf = gfCls.callObjc("sharedInstance");
                if (gf == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-HEADER] BDInstallGFManager.sharedInstance returned nil", engineId);
                    return null;
                }
                if (!objc.respondsToSelector(gfCls, "generateGFCollectHeader:")) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-HEADER] generateGFCollectHeader: selector missing", engineId);
                    return null;
                }
                Object out = encryptedDtrait == null ? null : objc.newString(encryptedDtrait);
                ObjcObject headerDict = gf.callObjc("generateGFCollectHeader:", out);
                if (headerDict == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-HEADER] generateGFCollectHeader: returned nil (dtraitLen={})",
                        engineId, encryptedDtrait != null ? encryptedDtrait.length() : -1);
                    return null;
                }
                ObjcClass outCls = headerDict.getObjClass();
                String outClsName = outCls != null ? outCls.getName() : "?";
                if (outClsName.contains("Data")) {
                    NSData outData = headerDict.toNSData();
                    byte[] raw = outData != null ? outData.getBytes() : null;
                    String json = raw != null ? new String(raw, StandardCharsets.UTF_8) : null;
                    log.info("[UNIDBG-TRACE][Engine#{}][GF-HEADER] generateGFCollectHeader: ok outCls={} jsonLen={}",
                        engineId, outClsName, json != null ? json.length() : -1);
                    return json;
                }
                // NSDictionary：经 NSJSONSerialization 序列化为 JSON 文本
                ObjcClass jsonCls = lookupCachedClass(objc, "NSJSONSerialization");
                if (jsonCls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-HEADER] NSJSONSerialization class not found", engineId);
                    return null;
                }
                ObjcObject jsonDataObj = jsonCls.callObjc("dataWithJSONObject:options:error:", headerDict, 0L, null);
                if (jsonDataObj == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-HEADER] dataWithJSONObject returned nil outCls={}",
                        engineId, outClsName);
                    return null;
                }
                NSData jsonData = jsonDataObj.toNSData();
                byte[] raw = jsonData != null ? jsonData.getBytes() : null;
                String json = raw != null ? new String(raw, StandardCharsets.UTF_8) : null;
                log.info("[UNIDBG-TRACE][Engine#{}][GF-HEADER] generateGFCollectHeader: ok outCls={} jsonLen={}",
                    engineId, outClsName, json != null ? json.length() : -1);
                return json;
            } catch (Throwable e) {
                logEmulatorFailureContext("BDInstallGFManager.generateGFCollectHeader", -1L, 0L, e);
                log.warn("[UNIDBG-TRACE][Engine#{}][GF-HEADER] generateGfCollectHeader failed: {}", engineId, e.getMessage(), e);
                return null;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        }));
    }

    /**
     * 调用原生 {@code -[BDInstallGFManager generateGFCollectBody]} 生成 stats_collect 第二段
     * 外层 {@code data} 字段字典（如 {@code d_o0}/{@code d_m1}/{@code d_c0}，各值已由原生
     * {@code swordData:} 加密），经 {@code NSJSONSerialization} 序列化为 JSON 文本返回。
     *
     * <p>实测确认（GfCollectBody2/3ProbeTest）：{@code generateGFCollectBody} 返回已同步就绪的
     * {@code RxPromise}，直接读取 {@code [promise value]}（必要时回退 {@code waitForValueWithTimeout:}）
     * 即可获得 {@code __NSDictionaryI}，无需构造 Block 回调桩。
     *
     * @return data 明文 JSON 对象文本；引擎未就绪、GF 配置未安装或原生返回 nil 时返回 null
     */
    public String generateGfCollectBody() {
        return generateGfCollectBody(null, null);
    }

    public String generateGfCollectBody(String deviceId, String gfConfigOverride) {
        if (!isIpaAvailable()) {
            return null;
        }
        return executeOnEmulatorThread("BDInstallGFManager.generateGFCollectBody",
            () -> runWithDeviceContextOnEmulatorThread(deviceId, null, gfConfigOverride, () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            ObjC objc = ObjC.getInstance(emu);
            long pool = pushAutoreleasePool(emu);
            try {
                if (gfCollectConfigCipher != null && !installGfCollectConfigIfPresent(objc)) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] GF config install failed before generateGFCollectBody", engineId);
                    return null;
                }
                ObjcClass gfCls = lookupCachedClass(objc, "BDInstallGFManager");
                if (gfCls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] BDInstallGFManager class not found", engineId);
                    return null;
                }
                ObjcObject gf = gfCls.callObjc("sharedInstance");
                if (gf == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] BDInstallGFManager.sharedInstance returned nil", engineId);
                    return null;
                }
                // 多设备并发/交错调 stats-collect/second 时，按当前激活设备清理原生采集器缓存，
                // 防止复用上一台设备的 d_m1/d_c0/d_o0/d_b0 与 20B 摘要。
                DeviceTiming activeCt = currentTiming();
                resetDtraitStateForDevice(emu, objc, gfCls, gf,
                    activeCt != null ? activeCt.deviceId : "", "gf-collect-body");
                if (!objc.respondsToSelector(gfCls, "generateGFCollectBody")) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] generateGFCollectBody selector missing", engineId);
                    return null;
                }
                if (objc.respondsToSelector(gfCls, "dtraitCollectConfigEmpty")
                    && gf.callObjcLong("dtraitCollectConfigEmpty") != 0L) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] dtraitCollectConfigEmpty!=0, skipping generateGFCollectBody", engineId);
                    return null;
                }
                ObjcObject promise = gf.callObjc("generateGFCollectBody");
                if (promise == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] generateGFCollectBody returned nil", engineId);
                    return null;
                }
                ObjcObject payloadObj = promise;
                ObjcClass promiseCls = promise.getObjClass();
                if (promiseCls != null && objc.respondsToSelector(promiseCls, "value")) {
                    ObjcObject val = promise.callObjc("value");
                    if (val == null && objc.respondsToSelector(promiseCls, "waitForValueWithTimeout:")) {
                        Number waitRet = objc.msgSend(emu, promise, objc.registerName("waitForValueWithTimeout:"), 5.0d);
                        if (waitRet != null && waitRet.longValue() != 0L) {
                            val = ObjcObject.create(emu, UnidbgPointer.pointer(emu, waitRet.longValue()));
                        }
                    }
                    payloadObj = val;
                }
                if (payloadObj == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] RxPromise resolved to nil", engineId);
                    return null;
                }
                ObjcClass outCls = payloadObj.getObjClass();
                String outClsName = outCls != null ? outCls.getName() : "?";
                if (outClsName.contains("Data")) {
                    NSData outData = payloadObj.toNSData();
                    byte[] raw = outData != null ? outData.getBytes() : null;
                    String json = raw != null ? new String(raw, StandardCharsets.UTF_8) : null;
                    log.info("[UNIDBG-TRACE][Engine#{}][GF-BODY] generateGFCollectBody ok outCls={} jsonLen={}",
                        engineId, outClsName, json != null ? json.length() : -1);
                    return json;
                }
                if (outClsName.contains("String")) {
                    NSString ns = payloadObj.toNSString();
                    String json = ns != null ? ns.getString() : null;
                    log.info("[UNIDBG-TRACE][Engine#{}][GF-BODY] generateGFCollectBody ok outCls={} jsonLen={}",
                        engineId, outClsName, json != null ? json.length() : -1);
                    return json;
                }
                ObjcClass jsonCls = lookupCachedClass(objc, "NSJSONSerialization");
                if (jsonCls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] NSJSONSerialization class not found", engineId);
                    return null;
                }
                if (jsonCls.callObjcInt("isValidJSONObject:", payloadObj) == 0) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] payload is not valid JSON object outCls={}", engineId, outClsName);
                    return null;
                }
                ObjcObject jsonDataObj = jsonCls.callObjc("dataWithJSONObject:options:error:", payloadObj, 0L, null);
                if (jsonDataObj == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] dataWithJSONObject returned nil outCls={}", engineId, outClsName);
                    return null;
                }
                NSData jsonData = jsonDataObj.toNSData();
                byte[] raw = jsonData != null ? jsonData.getBytes() : null;
                String json = raw != null ? new String(raw, StandardCharsets.UTF_8) : null;
                log.info("[UNIDBG-TRACE][Engine#{}][GF-BODY] generateGFCollectBody ok outCls={} jsonLen={}",
                    engineId, outClsName, json != null ? json.length() : -1);
                return json;
            } catch (Throwable e) {
                logEmulatorFailureContext("BDInstallGFManager.generateGFCollectBody", -1L, 0L, e);
                log.warn("[UNIDBG-TRACE][Engine#{}][GF-BODY] generateGfCollectBody failed: {}", engineId, e.getMessage(), e);
                return null;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        }));
    }

    /**
     * BDInstallDtrait 链(type 仅 0/1)与 Badger 链(scene=23)必须拆开：type=23 不是
     * BDInstallDtraitBizUtil.encryptDtraitWithType 的合法入参，强行透传只会在
     * dispatch_semaphore_wait 处挂住后返回 nil。Badger 载荷须经 BadgerHandler
     * collect 回调产出 reportData，在此之前 type=23 一律前置拦截、不触原生。
     */
    public static boolean isSupportedBdInstallDtraitType(long type) {
        return type == 0L || type == 1L;
    }

    /**
     * 把 {@link #setGfCollectConfig(String)} 注入的加密配置交给
     * {@code +[BDInstallGFConfig configWithEncryptString:]} 解密，再经
     * {@code -[BDInstallGFManager setLocalConfig:]} 装进单例。返回是否安装成功。
     */
    private boolean installGfCollectConfigIfPresent(ObjC objc) {
        String cipher = gfCollectConfigCipher;
        if (cipher == null) {
            return false;
        }
        if (cipher.equals(gfCollectConfigInstalledCipher)) {
            // 同密文只装一次：重复 setLocalConfig: 会新建 config 对象并重置原生延迟采集的计时窗口。
            return true;
        }
        ObjcClass gfConfigCls = lookupCachedClass(objc, "BDInstallGFConfig");
        ObjcClass gfMgrCls = lookupCachedClass(objc, "BDInstallGFManager");
        if (gfConfigCls == null || gfMgrCls == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] GF config classes missing (config={} mgr={})",
                engineId, gfConfigCls != null, gfMgrCls != null);
            return false;
        }
        ObjcObject gfCfg = gfConfigCls.callObjc("configWithEncryptString:", objc.newString(cipher));
        if (gfCfg == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] configWithEncryptString returned nil (cipherLen={})",
                engineId, cipher.length());
            return false;
        }
        ObjcObject gf = gfMgrCls.callObjc("sharedInstance");
        if (gf == null) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] BDInstallGFManager.sharedInstance returned nil", engineId);
            return false;
        }
        gf.call("setLocalConfig:", gfCfg);
        long empty = objc.respondsToSelector(gfMgrCls, "dtraitCollectConfigEmpty")
            ? gf.callObjcLong("dtraitCollectConfigEmpty") : -1L;
        long cfgVersion = gfCfg.callObjcLong("version");
        log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] GF collect config installed: version={} delaySeconds={} dtraitCollectConfigEmpty={}",
            engineId, cfgVersion, gfCfg.callObjcLong("delaySeconds"), empty);
        // 调试：dump GF config 全部属性，确认 dtrait 采集字段表是否注入
        try {
            String desc = gfCfg.getDescription();
            log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] GF config desc={}", engineId,
                desc != null && desc.length() > 500 ? desc.substring(0, 500) + "..." : desc);
            // 尝试读取常见属性
            String[] props = {"fields", "fieldList", "collectFields", "dtraitFields", "config", "rules", "items", "entries"};
            for (String prop : props) {
                try {
                    if (objc.respondsToSelector(gfCfg.getObjClass(), prop)) {
                        ObjcObject val = gfCfg.callObjc(prop);
                        log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] GF config.{}={}", engineId, prop,
                            val != null ? val.getDescription() : "nil");
                    }
                } catch (Throwable t) {
                    // ignore
                }
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] GF config dump failed: {}", engineId, t.getMessage());
        }
        boolean installed = empty == 0L;
        if (installed) {
            gfCollectConfigInstalledCipher = cipher;
            gfCollectConfigVersion = cfgVersion;
            triggerGfDelayCollectIfNeeded(objc, gf, gfCfg, cipher);
        }
        return installed;
    }

    /**
     * 在模拟器线程上安装当前 {@link #setGfCollectConfig(String)} 注入的 GF 采集配置
     * （stats_collect 第二段编排前置步）。内部走与 dtrait 生成链相同的
     * {@link #installGfCollectConfigIfPresent(ObjC)}，同一密文只装一次；安装成功且
     * {@code -Ddtrait.triggerDelayCollect=true} 时会顺带触发原生延迟采集
     * {@code handleCollectGF:callback:}（默认关闭，与既有约定一致）。
     *
     * @return 是否存在可安装的 GF 配置且安装后 {@code dtraitCollectConfigEmpty==0}；
     *         未注入任何配置时返回 false（调用方据此判定 incomplete）
     */
    public boolean ensureGfCollectConfigInstalled() {
        return ensureGfCollectConfigInstalled(null);
    }

    public boolean ensureGfCollectConfigInstalled(String gfConfigOverride) {
        boolean hasOverride = gfConfigOverride != null && !gfConfigOverride.trim().isEmpty();
        if (!isIpaAvailable() || (!hasOverride && !hasGfCollectConfig())) {
            return false;
        }
        Boolean installed = executeOnEmulatorThread("BDInstallGFManager.installGfCollectConfig",
            () -> runWithDeviceContextOnEmulatorThread(null, null, gfConfigOverride,
                () -> installGfCollectConfigIfPresent(ObjC.getInstance(ensureEmulatorLoaded()))));
        return installed != null && installed;
    }

    /**
     * 可选触发原生 GF 上报采集 {@code -[BDInstallGFManager handleCollectGF:callback:]}。
     * 实测确认：{@code encryptDtraitWithType(type=0/1)} 会在缓存为空时同步本地生成
     * 20B 原始因子并用 RSA 公钥加密输出至 {@code BDInstallDtraitRequestParam.dtrait_timestamp}，
     * 并不依赖 {@code handleCollectGF:callback:} 的网络上报回包；故默认关闭，仅通过
     * {@code -Ddtrait.triggerDelayCollect=true} 按需开启对照。
     */
    private void triggerGfDelayCollectIfNeeded(ObjC objc, ObjcObject gf, ObjcObject gfCfg, String cipher) {
        try {
            if (!"true".equalsIgnoreCase(System.getProperty("dtrait.triggerDelayCollect", "false"))) {
                return;
            }
            if (cipher.equals(gfDelayCollectTriggeredCipher)) {
                return;
            }
            if (objc.respondsToSelector(gf.getObjClass(), "handleCollectGF:callback:")) {
                long fetchConfig = Long.getLong("dtrait.handleCollectFetchConfig", 0L);
                gf.call("handleCollectGF:callback:", fetchConfig, null);
                gfDelayCollectTriggeredCipher = cipher;
                log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] handleCollectGF:callback: triggered fetchConfig={} delaySeconds={}",
                    engineId, fetchConfig, gfCfg != null ? gfCfg.callObjcLong("delaySeconds") : -1L);
            } else {
                log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] handleCollectGF:callback: selector missing", engineId);
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] handleCollectGF:callback: failed: {}", engineId, t.getMessage());
        }
    }

    /**
     * 可选等待 GF 采集缓存写回（默认 0ms 不等待）。
     * {@code encryptDtraitWithType(type=0/1)} 缓存为空时会直接本地即时生成并 RSA 加密，
     * 不必空等 15s/60s；仅在显式配置 {@code -Ddtrait.collectWaitMs=<ms>} 时轮询。
     */
    private void waitForGfCollect(ObjC objc, ObjcClass gfCls, ObjcObject gf) {
        long waitMs = Long.getLong("dtrait.collectWaitMs", 0L);
        if (waitMs <= 0L || gf == null) {
            return;
        }
        long deadline = System.currentTimeMillis() + waitMs;
        while (System.currentTimeMillis() < deadline) {
            try {
                boolean ready = false;
                for (String sel : new String[]{"lowRiskSecDtrait", "highRiskSecDtrait"}) {
                    if (objc.respondsToSelector(gfCls, sel)) {
                        ObjcObject v = gf.callObjc(sel);
                        if (v != null) {
                            ready = true;
                            break;
                        }
                    }
                }
                if (ready) {
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] GF collect ready within {}ms budget",
                        engineId, waitMs);
                    return;
                }
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] GF collect poll failed: {}", engineId, t.getMessage());
                return;
            }
            try {
                Thread.sleep(250L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] GF collect not ready after {}ms (low/highRisk still nil)",
            engineId, waitMs);
    }



    /**
     * 泵 dispatch_after：HookZz 拦 libdispatch 的 {@code _dispatch_after(when, queue, block)}，
     * 只入队不执行；装完 GF 配置（或每次 dtrait 生成前）把到期 block 在当前模拟器线程上 invoke。
     * unidbg 0.9.9 没有 dispatch_after 的现成钩子，延迟块此前永不执行。
     * -Ddtrait.pumpDispatchAfter=false 可关闭做对照。
     */
    private void installDispatchAfterPumpHook(Emulator<DarwinFileIO> emu) {
        afterPumpEmulator = emu;
        try {
            Module libdispatch = emu.getMemory().findModule("libdispatch.dylib");
            if (libdispatch == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] libdispatch.dylib not loaded", engineId);
                return;
            }
            Symbol sym = libdispatch.findSymbolByName("_dispatch_after");
            if (sym == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] _dispatch_after symbol missing", engineId);
                return;
            }
            IHookZz hookZz = HookZz.getInstance(emu);
            hookZz.replace(sym, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    long when = e.getContext().getLongArg(0);
                    long block = e.getContext().getLongArg(2);
                    pendingAfterBlocks.add(new long[]{when, block});
                    log.info("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] queued when={} block=0x{} queueDepth={} nanoTime={} dispatchNow=0x{}",
                        engineId, when, Long.toHexString(block), pendingAfterBlocks.size(), System.nanoTime(),
                        e.getContext().getLongArg(0) == 0L ? 0L : 0L);
                    // void 返回：直接 LR 返回，不执行原函数（原实现会把 block 挂到真实队列上永不运行）
                    return HookStatus.LR(e, 0L);
                }
            });
            log.info("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] _dispatch_after pump hook installed @0x{}",
                engineId, Long.toHexString(libdispatch.base));
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] hook install failed: {}", engineId, t.getMessage());
        }
    }

    /** 在当前模拟器线程上执行已到期的 dispatch_after block（block 布局同 setMsIdentityViaBlock: invoke@16）。 */
    private void pumpDueDispatchAfterBlocks(Emulator<DarwinFileIO> emu) {
        // 默认关：实测同步 eFunc 泵 dispatch_after block 在 UniThreadDispatcher 迭代内嵌套触发 debugger break 挂死。
        if (!"true".equalsIgnoreCase(System.getProperty("dtrait.pumpDispatchAfter", "false"))) {
            return;
        }
        // 注意：when 是 mach_absolute_time() 域，与 Java nanoTime 不同源，实测数值也不相等，
        // 故到期判断不能用 nanoTime>=when。仅有 1-2 个延迟块，直接全部泵出（延迟语义在模拟环境无意义）。
        List<long[]> due = new ArrayList<>();
        for (long[] item : pendingAfterBlocks) {
            due.add(item);
        }
        for (long[] item : due) {
            if (!pendingAfterBlocks.remove(item)) {
                continue;
            }
            long blockAddr = item[1];
            try {
                com.sun.jna.Pointer blockPtr = com.github.unidbg.pointer.UnidbgPointer.pointer(emu, blockAddr);
                if (blockPtr == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] block ptr null addr=0x{}", engineId, Long.toHexString(blockAddr));
                    continue;
                }
                long invokePtr = blockPtr.getLong(16);
                if (invokePtr == 0L) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] block invoke=0 addr=0x{}", engineId, Long.toHexString(blockAddr));
                    continue;
                }
                log.info("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] pumping block=0x{} invoke=0x{}",
                    engineId, Long.toHexString(blockAddr), Long.toHexString(invokePtr));
                emu.eFunc(invokePtr, blockAddr);
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][DISPATCH-AFTER] pump block failed: {}", engineId, t.getMessage());
            }
        }
    }

    /**
     * 清理原生 dtrait 采集器的进程级缓存，避免同一引擎进程内跨设备复用上一台设备的
     * 4 个采集时间戳（d_m1/d_c0/d_o0/d_b0）与 20B 摘要缓存。
     *
     * 采集器均以 dispatch_once 缓存结果（Grace 静态区，done 标记为 -1）：
     *   d_m1  内层 +[BDInstallAxtraLT getMB0] predicate=0x1219bf7c8 value=0x1219bf7c0
     *   d_m1  外层 sub_1004D10E0              predicate=0x1219bf860 value=0x1219bf858
     *   d_c0  predicate=0x1219bf870 value=0x1219bf868
     *   d_o0  predicate=0x1219bf880 value=0x1219bf878
     *   d_b0  predicate=0x1219bf890 value=0x1219bf888
     * 20B 摘要缓冲区：0x1219bf838 (highRisk) / 0x1219bf840 (lowRisk)，
     * generateOriginDtrait 见两者非空即直接复用，必须一并清空才会按新设备重算。
     */
    private void resetNativeDtraitCollectorCaches(Emulator<DarwinFileIO> emu) {
        long[] slots = activeBinaryProfile().dtraitCollectorCacheSlots;
        long slide = graceSlide();
        int cleared = 0;
        for (long rawAddr : slots) {
            long addr = rawAddr + slide;
            try {
                UnidbgPointer p = UnidbgPointer.pointer(emu, addr);
                if (p != null) {
                    p.setLong(0, 0L);
                    cleared++;
                }
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] reset collector cache 0x{} failed: {}",
                    engineId, Long.toHexString(addr), t.getMessage());
            }
        }
        log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] reset native dtrait collector caches ({}/{})",
            engineId, cleared, slots.length);
    }

    /** 运行期扫描 __DATA,__bss 定位 Badger 全局状态中刚写入的 device_id (base+0x80)，推导 s_ts_v2 (+0xf8) 与 s_ts (+0x100)。 */
    private void discoverBadgerSecTsSlotsInBss(Emulator<DarwinFileIO> emu, String deviceId) {
        if (machOIndex == null || deviceId == null || deviceId.length() < 8) {
            return;
        }
        MachOChainedFixupsIndex.SectionRange bss = machOIndex.getSection("__DATA", "__bss");
        if (bss == null || bss.size <= 0L) {
            return;
        }
        byte[] needle = (deviceId + "\0").getBytes(StandardCharsets.UTF_8);
        long slide = graceSlide();
        long start = bss.vmAddr + slide;
        long end = bss.endVmAddr() + slide;
        final int chunkSize = 256 * 1024;
        for (long addr = start; addr < end; addr += chunkSize) {
            int len = (int) Math.min(chunkSize + needle.length, end - addr);
            try {
                byte[] buf = emu.getBackend().mem_read(addr, len);
                int idx = indexOfBytes(buf, needle);
                if (idx >= 0) {
                    long didVm = (addr + idx) - slide;
                    resolvedBadgerSecTsV2Slot = didVm + 0x78L;
                    resolvedBadgerSecTsSlot = didVm + 0x80L;
                    log.info("[BADGER][Engine#{}][BSS-DISCOVER] didAddr=0x{} -> s_ts_v2=0x{} s_ts=0x{}",
                        engineId, Long.toHexString(didVm),
                        Long.toHexString(resolvedBadgerSecTsV2Slot),
                        Long.toHexString(resolvedBadgerSecTsSlot));
                    return;
                }
            } catch (Throwable ignored) {
            }
        }
        log.warn("[BADGER][Engine#{}][BSS-DISCOVER] deviceId not found in __bss [0x{}..0x{}]",
            engineId, Long.toHexString(start), Long.toHexString(end));
    }

    private static int indexOfBytes(byte[] haystack, byte[] needle) {
        if (haystack == null || needle == null || needle.length == 0 || haystack.length < needle.length) {
            return -1;
        }
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /** 设备切换时清理 GFManager 的 secDtrait 属性 + 原生采集器 dispatch_once 缓存（同一设备不重复清）。 */
    private void resetDtraitStateForDevice(Emulator<DarwinFileIO> emu, ObjC objc, ObjcClass gfCls,
                                           ObjcObject gf, String deviceId, String reason) {
        String didKey = deviceId != null ? deviceId : "";
        if (didKey.equals(lastDtraitDeviceId)) {
            return;
        }
        resetNativeDtraitCollectorCaches(emu);
        clearGfSecDtraitCache(objc, gfCls, gf, reason);
        lastDtraitDeviceId = didKey;
    }

    /** 清掉 BDInstallGFManager 单例里的高/低档 secDtrait 缓存，防止跨设备复用同一 20B 因子/密文。 */
    private void clearGfSecDtraitCache(ObjC objc, ObjcClass gfCls, ObjcObject gf, String reason) {
        if (objc == null || gfCls == null || gf == null) {
            return;
        }
        for (String setter : new String[]{"setHighRiskSecDtrait:", "setLowRiskSecDtrait:"}) {
            try {
                if (objc.respondsToSelector(gfCls, setter)) {
                    gf.call(setter, (Object) null);
                }
            } catch (Throwable t) {
                log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] clear cache setter {} failed: {}",
                    engineId, setter, t.getMessage());
            }
        }
        logGfCollectState(objc, gfCls, gf, "after-cache-clear(" + reason + ")");
    }

    private void logGfCollectState(ObjC objc, ObjcClass gfCls, ObjcObject gf, String stage) {
        try {
            for (String sel : new String[]{"lowRiskSecDtrait", "highRiskSecDtrait"}) {
                if (objc.respondsToSelector(gfCls, sel)) {
                    ObjcObject v = gf.callObjc(sel);
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] {} {}={}", engineId, stage, sel,
                        v != null ? v.getDescription() : "nil");
                }
            }
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] {} collect-state probe failed: {}", engineId, stage, t.getMessage());
        }
    }

    public byte[] generateDtraitBadgerPayload(String didDtrait, String dtraitPk1, String dtraitPk2,
                                              String pk1Version, String pk2Version,
                                              int dtraitVersion, boolean bindDtrait, long timeoutMs) {
        return generateBdInstallDtraitPayload(didDtrait, dtraitPk1, dtraitPk2, pk1Version, pk2Version,
            dtraitVersion, bindDtrait, timeoutMs, Long.getLong("dtrait.type", 0L));
    }

    /** BDInstallDtrait 链（type=0/1）：显式 type 由调用方传入，避免与 sysprop dtrait.type 静默不一致。
     *  注意：本方法不合成 Badger(scene=23)；返回值语义由原生运行时类决定（NSData/RequestParam），
     *  成功字段名见 EnhancedDeviceController（bdinstall_payload_data，不再命名为 badger_*）。 */
    public byte[] generateBdInstallDtraitPayload(String didDtrait, String dtraitPk1, String dtraitPk2,
                                              String pk1Version, String pk2Version,
                                              int dtraitVersion, boolean bindDtrait, long timeoutMs, long requestedType) {
        return generateBdInstallDtraitPayload(didDtrait, dtraitPk1, dtraitPk2, pk1Version, pk2Version,
            dtraitVersion, bindDtrait, timeoutMs, requestedType, null);
    }

    public byte[] generateBdInstallDtraitPayload(String didDtrait, String dtraitPk1, String dtraitPk2,
                                              String pk1Version, String pk2Version,
                                              int dtraitVersion, boolean bindDtrait, long timeoutMs,
                                              long requestedType, String gfConfigOverride) {
        // 拆链前置拦截（不进模拟器线程、不触原生）：BDInstallDtrait 链 type 仅 0/1；
        // scene=23 属 Badger 链，未产出有效 reportData 前禁止用 encryptDtraitWithType(23) 撞 nil→500。
        if (!isSupportedBdInstallDtraitType(requestedType)) {
            log.warn("[DTRAIT] reject BDInstallDtrait type={}: type=23 is Badger scene, not a BDInstallDtrait type "
                    + "(badgerReportReady={} gfConfig={}); refusing encryptDtraitWithType({})",
                requestedType, badgerReportDataReady, hasGfCollectConfig(), requestedType);
            return null;
        }
        dtraitCalls.incrementAndGet();
        final long safeTimeout = timeoutMs > 0 ? timeoutMs : 15000L;
        return executeOnEmulatorThread("BDInstallDtraitBizUtil.encryptDtraitWithType",
            () -> runWithDeviceContextOnEmulatorThread(didDtrait, null, gfConfigOverride, () -> {
            Emulator<DarwinFileIO> emu = ensureEmulatorLoaded();
            if (emu == null) {
                return null;
            }
            long pool = pushAutoreleasePool(emu);
            try {
                ObjC objc = ObjC.getInstance(emu);

                // 1. 构造 config：不走 +configWithJsonObj:（其内部对 NSDictionary 调 btd_* 分类方法，
                //    unidbg 运行时未实现该分类 → unrecognized selector → abort），改用 alloc/init + setter。
                ObjcClass cfgCls = lookupCachedClass(objc, "BDInstallDtraitConfig");
                ObjcObject config = null;
                ObjcObject key1Obj = null;
                ObjcObject key2Obj = null;
                if (cfgCls != null) {
                    ObjcClass numCls = lookupCachedClass(objc, "NSNumber");
                    ObjcObject alloc = cfgCls.callObjc("alloc");
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] alloc -> {}", engineId, ptrHex(alloc));
                    config = alloc != null ? alloc.callObjc("init") : null;
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] init -> {}", engineId, ptrHex(config));
                    if (config != null) {
                        // setter 均返回 void，只能用 call() 读原始返回值，callObjc 会按对象解引用 x0 导致崩溃
                        config.call("setNeedBindDtrait:", bindDtrait ? 1L : 0L);
                        if (numCls != null) {
                            ObjcObject versionNum = numCls.callObjc("numberWithInt:", (long) dtraitVersion);
                            if (versionNum != null) {
                                config.call("setDtraitVersion:", versionNum);
                            }
                        }
                        String effectivePk1Ver = (pk1Version != null && !pk1Version.isEmpty())
                            ? pk1Version : ((dtraitPk1 != null && !dtraitPk1.isEmpty()) ? "a0" : null);
                        String effectivePk2Ver = (pk2Version != null && !pk2Version.isEmpty())
                            ? pk2Version : ((dtraitPk2 != null && !dtraitPk2.isEmpty()) ? "b0" : null);
                        if (effectivePk1Ver != null) {
                            config.call("setDtraitPublicKey1Version:", objc.newString(effectivePk1Ver));
                        }
                        if (effectivePk2Ver != null) {
                            config.call("setDtraitPublicKey2Version:", objc.newString(effectivePk2Ver));
                        }
                        if (dtraitPk1 != null && !dtraitPk1.isEmpty()) {
                            key1Obj = cfgCls.callObjc("publicKeyWithBase64String:", objc.newString(dtraitPk1));
                            log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] publicKey1 -> {}", engineId, ptrHex(key1Obj));
                            if (key1Obj != null) {
                                config.call("setDtraitPublicKey1:", key1Obj);
                            } else {
                                log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] publicKeyWithBase64String(pk1) returned nil", engineId);
                            }
                        }
                        if (dtraitPk2 != null && !dtraitPk2.isEmpty()) {
                            key2Obj = cfgCls.callObjc("publicKeyWithBase64String:", objc.newString(dtraitPk2));
                            log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] publicKey2 -> {}", engineId, ptrHex(key2Obj));
                            if (key2Obj != null) {
                                config.call("setDtraitPublicKey2:", key2Obj);
                            } else {
                                log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] publicKeyWithBase64String(pk2) returned nil", engineId);
                            }
                        }
                        ObjcObject rtVersion = config.callObjc("dtraitVersion");
                        long rtVersionInt = rtVersion != null ? rtVersion.callObjcLong("intValue") : -1L;
                        // needBindDtrait / isEmptyConfig 是 BOOL getter，返回标量，必须走 callObjcLong。
                        long rtNeedBind = config.callObjcLong("needBindDtrait");
                        long rtIsEmpty = objc.respondsToSelector(cfgCls, "isEmptyConfig")
                            ? config.callObjcLong("isEmptyConfig") : -1L;
                        ObjcObject rtPk1 = config.callObjc("dtraitPublicKey1");
                        ObjcObject rtPk2 = config.callObjc("dtraitPublicKey2");
                        log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] config verify: dtraitVersion={} needBindDtrait={} isEmpty={} pk1Class={} pk2Class={}",
                            engineId, rtVersionInt, rtNeedBind, rtIsEmpty,
                            rtPk1 != null ? rtPk1.getObjClass().getName() : "nil",
                            rtPk2 != null ? rtPk2.getObjClass().getName() : "nil");
                    }
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] config built via setters: bindDtrait={} dtraitVersion={} pk1Len={} pk2Len={} configPtr={}",
                        engineId, bindDtrait, dtraitVersion,
                        dtraitPk1 != null ? dtraitPk1.length() : 0,
                        dtraitPk2 != null ? dtraitPk2.length() : 0,
                        ptrHex(config));
                } else {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] BDInstallDtraitConfig class not found", engineId);
                }

                // 2. 注入 GFManager 单例：优先尝试纯内存 setter（避免 saveDtraitConfig: 写盘/NSUserDefaults 触发 Foundation 信号量阻塞），
                //    否则回退到 saveDtraitConfig:。-Ddtrait.skipGfManager=true 可跳过。
                ObjcClass gfCls = lookupCachedClass(objc, "BDInstallGFManager");
                if (gfCls != null && config != null && !Boolean.getBoolean("dtrait.skipGfManager")) {
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] sharedInstance: enter", engineId);
                    ObjcObject gf = gfCls.callObjc("sharedInstance");
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] sharedInstance: exit gf={}", engineId, ptrHex(gf));
                    if (gf != null) {
                        // 跨设备缓存清理：BDInstallGFManager 单例的 highRiskSecDtrait/lowRiskSecDtrait 会跨设备复用，
                        // 新设备会沿用上一个设备的 secDtrait（20B 因子相同 + 10 分钟 TTL 内复用同一 a0_ 密文）。
                        // 同时清掉 4 个原生采集器的 dispatch_once 进程级缓存与 20B 摘要缓冲区，
                        // 否则同一引擎进程内第二台设备仍会复用第一台的 d_m1/d_c0/d_o0/d_b0。
                        resetDtraitStateForDevice(emu, objc, gfCls, gf, didDtrait, "device-change:" + didDtrait);
                        boolean injectedInMemory = false;
                        for (String setter : new String[]{"setLocalDtraitConfig:", "setDtraitConfig:"}) {
                            if (objc.respondsToSelector(gfCls, setter)) {
                                gf.call(setter, config);
                                log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] {} injected (gf={})", engineId, setter, ptrHex(gf));
                                injectedInMemory = true;
                                break;
                            }
                        }
                        if (!injectedInMemory) {
                            gf.call("saveDtraitConfig:", config);
                            log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] saveDtraitConfig: injected (gf={})", engineId, ptrHex(gf));
                        }
                        if (objc.respondsToSelector(gfCls, "localConfig")) {
                            ObjcObject lc = gf.callObjc("localConfig");
                            log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] gf.localConfig={}", engineId,
                                lc != null ? (lc.getObjClass().getName() + "@" + ptrHex(lc)) : "nil");
                        }
                        if (objc.respondsToSelector(gfCls, "localDtraitConfig")) {
                            ObjcObject ldc = gf.callObjc("localDtraitConfig");
                            log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] gf.localDtraitConfig={} sameAsInjected={}", engineId,
                                ldc != null ? (ldc.getObjClass().getName() + "@" + ptrHex(ldc)) : "nil",
                                ldc != null && config != null && ldc.equals(config));
                        }
                        if (objc.respondsToSelector(gfCls, "dtraitCollectConfigEmpty")) {
                            long collectEmpty = gf.callObjcLong("dtraitCollectConfigEmpty");
                            log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] gf.dtraitCollectConfigEmpty={}", engineId, collectEmpty);
                        }
                    } else {
                        log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] BDInstallGFManager.sharedInstance returned nil", engineId);
                    }
                } else if (gfCls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] BDInstallGFManager class not found", engineId);
                } else {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] config nil, skip saveDtraitConfig", engineId);
                }

                // 2.5 注入 GF 采集配置：dtrait 生成依赖 d_* 字段表，缺失时 generator 直接报 config empty
                installGfCollectConfigIfPresent(objc);
                // 2.6 可选泵/等待（默认均关闭；encryptDtraitWithType 缓存为空时会本地即时生成并 RSA 加密）
                pumpDueDispatchAfterBlocks(emu);
                ObjcObject gfForState = gfCls != null ? gfCls.callObjc("sharedInstance") : null;
                if (gfForState != null) {
                    waitForGfCollect(objc, gfCls, gfForState);
                    logGfCollectState(objc, gfCls, gfForState, "post-install");
                }

                // 3. 核心：类方法调用（拆链后仅 BDInstallDtrait type=0/1；scene=23 属 Badger 链，不在此合成）。
                //      - type=0/1：encryptDtraitWithType 内部若返回 NSData 则按运行时类读字节（见下方分发），
                //        若返回 BDInstallDtraitRequestParam（did_dtrait + dtrait_timestamp）走 bind-dtrait 路径；
                //        返回值类型由原生决定，上层不得无条件视为 sinr 信封（旧「type=23→1205B NSData」说法已废弃）。
                //    （0/1 的 HighRisk/LowRisk 枚举属于 BDInstallGFManager.getDtraitWithType:，别混淆。）
                //    先给 Security 兼容层备好 pk1/pk2 各自独立的 RSA 公钥句柄与映射（支持 type=0/a0 与 type=1/b0 隔离）。
                prepareSecurityKeyHandles(emu, objc, dtraitPk1, dtraitPk2, key1Obj, key2Obj, "DTRAIT");
                byte[] pubKeyDer = securityPublicKeyDer;
                log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] rsa public key: {} keyHandle1=0x{} keyHandle2=0x{}", engineId,
                    pubKeyDer != null ? (pubKeyDer.length + "B DER") : "unavailable",
                    Long.toHexString(securityKeyHandlePeer),
                    Long.toHexString(securityKeyHandlePeer2));
                // BDInstallDtrait 链 type 仅 0/1（入口已前置拦截 23）；默认 0=bind-dtrait 对照链。
                // scene=23 属 Badger 链，须 BadgerHandler collect 回调产出 reportData，本方法不合成。
                long dtraitType = requestedType;
                if (!isSupportedBdInstallDtraitType(dtraitType)) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] reject encryptDtraitWithType type={} (Badger scene=23, not BDInstallDtrait)",
                        engineId, dtraitType);
                    return null;
                }
                ObjcClass bizCls = lookupCachedClass(objc, "BDInstallDtraitBizUtil");
                if (bizCls == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] BDInstallDtraitBizUtil class not found", engineId);
                    return null;
                }
                com.github.unidbg.memory.MemoryBlock errBlock = emu.getMemory().malloc(8, true);
                errBlock.getPointer().setLong(0, 0L);
                ObjcObject encData;
                try {
                    encData = bizCls.callObjc(
                        "encryptDtraitWithType:timtout:path:outError:",
                        dtraitType, safeTimeout, objc.newString("/passport/dtrait/sinr/"), errBlock.getPointer());
                    long errPtrVal = errBlock.getPointer().getLong(0);
                    if (errPtrVal != 0L) {
                        UnidbgPointer errUp = UnidbgPointer.pointer(emu, errPtrVal);
                        ObjcObject errObj = errUp != null ? ObjcObject.create(emu, errUp) : null;
                        String errDesc = errObj != null ? errObj.getDescription() : ("0x" + Long.toHexString(errPtrVal));
                        log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] encryptDtraitWithType outError={}", engineId, errDesc);
                    }
                } finally {
                    errBlock.free();
                }
                if (encData == null) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] encryptDtraitWithType returned nil (did={} bindDtrait={})",
                        engineId, didDtrait, bindDtrait);
                    return null;
                }
                // 检查返回对象的运行时类型，据此走 sinr 或 bind-dtrait 分支：
                //   type=0/1 且返回 NSData → 直接读字节（信封）
                //   type=0  → BDInstallDtraitRequestParam（did_dtrait + dtrait_timestamp）→ 读字段
                byte[] outBytes = null;
                ObjcClass encCls = null;
                String encClsName = "";
                try {
                    encCls = encData.getObjClass();
                    encClsName = encCls != null ? encCls.getName() : "";
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] returned class={} respondsDid={} respondsTs={} desc={}",
                        engineId, encClsName,
                        encCls != null && objc.respondsToSelector(encCls, "did_dtrait"),
                        encCls != null && objc.respondsToSelector(encCls, "dtrait_timestamp"),
                        encData.getDescription());
                } catch (Throwable t) {
                    log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] inspect returned object failed: {}", engineId, t.getMessage());
                }

                // NSData 私有子类名如 __NSConcreteMutableData / __NSConcreteData / _NSInlineData
                boolean isNSData = encClsName.contains("Data")
                    && !encClsName.contains("RequestParam");
                if (isNSData) {
                    // NSData 路径：type=0/1 直接返回 NSData 信封时读字节
                    try {
                        NSData sinrData = encData.toNSData();
                        outBytes = sinrData != null ? sinrData.getBytes() : null;
                        log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] encryptDtraitWithType ok chain=bdinstall type={} did={} payloadLen={}",
                            engineId, dtraitType, didDtrait, outBytes != null ? outBytes.length : -1);
                    } catch (Throwable t) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] read NSData sinr payload failed: {}", engineId, t.getMessage());
                    }
                } else {
                    // bind-dtrait 路径：BDInstallDtraitRequestParam 有两个 NSString* 属性：
                    //   - dtrait_timestamp：由 generateSecDtraitTimestamp 产出的带时间戳 RSA 加密 dtrait 串（核心载荷）
                    //   - did_dtrait：服务端 dtraitToken（未配置时为 nil）
                    String didType = "<none>";
                    String didDesc = null;
                    String tsType = "<none>";
                    String tsDesc = null;
                    byte[] tsBytes = null;
                    byte[] didBytes = null;
                    try {
                        if (encCls != null && objc.respondsToSelector(encCls, "dtrait_timestamp")) {
                            ObjcObject tsObj = encData.callObjc("dtrait_timestamp");
                            if (tsObj != null) {
                                ObjcClass tsCls = tsObj.getObjClass();
                                tsType = tsCls != null ? tsCls.getName() : "?";
                                if (tsType.contains("Data")) {
                                    NSData tsData = tsObj.toNSData();
                                    tsBytes = tsData != null ? tsData.getBytes() : null;
                                    tsDesc = tsBytes != null ? new String(tsBytes, StandardCharsets.UTF_8) : null;
                                } else {
                                    tsDesc = tsObj.getDescription();
                                    tsBytes = (tsDesc != null && !tsDesc.isEmpty())
                                        ? tsDesc.getBytes(StandardCharsets.UTF_8) : null;
                                }
                            }
                        }
                        if (encCls != null && objc.respondsToSelector(encCls, "did_dtrait")) {
                            ObjcObject didObj = encData.callObjc("did_dtrait");
                            if (didObj != null) {
                                ObjcClass didCls = didObj.getObjClass();
                                didType = didCls != null ? didCls.getName() : "?";
                                if (didType.contains("Data")) {
                                    NSData didData = didObj.toNSData();
                                    didBytes = didData != null ? didData.getBytes() : null;
                                    didDesc = didBytes != null ? new String(didBytes, StandardCharsets.UTF_8) : null;
                                } else {
                                    didDesc = didObj.getDescription();
                                    didBytes = (didDesc != null && !didDesc.isEmpty())
                                        ? didDesc.getBytes(StandardCharsets.UTF_8) : null;
                                }
                            }
                        }
                        outBytes = (tsBytes != null && tsBytes.length > 0) ? tsBytes : didBytes;
                    } catch (Throwable t) {
                        log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] read requestParam failed: {}", engineId, t.getMessage());
                    }
                    log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] encryptDtraitWithType ok chain=bind-dtrait type={} did={} tsObjType={} didObjType={} payloadLen={}",
                        engineId, dtraitType, didDtrait, tsType, didType, outBytes != null ? outBytes.length : -1);
                    if (tsDesc != null && !tsDesc.isEmpty()) {
                        log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] dtrait_timestamp={} (len={})",
                            engineId, tsDesc.length() > 96 ? tsDesc.substring(0, 96) + "..." : tsDesc, tsDesc.length());
                    }
                    if (didDesc != null && !didDesc.isEmpty()) {
                        log.info("[UNIDBG-TRACE][Engine#{}][DTRAIT] did_dtrait={} (len={})",
                            engineId, didDesc.length() > 96 ? didDesc.substring(0, 96) + "..." : didDesc, didDesc.length());
                    }
                }
                return outBytes;
            } catch (Throwable e) {
                logEmulatorFailureContext("BDInstallDtraitBizUtil.encryptDtraitWithType", -1L, 0L, e);
                log.warn("[UNIDBG-TRACE][Engine#{}][DTRAIT] generateDtraitBadgerPayload failed: {}",
                    engineId, e.getMessage(), e);
                return null;
            } finally {
                popAutoreleasePool(emu, pool);
            }
        }));
    }

    /**
     * True when the native SDK returned device-bound headers whose structure does not match real
     * v16.0.0 traffic (i.e. the offline stub form).
     *
     * 依据：{@code data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har}（147 条，其中 109 条带
     * 完整 7 头），逐条验证得到的不变量：
     *   - {@code x-argus} = base64(khronos 的小端 uint32)，4 字节；带 {@code x-khronos} 时 109/109 逐字节相等。
     *     它**不含**「注册态 flag」——第 2 字节只是时间戳的次低字节。
     *   - {@code x-gorgon} 恒为 52 个小写十六进制字符，前 4 字符 {@code "8404"}、第 5~8 字符（bytes 4~5）
     *     为 {@code "0000"}（冷启）或 {@code "0800"}（16.3.0 新容器 MetaSec /sdi/get_token 激活后）。
     *   - {@code x-helios} 恒为 36 字节（48 个 base64 字符）。
     *   - {@code x-medusa} 长度随设备/会话状态分档，不是固定枚举：老设备 445（冷启动、device_register 未完成）、
     *     509（注册刚完成）、493（稳态，74 条）、701（mssdk 端点）；新注册游客设备实测 461~462（2026-12-10）。
     *     服务端不按长度校验（462 字节被接受、单比特翻转被拒），故只判下界 {@link #V16_MEDUSA_MIN_BYTE_LENGTH}。
     *   - {@code x-ladon} 恒为 {@code "AAAAAA=="}（4 个零字节），真机与离线相同，不能作为退化信号。
     * 旧版本（v11/v14，argus 216 字符）仍按长度下限判断。
     */
    public static boolean isDegradedSignature(Map<String, String> headers) {
        if (headers == null) {
            return false;
        }
        // x-gorgon：结构不符（例如 Java 回退的 "8404c064"+khronos hex）即视为离线占位。
        String gorgon = headers.get("x-gorgon");
        if (gorgon != null && !gorgon.isEmpty() && !hasV16GorgonShape(gorgon)) {
            return true;
        }
        // x-helios：真机恒 36 字节。
        String helios = headers.get("x-helios");
        if (helios != null && !helios.isEmpty()) {
            byte[] hb = decodeBase64Quiet(helios);
            if (hb != null && hb.length != V16_HELIOS_BYTE_LENGTH) {
                return true;
            }
        }
        // x-medusa：长度随设备/会话状态分档（445/461/462/493/509/701…），只判下界；离线占位 621 字节需另判。
        String medusa = headers.get("x-medusa");
        if (medusa != null && !medusa.isEmpty()) {
            byte[] mb = decodeBase64Quiet(medusa);
            if (mb != null && mb.length < V16_MEDUSA_MIN_BYTE_LENGTH) {
                return true;
            }
        }
        String argus = headers.get("x-argus");
        if (argus != null && !argus.isEmpty()) {
            byte[] a = decodeBase64Quiet(argus);
            if (a != null && a.length == 4) {
                // v16：argus 必须等于 khronos 的小端 uint32；无 khronos 参照时不判退化。
                String khronos = headers.get("x-khronos");
                if (khronos != null && !khronos.isEmpty()) {
                    try {
                        long t = Long.parseLong(khronos.trim());
                        if ((a[0] & 0xFF) != (int) (t & 0xFF)
                            || (a[1] & 0xFF) != (int) ((t >> 8) & 0xFF)
                            || (a[2] & 0xFF) != (int) ((t >> 16) & 0xFF)
                            || (a[3] & 0xFF) != (int) ((t >> 24) & 0xFF)) {
                            return true;
                        }
                    } catch (NumberFormatException ignored) {
                        // khronos 不是十进制时间戳，无法比对
                    }
                }
            } else if (argus.length() < EXPECTED_ARGUS_MIN_LEN) {
                // 旧版本：完整 argus 为 216 字符（162 字节），低于下限视为 stub
                return true;
            }
        }
        String ladon = headers.get("x-ladon");
        // v16 ladon 恒为 "AAAAAA=="（正常）；仅对旧版本的非零 ladon 做长度判断
        if (ladon != null && !ladon.isEmpty() && !"AAAAAA==".equals(ladon)) {
            if (ladon.length() < EXPECTED_LADON_MIN_LEN) {
                return true;
            }
        }
        return false;
    }

    /** v16 x-gorgon 形态：52 个小写十六进制字符，前缀 "8404"，bytes 4~5 为 0000（冷启）或 0800（MetaSec 激活后）。 */
    private static boolean hasV16GorgonShape(String gorgon) {
        if (gorgon.length() != 52) {
            return false;
        }
        for (int i = 0; i < gorgon.length(); i++) {
            char c = gorgon.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                return false;
            }
        }
        return gorgon.startsWith("8404")
            && ("0000".equals(gorgon.substring(8, 12)) || "0800".equals(gorgon.substring(8, 12)));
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
                        appId != null ? Long.toHexString(UnidbgPointer.nativeValue(appId.getPointer())) : "null",
                        channel != null ? Long.toHexString(UnidbgPointer.nativeValue(channel.getPointer())) : "null",
                        sessionId != null ? Long.toHexString(UnidbgPointer.nativeValue(sessionId.getPointer())) : "null");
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

    /**
     * 从 URL 的 query 里取单个参数值（device_id / iid / install_id 等）。
     */
    private static String extractQueryParam(String url, String key) {
        if (url == null || key == null) {
            return null;
        }
        int q = url.indexOf('?');
        if (q < 0 || q + 1 >= url.length()) {
            return null;
        }
        String query = url.substring(q + 1);
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String k = pair.substring(0, eq);
            if (!key.equals(k)) {
                continue;
            }
            String v = pair.substring(eq + 1);
            try {
                return java.net.URLDecoder.decode(v, "UTF-8");
            } catch (Exception ignored) {
                return v;
            }
        }
        return null;
    }

    private volatile String lastInjectedDeviceId = null;
    private volatile String lastInjectedInstallId = null;
    private volatile String lastInjectedSessionId = null;

    String getLastInjectedDeviceId() {
        return lastInjectedDeviceId;
    }

    String getLastInjectedInstallId() {
        return lastInjectedInstallId;
    }

    String getLastInjectedSessionId() {
        return lastInjectedSessionId;
    }

    private static long readU64FromBackend(Emulator<DarwinFileIO> emu, long addr) {
        byte[] b = emu.getBackend().mem_read(addr, 8);
        long v = 0L;
        for (int i = 0; i < 8; i++) {
            v |= ((long) (b[i] & 0xFF)) << (i * 8);
        }
        return v;
    }

    /**
     * 通过 SDK 自带 setter block 注入设备身份（替代早前 HookZz 替换 MSConfigML getter 的崩溃方案）。
     *
     * 实测（frida + unidbg）: -[MSManagerML setDeviceID] / setInstallID / setSessionID / setChannel /
     * setBDDeviceID / setIDFA 都是无冒号方法，返回一个 block（类型编码 @?），block 才是真正的 setter。
     * 注意：UnidbgPointer 必须用 UnidbgPointer.nativeValue(...) 取真实地址，且 ObjcObject.getPointer()
     * 视图仅 8 字节，读 offset +16 的 invoke 函数指针必须直接读 backend 内存。
     */
    private boolean setMsIdentityViaBlock(Emulator<DarwinFileIO> emu, ObjC objc, ObjcObject mgr,
                                          String selector, String value) {
        return setMsIdentityViaBlock(emu, objc, mgr, selector, value, false);
    }

    private boolean setMsIdentityViaBlock(Emulator<DarwinFileIO> emu, ObjC objc, ObjcObject mgr,
                                          String selector, String value, boolean allowEmpty) {
        if (mgr == null || selector == null || value == null || (!allowEmpty && value.isEmpty())) {
            return false;
        }
        try {
            ObjcObject block = mgr.callObjc(selector);
            if (block == null) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-SET] -[MSManagerML {}] returned nil block", engineId, selector);
                return false;
            }
            long blockAddr = UnidbgPointer.nativeValue(block.getPointer());
            if (blockAddr == 0) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-SET] -[MSManagerML {}] block addr = 0", engineId, selector);
                return false;
            }
            long invokePtr = readU64FromBackend(emu, blockAddr + 16L);
            if (invokePtr == 0) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-SET] -[MSManagerML {}] block invoke ptr = 0", engineId, selector);
                return false;
            }
            NSString ns = objc.newString(value);
            long nsAddr = UnidbgPointer.nativeValue(ns.getPointer());
            if (nsAddr == 0) {
                log.warn("[UNIDBG-TRACE][Engine#{}][MS-SET] -[MSManagerML {}] nsString addr = 0", engineId, selector);
                return false;
            }
            emu.eFunc(invokePtr, blockAddr, nsAddr);
            log.info("[UNIDBG-TRACE][Engine#{}][MS-SET] -[MSManagerML {}] block invoked (len={})",
                engineId, selector, value.length());
            return true;
        } catch (Throwable t) {
            log.warn("[UNIDBG-TRACE][Engine#{}][MS-SET-WARN] -[MSManagerML {}] block invoke failed: {}",
                engineId, selector, t.getMessage());
            return false;
        }
    }

    private static boolean isMsIdentityInjectionEnabled() {
        String prop = System.getProperty("unidbg.ms.injectIdentity");
        if (prop != null && !prop.trim().isEmpty()) {
            return Boolean.parseBoolean(prop.trim());
        }
        String env = System.getenv("UNIDBG_MS_INJECT_IDENTITY");
        if (env != null && !env.trim().isEmpty()) {
            return Boolean.parseBoolean(env.trim());
        }
        return true;
    }

    /**
     * 把 URL query 里的设备身份注入 MSManagerML（真机 metasec 用设备身份派生 x-medusa/x-helios）。
     * 默认开启（可通过 UNIDBG_MS_INJECT_IDENTITY=false 或 -Dunidbg.ms.injectIdentity=false 关闭）；
     * 当请求 URL 缺少 device_id 或 device_id=0（冷启新设备）时，清除/重置 lastInjectedDeviceId 及原生身份字段，
     * 防止新设备冷注册沿用前一台设备的 MetaSec 身份；同一非空身份只注入一次避免重复调用。
     */
    private void applyMsIdentityFromUrl(Emulator<DarwinFileIO> emu, ObjC objc, ObjcObject mgr, String url) {
        applyMsIdentityFromUrl(url, (selector, value) -> setMsIdentityViaBlock(emu, objc, mgr, selector, value, true));
    }

    void applyMsIdentityFromUrl(String url, java.util.function.BiPredicate<String, String> setter) {
        if (!isMsIdentityInjectionEnabled()) {
            return;
        }
        String urlDid = extractQueryParam(url, "device_id");
        String urlDidAlt = extractQueryParam(url, "did");
        boolean explicitZeroDid = "0".equals(urlDid) || "0".equals(urlDidAlt);
        String deviceId = explicitZeroDid ? null : firstNonZero(urlDid, urlDidAlt, envOrProperty("UNIDBG_MS_DEVICE_ID"));

        String urlIid = extractQueryParam(url, "iid");
        String urlIidAlt = extractQueryParam(url, "install_id");
        boolean explicitZeroIid = "0".equals(urlIid) || "0".equals(urlIidAlt);
        String installId = explicitZeroIid ? null : firstNonZero(urlIid, urlIidAlt, envOrProperty("UNIDBG_MS_INSTALL_ID"));

        String sessionId = firstNonZero(extractQueryParam(url, "sessionid"),
            extractQueryParam(url, "session_id"),
            envOrProperty("UNIDBG_MS_SESSION_ID"));

        if (deviceId == null) {
            if (lastInjectedDeviceId != null) {
                setter.test("setDeviceID", "");
                setter.test("setBDDeviceID", "");
                lastInjectedDeviceId = null;
            }
        } else if (!deviceId.equals(lastInjectedDeviceId)) {
            boolean ok1 = setter.test("setDeviceID", deviceId);
            boolean ok2 = setter.test("setBDDeviceID", deviceId);
            if (ok1 || ok2) {
                lastInjectedDeviceId = deviceId;
            }
        }

        if (installId == null) {
            if (lastInjectedInstallId != null) {
                setter.test("setInstallID", "");
                lastInjectedInstallId = null;
            }
        } else if (!installId.equals(lastInjectedInstallId)) {
            if (setter.test("setInstallID", installId)) {
                lastInjectedInstallId = installId;
            }
        }

        if (sessionId == null) {
            if (lastInjectedSessionId != null) {
                setter.test("setSessionID", "");
                lastInjectedSessionId = null;
            }
        } else if (!sessionId.equals(lastInjectedSessionId)) {
            if (setter.test("setSessionID", sessionId)) {
                lastInjectedSessionId = sessionId;
            }
        }
    }

    private static String firstNonZero(String... candidates) {
        for (String c : candidates) {
            if (c != null && !c.isEmpty() && !"0".equals(c)) {
                return c;
            }
        }
        return null;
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
        diag.put("poisoned", poisoned.get());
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
        opCounts.put("MSManagerML.getReportRaw", msReportRawCalls.get());
        opCounts.put("BDInstallDtraitBizUtil.encryptDtrait", dtraitCalls.get());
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
            long closeTimeoutMs = props.getOpTimeoutMs() > 0 ? props.getOpTimeoutMs() : 30_000L;
            try {
                emulatorExecutor.submit(() -> {
                    if (emulator != null) {
                        try {
                            log.info("[UNIDBG-TRACE][Engine#{}][CLOSE] Closing Grace {} emulator",
                engineId, activeBinaryProfile().appVersion);
                            emulator.close();
                        } catch (IOException e) {
                            log.warn("[UNIDBG-TRACE][Engine#{}][CLOSE-WARN] {}", engineId, e.getMessage());
                        } finally {
                            emulator = null;
                            objcClassCache.clear();
                            constantEnumerators.clear();
                            permanentNativeBlocks.clear();
                        }
                    }
                }).get(closeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.TimeoutException e) {
                // 模拟器线程已挂在原生 abort 上，无法回收；daemon 线程随 JVM 退出即可
                log.warn("[UNIDBG-TRACE][Engine#{}][CLOSE-TIMEOUT] close timed out after {}ms (emulator thread stuck)",
                    engineId, closeTimeoutMs);
            } catch (Exception e) {
                log.warn("[UNIDBG-TRACE][Engine#{}][CLOSE-ERR] {}", engineId, e.getMessage());
            } finally {
                emulatorExecutor.shutdownNow();
            }
        }
        FileUtils.deleteQuietly(workDir);
    }
}
