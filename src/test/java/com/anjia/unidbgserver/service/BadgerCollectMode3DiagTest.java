package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Svc;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.InterruptHook;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import unicorn.UnicornConst;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.hook.ReplaceCallback;
import com.github.unidbg.hook.hookzz.HookZz;
import com.github.unidbg.hook.hookzz.IHookZz;
import com.github.unidbg.ios.objc.NSData;
import com.github.unidbg.ios.objc.NSString;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcClass;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

class BadgerCollectMode3DiagTest {
    private static final String DEFAULT_IPA = "research/\u8c46\u5305-16.0.0.ipa";
    private static final String SEED_BBOX_DIR = System.getProperty("diag.seedBboxDir", "");
    /** Production collect entry (BADGER_COLLECT_SELECTOR); the ReportCollect category method used earlier gave the degraded 476B baseline. */
    private static final String COLLECT_SELECTOR =
        System.getProperty("diag.collectSelector", "exuwSGorKOFqAp1s4YFQc:completion:");
    private final Map<Long, KeyPair> ecKeys = new ConcurrentHashMap<>();
    private final Map<Long, byte[]> ecPubKeyBytes = new ConcurrentHashMap<>();
    private final Map<String, Long> memoryBlocksKeep = new ConcurrentHashMap<>();
    private final Map<Long, Long> keyPeerToPubPeer = new ConcurrentHashMap<>();
    private final java.util.concurrent.atomic.AtomicBoolean sniffRound2 = new java.util.concurrent.atomic.AtomicBoolean(false);
    private final java.util.concurrent.ConcurrentHashMap<Long, Integer> sniffAllocs = new java.util.concurrent.ConcurrentHashMap<>();
    private GraceIpaEngine engineRef;

    @Test
    void diagnoseCollectMode3AndBboxStore() throws Exception {
        File ipaFile = new File(System.getProperty("ipa.path", DEFAULT_IPA));
        Assumptions.assumeTrue(ipaFile.isFile(),
            "Skip BadgerCollectMode3DiagTest (IPA not found: " + ipaFile.getAbsolutePath() + ")");
        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaFile.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(false);
        props.setAsync(false);
        try (GraceIpaEngine engine = new GraceIpaEngine(props)) {
            this.engineRef = engine;
            Emulator<DarwinFileIO> emu = engine.ensureEmulatorLoaded();
            if (emu == null) {
                throw new IllegalStateException("Emulator failed to load");
            }
            Field workDirField = GraceIpaEngine.class.getDeclaredField("workDir");
            workDirField.setAccessible(true);
            File workDir = (File) workDirField.get(engine);
            File containerDir = findAppContainerDir(workDir);
            File docsDir = new File(containerDir, "Documents");
            File bboxDir = new File(docsDir, "bbox_acc");
            docsDir.mkdirs();
            bboxDir.mkdirs();
            // Optional probe for what fid=1016 reads from Grace.app/bd_config.bin (disabled by default to match real App Store IPA)
            if (Boolean.parseBoolean(System.getProperty("diag.seedBdConfig", "false"))) {
                File appBundle = findGraceAppDir(workDir);
                if (appBundle != null) {
                    File bdCfg = new File(appBundle, "bd_config.bin");
                    Files.write(bdCfg.toPath(), "test-bd-config-probe-content-0123456789abcdef".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    System.out.println("[DIAG-1016] wrote probe bd_config.bin @ " + bdCfg.getAbsolutePath());
                }
            }
            System.out.println("[DIAG] containerDir=" + containerDir.getAbsolutePath());
            System.out.println("[DIAG] bboxDir=" + bboxDir.getAbsolutePath());
            if (!SEED_BBOX_DIR.isEmpty()) {
                File seedDir = new File(SEED_BBOX_DIR);
                File[] files = seedDir.listFiles();
                if (files != null) {
                    for (File sf : files) {
                        if (!sf.isFile()) continue;
                        Files.copy(sf.toPath(), new File(bboxDir, sf.getName()).toPath(), StandardCopyOption.REPLACE_EXISTING);
                        System.out.println("[DIAG] seeded bbox file: " + sf.getName() + " (" + sf.length() + "B)");
                    }
                }
            } else if (Boolean.parseBoolean(System.getProperty("diag.preallocDat16k", "false"))) {
                byte[] zeros = new byte[16384];
                Files.write(new File(bboxDir, "bbox_store_dindp.dat").toPath(), zeros);
                Files.write(new File(bboxDir, "bbox_store_dbound.dat").toPath(), zeros);
                System.out.println("[DIAG] pre-allocated 16384B zeroed bbox_store_dindp.dat & bbox_store_dbound.dat");
            }
            Method execMethod = GraceIpaEngine.class.getDeclaredMethod("executeOnEmulatorThread", String.class, Callable.class);
            execMethod.setAccessible(true);
            execMethod.invoke(engine, "BadgerDiag", (Callable<Void>) () -> {
                ObjC objc = ObjC.getInstance(emu);
                // GraceIpaEngine now installs P-256/Security/1005/dyld/sysctl/access/btd_json/iPhone-profile shims natively!
                // Only keep lightweight free() plaintext JSON sniffer here for verification.
                try {
                    IHookZz hz = HookZz.getInstance(emu);
                    Module libc = emu.getMemory().findModule("libsystem_malloc.dylib");
                    if (libc == null) libc = emu.getMemory().findModule("libsystem_c.dylib");
                    if (libc != null) {
                        Symbol freeSym = libc.findSymbolByName("_free", true);
                        if (freeSym != null) {
                            hz.replace(freeSym.getAddress(), new ReplaceCallback() {
                                @Override
                                public HookStatus onCall(Emulator<?> e, long originFunction) {
                                    if (sniffRound2.get()) {
                                        long p = e.getContext().getLongArg(0);
                                        if (p != 0L) {
                                            try {
                                                byte[] b = e.getBackend().mem_read(p, 8192);
                                                if (b[0] == '{' && b[1] == '"' && b[2] == 'v' && b[3] == '"') {
                                                    int nulPos = b.length;
                                                    for (int i = 0; i < b.length; i++) {
                                                        if (b[i] == 0) { nulPos = i; break; }
                                                    }
                                                    String txt = new String(b, 0, nulPos, java.nio.charset.StandardCharsets.UTF_8);
                                                    System.out.printf("[DIAG-PLAINTEXT-JSON] ptr=0x%x len=%d json=%s%n", p, nulPos, txt);
                                                }
                                            } catch (Throwable ignored) {}
                                        }
                                    }
                                    return HookStatus.RET(e, originFunction);
                                }
                            });
                        }
                    }
                } catch (Throwable ignored) {}
                ObjcClass handlerCls = objc.lookUpClass("UcKmLDIQJOfnwibvJ7Gb0YFj0X74");
                ObjcClass ctxCls = objc.lookUpClass("HwDLUgiDdcaDRdJzDMmv52P4ddgd");
                ObjcObject dis = handlerCls.callObjc("disabledFeatures");
                System.out.println("[DIAG-CFG] disabledFeatures=" + (dis != null ? dis.getDescription() : "null"));
                ObjcClass smCls = objc.lookUpClass("TTAccountSettingManager");
                if (smCls != null) {
                    ObjcObject sm = smCls.callObjc("sharedInstance");
                    if (sm != null) {
                        ObjcObject fdis = sm.callObjc("fDisableConfig");
                        System.out.println("[DIAG-CFG] fDisableConfig=" + (fdis != null ? fdis.getDescription() : "null"));
                    }
                }
                if (Boolean.parseBoolean(System.getProperty("diag.certConfig", "false"))) {
                    this.applyProductionCertConfig(engine, emu, objc, "2301699802836459");
                }
                System.out.println("[DIAG] === CALL +p_b_init ===");
                objc.msgSend(emu, new Object[]{handlerCls, objc.registerName("p_b_init")});
                dumpBboxFiles(bboxDir, "after p_b_init");
                // Inject real-device settings badger_config.f_config via sub_100F969B8(const char*)!
                String fConfig = System.getProperty("diag.fConfig",
                    "dbdLE+h+0ky88Hxf6xoEu1pAQBjRfy1+hEhE/F2dqHLQKknfZHtuFDwLXmuwezPCOG7G2rEK8rF8AoDkaUMw9EE=");
                if (!fConfig.isEmpty()) {
                    MemoryBlock fcBlk = emu.getMemory().malloc(fConfig.length() + 16, true);
                    fcBlk.getPointer().setString(0, fConfig);
                    Number fcRet = emu.eFunc(0x100f969b8L, fcBlk.getPointer().peer);
                    System.out.println("[DIAG-FCONFIG] called sub_100F969B8(f_config) -> ret=" + fcRet);
                }
                this.scanBboxInRam(emu, 0);
                System.out.println("[DIAG] === CALL +heB1Baq2esRZogpPcQ37V7xkc ===");
                objc.msgSend(emu, new Object[]{handlerCls, objc.registerName("heB1Baq2esRZogpPcQ37V7xkc")});
                dumpBboxFiles(bboxDir, "after heB1Baq2esRZogpPcQ37V7xkc");
                long needAsyncCfg = Long.parseLong(System.getProperty("diag.needAsync", "0"));
                long[] modes = new long[]{3L, 3L};
                for (int i = 0; i < modes.length; ++i) {
                    int round = i + 1;
                    System.out.println("[DIAG] === CALL " + COLLECT_SELECTOR + " round=" + round + " mode=" + modes[i] + " (needAsync=" + needAsyncCfg + ") ===");
                    this.runCollectOnce(emu, objc, handlerCls, ctxCls, modes[i], "2301699802836459", round);
                }
                return null;
            });
            GraceIpaEngine.BadgerCollectResult prodRes = engine.generateBadgerPayload(
                "2301699802836459", null, null, null, null, 1, false, 10000L);
            System.out.printf("[DIAG-PROD-API] valid=%s decodedLen=%d head8=%s signal=%d err=%s%n",
                prodRes.valid, prodRes.decodedLen, prodRes.head8Hex, prodRes.signal, prodRes.error);
            org.junit.jupiter.api.Assertions.assertTrue(prodRes.valid,
                "Expected production generateBadgerPayload valid=true, got err=" + prodRes.error);
            org.junit.jupiter.api.Assertions.assertTrue(prodRes.decodedLen >= 1200,
                "Expected decodedLen >= 1200, got " + prodRes.decodedLen);
        }
    }

    private void runCollectOnce(Emulator<DarwinFileIO> emu, ObjC objc, ObjcClass handlerCls, ObjcClass ctxCls, long collectMode, String deviceId, int round) {
        ObjcClass globalBlockCls = objc.lookUpClass("_NSConcreteGlobalBlock");
        if (globalBlockCls == null) {
            globalBlockCls = objc.lookUpClass("__NSGlobalBlock__");
        }
        if (globalBlockCls == null) {
            globalBlockCls = objc.lookUpClass("__NSGlobalBlock");
        }
        MemoryBlock scratchBlock = emu.getMemory().malloc(32, true);
        UnidbgPointer scratch = scratchBlock.getPointer();
        scratch.setLong(0L, 0L);
        scratch.setLong(8L, 0L);
        scratch.setInt(16L, 0);
        scratch.setInt(20L, 0);
        scratch.setInt(24L, 0);
        Module libobjcMod = emu.getMemory().findModule("libobjc.A.dylib");
        Symbol retainSym = libobjcMod.findSymbolByName("_objc_retain", true);
        UnidbgPointer code = emu.getSvcMemory().allocate(112, "badger_diag_cb_" + round);
        int[] stubInsns = new int[]{-1447134211, -1459530765, 1476395721, -117440223, -117439198, 1384120362, -1191177942, -1191176918, -1275068222, -1442708512, 1476395536, -700513792, 1476395401, 1384120394, -1191175894, -763363328, -1455336461, -1463649283, -698416192, -721215457};
        for (int i = 0; i < stubInsns.length; ++i) {
            code.setInt((long) i * 4L, stubInsns[i]);
        }
        code.setLong(96L, scratch.peer);
        code.setLong(104L, retainSym.getAddress());
        MemoryBlock descBlock = emu.getMemory().malloc(16, true);
        descBlock.getPointer().setLong(0L, 0L);
        descBlock.getPointer().setLong(8L, 48L);
        MemoryBlock blkBlock = emu.getMemory().malloc(48, true);
        UnidbgPointer blk = blkBlock.getPointer();
        blk.setLong(0L, UnidbgPointer.nativeValue(globalBlockCls.getPointer()));
        blk.setInt(8L, 0x10000000);
        blk.setInt(12L, 0);
        blk.setLong(16L, code.peer);
        blk.setLong(24L, descBlock.getPointer().peer);
        ObjcObject blockObj = ObjcObject.create(emu, blk);
        ObjcObject ctx = ctxCls.callObjc("alloc", new Object[0]).callObjc("init", new Object[0]);
        ctx.callObjc("setBadgerScene:", new Object[]{23L});
        ctx.callObjc("setCollectMode:", new Object[]{collectMode});
        long needAsync = Long.parseLong(System.getProperty("diag.needAsync", "0"));
        ctx.callObjc("setNeedAsync:", new Object[]{needAsync});
        ctx.callObjc("setIsCheckAppActivity:", new Object[]{0L});
        ctx.callObjc("setTriggerStage:", new Object[]{objc.newString("periodic_first")});
        ctx.callObjc("setCollectStage:", new Object[]{objc.newString("collect_pre")});
        ctx.callObjc("setSingleScenefrequencyControlInterval:", new Object[]{0L});
        ctx.callObjc("setFrequencyControlInterval:", new Object[]{0L});
        ctx.callObjc("setPath:", new Object[]{objc.newString("/passport/dtrait/sinr/")});
        ctx.callObjc("setTimeout:", new Object[]{5000L});
        ctx.callObjc("setLogId:", new Object[]{objc.newString("diag-" + round)});
        ctx.callObjc("setDeviceId:", new Object[]{objc.newString(deviceId)});
        ctx.callObjc("setChallengeOriginKey:", new Object[]{objc.newString(deviceId)});
        long t0 = System.currentTimeMillis();
        this.sniffRound2.set(true);
        objc.msgSend(emu, new Object[]{handlerCls, objc.registerName(COLLECT_SELECTOR), ctx, blockObj});
        this.sniffRound2.set(false);
        long elapsed = System.currentTimeMillis() - t0;
        long waitedMs = 0L;
        if (needAsync != 0L) {
            long deadline = System.currentTimeMillis() + 8000L;
            while (System.currentTimeMillis() < deadline) {
                long fin = ctx.callObjcLong("isFinishFullCollect", new Object[0]);
                if (fin != 0L) {
                    break;
                }
                this.pumpDispatchBlocks(emu);
                try {
                    Thread.sleep(25L);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
                waitedMs = System.currentTimeMillis() - t0 - elapsed;
            }
        }
        long sig = scratch.getLong(0L);
        long arg2 = scratch.getLong(8L);
        int called = scratch.getInt(16L);
        long isFinish = ctx.callObjcLong("isFinishFullCollect", new Object[0]);
        ObjcObject errObj = ctx.callObjc("collectErrorMessage", new Object[0]);
        ObjcObject chKeyObj = ctx.callObjc("challengeKey", new Object[0]);
        String errMsg = errObj != null ? errObj.getDescription() : "null";
        String chKey = chKeyObj != null ? chKeyObj.getDescription() : "null";
        int decLen = 0;
        String head16 = "";
        if (called != 0 && arg2 != 0L) {
            String raw = ObjcObject.create(emu, UnidbgPointer.pointer(emu, arg2)).toNSString().getString();
            byte[] dec = Base64.getMimeDecoder().decode(raw.trim());
            decLen = dec.length;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < Math.min(16, dec.length); ++i) {
                sb.append(String.format("%02x", dec[i] & 0xFF));
            }
            head16 = sb.toString();
            try {
                String decodedText = new String(dec, java.nio.charset.StandardCharsets.UTF_8);
                String dumpPath = System.getProperty("diag.dumpPayloadDir", "");
                System.out.println("[DIAG-PAYLOAD-TEXT] round=" + round + " text=" + decodedText);
                if (!dumpPath.isEmpty()) {
                    java.io.File dd = new java.io.File(dumpPath);
                    dd.mkdirs();
                    java.nio.file.Files.write(new java.io.File(dd, "payload_round" + round + ".b64").toPath(),
                        raw.trim().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    java.nio.file.Files.write(new java.io.File(dd, "payload_round" + round + ".bin").toPath(), dec);
                    java.nio.file.Files.write(new java.io.File(dd, "payload_round" + round + ".json").toPath(),
                        decodedText.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
            } catch (Exception ignore) {
            }
        }
        System.out.printf("[DIAG-RESULT] round=%d mode=%d elapsed=%dms called=%d decodedLen=%d head16=%s sig=%d isFinish=%d err=%s chKey=%s%n", round, collectMode, elapsed, called, decLen, head16, sig, isFinish, errMsg, chKey);
        this.dumpBadgerPerfTable(emu, round);
        this.scanBboxInRam(emu, round);
    }

    private void scanBboxInRam(Emulator<DarwinFileIO> emu, int round) {
        // Check mapped regions for CL\x01\x00 magic (0x00014c43) on page-aligned 16KB buffers
        try {
            long[] candidates = new long[]{0x1276c0000L, 0x1276c4000L, 0x1276c8000L, 0x1276cc000L, 0x1276d0000L, 0x1276d4000L, 0x1276d8000L};
            for (long base = 0x125000000L; base < 0x12a000000L; base += 0x4000L) {
                try {
                    byte[] hdr = emu.getBackend().mem_read(base, 16);
                    if (hdr[0] == 0x43 && hdr[1] == 0x4c && hdr[2] == 0x01 && hdr[3] == 0x00) {
                        byte[] buf = emu.getBackend().mem_read(base, 16384);
                        int nz = 0, lastNz = -1;
                        for (int i = 0; i < buf.length; i++) {
                            if (buf[i] != 0) { nz++; lastNz = i; }
                        }
                        StringBuilder sb = new StringBuilder();
                        for (int i = 0; i < 32; i++) sb.append(String.format("%02x", buf[i] & 0xFF));
                        System.out.printf("[DIAG-RAM-BBOX] r=%d addr=0x%x nonzero=%d last_nz=%d head32=%s%n",
                            round, base, nz, lastNz, sb);
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable t) {
            System.out.println("[DIAG-RAM-BBOX] err: " + t);
        }
    }

    private void installCrashAndRingTracer(final Emulator<DarwinFileIO> emu) {
        final int RING_CAP = 128;
        final String[] globalRing = new String[RING_CAP];
        final java.util.concurrent.atomic.AtomicInteger globalIdx = new java.util.concurrent.atomic.AtomicInteger(0);
        final java.util.concurrent.ConcurrentHashMap<Long, java.util.ArrayDeque<String>> threadRings =
            new java.util.concurrent.ConcurrentHashMap<>();

        emu.getBackend().hook_add_new(new InterruptHook() {
            @Override
            public void hook(Backend backend, int intno, int swi, Object user) {
                try {
                    if (intno != 2) return;
                    EditableArm64RegisterContext ctx = emu.getContext();
                    long pc = ctx.getPCPointer() != null ? ctx.getPCPointer().peer : 0L;
                    long lr = ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L;
                    long sp = ctx.getStackPointer() != null ? ctx.getStackPointer().peer : 0L;
                    long x0 = ctx.getXLong(0);
                    long x1 = ctx.getXLong(1);
                    long x2 = ctx.getXLong(2);
                    long x3 = ctx.getXLong(3);
                    long x16 = ctx.getXLong(16);
                    long tidKey = sp & ~0x7ffffL;
                    String entry;
                    if (swi == 0x80) {
                        int nr = (int) x16;
                        String extra = "";
                        if (nr == 5 || nr == 338 || nr == 33 || nr == 339 || nr == 188 || nr == 190 || nr == 340 || nr == 398) {
                            try {
                                String s = UnidbgPointer.pointer(emu, x0).getString(0);
                                if (s != null && s.length() <= 160) {
                                    extra = " path=\"" + s + "\"";
                                    if (s.contains("bd_config")) {
                                        System.out.printf("[DIAG-BDCONFIG-OPEN] nr=%d path=%s lr=0x%x fp=0x%x%n",
                                            nr, s, lr, ctx.getFpPointer() != null ? ctx.getFpPointer().peer : 0L);
                                    }
                                }
                            } catch (Throwable ignored) {}
                        } else if (nr == 202 && x0 != 0L && x1 > 0 && x1 <= 8) {
                            try {
                                UnidbgPointer np = UnidbgPointer.pointer(emu, x0);
                                StringBuilder mib = new StringBuilder(" mib=[");
                                for (int k = 0; k < (int) x1; k++) {
                                    if (k > 0) mib.append(",");
                                    mib.append(np.getInt(k * 4L));
                                }
                                mib.append("]");
                                extra = mib.toString();
                            } catch (Throwable ignored) {}
                        }
                        Module lrMod = emu.getMemory().findModuleByAddress(lr);
                        String lrDesc = lrMod != null ? (lrMod.name + "+0x" + Long.toHexString(lr - lrMod.base)) : ("0x" + Long.toHexString(lr));
                        entry = String.format("SYSCALL nr=%d(0x%x) pc=0x%x lr=%s sp=0x%x x0=0x%x x1=0x%x x2=0x%x x3=0x%x%s",
                            nr, nr, pc, lrDesc, sp, x0, x1, x2, x3, extra);
                    } else {
                        Svc svc = emu.getSvcMemory().getSvc(swi);
                        String svcName = svc != null ? svc.getName() : ("svc#" + swi);
                        Module lrMod = emu.getMemory().findModuleByAddress(lr);
                        String lrDesc = lrMod != null ? (lrMod.name + "+0x" + Long.toHexString(lr - lrMod.base)) : ("0x" + Long.toHexString(lr));
                        entry = String.format("SVC[%s(#%d)] pc=0x%x lr=%s sp=0x%x x0=0x%x x1=0x%x x2=0x%x",
                            svcName, swi, pc, lrDesc, sp, x0, x1, x2);
                    }
                    int gi = globalIdx.getAndIncrement();
                    globalRing[gi % RING_CAP] = "#" + gi + " " + entry;
                    java.util.ArrayDeque<String> dq = threadRings.computeIfAbsent(tidKey, k -> new java.util.ArrayDeque<>(RING_CAP));
                    synchronized (dq) {
                        if (dq.size() >= RING_CAP) dq.removeFirst();
                        dq.addLast("#" + gi + " " + entry);
                    }
                } catch (Throwable ignored) {
                }
            }

            @Override
            public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {
            }

            @Override
            public void detach() {
            }
        }, null);

        emu.getBackend().hook_add_new(new EventMemHook() {
            @Override
            public boolean hook(Backend backend, long address, int size, long value, Object user, UnmappedType unmappedType) {
                try {
                    EditableArm64RegisterContext ctx = emu.getContext();
                    long pc = ctx.getPCPointer() != null ? ctx.getPCPointer().peer : 0L;
                    long lr = ctx.getLRPointer() != null ? ctx.getLRPointer().peer : 0L;
                    long sp = ctx.getStackPointer() != null ? ctx.getStackPointer().peer : 0L;
                    long tidKey = sp & ~0x7ffffL;
                    Module pcMod = emu.getMemory().findModuleByAddress(pc);
                    String pcDesc = pcMod != null ? (pcMod.name + "+0x" + Long.toHexString(pc - pcMod.base)) : "unmapped";
                    System.out.printf("[DIAG-CRASH] type=%s addr=0x%x size=%d PC=0x%x(%s) LR=0x%x SP=0x%x tidKey=0x%x%n",
                        unmappedType, address, size, pc, pcDesc, lr, sp, tidKey);
                    StringBuilder regs = new StringBuilder("[DIAG-CRASH-REGS]");
                    for (int r = 0; r <= 28; r++) {
                        regs.append(String.format(" X%d=0x%x", r, ctx.getXLong(r)));
                    }
                    regs.append(String.format(" FP=0x%x LR=0x%x", ctx.getFpPointer() != null ? ctx.getFpPointer().peer : 0L, lr));
                    System.out.println(regs);
                    long x19 = ctx.getXLong(19);
                    long x21 = ctx.getXLong(21);
                    System.out.printf("[DIAG-CRASH-VMP] x19=0x%x x21=0x%x x11=0x%x x13=0x%x%n",
                        x19, x21, ctx.getXLong(11), ctx.getXLong(13));
                    // Walk ARM64 FP chain
                    long curFp = ctx.getFpPointer() != null ? ctx.getFpPointer().peer : 0L;
                    System.out.println("[DIAG-CRASH-BT] walking FP chain from 0x" + Long.toHexString(curFp));
                    for (int depth = 0; depth < 20 && curFp > 0x100000000L && (curFp & 7L) == 0L; depth++) {
                        try {
                            UnidbgPointer fpPtr = UnidbgPointer.pointer(emu, curFp);
                            long nextFp = fpPtr.getLong(0);
                            long retLr = fpPtr.getLong(8);
                            Module rm = emu.getMemory().findModuleByAddress(retLr);
                            String rdesc = rm != null ? (rm.name + "+0x" + Long.toHexString(retLr - rm.base)) : "unmapped";
                            System.out.printf("  [BT #%02d] fp=0x%x lr=0x%x (%s)%n", depth, curFp, retLr, rdesc);
                            if (nextFp <= curFp || nextFp - curFp > 0x100000L) break;
                            curFp = nextFp;
                        } catch (Throwable ex) {
                            System.out.println("  [BT stop] " + ex);
                            break;
                        }
                    }
                    if (x19 > 0x10000L) {
                        try {
                            long vpc = UnidbgPointer.pointer(emu, x19).getLong(0);
                            int vinsn = UnidbgPointer.pointer(emu, vpc).getInt(0);
                            System.out.printf("[DIAG-CRASH-VMP] vPC=0x%x vInsn=0x%08x%n", vpc, vinsn);
                        } catch (Throwable ignored) {}
                    }
                    if (x21 > 0x10000L) {
                        try {
                            UnidbgPointer vp = UnidbgPointer.pointer(emu, x21);
                            for (int i = 0; i < 32; i++) {
                                long rv = vp.getLong(i * 8L);
                                Module m = emu.getMemory().findModuleByAddress(rv);
                                String mdesc = m != null ? (" [" + m.name + "+0x" + Long.toHexString(rv - m.base) + "]") : "";
                                String ascii = "";
                                if (rv > 0x100000000L && rv < 0x200000000L && m == null) {
                                    try {
                                        byte[] b = emu.getBackend().mem_read(rv, 32);
                                        int printable = 0;
                                        for (byte bb : b) {
                                            if (bb == 0) break;
                                            if (bb >= 32 && bb < 127) printable++;
                                        }
                                        if (printable >= 4) {
                                            ascii = " str=\"" + UnidbgPointer.pointer(emu, rv).getString(0) + "\"";
                                        }
                                    } catch (Throwable ignored) {}
                                }
                                System.out.printf("[DIAG-CRASH-X21] vR%02d = 0x%016x (%d)%s%s%n", i, rv, rv, mdesc, ascii);
                            }
                        } catch (Throwable ex) {
                            System.out.println("[DIAG-CRASH-X21] read err: " + ex);
                        }
                    }
                    java.util.ArrayDeque<String> dq = threadRings.get(tidKey);
                    System.out.println("[DIAG-CRASH-RING-THREAD] tidKey=0x" + Long.toHexString(tidKey) + " count=" + (dq != null ? dq.size() : 0));
                    if (dq != null) {
                        synchronized (dq) {
                            for (String s : dq) {
                                System.out.println("  [T-RING] " + s);
                            }
                        }
                    }
                    System.out.println("[DIAG-CRASH-RING-GLOBAL-TAIL]");
                    int cur = globalIdx.get();
                    int start = Math.max(0, cur - 40);
                    for (int k = start; k < cur; k++) {
                        String s = globalRing[k % RING_CAP];
                        if (s != null) System.out.println("  [G-RING] " + s);
                    }
                } catch (Throwable ex) {
                    System.out.println("[DIAG-CRASH] hook err: " + ex);
                }
                return false;
            }

            @Override
            public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {
            }

            @Override
            public void detach() {
            }
        }, UnicornConst.UC_HOOK_MEM_READ_UNMAPPED
            | UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED
            | UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, null);

        System.out.println("[DIAG-TRACE] installed InterruptHook ring tracer + EventMemHook crash dumper; svcMemClass="
            + emu.getSvcMemory().getClass().getName());
    }

    private void installBadgerFeatureProbes(final Emulator<DarwinFileIO> emu) {
        try {
            IHookZz hz = HookZz.getInstance(emu);
            // 1. Hook ___sysctl ONLY in libsystem_kernel.dylib (leave libsystem_c.dylib _sysctl unhooked for fid=1005 check!)
            for (String modName : new String[]{"libsystem_kernel.dylib"}) {
                Module m = emu.getMemory().findModule(modName);
                if (m == null) continue;
                for (String symName : new String[]{"___sysctl"}) {
                    Symbol s = m.findSymbolByName(symName, false);
                    if (s == null) continue;
                    hz.replace(s.getAddress(), new ReplaceCallback() {
                        @Override
                        public HookStatus onCall(Emulator<?> e, long originFunction) {
                            long namePtr = e.getContext().getLongArg(0);
                            int namelen = e.getContext().getIntArg(1);
                            long oldp = e.getContext().getLongArg(2);
                            long oldlenp = e.getContext().getLongArg(3);
                            if (namePtr != 0L && namelen >= 2) {
                                UnidbgPointer np = UnidbgPointer.pointer(e, namePtr);
                                int mib0 = np.getInt(0);
                                int mib1 = np.getInt(4);
                                // CTL_NET (4), PF_ROUTE (17), NET_RT_IFLIST (3)
                                if (mib0 == 4 && mib1 == 17 && namelen >= 5 && np.getInt(16) == 3) {
                                    // Return clean minimal iPhone en0 interface (avoids host bridge100 byte[12] overflow)
                                    // If querying size (oldp==0) return 0 bytes cleanly or write minimal 1-iface struct
                                    if (oldlenp != 0L) {
                                        UnidbgPointer.pointer(e, oldlenp).setLong(0, 0L);
                                    }
                                    System.out.println("[DIAG-SYSCTL] intercepted CTL_NET NET_RT_IFLIST -> clean 0B (bypassed bridge100 overflow)");
                                    return HookStatus.LR(e, 0L);
                                }
                            }
                            return HookStatus.RET(e, originFunction);
                        }
                    });
                    System.out.println("[DIAG-HOOK] hooked " + modName + " " + symName + " @ 0x" + Long.toHexString(s.getAddress()));
                }
            }
            // 2. Intercept Dyld64 __dyld_get_image_name / _header / _slide GOT slots in Grace to hide CydiaSubstrate & trace 1005 crash
            try {
                Object dyldObj = emu.getDlfcn();
                Field fName = dyldObj.getClass().getDeclaredField("__dyld_get_image_name");
                Field fHdr = dyldObj.getClass().getDeclaredField("__dyld_get_image_header");
                Field fSlide = dyldObj.getClass().getDeclaredField("__dyld_get_image_vmaddr_slide");
                Field fCnt = dyldObj.getClass().getDeclaredField("__dyld_image_count");
                fName.setAccessible(true); fHdr.setAccessible(true); fSlide.setAccessible(true); fCnt.setAccessible(true);
                long pName = ((UnidbgPointer) fName.get(dyldObj)).peer;
                long pHdr = ((UnidbgPointer) fHdr.get(dyldObj)).peer;
                long pSlide = ((UnidbgPointer) fSlide.get(dyldObj)).peer;
                long pCnt = ((UnidbgPointer) fCnt.get(dyldObj)).peer;
                System.out.printf("[DIAG-DYLD] orig cnt=0x%x name=0x%x hdr=0x%x slide=0x%x%n", pCnt, pName, pHdr, pSlide);

                final com.github.unidbg.ios.MachOLoader loader = (com.github.unidbg.ios.MachOLoader) emu.getMemory();
                final Method getModsM = com.github.unidbg.ios.MachOLoader.class.getDeclaredMethod("getLoadedModulesNoVirtual");
                getModsM.setAccessible(true);
                // Print all loaded modules' machHeader & slide once
                @SuppressWarnings("unchecked")
                Module[] initMods = ((java.util.Collection<Module>) getModsM.invoke(loader)).toArray(new Module[0]);
                for (int i = 0; i < initMods.length; i++) {
                    com.github.unidbg.ios.MachOModule mm = (com.github.unidbg.ios.MachOModule) initMods[i];
                    if (i < 5 || (mm.getPath() != null && (mm.getPath().toLowerCase().contains("substrate") || mm.getPath().toLowerCase().contains("hookzz"))) || mm.machHeader == 0L || mm.slide < 0L) {
                        System.out.printf("[DIAG-MOD] #%d name=%s path=%s hdr=0x%x slide=0x%x base=0x%x%n",
                            i, mm.name, mm.getPath(), mm.machHeader, mm.slide, mm.base);
                    }
                }
                // Replace Dyld64 SVC entries directly in ARMSvcMemory.svcMap so ALL callers (Grace, libdyld, VMP) see filtered images
                Field svcMapF = emu.getSvcMemory().getClass().getDeclaredField("svcMap");
                svcMapF.setAccessible(true);
                @SuppressWarnings("unchecked")
                Map<Integer, Svc> svcMap = (Map<Integer, Svc>) svcMapF.get(emu.getSvcMemory());

                int svcCnt = (emu.getMemory().pointer(pCnt).getInt(0) >> 5) & 0xffff;
                int svcName = (emu.getMemory().pointer(pName).getInt(0) >> 5) & 0xffff;
                int svcHdr = (emu.getMemory().pointer(pHdr).getInt(0) >> 5) & 0xffff;
                int svcSlide = (emu.getMemory().pointer(pSlide).getInt(0) >> 5) & 0xffff;
                System.out.printf("[DIAG-DYLD-SVC] svcIds cnt=%d name=%d hdr=%d slide=%d%n", svcCnt, svcName, svcHdr, svcSlide);

                final java.util.function.Supplier<java.util.List<com.github.unidbg.ios.MachOModule>> cleanModsSupplier = () -> {
                    java.util.List<com.github.unidbg.ios.MachOModule> out = new java.util.ArrayList<>();
                    try {
                        @SuppressWarnings("unchecked")
                        java.util.Collection<Module> all = (java.util.Collection<Module>) getModsM.invoke(loader);
                        for (Module m : all) {
                            com.github.unidbg.ios.MachOModule mm = (com.github.unidbg.ios.MachOModule) m;
                            String p = mm.getPath();
                            String pl = p != null ? p.toLowerCase() : "";
                            if (pl.contains("substrate") || pl.contains("hookzz") || pl.contains("cydia")) {
                                continue;
                            }
                            out.add(mm);
                        }
                    } catch (Throwable ignored) {}
                    return out;
                };

                svcMap.put(svcCnt, new Arm64Svc("filtered_dyld_image_count") {
                    @Override
                    public long handle(Emulator<?> e) {
                        return cleanModsSupplier.get().size();
                    }
                });
                svcMap.put(svcName, new Arm64Svc("filtered_dyld_get_image_name") {
                    @Override
                    public long handle(Emulator<?> e) {
                        int idx = e.getContext().getIntArg(0);
                        java.util.List<com.github.unidbg.ios.MachOModule> mods = cleanModsSupplier.get();
                        if (idx < 0 || idx >= mods.size()) return 0L;
                        return mods.get(idx).createPathMemory(e.getSvcMemory()).peer;
                    }
                });
                final java.util.concurrent.atomic.AtomicInteger hdrLogCnt = new java.util.concurrent.atomic.AtomicInteger();
                svcMap.put(svcHdr, new Arm64Svc("filtered_dyld_get_image_header") {
                    @Override
                    public long handle(Emulator<?> e) {
                        int idx = e.getContext().getIntArg(0);
                        java.util.List<com.github.unidbg.ios.MachOModule> mods = cleanModsSupplier.get();
                        if (idx < 0 || idx >= mods.size()) return 0L;
                        com.github.unidbg.ios.MachOModule mm = mods.get(idx);
                        if (hdrLogCnt.incrementAndGet() <= 30) {
                            System.out.printf("[DIAG-DYLD-HDR] idx=%d mod=%s hdr=0x%x slide=0x%x base=0x%x%n",
                                idx, mm.name, mm.machHeader, mm.slide, mm.base);
                        }
                        return mm.machHeader;
                    }
                });
                svcMap.put(svcSlide, new Arm64Svc("filtered_dyld_get_image_vmaddr_slide") {
                    @Override
                    public long handle(Emulator<?> e) {
                        int idx = e.getContext().getIntArg(0);
                        java.util.List<com.github.unidbg.ios.MachOModule> mods = cleanModsSupplier.get();
                        if (idx < 0 || idx >= mods.size()) return 0L;
                        com.github.unidbg.ios.MachOModule mm = mods.get(idx);
                        if (hdrLogCnt.get() <= 30) {
                            System.out.printf("[DIAG-DYLD-SLIDE] idx=%d mod=%s slide=0x%x%n", idx, mm.name, mm.slide);
                        }
                        return mm.slide;
                    }
                });
                // Print Grace module info specifically
                Module graceM = emu.getMemory().findModule("Grace");
                if (graceM instanceof com.github.unidbg.ios.MachOModule) {
                    com.github.unidbg.ios.MachOModule gm = (com.github.unidbg.ios.MachOModule) graceM;
                    System.out.printf("[DIAG-GRACE-MOD] name=%s path=%s base=0x%x size=0x%x hdr=0x%x slide=0x%x%n",
                        gm.name, gm.getPath(), gm.base, gm.size, gm.machHeader, gm.slide);
                }
                System.out.println("[DIAG-DYLD] replaced ARMSvcMemory svcMap entries for _dyld_* cleanly");
            } catch (Throwable dt) {
                System.out.println("[DIAG-DYLD] err: " + dt);
            }
            // 3. Hook badger_register_feature_collector (0x100535458)
            hz.replace(0x100535458L, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> e, long originFunction) {
                    int fid = e.getContext().getIntArg(0);
                    long cb = e.getContext().getLongArg(1);
                    System.out.printf("[DIAG-REG] register_feature fid=%d cb=0x%x%n", fid, cb);
                    return HookStatus.RET(e, originFunction);
                }
            });
            // 3b. Non-invasive CodeHooks on 1005 VMP bridges & crashing function 0x100ff1aec (zero code patching!)
            final java.util.concurrent.atomic.AtomicInteger vmpCallCnt = new java.util.concurrent.atomic.AtomicInteger();
            for (final long bridgeAddr : new long[]{0x100fa2294L, 0x101061608L, 0x100fa3ad0L}) {
                emu.getBackend().hook_add_new(new CodeHook() {
                    @Override
                    public void hook(Backend backend, long address, int size, Object user) {
                        int n = vmpCallCnt.incrementAndGet();
                        if (n <= 80) {
                            EditableArm64RegisterContext ctx = emu.getContext();
                            long target = ctx.getXLong(0);
                            long argStruct = ctx.getXLong(1);
                            long sp = ctx.getStackPointer().peer;
                            long a0 = 0L, a1 = 0L, a2 = 0L;
                            if (argStruct > 0x10000L) {
                                try {
                                    UnidbgPointer ap = UnidbgPointer.pointer(emu, argStruct);
                                    a0 = ap.getLong(0);
                                    a1 = ap.getLong(8);
                                    a2 = ap.getLong(16);
                                } catch (Throwable ignored) {}
                            }
                            Module tm = emu.getMemory().findModuleByAddress(target);
                            String tdesc = tm != null ? (tm.name + "+0x" + Long.toHexString(target - tm.base)) : ("0x" + Long.toHexString(target));
                            Module a0m = emu.getMemory().findModuleByAddress(a0);
                            String a0desc = a0m != null ? (" (" + a0m.name + "+0x" + Long.toHexString(a0 - a0m.base) + ")") : "";
                            System.out.printf("[DIAG-VMP-BRIDGE #%02d] via=0x%x sp=0x%x target=0x%x(%s) argStruct=0x%x [0]=0x%x%s [8]=0x%x [16]=0x%x%n",
                                n, bridgeAddr, sp, target, tdesc, argStruct, a0, a0desc, a1, a2);
                        }
                    }
                    @Override public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {}
                    @Override public void detach() {}
                }, bridgeAddr, bridgeAddr, null);
            }
            emu.getBackend().hook_add_new(new CodeHook() {
                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    EditableArm64RegisterContext ctx = emu.getContext();
                    long fn = ctx.getXLong(0);
                    String insns = "";
                    try {
                        UnidbgPointer p = UnidbgPointer.pointer(emu, fn);
                        insns = String.format("%08x %08x %08x %08x", p.getInt(0), p.getInt(4), p.getInt(8), p.getInt(12));
                    } catch (Throwable ignored) {}
                    System.out.printf("[DIAG-1005-CALL] 0x100ff1aec(x0=0x%x) insns=[%s]%n", fn, insns);
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {}
                @Override public void detach() {}
            }, 0x100ff1aecL, 0x100ff1aecL, null);
            emu.getBackend().hook_add_new(new CodeHook() {
                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    EditableArm64RegisterContext ctx = emu.getContext();
                    long sp = ctx.getStackPointer().peer;
                    int ret = UnidbgPointer.pointer(emu, sp).getByte(8) & 0xff;
                    long arg0 = UnidbgPointer.pointer(emu, sp).getLong(0);
                    System.out.printf("[DIAG-1005-RET] 0x100ff1aec(0x%x) -> %d%n", arg0, ret);
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {}
                @Override public void detach() {}
            }, 0x100ff1bccL, 0x100ff1bccL, null);
            emu.getBackend().hook_add_new(new CodeHook() {
                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    EditableArm64RegisterContext ctx = emu.getContext();
                    int res = UnidbgPointer.pointer(emu, ctx.getStackPointer().peer).getInt(8);
                    System.out.printf("[DIAG-1005-MASK] 0x100fa2158 -> %d (0x%x)%n", res, res);
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {}
                @Override public void detach() {}
            }, 0x100fa2264L, 0x100fa2264L, null);
            // Keep only register_feature + free() plaintext sniffer (don't hook 31/32)
            System.out.println("[DIAG-HOOK] installed register_feature probe");
            // 3. Lightweight heap sniff during collect to catch pre-encryption plaintext buffers before free()!
            Module libc = emu.getMemory().findModule("libsystem_malloc.dylib");
            if (libc == null) libc = emu.getMemory().findModule("libsystem_c.dylib");
            if (libc != null) {
                Symbol freeSym = libc.findSymbolByName("_free", true);
                if (freeSym != null) {
                    final java.util.concurrent.atomic.AtomicInteger freeDumpCnt = new java.util.concurrent.atomic.AtomicInteger();
                    hz.replace(freeSym.getAddress(), new ReplaceCallback() {
                        @Override
                        public HookStatus onCall(Emulator<?> e, long originFunction) {
                            if (sniffRound2.get()) {
                                long p = e.getContext().getLongArg(0);
                                if (p != 0L) {
                                    try {
                                        byte[] b = e.getBackend().mem_read(p, 4096);
                                        if (b[0] == '{' && b[1] == '"' && b[2] == 'v' && b[3] == '"') {
                                            int nulPos = b.length;
                                            for (int i = 0; i < b.length; i++) {
                                                if (b[i] == 0) { nulPos = i; break; }
                                            }
                                            String txt = new String(b, 0, nulPos, java.nio.charset.StandardCharsets.UTF_8);
                                            System.out.printf("[DIAG-PLAINTEXT-JSON] ptr=0x%x len=%d json=%s%n", p, nulPos, txt);
                                        }
                                    } catch (Throwable ignored) {}
                                }
                            }
                            return HookStatus.RET(e, originFunction);
                        }
                    });
                    System.out.println("[DIAG-HOOK] installed free() buffer sniffer @ 0x" + Long.toHexString(freeSym.getAddress()));
                }
            }
        } catch (Throwable t) {
            System.out.println("[DIAG-HOOK] err: " + t);
        }
    }

    private void dumpBadgerPerfTable(Emulator<DarwinFileIO> emu, int round) {
        try {
            Module grace = emu.getMemory().findModule("Grace");
            if (grace == null) return;
            Number ret = emu.eFunc(0x112c168c8L);
            long ptr = ret != null ? ret.longValue() : 0L;
            Number errRet = emu.eFunc(0x112c16500L);
            long errPtr = errRet != null ? errRet.longValue() : 0L;
            if (errPtr != 0L) {
                String lastErr = UnidbgPointer.pointer(emu, errPtr).getString(0);
                System.out.println("[DIAG-LASTERR] round=" + round + " err=\"" + lastErr + "\"");
            }
            if (ptr == 0L) {
                System.out.println("[DIAG-PERF] round=" + round + " get_perf() returned NULL");
                return;
            }
            UnidbgPointer p = UnidbgPointer.pointer(emu, ptr);
            int count = p.getShort(0) & 0xFFFF;
            long arrPtr = p.getLong(8);
            System.out.printf("[DIAG-PERF] round=%d count=%d arr=0x%x%n", round, count, arrPtr);
            if (arrPtr != 0L && count > 0 && count < 500) {
                UnidbgPointer arr = UnidbgPointer.pointer(emu, arrPtr);
                for (int i = 0; i < count; i++) {
                    long off = i * 20L;
                    int fid = arr.getShort(off) & 0xFFFF;
                    int u2 = arr.getShort(off + 2) & 0xFFFF;
                    int u4 = arr.getInt(off + 4);
                    int waitMs = arr.getInt(off + 8);
                    int dur = arr.getInt(off + 12);
                    int fromStore = arr.getByte(off + 16) & 0xFF;
                    int pad17 = arr.getByte(off + 17) & 0xFF;
                    int pad18 = arr.getShort(off + 18) & 0xFFFF;
                    System.out.printf("[DIAG-PERF-ITEM] r=%d #%02d fid=%4d dur=%5d wait=%4d store=%d u2=%d u4=%d tail=%02x/%04x%n",
                        round, i, fid, dur, waitMs, fromStore, u2, u4, pad17, pad18);
                }
            }
            emu.eFunc(0x112c16a20L, ptr);
        } catch (Throwable t) {
            System.out.println("[DIAG-PERF] round=" + round + " err: " + t);
        }
    }

    private void installCryptoAndDeflateProbes(final Emulator<DarwinFileIO> emu) {
        try {
            IHookZz hz = HookZz.getInstance(emu);
            Module libz = emu.getMemory().findModule("libz.1.dylib");
            if (libz != null) {
                Symbol deflateSym = libz.findSymbolByName("_deflate", true);
                if (deflateSym != null) {
                    hz.replace(deflateSym.getAddress(), new ReplaceCallback() {
                        @Override
                        public HookStatus onCall(Emulator<?> e, long originFunction) {
                            long strm = e.getContext().getLongArg(0);
                            int flush = e.getContext().getIntArg(1);
                            if (strm != 0L) {
                                UnidbgPointer sp = UnidbgPointer.pointer(e, strm);
                                long nextIn = sp.getLong(0);
                                int availIn = sp.getInt(8);
                                if (availIn > 0 && availIn < 200000 && nextIn != 0L) {
                                    byte[] in = UnidbgPointer.pointer(e, nextIn).getByteArray(0, Math.min(availIn, 1024));
                                    StringBuilder sb = new StringBuilder();
                                    for (int i = 0; i < Math.min(48, in.length); i++) sb.append(String.format("%02x", in[i] & 0xFF));
                                    String txt = new String(in, java.nio.charset.StandardCharsets.UTF_8).replaceAll("[\\x00-\\x1f\\x7f-\\xff]", ".");
                                    System.out.printf("[DIAG-DEFLATE] flush=%d availIn=%d hex=%s ascii=%.180s%n", flush, availIn, sb, txt);
                                }
                            }
                            return HookStatus.RET(e, originFunction);
                        }
                    });
                    System.out.println("[DIAG-HOOK] hooked libz _deflate @ 0x" + Long.toHexString(deflateSym.getAddress()));
                }
            }
            Module cc = emu.getMemory().findModule("libcommonCrypto.dylib");
            if (cc != null) {
                Symbol ccSym = cc.findSymbolByName("_CCCrypt", true);
                if (ccSym != null) {
                    hz.replace(ccSym.getAddress(), new ReplaceCallback() {
                        @Override
                        public HookStatus onCall(Emulator<?> e, long originFunction) {
                            int op = e.getContext().getIntArg(0);
                            int alg = e.getContext().getIntArg(1);
                            int opts = e.getContext().getIntArg(2);
                            long dataIn = e.getContext().getLongArg(6);
                            long dataInLen = e.getContext().getLongArg(7);
                            String hex = "";
                            if (dataIn != 0L && dataInLen > 0 && dataInLen < 200000) {
                                byte[] b = UnidbgPointer.pointer(e, dataIn).getByteArray(0, (int) Math.min(dataInLen, 64));
                                StringBuilder sb = new StringBuilder();
                                for (byte v : b) sb.append(String.format("%02x", v & 0xFF));
                                hex = sb.toString();
                            }
                            System.out.printf("[DIAG-CCCRYPT] op=%d alg=%d opts=%d inLen=%d hex=%s%n", op, alg, opts, dataInLen, hex);
                            return HookStatus.RET(e, originFunction);
                        }
                    });
                    System.out.println("[DIAG-HOOK] hooked libcommonCrypto _CCCrypt @ 0x" + Long.toHexString(ccSym.getAddress()));
                }
            }
        } catch (Throwable t) {
            System.out.println("[DIAG-HOOK] err: " + t);
        }
    }

    private void patchConstStringSlot(Emulator<DarwinFileIO> emu, ObjC objc, long slotAddr, String strVal) {
        UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddr);
        if (slot == null) {
            return;
        }
        long cur = slot.getLong(0L);
        if (cur != 0L) {
            System.out.println("[DIAG] slot 0x" + Long.toHexString(slotAddr) + " already non-zero: 0x" + Long.toHexString(cur));
            return;
        }
        NSString s = objc.newString(strVal);
        MemoryBlock cell = emu.getMemory().malloc(8, true);
        cell.getPointer().setLong(0L, UnidbgPointer.nativeValue(s.getPointer()));
        this.memoryBlocksKeep.put(strVal, cell.getPointer().peer);
        slot.setLong(0L, cell.getPointer().peer);
        System.out.println("[DIAG] patched const slot 0x" + Long.toHexString(slotAddr) + " (" + strVal + ")");
    }

    /**
     * Mirrors the production prologue of GraceIpaEngine#generateBadgerPayload:
     * prepareBadgerCertConfig(...) + installGfCollectConfigIfPresent(objc) + pumpDueDispatchAfterBlocks(emu).
     * A throw-away RSA-2048 SPKI is generated here so the dtrait config install path is exercised
     * without needing real device key material (this is an offline diagnostic harness).
     */
    private void pumpDispatchBlocks(Emulator<DarwinFileIO> emu) {
        if (this.engineRef == null) {
            return;
        }
        try {
            Method pump = GraceIpaEngine.class.getDeclaredMethod("pumpDueDispatchAfterBlocks", Emulator.class);
            pump.setAccessible(true);
            pump.invoke(this.engineRef, emu);
        } catch (Throwable ignored) {
        }
    }

    private void applyProductionCertConfig(GraceIpaEngine engine, Emulator<DarwinFileIO> emu, ObjC objc, String deviceId) {
        try {
            KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
            rsa.initialize(2048);
            KeyPair kp = rsa.generateKeyPair();
            String b64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
            Method prep = GraceIpaEngine.class.getDeclaredMethod("prepareBadgerCertConfig", Emulator.class, ObjC.class,
                String.class, String.class, String.class, String.class, String.class, int.class, boolean.class);
            prep.setAccessible(true);
            prep.invoke(engine, emu, objc, deviceId, b64, b64, "a0", "b0", 1, true);
            Method gf = GraceIpaEngine.class.getDeclaredMethod("installGfCollectConfigIfPresent", ObjC.class);
            gf.setAccessible(true);
            Object installed = gf.invoke(engine, objc);
            Method pump = GraceIpaEngine.class.getDeclaredMethod("pumpDueDispatchAfterBlocks", Emulator.class);
            pump.setAccessible(true);
            pump.invoke(engine, emu);
            System.out.println("[DIAG-CERT] prepareBadgerCertConfig + installGfCollectConfigIfPresent(" + installed + ") + pump due blocks done");
        } catch (Throwable t) {
            System.out.println("[DIAG-CERT] production cert config skipped: " + t);
        }
    }

    private void installP256AndKeychainShims(final Emulator<DarwinFileIO> emu, final ObjC objc) {
        Module coreFoundation = emu.getMemory().findModule("CoreFoundation");
        final Symbol cfRetain = coreFoundation != null ? coreFoundation.findSymbolByName("_CFRetain", false) : null;
        NSData acObj = objc.newData(new byte[]{65, 67, 0, 1});
        final long acPeer = UnidbgPointer.nativeValue(acObj.getPointer());
        if (cfRetain != null) {
            for (int i = 0; i < 8; ++i) {
                cfRetain.call(emu, new Object[]{acPeer});
            }
        }
        // ---- pre-allocated NSData/NSString handles (created OUTSIDE any Arm64Svc.handle to avoid re-entrant emulation) ----
        final long fakePrivKeyPeer = UnidbgPointer.nativeValue(objc.newString("SecPrivKeyStub").getPointer());
        final long fakePubKeyPeer = UnidbgPointer.nativeValue(objc.newString("SecPubKeyStub").getPointer());
        if (cfRetain != null) {
            for (int r = 0; r < 8; ++r) {
                cfRetain.call(emu, new Object[]{fakePrivKeyPeer});
                cfRetain.call(emu, new Object[]{fakePubKeyPeer});
            }
        }
        final long pubKeyDataPeer;
        final long sigDataPeer;
        final int sigDataLen;
        try {
            KeyPairGenerator kpg0 = KeyPairGenerator.getInstance("EC");
            kpg0.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp0 = kpg0.generateKeyPair();
            ECPublicKey pub0 = (ECPublicKey) kp0.getPublic();
            byte[] x0 = BadgerCollectMode3DiagTest.toFixed32(pub0.getW().getAffineX().toByteArray());
            byte[] y0 = BadgerCollectMode3DiagTest.toFixed32(pub0.getW().getAffineY().toByteArray());
            byte[] unc0 = new byte[65];
            unc0[0] = 4;
            System.arraycopy(x0, 0, unc0, 1, 32);
            System.arraycopy(y0, 0, unc0, 33, 32);
            NSData pubData = objc.newData(unc0);
            pubKeyDataPeer = UnidbgPointer.nativeValue(pubData.getPointer());

            Signature initSig = Signature.getInstance("SHA256withECDSA");
            initSig.initSign(kp0.getPrivate());
            initSig.update("badger-init".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] sampleDer = initSig.sign();
            NSData sigData = objc.newData(sampleDer);
            sigDataPeer = UnidbgPointer.nativeValue(sigData.getPointer());
            sigDataLen = sampleDer.length;

            if (cfRetain != null) {
                for (int r = 0; r < 8; ++r) {
                    cfRetain.call(emu, new Object[]{pubKeyDataPeer});
                    cfRetain.call(emu, new Object[]{sigDataPeer});
                }
            }
        } catch (Throwable t) {
            throw new IllegalStateException("prealloc EC key/sig failed", t);
        }
        System.out.println("[DIAG-SEC] pre-allocated EC pubkey(65B)=0x" + Long.toHexString(pubKeyDataPeer)
            + ", DER sig(" + sigDataLen + "B)=0x" + Long.toHexString(sigDataPeer));

        this.overwriteSlot(emu, 4795298896L, "_SecAccessControlCreateWithFlags", new Arm64Svc("diag_sec_ac") {
            public long handle(Emulator<?> e) {
                return acPeer;
            }
        });
        Module sec = emu.getMemory().findModule("Security");
        if (sec != null) {
            String[] secItemSyms = new String[]{"_SecItemDelete", "_SecItemAdd", "_SecItemUpdate", "_SecItemCopyMatching"};
            for (final String symName : secItemSyms) {
                Symbol s = sec.findSymbolByName(symName);
                if (s == null) continue;
                long targetAddr = s.getAddress();
                long stubPeer = emu.getSvcMemory().registerSvc(new Arm64Svc("diag_" + symName) {
                    public long handle(Emulator<?> e) {
                        System.out.println("[DIAG-SEC] " + symName + " called");
                        if ("_SecItemCopyMatching".equals(symName)) {
                            return -25300L;
                        }
                        return 0L;
                    }
                }).peer;
                int patched = 0;
                for (long slotAddr = 4795298816L; slotAddr < 4795299328L; slotAddr += 8L) {
                    UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddr);
                    if (slot == null || slot.getLong(0L) != targetAddr) continue;
                    slot.setLong(0L, stubPeer);
                    ++patched;
                    System.out.println("[DIAG] patched Security GOT 0x" + Long.toHexString(slotAddr) + " (" + symName + ") -> 0x" + Long.toHexString(stubPeer));
                }
                if (patched != 0) continue;
                System.out.println("[DIAG] WARN: no GOT slot matched " + symName + " @ 0x" + Long.toHexString(targetAddr));
            }
        }
        this.overwriteSlot(emu, 4795299000L, "_SecItemDelete", new Arm64Svc("diag_sec_item_delete_slot") {
            public long handle(Emulator<?> e) {
                return 0L;
            }
        });
        this.overwriteSlot(emu, 4795299056L, "_SecKeyCreateRandomKey", new Arm64Svc("diag_sec_random_key") {
            public long handle(Emulator<?> e) {
                System.out.println("[DIAG-SEC] SecKeyCreateRandomKey -> privKey 0x" + Long.toHexString(fakePrivKeyPeer));
                return fakePrivKeyPeer;
            }
        });
        this.overwriteSlot(emu, 4795299032L, "_SecKeyCopyPublicKey", new Arm64Svc("diag_sec_copy_pub") {
            public long handle(Emulator<?> e) {
                System.out.println("[DIAG-SEC] SecKeyCopyPublicKey -> pubKey 0x" + Long.toHexString(fakePubKeyPeer));
                return fakePubKeyPeer;
            }
        });
        this.overwriteSlot(emu, 4795299016L, "_SecKeyCopyExternalRepresentation", new Arm64Svc("diag_sec_copy_ext") {
            public long handle(Emulator<?> e) {
                System.out.println("[DIAG-SEC] SecKeyCopyExternalRepresentation -> prealloc 65B EC pubkey 0x" + Long.toHexString(pubKeyDataPeer));
                return pubKeyDataPeer;
            }
        });
        this.overwriteSlot(emu, 4795299064L, "_SecKeyCreateSignature", new Arm64Svc("diag_sec_sign") {
            public long handle(Emulator<?> e) {
                long dataPeer = e.getContext().getLongArg(2);
                System.out.println("[DIAG-SEC] SecKeyCreateSignature dataPeer=0x" + Long.toHexString(dataPeer)
                    + " -> prealloc DER sig (" + sigDataLen + "B)");
                return sigDataPeer;
            }
        });
        // Patch Badger integrity-check addend slots for SecKeyCreateRandomKey & SecKeyCopyPublicKey
        // (left 0 by unidbg iOS 7.1 Security.framework, causing 0 - 0x102a330 = 0xfffffffffefd5cd0 crash in fid=1005)
        if (sec != null) {
            Symbol cleanSym1 = sec.findSymbolByName("_SecKeyGetTypeID", false);
            Symbol cleanSym2 = sec.findSymbolByName("_SecCertificateGetTypeID", false);
            long cleanAddr1 = cleanSym1 != null ? cleanSym1.getAddress() : sec.base + 0x1000L;
            long cleanAddr2 = cleanSym2 != null ? cleanSym2.getAddress() : cleanAddr1;
            UnidbgPointer.pointer(emu, 0x11cd9b6b0L).setLong(0, cleanAddr1 + 0x102a330L);
            UnidbgPointer.pointer(emu, 0x11cd9b6b8L).setLong(0, cleanAddr2 + 0x102a330L);
            UnidbgPointer.pointer(emu, 0x120b31050L).setLong(0, cleanAddr1 + 0x23453cL);
            UnidbgPointer.pointer(emu, 0x120b31058L).setLong(0, cleanAddr2 + 0x23453cL);
            System.out.printf("[DIAG-1005-FIX] patched +0x102a330/+0x23453c SecKey slots -> clean Security funcs 0x%x / 0x%x%n",
                cleanAddr1, cleanAddr2);
        }
    }

    private void overwriteSlot(Emulator<DarwinFileIO> emu, long slotAddr, String name, Arm64Svc svc) {
        UnidbgPointer slot = UnidbgPointer.pointer(emu, slotAddr);
        if (slot == null) {
            return;
        }
        long peer = emu.getSvcMemory().registerSvc(svc).peer;
        slot.setLong(0L, peer);
        System.out.println("[DIAG] overwrote slot 0x" + Long.toHexString(slotAddr) + " (" + name + ") -> 0x" + Long.toHexString(peer));
    }

    private static byte[] toFixed32(byte[] raw) {
        if (raw.length == 32) {
            return raw;
        }
        byte[] out = new byte[32];
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    private static File findGraceAppDir(File workDir) {
        File[] tops = workDir.listFiles(File::isDirectory);
        if (tops != null) {
            for (File top : tops) {
                File apps = new File(top, "var/containers/Bundle/Application");
                if (!apps.isDirectory()) continue;
                File[] children = apps.listFiles(File::isDirectory);
                if (children == null) continue;
                for (File c : children) {
                    File app = new File(c, "Grace.app");
                    if (app.isDirectory()) return app;
                }
            }
        }
        return null;
    }

    private static File findAppContainerDir(File workDir) {
        File[] tops = workDir.listFiles(File::isDirectory);
        if (tops != null) {
            for (File top : tops) {
                File apps = new File(top, "var/mobile/Containers/Data/Application");
                if (!apps.isDirectory()) continue;
                File[] children = apps.listFiles(File::isDirectory);
                if (children == null || children.length <= 0) continue;
                return children[0];
            }
        }
        throw new IllegalStateException("App container dir not found under " + workDir);
    }

    private static void dumpBboxFiles(File bboxDir, String tag) {
        File[] files = bboxDir.listFiles();
        System.out.println("[DIAG-BBOX] " + tag + " (" + bboxDir.getAbsolutePath() + "):");
        if (files == null || files.length == 0) {
            System.out.println("  <empty>");
            return;
        }
        Arrays.sort(files);
        for (File f : files) {
            String head = "";
            try {
                byte[] b = Files.readAllBytes(f.toPath());
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < Math.min(16, b.length); ++i) {
                    sb.append(String.format("%02x", b[i] & 0xFF));
                }
                head = sb.toString();
            } catch (Throwable throwable) {
                // empty catch block
            }
            System.out.printf("  %-25s size=%6d head16=%s%n", f.getName(), f.length(), head);
        }
    }
}
