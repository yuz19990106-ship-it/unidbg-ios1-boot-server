package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.hook.ReplaceCallback;
import com.github.unidbg.hook.hookzz.HookZz;
import com.github.unidbg.hook.hookzz.IHookZz;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.ios.DarwinEmulatorBuilder;
import com.github.unidbg.ios.DarwinResolver;
import com.github.unidbg.ios.MachOLoader;
import com.github.unidbg.ios.MachOModule;
import com.github.unidbg.ios.ipa.EmulatorConfigurator;
import com.github.unidbg.ios.ipa.IpaLoader64;
import com.github.unidbg.ios.ipa.LoadedIpa;
import com.github.unidbg.ios.objc.NSData;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcClass;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.utils.Inspector;
import lombok.SneakyThrows;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.Inflater;

public class TTEncryptService {
    private static final Logger log = LoggerFactory.getLogger(TTEncryptService.class);

    private static final AtomicInteger INSTANCE_SEQ = new AtomicInteger(0);
    private static final String AES_GCM_CLASS = "BDTGAES256GCM";
    private static final String AES_GCM_ENCRYPT_SEL = "encryptData:key:error:";
    private static final int COMPRESSION_LZFSE = 0x801;
    private static final int MAX_DECOMPRESSED_CAP = 16 * 1024 * 1024;
    private static final int MIN_SCRATCH_SIZE = 65536;

    private final UnidbgProperties props;
    private final File ipaFile;
    private final File workDir;
    private final int instanceId;
    private final ExecutorService emulatorExecutor;
    private final SecureRandom secureRandom = new SecureRandom();

    // 仅在 emulatorExecutor 单线程内创建、调用和销毁，避免 macOS Apple Silicon MAP_JIT 跨线程 SIGSEGV
    private Emulator<DarwinFileIO> graceEmulator;
    private Symbol autoreleasePoolPush;
    private Symbol autoreleasePoolPop;
    private boolean graceLoadAttempted = false;

    private Emulator<DarwinFileIO> compressionEmulator;
    private Symbol compressionDecodeSym;
    private Symbol compressionDecodeScratchSym;
    private Symbol compressionEncodeSym;
    private Symbol compressionEncodeScratchSym;

    @SneakyThrows
    public TTEncryptService(UnidbgProperties unidbgProperties) {
        if (unidbgProperties == null) {
            throw new IllegalArgumentException("unidbgProperties must not be null");
        }
        String ipaPath = unidbgProperties.getIpaPath();
        if (ipaPath == null || ipaPath.trim().isEmpty()) {
            throw new IllegalArgumentException("ipaPath must not be empty");
        }
        this.props = unidbgProperties.copy();
        this.ipaFile = new File(ipaPath);
        if (!ipaFile.isFile()) {
            throw new IllegalArgumentException("ipaPath not found: " + ipaFile.getAbsolutePath());
        }
        this.instanceId = INSTANCE_SEQ.incrementAndGet();
        this.workDir = new File(System.getProperty("java.io.tmpdir"), "unidbg-ios-grace-" + instanceId);
        this.emulatorExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "unidbg-ttencrypt-" + instanceId);
            t.setDaemon(true);
            return t;
        });
        log.info("TTEncryptService[{}] initialized (IPA: {}, lazy native load enabled)",
            instanceId, ipaFile.getName());
    }

    private <T> T runOnEmulatorThread(Callable<T> task) {
        try {
            return emulatorExecutor.submit(task).get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException("Emulator task interrupted", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new RuntimeException(cause != null ? cause.getMessage() : e.getMessage(), cause);
        }
    }

    private Emulator<DarwinFileIO> ensureGraceEmulator() {
        if (graceEmulator != null || graceLoadAttempted) {
            return graceEmulator;
        }
        graceLoadAttempted = true;
        try {
            workDir.mkdirs();
            IpaLoader64 loader = new IpaLoader64(ipaFile, workDir);
            if (props.isDynarmic()) {
                loader.addBackendFactory(new DynarmicFactory(true));
            } else {
                loader.addBackendFactory(new Unicorn2Factory(true));
            }

            // 仅按需加载加密相关的轻量 framework，跳过百兆级地图/音视频/业务动态库
            LoadedIpa loaded = loader.load(new EmulatorConfigurator() {
                @Override
                public void configure(Emulator<DarwinFileIO> emulator, String executableBundlePath,
                                      File rootDir, String bundleIdentifier) {
                    MachOLoader mem = (MachOLoader) emulator.getMemory();
                    mem.setObjcRuntime(true);
                    // 先开启 callInitFunction 让系统库（libSystem / libobjc / Security）完成初始化
                    mem.setCallInitFunction(true);
                }

                @Override
                public void onExecutableLoaded(Emulator<DarwinFileIO> emulator, MachOModule executable) {
                    // 在 MachOLoader.onExecutableLoaded 执行主程序静态构造前关闭，跳过 Grace 自身的初始化函数
                    ((MachOLoader) emulator.getMemory()).setCallInitFunction(false);
                    log.info("Grace loaded in TTEncryptService[{}], base=0x{}",
                        instanceId, Long.toHexString(executable.base));
                }
            }, "boringssl", "isecgm", "LogTransport");

            graceEmulator = loaded.getEmulator();
            Module libobjc = graceEmulator.getMemory().findModule("libobjc.A.dylib");
            if (libobjc != null) {
                autoreleasePoolPush = libobjc.findSymbolByName("_objc_autoreleasePoolPush");
                autoreleasePoolPop = libobjc.findSymbolByName("_objc_autoreleasePoolPop");
            }
            installRandomHooks(graceEmulator);
            log.info("TTEncryptService[{}] Grace ObjC runtime ready (version={})",
                instanceId, loaded.getBundleVersion());
        } catch (Exception e) {
            log.warn("TTEncryptService[{}] failed to initialize Grace emulator, will use Java fallback: {}",
                instanceId, e.getMessage());
            graceEmulator = null;
        }
        return graceEmulator;
    }

    private void installRandomHooks(Emulator<DarwinFileIO> emulator) {
        try {
            IHookZz hookZz = HookZz.getInstance(emulator);
            // 为 SecRandomCopyBytes / RAND_bytes 提供确定性可用的安全随机源，避免未初始化系统服务导致失败
            Symbol secRandom = emulator.getMemory().findModule("Security") != null
                ? emulator.getMemory().findModule("Security").findSymbolByName("_SecRandomCopyBytes")
                : null;
            if (secRandom != null) {
                hookZz.replace(secRandom, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> emu, long originFunction) {
                        EditableArm64RegisterContext ctx = emu.getContext();
                        int count = ctx.getIntArg(1);
                        UnidbgPointer bytesPtr = ctx.getPointerArg(2);
                        if (bytesPtr != null && count > 0 && count <= 4096) {
                            byte[] rnd = new byte[count];
                            secureRandom.nextBytes(rnd);
                            bytesPtr.write(rnd);
                        }
                        ctx.setXLong(0, 0L);
                        return HookStatus.LR(emu, 0L);
                    }
                });
            }
            Module boringssl = emulator.getMemory().findModule("boringssl");
            Symbol randBytes = boringssl != null ? boringssl.findSymbolByName("_RAND_bytes") : null;
            if (randBytes != null) {
                hookZz.replace(randBytes, new ReplaceCallback() {
                    @Override
                    public HookStatus onCall(Emulator<?> emu, long originFunction) {
                        EditableArm64RegisterContext ctx = emu.getContext();
                        UnidbgPointer bufPtr = ctx.getPointerArg(0);
                        int len = ctx.getIntArg(1);
                        if (bufPtr != null && len > 0 && len <= 4096) {
                            byte[] rnd = new byte[len];
                            secureRandom.nextBytes(rnd);
                            bufPtr.write(rnd);
                        }
                        ctx.setXLong(0, 1L);
                        return HookStatus.LR(emu, 1L);
                    }
                });
            }
        } catch (Exception e) {
            log.debug("Optional RNG hook setup skipped: {}", e.getMessage());
        }
    }

    private Emulator<DarwinFileIO> ensureCompressionEmulator() {
        if (compressionEmulator != null) {
            return compressionEmulator;
        }
        File compWorkDir = new File(workDir, "compression");
        compWorkDir.mkdirs();
        DarwinEmulatorBuilder builder = DarwinEmulatorBuilder.for64Bit();
        builder.setRootDir(compWorkDir);
        if (props.isDynarmic()) {
            builder.addBackendFactory(new DynarmicFactory(true));
        } else {
            builder.addBackendFactory(new Unicorn2Factory(true));
        }
        Emulator<DarwinFileIO> emu = builder.build();
        MachOLoader memory = (MachOLoader) emu.getMemory();
        memory.setLibraryResolver(new DarwinResolver());
        memory.setObjcRuntime(false);
        memory.setCallInitFunction(false);

        Module libcompression = memory.dlopen("/usr/lib/libcompression.dylib", false);
        if (libcompression == null) {
            try {
                emu.close();
            } catch (IOException ignored) {
            }
            throw new IllegalStateException("Failed to load /usr/lib/libcompression.dylib");
        }
        compressionDecodeSym = libcompression.findSymbolByName("_compression_decode_buffer");
        compressionDecodeScratchSym = libcompression.findSymbolByName("_compression_decode_scratch_buffer_size");
        compressionEncodeSym = libcompression.findSymbolByName("_compression_encode_buffer");
        compressionEncodeScratchSym = libcompression.findSymbolByName("_compression_encode_scratch_buffer_size");
        if (compressionDecodeSym == null) {
            try {
                emu.close();
            } catch (IOException ignored) {
            }
            throw new IllegalStateException("_compression_decode_buffer symbol not found in libcompression.dylib");
        }
        compressionEmulator = emu;
        log.info("TTEncryptService[{}] libcompression ready @ 0x{}",
            instanceId, Long.toHexString(compressionDecodeSym.getAddress()));
        return compressionEmulator;
    }

    public byte[] ttEncrypt(String body) {
        byte[] input = body != null ? body.getBytes(StandardCharsets.UTF_8) : new byte[0];
        if (props.isVerbose()) {
            Inspector.inspect(input, "ttEncrypt input");
        }

        byte[] nativeResult = runOnEmulatorThread(() -> tryNativeObjcEncrypt(input));
        if (nativeResult != null && nativeResult.length > 0) {
            return nativeResult;
        }

        log.debug("使用 Java AES-256-GCM 实现生成 ttEncrypt 载荷");
        return javaAesGcmEncrypt(input);
    }

    /**
     * 通过 ObjC Runtime 动态查找并调用 +[BDTGAES256GCM encryptData:key:error:]，
     * 兼容豆包 11.x / 16.x 等不同版本 IPA，不再依赖硬编码函数地址。
     */
    private byte[] tryNativeObjcEncrypt(byte[] input) {
        if (input.length == 0) {
            // BDTGAES256GCM 对空 NSData 可能直接返回 nil，空输入交由标准 AES-GCM 处理以确保往返一致
            return null;
        }
        Emulator<DarwinFileIO> emulator = ensureGraceEmulator();
        if (emulator == null) {
            return null;
        }

        long pool = 0L;
        try {
            if (autoreleasePoolPush != null) {
                pool = autoreleasePoolPush.call(emulator).longValue();
            }

            ObjC objc = ObjC.getInstance(emulator);
            ObjcClass cls = objc.getClass(AES_GCM_CLASS);
            if (cls == null) {
                log.debug("{} class not found in Grace binary", AES_GCM_CLASS);
                return null;
            }

            byte[] key = new byte[32];
            NSData inputData = objc.newData(input);
            NSData keyData = objc.newData(key);

            ObjcObject resultObj = cls.callObjc(AES_GCM_ENCRYPT_SEL, inputData, keyData, null);
            if (resultObj == null) {
                log.debug("+[{} {}] returned nil", AES_GCM_CLASS, AES_GCM_ENCRYPT_SEL);
                return null;
            }

            NSData outData = resultObj.toNSData();
            byte[] encrypted = outData != null ? outData.getBytes() : null;
            if (encrypted != null && encrypted.length > 0) {
                log.info("✓ 加密成功（Grace ObjC {}）！输出长度: {}", AES_GCM_CLASS, encrypted.length);
                if (props.isVerbose()) {
                    Inspector.inspect(encrypted, "Grace ObjC 加密输出");
                }
                return encrypted;
            }
        } catch (Exception e) {
            log.debug("Grace ObjC {} 调用未完成，回退 Java 实现: {}", AES_GCM_CLASS, e.getMessage());
        } finally {
            if (pool != 0L && autoreleasePoolPop != null) {
                try {
                    autoreleasePoolPop.call(emulator, pool);
                } catch (Exception ignored) {
                }
            }
        }
        return null;
    }

    /**
     * 纯 Java 实现的 AES-256-GCM 加密
     * 输出格式：[2字节头部 0x01BD] + [12字节IV] + [4字节填充] + [密文+16字节GCM TAG]
     */
    private byte[] javaAesGcmEncrypt(byte[] plaintext) {
        try {
            byte[] key = new byte[32];
            byte[] iv = new byte[12];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(128, iv);

            cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);
            byte[] ciphertext = cipher.doFinal(plaintext);

            byte[] result = new byte[2 + 16 + ciphertext.length];
            result[0] = 0x01;
            result[1] = (byte) 0xBD;
            System.arraycopy(iv, 0, result, 2, 12);
            System.arraycopy(ciphertext, 0, result, 18, ciphertext.length);

            log.info("✓ 加密成功（Java AES-256-GCM）！输出长度: {}", result.length);
            if (props.isVerbose()) {
                Inspector.inspect(result, "Java AES-GCM 输出");
            }
            return result;
        } catch (Exception e) {
            log.error("Java AES-GCM 加密失败: {}", e.getMessage(), e);
            throw new IllegalStateException("AES-GCM encrypt failed: " + e.getMessage(), e);
        }
    }

    /**
     * 解密 ttEncrypt 输出的字节序列。
     * 优先支持 [0x01BD + 12字节IV + 4字节填充 + 密文+TAG] 格式；若为原生 BDTGAES256GCM 输出则同步支持 ObjC 解密。
     */
    public byte[] ttDecrypt(byte[] encrypted) {
        if (encrypted == null || encrypted.length < 16) {
            throw new IllegalArgumentException("encrypted data too short: " + (encrypted == null ? 0 : encrypted.length));
        }

        if (encrypted.length >= 18 + 16 && encrypted[0] == 0x01 && (encrypted[1] & 0xFF) == 0xBD) {
            try {
                byte[] iv = new byte[12];
                System.arraycopy(encrypted, 2, iv, 0, 12);

                int cipherLen = encrypted.length - 18;
                byte[] ciphertext = new byte[cipherLen];
                System.arraycopy(encrypted, 18, ciphertext, 0, cipherLen);

                byte[] key = new byte[32];
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
                byte[] plaintext = cipher.doFinal(ciphertext);

                log.info("✓ 解密成功！输出长度: {}", plaintext.length);
                if (props.isVerbose()) {
                    Inspector.inspect(plaintext, "ttDecrypt 输出");
                }
                return plaintext;
            } catch (Exception e) {
                // 若头部恰好相同但由原生不同布局生成，继续尝试原生解密
                log.debug("Java AES-GCM 解密未匹配，尝试原生 BDTGAES256GCM 解密: {}", e.getMessage());
            }
        }

        byte[] nativeDecrypted = runOnEmulatorThread(() -> tryNativeObjcDecrypt(encrypted));
        if (nativeDecrypted != null) {
            return nativeDecrypted;
        }

        if (encrypted[0] != 0x01 || (encrypted[1] & 0xFF) != 0xBD) {
            throw new IllegalArgumentException(String.format("invalid header: %02X%02X", encrypted[0], encrypted[1] & 0xFF));
        }
        throw new RuntimeException("decrypt failed");
    }

    private byte[] tryNativeObjcDecrypt(byte[] encrypted) {
        Emulator<DarwinFileIO> emulator = ensureGraceEmulator();
        if (emulator == null) {
            return null;
        }
        long pool = 0L;
        try {
            if (autoreleasePoolPush != null) {
                pool = autoreleasePoolPush.call(emulator).longValue();
            }
            ObjC objc = ObjC.getInstance(emulator);
            ObjcClass cls = objc.getClass(AES_GCM_CLASS);
            if (cls == null) {
                return null;
            }
            byte[] key = new byte[32];
            NSData encData = objc.newData(encrypted);
            NSData keyData = objc.newData(key);
            ObjcObject resultObj = cls.callObjc("decryptData:key:error:", encData, keyData, null);
            if (resultObj == null) {
                return null;
            }
            NSData plainData = resultObj.toNSData();
            return plainData != null ? plainData.getBytes() : null;
        } catch (Exception e) {
            log.debug("Grace ObjC decryptData failed: {}", e.getMessage());
            return null;
        } finally {
            if (pool != 0L && autoreleasePoolPop != null) {
                try {
                    autoreleasePoolPop.call(emulator, pool);
                } catch (Exception ignored) {
                }
            }
        }
    }

    /**
     * 解密 tc 协议格式的数据
     * 格式：[2字节头部 "tc" 0x7463] + [2字节版本 0x0510] + [4字节元数据] + [bvx2/lzfse 压缩数据]
     */
    public byte[] tcDecrypt(byte[] encrypted) {
        if (encrypted == null || encrypted.length <= 8) {
            throw new IllegalArgumentException("tc data too short: " + (encrypted == null ? 0 : encrypted.length));
        }

        int magic = ((encrypted[0] & 0xFF) << 8) | (encrypted[1] & 0xFF);
        if (magic != 0x7463) {
            throw new IllegalArgumentException(String.format("invalid tc header: 0x%04X (expected 0x7463)", magic));
        }

        int version = ((encrypted[2] & 0xFF) << 8) | (encrypted[3] & 0xFF);
        long metadata = ((encrypted[4] & 0xFFL) << 24)
            | ((encrypted[5] & 0xFFL) << 16)
            | ((encrypted[6] & 0xFFL) << 8)
            | (encrypted[7] & 0xFFL);
        log.debug("tc protocol version: 0x{}, metadata: {}", Integer.toHexString(version), metadata);

        byte[] compressed = new byte[encrypted.length - 8];
        System.arraycopy(encrypted, 8, compressed, 0, compressed.length);

        try {
            return decompressBVX2(compressed);
        } catch (Exception e) {
            log.warn("libcompression failed, trying Java Inflater: {}", e.getMessage());
            return decompressWithJavaInflater(compressed);
        }
    }

    public byte[] decompressBVX2(byte[] bvx2Data) {
        if (bvx2Data == null || bvx2Data.length == 0) {
            throw new IllegalArgumentException("bvx2Data must not be empty");
        }
        return runOnEmulatorThread(() -> decompressWithLibcompression(bvx2Data));
    }

    public byte[] compressBVX2(byte[] rawData) {
        if (rawData == null || rawData.length == 0) {
            throw new IllegalArgumentException("rawData must not be empty");
        }
        return runOnEmulatorThread(() -> compressWithLibcompression(rawData));
    }

    private int queryDecodeScratchSize(Emulator<DarwinFileIO> emulator, int algorithm) {
        if (compressionDecodeScratchSym != null) {
            try {
                int queried = emulator.eFunc(compressionDecodeScratchSym.getAddress(), algorithm).intValue();
                if (queried > 0) {
                    return Math.max(queried, MIN_SCRATCH_SIZE);
                }
            } catch (Exception e) {
                log.debug("Failed to query decode scratch size for 0x{}: {}", Integer.toHexString(algorithm), e.getMessage());
            }
        }
        return MIN_SCRATCH_SIZE;
    }

    /**
     * 使用 Apple libcompression.dylib 在受控单线程模拟器中解压数据
     */
    private byte[] decompressWithLibcompression(byte[] compressed) {
        Emulator<DarwinFileIO> emulator = ensureCompressionEmulator();
        long decodeFunc = compressionDecodeSym.getAddress();

        int[] algorithms = {
            COMPRESSION_LZFSE, // 0x801 (2049): LZFSE / LZVN (bvx2 / bvxn / bvx1)
            0x205,             // COMPRESSION_ZLIB
            0x100,             // COMPRESSION_LZ4
            0x306,             // COMPRESSION_LZMA
            0x702              // COMPRESSION_LZBITMAP
        };

        MemoryBlock compressedBlock = null;
        try {
            compressedBlock = emulator.getMemory().malloc(compressed.length, true);
            UnidbgPointer compressedPtr = compressedBlock.getPointer();
            compressedPtr.write(compressed);

            for (int algorithm : algorithms) {
                int scratchSize = queryDecodeScratchSize(emulator, algorithm);
                int dstCapacity = (int) Math.min((long) MAX_DECOMPRESSED_CAP,
                    Math.max((long) compressed.length * 32L, 65536L));

                while (dstCapacity <= MAX_DECOMPRESSED_CAP) {
                    MemoryBlock decompressedBlock = null;
                    MemoryBlock scratchBlock = null;
                    try {
                        decompressedBlock = emulator.getMemory().malloc(dstCapacity, true);
                        scratchBlock = emulator.getMemory().malloc(scratchSize, true);

                        Number ret = emulator.eFunc(decodeFunc,
                            decompressedBlock.getPointer().peer, (long) dstCapacity,
                            compressedPtr.peer, (long) compressed.length,
                            scratchBlock.getPointer().peer,
                            algorithm);

                        long decodedLong = ret.longValue();
                        if (decodedLong > 0 && decodedLong < dstCapacity) {
                            int decompressedSize = (int) decodedLong;
                            byte[] decompressed = decompressedBlock.getPointer().getByteArray(0, decompressedSize);
                            log.info("✓ libcompression 解压成功！算法: 0x{}, 原始大小: {}, 解压后: {}",
                                Integer.toHexString(algorithm), compressed.length, decompressedSize);
                            if (props.isVerbose()) {
                                Inspector.inspect(decompressed, "libcompression 解压输出");
                            }
                            return decompressed;
                        }
                        if (decodedLong == dstCapacity && dstCapacity < MAX_DECOMPRESSED_CAP) {
                            // 输出恰好填满缓冲区，可能被截断，扩容重试
                            dstCapacity = (int) Math.min((long) MAX_DECOMPRESSED_CAP, (long) dstCapacity * 4L);
                            continue;
                        }
                        break;
                    } catch (Exception e) {
                        log.debug("Algorithm 0x{} failed: {}", Integer.toHexString(algorithm), e.getMessage());
                        break;
                    } finally {
                        if (decompressedBlock != null) {
                            decompressedBlock.free();
                        }
                        if (scratchBlock != null) {
                            scratchBlock.free();
                        }
                    }
                }
            }
            throw new RuntimeException("All decompression algorithms failed");
        } catch (Exception e) {
            log.error("libcompression 解压失败: {}", e.getMessage());
            throw new RuntimeException("tc decrypt failed: " + e.getMessage(), e);
        } finally {
            if (compressedBlock != null) {
                compressedBlock.free();
            }
        }
    }

    private byte[] compressWithLibcompression(byte[] rawData) {
        Emulator<DarwinFileIO> emulator = ensureCompressionEmulator();
        if (compressionEncodeSym == null) {
            throw new IllegalStateException("_compression_encode_buffer symbol not found in libcompression.dylib");
        }
        int scratchSize = MIN_SCRATCH_SIZE;
        if (compressionEncodeScratchSym != null) {
            int queried = emulator.eFunc(compressionEncodeScratchSym.getAddress(), COMPRESSION_LZFSE).intValue();
            if (queried > 0) {
                scratchSize = Math.max(queried, MIN_SCRATCH_SIZE);
            }
        }

        int dstCapacity = Math.max(rawData.length + 4096, 65536);
        MemoryBlock srcBlock = null;
        MemoryBlock dstBlock = null;
        MemoryBlock scratchBlock = null;
        try {
            srcBlock = emulator.getMemory().malloc(rawData.length, true);
            dstBlock = emulator.getMemory().malloc(dstCapacity, true);
            scratchBlock = emulator.getMemory().malloc(scratchSize, true);
            srcBlock.getPointer().write(rawData);

            Number ret = emulator.eFunc(compressionEncodeSym.getAddress(),
                dstBlock.getPointer().peer, (long) dstCapacity,
                srcBlock.getPointer().peer, (long) rawData.length,
                scratchBlock.getPointer().peer,
                COMPRESSION_LZFSE);

            int encodedSize = ret.intValue();
            if (encodedSize <= 0 || encodedSize > dstCapacity) {
                throw new RuntimeException("compression_encode_buffer returned " + encodedSize);
            }
            return dstBlock.getPointer().getByteArray(0, encodedSize);
        } finally {
            if (srcBlock != null) {
                srcBlock.free();
            }
            if (dstBlock != null) {
                dstBlock.free();
            }
            if (scratchBlock != null) {
                scratchBlock.free();
            }
        }
    }

    /**
     * 使用 Java 原生 Inflater 流式解压（回退方案，防止超过 10 倍压缩比截断或句柄泄漏）
     */
    private byte[] decompressWithJavaInflater(byte[] compressed) {
        Inflater inflater = new Inflater(true);
        try {
            inflater.setInput(compressed);
            ByteArrayOutputStream bos = new ByteArrayOutputStream(Math.max(compressed.length * 4, 256));
            byte[] buffer = new byte[4096];
            while (!inflater.finished()) {
                int count = inflater.inflate(buffer);
                if (count == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) {
                        break;
                    }
                } else {
                    bos.write(buffer, 0, count);
                    if (bos.size() > MAX_DECOMPRESSED_CAP) {
                        throw new IllegalStateException("Decompressed output exceeds safety cap");
                    }
                }
            }
            byte[] result = bos.toByteArray();
            if (result.length == 0) {
                throw new RuntimeException("Inflater produced empty output");
            }
            log.info("Java Inflater 解压成功，原始大小: {}, 解压后: {}", compressed.length, result.length);
            return result;
        } catch (Exception e) {
            log.error("Java Inflater 解压失败", e);
            throw new RuntimeException("Decompression failed: " + e.getMessage(), e);
        } finally {
            inflater.end();
        }
    }

    public void destroy() throws IOException {
        if (!emulatorExecutor.isShutdown()) {
            try {
                emulatorExecutor.submit(() -> {
                    if (graceEmulator != null) {
                        try {
                            graceEmulator.close();
                        } catch (IOException e) {
                            log.warn("Failed to close graceEmulator", e);
                        } finally {
                            graceEmulator = null;
                        }
                    }
                    if (compressionEmulator != null) {
                        try {
                            compressionEmulator.close();
                        } catch (IOException e) {
                            log.warn("Failed to close compressionEmulator", e);
                        } finally {
                            compressionEmulator = null;
                        }
                    }
                }).get();
            } catch (Exception e) {
                log.warn("Error while closing emulators in TTEncryptService[{}]", instanceId, e);
            } finally {
                emulatorExecutor.shutdown();
            }
        }
        FileUtils.deleteQuietly(workDir);
    }
}
