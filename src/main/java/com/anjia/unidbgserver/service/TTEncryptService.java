package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.DarwinEmulatorBuilder;
import com.github.unidbg.ios.DarwinResolver;
import com.github.unidbg.ios.MachOLoader;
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

/**
 * TTEncrypt 与 libcompression (BVX2 / LZFSE / tc) 服务。
 *
 * 原生 16.0.0 IPA 路径：
 * - 非空明文通过 GraceIpaEngine 调用 +[BDTGAES256GCM encryptData:key:error:] / +[BDTGAES256GCM decryptData:key:error:]（输出头部 0xBD01）
 * - LZFSE / BVX2 / tc 协议通过 Apple /usr/lib/libcompression.dylib 原生符号加解压
 */
public class TTEncryptService {
    private static final Logger log = LoggerFactory.getLogger(TTEncryptService.class);

    private static final AtomicInteger INSTANCE_SEQ = new AtomicInteger(0);
    private static final int COMPRESSION_LZFSE = 0x801;
    private static final int MAX_DECOMPRESSED_CAP = 16 * 1024 * 1024;
    private static final int MIN_SCRATCH_SIZE = 65536;

    private final UnidbgProperties props;
    private final GraceIpaEngine graceIpaEngine;
    private final boolean ownsEngine;
    private final File workDir;
    private final int instanceId;
    private final ExecutorService compressionExecutor;
    private final SecureRandom secureRandom = new SecureRandom();

    private Emulator<DarwinFileIO> compressionEmulator;
    private Symbol compressionDecodeSym;
    private Symbol compressionDecodeScratchSym;
    private Symbol compressionEncodeSym;
    private Symbol compressionEncodeScratchSym;

    @SneakyThrows
    public TTEncryptService(UnidbgProperties unidbgProperties) {
        this(unidbgProperties, null, true);
    }

    @SneakyThrows
    public TTEncryptService(UnidbgProperties unidbgProperties, GraceIpaEngine sharedEngine, boolean ownsEngine) {
        if (unidbgProperties == null) {
            throw new IllegalArgumentException("unidbgProperties must not be null");
        }
        this.props = unidbgProperties.copy();
        this.instanceId = INSTANCE_SEQ.incrementAndGet();
        if (sharedEngine != null) {
            this.graceIpaEngine = sharedEngine;
            this.ownsEngine = ownsEngine;
        } else {
            UnidbgProperties engineProps = this.props.copy();
            engineProps.setPreload(false);
            this.graceIpaEngine = new GraceIpaEngine(engineProps);
            this.ownsEngine = true;
        }
        this.workDir = new File(System.getProperty("java.io.tmpdir"), "unidbg-ios-comp-" + instanceId);
        this.compressionExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "unidbg-libcompression-" + instanceId);
            t.setDaemon(true);
            return t;
        });
        log.info("[UNIDBG-TRACE][TTEncrypt#{}][INIT] sharedEngineId={} ownsEngine={} ipaAvailable={}",
            instanceId, this.graceIpaEngine.getEngineId(), this.ownsEngine, this.graceIpaEngine.isIpaAvailable());
    }

    private <T> T runOnCompressionThread(Callable<T> task) {
        try {
            return compressionExecutor.submit(task).get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException("Compression emulator task interrupted", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new RuntimeException(cause != null ? cause.getMessage() : e.getMessage(), cause);
        }
    }

    private Emulator<DarwinFileIO> ensureCompressionEmulator() {
        if (compressionEmulator != null) {
            return compressionEmulator;
        }
        long t0 = System.currentTimeMillis();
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
        log.info("[UNIDBG-TRACE][LibCompression#{}][LOAD-READY] decode=0x{} encode=0x{} loadMs={}",
            instanceId,
            Long.toHexString(compressionDecodeSym.getAddress()),
            compressionEncodeSym != null ? Long.toHexString(compressionEncodeSym.getAddress()) : "null",
            System.currentTimeMillis() - t0);
        return compressionEmulator;
    }

    public byte[] ttEncrypt(String body) {
        long t0 = System.currentTimeMillis();
        byte[] input = body != null ? body.getBytes(StandardCharsets.UTF_8) : new byte[0];
        if (props.isVerbose()) {
            Inspector.inspect(input, "ttEncrypt input");
        }

        if (input.length > 0 && graceIpaEngine != null && graceIpaEngine.isIpaAvailable()) {
            byte[] key = new byte[32];
            byte[] nativeResult = graceIpaEngine.aes256GcmEncrypt(input, key);
            if (nativeResult != null && nativeResult.length > 0) {
                log.info("[UNIDBG-TRACE][TTEncrypt#{}][ENCRYPT] mode=NATIVE_16_BDTGAES256GCM inLen={} outLen={} magic=0x{}{} elapsedMs={}",
                    instanceId, input.length, nativeResult.length,
                    String.format("%02x", nativeResult[0] & 0xFF),
                    nativeResult.length > 1 ? String.format("%02x", nativeResult[1] & 0xFF) : "--",
                    System.currentTimeMillis() - t0);
                if (props.isVerbose()) {
                    Inspector.inspect(nativeResult, "Grace 16.0.0 ObjC BDTGAES256GCM 输出");
                }
                return nativeResult;
            }
        }

        String reason = input.length == 0 ? "empty_input" : "ipa_unavailable_or_nil";
        byte[] fallback = javaAesGcmEncrypt(input);
        log.info("[UNIDBG-TRACE][TTEncrypt#{}][ENCRYPT] mode=JAVA_AES_GCM reason={} inLen={} outLen={} magic=0x01bd elapsedMs={}",
            instanceId, reason, input.length, fallback.length, System.currentTimeMillis() - t0);
        return fallback;
    }

    /**
     * 纯 Java 实现的 AES-256-GCM 加密（用于空输入往返兼容或缺少本地 IPA 时的降级）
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
     * 解密 ttEncrypt 输出的字节序列：
     * - 原生 16.0.0 BDTGAES256GCM 格式：[0xBD01 + 16字节IV + 密文 + 16字节TAG] -> GraceIpaEngine 原生解密
     * - Java 兼容格式：[0x01BD + 12字节IV + 4字节填充 + 密文+TAG] -> Java AES-GCM 解密
     */
    public byte[] ttDecrypt(byte[] encrypted) {
        long t0 = System.currentTimeMillis();
        if (encrypted == null || encrypted.length < 16) {
            throw new IllegalArgumentException("encrypted data too short: " + (encrypted == null ? 0 : encrypted.length));
        }

        int b0 = encrypted[0] & 0xFF;
        int b1 = encrypted[1] & 0xFF;

        // 1. 原生 16.0.0 BDTGAES256GCM 输出头部 0xBD01
        if (b0 == 0xBD && b1 == 0x01 && graceIpaEngine != null && graceIpaEngine.isIpaAvailable()) {
            byte[] nativeDecrypted = graceIpaEngine.aes256GcmDecrypt(encrypted, new byte[32]);
            if (nativeDecrypted != null) {
                log.info("[UNIDBG-TRACE][TTEncrypt#{}][DECRYPT] mode=NATIVE_16_BDTGAES256GCM inLen={} outLen={} magic=0xbd01 elapsedMs={}",
                    instanceId, encrypted.length, nativeDecrypted.length, System.currentTimeMillis() - t0);
                if (props.isVerbose()) {
                    Inspector.inspect(nativeDecrypted, "Grace 16.0.0 BDTGAES256GCM 解密输出");
                }
                return nativeDecrypted;
            }
        }

        // 2. Java 兼容格式头部 0x01BD
        if (encrypted.length >= 18 + 16 && b0 == 0x01 && b1 == 0xBD) {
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

                log.info("[UNIDBG-TRACE][TTEncrypt#{}][DECRYPT] mode=JAVA_AES_GCM inLen={} outLen={} magic=0x01bd elapsedMs={}",
                    instanceId, encrypted.length, plaintext.length, System.currentTimeMillis() - t0);
                if (props.isVerbose()) {
                    Inspector.inspect(plaintext, "Java AES-GCM 解密输出");
                }
                return plaintext;
            } catch (Exception e) {
                log.debug("Java AES-GCM 解密未匹配，尝试原生 BDTGAES256GCM 解密: {}", e.getMessage());
            }
        }

        // 3. 兜底尝试原生 BDTGAES256GCM 解密
        if (graceIpaEngine != null && graceIpaEngine.isIpaAvailable()) {
            byte[] nativeDecrypted = graceIpaEngine.aes256GcmDecrypt(encrypted, new byte[32]);
            if (nativeDecrypted != null) {
                log.info("[UNIDBG-TRACE][TTEncrypt#{}][DECRYPT] mode=NATIVE_16_BDTGAES256GCM_PROBE inLen={} outLen={} elapsedMs={}",
                    instanceId, encrypted.length, nativeDecrypted.length, System.currentTimeMillis() - t0);
                return nativeDecrypted;
            }
        }

        if ((b0 != 0x01 || b1 != 0xBD) && (b0 != 0xBD || b1 != 0x01)) {
            throw new IllegalArgumentException(String.format("invalid header: %02X%02X", b0, b1));
        }
        throw new RuntimeException("decrypt failed");
    }

    /**
     * 解密 tc 协议格式的数据
     * 格式：[2字节头部 "tc" 0x7463] + [2字节版本 0x0510] + [4字节元数据] + [bvx2/lzfse 压缩数据]
     */
    public byte[] tcDecrypt(byte[] encrypted) {
        long t0 = System.currentTimeMillis();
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

        byte[] compressed = new byte[encrypted.length - 8];
        System.arraycopy(encrypted, 8, compressed, 0, compressed.length);
        log.info("[UNIDBG-TRACE][LibCompression#{}][TC-DECRYPT] version=0x{} metadata={} payloadBytes={}",
            instanceId, Integer.toHexString(version), metadata, compressed.length);

        try {
            byte[] out = decompressBVX2(compressed);
            log.info("[UNIDBG-TRACE][LibCompression#{}][TC-DECRYPT-DONE] mode=NATIVE_LIBCOMPRESSION inLen={} outLen={} elapsedMs={}",
                instanceId, encrypted.length, out.length, System.currentTimeMillis() - t0);
            return out;
        } catch (Exception e) {
            log.warn("[UNIDBG-TRACE][LibCompression#{}][TC-DECRYPT-FALLBACK] libcompression failed ({}), trying Java Inflater",
                instanceId, e.getMessage());
            return decompressWithJavaInflater(compressed);
        }
    }

    public byte[] decompressBVX2(byte[] bvx2Data) {
        if (bvx2Data == null || bvx2Data.length == 0) {
            throw new IllegalArgumentException("bvx2Data must not be empty");
        }
        return runOnCompressionThread(() -> decompressWithLibcompression(bvx2Data));
    }

    public byte[] compressBVX2(byte[] rawData) {
        if (rawData == null || rawData.length == 0) {
            throw new IllegalArgumentException("rawData must not be empty");
        }
        return runOnCompressionThread(() -> compressWithLibcompression(rawData));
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

    private byte[] decompressWithLibcompression(byte[] compressed) {
        long t0 = System.currentTimeMillis();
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
                            log.info("[UNIDBG-TRACE][LibCompression#{}][DECODE-OK] algo=0x{} scratchSize={} inBytes={} outBytes={} elapsedMs={}",
                                instanceId, Integer.toHexString(algorithm), scratchSize,
                                compressed.length, decompressedSize, System.currentTimeMillis() - t0);
                            if (props.isVerbose()) {
                                Inspector.inspect(decompressed, "libcompression 解压输出");
                            }
                            return decompressed;
                        }
                        if (decodedLong == dstCapacity && dstCapacity < MAX_DECOMPRESSED_CAP) {
                            dstCapacity = (int) Math.min((long) MAX_DECOMPRESSED_CAP, (long) dstCapacity * 4L);
                            log.debug("[UNIDBG-TRACE][LibCompression#{}][DECODE-RESIZE] algo=0x{} nextDstCapacity={}",
                                instanceId, Integer.toHexString(algorithm), dstCapacity);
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
            log.error("[UNIDBG-TRACE][LibCompression#{}][DECODE-FAIL] inBytes={} error={}",
                instanceId, compressed.length, e.getMessage());
            throw new RuntimeException("tc decrypt failed: " + e.getMessage(), e);
        } finally {
            if (compressedBlock != null) {
                compressedBlock.free();
            }
        }
    }

    private byte[] compressWithLibcompression(byte[] rawData) {
        long t0 = System.currentTimeMillis();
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
            byte[] out = dstBlock.getPointer().getByteArray(0, encodedSize);
            log.info("[UNIDBG-TRACE][LibCompression#{}][ENCODE-OK] algo=0x801 inBytes={} outBytes={} elapsedMs={}",
                instanceId, rawData.length, encodedSize, System.currentTimeMillis() - t0);
            return out;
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
        if (!compressionExecutor.isShutdown()) {
            try {
                compressionExecutor.submit(() -> {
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
                log.warn("Error while closing compression emulator in TTEncryptService[{}]", instanceId, e);
            } finally {
                compressionExecutor.shutdown();
            }
        }
        if (ownsEngine && graceIpaEngine != null) {
            graceIpaEngine.close();
        }
        FileUtils.deleteQuietly(workDir);
    }
}
