package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.MachOLoader;
import com.github.unidbg.ios.MachOModule;
import com.github.unidbg.ios.ipa.EmulatorConfigurator;
import com.github.unidbg.ios.ipa.IpaLoader64;
import com.github.unidbg.ios.ipa.LoadedIpa;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 旧版“直接按偏移调用 Grace 内签名函数”的 unidbg 实现，已被 {@link GraceIpaEngine} 取代。
 *
 * <p>16.0.0 的真实签名入口是 ObjC 方法 {@code -[MSManagerML getFeatureHash:Body:]}，
 * 偏移常量见 {@link GorgonService#GORGON_FUNC_OFFSET}（{@code 0x133d1540}）。
 *
 * @deprecated 使用 {@link GraceIpaEngine#generateNativeSecurityHeaders(String, byte[])}。
 */
@Deprecated
public class GorgonUnidbgService {
    private static final Logger log = LoggerFactory.getLogger(GorgonUnidbgService.class);

    private static final AtomicInteger INSTANCE_SEQ = new AtomicInteger(0);
    private static final int OUTPUT_BUFFER_SIZE = 4096;
    private static final Pattern GORGON_TOKEN_PATTERN = Pattern.compile("(8404[0-9a-fA-F]{48})");

    private final UnidbgProperties props;
    private final long gorgonFuncOffset;
    private final File workDir;
    private final ExecutorService emulatorExecutor;

    private Emulator<DarwinFileIO> emulator;
    private com.github.unidbg.Module graceModule;

    public GorgonUnidbgService(UnidbgProperties props, long gorgonFuncOffset) throws Exception {
        if (props == null || props.getIpaPath() == null || props.getIpaPath().trim().isEmpty()) {
            throw new IllegalArgumentException("IPA path must not be empty");
        }
        this.props = props.copy();
        this.gorgonFuncOffset = gorgonFuncOffset;

        File ipaFile = new File(props.getIpaPath());
        if (!ipaFile.isFile()) {
            throw new IllegalArgumentException("IPA not found: " + ipaFile.getAbsolutePath());
        }

        int instanceId = INSTANCE_SEQ.incrementAndGet();
        this.workDir = new File(System.getProperty("java.io.tmpdir"), "unidbg-gorgon-" + instanceId);
        this.emulatorExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "unidbg-gorgon-" + instanceId);
            t.setDaemon(true);
            return t;
        });

        this.emulatorExecutor.submit(() -> {
            workDir.mkdirs();
            IpaLoader64 loader = new IpaLoader64(ipaFile, workDir);
            if (this.props.isDynarmic()) {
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
                    log.info("Grace loaded for Gorgon signing, base=0x{}",
                        Long.toHexString(executable.base));
                }
            }, "boringssl", "isecgm", "LogTransport");

            emulator = loaded.getEmulator();
            graceModule = loaded.getExecutable();
            return null;
        }).get();

        log.info("GorgonUnidbgService ready, func @ Grace+0x{}", Long.toHexString(gorgonFuncOffset));
    }

    public Map<String, String> sign(String url, byte[] body) throws Exception {
        return emulatorExecutor.submit(() -> signInternal(url, body)).get();
    }

    private Map<String, String> signInternal(String url, byte[] body) {
        long khronos = System.currentTimeMillis() / 1000;
        byte[] urlBytes = (url != null ? url : "").getBytes(StandardCharsets.UTF_8);
        byte[] bodyBytes = body != null ? body : new byte[0];

        MemoryBlock urlBlock = null;
        MemoryBlock bodyBlock = null;
        MemoryBlock outputBlock = null;

        try {
            urlBlock = emulator.getMemory().malloc(urlBytes.length + 1, true);
            bodyBlock = emulator.getMemory().malloc(Math.max(bodyBytes.length, 1), true);
            outputBlock = emulator.getMemory().malloc(OUTPUT_BUFFER_SIZE, true);

            UnidbgPointer urlPtr = urlBlock.getPointer();
            UnidbgPointer bodyPtr = bodyBlock.getPointer();
            UnidbgPointer outputPtr = outputBlock.getPointer();

            urlPtr.write(urlBytes);
            urlPtr.setByte(urlBytes.length, (byte) 0);
            if (bodyBytes.length > 0) {
                bodyPtr.write(bodyBytes);
            }

            Number ret = emulator.eFunc(
                graceModule.base + gorgonFuncOffset,
                urlPtr.peer,
                bodyPtr.peer,
                (long) bodyBytes.length,
                khronos,
                outputPtr.peer,
                (long) OUTPUT_BUFFER_SIZE
            );

            int retLen = ret.intValue();
            if (retLen > 0 && retLen <= OUTPUT_BUFFER_SIZE) {
                byte[] output = outputPtr.getByteArray(0, retLen);
                return parseOutput(url, bodyBytes, output);
            }

            log.warn("签名函数返回异常值: {}", retLen);
            return null;
        } finally {
            if (urlBlock != null) {
                urlBlock.free();
            }
            if (bodyBlock != null) {
                bodyBlock.free();
            }
            if (outputBlock != null) {
                outputBlock.free();
            }
        }
    }

    private Map<String, String> parseOutput(String url, byte[] bodyBytes, byte[] output) {
        String outputStr = new String(output, StandardCharsets.UTF_8).trim();
        Matcher matcher = GORGON_TOKEN_PATTERN.matcher(outputStr);
        if (matcher.find()) {
            String gorgonToken = matcher.group(1).toLowerCase();
            Map<String, String> result = RealGorgonAlgorithm.generateReal(url, bodyBytes);
            result.put("x-gorgon", gorgonToken);
            log.info("✓ unidbg Gorgon: {}...", gorgonToken.substring(0, 16));
            return result;
        }
        return null;
    }

    public void destroy() throws IOException {
        if (!emulatorExecutor.isShutdown()) {
            try {
                emulatorExecutor.submit(() -> {
                    if (emulator != null) {
                        try {
                            emulator.close();
                        } catch (IOException e) {
                            log.warn("Failed to close Gorgon emulator", e);
                        } finally {
                            emulator = null;
                        }
                    }
                }).get();
            } catch (Exception e) {
                log.warn("Error while closing GorgonUnidbgService", e);
            } finally {
                emulatorExecutor.shutdown();
            }
        }
        FileUtils.deleteQuietly(workDir);
    }
}
