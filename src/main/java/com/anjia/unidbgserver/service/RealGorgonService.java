package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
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
import lombok.SneakyThrows;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 旧版“直接按偏移调用 Grace 内签名函数”的实现，已被 {@link GraceIpaEngine} 取代。
 *
 * <p>16.0.0 的真实签名入口是 ObjC 方法 {@code -[MSManagerML getFeatureHash:Body:]}，
 * 其偏移常量见 {@link GorgonService#GORGON_FUNC_OFFSET}（{@code 0x133d1540}）。
 * 早期 frida 扫到的 {@code 0x641994} 只是 MD5 高频调用点，并非签名函数，故本类不可用。
 *
 * @deprecated 使用 {@link GraceIpaEngine#generateNativeSecurityHeaders(String, byte[])}。
 */
@Deprecated
public class RealGorgonService {
    private static final Logger log = LoggerFactory.getLogger(RealGorgonService.class);

    private static final AtomicInteger INSTANCE_SEQ = new AtomicInteger(0);
    /** 已废弃：11.x 时代 frida 候选（MD5 调用点），不是 16.0.0 签名函数。真实偏移见 GorgonService.GORGON_FUNC_OFFSET。 */
    private static final long SIGN_FUNC_CANDIDATE_1 = 0x641994L;

    private final UnidbgProperties props;
    private final File workDir;
    private final ExecutorService emulatorExecutor;

    private Emulator<DarwinFileIO> emulator;
    private Module graceModule;

    @SneakyThrows
    public RealGorgonService(UnidbgProperties unidbgProperties) {
        if (unidbgProperties == null || unidbgProperties.getIpaPath() == null
                || unidbgProperties.getIpaPath().trim().isEmpty()) {
            throw new IllegalArgumentException("ipaPath must not be empty");
        }
        this.props = unidbgProperties.copy();
        File ipaFile = new File(unidbgProperties.getIpaPath());
        if (!ipaFile.isFile()) {
            throw new IllegalArgumentException("ipaPath not found: " + ipaFile.getAbsolutePath());
        }

        int instanceId = INSTANCE_SEQ.incrementAndGet();
        this.workDir = new File(System.getProperty("java.io.tmpdir"), "unidbg-ios-grace-sign-" + instanceId);
        this.emulatorExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "unidbg-real-gorgon-" + instanceId);
            t.setDaemon(true);
            return t;
        });

        this.emulatorExecutor.submit(() -> {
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
                    mem.setObjcRuntime(false);
                    mem.setCallInitFunction(false);
                }

                @Override
                public void onExecutableLoaded(Emulator<DarwinFileIO> emulator, MachOModule executable) {
                    log.info("Grace 已加载，基地址: 0x{}", Long.toHexString(executable.base));
                }
            }, "boringssl", "isecgm", "LogTransport");

            emulator = loaded.getEmulator();
            graceModule = loaded.getExecutable();
            return null;
        }).get();

        log.info("RealGorgonService 初始化完成");
    }

    public Map<String, String> generateSign(String url, byte[] body) {
        long khronos = System.currentTimeMillis() / 1000;
        try {
            Map<String, String> result = emulatorExecutor.submit(() -> tryCallSignFunction(url, body, khronos)).get();
            if (result != null && result.containsKey("x-gorgon")) {
                log.info("✓ 使用真实签名函数生成成功");
                return result;
            }
            log.warn("真实签名函数调用失败，回退到 Java 实现");
            return RealGorgonAlgorithm.generateReal(url, body);
        } catch (Exception e) {
            log.error("签名生成失败: {}", e.getMessage(), e);
            return RealGorgonAlgorithm.generateReal(url, body);
        }
    }

    private Map<String, String> tryCallSignFunction(String url, byte[] body, long khronos) {
        MemoryBlock urlBlock = null;
        MemoryBlock bodyBlock = null;
        MemoryBlock outputBlock = null;

        try {
            byte[] urlBytes = (url != null ? url : "").getBytes(StandardCharsets.UTF_8);
            byte[] safeBody = body != null ? body : new byte[0];

            urlBlock = emulator.getMemory().malloc(urlBytes.length + 1, true);
            bodyBlock = emulator.getMemory().malloc(Math.max(safeBody.length, 1), true);
            outputBlock = emulator.getMemory().malloc(2048, true);

            UnidbgPointer urlPtr = urlBlock.getPointer();
            UnidbgPointer bodyPtr = bodyBlock.getPointer();
            UnidbgPointer outputPtr = outputBlock.getPointer();

            urlPtr.write(urlBytes);
            urlPtr.setByte(urlBytes.length, (byte) 0);
            if (safeBody.length > 0) {
                bodyPtr.write(safeBody);
            }

            emulator.eFunc(graceModule.base + SIGN_FUNC_CANDIDATE_1,
                urlPtr.peer,
                bodyPtr.peer,
                (long) safeBody.length,
                khronos,
                outputPtr.peer);

            String output = outputPtr.getString(0);
            if (output != null && !output.isEmpty()) {
                return parseSignOutput(output, khronos);
            }
        } catch (Exception e) {
            log.debug("调用签名函数失败: {}", e.getMessage());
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
        return null;
    }

    private Map<String, String> parseSignOutput(String output, long khronos) {
        Map<String, String> result = new HashMap<>();
        result.put("x-khronos", String.valueOf(khronos));
        return result;
    }

    public void destroy() throws IOException {
        if (!emulatorExecutor.isShutdown()) {
            try {
                emulatorExecutor.submit(() -> {
                    if (emulator != null) {
                        try {
                            emulator.close();
                        } catch (IOException e) {
                            log.warn("Failed to close RealGorgonService emulator", e);
                        } finally {
                            emulator = null;
                        }
                    }
                }).get();
            } catch (Exception e) {
                log.warn("Error while closing RealGorgonService", e);
            } finally {
                emulatorExecutor.shutdown();
            }
        }
        FileUtils.deleteQuietly(workDir);
    }
}
