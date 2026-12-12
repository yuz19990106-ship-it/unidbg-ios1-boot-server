package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 防御性测试：keychain 注册数据 shim 已移除（见 {@code GraceIpaEngine} load 路径的 NOTE 注释）。
 *
 * <p>真机实测（109 条）x-argus 恒为 base64(khronos 的小端 uint32)，不含任何注册态 flag。
 * 本测试锁定这一不变量：引擎输出的 x-argus 必须与同响应的 x-khronos 逐字节一致。</p>
 *
 * <p>前置条件：需要本地存在 16.0.0 IPA 文件。</p>
 */
class KeychainRegistrationSignatureTest {

    private static final String DEFAULT_IPA_PATH = "research/豆包-16.0.0.ipa";
    private static GraceIpaEngine engine;

    @BeforeAll
    static void setUp() {
        String envPath = System.getenv("UNIDBG_IPA_PATH");
        String ipaPath = System.getProperty("ipa.path",
            (envPath != null && !envPath.isEmpty()) ? envPath : DEFAULT_IPA_PATH);
        File ipaFile = new File(ipaPath);
        Assumptions.assumeTrue(ipaFile.isFile(),
            "跳过 keychain 防御性测试（未找到本地 IPA: " + ipaFile.getAbsolutePath() + "）");

        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaFile.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(true);
        props.setAsync(false);

        engine = new GraceIpaEngine(props);
    }

    @AfterAll
    static void tearDown() {
        if (engine != null) {
            engine.close();
        }
    }

    @Test
    void testArgusEqualsLittleEndianKhronos() {
        String url = "https://api5-normal-lf.fqnovel.com/reading/user/info/v/?aid=482431&version_code=16.0.0";
        byte[] body = "{\"message\":\"hello\"}".getBytes(StandardCharsets.UTF_8);

        Map<String, String> headers = engine.generateNativeSecurityHeaders(url, body);
        assertNotNull(headers, "引擎应返回签名头");

        String argus = headers.get("x-argus");
        String khronos = headers.get("x-khronos");
        assertNotNull(argus, "应包含 x-argus");
        assertNotNull(khronos, "应包含 x-khronos");
        byte[] argusBytes = Base64.getDecoder().decode(argus);
        assertEquals(4, argusBytes.length, "v16 x-argus 应为 4 字节");

        // 真机不变量：x-argus = base64(khronos 的小端 uint32)（109/109）。
        long t = Long.parseLong(khronos);
        assertArrayEquals(
            new byte[]{
                (byte) (t & 0xFF), (byte) ((t >> 8) & 0xFF),
                (byte) ((t >> 16) & 0xFF), (byte) ((t >> 24) & 0xFF)
            },
            argusBytes,
            "x-argus 应等于 x-khronos 的小端 uint32");
    }
}
