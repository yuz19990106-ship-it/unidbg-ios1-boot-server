package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 验证 unidbg 与本地 16.0.0 IPA 原生 ObjC 类的真实调用。
 *
 * 前置条件：需要本地存在配置的 16.0.0 IPA 文件（可通过 -Dipa.path 或 UNIDBG_IPA_PATH 指定）。
 */
class GraceIpaEngineTest {

    private static final String DEFAULT_IPA_PATH = "research/豆包-16.0.0.ipa";
    private static GraceIpaEngine engine;

    @BeforeAll
    static void setUp() {
        String envPath = System.getenv("UNIDBG_IPA_PATH");
        String ipaPath = System.getProperty("ipa.path",
            (envPath != null && !envPath.isEmpty()) ? envPath : DEFAULT_IPA_PATH);
        File ipaFile = new File(ipaPath);
        Assumptions.assumeTrue(ipaFile.isFile(),
            "跳过 16.0.0 原生引擎测试（未找到本地 IPA: " + ipaFile.getAbsolutePath() + "）");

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
    void testNativeAes256GcmRoundTrip() {
        byte[] key = new byte[32];
        byte[] plain = "{\"hello\":\"doubao-16.0.0-native\"}".getBytes(StandardCharsets.UTF_8);

        byte[] encrypted = engine.aes256GcmEncrypt(plain, key);
        assertNotNull(encrypted, "原生 BDTGAES256GCM 加密不应返回 null");
        assertTrue(encrypted.length > plain.length, "密文长度应包含头部、IV 与 Tag");

        byte[] decrypted = engine.aes256GcmDecrypt(encrypted, key);
        assertNotNull(decrypted, "原生 BDTGAES256GCM 解密不应返回 null");
        assertArrayEquals(plain, decrypted, "原生 BDTGAES256GCM 往返加解密结果应一致");
    }

    @Test
    void testNativeMsManagerHeaders() {
        byte[] plain = "{\"message\":\"hello\"}".getBytes(StandardCharsets.UTF_8);
        Map<String, String> headers = engine.generateNativeSecurityHeaders(
            "https://api5-normal-lf.fqnovel.com/reading/user/info/v/?aid=482431&version_code=16.0.0",
            plain
        );
        System.out.println("Native MSManagerML headers: " + headers);
        assertNotNull(headers, "MSManagerML 应返回原生签名头");
    }

    /**
     * 校验 x-gorgon 来自原生执行且形状正确：52 位十六进制、以 8404 版本前缀开头。
     * 同时锁定 16.0.0 的真实签名函数偏移常量。
     */
    @Test
    void testNativeGorgonSignatureShape() {
        byte[] plain = "{\"message\":\"hello\"}".getBytes(StandardCharsets.UTF_8);
        Map<String, String> headers = engine.generateNativeSecurityHeaders(
            "https://api5-normal-lf.fqnovel.com/reading/user/info/v/?aid=482431&version_code=16.0.0",
            plain
        );
        assertNotNull(headers, "MSManagerML 应返回原生签名头");
        String gorgon = headers.get("x-gorgon");
        assertNotNull(gorgon, "应包含 x-gorgon");
        assertTrue(gorgon.startsWith("8404"), "原生 x-gorgon 应以版本前缀 8404 开头，实际=" + gorgon);
        assertEquals(52, gorgon.length(), "原生 x-gorgon 应为 52 位十六进制，实际长度=" + gorgon.length());
        assertEquals(0x133d1540L, GorgonService.GORGON_FUNC_OFFSET,
            "-[MSManagerML getFeatureHash:Body:] 的 IMP 偏移应为 Grace+0x133d1540");
    }

    @Test
    void testNativeBdlEncryptLocation() {
        String locJson = "{\"status\":{\"permission\":30,\"system_region\":\"CN\"},\"timestamp\":1786215133}";
        String locEncoded = engine.bdlEncryptLocationJson(locJson);
        assertNotNull(locEncoded, "原生 BDLEncryptUtil 编码结果不应为 null");
        assertTrue(!locEncoded.isEmpty());
    }

    @Test
    void testNativeTTTopSignature() {
        java.util.Map<String, String> headers = new java.util.LinkedHashMap<>();
        headers.put("host", "api.doubao.com");
        headers.put("x-amz-date", "20260809T025959Z");
        java.util.Map<String, String> res = engine.generateNativeTopSignatureHeaders(
            "POST",
            "/v1/chat/send",
            java.util.Collections.singletonMap("aid", "482431"),
            headers,
            "{\"message\":\"hi\"}",
            "20260809T025959Z",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "cn-north-1",
            "execute-api"
        );
        System.out.println("Native TTTopSignature result: " + res);
        assertNotNull(res, "原生 TTTopSignature 应返回签名头字典");
        String auth = res.get("authorization");
        assertNotNull(auth, "原生 TTTopSignature 应返回 authorization 头");
        assertTrue(auth.contains("SignedHeaders=host;x-amz-date,"),
            "SignedHeaders 应包含 host;x-amz-date 且不重复，实际=" + auth);
        assertTrue(!auth.contains("x-amz-date;x-amz-date"),
            "SignedHeaders 不应重复包含 x-amz-date，实际=" + auth);
    }

    @Test
    void testNativeMsManagerGetReportRaw() {
        Map<String, String> reportHeaders = engine.getReportRaw(null, null, MssdkService.MODE_REPORT);
        System.out.println("Native MSManagerML getReportRaw(mode=3): " + reportHeaders);
        assertNotNull(reportHeaders, "getReportRaw(mode=3) 不应返回 null");
        assertNotNull(reportHeaders.get("x-khan"), "getReportRaw(mode=3) 应返回 x-khan");
        assertTrue(!reportHeaders.get("x-khan").isEmpty(), "x-khan 不应为空");

        Map<String, String> tokenHeaders = engine.getReportRaw("init", "{\"k\":\"v\"}", MssdkService.MODE_GET_TOKEN);
        System.out.println("Native MSManagerML getReportRaw(mode=2): " + tokenHeaders);
        assertNotNull(tokenHeaders, "getReportRaw(mode=2) 不应返回 null");
        assertNotNull(tokenHeaders.get("x-khan"), "getReportRaw(mode=2) 应返回 x-khan");
        assertTrue(!tokenHeaders.get("x-khan").isEmpty(), "x-khan 不应为空");
    }
}
