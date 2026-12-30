package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import java.io.File;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * HTTP 接口层与 16.0.0 IPA 原生 unidbg 引擎端到端联调测试。
 *
 * 前置条件：需要本地存在配置的 16.0.0 IPA 文件（缺少 IPA 时按环境限制跳过原生断言）。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class Native16HttpPipelineTest {

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private UnidbgProperties properties;

    @Test
    @SuppressWarnings("unchecked")
    void testHttpEndpointsExecuteNative16Ipa() {
        Assumptions.assumeTrue(
            properties.getIpaPath() != null && new File(properties.getIpaPath()).isFile(),
            "跳过 16.0.0 HTTP 原生测试（环境限制：未找到本地 IPA）"
        );

        // 1. /api/tt-encrypt/encrypt + /decrypt 原生 0xbd01 校验
        String plain = "{\"prompt\":\"测试16.0.0原生HTTP链路\",\"aid\":482431}";
        HttpHeaders textHeaders = new HttpHeaders();
        textHeaders.setContentType(MediaType.TEXT_PLAIN);
        ResponseEntity<String> encResp = restTemplate.postForEntity(
            "/api/tt-encrypt/encrypt", new HttpEntity<>(plain, textHeaders), String.class
        );
        assertEquals(200, encResp.getStatusCodeValue());
        byte[] cipherBytes = Base64.getDecoder().decode(encResp.getBody());
        assertEquals(0xBD, cipherBytes[0] & 0xFF, "HTTP /encrypt 应返回原生 BDTGAES256GCM 0xBD01 头部");
        assertEquals(0x01, cipherBytes[1] & 0xFF);

        ResponseEntity<String> decResp = restTemplate.postForEntity(
            "/api/tt-encrypt/decrypt", new HttpEntity<>(encResp.getBody(), textHeaders), String.class
        );
        assertEquals(200, decResp.getStatusCodeValue());
        assertEquals(plain, decResp.getBody());

        // 2. /api/gorgon/sign 原生 MSManagerML 签名族校验
        String targetUrl = "https://api.doubao.com/v1/chat/send?aid=482431&version_code=16.0.0";
        ResponseEntity<Map> gorgonResp = restTemplate.postForEntity(
            "/api/gorgon/sign?url={url}", new HttpEntity<>(plain, textHeaders), Map.class, targetUrl
        );
        assertEquals(200, gorgonResp.getStatusCodeValue());
        Map<String, String> gorgonMap = gorgonResp.getBody();
        assertNotNull(gorgonMap);
        assertTrue(gorgonMap.get("x-gorgon").startsWith("8404"), "原生 MSManagerML 应生成 8404 开头 x-gorgon");
        assertNotNull(gorgonMap.get("x-argus"));
        assertNotNull(gorgonMap.get("x-ladon"));
        assertNotNull(gorgonMap.get("x-medusa"));
        assertTrue(gorgonMap.get("x-medusa").length() > 100, "16.0.0 原生 x-medusa 载荷长度应大于 100");
        assertNotNull(gorgonMap.get("x-helios"));
        assertNotNull(gorgonMap.get("x-khronos"));
        assertNotNull(gorgonMap.get("x-ss-stub"));

        // 3. /api/turing/argus 原生 x-argus 校验
        ResponseEntity<String> argusResp = restTemplate.postForEntity(
            "/api/turing/argus?url={url}", new HttpEntity<>(plain, textHeaders), String.class, targetUrl
        );
        assertEquals(200, argusResp.getStatusCodeValue());
        assertNotNull(argusResp.getBody());
        assertTrue(argusResp.getBody().length() >= 8, "原生 x-argus Base64 字符串应非空有效");
        assertTrue(Base64.getDecoder().decode(argusResp.getBody()).length > 0, "原生 x-argus 应可合法 Base64 解码");

        // 4. /api/unified/request + /api/unified/health 校验 16.0.0 bundleVersion 与原生计数
        Map<String, Object> unifiedPayload = new LinkedHashMap<>();
        unifiedPayload.put("url", targetUrl);
        unifiedPayload.put("body", plain);
        Map<String, Object> loc = new LinkedHashMap<>();
        loc.put("timestamp", 1786215133L);
        unifiedPayload.put("locationData", loc);
        // 只校验原生签名生成，不真实外发（targetUrl 为占位域名，外发会因 TLS 握手失败返回 500）
        unifiedPayload.put("send", false);

        ResponseEntity<Map> unifiedResp = restTemplate.postForEntity(
            "/api/unified/request", unifiedPayload, Map.class
        );
        assertEquals(200, unifiedResp.getStatusCodeValue());
        assertEquals(Boolean.TRUE, unifiedResp.getBody().get("success"));

        ResponseEntity<Map> healthResp = restTemplate.getForEntity("/api/unified/health", Map.class);
        assertEquals(200, healthResp.getStatusCodeValue());
        Map<String, Object> engineDiag = (Map<String, Object>) healthResp.getBody().get("unidbgEngine");
        assertNotNull(engineDiag);
        assertEquals(Boolean.TRUE, engineDiag.get("emulatorLoaded"));
        assertEquals("com.bot.doubao", engineDiag.get("bundleIdentifier"));
        String bv = String.valueOf(engineDiag.get("bundleVersion"));
        assertTrue("16030045".equals(bv) || "16000047".equals(bv),
            "bundleVersion 应为 16030045 或 16000047，实际=" + bv);
        assertTrue(((Number) engineDiag.get("nativeSuccessCount")).longValue() >= 4L);
    }
}
