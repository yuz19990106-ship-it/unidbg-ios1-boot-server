package com.anjia.unidbgserver.service;

import org.junit.jupiter.api.Test;
import lombok.extern.slf4j.Slf4j;

import java.security.MessageDigest;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Gorgon 算法测试
 */
@Slf4j
class GorgonAlgorithmTest {

    @Test
    void testGorgonFormat() {
        // 测试数据
        String url = "https://p11-flow-imagex-sign.byteimg.com/test";
        byte[] body = "test body".getBytes();

        // 生成 Gorgon
        Map<String, String> headers = GorgonAlgorithm.generate(url, body);

        String gorgon = headers.get("x-gorgon");
        String khronos = headers.get("x-khronos");
        String ladon = headers.get("x-ladon");

        log.info("生成的 Gorgon 签名:");
        log.info("  x-gorgon:  {}", gorgon);
        log.info("  x-khronos: {}", khronos);
        log.info("  x-ladon:   {}", ladon);

        // 验证格式
        assert gorgon != null && gorgon.length() == 52 : "Gorgon 长度应为 52";
        assert gorgon.matches("[0-9a-f]{52}") : "Gorgon 应为52位十六进制";

        log.info("\nGorgon 格式分析:");
        log.info("  版本头(0-7):   {}", gorgon.substring(0, 8));
        log.info("  时间戳(8-15):  {}", gorgon.substring(8, 16));
        log.info("  哈希(16-47):   {}", gorgon.substring(16, 48));
        log.info("  校验(48-51):   {}", gorgon.substring(48, 52));

        log.info("\n对比真实样本:");
        log.info("  真实: 840480640000e98e59805211ad6ec628d34c5fa615ed6bd4f4e2");
        log.info("  生成: {}", gorgon);
    }

    @Test
    void testMultipleRequests() {
        // 测试多个不同请求
        String[] urls = {
            "https://api.doubao.com/v1/chat",
            "https://api.doubao.com/v1/message",
            "https://p11-flow-imagex-sign.byteimg.com/image.png"
        };

        for (String url : urls) {
            Map<String, String> headers = GorgonAlgorithm.generate(url, new byte[0]);
            log.info("URL: {} → x-gorgon: {}",
                url.substring(0, Math.min(40, url.length())),
                headers.get("x-gorgon").substring(0, 20) + "...");
        }
    }

    @Test
    void testNullAndBinaryBodyPreservedWithoutUtf8Corruption() throws Exception {
        // 1. GorgonAlgorithm 对 null body 不应退回全 F 的 fallback 签名
        Map<String, String> nullBodyHeaders = GorgonAlgorithm.generate("https://api.doubao.com/v1/ping", null);
        assertNotNull(nullBodyHeaders.get("x-gorgon"));
        assertTrue(nullBodyHeaders.get("x-gorgon").startsWith("84048064"),
            "null body 不应触发异常退回 04048064 fallback");

        // 2. RealGorgonAlgorithm 对非法 UTF-8 二进制密文必须逐字节参与 MD5（不能被替换为 U+FFFD）
        byte[] binaryA = new byte[]{(byte) 0x74, (byte) 0x63, (byte) 0xFF, (byte) 0xFE, (byte) 0x80};
        byte[] binaryB = new byte[]{(byte) 0x74, (byte) 0x63, (byte) 0xFD, (byte) 0xFC, (byte) 0x81};

        Map<String, String> signA = RealGorgonAlgorithm.generateReal("https://log.doubao.com/service/2/app_log/", binaryA);
        Map<String, String> signB = RealGorgonAlgorithm.generateReal("https://log.doubao.com/service/2/app_log/", binaryB);

        assertNotEquals(signA.get("x-ss-stub"), signB.get("x-ss-stub"),
            "不同非 UTF-8 字节序列的 x-ss-stub 必须不同");

        byte[] md5A = MessageDigest.getInstance("MD5").digest(binaryA);
        StringBuilder expectedStub = new StringBuilder();
        for (byte b : md5A) {
            expectedStub.append(String.format("%02X", b & 0xFF));
        }
        assertEquals(expectedStub.toString(), signA.get("x-ss-stub"));
    }
}
