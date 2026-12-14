package com.anjia.unidbgserver.service;

import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * RealGorgonAlgorithm 请求体字节处理回归测试。
 *
 * 关键不变量：x-ss-stub 必须对「请求体原始字节」做 MD5，不能先把字节按 UTF-8
 * 解码成字符串（非法字节会被替换为 U+FFFD，导致不同二进制密文产生相同签名）。
 */
class RealGorgonAlgorithmBodyTest {

    @Test
    void testBinaryBodyPreservedWithoutUtf8Corruption() throws Exception {
        // 两组非法 UTF-8 字节序列，若先解码成字符串都会塌缩成相同内容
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
