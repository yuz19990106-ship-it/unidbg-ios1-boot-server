package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.anjia.unidbgserver.web.TTEncryptController;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.zip.Deflater;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * v16 FlowBasicDynamic tc 协议（74 63 05 10 00 00 + 32B seed + AES-128-CBC/SHA-512）
 * 加解密与旧版压缩帧回退单元测试（纯 Java，不依赖本地 IPA 或真机）。
 */
class TcProtocolCryptoTest {

    private static TTEncryptService service;
    private static TTEncryptServiceWorker worker;

    @BeforeAll
    static void setup() {
        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath("/nonexistent/test-no-ipa.ipa");
        props.setPreload(false);
        props.setAsync(false);
        props.setVerbose(false);
        service = new TTEncryptService(props);
        worker = new TTEncryptServiceWorker(props);
    }

    @AfterAll
    static void cleanup() throws Exception {
        if (service != null) {
            service.destroy();
        }
        if (worker != null) {
            worker.destroy();
        }
    }

    @Test
    void testTcEncryptDecryptRoundTripAndFrameLayout() {
        byte[][] samples = new byte[][] {
            new byte[0],
            "{\"aid\":482431,\"app_name\":\"豆包\",\"version\":\"16.0.0\"}".getBytes(StandardCharsets.UTF_8),
            repeatBytes("{\"event\":\"app_launch\",\"os\":\"iOS\",\"ver\":\"16.0.0\"}\n", 100)
        };

        for (byte[] plain : samples) {
            byte[] encrypted = service.tcEncrypt(plain);

            // 校验 6 字节固定头：74 63 05 10 00 00
            assertEquals(0x74, encrypted[0] & 0xFF);
            assertEquals(0x63, encrypted[1] & 0xFF);
            assertEquals(0x05, encrypted[2] & 0xFF);
            assertEquals(0x10, encrypted[3] & 0xFF);
            assertEquals(0x00, encrypted[4] & 0xFF);
            assertEquals(0x00, encrypted[5] & 0xFF);

            // 校验长度：6B header + 32B seed + PKCS#7(64B SHA-512 + plainLen)
            int expectedCipherLen = ((64 + plain.length) / 16 + 1) * 16;
            assertEquals(38 + expectedCipherLen, encrypted.length);

            byte[] decrypted = service.tcDecrypt(encrypted);
            assertArrayEquals(plain, decrypted);
        }
    }

    @Test
    void testDeterministicSeedProducesIdenticalFrameAndDifferentSeedDiffers() {
        byte[] plain = "{\"device_register\":true,\"ver\":\"16.0.0\"}".getBytes(StandardCharsets.UTF_8);
        byte[] seedA = new byte[32];
        byte[] seedB = new byte[32];
        Arrays.fill(seedA, (byte) 0x42);
        Arrays.fill(seedB, (byte) 0x24);

        byte[] encA1 = service.tcEncrypt(plain, seedA);
        byte[] encA2 = service.tcEncrypt(plain, seedA);
        byte[] encB = service.tcEncrypt(plain, seedB);

        assertArrayEquals(encA1, encA2, "相同 seed + 明文必须生成逐字节一致的 tc 帧");
        assertArrayEquals(seedA, Arrays.copyOfRange(encA1, 6, 38), "偏移 0x06..0x25 必须为明文 seed");
        assertFalse(Arrays.equals(encA1, encB), "不同 seed 必须产生不同密文");

        assertArrayEquals(plain, service.tcDecrypt(encA1));
        assertArrayEquals(plain, service.tcDecrypt(encB));
    }

    @Test
    void testInvalidInputsAndTamperedCiphertextRejected() {
        assertThrows(IllegalArgumentException.class, () -> service.tcEncrypt(new byte[4], new byte[16]));
        assertThrows(IllegalArgumentException.class, () -> service.tcDecrypt(null));
        assertThrows(IllegalArgumentException.class, () -> service.tcDecrypt(new byte[] { 0x74, 0x63, 0x05, 0x10 }));
        assertThrows(IllegalArgumentException.class, () -> service.tcDecrypt(new byte[] { 0x01, (byte) 0xBD, 0, 0, 0, 0, 0, 0, 0 }));

        // 篡改密文末字节后，SHA-512/PKCS#7 校验失败且无法按 zlib/lzfse 解压
        byte[] encrypted = service.tcEncrypt("integrity-check".getBytes(StandardCharsets.UTF_8));
        encrypted[encrypted.length - 1] ^= 0x01;
        assertThrows(RuntimeException.class, () -> service.tcDecrypt(encrypted));
    }

    @Test
    void testLegacyTcZlibFrameFallbackStillWorks() {
        byte[] plain = "{\"legacy\":\"tc_zlib_payload\"}".getBytes(StandardCharsets.UTF_8);
        byte[] zlib = zlibCompress(plain);
        byte[] tcLegacy = new byte[8 + zlib.length];
        tcLegacy[0] = 't';
        tcLegacy[1] = 'c';
        tcLegacy[2] = 0x05;
        tcLegacy[3] = 0x10;
        tcLegacy[4] = 0x00;
        tcLegacy[5] = 0x00;
        tcLegacy[6] = 0x12;
        tcLegacy[7] = 0x34;
        System.arraycopy(zlib, 0, tcLegacy, 8, zlib.length);

        byte[] decoded = service.tcDecrypt(tcLegacy);
        assertArrayEquals(plain, decoded);
    }

    @Test
    void testControllerTcEncryptDecryptEndpoints() throws Exception {
        TTEncryptController controller = new TTEncryptController();
        ReflectionTestUtils.setField(controller, "ttEncryptServiceWorker", worker);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        String body = "{\"action\":\"tc_controller_test\",\"ver\":\"16.0.0\"}";
        String base64Cipher = mvc.perform(post("/api/tt-encrypt/tc-encrypt").content(body))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();

        byte[] rawCipher = Base64.getDecoder().decode(base64Cipher);
        assertEquals(0x74, rawCipher[0] & 0xFF);
        assertEquals(0x63, rawCipher[1] & 0xFF);
        assertEquals(0x05, rawCipher[2] & 0xFF);
        assertEquals(0x10, rawCipher[3] & 0xFF);

        String decrypted = mvc.perform(post("/api/tt-encrypt/tc-decrypt").content(base64Cipher))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();

        assertEquals(body, decrypted);

        // 真机链路：gzip=true（JSON -> GZIP -> tcEncrypt），tc-decrypt 自动识别 0x1f8b 并解压返回明文 JSON
        String gzipBase64Cipher = mvc.perform(post("/api/tt-encrypt/tc-encrypt?gzip=true").content(body))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();

        byte[] rawGzipDecrypted = service.tcDecrypt(Base64.getDecoder().decode(gzipBase64Cipher));
        assertEquals(0x1F, rawGzipDecrypted[0] & 0xFF, "底层 tcDecrypt 保持原样返回 GZIP 字节流");
        assertEquals(0x8B, rawGzipDecrypted[1] & 0xFF, "底层 tcDecrypt 保持原样返回 GZIP 字节流");

        String autoGunzipped = mvc.perform(post("/api/tt-encrypt/tc-decrypt").content(gzipBase64Cipher))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();

        assertEquals(body, autoGunzipped);
    }

    private static byte[] repeatBytes(String s, int times) {
        StringBuilder sb = new StringBuilder(s.length() * times);
        for (int i = 0; i < times; i++) {
            sb.append(s);
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] zlibCompress(byte[] input) {
        Deflater deflater = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        deflater.setInput(input);
        deflater.finish();
        byte[] buf = new byte[input.length + 64];
        int len = deflater.deflate(buf);
        deflater.end();
        return Arrays.copyOf(buf, len);
    }
}
