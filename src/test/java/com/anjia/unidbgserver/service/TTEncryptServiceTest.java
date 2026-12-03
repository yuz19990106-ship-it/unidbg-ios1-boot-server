package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.io.File;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TTEncryptService 与 Worker 池化/往返单元测试。
 *
 * 前置条件：Spring 上下文启动需要本地 IPA 文件存在（见 src/test/resources/application.yml）。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class TTEncryptServiceTest {

    @Autowired
    TTEncryptServiceWorker ttEncryptServiceWorker;

    @Autowired
    UnidbgProperties properties;

    @Test
    void testWorkerEncryptDecryptRoundTrip() throws Exception {
        String original = "{\"message\":\"你好，豆包 16.0.0！\",\"aid\":482431}";
        byte[] encrypted = ttEncryptServiceWorker.ttEncrypt(null, original).get();
        assertNotNull(encrypted);
        assertTrue(encrypted.length > 18, "密文长度应大于头部+IV");

        if (new File(properties.getIpaPath()).isFile()) {
            assertEquals(0xBD, encrypted[0] & 0xFF, "存在 16.0.0 IPA 时必须走原生 BDTGAES256GCM (0xBD01 头部)");
            assertEquals(0x01, encrypted[1] & 0xFF, "存在 16.0.0 IPA 时必须走原生 BDTGAES256GCM (0xBD01 头部)");
        }

        byte[] decrypted = ttEncryptServiceWorker.ttDecrypt(encrypted).get();
        assertEquals(original, new String(decrypted, StandardCharsets.UTF_8));
    }

    @Test
    void testEmptyInputRoundTripAndAsyncWorkerPool() throws Exception {
        Assumptions.assumeTrue(new File(properties.getIpaPath()).isFile(),
            "跳过 async WorkerPool 测试（未找到本地 IPA）");

        byte[] emptyEncrypted = ttEncryptServiceWorker.ttEncrypt(null, null).get();
        assertNotNull(emptyEncrypted);
        assertTrue(emptyEncrypted.length >= 34);
        byte[] emptyDecrypted = ttEncryptServiceWorker.ttDecrypt(emptyEncrypted).get();
        assertEquals(0, emptyDecrypted.length);

        // 验证 async=true 池化模式不会因漏传 ipaPath 抛出 NullPointerException
        UnidbgProperties asyncProps = properties.copy();
        asyncProps.setAsync(true);
        TTEncryptServiceWorker asyncWorker = new TTEncryptServiceWorker(asyncProps, 2);
        try {
            String sample = "async-pool-verification";
            byte[] enc = asyncWorker.ttEncrypt(null, sample).get();
            byte[] dec = asyncWorker.ttDecrypt(enc).get();
            assertEquals(sample, new String(dec, StandardCharsets.UTF_8));
        } finally {
            asyncWorker.destroy();
        }
    }
}
