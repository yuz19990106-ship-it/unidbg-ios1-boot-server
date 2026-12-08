package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

@Service
public class LocationEncryptService {
    private static final Logger log = LoggerFactory.getLogger(LocationEncryptService.class);

    private static final byte XOR_KEY = (byte) 0x9d;

    @Autowired(required = false)
    private GraceIpaEngine graceIpaEngine;

    /**
     * 加密位置数据（保留输入 JSON 原始字节顺序：单字节 XOR 0x9d + Base64）
     */
    public String encryptLocationData(String jsonData) {
        long t0 = System.currentTimeMillis();
        byte[] plaintext = jsonData.getBytes(StandardCharsets.UTF_8);

        byte[] encrypted = new byte[plaintext.length];
        for (int i = 0; i < plaintext.length; i++) {
            encrypted[i] = (byte) (plaintext[i] ^ XOR_KEY);
        }

        String out = Base64.getEncoder().encodeToString(encrypted);
        log.debug("[UNIDBG-TRACE][Location][XOR-ENCRYPT] inChars={} outChars={} elapsedMs={}",
            jsonData.length(), out.length(), System.currentTimeMillis() - t0);
        return out;
    }

    /**
     * 解密位置数据（Base64 + XOR 0x9d，同样可解密 16.0.0 BDLEncryptUtil 原生输出）
     */
    public String decryptLocationData(String encryptedBase64) {
        byte[] encrypted = Base64.getDecoder().decode(encryptedBase64);
        byte[] plaintext = new byte[encrypted.length];
        for (int i = 0; i < encrypted.length; i++) {
            plaintext[i] = (byte) (encrypted[i] ^ XOR_KEY);
        }
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    /**
     * 将字典 JSON 转换为 Base64 编码：优先调用 16.0.0 IPA 原生 +[BDLEncryptUtil base64StringWithDictionary:]。
     */
    public String base64StringWithDictionary(String jsonData) {
        long t0 = System.currentTimeMillis();
        if (graceIpaEngine != null && graceIpaEngine.isIpaAvailable()) {
            try {
                String nativeOut = graceIpaEngine.bdlEncryptLocationJson(jsonData);
                if (nativeOut != null && !nativeOut.isEmpty()) {
                    log.info("[UNIDBG-TRACE][Location][BDL-NATIVE] mode=NATIVE_16_BDLENCRYPTUTIL inChars={} outChars={} elapsedMs={}",
                        jsonData != null ? jsonData.length() : 0, nativeOut.length(), System.currentTimeMillis() - t0);
                    return nativeOut;
                }
            } catch (Exception e) {
                log.warn("[UNIDBG-TRACE][Location][BDL-WARN] Native BDLEncryptUtil failed, fallback XOR: {}", e.getMessage());
            }
        }
        String fallback = encryptLocationData(jsonData);
        log.info("[UNIDBG-TRACE][Location][BDL-FALLBACK] mode=JAVA_XOR_0x9D inChars={} outChars={} elapsedMs={}",
            jsonData != null ? jsonData.length() : 0, fallback.length(), System.currentTimeMillis() - t0);
        return fallback;
    }
}
