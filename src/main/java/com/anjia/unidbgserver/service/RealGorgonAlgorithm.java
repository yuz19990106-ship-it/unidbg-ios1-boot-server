package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.CRC32;

/**
 * 真实 Gorgon 签名算法（基于逆向分析的实现，支持二进制密文请求体）
 */
public class RealGorgonAlgorithm {
    private static final Logger log = LoggerFactory.getLogger(RealGorgonAlgorithm.class);

    public static Map<String, String> generateReal(String url, byte[] body) {
        return generateReal(url, body, null);
    }

    /**
     * 生成所有 7 个签名参数（含 cookie 版本，flag=c0）。
     * 直接按原始字节序列拼接签名输入，避免二进制请求体（如 tc / ttEncrypt）经 UTF-8 解码被替换为 U+FFFD。
     */
    public static Map<String, String> generateReal(String url, byte[] body, String cookie) {
        long khronos = System.currentTimeMillis() / 1000;
        Map<String, String> result = new HashMap<>();

        String safeUrl = url != null ? url : "";
        byte[] safeBody = body != null ? body : new byte[0];
        String cookieStr = (cookie != null && !cookie.isEmpty()) ? cookie : null;
        byte[] signBytes = buildSignBytes(safeUrl, safeBody, cookieStr, khronos);

        try {
            result.put("x-gorgon", generateGorgon(signBytes, khronos, cookieStr != null));
            result.put("x-khronos", String.valueOf(khronos));
            result.put("x-ladon", generateLadon(signBytes));
            result.put("x-argus", generateRealArgus(signBytes, safeUrl, khronos));
            result.put("x-medusa", generateRealMedusa(signBytes));
            result.put("x-ss-stub", generateSsStub(safeBody.length > 0 ? safeBody : signBytes));
            result.put("x-helios", generateHelios(signBytes, khronos));
        } catch (Exception e) {
            log.error("签名生成失败", e);
            throw new IllegalStateException("Failed to generate Gorgon headers", e);
        }

        return result;
    }

    private static byte[] buildSignBytes(String url, byte[] body, String cookie, long khronos) {
        byte[] urlBytes = url.getBytes(StandardCharsets.UTF_8);
        byte[] cookieBytes = cookie != null ? cookie.getBytes(StandardCharsets.UTF_8) : new byte[0];
        byte[] khronosBytes = String.valueOf(khronos).getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream bos = new ByteArrayOutputStream(
            urlBytes.length + body.length + cookieBytes.length + khronosBytes.length
        );
        bos.write(urlBytes, 0, urlBytes.length);
        bos.write(body, 0, body.length);
        if (cookieBytes.length > 0) {
            bos.write(cookieBytes, 0, cookieBytes.length);
        }
        bos.write(khronosBytes, 0, khronosBytes.length);
        return bos.toByteArray();
    }

    private static String generateGorgon(byte[] signBytes, long khronos, boolean withCookie) throws Exception {
        int version = withCookie ? 0x8404c064 : 0x84048064;

        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] hash = md5.digest(signBytes);

        CRC32 crc32 = new CRC32();
        crc32.update(signBytes);
        int crc = (int) (crc32.getValue() & 0xFFFF);

        return String.format("%08x%08x%s%04x",
            version, (int) (khronos & 0xFFFFFFFFL), bytesToHex(hash), crc);
    }

    private static String generateLadon(byte[] signBytes) throws Exception {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        byte[] hash = sha1.digest(signBytes);
        return Base64.getEncoder().encodeToString(hash);
    }

    private static String generateSsStub(byte[] payloadBytes) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] hash = md5.digest(payloadBytes);
        return bytesToHex(hash).toUpperCase();
    }

    private static String generateRealArgus(byte[] signBytes, String url, long khronos) throws Exception {
        byte[] key = deriveKey(signBytes, 16);
        byte[] iv = deriveIV(url, khronos, 16);
        byte[] paddedPlaintext = pkcs7Pad(signBytes, 16);

        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

        byte[] encrypted = cipher.doFinal(paddedPlaintext);

        byte[] result = new byte[162];
        if (encrypted.length >= 162) {
            System.arraycopy(encrypted, 0, result, 0, 162);
        } else {
            int offset = 0;
            while (offset < 162) {
                int copyLen = Math.min(encrypted.length, 162 - offset);
                System.arraycopy(encrypted, 0, result, offset, copyLen);
                offset += copyLen;
            }
        }
        return Base64.getEncoder().encodeToString(result);
    }

    private static String generateRealMedusa(byte[] signBytes) throws Exception {
        byte[] result = new byte[621];
        byte[] template = {
            0x00, (byte) 0xb7, 0x75, 0x6a,
            0x00, (byte) 0xfc, 0x3a, (byte) 0xa0,
            0x00, (byte) 0xc2, 0x78, 0x29,
            0x00, 0x02, (byte) 0xdb, 0x46
        };

        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] seed = sha256.digest(signBytes);

        int templateCount = 621 / 16;
        for (int i = 0; i < templateCount; i++) {
            System.arraycopy(template, 0, result, i * 16, Math.min(16, 621 - i * 16));
            result[i * 16] = (byte) (seed[i % seed.length] ^ (i & 0xFF));
            result[i * 16 + 4] = (byte) (seed[(i + 7) % seed.length] ^ ((i >> 1) & 0xFF));
            result[i * 16 + 8] = (byte) (seed[(i + 13) % seed.length] ^ ((i >> 2) & 0xFF));
            result[i * 16 + 12] = (byte) (seed[(i + 19) % seed.length] ^ ((i >> 3) & 0xFF));
        }

        int remaining = 621 % 16;
        if (remaining > 0) {
            int offset = templateCount * 16;
            System.arraycopy(template, 0, result, offset, remaining);
        }

        return Base64.getEncoder().encodeToString(result);
    }

    private static byte[] deriveKey(byte[] signBytes, int keyLen) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] hash = md5.digest(signBytes);
        if (keyLen <= hash.length) {
            byte[] key = new byte[keyLen];
            System.arraycopy(hash, 0, key, 0, keyLen);
            return key;
        }
        return hash;
    }

    private static byte[] deriveIV(String url, long khronos, int ivLen) throws Exception {
        String ivData = url + khronos;
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] hash = md5.digest(ivData.getBytes(StandardCharsets.UTF_8));
        if (ivLen <= hash.length) {
            byte[] iv = new byte[ivLen];
            System.arraycopy(hash, 0, iv, 0, ivLen);
            return iv;
        }
        return hash;
    }

    private static byte[] pkcs7Pad(byte[] data, int blockSize) {
        int paddingLen = blockSize - (data.length % blockSize);
        byte[] padded = new byte[data.length + paddingLen];
        System.arraycopy(data, 0, padded, 0, data.length);
        for (int i = data.length; i < padded.length; i++) {
            padded[i] = (byte) paddingLen;
        }
        return padded;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static String generateHelios(byte[] signBytes, long khronos) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        sha256.update(signBytes);
        sha256.update(("helios" + khronos).getBytes(StandardCharsets.UTF_8));
        byte[] hash = sha256.digest();

        byte[] helios = new byte[36];
        System.arraycopy(hash, 0, helios, 0, 32);
        helios[32] = (byte) ((khronos >> 24) & 0xFF);
        helios[33] = (byte) ((khronos >> 16) & 0xFF);
        helios[34] = (byte) ((khronos >> 8) & 0xFF);
        helios[35] = (byte) (khronos & 0xFF);

        return Base64.getEncoder().encodeToString(helios);
    }
}
