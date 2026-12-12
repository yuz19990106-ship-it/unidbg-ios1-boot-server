package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.CRC32;

/**
 * Gorgon 签名 Java 回退实现（原生 MSManagerML 失败时的最后手段，模式 JAVA_FALLBACK）。
 *
 * v16.0.0 真机 Reqable 抓包对齐后的结论：
 *   - x-argus / x-ladon / x-ss-stub 已按真机格式输出（x-argus=8 字符 base64、x-ladon="AAAAAA=="、
 *     x-ss-stub=MD5(body) 大写）。
 *   - x-gorgon / x-medusa / x-helios 为设备绑定签名，依赖设备注册令牌与设备机密，离线无法复现；
 *     这里仍保留旧算法输出，仅供格式占位，服务端大概率不认可。要拿到可信的 x-gorgon/x-medusa
 *     必须走原生 MSManagerML 路径（见 GraceIpaEngine.generateNativeSecurityHeaders）。
 */
public class RealGorgonAlgorithm {
    private static final Logger log = LoggerFactory.getLogger(RealGorgonAlgorithm.class);

    public static Map<String, String> generateReal(String url, byte[] body) {
        return generateReal(url, body, null);
    }

    /**
     * 生成 7 个签名头（Java 回退路径，非原生）。x-argus/x-ladon/x-ss-stub 为 v16 真机格式；
     * x-gorgon/x-medusa/x-helios 为设备绑定的旧算法占位，不可当作有效签名。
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
        // v16.0.0 真机实测：x-ladon 恒为 "AAAAAA=="（4 个零字节 base64），不再依赖 signBytes。
        return "AAAAAA==";
    }

    private static String generateSsStub(byte[] payloadBytes) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] hash = md5.digest(payloadBytes);
        return bytesToHex(hash).toUpperCase();
    }

    private static String generateRealArgus(byte[] signBytes, String url, long khronos) throws Exception {
        // v16.0.0 真机实测（api-normal.doubao.com HAR 109 条带 x-argus 的请求，109/109 全等）：
        //   x-argus = base64(khronos 的小端 uint32)，即字节序 [kh&0xFF, kh>>8, kh>>16, kh>>24]。
        // 它不含任何「注册态」标记：第 2 字节只是时间戳的次低字节。早前记录的
        // 「flag=0x20 已注册 / 0x30~0x3F 离线」是对时间戳字节的误读，已作废。
        byte[] argus = new byte[] {
            (byte) (khronos & 0xFF),
            (byte) ((khronos >> 8) & 0xFF),
            (byte) ((khronos >> 16) & 0xFF),
            (byte) ((khronos >> 24) & 0xFF)
        };
        return Base64.getEncoder().encodeToString(argus);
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
