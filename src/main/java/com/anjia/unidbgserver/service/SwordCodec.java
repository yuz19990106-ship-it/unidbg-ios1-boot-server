package com.anjia.unidbgserver.service;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * 纯 Java 离线 BDInstall Sword 帧编解码器（对应 Grace 16.0.0 {@code -[BDInstallGFManager swordData:]}）。
 *
 * <p>二进制实证（{@code Grace} 16.0.0 Mach-O）：
 * <ul>
 *   <li>帧封装：{@code 0x100474d2c} — 写入 4B 魔数 {@code ac 00 14 00} + 32B 随机种子 + AES-256-CBC(PKCS7) 密文</li>
 *   <li>加密封装：{@code 0x100476280} / {@code 0x100476368} — 32B key + 16B iv</li>
 *   <li>密钥派生：{@code 0x1003bc56c} — {@code kdf = SHA-512(SHA-512(seed32) || salt64)}，
 *       {@code key = kdf[0..32]}，{@code iv = kdf[32..48]}</li>
 *   <li>两套 64B 静态 salt（双表异或还原）：
 *     <ul>
 *       <li>{@link Direction#REQUEST}（{@code w24=0}，上行 {@code stats_collect} 外层 / 内层 {@code header} / {@code data[d_*]}）：
 *           {@code [0x117a7485c..+64] ^ [0x117a7489c..+64]}</li>
 *       <li>{@link Direction#RESPONSE}（{@code w24=1}，下行 {@code stats_collect} 响应 {@code data} 即加密 GFConfig）：
 *           {@code [0x117a748dc..+64] ^ [0x117a7491c..+64]}</li>
 *     </ul>
 *   </li>
 * </ul>
 */
public final class SwordCodec {

    public static final byte[] MAGIC = new byte[]{(byte) 0xac, 0x00, 0x14, 0x00};
    public static final int SEED_LENGTH = 32;
    public static final int HEADER_LENGTH = MAGIC.length + SEED_LENGTH; // 36 bytes

    /** w24=0 上行请求加密 salt（64B，Grace 0x117a7485c ^ 0x117a7489c）。 */
    private static final byte[] SALT_REQUEST = hexToBytes(
        "dc8f610c65a8be1ec89609df53000a9ca04901de040486a0c5f447a0a336488b"
        + "3e837d742407034c89bf619690feffb7c3852b92feffffa0fd4700ae74cc3cde");

    /** w24=1 下行响应加密 salt（64B，Grace 0x117a748dc ^ 0x117a7491c）。 */
    private static final byte[] SALT_RESPONSE = hexToBytes(
        "0917328ac7fff80d7342afb372cab398b41041f6ffe8a64789e7a0ec82f0fcb7"
        + "768bc0366febf0a8280c268550b3747a403c7a9fb3767a50fbffff04027aa0da");

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public enum Direction {
        REQUEST,
        RESPONSE
    }

    public static final class DecryptedFrame {
        private final Direction direction;
        private final byte[] seed;
        private final byte[] plaintext;

        public DecryptedFrame(Direction direction, byte[] seed, byte[] plaintext) {
            this.direction = direction;
            this.seed = seed;
            this.plaintext = plaintext;
        }

        public Direction getDirection() {
            return direction;
        }

        public byte[] getSeed() {
            return seed;
        }

        public byte[] getPlaintext() {
            return plaintext;
        }

        public String getPlaintextUtf8() {
            return new String(plaintext, StandardCharsets.UTF_8);
        }
    }

    private SwordCodec() {
    }

    public static boolean isSwordFrame(byte[] data) {
        if (data == null || data.length < HEADER_LENGTH + 16) {
            return false;
        }
        return data[0] == MAGIC[0]
            && data[1] == MAGIC[1]
            && data[2] == MAGIC[2]
            && data[3] == MAGIC[3]
            && ((data.length - HEADER_LENGTH) % 16 == 0);
    }

    public static byte[] encryptRequest(byte[] plaintext) {
        return encrypt(plaintext, randomSeed(), Direction.REQUEST);
    }

    public static String encryptRequestBase64(byte[] plaintext) {
        return Base64.getEncoder().encodeToString(encryptRequest(plaintext));
    }

    public static byte[] decryptRequest(byte[] frame) {
        return decrypt(frame, Direction.REQUEST);
    }

    public static byte[] decryptRequestBase64(String b64) {
        return decryptRequest(decodeBase64(b64));
    }

    public static byte[] encryptResponse(byte[] plaintext) {
        return encrypt(plaintext, randomSeed(), Direction.RESPONSE);
    }

    public static String encryptResponseBase64(byte[] plaintext) {
        return Base64.getEncoder().encodeToString(encryptResponse(plaintext));
    }

    public static byte[] decryptResponse(byte[] frame) {
        return decrypt(frame, Direction.RESPONSE);
    }

    public static byte[] decryptResponseBase64(String b64) {
        return decryptResponse(decodeBase64(b64));
    }

    public static byte[] encrypt(byte[] plaintext, byte[] seed32, Direction direction) {
        if (plaintext == null) {
            throw new IllegalArgumentException("plaintext must not be null");
        }
        if (seed32 == null || seed32.length != SEED_LENGTH) {
            throw new IllegalArgumentException("seed32 must be 32 bytes");
        }
        if (direction == null) {
            throw new IllegalArgumentException("direction must not be null");
        }
        try {
            byte[] kdf = deriveKeyAndIv(seed32, saltFor(direction));
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(kdf, 0, 32, "AES"),
                new IvParameterSpec(kdf, 32, 16)
            );
            byte[] ciphertext = cipher.doFinal(plaintext);
            byte[] frame = new byte[HEADER_LENGTH + ciphertext.length];
            System.arraycopy(MAGIC, 0, frame, 0, MAGIC.length);
            System.arraycopy(seed32, 0, frame, MAGIC.length, SEED_LENGTH);
            System.arraycopy(ciphertext, 0, frame, HEADER_LENGTH, ciphertext.length);
            return frame;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Sword encrypt failed: " + e.getMessage(), e);
        }
    }

    public static byte[] decrypt(byte[] frame, Direction direction) {
        validateFrame(frame);
        if (direction == null) {
            throw new IllegalArgumentException("direction must not be null");
        }
        byte[] seed = Arrays.copyOfRange(frame, MAGIC.length, HEADER_LENGTH);
        try {
            byte[] kdf = deriveKeyAndIv(seed, saltFor(direction));
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(kdf, 0, 32, "AES"),
                new IvParameterSpec(kdf, 32, 16)
            );
            return cipher.doFinal(frame, HEADER_LENGTH, frame.length - HEADER_LENGTH);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Sword decrypt (" + direction + ") failed: " + e.getMessage(), e);
        }
    }

    /**
     * 自动识别 {@link Direction#REQUEST}（salt0）或 {@link Direction#RESPONSE}（salt1）解密。
     * 若双向偶然均通过 PKCS7 校验（约 1/256 概率），优先选择更像合法明文/JSON 的结果。
     */
    public static DecryptedFrame decryptAuto(byte[] frame) {
        validateFrame(frame);
        byte[] seed = Arrays.copyOfRange(frame, MAGIC.length, HEADER_LENGTH);
        byte[] reqPlain = tryDecrypt(frame, Direction.REQUEST);
        byte[] respPlain = tryDecrypt(frame, Direction.RESPONSE);
        if (reqPlain == null && respPlain == null) {
            throw new IllegalArgumentException("Sword decrypt failed for both REQUEST(salt0) and RESPONSE(salt1)");
        }
        if (reqPlain != null && respPlain == null) {
            return new DecryptedFrame(Direction.REQUEST, seed, reqPlain);
        }
        if (reqPlain == null) {
            return new DecryptedFrame(Direction.RESPONSE, seed, respPlain);
        }
        int reqScore = scorePlaintext(reqPlain);
        int respScore = scorePlaintext(respPlain);
        if (respScore > reqScore) {
            return new DecryptedFrame(Direction.RESPONSE, seed, respPlain);
        }
        return new DecryptedFrame(Direction.REQUEST, seed, reqPlain);
    }

    public static DecryptedFrame decryptAutoBase64(String b64) {
        return decryptAuto(decodeBase64(b64));
    }

    public static byte[] decodeBase64(String b64) {
        if (b64 == null) {
            throw new IllegalArgumentException("base64 input must not be null");
        }
        String cleaned = b64.replaceAll("\\s+", "");
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException("base64 input must not be empty");
        }
        return Base64.getDecoder().decode(cleaned);
    }

    private static byte[] tryDecrypt(byte[] frame, Direction direction) {
        try {
            return decrypt(frame, direction);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static int scorePlaintext(byte[] bytes) {
        if (bytes.length == 0) {
            return 0;
        }
        int printable = 0;
        for (byte b : bytes) {
            int v = b & 0xFF;
            if ((v >= 0x20 && v < 0x7F) || v == '\n' || v == '\r' || v == '\t' || v >= 0x80) {
                printable++;
            }
        }
        int score = (printable * 100) / bytes.length;
        byte first = bytes[0];
        byte last = bytes[bytes.length - 1];
        if ((first == '{' && last == '}') || (first == '[' && last == ']')) {
            score += 50;
        }
        return score;
    }

    private static void validateFrame(byte[] frame) {
        if (frame == null || frame.length < HEADER_LENGTH + 16) {
            throw new IllegalArgumentException(
                "Invalid Sword frame: too short (len=" + (frame == null ? -1 : frame.length) + ")");
        }
        if (frame[0] != MAGIC[0] || frame[1] != MAGIC[1] || frame[2] != MAGIC[2] || frame[3] != MAGIC[3]) {
            throw new IllegalArgumentException(String.format(
                "Invalid Sword magic: %02x%02x%02x%02x (expected ac001400)",
                frame[0] & 0xFF, frame[1] & 0xFF, frame[2] & 0xFF, frame[3] & 0xFF));
        }
        if ((frame.length - HEADER_LENGTH) % 16 != 0) {
            throw new IllegalArgumentException(
                "Invalid Sword ciphertext length (must be multiple of 16): " + (frame.length - HEADER_LENGTH));
        }
    }

    private static byte[] deriveKeyAndIv(byte[] seed32, byte[] salt64) throws GeneralSecurityException {
        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        byte[] h1 = sha512.digest(seed32);
        byte[] combined = new byte[h1.length + salt64.length];
        System.arraycopy(h1, 0, combined, 0, h1.length);
        System.arraycopy(salt64, 0, combined, h1.length, salt64.length);
        sha512.reset();
        return sha512.digest(combined);
    }

    private static byte[] saltFor(Direction direction) {
        return direction == Direction.RESPONSE ? SALT_RESPONSE : SALT_REQUEST;
    }

    private static byte[] randomSeed() {
        byte[] seed = new byte[SEED_LENGTH];
        SECURE_RANDOM.nextBytes(seed);
        return seed;
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }
}
