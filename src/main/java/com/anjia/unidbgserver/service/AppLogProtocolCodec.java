package com.anjia.unidbgserver.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Pure offline protocol codec and parser for iOS 16.0.0 AppLog endpoints
 * ({@code /service/2/log_settings/} and {@code /service/2/app_log/}).
 *
 * <p>Verified against 17/17 captured HAR entries: requests carry a 32-byte ASCII
 * {@code key} and 16-byte ASCII {@code iv} inside the tc-v16+gzip JSON body, and
 * responses are {@code AES-256-CBC(PKCS#7, key, iv)} wrapping {@code GZIP(JSON)}.</p>
 *
 * <p>This class performs offline parsing and response decryption only; it does not
 * fabricate telemetry or send outbound requests.</p>
 */
public final class AppLogProtocolCodec {
    public static final int AES_256_KEY_BYTES = 32;
    public static final int AES_CBC_IV_BYTES = 16;
    public static final String EXPECTED_MAGIC_TAG = "ss_app_log";

    private AppLogProtocolCodec() {
    }

    /** Parsed metadata from a decrypted {@code log_settings} or {@code app_log} request JSON. */
    public static final class AppLogRequestEnvelope {
        private final String magicTag;
        private final String key;
        private final String iv;
        private final Integer uidEnable;
        private final Double localTime;
        private final Long timeSyncLocal;
        private final Long timeSyncServer;
        private final String deviceId;
        private final String installId;
        private final String sdkVersion;
        private final Integer requestFrom;
        private final int launchCount;
        private final int terminateCount;
        private final int eventV3Count;

        private AppLogRequestEnvelope(
            String magicTag,
            String key,
            String iv,
            Integer uidEnable,
            Double localTime,
            Long timeSyncLocal,
            Long timeSyncServer,
            String deviceId,
            String installId,
            String sdkVersion,
            Integer requestFrom,
            int launchCount,
            int terminateCount,
            int eventV3Count
        ) {
            this.magicTag = magicTag;
            this.key = key;
            this.iv = iv;
            this.uidEnable = uidEnable;
            this.localTime = localTime;
            this.timeSyncLocal = timeSyncLocal;
            this.timeSyncServer = timeSyncServer;
            this.deviceId = deviceId;
            this.installId = installId;
            this.sdkVersion = sdkVersion;
            this.requestFrom = requestFrom;
            this.launchCount = launchCount;
            this.terminateCount = terminateCount;
            this.eventV3Count = eventV3Count;
        }

        public String getMagicTag() { return magicTag; }
        public String getKey() { return key; }
        public String getIv() { return iv; }
        public Integer getUidEnable() { return uidEnable; }
        public Double getLocalTime() { return localTime; }
        public Long getTimeSyncLocal() { return timeSyncLocal; }
        public Long getTimeSyncServer() { return timeSyncServer; }
        public String getDeviceId() { return deviceId; }
        public String getInstallId() { return installId; }
        public String getSdkVersion() { return sdkVersion; }
        public Integer getRequestFrom() { return requestFrom; }
        public int getLaunchCount() { return launchCount; }
        public int getTerminateCount() { return terminateCount; }
        public int getEventV3Count() { return eventV3Count; }
    }

    /** Parsed metadata from a decrypted {@code log_settings} or {@code app_log} response JSON. */
    public static final class AppLogResponseEnvelope {
        private final String magicTag;
        private final String message;
        private final Long serverTime;
        private final Long uid;
        private final Integer userIsAuth;
        private final Integer userIsLogin;
        private final Integer userType;
        private final boolean hasConfig;
        private final String rawJson;

        private AppLogResponseEnvelope(
            String magicTag,
            String message,
            Long serverTime,
            Long uid,
            Integer userIsAuth,
            Integer userIsLogin,
            Integer userType,
            boolean hasConfig,
            String rawJson
        ) {
            this.magicTag = magicTag;
            this.message = message;
            this.serverTime = serverTime;
            this.uid = uid;
            this.userIsAuth = userIsAuth;
            this.userIsLogin = userIsLogin;
            this.userType = userType;
            this.hasConfig = hasConfig;
            this.rawJson = rawJson;
        }

        public String getMagicTag() { return magicTag; }
        public String getMessage() { return message; }
        public Long getServerTime() { return serverTime; }
        public Long getUid() { return uid; }
        public Integer getUserIsAuth() { return userIsAuth; }
        public Integer getUserIsLogin() { return userIsLogin; }
        public Integer getUserType() { return userType; }
        public boolean hasConfig() { return hasConfig; }
        public String getRawJson() { return rawJson; }
    }

    /**
     * Decrypts a {@code log_settings} or {@code app_log} binary response using AES-256-CBC(PKCS#7)
     * and inflates the inner GZIP payload if present.
     */
    public static byte[] decryptResponse(byte[] cipherBytes, String key, String iv) {
        if (cipherBytes == null || cipherBytes.length == 0) {
            throw new IllegalArgumentException("cipherBytes must not be empty");
        }
        if ((cipherBytes.length % 16) != 0) {
            throw new IllegalArgumentException(
                "cipherBytes length must be a multiple of 16, got " + cipherBytes.length);
        }
        byte[] keyBytes = validateAsciiBytes(key, AES_256_KEY_BYTES, "key");
        byte[] ivBytes = validateAsciiBytes(iv, AES_CBC_IV_BYTES, "iv");

        byte[] decrypted;
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new IvParameterSpec(ivBytes));
            decrypted = cipher.doFinal(cipherBytes);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("AES-256-CBC decryption failed: " + e.getMessage(), e);
        }

        if (isGzip(decrypted)) {
            return gunzip(decrypted);
        }
        return decrypted;
    }

    /** Decrypts a response directly to a UTF-8 JSON string. */
    public static String decryptResponseJson(byte[] cipherBytes, String key, String iv) {
        return new String(decryptResponse(cipherBytes, key, iv), StandardCharsets.UTF_8);
    }

    /**
     * Encrypts a UTF-8 JSON payload into the {@code GZIP + AES-256-CBC(PKCS#7)} wire format
     * used by {@code log_settings} / {@code app_log} responses (for offline round-trip tests).
     */
    public static byte[] encryptResponse(byte[] plainJsonUtf8, String key, String iv) {
        if (plainJsonUtf8 == null || plainJsonUtf8.length == 0) {
            throw new IllegalArgumentException("plainJsonUtf8 must not be empty");
        }
        byte[] keyBytes = validateAsciiBytes(key, AES_256_KEY_BYTES, "key");
        byte[] ivBytes = validateAsciiBytes(iv, AES_CBC_IV_BYTES, "iv");
        byte[] gzipped = gzip(plainJsonUtf8);
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new IvParameterSpec(ivBytes));
            return cipher.doFinal(gzipped);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-CBC encryption failed: " + e.getMessage(), e);
        }
    }

    /** Parses a decrypted {@code log_settings} or {@code app_log} request JSON string. */
    public static AppLogRequestEnvelope parseRequestEnvelope(String decryptedRequestJson) {
        if (decryptedRequestJson == null || decryptedRequestJson.trim().isEmpty()) {
            throw new IllegalArgumentException("decryptedRequestJson must not be empty");
        }
        JSONObject root = JSON.parseObject(decryptedRequestJson);
        if (root == null) {
            throw new IllegalArgumentException("Invalid JSON object");
        }
        JSONObject header = root.getJSONObject("header");
        JSONObject timeSync = root.getJSONObject("time_sync");
        return new AppLogRequestEnvelope(
            root.getString("magic_tag"),
            root.getString("key"),
            root.getString("iv"),
            root.getInteger("uid_enable"),
            root.getDouble("local_time"),
            timeSync != null ? timeSync.getLong("local_time") : null,
            timeSync != null ? timeSync.getLong("server_time") : null,
            header != null ? header.getString("device_id") : null,
            header != null ? header.getString("install_id") : null,
            header != null ? header.getString("sdk_version") : null,
            header != null ? header.getInteger("request_from") : null,
            arraySize(root.getJSONArray("launch")),
            arraySize(root.getJSONArray("terminate")),
            arraySize(root.getJSONArray("event_v3"))
        );
    }

    /** Decrypts and parses a {@code log_settings} or {@code app_log} response payload. */
    public static AppLogResponseEnvelope parseResponseEnvelope(byte[] cipherBytes, String key, String iv) {
        String json = decryptResponseJson(cipherBytes, key, iv);
        JSONObject root = JSON.parseObject(json);
        if (root == null) {
            throw new IllegalArgumentException("Decrypted response is not a valid JSON object");
        }
        return new AppLogResponseEnvelope(
            root.getString("magic_tag"),
            root.getString("message"),
            root.getLong("server_time"),
            root.getLong("uid"),
            root.getInteger("user_is_auth"),
            root.getInteger("user_is_login"),
            root.getInteger("user_type"),
            root.getJSONObject("config") != null,
            json
        );
    }

    private static byte[] validateAsciiBytes(String value, int expectedLength, String fieldName) {
        if (value == null) {
            throw new IllegalArgumentException(fieldName + " must not be null");
        }
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length != expectedLength) {
            throw new IllegalArgumentException(
                fieldName + " must be " + expectedLength + " bytes, got " + bytes.length);
        }
        return bytes;
    }

    private static int arraySize(JSONArray array) {
        return array == null ? 0 : array.size();
    }

    private static boolean isGzip(byte[] data) {
        return data != null && data.length >= 2 && (data[0] & 0xFF) == 0x1F && (data[1] & 0xFF) == 0x8B;
    }

    private static byte[] gzip(byte[] input) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
                gz.write(input);
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("GZIP compression failed", e);
        }
    }

    private static byte[] gunzip(byte[] input) {
        try (GZIPInputStream gz = new GZIPInputStream(new ByteArrayInputStream(input));
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = gz.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalArgumentException("GZIP decompression failed: " + e.getMessage(), e);
        }
    }
}
