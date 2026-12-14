package com.anjia.unidbgserver.service;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pure request-shell builders for the three iOS 16 security endpoints.
 * This class does not produce native encrypted payloads, signatures, cookies,
 * TicketGuard headers, or send requests. Those values must be supplied by the
 * authorized native/runtime integration before a request is usable.
 */
public final class SecurityRequestWireBuilder {
    public static final int MSSDK_MAGIC = 0x40400844;
    public static final int MSSDK_RESPONSE_MAGIC = 0x40240624;
    public static final String MSSDK_HOST = "https://mssdk.bytedance.com";
    public static final String DTRAIT_HOST = "https://api-normal.doubao.com";

    private SecurityRequestWireBuilder() {
    }

    /** Parsed outer protobuf envelope for MSSDK requests (/ri/report, /sdi/get_token). */
    public static final class MssdkRequestEnvelope {
        private final long magicVersion;
        private final long envelopeVer;
        private final Integer mode;
        private final byte[] cipherBody;
        private final Long clientTsMs;

        private MssdkRequestEnvelope(long magicVersion, long envelopeVer, Integer mode,
                                     byte[] cipherBody, Long clientTsMs) {
            this.magicVersion = magicVersion;
            this.envelopeVer = envelopeVer;
            this.mode = mode;
            this.cipherBody = cipherBody == null ? null : cipherBody.clone();
            this.clientTsMs = clientTsMs;
        }

        public long getMagicVersion() { return magicVersion; }
        public long getEnvelopeVer() { return envelopeVer; }
        public Integer getMode() { return mode; }
        public byte[] getCipherBody() { return cipherBody == null ? null : cipherBody.clone(); }
        public Long getClientTsMs() { return clientTsMs; }
    }

    /** Parsed outer protobuf envelope for MSSDK responses (/ri/report, /sdi/get_token). */
    public static final class MssdkResponseEnvelope {
        private final long magicVersion;
        private final long envelopeVer;
        private final Integer mode;
        private final byte[] tokenBlob;
        private final Long serverTsMs;
        private final Long respTsMs;

        private MssdkResponseEnvelope(long magicVersion, long envelopeVer, Integer mode,
                                      byte[] tokenBlob, Long serverTsMs, Long respTsMs) {
            this.magicVersion = magicVersion;
            this.envelopeVer = envelopeVer;
            this.mode = mode;
            this.tokenBlob = tokenBlob == null ? null : tokenBlob.clone();
            this.serverTsMs = serverTsMs;
            this.respTsMs = respTsMs;
        }

        public long getMagicVersion() { return magicVersion; }
        public long getEnvelopeVer() { return envelopeVer; }
        public Integer getMode() { return mode; }
        public byte[] getTokenBlob() { return tokenBlob == null ? null : tokenBlob.clone(); }
        public Long getServerTsMs() { return serverTsMs; }
        public Long getRespTsMs() { return respTsMs; }
    }

    /** Immutable raw HTTP request description. */
    public static final class Request {
        private final String method;
        private final String url;
        private final Map<String, String> headers;
        private final byte[] body;

        private Request(String method, String url, Map<String, String> headers, byte[] body) {
            this.method = method;
            this.url = url;
            this.headers = Collections.unmodifiableMap(new LinkedHashMap<>(headers));
            this.body = body.clone();
        }

        public String getMethod() { return method; }
        public String getUrl() { return url; }
        public Map<String, String> getHeaders() { return headers; }
        public byte[] getBody() { return body.clone(); }
    }

    /**
     * Build the protobuf request envelope. The caller supplies the actual native f4
     * bytes and query parameters (including device/install identifiers); no f4 is fabricated.
     * mode 2 maps to /sdi/get_token, mode 3 to /ri/report.
     */
    public static Request mssdk(int mode, byte[] nativeInnerPayload, long timestampMillis,
                                Map<String, String> queryOverrides, Map<String, String> extraHeaders) {
        if (mode != 2 && mode != 3) throw new IllegalArgumentException("MSSDK mode must be 2 or 3");
        if (nativeInnerPayload == null || nativeInnerPayload.length == 0) {
            throw new IllegalArgumentException("nativeInnerPayload (protobuf field 4) is required");
        }
        String path = mode == 2 ? "/sdi/get_token" : "/ri/report";
        LinkedHashMap<String, String> query = new LinkedHashMap<>();
        query.put("lc_id", "183875662");
        query.put("platform", "iOS");
        query.put("device_platform", "ios");
        query.put("sdk_ver", "v04.10.05-ml-iOS");
        query.put("sdk_ver_code", "67765505");
        query.put("app_ver", "16.0.0");
        query.put("version_code", "16000047");
        query.put("aid", "482431");
        query.put("sdkid", "");
        query.put("subaid", "");
        query.put("bd_did", "");
        query.put("client_type", "inhouse");
        query.put("region_type", "ml");
        query.put("mode", String.valueOf(mode));
        query.put("full_update_version_code", "16000047");
        merge(query, queryOverrides);
        String baseUrl = MSSDK_HOST + path;
        StringBuilder url = new StringBuilder(baseUrl);
        if (!query.isEmpty()) {
            url.append('?');
            appendQuery(url, query);
        }

        byte[] body = mssdkEnvelope(mode, nativeInnerPayload, timestampMillis);
        LinkedHashMap<String, String> headers = new LinkedHashMap<>();
        headers.put("content-type", "application/octet-stream");
        headers.put("user-agent", "ByteDance-MSSDK");
        headers.put("accept", "*/*");
        headers.put("accept-encoding", "gzip, deflate");
        headers.put("sdk-version", "2");
        headers.put("sdk_aid", "3019");
        headers.put("passport-sdk-version", "5.19.0");
        headers.put("passport-sdk-settings", "device_transfer_s_0,device_transfer_ab_0");
        headers.put("x-vc-bdturing-sdk-version", "4.0.2");
        headers.put("x-tt-request-tag", "t=1;n=1;s=-1");
        headers.put("tt-request-time", String.valueOf(timestampMillis));
        headers.put("x-ss-stub", md5Upper(body));
        merge(headers, extraHeaders);
        return new Request("POST", url.toString(), headers, body);
    }

    /**
     * Build an application/x-www-form-urlencoded sinr request body and URL.
     * Query parameters are explicit because the HAR contains duplicated keys and
     * device-specific values; callers should pass the actual app/runtime values.
     */
    public static Request dtraitSinr(String baseUrl, Map<String, String> queryParams,
                                     String payloadBase64, int scene, long signalMillis,
                                     Map<String, String> baseHeaders, Map<String, String> extraHeaders) {
        if (baseUrl == null || !(baseUrl.startsWith("https://") || baseUrl.startsWith("http://"))) {
            throw new IllegalArgumentException("absolute http(s) baseUrl is required");
        }
        if (queryParams == null || queryParams.isEmpty()) throw new IllegalArgumentException("queryParams are required");
        if (payloadBase64 == null || payloadBase64.isEmpty()) throw new IllegalArgumentException("native badger payload is required");
        LinkedHashMap<String, String> query = new LinkedHashMap<>(queryParams);
        StringBuilder url = new StringBuilder(baseUrl);
        url.append(baseUrl.contains("?") ? '&' : '?');
        appendQuery(url, query);

        LinkedHashMap<String, String> form = new LinkedHashMap<>();
        form.put("badger_payload_data", payloadBase64);
        form.put("badger_scene", String.valueOf(scene));
        form.put("badger_signal", String.valueOf(signalMillis));
        String bodyText = encodeForm(form);
        byte[] body = bodyText.getBytes(StandardCharsets.UTF_8);

        LinkedHashMap<String, String> headers = new LinkedHashMap<>();
        headers.put("content-type", "application/x-www-form-urlencoded");
        headers.put("x-ss-stub", md5Upper(body));
        merge(headers, baseHeaders);
        merge(headers, extraHeaders);
        return new Request("POST", url.toString(), headers, body);
    }

    public static byte[] mssdkEnvelope(int mode, byte[] nativeInnerPayload, long timestampMillis) {
        if (mode != 2 && mode != 3) throw new IllegalArgumentException("MSSDK mode must be 2 or 3");
        if (nativeInnerPayload == null || nativeInnerPayload.length == 0) {
            throw new IllegalArgumentException("nativeInnerPayload is required");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(nativeInnerPayload.length + 24);
        writeVarintField(out, 1, MSSDK_MAGIC);
        writeVarintField(out, 2, 2);
        if (mode == 2) writeVarintField(out, 3, 2);
        writeVarint(out, (4L << 3) | 2);
        writeVarint(out, nativeInnerPayload.length);
        out.write(nativeInnerPayload, 0, nativeInnerPayload.length);
        long zigzag = encodeZigZag64(timestampMillis);
        writeVarintField(out, 5, zigzag);
        return out.toByteArray();
    }

    /**
     * Parse the outer protobuf request envelope for /ri/report or /sdi/get_token.
     * Does not decrypt or interpret the inner f4 ciphertext bytes.
     */
    public static MssdkRequestEnvelope parseMssdkRequestEnvelope(byte[] wireBytes) {
        if (wireBytes == null || wireBytes.length == 0) {
            throw new IllegalArgumentException("wireBytes must not be empty");
        }
        ProtoReader reader = new ProtoReader(wireBytes);
        Long f1 = null;
        Long f2 = null;
        Integer f3 = null;
        byte[] f4 = null;
        Long f5 = null;
        while (reader.hasRemaining()) {
            long tag = reader.readVarint();
            int field = (int) (tag >>> 3);
            int wireType = (int) (tag & 0x07);
            if (field <= 0) {
                throw new IllegalArgumentException("Invalid protobuf field number: " + field);
            }
            switch (field) {
                case 1:
                    requireWireType(field, wireType, 0);
                    f1 = reader.readVarint();
                    break;
                case 2:
                    requireWireType(field, wireType, 0);
                    f2 = reader.readVarint();
                    break;
                case 3:
                    requireWireType(field, wireType, 0);
                    f3 = (int) reader.readVarint();
                    break;
                case 4:
                    requireWireType(field, wireType, 2);
                    f4 = reader.readBytes();
                    break;
                case 5:
                    requireWireType(field, wireType, 0);
                    f5 = decodeZigZag64(reader.readVarint());
                    break;
                default:
                    reader.skipField(wireType);
                    break;
            }
        }
        if (f1 == null || f2 == null) {
            throw new IllegalArgumentException("Missing required MSSDK request envelope fields (f1/f2)");
        }
        return new MssdkRequestEnvelope(f1, f2, f3, f4, f5);
    }

    /**
     * Parse the outer protobuf response envelope returned by /ri/report or /sdi/get_token.
     * Does not decrypt or interpret the inner f6 token block.
     */
    public static MssdkResponseEnvelope parseMssdkResponseEnvelope(byte[] wireBytes) {
        if (wireBytes == null || wireBytes.length == 0) {
            throw new IllegalArgumentException("wireBytes must not be empty");
        }
        ProtoReader reader = new ProtoReader(wireBytes);
        Long f1 = null;
        Long f2 = null;
        Integer f5 = null;
        byte[] f6 = null;
        Long f7 = null;
        Long f8 = null;
        while (reader.hasRemaining()) {
            long tag = reader.readVarint();
            int field = (int) (tag >>> 3);
            int wireType = (int) (tag & 0x07);
            if (field <= 0) {
                throw new IllegalArgumentException("Invalid protobuf field number: " + field);
            }
            switch (field) {
                case 1:
                    requireWireType(field, wireType, 0);
                    f1 = reader.readVarint();
                    break;
                case 2:
                    requireWireType(field, wireType, 0);
                    f2 = reader.readVarint();
                    break;
                case 5:
                    requireWireType(field, wireType, 0);
                    f5 = (int) reader.readVarint();
                    break;
                case 6:
                    requireWireType(field, wireType, 2);
                    f6 = reader.readBytes();
                    break;
                case 7:
                    requireWireType(field, wireType, 0);
                    f7 = decodeZigZag64(reader.readVarint());
                    break;
                case 8:
                    requireWireType(field, wireType, 0);
                    f8 = reader.readVarint();
                    break;
                default:
                    reader.skipField(wireType);
                    break;
            }
        }
        if (f1 == null || f2 == null) {
            throw new IllegalArgumentException("Missing required MSSDK response envelope fields (f1/f2)");
        }
        return new MssdkResponseEnvelope(f1, f2, f5, f6, f7, f8);
    }

    public static long encodeZigZag64(long value) {
        return (value << 1) ^ (value >> 63);
    }

    public static long decodeZigZag64(long encoded) {
        return (encoded >>> 1) ^ -(encoded & 1L);
    }

    private static void requireWireType(int field, int actual, int expected) {
        if (actual != expected) {
            throw new IllegalArgumentException(
                "Unexpected wire type for field " + field + ": expected " + expected + ", got " + actual);
        }
    }

    private static final class ProtoReader {
        private final byte[] buf;
        private int pos;

        ProtoReader(byte[] buf) {
            this.buf = buf;
            this.pos = 0;
        }

        boolean hasRemaining() {
            return pos < buf.length;
        }

        long readVarint() {
            long result = 0L;
            int shift = 0;
            while (shift < 64) {
                if (pos >= buf.length) {
                    throw new IllegalArgumentException("Truncated protobuf varint at offset " + pos);
                }
                int b = buf[pos++] & 0xff;
                result |= (long) (b & 0x7f) << shift;
                if ((b & 0x80) == 0) {
                    return result;
                }
                shift += 7;
            }
            throw new IllegalArgumentException("Malformed protobuf varint (>10 bytes) at offset " + pos);
        }

        byte[] readBytes() {
            long rawLen = readVarint();
            if (rawLen < 0 || rawLen > buf.length - pos) {
                throw new IllegalArgumentException(
                    "Invalid protobuf length-delimited size " + rawLen + " at offset " + pos);
            }
            int len = (int) rawLen;
            byte[] slice = new byte[len];
            System.arraycopy(buf, pos, slice, 0, len);
            pos += len;
            return slice;
        }

        void skipField(int wireType) {
            switch (wireType) {
                case 0:
                    readVarint();
                    break;
                case 1:
                    skipFixed(8);
                    break;
                case 2:
                    readBytes();
                    break;
                case 5:
                    skipFixed(4);
                    break;
                default:
                    throw new IllegalArgumentException("Unsupported protobuf wire type: " + wireType);
            }
        }

        private void skipFixed(int n) {
            if (pos + n > buf.length) {
                throw new IllegalArgumentException("Truncated fixed" + (n * 8) + " field at offset " + pos);
            }
            pos += n;
        }
    }

    public static String encodeForm(Map<String, String> fields) {
        StringBuilder out = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, String> e : fields.entrySet()) {
            if (!first) out.append('&');
            first = false;
            out.append(percentEncode(e.getKey())).append('=').append(percentEncode(e.getValue() == null ? "" : e.getValue()));
        }
        return out.toString();
    }

    private static void appendQuery(StringBuilder out, Map<String, String> query) {
        boolean first = true;
        for (Map.Entry<String, String> e : query.entrySet()) {
            if (!first) out.append('&');
            first = false;
            out.append(percentEncode(e.getKey())).append('=').append(percentEncode(e.getValue() == null ? "" : e.getValue()));
        }
    }

    /** RFC 3986 percent encoding (UTF-8, space as %20, not '+'). */
    private static String percentEncode(String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        StringBuilder encoded = new StringBuilder(bytes.length);
        final char[] hex = "0123456789ABCDEF".toCharArray();
        for (byte raw : bytes) {
            int b = raw & 0xff;
            if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
                    || b == '-' || b == '_' || b == '.' || b == '~') {
                encoded.append((char) b);
            } else {
                encoded.append('%').append(hex[b >>> 4]).append(hex[b & 0x0f]);
            }
        }
        return encoded.toString();
    }

    private static String md5Upper(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("MD5").digest(bytes);
            StringBuilder out = new StringBuilder(32);
            for (byte b : digest) out.append(String.format("%02X", b & 0xff));
            return out.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 unavailable", e);
        }
    }

    private static void merge(Map<String, String> target, Map<String, String> values) {
        if (values != null) target.putAll(values);
    }

    private static void writeVarintField(ByteArrayOutputStream out, int field, long value) {
        writeVarint(out, ((long) field << 3));
        writeVarint(out, value);
    }

    private static void writeVarint(ByteArrayOutputStream out, long value) {
        while ((value & ~0x7fL) != 0) {
            out.write((int) ((value & 0x7f) | 0x80));
            value >>>= 7;
        }
        out.write((int) value);
    }
}
