package com.anjia.unidbgserver.service;

import org.junit.jupiter.api.Test;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityRequestWireBuilderTest {

    @Test
    void buildsSdiEnvelopeWithNativePayloadAndZigzagTimestamp() throws Exception {
        byte[] payload = new byte[]{0x11, 0x22, 0x33};
        long timestamp = 1_700_000_000_123L;
        SecurityRequestWireBuilder.Request request = SecurityRequestWireBuilder.mssdk(
            2, payload, timestamp,
            singleton("iid", "123", "device_id", "456", "did", "456"), null);

        assertEquals("POST", request.getMethod());
        assertTrue(request.getUrl().startsWith("https://mssdk.bytedance.com/sdi/get_token?"));
        assertTrue(request.getUrl().contains("mode=2"));
        assertTrue(request.getUrl().contains("iid=123"));
        assertArrayEquals(new byte[]{
            0x08, (byte) 0xc4, (byte) 0x90, (byte) 0x80, (byte) 0x82, 0x04,
            0x10, 0x02, 0x18, 0x02, 0x22, 0x03, 0x11, 0x22, 0x33,
            0x28, (byte) 0xf6, (byte) 0xa1, (byte) 0xab, (byte) 0xfe, (byte) 0xf9, 0x62
        }, request.getBody());
        assertEquals(md5Upper(request.getBody()), request.getHeaders().get("x-ss-stub"));
    }

    @Test
    void riEnvelopeOmitsFieldThreeAndUsesRfc3986QueryEncoding() {
        SecurityRequestWireBuilder.Request request = SecurityRequestWireBuilder.mssdk(
            3, new byte[]{1}, 0,
            singleton("iid", "a b", "device_id", "x/y", "did", "x/y"), null);
        byte[] body = request.getBody();
        assertEquals(0x08, body[0] & 0xff);
        assertEquals(0x10, body[6] & 0xff);
        assertEquals(0x22, body[8] & 0xff);
        assertTrue(request.getUrl().contains("iid=a%20b"));
        assertTrue(request.getUrl().contains("device_id=x%2Fy"));
        assertTrue(!request.getUrl().contains("mode=2"));
    }

    @Test
    void buildsDtraitFormWithBase64SafeRfc3986Encoding() throws Exception {
        Map<String, String> query = new LinkedHashMap<>();
        query.put("aid", "482431");
        query.put("device_id", "123");
        query.put("label", "a b/c");
        Map<String, String> baseHeaders = singleton("user-agent", "Grace test", "cookie", "caller-cookie");
        SecurityRequestWireBuilder.Request request = SecurityRequestWireBuilder.dtraitSinr(
            "https://api-normal.doubao.com/passport/dtrait/sinr/", query,
            "YWJj+/=", 23, 1_700_000_000_123L, baseHeaders, null);

        assertEquals("POST", request.getMethod());
        assertTrue(request.getUrl().contains("label=a%20b%2Fc"));
        assertEquals("caller-cookie", request.getHeaders().get("cookie"));
        assertEquals(md5Upper(request.getBody()), request.getHeaders().get("x-ss-stub"));
        String form = new String(request.getBody(), StandardCharsets.UTF_8);
        Map<String, String> decoded = new LinkedHashMap<>();
        for (String pair : form.split("&")) {
            String[] kv = pair.split("=", 2);
            decoded.put(URLDecoder.decode(kv[0], "UTF-8"), URLDecoder.decode(kv[1], "UTF-8"));
        }
        assertEquals("YWJj+/=", decoded.get("badger_payload_data"));
        assertEquals("23", decoded.get("badger_scene"));
        assertEquals("1700000000123", decoded.get("badger_signal"));
    }

    @Test
    void roundTripsRiAndSdiRequestEnvelopesMatchingHarFraming() {
        byte[] riPayload = new byte[5584];
        riPayload[0] = (byte) 0xd6;
        riPayload[riPayload.length - 1] = 0x51;
        long riTs = 1_796_792_925_462L;
        byte[] riWire = SecurityRequestWireBuilder.mssdkEnvelope(3, riPayload, riTs);
        assertEquals(5602, riWire.length);
        // Header: 08 c4 90 80 82 04 | 10 02 | 22 d0 2b
        assertArrayEquals(hexToBytes("08c490808204100222d02b"), slice(riWire, 0, 11));
        // Tail f5 ZigZag: 28 ac f4 a1 93 cb 68
        assertArrayEquals(hexToBytes("28acf4a193cb68"), slice(riWire, riWire.length - 7, 7));

        SecurityRequestWireBuilder.MssdkRequestEnvelope parsedRi =
            SecurityRequestWireBuilder.parseMssdkRequestEnvelope(riWire);
        assertEquals(SecurityRequestWireBuilder.MSSDK_MAGIC, parsedRi.getMagicVersion());
        assertEquals(2L, parsedRi.getEnvelopeVer());
        assertNull(parsedRi.getMode());
        assertArrayEquals(riPayload, parsedRi.getCipherBody());
        assertEquals(Long.valueOf(riTs), parsedRi.getClientTsMs());

        byte[] sdiPayload = new byte[1072];
        sdiPayload[0] = 0x66;
        sdiPayload[sdiPayload.length - 1] = (byte) 0x8d;
        long sdiTs = 1_796_792_926_347L;
        byte[] sdiWire = SecurityRequestWireBuilder.mssdkEnvelope(2, sdiPayload, sdiTs);
        assertEquals(1092, sdiWire.length);
        // Header: 08 c4 90 80 82 04 | 10 02 | 18 02 | 22 b0 08
        assertArrayEquals(hexToBytes("08c4908082041002180222b008"), slice(sdiWire, 0, 13));
        // Tail f5 ZigZag: 28 96 82 a2 93 cb 68
        assertArrayEquals(hexToBytes("289682a293cb68"), slice(sdiWire, sdiWire.length - 7, 7));

        SecurityRequestWireBuilder.MssdkRequestEnvelope parsedSdi =
            SecurityRequestWireBuilder.parseMssdkRequestEnvelope(sdiWire);
        assertEquals(SecurityRequestWireBuilder.MSSDK_MAGIC, parsedSdi.getMagicVersion());
        assertEquals(2L, parsedSdi.getEnvelopeVer());
        assertEquals(Integer.valueOf(2), parsedSdi.getMode());
        assertArrayEquals(sdiPayload, parsedSdi.getCipherBody());
        assertEquals(Long.valueOf(sdiTs), parsedSdi.getClientTsMs());
    }

    @Test
    void parsesDocumentedHarMssdkResponseEnvelopes() {
        // docs/MSSDK_PROTOBUF_ANALYSIS.md #70 /ri/report (56 bytes)
        byte[] riRespBytes = Base64.getDecoder().decode(
            "CKSMkIEEEAIyIBMbIONWSASNUDhwVt7VrdX/+mqdTCBzsYbwqHDleIybOOCBopPLaEC8h9HJpTQ=");
        assertEquals(56, riRespBytes.length);
        SecurityRequestWireBuilder.MssdkResponseEnvelope riResp =
            SecurityRequestWireBuilder.parseMssdkResponseEnvelope(riRespBytes);
        assertEquals(SecurityRequestWireBuilder.MSSDK_RESPONSE_MAGIC, riResp.getMagicVersion());
        assertEquals(2L, riResp.getEnvelopeVer());
        assertNull(riResp.getMode());
        assertEquals(32, riResp.getTokenBlob().length);
        assertArrayEquals(
            hexToBytes("131b20e35648048d50387056ded5add5fffa6a9d4c2073b186f0a870e5788c9b"),
            riResp.getTokenBlob());
        assertEquals(Long.valueOf(1_796_792_926_320L), riResp.getServerTsMs());
        assertEquals(Long.valueOf(1_796_792_927_164L), riResp.getRespTsMs());

        // docs/MSSDK_PROTOBUF_ANALYSIS.md #67 /sdi/get_token (76 bytes)
        byte[] sdiRespBytes = Base64.getDecoder().decode(
            "CKSMkIEEEAIoAjJAFp4qD+AgcEe/tq50ERJJ525tzW9nuJMefXkcnBcRD8FhdIs/botUfs5DXEjqArSEblSrVdwcVYFrRsBou8knsg==");
        assertEquals(76, sdiRespBytes.length);
        SecurityRequestWireBuilder.MssdkResponseEnvelope sdiResp =
            SecurityRequestWireBuilder.parseMssdkResponseEnvelope(sdiRespBytes);
        assertEquals(SecurityRequestWireBuilder.MSSDK_RESPONSE_MAGIC, sdiResp.getMagicVersion());
        assertEquals(2L, sdiResp.getEnvelopeVer());
        assertEquals(Integer.valueOf(2), sdiResp.getMode());
        assertEquals(64, sdiResp.getTokenBlob().length);
        assertArrayEquals(
            hexToBytes("169e2a0fe0207047bfb6ae74111249e76e6dcd6f67b8931e7d791c9c17110fc1"
                + "61748b3f6e8b547ece435c48ea02b4846e54ab55dc1c55816b46c068bbc927b2"),
            sdiResp.getTokenBlob());
        assertNull(sdiResp.getServerTsMs());
        assertNull(sdiResp.getRespTsMs());
    }

    @Test
    void zigzagRoundTripsPositiveZeroAndNegativeValues() {
        long[] samples = {0L, 1L, -1L, 2L, -2L, 1_796_792_925_462L, Long.MAX_VALUE / 2, Long.MIN_VALUE / 2};
        for (long v : samples) {
            long enc = SecurityRequestWireBuilder.encodeZigZag64(v);
            assertEquals(v, SecurityRequestWireBuilder.decodeZigZag64(enc));
        }
    }

    @Test
    void rejectsInvalidInputsAndMalformedProtobufWireBytes() {
        assertThrows(IllegalArgumentException.class,
            () -> SecurityRequestWireBuilder.mssdk(1, new byte[]{1}, 0L, null, null));
        assertThrows(IllegalArgumentException.class,
            () -> SecurityRequestWireBuilder.mssdk(2, new byte[0], 0L, null, null));
        assertThrows(IllegalArgumentException.class,
            () -> SecurityRequestWireBuilder.dtraitSinr(
                "ftp://invalid", singleton("aid", "1"), "YWJj", 23, 1L, null, null));
        assertThrows(IllegalArgumentException.class,
            () -> SecurityRequestWireBuilder.parseMssdkRequestEnvelope(new byte[0]));
        assertThrows(IllegalArgumentException.class,
            () -> SecurityRequestWireBuilder.parseMssdkRequestEnvelope(new byte[]{0x08, (byte) 0x80}));
        // Length-delimited field claims 10 bytes but only 2 remain
        assertThrows(IllegalArgumentException.class,
            () -> SecurityRequestWireBuilder.parseMssdkResponseEnvelope(
                hexToBytes("08a48c9081041002320a0102")));
        // Unsupported wire type 3 (start group)
        assertThrows(IllegalArgumentException.class,
            () -> SecurityRequestWireBuilder.parseMssdkResponseEnvelope(
                hexToBytes("08a48c90810410027b")));
    }

    private static byte[] slice(byte[] src, int offset, int len) {
        byte[] out = new byte[len];
        System.arraycopy(src, offset, out, 0, len);
        return out;
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static Map<String, String> singleton(String... pairs) {
        Map<String, String> map = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) map.put(pairs[i], pairs[i + 1]);
        return map;
    }

    private static String md5Upper(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("MD5").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte b : digest) result.append(String.format("%02X", b & 0xff));
        return result.toString();
    }
}
