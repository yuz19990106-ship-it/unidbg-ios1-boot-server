package com.anjia.unidbgserver.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.zip.GZIPInputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Pure offline protocol tests for {@link AppLogProtocolCodec}.
 *
 * <p>Core tests use self-contained fixtures (zero external dependencies).
 * The optional HAR verification test runs only when the local capture file is present.</p>
 */
class AppLogProtocolCodecTest {

    private static final String SAMPLE_KEY = "95781785-CEAC-4E2F-A1AC-B91DF142";
    private static final String SAMPLE_IV = "9B4CF672-2ABC-44";

    /** Captured HAR #141 (/service/2/log_settings/) 496-byte encrypted response. */
    private static final String LOG_SETTINGS_RESP_B64 =
        "eBx2cff3XGhseePScYxPaT3UWmZwCJRMdX92TU6g1CVNtPZnRWnAFRU2Zr+B+wfY"
            + "+DIQFhuQdgScTxTt5yasVNdz3RTPVXhYIFB3Z+jUVdDbjtepJ03WehGk4G75OPpC"
            + "lXc8w1G+Pg9a5fj7s65rAxxgclqM6NclDUf89hZyyMwbU2ISdBihq3QsuTR7IX1l"
            + "RmBHbCgYMHctY5yjKsOUyRRodabgY6iGvdOFm+t/7B00s8xYnhrsb68Y0XPv1O/7"
            + "Fsi4/35+Jco3bgUSnRITZ7PheEhntIh2d/8092Ir2gOfralGrTMyj1erDqNxUNvI"
            + "0o9mwGKAJq6gm5XojwGu3lIzwr7OAe4X0Vng+6Xl0d3VMsGQuYf7V2dWIhrN0Y+M"
            + "AUAHg/T+rpmYnmyOds53qdhkj30R95ORQmzxUwUAicSkXujsuOHH/acFe8HCJYxj"
            + "goh7dUawfCXASmMOwjo5Lv4EhQ+asulsEDxfNWUESS2IkCbk22j2m0D1sQsFOZx9"
            + "NtKWflGjNUrjaIV0K5ZzjoONd4AJREzu92k4ztbFwH7lKEPxIF3NILcvsOiZ86B0"
            + "pV9wmoRBtAmPTMyzHUjiCZvKXAeZyu5mpGDIuEvrsmmnbByIbFcQ5XLaKG/LUb2D"
            + "VmoMztOvldoXCa/Uwlr2Ng==";

    /** Captured HAR #108 (/service/2/app_log/) 144-byte encrypted response. */
    private static final String APP_LOG_RESP_B64 =
        "f9wIlVRc43wFdL78O99YvuW4eH035fREGuBzy/PAJhwGbH40yWvFSwUGdOaVCLie"
            + "ijnR6khNj02lHMOztFNAdYNHuB2DSU06lJ5kdJLkRQI1XOKijeDVuB430a3oBkiS"
            + "SnrgOZwa+vOkaNRKE8E9qsTEzhv81oodpkvxwmGo6kfsqkEwGXaMvkPSuSAWgbhw";

    @Test
    void decryptsCapturedLogSettingsResponseFixture() {
        byte[] cipher = Base64.getDecoder().decode(LOG_SETTINGS_RESP_B64);
        assertEquals(496, cipher.length);

        AppLogProtocolCodec.AppLogResponseEnvelope env =
            AppLogProtocolCodec.parseResponseEnvelope(cipher, SAMPLE_KEY, SAMPLE_IV);

        assertEquals(AppLogProtocolCodec.EXPECTED_MAGIC_TAG, env.getMagicTag());
        assertNull(env.getMessage());
        assertEquals(Long.valueOf(1796792923L), env.getServerTime());
        assertTrue(env.hasConfig());

        JSONObject root = JSON.parseObject(env.getRawJson());
        JSONObject config = root.getJSONObject("config");
        assertEquals(Integer.valueOf(60), config.getInteger("batch_event_interval"));
        assertEquals(Integer.valueOf(30), config.getInteger("session_interval"));
        assertEquals(Integer.valueOf(1), config.getInteger("use_new_encrypt"));
        assertEquals(Integer.valueOf(21600), config.getInteger("fetch_interval"));
        assertTrue(config.getJSONArray("real_time_events").contains("realtime_click"));
    }

    @Test
    void decryptsCapturedAppLogResponseFixture() {
        byte[] cipher = Base64.getDecoder().decode(APP_LOG_RESP_B64);
        assertEquals(144, cipher.length);

        AppLogProtocolCodec.AppLogResponseEnvelope env =
            AppLogProtocolCodec.parseResponseEnvelope(cipher, SAMPLE_KEY, SAMPLE_IV);

        assertEquals(AppLogProtocolCodec.EXPECTED_MAGIC_TAG, env.getMagicTag());
        assertEquals("success", env.getMessage());
        assertEquals(Long.valueOf(1796792923L), env.getServerTime());
        assertEquals(Long.valueOf(1290197549727584L), env.getUid());
        assertEquals(Integer.valueOf(0), env.getUserIsAuth());
        assertEquals(Integer.valueOf(0), env.getUserIsLogin());
        assertEquals(Integer.valueOf(12), env.getUserType());
        assertFalse(env.hasConfig());
    }

    @Test
    void encryptAndDecryptRoundTrip() {
        String sample = "{\"magic_tag\":\"ss_app_log\",\"message\":\"success\",\"server_time\":1796793000}";
        byte[] encrypted = AppLogProtocolCodec.encryptResponse(
            sample.getBytes(StandardCharsets.UTF_8), SAMPLE_KEY, SAMPLE_IV);
        assertEquals(0, encrypted.length % 16);

        AppLogProtocolCodec.AppLogResponseEnvelope decoded =
            AppLogProtocolCodec.parseResponseEnvelope(encrypted, SAMPLE_KEY, SAMPLE_IV);
        assertEquals("ss_app_log", decoded.getMagicTag());
        assertEquals("success", decoded.getMessage());
        assertEquals(Long.valueOf(1796793000L), decoded.getServerTime());
    }

    @Test
    void parsesRequestEnvelopeMetadata() {
        String reqJson = "{"
            + "\"magic_tag\":\"ss_app_log\","
            + "\"key\":\"" + SAMPLE_KEY + "\","
            + "\"iv\":\"" + SAMPLE_IV + "\","
            + "\"uid_enable\":1,"
            + "\"local_time\":1796792923.25,"
            + "\"time_sync\":{\"local_time\":1796792923,\"server_time\":1796792923},"
            + "\"header\":{\"device_id\":\"3541997363421228\",\"install_id\":\"3902583381432480\",\"sdk_version\":21400,\"request_from\":7},"
            + "\"launch\":[{\"session_id\":\"S1\"}],"
            + "\"event_v3\":[{\"event\":\"launch_log\"},{\"event\":\"open_grace\"}]"
            + "}";

        AppLogProtocolCodec.AppLogRequestEnvelope req = AppLogProtocolCodec.parseRequestEnvelope(reqJson);
        assertEquals("ss_app_log", req.getMagicTag());
        assertEquals(SAMPLE_KEY, req.getKey());
        assertEquals(SAMPLE_IV, req.getIv());
        assertEquals(Integer.valueOf(1), req.getUidEnable());
        assertEquals(Double.valueOf(1796792923.25), req.getLocalTime());
        assertEquals(Long.valueOf(1796792923L), req.getTimeSyncLocal());
        assertEquals(Long.valueOf(1796792923L), req.getTimeSyncServer());
        assertEquals("3541997363421228", req.getDeviceId());
        assertEquals("3902583381432480", req.getInstallId());
        assertEquals("21400", req.getSdkVersion());
        assertEquals(Integer.valueOf(7), req.getRequestFrom());
        assertEquals(1, req.getLaunchCount());
        assertEquals(0, req.getTerminateCount());
        assertEquals(2, req.getEventV3Count());
    }

    @Test
    void rejectsInvalidCodecInputs() {
        byte[] validCipher = Base64.getDecoder().decode(APP_LOG_RESP_B64);

        assertThrows(IllegalArgumentException.class,
            () -> AppLogProtocolCodec.decryptResponse(null, SAMPLE_KEY, SAMPLE_IV));
        assertThrows(IllegalArgumentException.class,
            () -> AppLogProtocolCodec.decryptResponse(new byte[15], SAMPLE_KEY, SAMPLE_IV));
        assertThrows(IllegalArgumentException.class,
            () -> AppLogProtocolCodec.decryptResponse(validCipher, "short-key", SAMPLE_IV));
        assertThrows(IllegalArgumentException.class,
            () -> AppLogProtocolCodec.decryptResponse(validCipher, SAMPLE_KEY, "short-iv"));
        assertThrows(IllegalArgumentException.class,
            () -> AppLogProtocolCodec.decryptResponse(validCipher, "00000000000000000000000000000000", SAMPLE_IV));
        assertThrows(IllegalArgumentException.class,
            () -> AppLogProtocolCodec.parseRequestEnvelope("  "));
    }

    @Test
    void verifiesAllCapturedHarLogSettingsAndAppLogPairsWhenPresent() throws Exception {
        Path harPath = Paths.get("data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har");
        Assumptions.assumeTrue(Files.isRegularFile(harPath), "Local HAR fixture not present");

        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath("/nonexistent/test-no-ipa.ipa");
        props.setPreload(false);
        props.setAsync(false);
        props.setVerbose(false);
        TTEncryptService tcService = new TTEncryptService(props);
        try {
            JSONObject har = JSON.parseObject(new String(Files.readAllBytes(harPath), StandardCharsets.UTF_8));
            JSONArray entries = har.getJSONObject("log").getJSONArray("entries");
            int logSettingsCount = 0;
            int appLogCount = 0;

            for (int i = 0; i < entries.size(); i++) {
                JSONObject entry = entries.getJSONObject(i);
                JSONObject request = entry.getJSONObject("request");
                String path = URI.create(request.getString("url")).getPath();
                if (!"/service/2/log_settings/".equals(path) && !"/service/2/app_log/".equals(path)) {
                    continue;
                }

                JSONObject postData = request.getJSONObject("postData");
                byte[] reqBytes = decodeHarBody(postData.getString("text"), postData.getString("encoding"));
                byte[] tcInner = tcService.tcDecrypt(reqBytes);
                String reqJson = new String(gunzip(tcInner), StandardCharsets.UTF_8);
                AppLogProtocolCodec.AppLogRequestEnvelope reqEnv = AppLogProtocolCodec.parseRequestEnvelope(reqJson);

                assertEquals(AppLogProtocolCodec.EXPECTED_MAGIC_TAG, reqEnv.getMagicTag());
                assertNotNull(reqEnv.getKey());
                assertNotNull(reqEnv.getIv());

                JSONObject content = entry.getJSONObject("response").getJSONObject("content");
                byte[] respBytes = decodeHarBody(content.getString("text"), content.getString("encoding"));
                AppLogProtocolCodec.AppLogResponseEnvelope respEnv =
                    AppLogProtocolCodec.parseResponseEnvelope(respBytes, reqEnv.getKey(), reqEnv.getIv());

                assertEquals(AppLogProtocolCodec.EXPECTED_MAGIC_TAG, respEnv.getMagicTag());
                assertNotNull(respEnv.getServerTime());

                if ("/service/2/log_settings/".equals(path)) {
                    assertTrue(respEnv.hasConfig());
                    assertNull(reqEnv.getRequestFrom());
                    logSettingsCount++;
                } else {
                    assertEquals("success", respEnv.getMessage());
                    assertNotNull(reqEnv.getRequestFrom());
                    assertTrue(reqEnv.getRequestFrom() == 1 || reqEnv.getRequestFrom() == 7,
                        "unexpected request_from: " + reqEnv.getRequestFrom());
                    appLogCount++;
                }
            }

            assertEquals(1, logSettingsCount);
            assertEquals(16, appLogCount);
        } finally {
            tcService.destroy();
        }
    }

    private static byte[] decodeHarBody(String text, String encoding) {
        if ("base64".equalsIgnoreCase(encoding)) {
            return Base64.getDecoder().decode(text);
        }
        return text.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] gunzip(byte[] gz) throws Exception {
        try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(gz));
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }
}
