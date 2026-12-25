package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.GraceIpaEngine;
import com.anjia.unidbgserver.service.MssdkService;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import com.anjia.unidbgserver.service.SecurityRequestWireBuilder;
import java.util.Base64;
import java.util.Arrays;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Pure offline unit tests for {@link MssdkService} and {@link MssdkController}.
 * No local IPA, device, or network access required.
 */
class MssdkServiceAndControllerTest {

    @Test
    void returnsIpaUnavailableWhenEngineMissingOrUnavailable() {
        MssdkService serviceWithoutEngine = new MssdkService();
        Map<String, Object> r1 = serviceWithoutEngine.report("raw", "{}");
        assertEquals("/ri/report", r1.get("endpoint"));
        assertEquals(MssdkService.MODE_REPORT, r1.get("mode"));
        assertEquals(Boolean.FALSE, r1.get("native"));
        assertEquals("ipa_unavailable", r1.get("status"));
        assertNull(r1.get("x-khan"));
        assertEquals(Collections.emptyMap(), r1.get("headers"));

        GraceIpaEngine unavailableEngine = mock(GraceIpaEngine.class);
        when(unavailableEngine.isIpaAvailable()).thenReturn(false);
        MssdkService serviceWithUnavailable = new MssdkService();
        ReflectionTestUtils.setField(serviceWithUnavailable, "graceIpaEngine", unavailableEngine);

        Map<String, Object> r2 = serviceWithUnavailable.getToken("init", "{}");
        assertEquals("/sdi/get_token", r2.get("endpoint"));
        assertEquals(MssdkService.MODE_GET_TOKEN, r2.get("mode"));
        assertEquals("ipa_unavailable", r2.get("status"));
    }

    @Test
    void handlesNativeSuccessEmptyAndExceptionStates() {
        GraceIpaEngine engine = mock(GraceIpaEngine.class);
        when(engine.isIpaAvailable()).thenReturn(true);

        Map<String, String> nativeHeaders = new LinkedHashMap<>();
        nativeHeaders.put("x-khan", "MOCK_KHAN_TOKEN");
        when(engine.getReportRaw("url-report", "{\"a\":1}", MssdkService.MODE_REPORT))
            .thenReturn(nativeHeaders);
        when(engine.getReportRaw("empty-case", null, MssdkService.MODE_GET_TOKEN))
            .thenReturn(null);
        when(engine.getReportRaw("boom", null, MssdkService.MODE_REPORT))
            .thenThrow(new RuntimeException("emulator timeout"));

        MssdkService service = new MssdkService();
        ReflectionTestUtils.setField(service, "graceIpaEngine", engine);

        Map<String, Object> ok = service.report("url-report", "{\"a\":1}");
        assertEquals("ok", ok.get("status"));
        assertEquals(Boolean.TRUE, ok.get("native"));
        assertEquals("MOCK_KHAN_TOKEN", ok.get("x-khan"));
        assertEquals(nativeHeaders, ok.get("headers"));

        Map<String, Object> empty = service.getToken("empty-case", null);
        assertEquals("native_empty", empty.get("status"));
        assertNull(empty.get("x-khan"));
        assertEquals(Collections.emptyMap(), empty.get("headers"));

        Map<String, Object> err = service.report("boom", null);
        assertEquals("error", err.get("status"));
        assertEquals("emulator timeout", err.get("message"));
        assertNull(err.get("x-khan"));
    }

    @Test
    void controllerRoutesReportAndGetTokenEndpoints() throws Exception {
        MssdkService service = mock(MssdkService.class);
        Map<String, Object> reportResp = new LinkedHashMap<>();
        reportResp.put("endpoint", "/ri/report");
        reportResp.put("mode", MssdkService.MODE_REPORT);
        reportResp.put("status", "ok");
        reportResp.put("x-khan", "KHAN_RI");
        when(service.report("ri-arg", "{\"k\":\"v\"}")).thenReturn(reportResp);

        Map<String, Object> tokenResp = new LinkedHashMap<>();
        tokenResp.put("endpoint", "/sdi/get_token");
        tokenResp.put("mode", MssdkService.MODE_GET_TOKEN);
        tokenResp.put("status", "ipa_unavailable");
        tokenResp.put("x-khan", null);
        when(service.getToken(null, null)).thenReturn(tokenResp);

        MssdkController controller = new MssdkController();
        ReflectionTestUtils.setField(controller, "mssdkService", service);
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller).build();

        mockMvc.perform(post("/api/mssdk/report")
                .param("reportRaw", "ri-arg")
                .param("customInfo", "{\"k\":\"v\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.endpoint").value("/ri/report"))
            .andExpect(jsonPath("$.mode").value(3))
            .andExpect(jsonPath("$.status").value("ok"))
            .andExpect(jsonPath("$.x-khan").value("KHAN_RI"));

        mockMvc.perform(post("/api/mssdk/get-token"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.endpoint").value("/sdi/get_token"))
            .andExpect(jsonPath("$.mode").value(2))
            .andExpect(jsonPath("$.status").value("ipa_unavailable"));

        verify(service).report("ri-arg", "{\"k\":\"v\"}");
        verify(service).getToken(null, null);
    }

    @Test
    void truncated48BF4IsReportedIncompleteAndNeverSendable() {
        GraceIpaEngine engine = mock(GraceIpaEngine.class);
        when(engine.isIpaAvailable()).thenReturn(true);
        byte[] f4 = new byte[48];
        Arrays.fill(f4, (byte) 0x5a);
        String khan = Base64.getEncoder().encodeToString(
            SecurityRequestWireBuilder.mssdkEnvelope(3, f4, 1796792925462L));
        Map<String, String> h = new LinkedHashMap<>();
        h.put("x-khan", khan);
        when(engine.getReportRaw("r", null, MssdkService.MODE_REPORT)).thenReturn(h);
        MssdkService svc = new MssdkService();
        ReflectionTestUtils.setField(svc, "graceIpaEngine", engine);
        Map<String, Object> r = svc.report("r", null);
        assertEquals("ok", r.get("status"));
        assertEquals("incomplete_truncated_f4", r.get("envelope_status"));
        assertEquals(Boolean.FALSE, r.get("sendable"));
        assertEquals(48, r.get("f4_length"));
        assertEquals(5584, r.get("expected_f4_length"));
        assertTrue(String.valueOf(r.get("gap")).contains("48B"));
        assertTrue(String.valueOf(r.get("next_reverse_point")).contains("report:toHost:"));
        assertEquals(null, r.get("body_base64"));
    }

    @Test
    void assembleBuildsCompleteEnvelopeFromSuppliedRealF4() {
        MssdkService svc = new MssdkService();
        byte[] payload = new byte[1072];
        payload[0] = 0x66;
        long ts = 1796792926347L;
        Map<String, Object> r = svc.assemble(2, Base64.getEncoder().encodeToString(payload), ts,
            java.util.Collections.singletonMap("iid", "3902583381432480"));
        assertEquals("ok", r.get("status"));
        assertEquals("assembled_from_supplied_f4", r.get("envelope_status"));
        assertEquals(Boolean.TRUE, r.get("sendable"));
        assertEquals(1092, r.get("body_length"));
        byte[] body = Base64.getDecoder().decode((String) r.get("body_base64"));
        SecurityRequestWireBuilder.MssdkRequestEnvelope parsed =
            SecurityRequestWireBuilder.parseMssdkRequestEnvelope(body);
        assertEquals(SecurityRequestWireBuilder.MSSDK_MAGIC, parsed.getMagicVersion());
        assertEquals(2L, parsed.getEnvelopeVer());
        assertEquals(Integer.valueOf(2), parsed.getMode());
        assertArrayEquals(payload, parsed.getCipherBody());
        assertEquals(Long.valueOf(ts), parsed.getClientTsMs());
        assertTrue(String.valueOf(r.get("url")).contains("mode=2"));
        assertTrue(String.valueOf(r.get("url")).contains("iid=3902583381432480"));

        Map<String, Object> r3 = svc.assemble(3, Base64.getEncoder().encodeToString(new byte[5584]), 1796792925462L, null);
        assertEquals("ok", r3.get("status"));
        assertEquals(5602, r3.get("body_length"));
        SecurityRequestWireBuilder.MssdkRequestEnvelope parsed3 = SecurityRequestWireBuilder.parseMssdkRequestEnvelope(
            Base64.getDecoder().decode((String) r3.get("body_base64")));
        assertEquals(null, parsed3.getMode());
    }

    @Test
    void assembleRefusesMissingOrInvalidF4() {
        MssdkService svc = new MssdkService();
        Map<String, Object> missing = svc.assemble(3, null, null, null);
        assertEquals("incomplete_missing_f4", missing.get("status"));
        assertEquals(Boolean.FALSE, missing.get("sendable"));
        Map<String, Object> bad = svc.assemble(3, "!!!not-base64!!!", null, null);
        assertEquals("invalid_f4_base64", bad.get("status"));
        Map<String, Object> badMode = svc.assemble(9, Base64.getEncoder().encodeToString(new byte[]{1}), null, null);
        assertEquals("invalid_mode", badMode.get("status"));
    }

    @Test
    void controllerAssembleRouteReturnsBodyBase64() throws Exception {
        MssdkController controller = new MssdkController();
        ReflectionTestUtils.setField(controller, "mssdkService", new MssdkService());
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
        mockMvc.perform(post("/api/mssdk/assemble")
                .param("mode", "2")
                .param("nativeInnerPayloadBase64", Base64.getEncoder().encodeToString(new byte[]{1,2,3}))
                .param("timestampMillis", "1700000000123")
                .param("queryIid", "123"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("ok"))
            .andExpect(jsonPath("$.sendable").value(true))
            .andExpect(jsonPath("$.envelope_status").value("assembled_from_supplied_f4"))
            .andExpect(jsonPath("$.body_base64").isString());
        mockMvc.perform(post("/api/mssdk/assemble").param("mode", "3"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("incomplete_missing_f4"))
            .andExpect(jsonPath("$.sendable").value(false))
            .andExpect(jsonPath("$.gap").isString());
    }

    @Test
    void captureNativeReturnsSendableCompleteEnvelopesFromEngineHook() throws Exception {
        GraceIpaEngine engine = mock(GraceIpaEngine.class);
        when(engine.isIpaAvailable()).thenReturn(true);

        byte[] f4Token = new byte[720];
        Arrays.fill(f4Token, (byte) 0x33);
        byte[] tokenBody = SecurityRequestWireBuilder.mssdkEnvelope(2, f4Token, 1798181285276L);

        byte[] f4Report = new byte[3200];
        Arrays.fill(f4Report, (byte) 0x44);
        byte[] reportBody = SecurityRequestWireBuilder.mssdkEnvelope(3, f4Report, 1798181286725L);

        String tokenUrl = "https://mssdk.bytedance.com/sdi/get_token?aid=482431&device_id=12345&iid=67890&mode=2";
        String reportUrl = "https://mssdk.bytedance.com/ri/report?aid=482431&device_id=12345&iid=67890&mode=3";

        when(engine.triggerMsReportAndCapture("12345", "67890", "did-iid-update", ""))
            .thenReturn(Arrays.asList(
                new GraceIpaEngine.CapturedMsHttpRequest(tokenUrl, tokenBody, 1798181285276L),
                new GraceIpaEngine.CapturedMsHttpRequest(reportUrl, reportBody, 1798181286725L)
            ));

        MssdkService svc = new MssdkService();
        ReflectionTestUtils.setField(svc, "graceIpaEngine", engine);

        Map<String, Object> all = svc.captureAll("12345", "67890", null);
        assertEquals("ok", all.get("status"));
        assertEquals(2, all.get("captured_count"));

        @SuppressWarnings("unchecked")
        Map<String, Object> tok = (Map<String, Object>) all.get("get_token");
        assertEquals("ok", tok.get("status"));
        assertEquals("native_captured_complete", tok.get("envelope_status"));
        assertEquals(Boolean.TRUE, tok.get("sendable"));
        assertEquals(720, tok.get("f4_length"));
        assertEquals(tokenBody.length, tok.get("body_length"));
        assertEquals(tokenUrl, tok.get("url"));
        assertArrayEquals(tokenBody, Base64.getDecoder().decode((String) tok.get("body_base64")));

        @SuppressWarnings("unchecked")
        Map<String, Object> rep = (Map<String, Object>) all.get("report");
        assertEquals("ok", rep.get("status"));
        assertEquals("native_captured_complete", rep.get("envelope_status"));
        assertEquals(Boolean.TRUE, rep.get("sendable"));
        assertEquals(3200, rep.get("f4_length"));
        assertEquals(reportBody.length, rep.get("body_length"));
        assertEquals(reportUrl, rep.get("url"));
        assertArrayEquals(reportBody, Base64.getDecoder().decode((String) rep.get("body_base64")));

        MssdkController controller = new MssdkController();
        ReflectionTestUtils.setField(controller, "mssdkService", svc);
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller).build();

        mockMvc.perform(post("/api/mssdk/capture")
                .param("deviceId", "12345")
                .param("installId", "67890"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("ok"))
            .andExpect(jsonPath("$.get_token.sendable").value(true))
            .andExpect(jsonPath("$.get_token.f4_length").value(720))
            .andExpect(jsonPath("$.report.sendable").value(true))
            .andExpect(jsonPath("$.report.f4_length").value(3200));

        mockMvc.perform(post("/api/mssdk/report")
                .param("deviceId", "12345")
                .param("installId", "67890"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.sendable").value(true))
            .andExpect(jsonPath("$.envelope_status").value("native_captured_complete"))
            .andExpect(jsonPath("$.f4_length").value(3200));

        mockMvc.perform(post("/api/mssdk/get-token")
                .param("deviceId", "12345")
                .param("installId", "67890"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.sendable").value(true))
            .andExpect(jsonPath("$.envelope_status").value("native_captured_complete"))
            .andExpect(jsonPath("$.f4_length").value(720));
    }

    @Test
    void captureNeverLeaksDifferentDeviceStaleToken() {
        GraceIpaEngine engine = mock(GraceIpaEngine.class);
        when(engine.isIpaAvailable()).thenReturn(true);

        byte[] f4Token = new byte[720];
        Arrays.fill(f4Token, (byte) 0x21);
        byte[] staleTokenBody = SecurityRequestWireBuilder.mssdkEnvelope(2, f4Token, 1798181285276L);

        byte[] f4Report = new byte[2448];
        Arrays.fill(f4Report, (byte) 0x22);
        byte[] freshReportBody = SecurityRequestWireBuilder.mssdkEnvelope(3, f4Report, 1798181286725L);

        String staleTokenUrl = "https://mssdk.bytedance.com/sdi/get_token?aid=482431&device_id=11111&iid=22222&mode=2";
        String freshReportUrl = "https://mssdk.bytedance.com/ri/report?aid=482431&device_id=99999&iid=88888&mode=3";

        when(engine.triggerMsReportAndCapture("99999", "88888", "did-iid-update", ""))
            .thenReturn(Arrays.asList(
                new GraceIpaEngine.CapturedMsHttpRequest(staleTokenUrl, staleTokenBody, 1798181285276L),
                new GraceIpaEngine.CapturedMsHttpRequest(freshReportUrl, freshReportBody, 1798181286725L)
            ));

        MssdkService svc = new MssdkService();
        ReflectionTestUtils.setField(svc, "graceIpaEngine", engine);

        Map<String, Object> all = svc.captureAll("99999", "88888", null);
        assertEquals("ok", all.get("status"));

        @SuppressWarnings("unchecked")
        Map<String, Object> tok = (Map<String, Object>) all.get("get_token");
        assertEquals(Boolean.FALSE, tok.get("sendable"));
        assertEquals("capture_empty", tok.get("status"));

        @SuppressWarnings("unchecked")
        Map<String, Object> rep = (Map<String, Object>) all.get("report");
        assertEquals(Boolean.TRUE, rep.get("sendable"));
        assertEquals(freshReportUrl, rep.get("url"));
    }

}
