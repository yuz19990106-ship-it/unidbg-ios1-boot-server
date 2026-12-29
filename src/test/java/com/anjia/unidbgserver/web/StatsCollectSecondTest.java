package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService;
import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService.DeviceFingerprint;
import com.anjia.unidbgserver.service.GraceIpaEngine;
import com.anjia.unidbgserver.service.SwordCodec;
import com.anjia.unidbgserver.service.TTEncryptServiceWorker;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 单测 {@code POST /api/enhanced/stats-collect/second} 编排（docs/APPLOG_PROTOCOL_ANALYSIS.md:290 契约）。
 * 引擎与 tc 信封均 mock：只验拼帧顺序、透传原文与 incomplete 缺口，不触原生/网络。
 */
class StatsCollectSecondTest {

    private EnhancedDeviceController controller;
    private GraceIpaEngine engine;
    private TTEncryptServiceWorker ttEncryptWorker;

    @BeforeEach
    void setUp() throws Exception {
        controller = new EnhancedDeviceController();
        engine = mock(GraceIpaEngine.class);
        ttEncryptWorker = mock(TTEncryptServiceWorker.class);
        EnhancedDeviceFingerprintService fingerprintService = mock(EnhancedDeviceFingerprintService.class);
        DeviceFingerprint fp = new DeviceFingerprint();
        fp.setDeviceId(111L);
        fp.setInstallId(222L);
        fp.setIosVersion("16.1.1");
        fp.setDeviceModel("iPhone13,2");
        when(fingerprintService.generateFullFingerprint()).thenReturn(fp);

        when(engine.isReady()).thenReturn(true);
        when(engine.hasGfCollectConfig()).thenReturn(true);
        when(engine.ensureGfCollectConfigInstalled()).thenReturn(true);
        when(engine.ensureGfCollectConfigInstalled(any(String.class))).thenReturn(true);

        setField(controller, "graceIpaEngine", engine);
        setField(controller, "ttEncryptWorker", ttEncryptWorker);
        setField(controller, "fingerprintService", fingerprintService);
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }

    @Test
    void missingCollectResultIsIncompleteAndNeverPacks() {
        ResponseEntity<Map<String, Object>> resp =
            controller.statsCollectSecond(null, null, null, null, null, null, null);

        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, resp.getStatusCode());
        Map<String, Object> body = resp.getBody();
        assertEquals("incomplete", body.get("status"));
        assertEquals("INCOMPLETE_COLLECT_RESULT", body.get("code"));
        @SuppressWarnings("unchecked")
        List<String> missing = (List<String>) body.get("missing");
        assertTrue(missing.stream().anyMatch(s -> s.startsWith("headerJson")), missing.toString());
        verify(engine, never()).generateGfCollectHeader(any(String.class));
        verify(engine, never()).generateGfCollectBody();
        verify(engine, never()).swordPack(any(byte[].class));
        verify(ttEncryptWorker, never()).tcEncrypt(any(byte[].class));
    }

    @Test
    void headerWithoutEncryptedDtraitIsIncomplete() {
        String headerJson = "{\"aid\":\"482431\",\"os\":\"iOS\"}";
        ResponseEntity<Map<String, Object>> resp = controller.statsCollectSecond(
            "GF-CIPHER", headerJson, null, 1700000000L, "{\"d_c0\":\"x\"}", "\"v1\"", null);

        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, resp.getStatusCode());
        @SuppressWarnings("unchecked")
        List<String> missing = (List<String>) resp.getBody().get("missing");
        assertEquals(1, missing.size(), missing.toString());
        assertTrue(missing.get(0).contains("encrypted_dtrait"), missing.toString());
        verify(engine, never()).swordPack(any(byte[].class));
    }

    @Test
    void gfNotInstalledIsIncomplete() {
        when(engine.ensureGfCollectConfigInstalled("GF-CIPHER")).thenReturn(false);
        String headerJson = "{\"aid\":\"482431\",\"encrypted_dtrait\":\"caller-provided\"}";
        ResponseEntity<Map<String, Object>> resp = controller.statsCollectSecond(
            "GF-CIPHER", headerJson, null, 1700000000L, "{\"d_c0\":\"x\"}", "\"v1\"", null);

        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, resp.getStatusCode());
        assertEquals("GF_CONFIG_NOT_INSTALLED", resp.getBody().get("code"));
        verify(engine, never()).setGfCollectConfig(any(String.class));
        verify(engine, never()).swordPack(any(byte[].class));
    }

    @Test
    void happyPathPacksHeaderThenOuterVerbatimAndTcEncrypts() throws Exception {
        String headerJson = "{\"aid\":\"482431\",\"os\":\"iOS\",\"encrypted_dtrait\":\"caller-provided\"}";
        when(engine.swordPack(any(byte[].class)))
            .thenReturn("PACKED_HEADER_B64")
            .thenReturn("PACKED_OUTER_B64");
        byte[] fakeTc = new byte[]{0x74, 0x63, 0x05, 0x10, 0x00, 0x00, 1, 2, 3};
        when(ttEncryptWorker.tcEncrypt(any(byte[].class)))
            .thenReturn(CompletableFuture.completedFuture(fakeTc));

        ResponseEntity<Map<String, Object>> resp = controller.statsCollectSecond(
            "GF-CIPHER", headerJson, null, 1700000000L,
            "{\"d_c0\":\"keep-verbatim\"}", "{\"build\":16000047}", null);

        assertEquals(HttpStatus.OK, resp.getStatusCode());
        Map<String, Object> body = resp.getBody();
        assertEquals("success", body.get("status"));
        assertEquals("second", body.get("segment"));
        assertEquals("PACKED_OUTER_B64", body.get("sword_b64"));
        assertEquals("PACKED_HEADER_B64", body.get("packed_header_b64"));
        assertEquals(1700000000L, body.get("client_time"));
        assertTrue(((String) body.get("url")).startsWith(
            "https://log.snssdk.com/service/3/device_sdk/stats_collect/?"), (String) body.get("url"));
        @SuppressWarnings("unchecked")
        Map<String, Object> headers = (Map<String, Object>) body.get("headers");
        assertEquals("application/octet-stream;tt-data=a", headers.get("Content-Type"));
        byte[] decodedBody = Base64.getDecoder().decode((String) body.get("body_b64"));
        assertEquals((byte) 0x74, decodedBody[0]);
        assertEquals((byte) 0x63, decodedBody[1]);

        // 外层帧参数须对齐真机 iOS HAR #43（带 client_time、data、header、fetch_config=false），
        // 且调用方显式提供 versionJson 时原文内嵌
        ArgumentCaptor<byte[]> captor = ArgumentCaptor.forClass(byte[].class);
        verify(engine, org.mockito.Mockito.times(2)).swordPack(captor.capture());
        String innerArg = new String(captor.getAllValues().get(0), StandardCharsets.UTF_8);
        assertEquals(headerJson, innerArg);
        String outerArg = new String(captor.getAllValues().get(1), StandardCharsets.UTF_8);
        assertTrue(outerArg.contains("\"header\":\"PACKED_HEADER_B64\""), outerArg);
        assertTrue(outerArg.contains("\"client_time\":1700000000"), outerArg);
        assertTrue(outerArg.contains("\"data\":{\"d_c0\":\"keep-verbatim\"}"), outerArg);
        assertTrue(outerArg.contains("\"fetch_config\":false"), outerArg);
        assertTrue(outerArg.contains("\"version\":{\"build\":16000047}"), outerArg);
        assertEquals(Boolean.FALSE, body.get("fetch_config"));
        assertEquals("caller", body.get("version_source"));
    }

    @Test
    void nativeGeneratedHeaderWithFingerprintOverridesWhenHeaderJsonAbsent() throws Exception {
        when(engine.generateGfCollectHeader("real-dtrait-xyz")).thenReturn(
            "{\"aid\":0,\"app_version\":\"16.0.0\",\"device_brand\":\"iPhone\","
            + "\"device_model\":\"iPhone6,2\",\"device_platform\":\"ipad\",\"device_type\":\"x\","
            + "\"display_name\":\"豆包\",\"encrypted_dtrait\":\"real-dtrait-xyz\",\"os\":\"iOS\","
            + "\"os_version\":\"7.1\",\"package\":\"com.bot.doubao\",\"sdk_version\":\"4934809456\","
            + "\"version_code\":\"16.0.0\"}");
        when(engine.swordPack(any(byte[].class))).thenReturn("PACKED_HEADER_B64").thenReturn("PACKED_OUTER_B64");
        when(ttEncryptWorker.tcEncrypt(any(byte[].class)))
            .thenReturn(CompletableFuture.completedFuture(new byte[]{0x74,0x63,0x05,0x10,0,0,1,2,3}));
        ResponseEntity<Map<String, Object>> resp = controller.statsCollectSecond(
            "GF-CIPHER", null, "real-dtrait-xyz", 1700000000L, "{\"d_c0\":\"keep-verbatim\"}", "{\"build\":16000047}", null);
        assertEquals(HttpStatus.OK, resp.getStatusCode());
        Map<String,Object> body=resp.getBody();
        assertEquals("native-generateGFCollectHeader", body.get("header_source"));
        @SuppressWarnings("unchecked") List<String> ov=(List<String>)body.get("header_overrides");
        assertTrue(ov.stream().anyMatch(x->x.startsWith("aid=482431")), ov.toString());
        assertTrue(ov.stream().anyMatch(x->x.startsWith("device_model=iPhone13,2")), ov.toString());
        assertTrue(ov.stream().anyMatch(x->x.startsWith("os_version=16.1.1")), ov.toString());
        ArgumentCaptor<byte[]> cap=ArgumentCaptor.forClass(byte[].class);
        verify(engine).generateGfCollectHeader("real-dtrait-xyz");
        verify(engine, org.mockito.Mockito.times(2)).swordPack(cap.capture());
        String inner=new String(cap.getAllValues().get(0), StandardCharsets.UTF_8);
        assertTrue(inner.contains("\"aid\":482431"), inner);
        assertTrue(inner.contains("\"app_name\":\"nova_ai\""), inner);
        assertTrue(inner.contains("\"app_version\":\"16.0.0.47\""), inner);
        assertTrue(inner.contains("\"version_code\":\"16.0.0.47\""), inner);
        assertTrue(inner.contains("\"channel\":\"App Store\""), inner);
        assertTrue(inner.contains("\"device_brand\":\"Apple\""), inner);
        assertTrue(inner.contains("\"device_model\":\"iPhone13,2\""), inner);
        assertTrue(inner.contains("\"device_type\":\"iPhone 12\""), inner);
        assertTrue(inner.contains("\"device_platform\":\"iphone\""), inner);
        assertTrue(inner.contains("\"os_version\":\"16.1.1\""), inner);
        assertTrue(inner.contains("\"device_id\":\"111\""), inner);
        assertTrue(inner.contains("\"install_id\":\"222\""), inner);
        assertTrue(inner.contains("\"user_agent\":\"Grace 16.0.0 rv:16000047 (iPhone; iOS 16.1.1; zh_CN) Cronet\""), inner);
        assertTrue(inner.contains("\"encrypted_dtrait\":\"real-dtrait-xyz\""), inner);
        assertFalse(inner.contains("iPhone6,2"), inner);
        assertFalse(inner.contains("7.1"), inner);
        assertTrue(inner.contains("\"sdk_version\":\"4934809456\""), inner);
        @SuppressWarnings("unchecked") List<String> gaps=(List<String>)body.get("gaps");
        assertTrue(gaps.stream().anyMatch(g->g.contains("sdk_version")), gaps.toString());
    }

    @Test
    void nativeHeaderGenerationFailureIsError() {
        when(engine.generateGfCollectHeader("real-dtrait-xyz")).thenReturn(null);
        ResponseEntity<Map<String,Object>> resp=controller.statsCollectSecond(
            "GF-CIPHER", null, "real-dtrait-xyz", 1700000000L, "{\"d_c0\":\"x\"}", "\"v1\"", null);
        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, resp.getStatusCode());
        verify(engine, never()).swordPack(any(byte[].class));
        verify(ttEncryptWorker, never()).tcEncrypt(any(byte[].class));
    }

    @Test
    void nativeBodyAndIosHar43OuterFormatWhenCallerOmitsDataAndVersion() throws Exception {
        when(engine.generateGfCollectHeader("real-dtrait-xyz")).thenReturn(
            "{\"aid\":0,\"app_version\":\"16.0.0\",\"device_brand\":\"iPhone\","
            + "\"device_model\":\"iPhone6,2\",\"device_platform\":\"ipad\",\"device_type\":\"x\","
            + "\"display_name\":\"豆包\",\"encrypted_dtrait\":\"real-dtrait-xyz\",\"os\":\"iOS\","
            + "\"os_version\":\"7.1\",\"package\":\"com.bot.doubao\",\"sdk_version\":\"4934809456\","
            + "\"version_code\":\"16.0.0\"}");
        String nativeBodyJson = "{\"d_o0\":\"rAAU_O0\",\"d_m1\":\"rAAU_M1\",\"d_c0\":\"rAAU_C0\"}";
        when(engine.generateGfCollectBody(null, "GF-CIPHER")).thenReturn(nativeBodyJson);
        when(engine.swordPack(any(byte[].class)))
            .thenReturn("PACKED_HEADER_B64")
            .thenReturn("PACKED_OUTER_B64");
        when(ttEncryptWorker.tcEncrypt(any(byte[].class)))
            .thenReturn(CompletableFuture.completedFuture(new byte[]{0x74, 0x63, 0x05, 0x10, 0, 0, 1, 2, 3}));

        ResponseEntity<Map<String, Object>> resp = controller.statsCollectSecond(
            "GF-CIPHER", null, "real-dtrait-xyz", 1700000000L, null, null, null);

        assertEquals(HttpStatus.OK, resp.getStatusCode());
        Map<String, Object> body = resp.getBody();
        assertEquals("success", body.get("status"));
        assertEquals("native-generateGFCollectHeader", body.get("header_source"));
        assertEquals("native-generateGFCollectBody", body.get("data_source"));
        assertEquals("omitted-ios-har43", body.get("version_source"));
        assertEquals(Boolean.FALSE, body.get("fetch_config"));

        ArgumentCaptor<byte[]> cap = ArgumentCaptor.forClass(byte[].class);
        verify(engine).generateGfCollectBody(null, "GF-CIPHER");
        verify(engine, never()).setGfCollectConfig(any(String.class));
        verify(engine, never()).activateDeviceTiming(any(String.class));
        verify(engine, org.mockito.Mockito.times(2)).swordPack(cap.capture());
        String outer = new String(cap.getAllValues().get(1), StandardCharsets.UTF_8);
        assertEquals(
            "{\"client_time\":1700000000,\"data\":" + nativeBodyJson
                + ",\"header\":\"PACKED_HEADER_B64\",\"fetch_config\":false}",
            outer
        );
        @SuppressWarnings("unchecked")
        List<String> gaps = (List<String>) body.get("gaps");
        assertTrue(gaps.stream().anyMatch(g -> g.contains("d_r2")), gaps.toString());
    }

    @Test
    void nativeBodyGenerationFailureIsError() {
        when(engine.generateGfCollectBody(null, "GF-CIPHER")).thenReturn(null);
        String headerJson = "{\"aid\":\"482431\",\"encrypted_dtrait\":\"caller-provided\"}";
        ResponseEntity<Map<String, Object>> resp = controller.statsCollectSecond(
            "GF-CIPHER", headerJson, null, 1700000000L, null, null, null);

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, resp.getStatusCode());
        verify(engine, never()).swordPack(any(byte[].class));
        verify(ttEncryptWorker, never()).tcEncrypt(any(byte[].class));
    }

    @Test
    void swordUnpackWorksOfflineForRequestAndResponse() {
        String reqJson = "{\"fetch_config\":false,\"client_time\":1796792928}";
        String reqB64 = SwordCodec.encryptRequestBase64(reqJson.getBytes(StandardCharsets.UTF_8));
        ResponseEntity<Map<String, Object>> reqResp = controller.swordUnpack(
            reqB64.getBytes(StandardCharsets.UTF_8), "auto");
        assertEquals(HttpStatus.OK, reqResp.getStatusCode());
        assertEquals("request", reqResp.getBody().get("direction"));
        assertEquals(reqJson, reqResp.getBody().get("plaintext_utf8"));

        String gfJson = "{\"version\":3,\"delay_sec\":10}";
        String gfB64 = SwordCodec.encryptResponseBase64(gfJson.getBytes(StandardCharsets.UTF_8));
        String jsonWrapper = "{\"data\":\"" + gfB64 + "\"}";
        ResponseEntity<Map<String, Object>> respRes = controller.swordUnpack(
            jsonWrapper.getBytes(StandardCharsets.UTF_8), "response");
        assertEquals(HttpStatus.OK, respRes.getStatusCode());
        assertEquals("response", respRes.getBody().get("direction"));
        assertEquals(gfJson, respRes.getBody().get("plaintext_utf8"));

        ResponseEntity<Map<String, Object>> badDir = controller.swordUnpack(
            reqB64.getBytes(StandardCharsets.UTF_8), "unknown");
        assertEquals(HttpStatus.BAD_REQUEST, badDir.getStatusCode());
    }
}
