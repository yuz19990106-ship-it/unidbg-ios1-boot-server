package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.ApiKeyFilter;
import com.anjia.unidbgserver.web.TTSignatureController;
import com.anjia.unidbgserver.web.UnifiedCryptoController;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Bugs #4 & #5 回归测试（纯 Java / standalone MockMvc，无需 IPA 或真机）。
 */
class SignatureAndUnifiedFixTest {

    private static MockMvc unifiedMvc(UnifiedCryptoService svc) {
        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", svc);
        return MockMvcBuilders.standaloneSetup(controller).build();
    }

    private static MockMvc signatureMvc(TTTopSignatureService svc, ApiKeyFilter filter) {
        TTSignatureController controller = new TTSignatureController();
        ReflectionTestUtils.setField(controller, "signatureService", svc);
        ReflectionTestUtils.setField(controller, "apiKeyFilter", filter);
        return MockMvcBuilders.standaloneSetup(controller).build();
    }

    @Test
    void generateAuthorizationHeaderRejectsNullAndShortDateTime() {
        TTTopSignatureService service = new TTTopSignatureService();

        assertThrows(IllegalArgumentException.class, () ->
            service.generateAuthorizationHeader("POST", "/", null, null, "", null)
        );
        assertThrows(IllegalArgumentException.class, () ->
            service.generateAuthorizationHeader("POST", "/", null, null, "", "2026")
        );
        assertThrows(IllegalArgumentException.class, () ->
            service.generateAuthorizationHeader("POST", "/", null, null, "", "")
        );
    }

    @Test
    void updateConfigAtomicallyUpdatesAllFieldsAndProducesConsistentAuthHeader() {
        TTTopSignatureService service = new TTTopSignatureService();
        service.updateConfig("AK_NEW_1", "SK_NEW_1", "us-west-2", "custom-svc");

        Map<String, String> headers = new HashMap<String, String>();
        headers.put("host", "api.example.com");
        String dateTime = "20260809T025959Z";

        String sig = service.generateSignature("POST", "/v1/test", null, headers, "{\"a\":1}", dateTime);
        String authHeader = service.generateAuthorizationHeader("POST", "/v1/test", null, headers, "{\"a\":1}", dateTime);

        assertTrue(authHeader.contains("Credential=AK_NEW_1/20260809/us-west-2/custom-svc/aws4_request"));
        assertTrue(authHeader.endsWith("Signature=" + sig));

        // Partial update keeps unspecified fields intact
        service.updateConfig("AK_NEW_2", null, "", "custom-svc-2");
        String authHeader2 = service.generateAuthorizationHeader("POST", "/v1/test", null, headers, "{\"a\":1}", dateTime);
        assertTrue(authHeader2.contains("Credential=AK_NEW_2/20260809/us-west-2/custom-svc-2/aws4_request"));
    }

    @Test
    void signatureControllerHandlesNullFieldsWrongTypesAndPreservesBadDateTime500() throws Exception {
        TTTopSignatureService service = new TTTopSignatureService();
        MockMvc mvc = signatureMvc(service, new ApiKeyFilter("secret-key"));

        // Explicit JSON null values fall back safely
        mvc.perform(post("/api/signature/generate")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"method\":null,\"uri\":null,\"payload\":null,\"queryParams\":null,\"headers\":null,\"dateTime\":\"20260809T025959Z\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true));

        mvc.perform(post("/api/signature/authorization")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"method\":null,\"payload\":null,\"dateTime\":\"20260809T025959Z\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true));

        // Wrong field types return 400
        mvc.perform(post("/api/signature/generate")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"method\":123}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));

        mvc.perform(post("/api/signature/authorization")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"headers\":\"not-a-map\"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));

        // Bad dateTime string still returns 500 (ErrorStatusCodeTest compatibility)
        mvc.perform(post("/api/signature/generate")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"dateTime\":\"bad\"}"))
            .andExpect(status().isInternalServerError())
            .andExpect(jsonPath("$.success").value(false));

        // Atomic config update via endpoint
        mvc.perform(post("/api/signature/config")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"accessKey\":\"AK_CFG\",\"secretKey\":\"SK_CFG\",\"regionName\":\"ap-east-1\",\"serviceName\":\"svc-cfg\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true));

        String auth = service.generateAuthorizationHeader("POST", "/", null, null, "", "20260809T025959Z");
        assertTrue(auth.contains("Credential=AK_CFG/20260809/ap-east-1/svc-cfg/aws4_request"));
    }

    @Test
    void unifiedGorgonHandlesNullBodyAndMissingUrl() throws Exception {
        UnifiedCryptoService svc = mock(UnifiedCryptoService.class);
        Map<String, String> headers = new HashMap<String, String>();
        headers.put("x-gorgon", "0404");
        when(svc.generateGorgonOnly(any(), any())).thenReturn(headers);

        MockMvc mvc = unifiedMvc(svc);

        mvc.perform(post("/api/unified/gorgon")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://a.b/c\",\"body\":null}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true));
        verify(svc).generateGorgonOnly(eq("https://a.b/c"), eq(""));

        mvc.perform(post("/api/unified/gorgon")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));

        mvc.perform(post("/api/unified/gorgon")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"   \"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));
    }

    @Test
    void unifiedRequestReturns400OnWrongFieldTypes() throws Exception {
        MockMvc mvc = unifiedMvc(mock(UnifiedCryptoService.class));

        mvc.perform(post("/api/unified/request")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":123}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));

        mvc.perform(post("/api/unified/request")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://a.b/c\",\"locationData\":\"not-a-map\"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));

        mvc.perform(post("/api/unified/request")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://a.b/c\",\"body\":456}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));
    }

    @Test
    void toCurlCommandEscapesSingleQuotesAndHandlesNullUrl() {
        UnifiedCryptoService.DoubaoRequest req = new UnifiedCryptoService.DoubaoRequest();
        req.setUrl("https://api.doubao.com/v1/chat?q=a'b");
        Map<String, String> headers = new LinkedHashMap<String, String>();
        headers.put("X-Cus'tom", "val'ue");
        req.setHeaders(headers);
        req.setBody("{\"msg\":\"it's ok\"}");

        String curl = req.toCurlCommand();
        assertTrue(curl.contains("curl -X POST 'https://api.doubao.com/v1/chat?q=a'\\''b' \\"));
        assertTrue(curl.contains("  -H 'X-Cus'\\''tom: val'\\''ue' \\"));
        assertTrue(curl.contains("  -d '{\"msg\":\"it'\\''s ok\"}'"));

        UnifiedCryptoService.DoubaoRequest nullUrlReq = new UnifiedCryptoService.DoubaoRequest();
        nullUrlReq.setUrl(null);
        String nullCurl = nullUrlReq.toCurlCommand();
        assertTrue(nullCurl.startsWith("curl -X POST '' \\"));
        assertFalse(nullCurl.contains("null"));
        assertEquals("curl -X POST '' \\\n", nullCurl);
    }

    @Test
    void unifiedRequestForwardsCookieToGorgonSigner() throws Exception {
        UnifiedCryptoService service = new UnifiedCryptoService();
        GorgonServiceWorker gorgonWorker = org.mockito.Mockito.mock(GorgonServiceWorker.class);
        TTTopSignatureService sigService = new TTTopSignatureService();

        Map<String, String> signed = new LinkedHashMap<String, String>();
        signed.put("x-gorgon", "8404abcd");
        org.mockito.Mockito.when(gorgonWorker.getGorgon(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.eq("install_id=123; device_token=tok")))
            .thenReturn(java.util.concurrent.CompletableFuture.completedFuture(signed));

        ReflectionTestUtils.setField(service, "gorgonServiceWorker", gorgonWorker);
        ReflectionTestUtils.setField(service, "signatureService", sigService);

        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", service);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/api/unified/request")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://api-normal.doubao.com/chat/completion?aid=482431\",\"body\":\"{}\",\"send\":false,\"headers\":{\"Cookie\":\"install_id=123; device_token=tok\"}}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.request.headers.Cookie").value("install_id=123; device_token=tok"))
            .andExpect(jsonPath("$.request.headers.x-gorgon").value("8404abcd"));

        org.mockito.Mockito.verify(gorgonWorker).getGorgon(
            org.mockito.ArgumentMatchers.eq("https://api-normal.doubao.com/chat/completion?aid=482431"),
            org.mockito.ArgumentMatchers.any(byte[].class),
            org.mockito.ArgumentMatchers.eq("install_id=123; device_token=tok"));
    }

    @Test
    void gorgonServiceEmptyBodyStubMatchesMd5OfEmptyBytes() {
        com.anjia.unidbgserver.config.UnidbgProperties props = new com.anjia.unidbgserver.config.UnidbgProperties();
        GraceIpaEngine engine = org.mockito.Mockito.mock(GraceIpaEngine.class);
        org.mockito.Mockito.when(engine.isIpaAvailable()).thenReturn(true);
        Map<String, String> nativeMap = new LinkedHashMap<String, String>();
        nativeMap.put("x-gorgon", "8404806400000000000000000000000000000000000000000000");
        nativeMap.put("x-khronos", "1796795769");
        org.mockito.Mockito.when(engine.generateNativeSecurityHeaders(
                org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any(byte[].class)))
            .thenReturn(nativeMap);

        GorgonService gorgonService = new GorgonService(props, engine, false);
        Map<String, String> out = gorgonService.getGorgon("https://api-normal.doubao.com/service/2/app_alert_check/", new byte[0]);
        assertEquals("D41D8CD98F00B204E9800998ECF8427E", out.get("x-ss-stub"));
    }

    @Test
    void outboundHttpClientDecodesGzipAndDeflateStreams() throws Exception {
        byte[] plain = "{\"ok\":true,\"msg\":\"hello-doubao\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);

        java.io.ByteArrayOutputStream gzOut = new java.io.ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream gzos = new java.util.zip.GZIPOutputStream(gzOut)) {
            gzos.write(plain);
        }
        try (java.io.InputStream in = OutboundHttpClientService.decodeResponseStream(
                new java.io.ByteArrayInputStream(gzOut.toByteArray()), "gzip")) {
            byte[] buf = new byte[plain.length];
            int n = in.read(buf);
            assertEquals(plain.length, n);
            assertEquals(new String(plain, java.nio.charset.StandardCharsets.UTF_8),
                new String(buf, java.nio.charset.StandardCharsets.UTF_8));
        }

        java.io.ByteArrayOutputStream defOut = new java.io.ByteArrayOutputStream();
        try (java.util.zip.DeflaterOutputStream dos = new java.util.zip.DeflaterOutputStream(defOut)) {
            dos.write(plain);
        }
        try (java.io.InputStream in = OutboundHttpClientService.decodeResponseStream(
                new java.io.ByteArrayInputStream(defOut.toByteArray()), "deflate")) {
            byte[] buf = new byte[plain.length];
            int n = in.read(buf);
            assertEquals(plain.length, n);
            assertEquals(new String(plain, java.nio.charset.StandardCharsets.UTF_8),
                new String(buf, java.nio.charset.StandardCharsets.UTF_8));
        }
    }

    @Test
    void unifiedRequestSupportsDisablingAwsV4AndCaseInsensitiveHeaderOverride() throws Exception {
        UnifiedCryptoService service = new UnifiedCryptoService();
        GorgonServiceWorker gorgonWorker = org.mockito.Mockito.mock(GorgonServiceWorker.class);
        TTTopSignatureService sigService = new TTTopSignatureService();

        Map<String, String> signed = new LinkedHashMap<String, String>();
        signed.put("x-gorgon", "8404abcd");
        org.mockito.Mockito.when(gorgonWorker.getGorgon(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any(byte[].class)))
            .thenReturn(java.util.concurrent.CompletableFuture.completedFuture(signed));

        ReflectionTestUtils.setField(service, "gorgonServiceWorker", gorgonWorker);
        ReflectionTestUtils.setField(service, "signatureService", sigService);

        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", service);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/api/unified/request")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://api-normal.doubao.com/chat/completion?aid=482431\",\"body\":\"{}\",\"send\":false,\"includeAwsV4\":false,\"headers\":{\"content-type\":\"application/json; encoding=utf-8\"}}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.request.headers.Authorization").doesNotExist())
            .andExpect(jsonPath("$.request.headers.x-date").doesNotExist())
            .andExpect(jsonPath("$.request.headers.Content-Type").doesNotExist())
            .andExpect(jsonPath("$.request.headers.content-type").value("application/json; encoding=utf-8"));
    }
}
