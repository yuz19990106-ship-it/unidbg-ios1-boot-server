package com.anjia.unidbgserver.service;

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

    private static MockMvc signatureMvc(TTTopSignatureService svc) {
        TTSignatureController controller = new TTSignatureController();
        ReflectionTestUtils.setField(controller, "signatureService", svc);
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
        MockMvc mvc = signatureMvc(service);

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

    @Test
    void unifiedRequestUsesImCompatibleDefaultContentTypeAndShareForwardsCookie() throws Exception {
        UnifiedCryptoService service = new UnifiedCryptoService();
        GorgonServiceWorker gorgonWorker = org.mockito.Mockito.mock(GorgonServiceWorker.class);
        TTTopSignatureService sigService = new TTTopSignatureService();

        Map<String, String> signed = new LinkedHashMap<String, String>();
        signed.put("x-gorgon", "8404abcd");
        org.mockito.Mockito.when(gorgonWorker.getGorgon(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any(byte[].class)))
            .thenReturn(java.util.concurrent.CompletableFuture.completedFuture(signed));
        org.mockito.Mockito.when(gorgonWorker.getGorgon(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.eq("odin_tt=guest_tok")))
            .thenReturn(java.util.concurrent.CompletableFuture.completedFuture(signed));

        ReflectionTestUtils.setField(service, "gorgonServiceWorker", gorgonWorker);
        ReflectionTestUtils.setField(service, "signatureService", sigService);

        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", service);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        // /im/conversation/main 默认 Content-Type 应为 application/json; encoding=utf-8（避免 712012002）
        mvc.perform(post("/api/unified/request")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://api-normal.doubao.com/im/conversation/main?aid=482431\",\"body\":\"{}\",\"send\":false,\"includeAwsV4\":false}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.request.headers['Content-Type']").value("application/json; encoding=utf-8"));

        // /api/unified/share 应透传 Cookie 给签名器，并支持 includeAwsV4=false
        mvc.perform(post("/api/unified/share")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"conv_id\":\"38448569884954626\",\"share_total_conversation\":true,\"send\":false,\"includeAwsV4\":false,\"headers\":{\"Cookie\":\"odin_tt=guest_tok\"}}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.request.headers.Cookie").value("odin_tt=guest_tok"))
            .andExpect(jsonPath("$.request.headers.Authorization").doesNotExist())
            .andExpect(jsonPath("$.request.headers['Content-Type']").value("application/json; encoding=utf-8"));

        org.mockito.Mockito.verify(gorgonWorker).getGorgon(
            org.mockito.ArgumentMatchers.contains("/im/message/share/save"),
            org.mockito.ArgumentMatchers.any(byte[].class),
            org.mockito.ArgumentMatchers.eq("odin_tt=guest_tok"));
    }

    @Test
    void unifiedShareAutoEnrichesDefaultUrlAndGuestCookieFromDeviceProfile() throws Exception {
        UnifiedCryptoService service = new UnifiedCryptoService();
        GorgonServiceWorker gorgonWorker = org.mockito.Mockito.mock(GorgonServiceWorker.class);
        TTTopSignatureService sigService = new TTTopSignatureService();

        Map<String, String> signed = new LinkedHashMap<String, String>();
        signed.put("x-gorgon", "8404feed");
        org.mockito.Mockito.when(gorgonWorker.getGorgon(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.anyString()))
            .thenReturn(java.util.concurrent.CompletableFuture.completedFuture(signed));

        ReflectionTestUtils.setField(service, "gorgonServiceWorker", gorgonWorker);
        ReflectionTestUtils.setField(service, "signatureService", sigService);

        EnhancedDeviceFingerprintService fpService = org.mockito.Mockito.mock(EnhancedDeviceFingerprintService.class);
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = new EnhancedDeviceFingerprintService.DeviceFingerprint();
        fp.setDeviceId(1234567890L);
        fp.setInstallId(9876543210L);
        fp.setOpenudid("abcdef0123456789");
        fp.setKlinkEgdi("EGDI_TEST_VAL");
        fp.setOdinTt("odin_test_val");
        fp.setTtreq("1$test");
        org.mockito.Mockito.when(fpService.generateFullFingerprint()).thenReturn(fp);

        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", service);
        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/api/unified/share")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"conv_id\":\"38448569884954626\",\"share_total_conversation\":true,\"send\":false,\"includeAwsV4\":false}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.request.url", org.hamcrest.Matchers.allOf(
                org.hamcrest.Matchers.containsString("device_id=1234567890"),
                org.hamcrest.Matchers.containsString("iid=9876543210"),
                org.hamcrest.Matchers.containsString("openudid=abcdef0123456789"),
                org.hamcrest.Matchers.containsString("klink_egdi=EGDI_TEST_VAL"),
                org.hamcrest.Matchers.containsString("user_is_login=0")
            )))
            .andExpect(jsonPath("$.request.headers.Cookie", org.hamcrest.Matchers.containsString("odin_tt=odin_test_val")));
    }

    @Test
    void mssdkServiceReturnsOkAndXKhanFromNativeEngine() {
        GraceIpaEngine engine = org.mockito.Mockito.mock(GraceIpaEngine.class);
        org.mockito.Mockito.when(engine.isIpaAvailable()).thenReturn(true);
        Map<String, String> nativeHeaders = new LinkedHashMap<String, String>();
        nativeHeaders.put("x-khan", "CMSQgIIE_TEST_KHAN");
        org.mockito.Mockito.when(engine.getReportRaw("scene_test", "{\"k\":\"v\"}", MssdkService.MODE_REPORT))
            .thenReturn(nativeHeaders);

        MssdkService mssdkService = new MssdkService();
        ReflectionTestUtils.setField(mssdkService, "graceIpaEngine", engine);

        Map<String, Object> out = mssdkService.report("scene_test", "{\"k\":\"v\"}");
        assertEquals("ok", out.get("status"));
        assertEquals("/ri/report", out.get("endpoint"));
        assertEquals(MssdkService.MODE_REPORT, out.get("mode"));
        assertEquals("CMSQgIIE_TEST_KHAN", out.get("x-khan"));
    }

    @Test
    void outboundProxyParserSupportsHttpSocks5AndMasksCredentials() {
        OutboundHttpClientService.ParsedProxy socks = OutboundHttpClientService.parseProxy("socks5://122.246.13.220:10007");
        assertEquals(java.net.Proxy.Type.SOCKS, socks.proxy.type());
        assertEquals("socks5://122.246.13.220:10007", socks.maskedLabel);
        assertEquals(null, socks.basicAuthHeader);

        OutboundHttpClientService.ParsedProxy httpAuth = OutboundHttpClientService.parseProxy("http://alice:secret@10.0.0.1:8080");
        assertEquals(java.net.Proxy.Type.HTTP, httpAuth.proxy.type());
        assertEquals("http://10.0.0.1:8080", httpAuth.maskedLabel);
        org.junit.jupiter.api.Assertions.assertTrue(httpAuth.basicAuthHeader.startsWith("Basic "));
        org.junit.jupiter.api.Assertions.assertFalse(httpAuth.maskedLabel.contains("secret"));

        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
            () -> OutboundHttpClientService.parseProxy("ftp://10.0.0.1:21"));
    }

    @Test
    void pureJavaGuestRegisterAndShareForwardsProxyWithoutHar() throws Exception {
        UnifiedCryptoService service = new UnifiedCryptoService();
        GorgonServiceWorker gorgonWorker = org.mockito.Mockito.mock(GorgonServiceWorker.class);
        TTTopSignatureService sigService = new TTTopSignatureService();

        Map<String, String> signed = new LinkedHashMap<String, String>();
        signed.put("x-gorgon", "8404cafe");
        org.mockito.Mockito.when(gorgonWorker.getGorgon(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.anyString()))
            .thenReturn(java.util.concurrent.CompletableFuture.completedFuture(signed));
        ReflectionTestUtils.setField(service, "gorgonServiceWorker", gorgonWorker);
        ReflectionTestUtils.setField(service, "signatureService", sigService);

        EnhancedDeviceFingerprintService fpService = org.mockito.Mockito.mock(EnhancedDeviceFingerprintService.class);
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = new EnhancedDeviceFingerprintService.DeviceFingerprint();
        fp.setDeviceId(9988776655L);
        fp.setInstallId(1122334455L);
        fp.setOpenudid("0123456789abcdef0123456789abcdef01234567");
        fp.setKlinkEgdi("EGDI_PURE_JAVA");
        fp.setOdinTt("odin_pure_java");
        fp.setTtreq("1$pure");
        org.mockito.Mockito.when(fpService.generateFullFingerprint()).thenReturn(fp);

        com.anjia.unidbgserver.web.EnhancedDeviceController regController =
            org.mockito.Mockito.mock(com.anjia.unidbgserver.web.EnhancedDeviceController.class);
        Map<String, Object> regPayload = new LinkedHashMap<String, Object>();
        Map<String, Object> ident = new LinkedHashMap<String, Object>();
        ident.put("device_id", 9988776655L);
        ident.put("install_id", 1122334455L);
        regPayload.put("registered_identity", ident);
        org.mockito.Mockito.when(regController.testRegister(true, null, null, "socks5://1.2.3.4:1080"))
            .thenReturn(org.springframework.http.ResponseEntity.ok(regPayload));

        OutboundHttpClientService outbound = org.mockito.Mockito.mock(OutboundHttpClientService.class);
        org.mockito.Mockito.when(outbound.send(
                org.mockito.ArgumentMatchers.eq("POST"),
                org.mockito.ArgumentMatchers.contains("/im/conversation/main"),
                org.mockito.ArgumentMatchers.anyMap(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.eq("socks5://1.2.3.4:1080")))
            .thenReturn(new OutboundHttpClientService.OutboundResponse(
                200, new LinkedHashMap<String, String>(),
                "{\"downlink_body\":{\"get_conv_main_downlink_body\":{\"conversation_info\":{\"conversation_id\":\"384500001\",\"last_section_id\":\"384500002\",\"creator_id\":\"777\"}}}}".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                12L));
        org.mockito.Mockito.when(outbound.send(
                org.mockito.ArgumentMatchers.eq("POST"),
                org.mockito.ArgumentMatchers.contains("/im/message/share/save"),
                org.mockito.ArgumentMatchers.anyMap(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.eq("socks5://1.2.3.4:1080")))
            .thenReturn(new OutboundHttpClientService.OutboundResponse(
                200, new LinkedHashMap<String, String>(),
                "{\"code\":0,\"data\":{\"share_id\":\"xPureJava123\",\"share_url\":\"https://www.doubao.com/thread/xPureJava123\",\"qr_code_url\":\"https://s.doubao.com/abc/\"}}".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                15L));

        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", service);
        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "enhancedDeviceController", regController);
        ReflectionTestUtils.setField(controller, "outboundHttpClientService", outbound);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/api/unified/guest/register-and-share")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"fresh\":true,\"proxy\":\"socks5://1.2.3.4:1080\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.proxy").value("socks5://1.2.3.4:1080"))
            .andExpect(jsonPath("$.conversation_id").value("384500001"))
            .andExpect(jsonPath("$.share_url").value("https://www.doubao.com/thread/xPureJava123"));
    }

    @Test
    void pureJavaChatCompletionParsesSseReplyAndStreamErrorWithoutHar() throws Exception {
        UnifiedCryptoService service = new UnifiedCryptoService();
        GorgonServiceWorker gorgonWorker = org.mockito.Mockito.mock(GorgonServiceWorker.class);
        TTTopSignatureService sigService = new TTTopSignatureService();

        Map<String, String> signed = new LinkedHashMap<String, String>();
        signed.put("x-gorgon", "8404beef");
        org.mockito.Mockito.when(gorgonWorker.getGorgon(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.anyString()))
            .thenReturn(java.util.concurrent.CompletableFuture.completedFuture(signed));
        ReflectionTestUtils.setField(service, "gorgonServiceWorker", gorgonWorker);
        ReflectionTestUtils.setField(service, "signatureService", sigService);

        EnhancedDeviceFingerprintService fpService = org.mockito.Mockito.mock(EnhancedDeviceFingerprintService.class);
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = new EnhancedDeviceFingerprintService.DeviceFingerprint();
        fp.setDeviceId(9988776655L);
        fp.setInstallId(1122334455L);
        fp.setOdinTt("odin_chat_test");
        org.mockito.Mockito.when(fpService.generateFullFingerprint()).thenReturn(fp);

        OutboundHttpClientService outbound = org.mockito.Mockito.mock(OutboundHttpClientService.class);
        String sseReply = "id: 0\nevent: SSE_ACK\ndata: {\"query_list\":[{\"question_id\":\"q1001\"}],\"ack_client_meta\":{\"conversation_id\":\"384599999\"}}\n\n"
            + "id: 1\nevent: CHUNK_DELTA\ndata: {\"message_id\":\"m2002\",\"patch_op\":[{\"patch_value\":{\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"地球是太阳系第三颗行星\"}}}]}}]}\n\n";
        org.mockito.Mockito.when(outbound.send(
                org.mockito.ArgumentMatchers.eq("POST"),
                org.mockito.ArgumentMatchers.contains("/chat/completion"),
                org.mockito.ArgumentMatchers.anyMap(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.eq("socks5://1.2.3.4:1080")))
            .thenReturn(new OutboundHttpClientService.OutboundResponse(
                200, new LinkedHashMap<String, String>(),
                sseReply.getBytes(java.nio.charset.StandardCharsets.UTF_8), 20L));

        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", service);
        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "outboundHttpClientService", outbound);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/api/unified/chat/completion")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"message\":\"介绍地球\",\"conversation_id\":\"384599999\",\"proxy\":\"socks5://1.2.3.4:1080\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.request.headers.Accept").value("text/event-stream"))
            .andExpect(jsonPath("$.conversation_id").value("384599999"))
            .andExpect(jsonPath("$.reply_text").value("地球是太阳系第三颗行星"))
            .andExpect(jsonPath("$.message_id_list[0]").value("q1001"))
            .andExpect(jsonPath("$.message_id_list[1]").value("m2002"));
    }

    @Test
    void chatCompletionSupportsDeepThinkAndExpertModeOptionsAndChunkDelta() throws Exception {
        UnifiedCryptoService service = new UnifiedCryptoService();
        GorgonServiceWorker gorgonWorker = org.mockito.Mockito.mock(GorgonServiceWorker.class);
        TTTopSignatureService sigService = new TTTopSignatureService();

        Map<String, String> signed = new LinkedHashMap<String, String>();
        signed.put("x-gorgon", "8404beef");
        org.mockito.Mockito.when(gorgonWorker.getGorgon(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any(byte[].class),
                org.mockito.ArgumentMatchers.anyString()))
            .thenReturn(java.util.concurrent.CompletableFuture.completedFuture(signed));
        ReflectionTestUtils.setField(service, "gorgonServiceWorker", gorgonWorker);
        ReflectionTestUtils.setField(service, "signatureService", sigService);

        EnhancedDeviceFingerprintService fpService = org.mockito.Mockito.mock(EnhancedDeviceFingerprintService.class);
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = new EnhancedDeviceFingerprintService.DeviceFingerprint();
        fp.setDeviceId(9988776655L);
        fp.setInstallId(1122334455L);
        fp.setOdinTt("odin_chat_test");
        org.mockito.Mockito.when(fpService.generateFullFingerprint()).thenReturn(fp);

        OutboundHttpClientService outbound = org.mockito.Mockito.mock(OutboundHttpClientService.class);
        String sseReply = "id: 0\nevent: SSE_ACK\ndata: {\"query_list\":[{\"question_id\":\"q2001\"}],\"ack_client_meta\":{\"conversation_id\":\"384599999\"}}\n\n"
            + "id: 1\nevent: STREAM_MSG_NOTIFY\ndata: {\"content\":{\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"答\"}}}]}}\n\n"
            + "id: 2\nevent: STREAM_CHUNK\ndata: {\"message_id\":\"m3003\",\"patch_op\":[{\"patch_value\":{\"content_block\":[{\"content\":{\"thinking_block\":{\"text\":\"先列方程\"},\"text_block\":{\"text\":\"案\"}}}]}}]}\n\n"
            + "id: 3\nevent: CHUNK_DELTA\ndata: {\"text\":\"是42\"}\n\n";
        org.mockito.Mockito.when(outbound.send(
                org.mockito.ArgumentMatchers.eq("POST"),
                org.mockito.ArgumentMatchers.contains("/chat/completion"),
                org.mockito.ArgumentMatchers.anyMap(),
                org.mockito.ArgumentMatchers.any(byte[].class)))
            .thenReturn(new OutboundHttpClientService.OutboundResponse(
                200, new LinkedHashMap<String, String>(),
                sseReply.getBytes(java.nio.charset.StandardCharsets.UTF_8), 25L));

        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", service);
        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "outboundHttpClientService", outbound);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        String respJson = mvc.perform(post("/api/unified/chat/completion")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"message\":\"算质数\",\"conversation_id\":\"384599999\",\"need_deep_think\":3,\"reasoning_effort\":5,\"model_item_key\":\"3\",\"mode_id\":\"1\",\"agent_mode\":2,\"support_chunk_delta\":false,\"click_clear_context\":false}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.chat_options.need_deep_think").value(3))
            .andExpect(jsonPath("$.chat_options.reasoning_effort").value(5))
            .andExpect(jsonPath("$.chat_options.model_item_key").value("3"))
            .andExpect(jsonPath("$.chat_options.mode_id").value("1"))
            .andExpect(jsonPath("$.chat_options.agent_mode").value(2))
            .andExpect(jsonPath("$.chat_options.support_chunk_delta").value(false))
            .andExpect(jsonPath("$.chat_options.click_clear_context").value(false))
            .andExpect(jsonPath("$.reply_text").value("答案是42"))
            .andExpect(jsonPath("$.thinking_text").value("先列方程"))
            .andReturn().getResponse().getContentAsString();

        com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        com.fasterxml.jackson.databind.JsonNode root = mapper.readTree(respJson);
        com.fasterxml.jackson.databind.JsonNode reqBody = mapper.readTree(root.path("request").path("body").asText());
        assertEquals("3", reqBody.path("ext").path("need_deep_think").asText());
        assertEquals("2", reqBody.path("ext").path("agent_mode").asText());
        assertEquals("false", reqBody.path("ext").path("click_clear_context").asText());
        assertEquals(3, reqBody.path("option").path("need_deep_think").asInt());
        assertEquals(2, reqBody.path("option").path("agent_mode").asInt());
        assertEquals("3", reqBody.path("option").path("model_config").path("model_item_key").asText());
        assertEquals(5, reqBody.path("option").path("model_config").path("reasoning_effort").asInt());
        assertEquals("1", reqBody.path("option").path("aggregate_params").path("mode_id").asText());
        assertEquals("5", reqBody.path("option").path("aggregate_params").path("reasoning_effort").asText());
        assertEquals(false, reqBody.path("option").path("sse_recv_event_options").path("support_chunk_delta").asBoolean());

        // Invalid int parameter returns 400
        mvc.perform(post("/api/unified/chat/completion")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"message\":\"hi\",\"need_deep_think\":\"not-an-int\",\"send\":false}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));
    }
}
