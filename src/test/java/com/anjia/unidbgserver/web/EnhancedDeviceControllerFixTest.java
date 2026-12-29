package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService;
import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService.DeviceFingerprint;
import com.anjia.unidbgserver.service.GorgonServiceWorker;
import com.anjia.unidbgserver.service.OutboundHttpClientService;
import com.anjia.unidbgserver.service.TTEncryptServiceWorker;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** 纯单元测试，无需 IPA / 设备。 */
class EnhancedDeviceControllerFixTest {

    @Test
    void buildRegistrationUrl_encodesChannelSpaceAndHasNoRawSpaces() {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        DeviceFingerprint fp = new DeviceFingerprint();
        fp.setDeviceId(2180000000001234L);
        fp.setInstallId(2180000000005330L);
        fp.setDeviceModel("iPhone15,2");
        fp.setIosVersion("17.0");
        fp.setOpenudid("abcdef0123456789");

        String url = controller.buildRegistrationUrl(fp);

        assertFalse(url.contains(" "), "URL must not contain raw spaces: " + url);
        assertTrue(url.contains("channel=App%20Store"), "URL should encode channel as App%20Store: " + url);
        assertTrue(url.contains("device_type=iPhone15%2C2"), "URL should encode comma in device_type: " + url);
    }

    @Test
    void register_returns500WhenWorkerThrows() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        EnhancedDeviceFingerprintService fpService = new EnhancedDeviceFingerprintService();
        TTEncryptServiceWorker ttEncryptWorker = mock(TTEncryptServiceWorker.class);
        GorgonServiceWorker gorgonWorker = mock(GorgonServiceWorker.class);

        when(ttEncryptWorker.tcEncrypt(any(byte[].class)))
                .thenThrow(new RuntimeException("tcEncrypt failed"));

        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "ttEncryptWorker", ttEncryptWorker);
        ReflectionTestUtils.setField(controller, "gorgonWorker", gorgonWorker);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/register"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.status").value("error"))
                .andExpect(jsonPath("$.message").value("tcEncrypt failed"));
    }

    @Test
    void register_returns200OnSuccess() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        EnhancedDeviceFingerprintService fpService = new EnhancedDeviceFingerprintService();
        TTEncryptServiceWorker ttEncryptWorker = mock(TTEncryptServiceWorker.class);
        GorgonServiceWorker gorgonWorker = mock(GorgonServiceWorker.class);

        when(ttEncryptWorker.tcEncrypt(any(byte[].class)))
                .thenReturn(CompletableFuture.completedFuture(new byte[]{0x74, 0x63, 0x05, 0x10, 0x00, 0x00}));
        when(gorgonWorker.getGorgon(anyString(), any(byte[].class)))
                .thenReturn(CompletableFuture.completedFuture(Collections.singletonMap("X-Gorgon", "0404")));

        String mockUpstreamJson = "{\"device_id\":4412759206276216,\"device_id_str\":\"4412759206276216\","
                + "\"install_id\":4412759206280312,\"install_id_str\":\"4412759206280312\","
                + "\"klink_egdi\":\"EGDI_TEST_VALUE\",\"new_user\":1}";
        OutboundHttpClientService outboundClient = mock(OutboundHttpClientService.class);
        when(outboundClient.send(anyString(), anyString(), any(), any(byte[].class)))
                .thenReturn(new OutboundHttpClientService.OutboundResponse(
                        200,
                        Collections.singletonMap("Set-Cookie", "ttreq=1$abc; Path=/, odin_tt=xyz; Path=/"),
                        mockUpstreamJson.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        12L));

        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "ttEncryptWorker", ttEncryptWorker);
        ReflectionTestUtils.setField(controller, "gorgonWorker", gorgonWorker);
        ReflectionTestUtils.setField(controller, "outboundHttpClientService", outboundClient);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/register"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("sent"))
                .andExpect(jsonPath("$.fingerprint.fresh").value(true))
                .andExpect(jsonPath("$.fingerprint.device_model").value("iPhone13,2"))
                .andExpect(jsonPath("$.fingerprint.ios_version").value("16.1.1"))
                .andExpect(jsonPath("$.fingerprint.registered").value(true))
                .andExpect(jsonPath("$.fingerprint.device_id").value(4412759206276216L))
                .andExpect(jsonPath("$.registered_identity.new_user").value(1))
                .andExpect(jsonPath("$.registered_identity.has_ttreq").value(true))
                .andExpect(jsonPath("$.registered_identity.has_odin_tt").value(true))
                .andExpect(jsonPath("$.has_signs").value(true));

        DeviceFingerprint saved = fpService.generateFullFingerprint();
        assertTrue(saved.isRegistered());
        assertEquals(4412759206276216L, saved.getDeviceId());
        assertEquals(4412759206280312L, saved.getInstallId());
        assertEquals("EGDI_TEST_VALUE", saved.getKlinkEgdi());
        assertEquals("1$abc", saved.getTtreq());
        assertEquals("xyz", saved.getOdinTt());
    }

    @Test
    void fingerprintService_defaultDeviceIsFixedAndOnlySoftwareIdsRotateOnReset() {
        EnhancedDeviceFingerprintService service = new EnhancedDeviceFingerprintService();
        DeviceFingerprint fp1 = service.generateFullFingerprint();
        DeviceFingerprint fp2 = service.generateFullFingerprint();

        assertEquals("iPhone13,2", fp1.getDeviceModel());
        assertEquals("D53gAP", fp1.getHardwareModel());
        assertEquals("16.1.1", fp1.getIosVersion());
        assertEquals("1170*2532", fp1.getResolution());
        assertEquals("390.0", fp1.getScreenWidth());
        assertEquals("844.0", fp1.getScreenHeight());
        assertEquals(0L, fp1.getDeviceId());
        assertEquals(0L, fp1.getInstallId());
        assertFalse(fp1.isRegistered());

        // 未 reset 时档案完全稳定
        assertEquals(fp1.getIdfv(), fp2.getIdfv());
        assertEquals(fp1.getClientudid(), fp2.getClientudid());
        assertEquals(fp1.getOpenudid(), fp2.getOpenudid());
        assertEquals(fp1.getReqId(), fp2.getReqId());
        assertEquals(fp1.getMbTime(), fp2.getMbTime());

        // reset 后：机型固定不变，5 个软件标识全部换新
        service.resetFingerprint();
        DeviceFingerprint fp3 = service.generateFullFingerprint();
        assertEquals("iPhone13,2", fp3.getDeviceModel());
        assertEquals("16.1.1", fp3.getIosVersion());
        assertNotEquals(fp1.getIdfv(), fp3.getIdfv());
        assertNotEquals(fp1.getClientudid(), fp3.getClientudid());
        assertNotEquals(fp1.getOpenudid(), fp3.getOpenudid());
        assertNotEquals(fp1.getReqId(), fp3.getReqId());
    }

    @Test
    @SuppressWarnings("unchecked")
    void buildRegistrationBody_alignsWithV16FreshDeviceFormat() {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        DeviceFingerprint fp = new DeviceFingerprint();
        fp.setIdfv("11111111-2222-3333-4444-555555555555");
        fp.setClientudid("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
        fp.setDeviceModel("iPhone13,2");
        fp.setIosVersion("16.1.1");

        java.util.Map<String, Object> body = controller.buildRegistrationBody(fp);
        assertEquals("ss_app_log", body.get("magic_tag"));
        assertFalse(body.containsKey("device_id"), "新设备注册顶层不应预填 device_id");

        java.util.Map<String, Object> header = (java.util.Map<String, Object>) body.get("header");
        assertNotNull(header);
        assertEquals("11111111-2222-3333-4444-555555555555", header.get("vendor_id"));
        assertEquals("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", header.get("cdid"));
        assertEquals("iPhone13,2", header.get("device_model"));
        assertEquals("D53gAP", header.get("hardware_model"));
        assertEquals("1.12.8-alpha.22-doubao", header.get("sdk_version"));
        assertEquals("16.0.0.47", header.get("app_version"));
        assertEquals("1170*2532", header.get("resolution"));
        assertFalse(header.containsKey("device_id"), "新设备注册 header 不应带旧 device_id");
        assertFalse(header.containsKey("old_did"), "新设备注册 header 不应带 old_did");
        assertFalse(header.containsKey("klink_egdi"), "新设备注册 header 不应带旧 klink_egdi");
        assertTrue(header.get("custom") instanceof java.util.Map);
    }

    @Test
    void fingerprintService_idfvAndOpenUdidAreStableAndResettable() {
        EnhancedDeviceFingerprintService service = new EnhancedDeviceFingerprintService();

        String idfv1 = service.generateIDFV();
        String idfv2 = service.generateIDFV();
        assertNotNull(idfv1);
        assertEquals(idfv1, idfv2);

        String openudid1 = service.generateOpenUDID();
        String openudid2 = service.generateOpenUDID();
        assertNotNull(openudid1);
        assertEquals(openudid1, openudid2);

        service.resetFingerprint();

        String idfvAfterReset = service.generateIDFV();
        String openudidAfterReset = service.generateOpenUDID();
        assertNotNull(idfvAfterReset);
        assertNotNull(openudidAfterReset);
        assertNotEquals(idfv1, idfvAfterReset);
        assertNotEquals(openudid1, openudidAfterReset);
        assertEquals(idfvAfterReset, service.generateIDFV());
        assertEquals(openudidAfterReset, service.generateOpenUDID());
    }

    @Test
    void setGfConfig_injectsStatsCollectDataIntoEngine() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        com.anjia.unidbgserver.service.GraceIpaEngine engine =
                mock(com.anjia.unidbgserver.service.GraceIpaEngine.class);
        when(engine.getEngineId()).thenReturn(1);
        when(engine.isReady()).thenReturn(true);
        ReflectionTestUtils.setField(controller, "graceIpaEngine", engine);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/gf-config")
                        .param("config", "GFCFG0001"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("success"))
                .andExpect(jsonPath("$.config_len").value(9))
                .andExpect(jsonPath("$.engine_ready").value(true));

        org.mockito.Mockito.verify(engine)
                .setGfCollectConfig("GFCFG0001");
    }

    @Test
    void setGfConfig_rejectsBlankConfig() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        ReflectionTestUtils.setField(controller, "graceIpaEngine",
                mock(com.anjia.unidbgserver.service.GraceIpaEngine.class));

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/gf-config").param("config", "   "))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value("error"));
    }

    @Test
    void setGfConfig_returns503WhenEngineMissing() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/gf-config").param("config", "rAAUAA4X"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.status").value("error"));
    }

    @Test
    void generateDtrait_injectsInlineGfConfigAndReturnsPlainEncryptedDtrait() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        EnhancedDeviceFingerprintService fpService = new EnhancedDeviceFingerprintService();
        com.anjia.unidbgserver.service.GraceIpaEngine engine =
                mock(com.anjia.unidbgserver.service.GraceIpaEngine.class);
        when(engine.isReady()).thenReturn(true);
        String rawDtrait = "a0_FAKE_RSA_BASE64_PAYLOAD==";
        when(engine.generateBdInstallDtraitPayload(
                org.mockito.ArgumentMatchers.eq("123456"),
                org.mockito.ArgumentMatchers.eq("PK1_PEM"),
                org.mockito.ArgumentMatchers.eq("PK2_PEM"),
                org.mockito.ArgumentMatchers.eq("a0"),
                org.mockito.ArgumentMatchers.eq("b0"),
                org.mockito.ArgumentMatchers.eq(0),
                org.mockito.ArgumentMatchers.eq(true),
                org.mockito.ArgumentMatchers.eq(15000L),
                org.mockito.ArgumentMatchers.eq(0L),
                org.mockito.ArgumentMatchers.eq("GFCFG_INLINE")))
                .thenReturn(rawDtrait.getBytes(java.nio.charset.StandardCharsets.UTF_8));

        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "graceIpaEngine", engine);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/dtrait/generate")
                        .param("deviceId", "123456")
                        .param("pk1Override", "PK1_PEM")
                        .param("pk2Override", "PK2_PEM")
                        .param("pk1Version", "a0")
                        .param("pk2Version", "b0")
                        .param("gfConfig", "GFCFG_INLINE"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("success"))
                .andExpect(jsonPath("$.chain").value("bdinstall"))
                .andExpect(jsonPath("$.encrypted_dtrait").value(rawDtrait))
                .andExpect(jsonPath("$.payload_length").value(rawDtrait.length()));

        // 验证走隔离入口传递 gfConfig，不再在入队前污染全局单例状态
        org.mockito.Mockito.verify(engine).generateBdInstallDtraitPayload(
                "123456", "PK1_PEM", "PK2_PEM", "a0", "b0", 0, true, 15000L, 0L, "GFCFG_INLINE");
        org.mockito.Mockito.verify(engine, org.mockito.Mockito.never()).setGfCollectConfig(anyString());
        org.mockito.Mockito.verify(engine, org.mockito.Mockito.never()).activateDeviceTiming(anyString());
        assertEquals(null, fpService.generateFullFingerprint().getDtraitPk1(),
                "dtrait/generate 不应把单次请求的 pk1Override 写回全局设备档案");
    }

    @Test
    void generateDtrait_badgerScene23ForwardsDtraitVersionAndGfConfigIsolated() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        EnhancedDeviceFingerprintService fpService = new EnhancedDeviceFingerprintService();
        com.anjia.unidbgserver.service.GraceIpaEngine engine =
                mock(com.anjia.unidbgserver.service.GraceIpaEngine.class);
        when(engine.isReady()).thenReturn(true);
        String validB64 = java.util.Base64.getEncoder().encodeToString(new byte[1205]);
        when(engine.generateBadgerPayload(
                org.mockito.ArgumentMatchers.eq("dev-23"),
                org.mockito.ArgumentMatchers.eq("PK1_B"),
                org.mockito.ArgumentMatchers.eq("PK2_B"),
                org.mockito.ArgumentMatchers.eq("a1"),
                org.mockito.ArgumentMatchers.eq("b1"),
                org.mockito.ArgumentMatchers.eq(7),
                org.mockito.ArgumentMatchers.eq(true),
                org.mockito.ArgumentMatchers.eq(15000L),
                isNull(),
                isNull(),
                org.mockito.ArgumentMatchers.eq("GFCFG_BADGER")))
                .thenReturn(new com.anjia.unidbgserver.service.GraceIpaEngine.BadgerCollectResult(
                        validB64, 1205, "0102030405060708", true, null, 1798000000123L));

        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "graceIpaEngine", engine);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/dtrait/generate")
                        .param("scene", "23")
                        .param("deviceId", "dev-23")
                        .param("pk1Override", "PK1_B")
                        .param("pk2Override", "PK2_B")
                        .param("pk1Version", "a1")
                        .param("pk2Version", "b1")
                        .param("dtraitVersion", "7")
                        .param("gfConfig", "GFCFG_BADGER"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("success"))
                .andExpect(jsonPath("$.chain").value("badger"))
                .andExpect(jsonPath("$.badger_payload_data").value(validB64))
                .andExpect(jsonPath("$.signal").value("1798000000123"));

        org.mockito.Mockito.verify(engine, org.mockito.Mockito.never()).setGfCollectConfig(anyString());
        org.mockito.Mockito.verify(engine, org.mockito.Mockito.never()).activateDeviceTiming(anyString());
    }

    @Test
    void registerDeviceTiming_bindsVendorIdPerDevice() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        com.anjia.unidbgserver.service.GraceIpaEngine engine =
                mock(com.anjia.unidbgserver.service.GraceIpaEngine.class);
        when(engine.registerDeviceTiming(
                org.mockito.ArgumentMatchers.eq("dev-100"),
                org.mockito.ArgumentMatchers.eq("1754714669.332471"),
                isNull(), isNull(), isNull(), isNull(), isNull(), isNull()))
                .thenReturn(new com.anjia.unidbgserver.service.GraceIpaEngine.DeviceTiming(
                        "dev-100", 1754714644L, 1797402491L, 332471000L, 1L, 2L, 3L));
        ReflectionTestUtils.setField(controller, "graceIpaEngine", engine);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/device-timing")
                        .param("deviceId", "dev-100")
                        .param("mbTime", "1754714669.332471")
                        .param("vendorId", "11223344-5566-7788-99aa-bbccddeeff00"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("success"))
                .andExpect(jsonPath("$.vendor_id").value("11223344-5566-7788-99AA-BBCCDDEEFF00"));

        org.mockito.Mockito.verify(engine).setDeviceVendorId("dev-100", "11223344-5566-7788-99aa-bbccddeeff00");
        org.mockito.Mockito.verify(engine, org.mockito.Mockito.never()).setActiveVendorId(anyString());
    }

    @Test
    void swordPack_returnsBase64FrameAndHeadHexUsingPureJavaWithoutUnidbg() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        com.anjia.unidbgserver.service.GraceIpaEngine engine =
                mock(com.anjia.unidbgserver.service.GraceIpaEngine.class);
        when(engine.isReady()).thenReturn(false);
        ReflectionTestUtils.setField(controller, "graceIpaEngine", engine);

        String payload = "{\"fetch_config\":true}";
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        String respBody = mvc.perform(post("/api/enhanced/sword-pack")
                        .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("success"))
                .andExpect(jsonPath("$.engine").value("java"))
                .andExpect(jsonPath("$.head_hex").value(org.hamcrest.Matchers.startsWith("ac001400")))
                .andReturn().getResponse().getContentAsString();

        com.alibaba.fastjson.JSONObject json = com.alibaba.fastjson.JSON.parseObject(respBody);
        String swordB64 = json.getString("sword_b64");
        assertNotNull(swordB64);
        assertEquals(payload, new String(
                com.anjia.unidbgserver.service.SwordCodec.decryptRequestBase64(swordB64),
                java.nio.charset.StandardCharsets.UTF_8));
        org.mockito.Mockito.verify(engine, org.mockito.Mockito.never()).swordPack(any(byte[].class));
    }

    @Test
    void swordPack_nativeModeDelegatesToGraceEngine() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        com.anjia.unidbgserver.service.GraceIpaEngine engine =
                mock(com.anjia.unidbgserver.service.GraceIpaEngine.class);
        when(engine.isReady()).thenReturn(true);
        // AC 00 14 00 01 02 03 04 -> base64 "rAAUAAECAwQ="
        String mockSword = java.util.Base64.getEncoder().encodeToString(
                new byte[]{(byte) 0xAC, 0x00, 0x14, 0x00, 0x01, 0x02, 0x03, 0x04});
        when(engine.swordPack(any(byte[].class))).thenReturn(mockSword);
        ReflectionTestUtils.setField(controller, "graceIpaEngine", engine);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/sword-pack")
                        .param("mode", "native")
                        .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                        .content("{\"fetch_config\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("success"))
                .andExpect(jsonPath("$.engine").value("native"))
                .andExpect(jsonPath("$.sword_b64").value(mockSword))
                .andExpect(jsonPath("$.bin_length").value(8))
                .andExpect(jsonPath("$.head_hex").value("ac00140001020304"));
    }

    @Test
    void containsTopLevelKey_usesStructuredJsonParseAndAvoidsFalsePositives() {
        assertTrue(EnhancedDeviceController.containsTopLevelKey(
                "{\"aid\":482431,\"encrypted_dtrait\":\"abc\"}", "encrypted_dtrait"));
        assertFalse(EnhancedDeviceController.containsTopLevelKey(
                "{\"aid\":482431,\"nested\":{\"encrypted_dtrait\":\"abc\"}}", "encrypted_dtrait"));
        assertFalse(EnhancedDeviceController.containsTopLevelKey(
                "{\"other\":\"\\\"encrypted_dtrait\\\":1\"}", "encrypted_dtrait"));
        assertFalse(EnhancedDeviceController.containsTopLevelKey(
                "{\"my_encrypted_dtrait\":\"abc\"}", "encrypted_dtrait"));
        assertFalse(EnhancedDeviceController.containsTopLevelKey("not-json", "encrypted_dtrait"));
        assertFalse(EnhancedDeviceController.containsTopLevelKey("[\"encrypted_dtrait\"]", "encrypted_dtrait"));
        assertFalse(EnhancedDeviceController.containsTopLevelKey(null, "encrypted_dtrait"));
    }

    @Test
    void swordPack_rejectsEmptyBody() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        com.anjia.unidbgserver.service.GraceIpaEngine engine =
                mock(com.anjia.unidbgserver.service.GraceIpaEngine.class);
        when(engine.isReady()).thenReturn(true);
        ReflectionTestUtils.setField(controller, "graceIpaEngine", engine);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/sword-pack"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value("error"));
    }
}
