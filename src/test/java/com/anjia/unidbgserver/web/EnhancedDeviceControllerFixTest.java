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

        OutboundHttpClientService outboundClient = mock(OutboundHttpClientService.class);
        when(outboundClient.send(anyString(), anyString(), any(), any(byte[].class)))
                .thenReturn(new OutboundHttpClientService.OutboundResponse(200,
                        Collections.<String, String>emptyMap(), new byte[0], 0L));

        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "ttEncryptWorker", ttEncryptWorker);
        ReflectionTestUtils.setField(controller, "gorgonWorker", gorgonWorker);
        ReflectionTestUtils.setField(controller, "outboundHttpClientService", outboundClient);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/register"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("sent"))
                .andExpect(jsonPath("$.fingerprint.fresh").value(true))
                .andExpect(jsonPath("$.has_signs").value(true));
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
}
