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

        when(ttEncryptWorker.ttEncrypt(isNull(), anyString()))
                .thenThrow(new RuntimeException("ttEncrypt failed"));

        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "ttEncryptWorker", ttEncryptWorker);
        ReflectionTestUtils.setField(controller, "gorgonWorker", gorgonWorker);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/api/enhanced/register"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.status").value("error"))
                .andExpect(jsonPath("$.message").value("ttEncrypt failed"));
    }

    @Test
    void register_returns200OnSuccess() throws Exception {
        EnhancedDeviceController controller = new EnhancedDeviceController();
        EnhancedDeviceFingerprintService fpService = new EnhancedDeviceFingerprintService();
        TTEncryptServiceWorker ttEncryptWorker = mock(TTEncryptServiceWorker.class);
        GorgonServiceWorker gorgonWorker = mock(GorgonServiceWorker.class);

        when(ttEncryptWorker.ttEncrypt(isNull(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(new byte[]{1, 2, 3}));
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
                .andExpect(jsonPath("$.has_signs").value(true));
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
