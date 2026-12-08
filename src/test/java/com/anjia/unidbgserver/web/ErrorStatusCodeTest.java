package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.LocationEncryptService;
import com.anjia.unidbgserver.service.TTTopSignatureService;
import com.anjia.unidbgserver.service.UnifiedCryptoService;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.HashMap;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** 失败必须用真实的 HTTP 状态码表达（不再是 200 + success=false）；成功响应保持 200 且 JSON 体不变。无需 IPA / 设备。 */
class ErrorStatusCodeTest {

    private static MockMvc mvc(Object controller, String field, Object dep) {
        ReflectionTestUtils.setField(controller, field, dep);
        return MockMvcBuilders.standaloneSetup(controller).build();
    }

    @Test
    void unifiedGorgonServiceErrorIs500() throws Exception {
        UnifiedCryptoService svc = mock(UnifiedCryptoService.class);
        when(svc.generateGorgonOnly(any(), any())).thenThrow(new RuntimeException("boom"));
        mvc(new UnifiedCryptoController(), "unifiedCryptoService", svc)
            .perform(post("/api/unified/gorgon").contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://a.b/c\"}"))
            .andExpect(status().isInternalServerError())
            .andExpect(jsonPath("$.success").value(false));
    }

    @Test
    void unifiedGorgonSuccessStays200() throws Exception {
        UnifiedCryptoService svc = mock(UnifiedCryptoService.class);
        when(svc.generateGorgonOnly(any(), any())).thenReturn(new HashMap<String, String>());
        mvc(new UnifiedCryptoController(), "unifiedCryptoService", svc)
            .perform(post("/api/unified/gorgon").contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://a.b/c\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true));
    }

    @Test
    void unifiedRequestMissingUrlIs400() throws Exception {
        mvc(new UnifiedCryptoController(), "unifiedCryptoService", mock(UnifiedCryptoService.class))
            .perform(post("/api/unified/request").contentType(MediaType.APPLICATION_JSON).content("{}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));
    }

    @Test
    void unifiedReadyReflectsEngineReadiness() throws Exception {
        UnifiedCryptoService svc = mock(UnifiedCryptoService.class);
        when(svc.getEngineDiagnostics()).thenReturn(new HashMap<String, Object>());

        when(svc.isEngineReady()).thenReturn(false);
        mvc(new UnifiedCryptoController(), "unifiedCryptoService", svc)
            .perform(get("/api/unified/ready"))
            .andExpect(status().isServiceUnavailable())
            .andExpect(jsonPath("$.status").value("not_ready"));

        when(svc.isEngineReady()).thenReturn(true);
        mvc(new UnifiedCryptoController(), "unifiedCryptoService", svc)
            .perform(get("/api/unified/ready"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("ready"));
    }

    @Test
    void locationEncryptNullResultIs500() throws Exception {
        LocationEncryptService svc = mock(LocationEncryptService.class);
        when(svc.encryptLocationData(any())).thenReturn(null);
        mvc(new LocationEncryptController(), "locationEncryptService", svc)
            .perform(post("/api/location/encrypt").contentType(MediaType.TEXT_PLAIN).content("{}"))
            .andExpect(status().isInternalServerError())
            .andExpect(jsonPath("$.success").value(false));
    }

    @Test
    void locationEncryptSuccessStays200() throws Exception {
        LocationEncryptService svc = mock(LocationEncryptService.class);
        when(svc.encryptLocationData(any())).thenReturn("ENC");
        mvc(new LocationEncryptController(), "locationEncryptService", svc)
            .perform(post("/api/location/encrypt").contentType(MediaType.TEXT_PLAIN).content("{}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.encrypted").value("ENC"));
    }

    @Test
    void signatureGenerateBadDateTimeIs500AndGoodIs200() throws Exception {
        TTSignatureController c = new TTSignatureController();
        ReflectionTestUtils.setField(c, "signatureService", new TTTopSignatureService());
        MockMvc m = MockMvcBuilders.standaloneSetup(c).build();
        m.perform(post("/api/signature/generate").contentType(MediaType.APPLICATION_JSON)
                .content("{\"dateTime\":\"bad\"}"))
            .andExpect(status().isInternalServerError())
            .andExpect(jsonPath("$.success").value(false));
        m.perform(post("/api/signature/generate").contentType(MediaType.APPLICATION_JSON)
                .content("{\"dateTime\":\"20260809T025959Z\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true));
    }
}
