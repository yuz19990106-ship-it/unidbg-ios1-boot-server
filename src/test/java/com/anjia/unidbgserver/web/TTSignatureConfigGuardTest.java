package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.config.ApiKeyFilter;
import com.anjia.unidbgserver.service.TTTopSignatureService;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** /api/signature/config 会改写全局签名密钥：未启用 API Key 时必须拒绝。无需 IPA / 设备。 */
class TTSignatureConfigGuardTest {

    private static final String BODY = "{\"accessKey\":\"AK-test\",\"secretKey\":\"SK-test\"}";

    private MockMvc mvc(ApiKeyFilter filter, TTTopSignatureService svc) {
        TTSignatureController c = new TTSignatureController();
        ReflectionTestUtils.setField(c, "signatureService", svc);
        ReflectionTestUtils.setField(c, "apiKeyFilter", filter);
        return MockMvcBuilders.standaloneSetup(c).build();
    }

    private String sign(TTTopSignatureService svc) {
        return svc.generateSignature("POST", "/", null, null, "x", "20260809T025959Z");
    }

    @Test
    void rejectedAndKeysUnchangedWhenApiKeyNotEnabled() throws Exception {
        TTTopSignatureService svc = new TTTopSignatureService();
        String before = sign(svc);
        mvc(new ApiKeyFilter(""), svc)
            .perform(post("/api/signature/config").contentType(MediaType.APPLICATION_JSON).content(BODY))
            .andExpect(status().isForbidden())
            .andExpect(jsonPath("$.success").value(false));
        assertEquals(before, sign(svc), "被拒绝后密钥不应变化");
    }

    @Test
    void allowedWhenApiKeyEnabled() throws Exception {
        TTTopSignatureService svc = new TTTopSignatureService();
        String before = sign(svc);
        mvc(new ApiKeyFilter("k"), svc)
            .perform(post("/api/signature/config").contentType(MediaType.APPLICATION_JSON).content(BODY))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true));
        assertNotEquals(before, sign(svc), "启用鉴权后配置应生效");
    }
}
