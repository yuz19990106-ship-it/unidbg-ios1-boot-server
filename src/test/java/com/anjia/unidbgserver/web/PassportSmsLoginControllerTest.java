package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.DoubaoV16RequestSupport;
import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService;
import com.anjia.unidbgserver.service.GorgonServiceWorker;
import com.anjia.unidbgserver.service.OutboundHttpClientService;
import com.anjia.unidbgserver.service.TTTopSignatureService;
import com.anjia.unidbgserver.service.UnifiedCryptoService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 纯离线单元测试：豆包 16.0.0 短信验证码登录（含 +852 国际区号）与登录态 Cookie / x-tt-token 透传。
 */
class PassportSmsLoginControllerTest {

    @Test
    void normalizeMobileAndXorHexSupportInternationalNumbers() {
        assertEquals("+85270434108", DoubaoV16RequestSupport.normalizeMobile("+852 70434108"));
        assertEquals("+85257058308", DoubaoV16RequestSupport.normalizeMobile("85257058308"));
        assertEquals("+8613800138000", DoubaoV16RequestSupport.normalizeMobile("+86 138-0013-8000"));
        assertThrows(IllegalArgumentException.class, () -> DoubaoV16RequestSupport.normalizeMobile("123"));

        assertEquals("2e3d3037323531363134353d", DoubaoV16RequestSupport.xorHex("+85270434108"));
        assertEquals("3731", DoubaoV16RequestSupport.xorHex("24"));
        assertEquals("35", DoubaoV16RequestSupport.xorHex("0"));
    }

    @Test
    void parseSetCookieHeaderHandlesDuplicatesExpiresAndMaxAgeZero() {
        String raw =
            "odin_tt=OLD_ODIN; Path=/; Domain=doubao.com; HttpOnly, "
            + "odin_tt=NEW_ODIN; Path=/; Domain=doubao.com; HttpOnly, "
            + "sid_guard=4a9e85d092e958b305e94ef061a9d77e%7C1798111900; Expires=Tue, 22-Jun-2027 11:31:40 GMT; Path=/; HttpOnly, "
            + "sessionid=4a9e85d092e958b305e94ef061a9d77e; Path=/; Domain=doubao.com; HttpOnly, "
            + "reg-store-region=; Path=/; Domain=doubao.com; Max-Age=0; HttpOnly, "
            + "store-region=cn-hk; Path=/; Domain=doubao.com; HttpOnly";

        Map<String, String> cookies = DoubaoV16RequestSupport.parseSetCookieHeader(raw);
        assertEquals("NEW_ODIN", cookies.get("odin_tt"));
        assertEquals("4a9e85d092e958b305e94ef061a9d77e", cookies.get("sessionid"));
        assertEquals("4a9e85d092e958b305e94ef061a9d77e%7C1798111900", cookies.get("sid_guard"));
        assertEquals("cn-hk", cookies.get("store-region"));
        assertFalse(cookies.containsKey("reg-store-region"));
    }

    @Test
    void sendCodeAndSmsLoginPersistAuthSessionAndPropagateToChatCompletion() throws Exception {
        UnifiedCryptoService cryptoService = new UnifiedCryptoService();
        GorgonServiceWorker gorgonWorker = mock(GorgonServiceWorker.class);
        Map<String, String> signed = new LinkedHashMap<>();
        signed.put("x-gorgon", "8404deadbeef");
        signed.put("x-khronos", "1798111900");
        when(gorgonWorker.getGorgon(anyString(), any(byte[].class)))
            .thenReturn(CompletableFuture.completedFuture(signed));
        when(gorgonWorker.getGorgon(anyString(), any(byte[].class), anyString()))
            .thenReturn(CompletableFuture.completedFuture(signed));

        ReflectionTestUtils.setField(cryptoService, "gorgonServiceWorker", gorgonWorker);
        ReflectionTestUtils.setField(cryptoService, "signatureService", new TTTopSignatureService());

        EnhancedDeviceFingerprintService fpService = new EnhancedDeviceFingerprintService();
        fpService.applyRegistrationResult(
            2231333484019308L, 2231333484285548L, "EGDI_TEST",
            "1$ttreq_test", "ODIN_INIT", "ODIN_V2_INIT"
        );

        OutboundHttpClientService outbound = mock(OutboundHttpClientService.class);
        Map<String, String> sendCodeRespHeaders = new LinkedHashMap<>();
        sendCodeRespHeaders.put("Set-Cookie", "passport_csrf_token=b72fefc5917303b53127bc185b6a123d; Path=/; Domain=doubao.com");
        String sendCodeRespBody = "{\"data\":{\"mobile\":\"+852******08\",\"retry_time\":60},\"message\":\"success\"}";

        Map<String, String> loginRespHeaders = new LinkedHashMap<>();
        loginRespHeaders.put("X-Tt-Token", "004a9e85d092e958b305e94ef061a9d77e-3.0.4");
        loginRespHeaders.put("Set-Cookie",
            "odin_tt=ODIN_LOGIN; Path=/; Domain=doubao.com; HttpOnly, "
            + "sessionid=4a9e85d092e958b305e94ef061a9d77e; Path=/; Domain=doubao.com; HttpOnly, "
            + "sid_tt=4a9e85d092e958b305e94ef061a9d77e; Path=/; Domain=doubao.com; HttpOnly, "
            + "uid_tt=cc1a55b11398db2e759aa16c41959a0a; Path=/; Domain=doubao.com; HttpOnly, "
            + "store-region=cn-hk; Path=/; Domain=doubao.com; HttpOnly");
        String loginRespBody =
            "{\"data\":{\"user_id\":1730003550079772,\"user_id_str\":\"1730003550079772\","
            + "\"sec_user_id\":\"MS4wLjABAAAA_TEST\",\"name\":\"用户867999\",\"mobile\":\"+852******08\","
            + "\"country_code\":852},\"message\":\"success\"}";

        when(outbound.send(eq("POST"), anyString(), any(), any(byte[].class)))
            .thenAnswer(inv -> {
                String url = inv.getArgument(1);
                if (url.contains("/passport/mobile/send_code/v1/")) {
                    return new OutboundHttpClientService.OutboundResponse(
                        200, sendCodeRespHeaders, sendCodeRespBody.getBytes(StandardCharsets.UTF_8), 25L);
                }
                if (url.contains("/passport/mobile/sms_login/")) {
                    return new OutboundHttpClientService.OutboundResponse(
                        200, loginRespHeaders, loginRespBody.getBytes(StandardCharsets.UTF_8), 35L);
                }
                return new OutboundHttpClientService.OutboundResponse(
                    200, new LinkedHashMap<>(), "event: SSE_REPLY_END\ndata: {}\n".getBytes(StandardCharsets.UTF_8), 40L);
            });

        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", cryptoService);
        ReflectionTestUtils.setField(controller, "fingerprintService", fpService);
        ReflectionTestUtils.setField(controller, "outboundHttpClientService", outbound);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        // 1. 发码 (+852 70434108)
        mvc.perform(post("/api/unified/passport/send-code")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"mobile\":\"+852 70434108\",\"send\":true}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.mobile").value("+85270434108"))
            .andExpect(jsonPath("$.request.headers['Content-Type']").value("application/x-www-form-urlencoded"))
            .andExpect(jsonPath("$.request.headers['passport-sdk-sign']").value("x-tt-token"));

        assertEquals("b72fefc5917303b53127bc185b6a123d",
            fpService.generateFullFingerprint().getSessionCookies().get("passport_csrf_token"));

        // 2. 短信登录 -> 自动回填 uid / x-tt-token / session Cookies
        mvc.perform(post("/api/unified/passport/sms-login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"mobile\":\"+852 70434108\",\"code\":\"705167\",\"send\":true}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.login_state.uid").value("1730003550079772"))
            .andExpect(jsonPath("$.login_state.x_tt_token").value("004a9e85d092e958b305e94ef061a9d77e-3.0.4"));

        EnhancedDeviceFingerprintService.DeviceFingerprint fp = fpService.generateFullFingerprint();
        assertTrue(fp.isLoggedIn());
        assertEquals("1730003550079772", fp.getUid());
        assertEquals("ODIN_LOGIN", fp.getOdinTt());
        assertEquals("004a9e85d092e958b305e94ef061a9d77e-3.0.4", fp.getXTtToken());

        // 3. 随后调用 /api/unified/chat/completion（send=false）：URL 自动带 uid/user_is_login=1，Header 自动带完整 Cookie 与 x-tt-token
        mvc.perform(post("/api/unified/chat/completion")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"message\":\"你好\",\"send\":false}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.request.headers['x-tt-token']").value("004a9e85d092e958b305e94ef061a9d77e-3.0.4"));

        ArgumentCaptor<String> urlCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> cookieCaptor = ArgumentCaptor.forClass(String.class);
        verify(gorgonWorker, org.mockito.Mockito.atLeastOnce())
            .getGorgon(urlCaptor.capture(), any(byte[].class), cookieCaptor.capture());

        String lastChatUrl = urlCaptor.getValue();
        String lastChatCookie = cookieCaptor.getValue();
        assertTrue(lastChatUrl.contains("/chat/completion"));
        assertTrue(lastChatUrl.contains("uid=1730003550079772"));
        assertTrue(lastChatUrl.contains("user_is_login=1"));
        assertTrue(lastChatCookie.contains("sessionid=4a9e85d092e958b305e94ef061a9d77e"));
        assertTrue(lastChatCookie.contains("sid_tt=4a9e85d092e958b305e94ef061a9d77e"));
        assertTrue(lastChatCookie.contains("store-region=cn-hk"));
    }

    @Test
    void passportEndpointsRejectMissingOrInvalidInputs() throws Exception {
        UnifiedCryptoController controller = new UnifiedCryptoController();
        ReflectionTestUtils.setField(controller, "unifiedCryptoService", mock(UnifiedCryptoService.class));
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/api/unified/passport/send-code")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));

        mvc.perform(post("/api/unified/passport/send-code")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"mobile\":\"abc\"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));

        mvc.perform(post("/api/unified/passport/sms-login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"mobile\":\"+852 70434108\"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.success").value(false));
    }
}
