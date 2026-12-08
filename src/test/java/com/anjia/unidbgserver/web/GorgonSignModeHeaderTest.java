package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.GorgonServiceWorker;
import com.anjia.unidbgserver.service.SignedHeaders;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;
import java.util.concurrent.CompletableFuture;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** 签名模式通过 X-Sign-Mode 响应头暴露，JSON 体保持不变。无需 IPA / 设备。 */
class GorgonSignModeHeaderTest {

    private MockMvc mvcReturning(java.util.Map<String, String> result) throws Exception {
        GorgonServiceWorker worker = mock(GorgonServiceWorker.class);
        when(worker.getGorgon(any(), any(), any())).thenReturn(CompletableFuture.completedFuture(result));
        GorgonController c = new GorgonController();
        ReflectionTestUtils.setField(c, "gorgonServiceWorker", worker);
        return MockMvcBuilders.standaloneSetup(c).build();
    }

    @Test
    void javaFallbackIsFlagged() throws Exception {
        MockMvc mvc = mvcReturning(new SignedHeaders(
            Collections.singletonMap("x-gorgon", "8404abc"), SignedHeaders.Mode.JAVA_FALLBACK));
        mvc.perform(get("/api/gorgon/sign").param("url", "https://a.b/c"))
            .andExpect(status().isOk())
            .andExpect(header().string("X-Sign-Mode", "JAVA_FALLBACK"))
            .andExpect(jsonPath("$.x-gorgon").value("8404abc"));
    }

    @Test
    void nativeModesAreFlagged() throws Exception {
        for (SignedHeaders.Mode m : new SignedHeaders.Mode[] {
                SignedHeaders.Mode.NATIVE, SignedHeaders.Mode.NATIVE_DEGRADED}) {
            mvcReturning(new SignedHeaders(Collections.singletonMap("x-gorgon", "8404"), m))
                .perform(get("/api/gorgon/sign").param("url", "https://a.b/c"))
                .andExpect(header().string("X-Sign-Mode", m.name()));
        }
    }

    @Test
    void plainMapHasNoModeHeaderButBodyUnchanged() throws Exception {
        mvcReturning(Collections.singletonMap("x-gorgon", "8404"))
            .perform(get("/api/gorgon/sign").param("url", "https://a.b/c"))
            .andExpect(status().isOk())
            .andExpect(header().doesNotExist("X-Sign-Mode"))
            .andExpect(content().json("{\"x-gorgon\":\"8404\"}"));
    }
}
