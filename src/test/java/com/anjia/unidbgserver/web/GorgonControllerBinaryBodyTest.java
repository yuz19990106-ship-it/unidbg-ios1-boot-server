package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.GorgonServiceWorker;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 回归：/api/gorgon/sign 必须按原始字节签名，二进制请求体不能被 UTF-8 解码损坏。
 * 无需 IPA / 设备，使用 mock worker。
 */
class GorgonControllerBinaryBodyTest {

    @Test
    void binaryBodyReachesWorkerUnchanged() throws Exception {
        GorgonServiceWorker worker = mock(GorgonServiceWorker.class);
        when(worker.getGorgon(any(), any(), any()))
            .thenReturn(CompletableFuture.completedFuture(Collections.singletonMap("x-gorgon", "8404")));

        GorgonController controller = new GorgonController();
        ReflectionTestUtils.setField(controller, "gorgonServiceWorker", worker);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        // 含非法 UTF-8 序列（0xFF 0xFE 0x80），旧实现会被替换成 U+FFFD
        byte[] binary = new byte[] {(byte) 0xBD, 0x01, (byte) 0xFF, (byte) 0xFE, (byte) 0x80, 0x00, 0x7F};

        mvc.perform(post("/api/gorgon/sign")
                .param("url", "https://api5-normal-gl.doubao.com/x?aid=482431")
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .content(binary))
            .andExpect(status().isOk());

        ArgumentCaptor<byte[]> captor = ArgumentCaptor.forClass(byte[].class);
        verify(worker).getGorgon(eq("https://api5-normal-gl.doubao.com/x?aid=482431"), captor.capture(), any());
        assertArrayEquals(binary, captor.getValue());
    }
}
