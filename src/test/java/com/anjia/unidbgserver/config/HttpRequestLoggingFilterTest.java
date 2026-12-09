package com.anjia.unidbgserver.config;

import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import javax.servlet.FilterChain;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 验证调试日志开关与 HTTP 链路日志过滤器的行为（纯 Java，无需 IPA / 设备）。
 */
class HttpRequestLoggingFilterTest {

    @Test
    void debugLoggingPropertiesSwitchControlsHttpLogging() {
        DebugLoggingProperties props = new DebugLoggingProperties();
        assertFalse(props.isEnabled());
        assertFalse(props.isHttpLoggingActive());

        props.setEnabled(true);
        assertTrue(props.isHttpLoggingActive());

        props.setHttp(false);
        assertFalse(props.isHttpLoggingActive());
    }

    @Test
    void filterAssignsRequestIdAndClearsMdcAfterChain() throws Exception {
        DebugLoggingProperties props = new DebugLoggingProperties();
        props.setEnabled(true);
        HttpRequestLoggingFilter filter = new HttpRequestLoggingFilter(props);

        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/gorgon/sign");
        req.setQueryString("url=https://api.doubao.com&cookie=secret_cookie_val");
        MockHttpServletResponse res = new MockHttpServletResponse();

        AtomicReference<String> mdcInside = new AtomicReference<>();
        FilterChain chain = new FilterChain() {
            @Override
            public void doFilter(ServletRequest request, ServletResponse response) {
                mdcInside.set(MDC.get(HttpRequestLoggingFilter.MDC_REQUEST_ID));
            }
        };

        filter.doFilter(req, res, chain);

        String headerReqId = res.getHeader(HttpRequestLoggingFilter.HEADER_REQUEST_ID);
        assertNotNull(headerReqId);
        assertEquals(8, headerReqId.length());
        assertEquals(headerReqId, mdcInside.get());
        assertNull(MDC.get(HttpRequestLoggingFilter.MDC_REQUEST_ID), "MDC must be cleared after request");
    }

    @Test
    void filterHonorsSafeIncomingRequestId() throws Exception {
        DebugLoggingProperties props = new DebugLoggingProperties();
        props.setEnabled(true);
        HttpRequestLoggingFilter filter = new HttpRequestLoggingFilter(props);

        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/unified/health");
        req.addHeader(HttpRequestLoggingFilter.HEADER_REQUEST_ID, "trace-123_abc");
        MockHttpServletResponse res = new MockHttpServletResponse();

        filter.doFilter(req, res, new MockFilterChain());

        assertEquals("trace-123_abc", res.getHeader(HttpRequestLoggingFilter.HEADER_REQUEST_ID));
        assertNull(MDC.get(HttpRequestLoggingFilter.MDC_REQUEST_ID));
    }

    @Test
    void maskQueryStringRedactsSensitiveParamsAndTruncates() {
        String masked = HttpRequestLoggingFilter.maskQueryString(
            "aid=482431&cookie=sid_12345&token=abc&api_key=xyz&url=https://a.b", 256);
        assertTrue(masked.contains("aid=482431"));
        assertTrue(masked.contains("cookie=***"));
        assertTrue(masked.contains("token=***"));
        assertTrue(masked.contains("api_key=***"));
        assertFalse(masked.contains("sid_12345"));
        assertFalse(masked.contains("xyz"));

        String truncated = HttpRequestLoggingFilter.maskQueryString("a=12345678901234567890", 10);
        assertTrue(truncated.endsWith("...(truncated)"));
    }
}
