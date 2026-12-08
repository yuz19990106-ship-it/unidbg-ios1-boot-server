package com.anjia.unidbgserver.config;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 纯单元测试，无需 IPA / 设备。 */
class ApiKeyFilterTest {

    private static class Result {
        final int status;
        final boolean reached;
        final String body;

        Result(int status, boolean reached, String body) {
            this.status = status;
            this.reached = reached;
            this.body = body;
        }
    }

    private static Result run(ApiKeyFilter f, String uri, String key) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", uri);
        req.setRequestURI(uri);
        if (key != null) {
            req.addHeader(ApiKeyFilter.HEADER, key);
        }
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        f.doFilter(req, res, chain);
        // 放行时 MockFilterChain 会记录 request；被拦截时为 null
        return new Result(res.getStatus(), chain.getRequest() != null, res.getContentAsString());
    }

    @Test
    void disabledWhenKeyBlank_allowsEverything() throws Exception {
        ApiKeyFilter f = new ApiKeyFilter("  ");
        assertFalse(f.isEnabled());
        Result r = run(f, "/api/gorgon/sign", null);
        assertTrue(r.reached);
        assertEquals(200, r.status);
    }

    @Test
    void enabled_rejectsMissingOrWrongKey() throws Exception {
        ApiKeyFilter f = new ApiKeyFilter("s3cret");
        assertTrue(f.isEnabled());

        Result missing = run(f, "/api/gorgon/sign", null);
        assertEquals(401, missing.status);
        assertFalse(missing.reached);
        assertTrue(missing.body.contains("unauthorized"));

        Result wrong = run(f, "/api/gorgon/sign", "s3cre");
        assertEquals(401, wrong.status);
        assertFalse(wrong.reached);
    }

    @Test
    void enabled_acceptsCorrectKey() throws Exception {
        ApiKeyFilter f = new ApiKeyFilter("s3cret");
        Result r = run(f, "/api/tt-encrypt/encrypt", "s3cret");
        assertEquals(200, r.status);
        assertTrue(r.reached);
    }

    @Test
    void enabled_allowsHealthReadyAndNonApiPaths() throws Exception {
        ApiKeyFilter f = new ApiKeyFilter("s3cret");
        assertTrue(run(f, "/api/unified/health", null).reached);
        assertTrue(run(f, "/api/unified/ready", null).reached);
        assertTrue(run(f, "/api/bvx2/health", null).reached);
        assertTrue(run(f, "/actuator/info", null).reached);
        // /stats 暴露内部诊断，必须鉴权
        assertEquals(401, run(f, "/api/unified/stats", null).status);
    }
}
