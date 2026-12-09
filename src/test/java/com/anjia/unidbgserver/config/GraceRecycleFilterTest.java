package com.anjia.unidbgserver.config;

import com.anjia.unidbgserver.service.GraceIpaEngine;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** 纯单元测试，无需 IPA / 设备。 */
class GraceRecycleFilterTest {

    private static class Result {
        final int status;
        final boolean reached;
        final String contentType;
        final String body;

        Result(int status, boolean reached, String contentType, String body) {
            this.status = status;
            this.reached = reached;
            this.contentType = contentType;
            this.body = body;
        }
    }

    private static Result run(GraceRecycleFilter filter, String uri) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", uri);
        req.setRequestURI(uri);
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(req, res, chain);
        return new Result(res.getStatus(), chain.getRequest() != null, res.getContentType(), res.getContentAsString());
    }

    @Test
    void nullEngine_passesThrough() throws Exception {
        GraceRecycleFilter filter = new GraceRecycleFilter(null);
        Result r = run(filter, "/api/gorgon/sign");
        assertTrue(r.reached);
        assertEquals(200, r.status);
    }

    @Test
    void needsRestartFalse_passesThrough() throws Exception {
        GraceIpaEngine engine = mock(GraceIpaEngine.class);
        when(engine.needsRestart()).thenReturn(false);

        GraceRecycleFilter filter = new GraceRecycleFilter(engine);
        Result r = run(filter, "/api/gorgon/sign");
        assertTrue(r.reached);
        assertEquals(200, r.status);
    }

    @Test
    void needsRestartTrue_returns503OnBusinessApi() throws Exception {
        GraceIpaEngine engine = mock(GraceIpaEngine.class);
        when(engine.needsRestart()).thenReturn(true);

        GraceRecycleFilter filter = new GraceRecycleFilter(engine);
        Result r = run(filter, "/api/gorgon/sign");
        assertFalse(r.reached);
        assertEquals(503, r.status);
        assertEquals("application/json;charset=UTF-8", r.contentType);
        assertEquals(
                "{\"error\":\"service_recycling\",\"message\":\"engine reached maxRequests and is pending restart\"}",
                r.body);
    }

    @Test
    void needsRestartTrue_allowsHealthReadyStatsAndNonApiPaths() throws Exception {
        GraceIpaEngine engine = mock(GraceIpaEngine.class);
        when(engine.needsRestart()).thenReturn(true);

        GraceRecycleFilter filter = new GraceRecycleFilter(engine);
        assertTrue(run(filter, "/api/unified/health").reached);
        assertTrue(run(filter, "/api/unified/ready").reached);
        assertTrue(run(filter, "/api/unified/stats").reached);
        assertTrue(run(filter, "/actuator/info").reached);
    }
}
