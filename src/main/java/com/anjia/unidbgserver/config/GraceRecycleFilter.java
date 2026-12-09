package com.anjia.unidbgserver.config;

import com.anjia.unidbgserver.service.GraceIpaEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * 当 GraceIpaEngine 达到 maxRequests 并进入待重启状态时，拦截普通 /api/** 业务请求返回 503，
 * 使上游 Nginx (proxy_next_upstream http_503) 将流量平滑切至健康副本，同时放行探活与诊断端点。
 */
@Component
public class GraceRecycleFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger(GraceRecycleFilter.class);

    private static final String RECYCLING_BODY =
            "{\"error\":\"service_recycling\",\"message\":\"engine reached maxRequests and is pending restart\"}";

    private final GraceIpaEngine graceIpaEngine;

    @Autowired
    public GraceRecycleFilter(@Autowired(required = false) GraceIpaEngine graceIpaEngine) {
        this.graceIpaEngine = graceIpaEngine;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (graceIpaEngine == null || !graceIpaEngine.needsRestart()) {
            return true;
        }
        String path = request.getRequestURI();
        if (path == null || !path.startsWith("/api/")) {
            return true;
        }
        return path.endsWith("/health") || path.endsWith("/ready") || path.endsWith("/stats");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        log.warn("[RECYCLE-FILTER] rejecting {} {} with 503 (engine pending restart)",
            request.getMethod(), request.getRequestURI());
        response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(RECYCLING_BODY);
    }
}
