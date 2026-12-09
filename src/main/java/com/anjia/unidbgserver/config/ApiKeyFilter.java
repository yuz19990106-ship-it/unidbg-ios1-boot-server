package com.anjia.unidbgserver.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * 可选的 API Key 鉴权。仅当配置了 {@code application.security.api-key}（环境变量 UNIDBG_API_KEY）
 * 时启用；未配置则完全放行，保持本地开发与现有部署行为不变。
 *
 * 启用后，/api/** 需携带请求头 {@code X-API-Key}；/api/** 下以 /health 或 /ready 结尾的探活路径放行。
 */
@Component
public class ApiKeyFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger(ApiKeyFilter.class);
    public static final String HEADER = "X-API-Key";

    private final byte[] expected;

    public ApiKeyFilter(@Value("${application.security.api-key:}") String apiKey) {
        String k = apiKey == null ? "" : apiKey.trim();
        this.expected = k.isEmpty() ? null : k.getBytes(StandardCharsets.UTF_8);
        log.info("[API-KEY-FILTER] initialized enabled={}", this.expected != null);
    }

    public boolean isEnabled() {
        return expected != null;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (expected == null) {
            return true;
        }
        String path = request.getRequestURI();
        return !path.startsWith("/api/") || path.endsWith("/health") || path.endsWith("/ready");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String provided = request.getHeader(HEADER);
        // 常量时间比较，避免通过响应时间逐字节猜测 key
        if (provided != null
                && MessageDigest.isEqual(expected, provided.getBytes(StandardCharsets.UTF_8))) {
            log.debug("[API-KEY-FILTER] authorized method={} uri={}", request.getMethod(), request.getRequestURI());
            chain.doFilter(request, response);
            return;
        }
        log.warn("[API-KEY-FILTER] rejected unauthorized request method={} uri={} remote={} hasHeader={}",
            request.getMethod(), request.getRequestURI(), request.getRemoteAddr(), provided != null);
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"error\":\"unauthorized\",\"message\":\"missing or invalid " + HEADER + "\"}");
    }
}
