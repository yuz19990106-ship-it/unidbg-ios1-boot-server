package com.anjia.unidbgserver.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Locale;
import java.util.UUID;

/**
 * 全局 HTTP 请求/响应调试日志过滤器：
 * <ul>
 *   <li>为每个请求绑定短 {@code reqId} 到 SLF4J MDC（并回写 {@code X-Request-Id} 响应头），方便串联整条调用链日志</li>
 *   <li>受 {@link DebugLoggingProperties#isHttpLoggingActive()} 开关控制，调试默认开启，生产可一键关闭</li>
 *   <li>对敏感 Query 参数（cookie/token/secret/key/authorization 等）自动脱敏，避免泄漏凭据</li>
 * </ul>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class HttpRequestLoggingFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger(HttpRequestLoggingFilter.class);

    public static final String MDC_REQUEST_ID = "reqId";
    public static final String HEADER_REQUEST_ID = "X-Request-Id";

    private final DebugLoggingProperties loggingProperties;

    @Autowired
    public HttpRequestLoggingFilter(@Autowired(required = false) DebugLoggingProperties loggingProperties) {
        this.loggingProperties = loggingProperties != null ? loggingProperties : new DebugLoggingProperties();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String reqId = resolveRequestId(request);
        MDC.put(MDC_REQUEST_ID, reqId);
        response.setHeader(HEADER_REQUEST_ID, reqId);

        boolean active = loggingProperties.isHttpLoggingActive();
        long start = System.currentTimeMillis();
        String method = request.getMethod();
        String uri = request.getRequestURI();
        boolean healthProbe = isHealthProbe(uri);

        if (active) {
            String querySummary = loggingProperties.isIncludeQuery()
                ? maskQueryString(request.getQueryString(), loggingProperties.getMaxPayloadPreview())
                : "<hidden>";
            if (healthProbe) {
                log.debug("[HTTP-IN][reqId={}] {} {} remote={}", reqId, method, uri, request.getRemoteAddr());
            } else {
                log.info("[HTTP-IN][reqId={}] {} {} query={} remote={} contentType={} contentLen={}",
                    reqId, method, uri, querySummary, request.getRemoteAddr(),
                    request.getContentType(), request.getContentLengthLong());
            }
        }

        Throwable failure = null;
        try {
            chain.doFilter(request, response);
        } catch (Throwable t) {
            failure = t;
            throw t;
        } finally {
            long elapsedMs = System.currentTimeMillis() - start;
            if (active) {
                int status = response.getStatus();
                if (failure != null) {
                    log.error("[HTTP-OUT][reqId={}] {} {} status={} elapsedMs={} err={}",
                        reqId, method, uri, status, elapsedMs, failure.getMessage());
                } else if (status >= 500 || elapsedMs >= loggingProperties.getSlowThresholdMs()) {
                    log.warn("[HTTP-OUT][reqId={}] {} {} status={} elapsedMs={} slow={}",
                        reqId, method, uri, status, elapsedMs, elapsedMs >= loggingProperties.getSlowThresholdMs());
                } else if (healthProbe) {
                    log.debug("[HTTP-OUT][reqId={}] {} {} status={} elapsedMs={}",
                        reqId, method, uri, status, elapsedMs);
                } else {
                    log.info("[HTTP-OUT][reqId={}] {} {} status={} elapsedMs={}",
                        reqId, method, uri, status, elapsedMs);
                }
            }
            MDC.remove(MDC_REQUEST_ID);
        }
    }

    private static String resolveRequestId(HttpServletRequest request) {
        String incoming = request.getHeader(HEADER_REQUEST_ID);
        if (incoming != null) {
            String trimmed = incoming.trim();
            if (!trimmed.isEmpty() && trimmed.length() <= 64 && trimmed.matches("[A-Za-z0-9._-]+")) {
                return trimmed;
            }
        }
        return UUID.randomUUID().toString().substring(0, 8);
    }

    private static boolean isHealthProbe(String uri) {
        if (uri == null) {
            return false;
        }
        return uri.endsWith("/health") || uri.endsWith("/ready") || uri.equals("/nginx-health");
    }

    static String maskQueryString(String rawQuery, int maxLen) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }
        String[] pairs = rawQuery.split("&");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < pairs.length; i++) {
            if (i > 0) {
                sb.append('&');
            }
            String pair = pairs[i];
            int eq = pair.indexOf('=');
            if (eq < 0) {
                sb.append(pair);
            } else {
                String k = pair.substring(0, eq);
                String v = pair.substring(eq + 1);
                if (isSensitiveKey(k)) {
                    sb.append(k).append("=***");
                } else {
                    sb.append(k).append('=').append(v);
                }
            }
            if (sb.length() > maxLen) {
                return sb.substring(0, maxLen) + "...(truncated)";
            }
        }
        return sb.toString();
    }

    private static boolean isSensitiveKey(String key) {
        String lower = key.toLowerCase(Locale.ROOT);
        return lower.contains("cookie")
            || lower.contains("token")
            || lower.contains("secret")
            || lower.contains("key")
            || lower.contains("auth")
            || lower.contains("pass");
    }
}
