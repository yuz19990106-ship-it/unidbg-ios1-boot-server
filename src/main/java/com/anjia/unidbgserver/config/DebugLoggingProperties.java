package com.anjia.unidbgserver.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 调试日志总开关配置。
 *
 * <ul>
 *   <li>dev（本地调试）环境默认开启（{@code application-dev.yml}: {@code enabled: ${UNIDBG_DEBUG_LOG:true}}）</li>
 *   <li>非 dev 环境默认关闭（{@code application.yml}: {@code enabled: ${UNIDBG_DEBUG_LOG:false}}）</li>
 *   <li>可通过环境变量 {@code UNIDBG_DEBUG_LOG=false} 或启动参数 {@code --application.logging.enabled=false} 一键关闭</li>
 * </ul>
 */
@ConfigurationProperties(prefix = "application.logging")
public class DebugLoggingProperties {

    /**
     * 调试日志总开关（dev 调试默认 true，生产默认 false）
     */
    private volatile boolean enabled = false;

    /**
     * 是否开启 HTTP 请求/响应链路日志（受 enabled 总开关控制）
     */
    private volatile boolean http = true;

    /**
     * HTTP 日志中是否打印脱敏后的 Query 参数
     */
    private volatile boolean includeQuery = true;

    /**
     * 慢请求告警阈值（毫秒）
     */
    private volatile long slowThresholdMs = 1000L;

    /**
     * 日志中预览文本的最大字符数
     */
    private volatile int maxPayloadPreview = 256;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isHttp() {
        return http;
    }

    public void setHttp(boolean http) {
        this.http = http;
    }

    public boolean isIncludeQuery() {
        return includeQuery;
    }

    public void setIncludeQuery(boolean includeQuery) {
        this.includeQuery = includeQuery;
    }

    public long getSlowThresholdMs() {
        return slowThresholdMs;
    }

    public void setSlowThresholdMs(long slowThresholdMs) {
        this.slowThresholdMs = slowThresholdMs > 0 ? slowThresholdMs : 1000L;
    }

    public int getMaxPayloadPreview() {
        return maxPayloadPreview;
    }

    public void setMaxPayloadPreview(int maxPayloadPreview) {
        this.maxPayloadPreview = maxPayloadPreview > 0 ? maxPayloadPreview : 256;
    }

    public boolean isHttpLoggingActive() {
        return enabled && http;
    }
}
