package com.anjia.unidbgserver.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * unidbg配置类
 *
 * @author AnJia
 * @since 2021-07-26 19:13
 */
@ConfigurationProperties(prefix = "application.unidbg")
public class UnidbgProperties {
    /**
     * 是否使用 DynarmicFactory
     */
    boolean dynarmic;
    /**
     * 是否打印调用信息
     */
    boolean verbose;

    /**
     * 是否使用异步多线程
     */
    boolean async = false;

    /**
     * 启动时是否预热加载 IPA 与原生签名引擎
     */
    boolean preload = true;

    /**
     * IPA 文件的绝对路径
     */
    String ipaPath;

    /**
     * 引擎最大请求数上限（0 表示不限制）；达到上限后引擎报告 needsRestart=true，便于容器优雅轮换
     */
    private long maxRequests = 0;

    /**
     * 单次原生调用的等待上限（毫秒，默认 60000；0 表示不限制）。
     * 原生代码异常 abort 后模拟器线程会永久停住，不设上限会阻塞调用线程；可通过 UNIDBG_OP_TIMEOUT_MS 覆盖。
     */
    private long opTimeoutMs = 60_000L;

    public UnidbgProperties copy() {
        UnidbgProperties copy = new UnidbgProperties();
        copy.setDynarmic(this.dynarmic);
        copy.setVerbose(this.verbose);
        copy.setAsync(this.async);
        copy.setPreload(this.preload);
        copy.setIpaPath(this.ipaPath);
        copy.setMaxRequests(this.maxRequests);
        copy.setOpTimeoutMs(this.opTimeoutMs);
        return copy;
    }

    // Getters and Setters
    public boolean isDynarmic() {
        return dynarmic;
    }

    public void setDynarmic(boolean dynarmic) {
        this.dynarmic = dynarmic;
    }

    public boolean isVerbose() {
        return verbose;
    }

    public void setVerbose(boolean verbose) {
        this.verbose = verbose;
    }

    public boolean isAsync() {
        return async;
    }

    public void setAsync(boolean async) {
        this.async = async;
    }

    public boolean isPreload() {
        return preload;
    }

    public void setPreload(boolean preload) {
        this.preload = preload;
    }

    public String getIpaPath() {
        return ipaPath;
    }

    public void setIpaPath(String ipaPath) {
        this.ipaPath = ipaPath;
    }

    public long getMaxRequests() {
        return maxRequests;
    }

    public void setMaxRequests(long maxRequests) {
        this.maxRequests = maxRequests;
    }

    public long getOpTimeoutMs() {
        return opTimeoutMs;
    }

    public void setOpTimeoutMs(long opTimeoutMs) {
        this.opTimeoutMs = opTimeoutMs;
    }
}
