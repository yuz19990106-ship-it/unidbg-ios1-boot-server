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

    public UnidbgProperties copy() {
        UnidbgProperties copy = new UnidbgProperties();
        copy.setDynarmic(this.dynarmic);
        copy.setVerbose(this.verbose);
        copy.setAsync(this.async);
        copy.setPreload(this.preload);
        copy.setIpaPath(this.ipaPath);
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
}
