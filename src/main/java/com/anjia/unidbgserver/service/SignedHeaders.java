package com.anjia.unidbgserver.service;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 签名头集合，附带产生它的模式。作为普通 Map 序列化（JSON 体不变），
 * 控制器可据 {@link #getMode()} 写出 {@code X-Sign-Mode} 响应头。
 */
public class SignedHeaders extends LinkedHashMap<String, String> {
    private static final long serialVersionUID = 1L;

    public enum Mode {
        /** 原生 MSManagerML，device-bound 头完整 */
        NATIVE,
        /** 原生 MSManagerML，但 x-argus / x-ladon 是 8 字节 stub（离线无设备身份） */
        NATIVE_DEGRADED,
        /** Java 重写算法，x-argus / x-medusa 并非真实算法产物，服务端大概率不认 */
        JAVA_FALLBACK
    }

    public static final String HEADER_NAME = "X-Sign-Mode";

    private final transient Mode mode;

    public SignedHeaders(Map<String, String> source, Mode mode) {
        super(source);
        this.mode = mode;
    }

    public Mode getMode() {
        return mode;
    }
}
