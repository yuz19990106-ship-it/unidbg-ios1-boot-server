package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Gorgon / MetaSec 签名服务（优先连接 16.0.0 IPA 原生 FlowMSManager / MSManagerML）。
 *
 * 实现策略（优先级顺序）：
 * 1. 通过 GraceIpaEngine 调用 16.0.0 IPA 原生 -[MSManagerML getFeatureHash:Body:] 生成真实签名头
 *    (x-gorgon, x-khronos, x-argus, x-ladon, x-medusa, x-helios) 并补齐 x-ss-stub (MD5)
 * 2. 仅当缺少本地 IPA 或输入不满足前置条件时降级至 Java 实现
 */
public class GorgonService {
    private static final Logger log = LoggerFactory.getLogger(GorgonService.class);

    private final UnidbgProperties props;
    private final GraceIpaEngine graceIpaEngine;
    private final boolean ownsEngine;

    public GorgonService(UnidbgProperties props) {
        this(props, null, true);
    }

    public GorgonService(UnidbgProperties props, GraceIpaEngine sharedEngine, boolean ownsEngine) {
        this.props = props;
        if (sharedEngine != null) {
            this.graceIpaEngine = sharedEngine;
            this.ownsEngine = ownsEngine;
        } else {
            UnidbgProperties engineProps = props.copy();
            engineProps.setPreload(false);
            this.graceIpaEngine = new GraceIpaEngine(engineProps);
            this.ownsEngine = true;
        }
        log.info("[UNIDBG-TRACE][Gorgon][INIT] sharedEngineId={} ownsEngine={} ipaAvailable={}",
            this.graceIpaEngine.getEngineId(), this.ownsEngine, this.graceIpaEngine.isIpaAvailable());
    }

    public Map<String, String> getGorgon(String url, byte[] body) {
        return getGorgon(url, body, null);
    }

    public Map<String, String> getGorgon(String url, byte[] body, String cookie) {
        long t0 = System.currentTimeMillis();
        byte[] b = body != null ? body : new byte[0];

        if (graceIpaEngine != null && graceIpaEngine.isIpaAvailable()) {
            try {
                Map<String, String> nativeHeaders = graceIpaEngine.generateNativeSecurityHeaders(url, b);
                if (nativeHeaders != null && nativeHeaders.containsKey("x-gorgon")) {
                    Map<String, String> merged = new LinkedHashMap<>(nativeHeaders);
                    if (!merged.containsKey("x-ss-stub")) {
                        byte[] stubSource = b.length > 0
                            ? b
                            : ((url != null ? url : "") + merged.getOrDefault("x-khronos", "")).getBytes(StandardCharsets.UTF_8);
                        merged.put("x-ss-stub", md5UpperHex(stubSource));
                    }
                    String gorgonVal = merged.get("x-gorgon");
                    boolean degraded = GraceIpaEngine.isDegradedSignature(merged);
                    log.info("[UNIDBG-TRACE][Gorgon][SIGN] mode={} degraded={} url={} bodyBytes={} keys={} x-gorgon={} elapsedMs={}",
                        degraded ? "NATIVE_16_MSMANAGERML_DEGRADED" : "NATIVE_16_MSMANAGERML",
                        degraded, abbreviateUrl(url), b.length, merged.keySet(),
                        gorgonVal != null && gorgonVal.length() > 16 ? gorgonVal.substring(0, 16) + "..." : gorgonVal,
                        System.currentTimeMillis() - t0);
                    return merged;
                }
                if (nativeHeaders != null && !nativeHeaders.isEmpty()) {
                    log.info("[UNIDBG-TRACE][Gorgon][NATIVE-PARTIAL] MSManagerML returned {} (URL without aid= uses Neptune-only policy), supplementing full Gorgon family",
                        nativeHeaders.keySet());
                }
            } catch (Exception e) {
                log.warn("[UNIDBG-TRACE][Gorgon][NATIVE-WARN] Native MSManagerML failed, fallback Java: {}", e.getMessage());
            }
        }

        Map<String, String> fallback = RealGorgonAlgorithm.generateReal(url, b, cookie);
        log.info("[UNIDBG-TRACE][Gorgon][SIGN] mode=JAVA_FALLBACK reason={} url={} bodyBytes={} elapsedMs={}",
            (graceIpaEngine == null || !graceIpaEngine.isIpaAvailable()) ? "ipa_unavailable" : "native_empty",
            abbreviateUrl(url), b.length, System.currentTimeMillis() - t0);
        return fallback;
    }

    private static String md5UpperHex(byte[] data) {
        try {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            byte[] digest = md5.digest(data);
            StringBuilder sb = new StringBuilder(32);
            for (byte x : digest) {
                sb.append(String.format("%02X", x & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("MD5 unavailable", e);
        }
    }

    private static String abbreviateUrl(String url) {
        if (url == null) {
            return "<null>";
        }
        return url.length() > 72 ? url.substring(0, 72) + "..." : url;
    }

    public void destroy() throws IOException {
        if (ownsEngine && graceIpaEngine != null) {
            graceIpaEngine.close();
        }
    }
}
