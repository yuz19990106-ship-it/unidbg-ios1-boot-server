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

    /**
     * 16.0.0 IPA（16000047）里真实签名函数的偏移：{@code -[MSManagerML getFeatureHash:Body:]} 的 IMP。
     *
     * 取值方式：真机（iPhone13,2 / iOS 16.1.1 / 豆包 16.0.0）运行期
     * {@code ObjC.classes.MSManagerML['- getFeatureHash:Body:'].implementation - Module.base}，
     * 与 research/豆包-16.0.0.ipa 的 Grace 二进制（575252432B，cryptid=0）一一对应。
     *
     * 说明：该函数由 GraceIpaEngine 通过 unidbg 的 ObjC 运行时调用（x-gorgon/x-khronos/x-argus/
     * x-ladon/x-medusa/x-helios 均由它产出），此处保留偏移用于版本漂移自检与排障定位。
     */
    public static final long GORGON_FUNC_OFFSET_16_0_0 = 0x133d1540L;
    public static final long GORGON_FUNC_OFFSET_16_3_0 = 0x14a36540L;
    public static final long GORGON_FUNC_OFFSET = GORGON_FUNC_OFFSET_16_0_0;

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
        GraceBinaryProfile prof = this.graceIpaEngine.getBinaryProfile();
        long offset = prof != null ? prof.msGetFeatureHashOffset : GORGON_FUNC_OFFSET;
        log.info("[UNIDBG-TRACE][Gorgon][INIT] sharedEngineId={} ownsEngine={} ipaAvailable={} nativeSigner=-[MSManagerML getFeatureHash:Body:]@Grace+0x{}",
            this.graceIpaEngine.getEngineId(), this.ownsEngine, this.graceIpaEngine.isIpaAvailable(),
            Long.toHexString(offset));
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
                        // 对齐 16.0.0 HAR：x-ss-stub 为请求体原始字节的 MD5（空体为 MD5("") = D41D8CD98F00B204E9800998ECF8427E）
                        merged.put("x-ss-stub", md5UpperHex(b));
                    }
                    String gorgonVal = merged.get("x-gorgon");
                    // 自检：16.0.0 原生 x-gorgon 必为 52 位十六进制、且以版本前缀 8404 开头。
                    // 若不是，说明 IPA/版本漂移或调到了错误的函数（GORGON_FUNC_OFFSET 需重定位）。
                    if (gorgonVal == null || !gorgonVal.startsWith("8404") || gorgonVal.length() != 52) {
                        GraceBinaryProfile p = graceIpaEngine.getBinaryProfile();
                        long expectedOff = p != null ? p.msGetFeatureHashOffset : GORGON_FUNC_OFFSET;
                        log.warn("[UNIDBG-TRACE][Gorgon][OFFSET-CHECK] unexpected x-gorgon (len={}, val={}); expected 52 hex starting '8404' from -[MSManagerML getFeatureHash:Body:]@Grace+0x{} — check IPA/version drift",
                            gorgonVal == null ? -1 : gorgonVal.length(),
                            gorgonVal == null ? "<null>" : (gorgonVal.length() > 16 ? gorgonVal.substring(0, 16) + "..." : gorgonVal),
                            Long.toHexString(expectedOff));
                    }
                    boolean degraded = GraceIpaEngine.isDegradedSignature(merged);
                    log.debug("[UNIDBG-TRACE][Gorgon][SIGN] mode={} degraded={} url={} bodyBytes={} keys={} x-gorgon={} elapsedMs={}",
                        degraded ? "NATIVE_16_MSMANAGERML_DEGRADED" : "NATIVE_16_MSMANAGERML",
                        degraded, abbreviateUrl(url), b.length, merged.keySet(),
                        gorgonVal != null && gorgonVal.length() > 16 ? gorgonVal.substring(0, 16) + "..." : gorgonVal,
                        System.currentTimeMillis() - t0);
                    return new SignedHeaders(merged,
                        degraded ? SignedHeaders.Mode.NATIVE_DEGRADED : SignedHeaders.Mode.NATIVE);
                }
                if (nativeHeaders != null && !nativeHeaders.isEmpty()) {
                    log.debug("[UNIDBG-TRACE][Gorgon][NATIVE-PARTIAL] MSManagerML returned {} (URL without aid= uses Neptune-only policy), supplementing full Gorgon family",
                        nativeHeaders.keySet());
                }
            } catch (Exception e) {
                log.warn("[UNIDBG-TRACE][Gorgon][NATIVE-WARN] Native MSManagerML failed, fallback Java: {}", e.getMessage());
            }
        }

        Map<String, String> fallback = new SignedHeaders(
            RealGorgonAlgorithm.generateReal(url, b, cookie), SignedHeaders.Mode.JAVA_FALLBACK);
        log.debug("[UNIDBG-TRACE][Gorgon][SIGN] mode=JAVA_FALLBACK reason={} url={} bodyBytes={} elapsedMs={}",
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
