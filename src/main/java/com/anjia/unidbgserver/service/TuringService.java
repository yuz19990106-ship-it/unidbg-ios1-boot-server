package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import lombok.SneakyThrows;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Generates fresh x-argus tokens via 16.0.0 IPA native FlowMSManager / MSManagerML runtime.
 */
public class TuringService {
    private static final Logger log = LoggerFactory.getLogger(TuringService.class);
    private static final AtomicInteger INSTANCE_SEQ = new AtomicInteger(0);

    private final UnidbgProperties props;
    private final GraceIpaEngine graceIpaEngine;
    private final boolean ownsEngine;
    private final int instanceId;

    @SneakyThrows
    public TuringService(UnidbgProperties props) {
        this(props, null, true);
    }

    @SneakyThrows
    public TuringService(UnidbgProperties props, GraceIpaEngine sharedEngine, boolean ownsEngine) {
        if (props == null) {
            throw new IllegalArgumentException("props must not be null");
        }
        this.props = props.copy();
        this.instanceId = INSTANCE_SEQ.incrementAndGet();
        if (sharedEngine != null) {
            this.graceIpaEngine = sharedEngine;
            this.ownsEngine = ownsEngine;
        } else {
            UnidbgProperties engineProps = this.props.copy();
            engineProps.setPreload(false);
            this.graceIpaEngine = new GraceIpaEngine(engineProps);
            this.ownsEngine = true;
        }
        log.info("[UNIDBG-TRACE][Turing#{}][INIT] sharedEngineId={} ownsEngine={} ipaAvailable={}",
            instanceId, this.graceIpaEngine.getEngineId(), this.ownsEngine, this.graceIpaEngine.isIpaAvailable());
    }

    /**
     * Generates x-argus for the given URL and request body via 16.0.0 IPA MSManagerML.
     */
    public String getArgus(String url, byte[] body) {
        if (url == null || url.isEmpty()) {
            return null;
        }
        long t0 = System.currentTimeMillis();
        final byte[] safeBody = body != null ? body : new byte[0];

        if (graceIpaEngine != null && graceIpaEngine.isIpaAvailable()) {
            try {
                Map<String, String> headers = graceIpaEngine.generateNativeSecurityHeaders(url, safeBody);
                if (headers != null) {
                    String argus = headers.get("x-argus");
                    if (argus != null && !argus.isEmpty()) {
                        boolean degraded = GraceIpaEngine.isDegradedSignature(headers);
                        if (degraded) {
                            log.warn("[UNIDBG-TRACE][Turing#{}][ARGUS][DEGRADED] x-argus is a stub (len={}, expect>={}); MSManagerML offline init has no device identity",
                                instanceId, argus.length(), GraceIpaEngine.EXPECTED_ARGUS_MIN_LEN);
                        }
                        log.info("[UNIDBG-TRACE][Turing#{}][ARGUS] mode={} bodyBytes={} argusLen={} elapsedMs={}",
                            instanceId, degraded ? "NATIVE_16_MSMANAGERML_DEGRADED" : "NATIVE_16_MSMANAGERML",
                            safeBody.length, argus.length(), System.currentTimeMillis() - t0);
                        return argus;
                    }
                }
            } catch (Exception e) {
                log.warn("[UNIDBG-TRACE][Turing#{}][NATIVE-WARN] Native x-argus generation failed: {}", instanceId, e.getMessage());
            }
        }

        String fallbackArgus = RealGorgonAlgorithm.generateReal(url, safeBody).get("x-argus");
        log.info("[UNIDBG-TRACE][Turing#{}][ARGUS] mode=JAVA_FALLBACK bodyBytes={} argusLen={} elapsedMs={}",
            instanceId, safeBody.length, fallbackArgus != null ? fallbackArgus.length() : 0, System.currentTimeMillis() - t0);
        return fallbackArgus;
    }

    public void destroy() throws IOException {
        if (ownsEngine && graceIpaEngine != null) {
            graceIpaEngine.close();
        }
    }
}
