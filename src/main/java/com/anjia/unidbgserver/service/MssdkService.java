package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * mssdk（metasec）安全通道的 HTTP 服务封装。
 *
 * 暴露 16.0.0 IPA 原生 {@code -[MSManagerML getReportRaw:customInfo:mode:]}：
 *   - mode=2 → /sdi/get_token（取安全 token）
 *   - mode=3 → /ri/report（设备风险上报）
 *
 * 关键结论（HAR #66/#69 + docs/MSSDK_PROTOBUF_ANALYSIS.md + docs/SECURITY_SDK_ANALYSIS.md:150）：
 * 原生方法直调只返回 {@code X-Khan} 请求头字典，并不直接返回完整 f4 内层密文。
 * X-Khan 的 base64 解码本身是一个完整外层信封（f1=0x40400844/f2=2/[f3=2]/f4/f5 zigzag），
 * 但其 f4 仅 48B，是缺失风险传感器采集密文的截断结果（HAR 真实 f4：mode2=1072B、mode3=5584B）。
 * 直接把该 48B 组装发送会被服务端拒绝，因此本服务不把 X-Khan/48B 伪造成完整请求：
 * report/get-token 返回显式 {@code envelope_status=incomplete_truncated_f4}、{@code sendable=false}
 * 及缺口说明；只有调用方通过 assemble 传入传感器链路产出的真实 f4 字节时，才复用
 * {@link SecurityRequestWireBuilder} 组装完整请求体。
 */
@Service
public class MssdkService {
    private static final Logger log = LoggerFactory.getLogger(MssdkService.class);

    public static final int MODE_GET_TOKEN = 2;
    public static final int MODE_REPORT = 3;

    /** HAR #66 /sdi/get_token 真实 f4 长度（body 1092B）。 */
    public static final int EXPECTED_F4_LENGTH_MODE2 = 1072;
    /** HAR #69 /ri/report 真实 f4 长度（body 5602B）。 */
    public static final int EXPECTED_F4_LENGTH_MODE3 = 5584;

    public static final String GAP_MISSING_F4 =
        "getReportRaw:customInfo:mode: returns only the X-Khan header; its base64 payload is a complete "
        + "outer envelope wrapping a truncated 48B f4. The real f4 (1072B mode2 / 5584B mode3 in HAR) requires "
        + "the App risk-sensor collection chain to run before encryption, which Unidbg direct call does not drive. "
        + "Sending the truncated envelope is rejected by the server; no f4 bytes are fabricated here.";

    public static final String NEXT_REVERSE_POINT =
        "Drive -[MSManagerML report:toHost:] / -[MSManagerML reportForScene:] (and the MSSenManager "
        + "risk_sensor/autoReport -> ri module chain) under Unidbg, capture the produced f4, then pass it as "
        + "nativeInnerPayloadBase64 to POST /api/mssdk/assemble.";

    @Autowired(required = false)
    private GraceIpaEngine graceIpaEngine;

    public Map<String, Object> getToken(String reportRaw, String customInfo) {
        return callNative(MODE_GET_TOKEN, "/sdi/get_token", reportRaw, customInfo);
    }

    public Map<String, Object> report(String reportRaw, String customInfo) {
        return callNative(MODE_REPORT, "/ri/report", reportRaw, customInfo);
    }

    /**
     * Assemble a complete mode2/mode3 request from caller-supplied REAL native f4 bytes
     * (e.g. captured from the risk-sensor chain). This never derives f4 from X-Khan.
     */
    public Map<String, Object> assemble(int mode, String nativeInnerPayloadBase64,
                                        Long timestampMillis, Map<String, String> queryOverrides) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("endpoint", mode == MODE_GET_TOKEN ? "/sdi/get_token" : "/ri/report");
        result.put("mode", mode);
        result.put("expected_f4_length", expectedF4Length(mode));
        if (mode != MODE_GET_TOKEN && mode != MODE_REPORT) {
            result.put("status", "invalid_mode");
            result.put("envelope_status", "invalid_mode");
            result.put("sendable", Boolean.FALSE);
            result.put("gap", "MSSDK mode must be 2 (/sdi/get_token) or 3 (/ri/report)");
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            return result;
        }
        if (nativeInnerPayloadBase64 == null || nativeInnerPayloadBase64.trim().isEmpty()) {
            result.put("status", "incomplete_missing_f4");
            result.put("envelope_status", "incomplete_missing_f4");
            result.put("sendable", Boolean.FALSE);
            result.put("gap", GAP_MISSING_F4);
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            return result;
        }
        byte[] payload;
        try {
            payload = Base64.getDecoder().decode(nativeInnerPayloadBase64.trim());
        } catch (IllegalArgumentException e) {
            result.put("status", "invalid_f4_base64");
            result.put("envelope_status", "invalid_f4_base64");
            result.put("sendable", Boolean.FALSE);
            result.put("message", e.getMessage());
            result.put("gap", GAP_MISSING_F4);
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            return result;
        }
        if (payload.length == 0) {
            result.put("status", "incomplete_missing_f4");
            result.put("envelope_status", "incomplete_missing_f4");
            result.put("sendable", Boolean.FALSE);
            result.put("gap", GAP_MISSING_F4);
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            return result;
        }
        long ts = timestampMillis != null ? timestampMillis : System.currentTimeMillis();
        SecurityRequestWireBuilder.Request request =
            SecurityRequestWireBuilder.mssdk(mode, payload, ts, queryOverrides, null);
        result.put("status", "ok");
        result.put("envelope_status", "assembled_from_supplied_f4");
        result.put("sendable", Boolean.TRUE);
        result.put("method", request.getMethod());
        result.put("url", request.getUrl());
        result.put("query", parseQuery(request.getUrl()));
        result.put("headers", request.getHeaders());
        result.put("body_base64", Base64.getEncoder().encodeToString(request.getBody()));
        result.put("body_length", request.getBody().length);
        result.put("f4_length", payload.length);
        result.put("timestamp_millis", ts);
        return result;
    }

    static int expectedF4Length(int mode) {
        return mode == MODE_GET_TOKEN ? EXPECTED_F4_LENGTH_MODE2 : EXPECTED_F4_LENGTH_MODE3;
    }

    /**
     * Analyse whether an X-Khan value carries a usable complete f4. Never promotes the
     * truncated 48B f4 to a complete/sendable request.
     */
    static void analyzeXKhan(Map<String, Object> result, int mode, String xKhan) {
        result.put("expected_f4_length", expectedF4Length(mode));
        if (xKhan == null || xKhan.isEmpty()) {
            result.put("envelope_status", "no_x_khan");
            result.put("sendable", Boolean.FALSE);
            result.put("gap", GAP_MISSING_F4);
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            return;
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(xKhan);
        } catch (IllegalArgumentException e) {
            result.put("envelope_status", "invalid_base64");
            result.put("sendable", Boolean.FALSE);
            result.put("gap", GAP_MISSING_F4);
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            return;
        }
        result.put("x_khan_decoded_length", decoded.length);
        SecurityRequestWireBuilder.MssdkRequestEnvelope envelope;
        try {
            envelope = SecurityRequestWireBuilder.parseMssdkRequestEnvelope(decoded);
        } catch (Exception e) {
            result.put("envelope_status", "not_a_request_envelope");
            result.put("sendable", Boolean.FALSE);
            result.put("gap", GAP_MISSING_F4 + " Parse error: " + e.getMessage());
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            return;
        }
        int f4Length = envelope.getCipherBody() != null ? envelope.getCipherBody().length : 0;
        result.put("f4_length", f4Length);
        result.put("x_khan_magic", envelope.getMagicVersion());
        if (envelope.getMagicVersion() != SecurityRequestWireBuilder.MSSDK_MAGIC) {
            result.put("envelope_status", "not_a_request_envelope");
            result.put("sendable", Boolean.FALSE);
        } else if (f4Length == expectedF4Length(mode)) {
            result.put("envelope_status", "complete_har_length");
            result.put("sendable", Boolean.TRUE);
            return;
        } else {
            result.put("envelope_status", "incomplete_truncated_f4");
            result.put("sendable", Boolean.FALSE);
        }
        result.put("gap", GAP_MISSING_F4);
        result.put("next_reverse_point", NEXT_REVERSE_POINT);
    }

    private Map<String, Object> callNative(int mode, String endpoint, String reportRaw, String customInfo) {
        long t0 = System.currentTimeMillis();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("endpoint", endpoint);
        result.put("mode", mode);

        boolean ipaAvailable = graceIpaEngine != null && graceIpaEngine.isIpaAvailable();
        result.put("native", ipaAvailable);
        if (!ipaAvailable) {
            result.put("status", "ipa_unavailable");
            result.put("x-khan", null);
            result.put("headers", Collections.emptyMap());
            result.put("envelope_status", "ipa_unavailable");
            result.put("sendable", Boolean.FALSE);
            result.put("expected_f4_length", expectedF4Length(mode));
            result.put("gap", GAP_MISSING_F4);
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            log.warn("[UNIDBG-TRACE][mssdk {}] ipa unavailable", endpoint);
            return result;
        }

        try {
            Map<String, String> headers = graceIpaEngine.getReportRaw(reportRaw, customInfo, mode);
            String xKhan = headers != null ? headers.get("x-khan") : null;
            result.put("status", headers != null ? "ok" : "native_empty");
            result.put("x-khan", xKhan);
            result.put("headers", headers != null ? headers : Collections.emptyMap());
            analyzeXKhan(result, mode, xKhan);
            log.info("[UNIDBG-TRACE][mssdk {}] mode={} reportRawChars={} customInfoChars={} xKhanLen={} envelopeStatus={} durationMs={}",
                endpoint, mode,
                reportRaw != null ? reportRaw.length() : 0,
                customInfo != null ? customInfo.length() : 0,
                xKhan != null ? xKhan.length() : -1,
                result.get("envelope_status"),
                System.currentTimeMillis() - t0);
        } catch (Exception e) {
            result.put("status", "error");
            result.put("message", e.getMessage());
            result.put("x-khan", null);
            result.put("headers", Collections.emptyMap());
            result.put("envelope_status", "error");
            result.put("sendable", Boolean.FALSE);
            result.put("expected_f4_length", expectedF4Length(mode));
            result.put("gap", GAP_MISSING_F4);
            result.put("next_reverse_point", NEXT_REVERSE_POINT);
            log.warn("[UNIDBG-TRACE][mssdk {}] native call failed: {}", endpoint, e.getMessage());
        }
        return result;
    }

    private static Map<String, String> parseQuery(String url) {
        Map<String, String> query = new LinkedHashMap<>();
        int q = url.indexOf('?');
        if (q < 0 || q == url.length() - 1) return query;
        for (String pair : url.substring(q + 1).split("&")) {
            String[] kv = pair.split("=", 2);
            String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
            String value = kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "";
            query.put(key, value);
        }
        return query;
    }
}
