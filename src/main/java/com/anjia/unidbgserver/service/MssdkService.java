package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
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
     * 驱动原生 MetaSec 后台线程上报路径（Grace+0x134d5fbc HTTP POST 捕获钩子），
     * 返回指定 mode（2=/sdi/get_token 或 3=/ri/report）的完整可发送 Protobuf 信封。
     */
    public Map<String, Object> captureNative(int mode, String deviceId, String installId, String scene) {
        String endpoint = mode == MODE_GET_TOKEN ? "/sdi/get_token" : "/ri/report";
        long t0 = System.currentTimeMillis();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("endpoint", endpoint);
        result.put("mode", mode);
        result.put("expected_f4_length", expectedF4Length(mode));
        if (mode != MODE_GET_TOKEN && mode != MODE_REPORT) {
            result.put("status", "invalid_mode");
            result.put("envelope_status", "invalid_mode");
            result.put("sendable", Boolean.FALSE);
            result.put("gap", "MSSDK mode must be 2 (/sdi/get_token) or 3 (/ri/report)");
            return result;
        }
        boolean ipaAvailable = graceIpaEngine != null && graceIpaEngine.isIpaAvailable();
        result.put("native", ipaAvailable);
        if (!ipaAvailable) {
            result.put("status", "ipa_unavailable");
            result.put("envelope_status", "ipa_unavailable");
            result.put("sendable", Boolean.FALSE);
            result.put("headers", Collections.emptyMap());
            result.put("gap", GAP_MISSING_F4);
            return result;
        }
        try {
            String effectiveScene = (scene != null && !scene.trim().isEmpty()) ? scene.trim() : "did-iid-update";
            List<GraceIpaEngine.CapturedMsHttpRequest> captured =
                graceIpaEngine.triggerMsReportAndCapture(deviceId, installId, effectiveScene, "");
            GraceIpaEngine.CapturedMsHttpRequest matched = pickLatestMatching(captured, endpoint, deviceId);
            buildCapturedResult(result, mode, endpoint, matched);
            log.info("[UNIDBG-TRACE][mssdk capture {}] mode={} status={} envelopeStatus={} bodyLen={} f4Len={} durationMs={}",
                endpoint, mode, result.get("status"), result.get("envelope_status"),
                result.get("body_length"), result.get("f4_length"), System.currentTimeMillis() - t0);
        } catch (Exception e) {
            result.put("status", "error");
            result.put("message", e.getMessage());
            result.put("envelope_status", "error");
            result.put("sendable", Boolean.FALSE);
            result.put("headers", Collections.emptyMap());
            log.warn("[UNIDBG-TRACE][mssdk capture {}] failed: {}", endpoint, e.getMessage());
        }
        return result;
    }

    /**
     * 单次驱动原生 MetaSec 上报路径并同时返回 /sdi/get_token (mode=2) 与 /ri/report (mode=3) 捕获结果。
     */
    public Map<String, Object> captureAll(String deviceId, String installId, String scene) {
        return captureAll(deviceId, installId, scene, null, false, null);
    }

    /**
     * 支持可选本机回灌（relayUrl）、空白容器（freshSeed）、.iphonems 导出目录与设备 vendorId 的原生捕获入口。
     */
    public Map<String, Object> captureAll(
        String deviceId, String installId, String scene,
        String relayUrl, boolean freshSeed, String exportIphonemsDir
    ) {
        return captureAll(deviceId, installId, scene, relayUrl, freshSeed, exportIphonemsDir, null);
    }

    public Map<String, Object> captureAll(
        String deviceId, String installId, String scene,
        String relayUrl, boolean freshSeed, String exportIphonemsDir, String vendorId
    ) {
        long t0 = System.currentTimeMillis();
        Map<String, Object> out = new LinkedHashMap<>();
        boolean ipaAvailable = graceIpaEngine != null && graceIpaEngine.isIpaAvailable();
        out.put("native", ipaAvailable);
        if (!ipaAvailable) {
            out.put("status", "ipa_unavailable");
            out.put("get_token", captureNative(MODE_GET_TOKEN, deviceId, installId, scene));
            out.put("report", captureNative(MODE_REPORT, deviceId, installId, scene));
            return out;
        }
        try {
            String effectiveScene = (scene != null && !scene.trim().isEmpty()) ? scene.trim() : "did-iid-update";
            boolean useExtended = (relayUrl != null && !relayUrl.trim().isEmpty())
                || freshSeed
                || (exportIphonemsDir != null && !exportIphonemsDir.trim().isEmpty())
                || (vendorId != null && !vendorId.trim().isEmpty());
            List<GraceIpaEngine.CapturedMsHttpRequest> captured;
            GraceIpaEngine.MsCaptureOutcome outcome = null;
            if (useExtended) {
                outcome = graceIpaEngine.triggerMsReportAndCaptureWithOptions(
                    deviceId, installId, effectiveScene, "", relayUrl, freshSeed, exportIphonemsDir, vendorId);
                captured = outcome != null ? outcome.requests : Collections.emptyList();
            } else {
                captured = graceIpaEngine.triggerMsReportAndCapture(deviceId, installId, effectiveScene, "");
            }
            Map<String, Object> tokenRes = new LinkedHashMap<>();
            tokenRes.put("endpoint", "/sdi/get_token");
            tokenRes.put("mode", MODE_GET_TOKEN);
            tokenRes.put("expected_f4_length", expectedF4Length(MODE_GET_TOKEN));
            tokenRes.put("native", Boolean.TRUE);
            GraceIpaEngine.CapturedMsHttpRequest tokenReq = pickLatestMatching(captured, "/sdi/get_token", deviceId);
            buildCapturedResult(tokenRes, MODE_GET_TOKEN, "/sdi/get_token", tokenReq);
            if (tokenReq != null && tokenReq.relayStatus > 0) {
                tokenRes.put("relay_status", tokenReq.relayStatus);
                tokenRes.put("relay_resp_length", tokenReq.relayRespLen);
            }

            Map<String, Object> reportRes = new LinkedHashMap<>();
            reportRes.put("endpoint", "/ri/report");
            reportRes.put("mode", MODE_REPORT);
            reportRes.put("expected_f4_length", expectedF4Length(MODE_REPORT));
            reportRes.put("native", Boolean.TRUE);
            GraceIpaEngine.CapturedMsHttpRequest reportReq = pickLatestMatching(captured, "/ri/report", deviceId);
            buildCapturedResult(reportRes, MODE_REPORT, "/ri/report", reportReq);
            if (reportReq != null && reportReq.relayStatus > 0) {
                reportRes.put("relay_status", reportReq.relayStatus);
                reportRes.put("relay_resp_length", reportReq.relayRespLen);
            }

            boolean anySendable = Boolean.TRUE.equals(tokenRes.get("sendable"))
                || Boolean.TRUE.equals(reportRes.get("sendable"));
            out.put("status", anySendable ? "ok" : "capture_empty");
            out.put("captured_count", captured != null ? captured.size() : 0);
            out.put("get_token", tokenRes);
            out.put("report", reportRes);
            if (outcome != null) {
                out.put("iphonems_files", outcome.iphonemsFiles);
                if (outcome.exportedIphonemsDir != null) {
                    out.put("exported_iphonems_dir", outcome.exportedIphonemsDir);
                }
                if (outcome.postMedusaChars >= 0) {
                    out.put("post_medusa_chars", outcome.postMedusaChars);
                }
            }
            out.put("duration_ms", System.currentTimeMillis() - t0);
        } catch (Exception e) {
            out.put("status", "error");
            out.put("message", e.getMessage());
            out.put("duration_ms", System.currentTimeMillis() - t0);
        }
        return out;
    }

    private static GraceIpaEngine.CapturedMsHttpRequest pickLatestMatching(
        List<GraceIpaEngine.CapturedMsHttpRequest> list, String endpointPath, String deviceId
    ) {
        if (list == null || list.isEmpty()) {
            return null;
        }
        String targetDid = (deviceId != null) ? deviceId.trim() : "";
        if (!targetDid.isEmpty()) {
            for (int i = list.size() - 1; i >= 0; i--) {
                GraceIpaEngine.CapturedMsHttpRequest item = list.get(i);
                if (matchesEndpoint(item, endpointPath)
                    && targetDid.equals(extractQueryParam(item.url, "device_id"))) {
                    return item;
                }
            }
        }
        for (int i = list.size() - 1; i >= 0; i--) {
            GraceIpaEngine.CapturedMsHttpRequest item = list.get(i);
            if (!matchesEndpoint(item, endpointPath)) {
                continue;
            }
            if (!targetDid.isEmpty()) {
                String urlDid = extractQueryParam(item.url, "device_id");
                if (urlDid != null && !urlDid.isEmpty() && !urlDid.equals(targetDid)) {
                    continue;
                }
            }
            return item;
        }
        return null;
    }

    private static boolean matchesEndpoint(GraceIpaEngine.CapturedMsHttpRequest item, String endpointPath) {
        return item != null && item.url != null && item.url.contains(endpointPath)
            && item.body != null && item.body.length > 0;
    }

    private static String extractQueryParam(String url, String key) {
        if (url == null || key == null || key.isEmpty()) {
            return null;
        }
        int qIdx = url.indexOf('?');
        if (qIdx < 0 || qIdx + 1 >= url.length()) {
            return null;
        }
        String query = url.substring(qIdx + 1);
        String prefix = key + "=";
        int start = 0;
        while (start <= query.length()) {
            int amp = query.indexOf('&', start);
            String pair = (amp < 0) ? query.substring(start) : query.substring(start, amp);
            if (pair.startsWith(prefix)) {
                return pair.substring(prefix.length());
            }
            if (amp < 0) {
                break;
            }
            start = amp + 1;
        }
        return null;
    }

    private static void buildCapturedResult(
        Map<String, Object> result, int mode, String endpoint, GraceIpaEngine.CapturedMsHttpRequest req
    ) {
        if (req == null || req.body == null || req.body.length == 0) {
            result.put("status", "capture_empty");
            result.put("envelope_status", "capture_empty");
            result.put("sendable", Boolean.FALSE);
            result.put("headers", Collections.emptyMap());
            result.put("gap", "Native MetaSec background capture did not emit a POST for " + endpoint);
            return;
        }
        SecurityRequestWireBuilder.MssdkRequestEnvelope env;
        try {
            env = SecurityRequestWireBuilder.parseMssdkRequestEnvelope(req.body);
        } catch (Exception e) {
            result.put("status", "invalid_captured_envelope");
            result.put("envelope_status", "invalid_captured_envelope");
            result.put("sendable", Boolean.FALSE);
            result.put("url", req.url);
            result.put("body_length", req.body.length);
            result.put("gap", "Captured body is not a valid MSSDK envelope: " + e.getMessage());
            return;
        }
        int f4Len = env.getCipherBody() != null ? env.getCipherBody().length : 0;
        long ts = env.getClientTsMs() != null ? env.getClientTsMs() : req.capturedAtMs;
        result.put("x_khan_magic", env.getMagicVersion());
        result.put("f4_length", f4Len);
        result.put("body_length", req.body.length);
        result.put("timestamp_millis", ts);
        result.put("method", "POST");
        result.put("url", req.url);
        result.put("query", parseQuery(req.url));
        if (env.getMagicVersion() != SecurityRequestWireBuilder.MSSDK_MAGIC || f4Len <= 48) {
            result.put("status", "incomplete_truncated_f4");
            result.put("envelope_status", "incomplete_truncated_f4");
            result.put("sendable", Boolean.FALSE);
            result.put("headers", Collections.emptyMap());
            result.put("gap", GAP_MISSING_F4);
            return;
        }
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("content-type", "application/octet-stream");
        headers.put("user-agent", "ByteDance-MSSDK");
        headers.put("accept", "*/*");
        headers.put("accept-encoding", "gzip, deflate");
        headers.put("sdk-version", "2");
        headers.put("sdk_aid", "3019");
        headers.put("passport-sdk-version", "5.19.0");
        headers.put("passport-sdk-settings", "device_transfer_s_0,device_transfer_ab_0");
        headers.put("x-vc-bdturing-sdk-version", "4.0.2");
        headers.put("x-tt-request-tag", "t=1;n=1;s=-1");
        headers.put("tt-request-time", String.valueOf(ts));
        headers.put("x-ss-stub", md5Upper(req.body));

        result.put("status", "ok");
        result.put("envelope_status", "native_captured_complete");
        result.put("sendable", Boolean.TRUE);
        result.put("headers", headers);
        result.put("body_base64", Base64.getEncoder().encodeToString(req.body));
    }

    private static String md5Upper(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("MD5").digest(data);
            StringBuilder sb = new StringBuilder(32);
            for (byte b : digest) {
                sb.append(String.format("%02X", b & 0xff));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 unavailable", e);
        }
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
            // Java 8 没有 URLDecoder.decode(String, Charset)，只能用 String 重载（抛 UnsupportedEncodingException）
            String key = decodeUtf8(kv[0]);
            String value = kv.length > 1 ? decodeUtf8(kv[1]) : "";
            query.put(key, value);
        }
        return query;
    }

    private static String decodeUtf8(String s) {
        try {
            return URLDecoder.decode(s, "UTF-8");
        } catch (java.io.UnsupportedEncodingException e) {
            return s;
        }
    }
}
