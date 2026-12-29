package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.DoubaoV16RequestSupport;
import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService;
import com.anjia.unidbgserver.service.OutboundHttpClientService;
import com.anjia.unidbgserver.service.UnifiedCryptoService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * 统一加密 API 控制器（暴露一站式请求生成与 unidbg 16.0.0 运行时诊断状态）
 */
@RestController
@RequestMapping("/api/unified")
public class UnifiedCryptoController {

    private static final Logger log = LoggerFactory.getLogger(UnifiedCryptoController.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final String DEFAULT_SHARE_URL =
        "https://api0-normal-hl.doubao.com/im/message/share/save"
        + "?aid=482431&app_name=nova_ai&version_name=16.0.0&version_code=16.0.0"
        + "&update_version_code=16000047&device_platform=iphone&channel=App%20Store&region=CN&language=zh";
    private static final String DEFAULT_SHARE_BASE_URL =
        "https://api-normal.doubao.com/im/message/share/save";
    private static final String DEFAULT_MAIN_CONV_BASE_URL =
        "https://api-normal.doubao.com/im/conversation/main";
    private static final String DEFAULT_CHAT_COMPLETION_BASE_URL =
        "https://api-normal.doubao.com/chat/completion";
    private static final String DEFAULT_SEND_CODE_BASE_URL =
        "https://api-normal.doubao.com/passport/mobile/send_code/v1/";
    private static final String DEFAULT_SEND_VOICE_CODE_BASE_URL =
        "https://api-normal.doubao.com/passport/mobile/send_voice_code/";
    private static final String DEFAULT_SMS_LOGIN_BASE_URL =
        "https://api-normal.doubao.com/passport/mobile/sms_login/";
    private static final String DEFAULT_BOT_ID = "7234781073513644036";

    @Autowired
    private UnifiedCryptoService unifiedCryptoService;

    @Autowired(required = false)
    private OutboundHttpClientService outboundHttpClientService;

    @Autowired(required = false)
    private EnhancedDeviceFingerprintService fingerprintService;

    @Autowired(required = false)
    private EnhancedDeviceController enhancedDeviceController;

    @PostMapping("/request")
    public ResponseEntity<Map<String, Object>> generateCompleteRequest(@RequestBody Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();

        try {
            Object rawUrl = request != null ? request.get("url") : null;
            if (rawUrl != null && !(rawUrl instanceof String)) {
                result.put("success", false);
                result.put("error", "字段 'url' 必须是字符串");
                return ResponseEntity.badRequest().body(result);
            }
            String url = (String) rawUrl;
            if (url == null || url.trim().isEmpty()) {
                result.put("success", false);
                result.put("error", "URL 不能为空");
                return ResponseEntity.badRequest().body(result);
            }

            Object rawBody = request.get("body");
            if (rawBody != null && !(rawBody instanceof String)) {
                result.put("success", false);
                result.put("error", "字段 'body' 必须是字符串");
                return ResponseEntity.badRequest().body(result);
            }
            String body = (String) rawBody;

            Object rawLocationData = request.get("locationData");
            if (rawLocationData != null && !(rawLocationData instanceof Map)) {
                result.put("success", false);
                result.put("error", "字段 'locationData' 必须是对象");
                return ResponseEntity.badRequest().body(result);
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> locationData = (Map<String, Object>) rawLocationData;

            Object rawMethod = request.get("method");
            if (rawMethod != null && !(rawMethod instanceof String)) {
                result.put("success", false);
                result.put("error", "字段 'method' 必须是字符串");
                return ResponseEntity.badRequest().body(result);
            }
            String method = (rawMethod == null || ((String) rawMethod).trim().isEmpty())
                ? "POST"
                : ((String) rawMethod).trim().toUpperCase();

            Object rawExtraHeaders = request.get("headers");
            if (rawExtraHeaders != null && !(rawExtraHeaders instanceof Map)) {
                result.put("success", false);
                result.put("error", "字段 'headers' 必须是对象");
                return ResponseEntity.badRequest().body(result);
            }

            boolean send = !Boolean.FALSE.equals(request.get("send"));

            boolean includeAwsV4 = !Boolean.FALSE.equals(request.get("includeAwsV4"));
            String cookie = extractCookie(request.get("cookie"), rawExtraHeaders);
            String proxy = extractOptionalString(request.get("proxy"), "proxy", result);
            if (Boolean.FALSE.equals(result.get("success"))) {
                return ResponseEntity.badRequest().body(result);
            }

            log.info("[HTTP-TRACE][POST /api/unified/request] method={} url={} bodyLen={} send={} hasCookie={} includeAwsV4={} proxy={}",
                method, url, body != null ? body.length() : 0, send,
                cookie != null && !cookie.isEmpty(), includeAwsV4,
                OutboundHttpClientService.maskProxySpec(proxy));

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest = (!includeAwsV4 || (cookie != null && !cookie.isEmpty()))
                ? unifiedCryptoService.generateCompleteRequest(url, body, locationData, cookie, includeAwsV4)
                : unifiedCryptoService.generateCompleteRequest(url, body, locationData);

            if (rawExtraHeaders instanceof Map || (cookie != null && !cookie.isEmpty())) {
                Map<String, String> mergedHeaders = new LinkedHashMap<>(doubaoRequest.getHeaders());
                if (cookie != null && !cookie.isEmpty()) {
                    putHeaderCaseInsensitive(mergedHeaders, "Cookie", cookie);
                    putHeaderCaseInsensitive(mergedHeaders, "x-ss-cookie", cookie);
                }
                if (rawExtraHeaders instanceof Map) {
                    for (Map.Entry<?, ?> entry : ((Map<?, ?>) rawExtraHeaders).entrySet()) {
                        if (entry.getKey() != null && entry.getValue() != null) {
                            putHeaderCaseInsensitive(mergedHeaders,
                                String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
                        }
                    }
                }
                doubaoRequest.setHeaders(mergedHeaders);
            }

            if (send) {
                OutboundHttpClientService client = outboundHttpClientService != null
                    ? outboundHttpClientService
                    : new OutboundHttpClientService();
                byte[] bodyBytes = doubaoRequest.getBody() != null
                    ? doubaoRequest.getBody().getBytes(StandardCharsets.UTF_8)
                    : new byte[0];
                OutboundHttpClientService.OutboundResponse upstream =
                    (proxy != null && !proxy.trim().isEmpty())
                        ? client.send(method, url, doubaoRequest.getHeaders(), bodyBytes, proxy)
                        : client.send(method, url, doubaoRequest.getHeaders(), bodyBytes);
                result.put("upstream", upstream.toMap());
                String maskedProxy = OutboundHttpClientService.maskProxySpec(proxy);
                if (maskedProxy != null) {
                    result.put("proxy", maskedProxy);
                }
            }

            long duration = System.currentTimeMillis() - startTime;

            result.put("success", true);
            result.put("sent", send);
            result.put("request", doubaoRequest.toMap());
            result.put("curlCommand", doubaoRequest.toCurlCommand());
            result.put("duration_ms", duration);

            log.info("[HTTP-TRACE][POST /api/unified/request] status=OK sent={} durationMs={}", send, duration);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("[HTTP-TRACE][POST /api/unified/request] status=ERROR err={}", e.getMessage(), e);
        }

        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    /**
     * 构造并发送会话分享链接接口（对应 POST /im/message/share/save）。
     */
    @PostMapping("/share")
    public ResponseEntity<Map<String, Object>> createShareLink(@RequestBody Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();

        try {
            Object rawConvId = request != null ? (request.containsKey("conv_id") ? request.get("conv_id") : request.get("convId")) : null;
            if (rawConvId != null && !(rawConvId instanceof String)) {
                result.put("success", false);
                result.put("error", "字段 'conv_id' 必须是字符串");
                return ResponseEntity.badRequest().body(result);
            }
            String convId = (String) rawConvId;
            if (convId == null || convId.trim().isEmpty()) {
                result.put("success", false);
                result.put("error", "conv_id 不能为空");
                return ResponseEntity.badRequest().body(result);
            }

            Object rawMsgList = request.containsKey("message_id_list")
                ? request.get("message_id_list")
                : request.get("messageIdList");
            List<String> messageIdList = new ArrayList<>();
            if (rawMsgList != null) {
                if (!(rawMsgList instanceof List)) {
                    result.put("success", false);
                    result.put("error", "字段 'message_id_list' 必须是数组");
                    return ResponseEntity.badRequest().body(result);
                }
                for (Object item : (List<?>) rawMsgList) {
                    if (item != null) {
                        messageIdList.add(String.valueOf(item));
                    }
                }
            }

            boolean shareTotal = Boolean.TRUE.equals(
                request.containsKey("share_total_conversation")
                    ? request.get("share_total_conversation")
                    : request.get("shareTotalConversation"));
            if (!shareTotal && messageIdList.isEmpty()) {
                result.put("success", false);
                result.put("error", "当 share_total_conversation 为 false 时，message_id_list 不能为空");
                return ResponseEntity.badRequest().body(result);
            }

            Object rawEnableTitle = request.containsKey("enable_generate_title")
                ? request.get("enable_generate_title")
                : request.get("enableGenerateTitle");
            boolean enableGenerateTitle = !Boolean.FALSE.equals(rawEnableTitle);

            Object rawAllowSeo = request.containsKey("is_allow_seo")
                ? request.get("is_allow_seo")
                : request.get("isAllowSeo");
            boolean isAllowSeo = Boolean.TRUE.equals(rawAllowSeo);

            Object rawUrl = request.get("url");
            if (rawUrl != null && !(rawUrl instanceof String)) {
                result.put("success", false);
                result.put("error", "字段 'url' 必须是字符串");
                return ResponseEntity.badRequest().body(result);
            }
            String targetUrl = (rawUrl == null || ((String) rawUrl).trim().isEmpty())
                ? buildDefaultShareUrl()
                : ((String) rawUrl).trim();

            Object rawExtraHeaders = request.get("headers");
            if (rawExtraHeaders != null && !(rawExtraHeaders instanceof Map)) {
                result.put("success", false);
                result.put("error", "字段 'headers' 必须是对象");
                return ResponseEntity.badRequest().body(result);
            }

            boolean send = !Boolean.FALSE.equals(request.get("send"));
            boolean includeAwsV4 = !Boolean.FALSE.equals(request.get("includeAwsV4"));
            String cookie = extractCookie(request.get("cookie"), rawExtraHeaders);
            if ((cookie == null || cookie.isEmpty()) && (rawUrl == null || ((String) rawUrl).trim().isEmpty())) {
                cookie = buildDefaultGuestCookie();
            }
            String proxy = extractOptionalString(request.get("proxy"), "proxy", result);
            if (Boolean.FALSE.equals(result.get("success"))) {
                return ResponseEntity.badRequest().body(result);
            }

            Map<String, Object> sharePayload = new LinkedHashMap<>();
            sharePayload.put("message_id_list", messageIdList);
            sharePayload.put("enable_generate_title", enableGenerateTitle);
            sharePayload.put("is_allow_seo", isAllowSeo);
            sharePayload.put("share_total_conversation", shareTotal);
            sharePayload.put("conv_id", convId.trim());
            String bodyJson = OBJECT_MAPPER.writeValueAsString(sharePayload);

            log.info("[HTTP-TRACE][POST /api/unified/share] convId={} msgCount={} shareTotal={} send={} hasCookie={} includeAwsV4={} proxy={}",
                convId, messageIdList.size(), shareTotal, send,
                cookie != null && !cookie.isEmpty(), includeAwsV4,
                OutboundHttpClientService.maskProxySpec(proxy));

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest = (!includeAwsV4 || (cookie != null && !cookie.isEmpty()))
                ? unifiedCryptoService.generateCompleteRequest(targetUrl, bodyJson, null, cookie, includeAwsV4)
                : unifiedCryptoService.generateCompleteRequest(targetUrl, bodyJson, null);

            if (rawExtraHeaders instanceof Map || (cookie != null && !cookie.isEmpty()) || hasDefaultLoginToken()) {
                Map<String, String> mergedHeaders = new LinkedHashMap<>(doubaoRequest.getHeaders());
                if (cookie != null && !cookie.isEmpty()) {
                    putHeaderCaseInsensitive(mergedHeaders, "Cookie", cookie);
                    putHeaderCaseInsensitive(mergedHeaders, "x-ss-cookie", cookie);
                }
                attachDefaultLoginToken(mergedHeaders);
                if (rawExtraHeaders instanceof Map) {
                    for (Map.Entry<?, ?> entry : ((Map<?, ?>) rawExtraHeaders).entrySet()) {
                        if (entry.getKey() != null && entry.getValue() != null) {
                            putHeaderCaseInsensitive(mergedHeaders,
                                String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
                        }
                    }
                }
                doubaoRequest.setHeaders(mergedHeaders);
            }

            if (send) {
                OutboundHttpClientService client = outboundHttpClientService != null
                    ? outboundHttpClientService
                    : new OutboundHttpClientService();
                OutboundHttpClientService.OutboundResponse upstream =
                    (proxy != null && !proxy.trim().isEmpty())
                        ? client.send("POST", targetUrl, doubaoRequest.getHeaders(), bodyJson.getBytes(StandardCharsets.UTF_8), proxy)
                        : client.send("POST", targetUrl, doubaoRequest.getHeaders(), bodyJson.getBytes(StandardCharsets.UTF_8));
                result.put("upstream", upstream.toMap());
                String maskedProxy = OutboundHttpClientService.maskProxySpec(proxy);
                if (maskedProxy != null) {
                    result.put("proxy", maskedProxy);
                }
                try {
                    JsonNode root = OBJECT_MAPPER.readTree(upstream.getBodyText());
                    JsonNode data = root.path("data");
                    if (data.isObject()) {
                        if (data.hasNonNull("share_url")) result.put("share_url", data.get("share_url").asText());
                        if (data.hasNonNull("qr_code_url")) result.put("qr_code_url", data.get("qr_code_url").asText());
                        if (data.hasNonNull("share_id")) result.put("share_id", data.get("share_id").asText());
                    }
                } catch (Exception ignored) {
                }
            }

            long duration = System.currentTimeMillis() - startTime;
            result.put("success", true);
            result.put("sent", send);
            result.put("request", doubaoRequest.toMap());
            result.put("curlCommand", doubaoRequest.toCurlCommand());
            result.put("duration_ms", duration);

            log.info("[HTTP-TRACE][POST /api/unified/share] status=OK sent={} durationMs={}", send, duration);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("[HTTP-TRACE][POST /api/unified/share] status=ERROR err={}", e.getMessage(), e);
        }

        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    @PostMapping("/gorgon")
    public ResponseEntity<Map<String, Object>> generateGorgonOnly(@RequestBody Map<String, String> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();

        try {
            String url = request != null ? request.get("url") : null;
            if (url == null || url.trim().isEmpty()) {
                result.put("success", false);
                result.put("error", "URL 不能为空");
                return ResponseEntity.badRequest().body(result);
            }
            String body = request.get("body");
            if (body == null) {
                body = "";
            }

            log.info("[HTTP-TRACE][POST /api/unified/gorgon] url={} bodyLen={}", url, body.length());

            long startTime = System.currentTimeMillis();
            Map<String, String> gorgonHeaders = unifiedCryptoService.generateGorgonOnly(url, body);
            long duration = System.currentTimeMillis() - startTime;

            result.put("success", true);
            result.put("headers", gorgonHeaders);
            result.put("duration_ms", duration);

            log.info("[HTTP-TRACE][POST /api/unified/gorgon] status=OK keys={} durationMs={}",
                gorgonHeaders.keySet(), duration);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("[HTTP-TRACE][POST /api/unified/gorgon] status=ERROR err={}", e.getMessage(), e);
        }

        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    @PostMapping("/location")
    public ResponseEntity<Map<String, Object>> encryptLocation(@RequestBody Map<String, Object> locationData) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();

        try {
            log.info("[HTTP-TRACE][POST /api/unified/location] keys={}",
                locationData != null ? locationData.keySet() : "null");

            long startTime = System.currentTimeMillis();
            String encrypted = unifiedCryptoService.encryptLocation(locationData);
            long duration = System.currentTimeMillis() - startTime;

            result.put("success", true);
            result.put("locinfo", encrypted);
            result.put("duration_ms", duration);

            log.info("[HTTP-TRACE][POST /api/unified/location] status=OK outLen={} durationMs={}",
                encrypted != null ? encrypted.length() : 0, duration);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("[HTTP-TRACE][POST /api/unified/location] status=ERROR err={}", e.getMessage(), e);
        }

        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("service", "UnifiedCryptoService");
        result.put("status", "running");
        result.put("features", new String[]{
            "16.0.0 IPA 原生 BDTGAES256GCM 加解密",
            "16.0.0 IPA 原生 MSManagerML 签名族 (x-gorgon/x-argus/x-ladon/x-medusa/x-helios/x-khronos)",
            "16.0.0 IPA 原生 BDLEncryptUtil 位置编码",
            "Apple libcompression LZFSE/BVX2/tc 解压",
            "TTTopSignature AWS V4 签名"
        });
        result.put("unidbgEngine", unifiedCryptoService.getEngineDiagnostics());
        result.put("timestamp", System.currentTimeMillis());
        return result;
    }

    @GetMapping("/ready")
    public ResponseEntity<Map<String, Object>> ready() {
        boolean ready = unifiedCryptoService.isEngineReady();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", ready ? "ready" : "not_ready");
        result.put("unidbgEngine", unifiedCryptoService.getEngineDiagnostics());
        result.put("timestamp", System.currentTimeMillis());
        return ready
            ? ResponseEntity.ok(result)
            : ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(result);
    }

    @GetMapping("/stats")
    public Map<String, Object> stats() {
        Map<String, Object> result = new LinkedHashMap<>();

        Map<String, String> algorithms = new LinkedHashMap<>();
        algorithms.put("ttEncrypt", "Grace 16.0.0 +[BDTGAES256GCM encryptData:key:error:] (0xbd01)");
        algorithms.put("locinfo", "Grace 16.0.0 +[BDLEncryptUtil base64StringWithDictionary:] (XOR 0x9d + Base64)");
        algorithms.put("x-gorgon", "Grace 16.0.0 -[MSManagerML getFeatureHash:Body:]");
        algorithms.put("x-khronos", "Grace 16.0.0 -[MSManagerML getFeatureHash:Body:]");
        algorithms.put("x-ladon", "Grace 16.0.0 -[MSManagerML getFeatureHash:Body:]");
        algorithms.put("x-argus", "Grace 16.0.0 -[MSManagerML getFeatureHash:Body:]");
        algorithms.put("x-medusa", "Grace 16.0.0 -[MSManagerML getFeatureHash:Body:]");
        algorithms.put("x-helios", "Grace 16.0.0 -[MSManagerML getFeatureHash:Body:]");
        algorithms.put("x-ss-stub", "MD5 Uppercase Hex");
        algorithms.put("TTTopSignature", "AWS Signature V4 / Grace 16.0.0 TTTopSignature");

        result.put("algorithms", algorithms);
        result.put("unidbgEngine", unifiedCryptoService.getEngineDiagnostics());
        result.put("totalFields", algorithms.size());
        return result;
    }

    @GetMapping("/example")
    public Map<String, Object> example() {
        Map<String, Object> result = new HashMap<>();

        try {
            Map<String, Object> exampleRequest = new HashMap<>();
            exampleRequest.put("url", "https://api-normal.doubao.com/chat/completion?aid=482431&device_platform=iphone&version_name=16.0.0");
            exampleRequest.put("body", "{\"message\":\"你好，豆包！\"}");

            Map<String, Object> locationData = new HashMap<>();
            Map<String, Object> status = new HashMap<>();
            status.put("restricted_mode", 2);
            status.put("permission", 30);
            status.put("is_bluetooth_open", true);
            status.put("system_region", "CN");
            locationData.put("status", status);
            locationData.put("timestamp", System.currentTimeMillis() / 1000);

            exampleRequest.put("locationData", locationData);

            result.put("endpoint", "POST /api/unified/request");
            result.put("example_request", exampleRequest);
            result.put("description", "生成完整的豆包请求，包含所有 16.0.0 原生加密字段和签名");

            String exampleJson = new com.fasterxml.jackson.databind.ObjectMapper()
                .writerWithDefaultPrettyPrinter()
                .writeValueAsString(exampleRequest);

            String curlExample = "curl -X POST http://localhost:9999/api/unified/request \\\n" +
                "  -H \"Content-Type: application/json\" \\\n" +
                "  -d '" + exampleJson.replace("\n", "\n      ") + "'";

            result.put("curl_example", curlExample);
        } catch (Exception e) {
            result.put("error", e.getMessage());
        }

        return result;
    }

    private static void putHeaderCaseInsensitive(Map<String, String> target, String key, String value) {
        String existingKey = null;
        for (String k : target.keySet()) {
            if (k != null && k.equalsIgnoreCase(key)) {
                existingKey = k;
                break;
            }
        }
        if (existingKey != null && !existingKey.equals(key)) {
            target.remove(existingKey);
        }
        target.put(key, value);
    }

    private static String extractCookie(Object rawCookie, Object rawExtraHeaders) {
        if (rawCookie instanceof String && !((String) rawCookie).trim().isEmpty()) {
            return ((String) rawCookie).trim();
        }
        if (rawExtraHeaders instanceof Map) {
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) rawExtraHeaders).entrySet()) {
                if (entry.getKey() != null && "cookie".equalsIgnoreCase(String.valueOf(entry.getKey()))
                        && entry.getValue() != null) {
                    String val = String.valueOf(entry.getValue()).trim();
                    if (!val.isEmpty()) {
                        return val;
                    }
                }
            }
        }
        return null;
    }

    private String buildDefaultShareUrl() {
        if (fingerprintService == null) {
            return DEFAULT_SHARE_URL;
        }
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = fingerprintService.generateFullFingerprint();
        if (fp == null) {
            return DEFAULT_SHARE_URL;
        }
        return DoubaoV16RequestSupport.buildBusinessUrl(DEFAULT_SHARE_BASE_URL, fp);
    }

    private String buildDefaultMainConvUrl() {
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = fingerprintService != null
            ? fingerprintService.generateFullFingerprint()
            : null;
        return DoubaoV16RequestSupport.buildBusinessUrl(DEFAULT_MAIN_CONV_BASE_URL, fp);
    }

    private String buildDefaultChatUrl() {
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = fingerprintService != null
            ? fingerprintService.generateFullFingerprint()
            : null;
        return DoubaoV16RequestSupport.buildBusinessUrl(DEFAULT_CHAT_COMPLETION_BASE_URL, fp);
    }

    /**
     * 纯 Java 发起豆包 SSE 对话（对应 POST /chat/completion），完全不依赖 HAR 文件。
     */
    @PostMapping("/chat/completion")
    public ResponseEntity<Map<String, Object>> chatCompletion(
            @RequestBody(required = false) Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            Map<String, Object> req = request != null ? request : new HashMap<>();
            String message = extractOptionalString(req.get("message"), "message", result);
            String convId = extractOptionalString(
                req.containsKey("conversation_id") ? req.get("conversation_id") : req.get("conv_id"),
                "conversation_id", result);
            String sectionId = extractOptionalString(
                req.containsKey("last_section_id") ? req.get("last_section_id") : req.get("section_id"),
                "last_section_id", result);
            String botId = extractOptionalString(req.get("bot_id"), "bot_id", result);
            String rawUrl = extractOptionalString(req.get("url"), "url", result);
            String proxy = extractOptionalString(req.get("proxy"), "proxy", result);
            Integer needDeepThink = extractOptionalInt(req.get("need_deep_think"), "need_deep_think", 0, result);
            Integer reasoningEffort = extractOptionalInt(req.get("reasoning_effort"), "reasoning_effort", 3, result);
            String modelItemKey = extractOptionalStringOrNumber(req.get("model_item_key"), "model_item_key", "0", result);
            String modeId = extractOptionalStringOrNumber(req.get("mode_id"), "mode_id", "1", result);
            Integer agentMode = extractOptionalInt(req.get("agent_mode"), "agent_mode", 2, result);
            Boolean supportChunkDelta = extractOptionalBoolean(req.get("support_chunk_delta"), "support_chunk_delta", Boolean.TRUE, result);
            Boolean clickClearContext = extractOptionalBoolean(req.get("click_clear_context"), "click_clear_context", Boolean.TRUE, result);
            if (Boolean.FALSE.equals(result.get("success"))) {
                return ResponseEntity.badRequest().body(result);
            }
            if (message == null || message.isEmpty()) {
                result.put("success", false);
                result.put("error", "字段 'message' 不能为空");
                return ResponseEntity.badRequest().body(result);
            }
            Object rawExtraHeaders = req.get("headers");
            if (rawExtraHeaders != null && !(rawExtraHeaders instanceof Map)) {
                result.put("success", false);
                result.put("error", "字段 'headers' 必须是对象");
                return ResponseEntity.badRequest().body(result);
            }

            boolean send = !Boolean.FALSE.equals(req.get("send"));
            boolean includeAwsV4 = Boolean.TRUE.equals(req.get("includeAwsV4"));
            String targetUrl = rawUrl != null ? rawUrl : buildDefaultChatUrl();
            String cookie = extractCookie(req.get("cookie"), rawExtraHeaders);
            if ((cookie == null || cookie.isEmpty()) && rawUrl == null) {
                cookie = buildDefaultGuestCookie();
            }

            long nowMs = System.currentTimeMillis();
            String bodyJson = OBJECT_MAPPER.writeValueAsString(buildChatCompletionPayload(
                message,
                convId != null ? convId : "0",
                sectionId != null ? sectionId : "",
                botId != null ? botId : DEFAULT_BOT_ID,
                nowMs,
                needDeepThink,
                reasoningEffort,
                modelItemKey,
                modeId,
                agentMode,
                Boolean.TRUE.equals(supportChunkDelta),
                Boolean.TRUE.equals(clickClearContext)
            ));

            Map<String, Object> chatOptions = new LinkedHashMap<>();
            chatOptions.put("mode_id", modeId);
            chatOptions.put("agent_mode", agentMode);
            chatOptions.put("model_item_key", modelItemKey);
            chatOptions.put("reasoning_effort", reasoningEffort);
            chatOptions.put("need_deep_think", needDeepThink);
            chatOptions.put("support_chunk_delta", Boolean.TRUE.equals(supportChunkDelta));
            chatOptions.put("click_clear_context", Boolean.TRUE.equals(clickClearContext));
            result.put("chat_options", chatOptions);

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest =
                unifiedCryptoService.generateCompleteRequest(targetUrl, bodyJson, null, cookie, includeAwsV4);

            Map<String, String> mergedHeaders = new LinkedHashMap<>(doubaoRequest.getHeaders());
            putHeaderCaseInsensitive(mergedHeaders, "Accept", "text/event-stream");
            if (cookie != null && !cookie.isEmpty()) {
                putHeaderCaseInsensitive(mergedHeaders, "Cookie", cookie);
                putHeaderCaseInsensitive(mergedHeaders, "x-ss-cookie", cookie);
            }
            attachDefaultLoginToken(mergedHeaders);
            if (rawExtraHeaders instanceof Map) {
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) rawExtraHeaders).entrySet()) {
                    if (entry.getKey() != null && entry.getValue() != null) {
                        putHeaderCaseInsensitive(mergedHeaders,
                            String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
                    }
                }
            }
            doubaoRequest.setHeaders(mergedHeaders);

            if (send) {
                OutboundHttpClientService client = outboundHttpClientService != null
                    ? outboundHttpClientService
                    : new OutboundHttpClientService();
                OutboundHttpClientService.OutboundResponse upstream =
                    (proxy != null && !proxy.trim().isEmpty())
                        ? client.send("POST", targetUrl, doubaoRequest.getHeaders(),
                            bodyJson.getBytes(StandardCharsets.UTF_8), proxy)
                        : client.send("POST", targetUrl, doubaoRequest.getHeaders(),
                            bodyJson.getBytes(StandardCharsets.UTF_8));
                result.put("upstream", upstream.toMap());
                String maskedProxy = OutboundHttpClientService.maskProxySpec(proxy);
                if (maskedProxy != null) {
                    result.put("proxy", maskedProxy);
                }
                parseChatSseResponse(upstream.getBodyText(), convId, result);
            }

            result.put("success", true);
            result.put("sent", send);
            result.put("request", doubaoRequest.toMap());
            result.put("duration_ms", System.currentTimeMillis() - startTime);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("[HTTP-TRACE][POST /api/unified/chat/completion] status=ERROR err={}", e.getMessage(), e);
        }

        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    private static Map<String, Object> buildChatCompletionPayload(
            String message, String convId, String sectionId, String botId, long nowMs,
            int needDeepThink, int reasoningEffort, String modelItemKey,
            String modeId, int agentMode, boolean supportChunkDelta, boolean clickClearContext) {
        Map<String, Object> ext = new LinkedHashMap<>();
        ext.put("record_status", "1");
        ext.put("media_player_business_scene", "");
        ext.put("agent_mode", String.valueOf(agentMode));
        ext.put("is_luna_installed", "0");
        ext.put("source", "onboarding_first_met_sug");
        ext.put("answer_with_suggest", "1");
        ext.put("is_douyin_installed", "1");
        ext.put("recommend_from", "first_met");
        ext.put("wiki", "2");
        ext.put("need_deep_think", String.valueOf(needDeepThink));
        ext.put("delay_request_interval_ms", "");
        ext.put("need_net_search", "0");
        ext.put("search_engine_type", "4");
        ext.put("is_app_background", "0");
        ext.put("commerce_credit_config_enable", "0");
        ext.put("prompt_type", "multi_one_line");
        ext.put("send_message_scene", "onboarding_first_met");
        ext.put("create_time_ms", String.valueOf(nowMs));
        ext.put("media_search_type", "1");
        ext.put("click_clear_context", String.valueOf(clickClearContext));
        ext.put("tts", "1");

        Map<String, Object> chatAbility = new LinkedHashMap<>();
        chatAbility.put("ability_param", "");
        chatAbility.put("ability_type", 0);

        Map<String, Object> clientMeta = new LinkedHashMap<>();
        clientMeta.put("bot_id", botId);
        clientMeta.put("scene_type", 0);
        clientMeta.put("last_section_id", sectionId);
        clientMeta.put("biz_type", "");
        clientMeta.put("history_message_list", new ArrayList<>());
        clientMeta.put("conversation_id", convId);
        clientMeta.put("local_permissions", new ArrayList<>());
        clientMeta.put("last_message_index", 1);

        Map<String, Object> textBlock = new LinkedHashMap<>();
        textBlock.put("text", message);
        textBlock.put("text_block_scene", 0);

        Map<String, Object> blockContent = new LinkedHashMap<>();
        blockContent.put("text_block", textBlock);

        Map<String, Object> contentBlock = new LinkedHashMap<>();
        contentBlock.put("is_finish", true);
        contentBlock.put("content", blockContent);
        contentBlock.put("meta_info", new ArrayList<>());
        contentBlock.put("block_id", UUID.randomUUID().toString().toUpperCase());
        contentBlock.put("block_type", 10000);
        contentBlock.put("append_fields", new ArrayList<>());
        contentBlock.put("parent_id", "");

        List<Map<String, Object>> contentBlocks = new ArrayList<>();
        contentBlocks.add(contentBlock);

        Map<String, Object> msgSpecExt = new LinkedHashMap<>();
        msgSpecExt.put("before_content_type", 1);

        Map<String, Object> msgObj = new LinkedHashMap<>();
        msgObj.put("message_status", 0);
        msgObj.put("content_block", contentBlocks);
        msgObj.put("local_message_id", UUID.randomUUID().toString().toUpperCase());
        msgObj.put("message_specific_ext", msgSpecExt);

        List<Map<String, Object>> messages = new ArrayList<>();
        messages.add(msgObj);

        Map<String, Object> aggParams = new LinkedHashMap<>();
        aggParams.put("agent_mode", String.valueOf(agentMode));
        aggParams.put("reasoning_effort", String.valueOf(reasoningEffort));
        aggParams.put("mode_id", modeId);
        aggParams.put("model_item_key", modelItemKey);

        Map<String, Object> convInitOption = new LinkedHashMap<>();
        convInitOption.put("need_ack_conversation", true);
        convInitOption.put("independent_sites", new ArrayList<>());

        Map<String, Object> modelConfig = new LinkedHashMap<>();
        modelConfig.put("additional_list", new ArrayList<>());
        modelConfig.put("model_extra_params", new LinkedHashMap<>());
        modelConfig.put("reasoning_effort", reasoningEffort);
        modelConfig.put("model_item_key", modelItemKey);

        Map<String, Object> sseOptions = new LinkedHashMap<>();
        sseOptions.put("support_chunk_delta", supportChunkDelta);

        Map<String, Object> option = new LinkedHashMap<>();
        option.put("support_lazy_fetch_stream", true);
        option.put("user_ug_source_info", new LinkedHashMap<>());
        option.put("history_messages", new ArrayList<>());
        option.put("aggregate_params", aggParams);
        option.put("edit_query_id", new ArrayList<>());
        option.put("conversation_init_option", convInitOption);
        option.put("is_audio", false);
        option.put("create_time_ms", nowMs);
        option.put("click_clear_context", clickClearContext);
        option.put("unique_key", "0_" + UUID.randomUUID());
        option.put("answer_with_suggest", true);
        option.put("model_config", modelConfig);
        option.put("agent_mode", agentMode);
        option.put("need_deep_think", needDeepThink);
        option.put("send_message_scene", "onboarding_first_met");
        option.put("need_create_conversation", "0".equals(convId) || convId.isEmpty());
        option.put("sse_recv_event_options", sseOptions);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("ext", ext);
        payload.put("chat_ability", chatAbility);
        payload.put("client_meta", clientMeta);
        payload.put("messages", messages);
        payload.put("user_context", new ArrayList<>());
        payload.put("option", option);
        return payload;
    }

    private static void parseChatSseResponse(String sseText, String fallbackConvId, Map<String, Object> result) {
        if (sseText == null || sseText.isEmpty()) {
            return;
        }
        String realConvId = fallbackConvId;
        List<String> messageIds = new ArrayList<>();
        StringBuilder replyText = new StringBuilder();
        StringBuilder thinkingText = new StringBuilder();
        Map<String, Object> streamError = null;
        String currentEvent = null;

        for (String line : sseText.split("\\r?\\n")) {
            if (line.trim().isEmpty()) {
                currentEvent = null;
                continue;
            }
            if (line.startsWith("event:")) {
                currentEvent = line.substring(6).trim();
            } else if (line.startsWith("data:")) {
                String dataStr = line.substring(5).trim();
                if (dataStr.isEmpty() || "{}".equals(dataStr)) {
                    continue;
                }
                try {
                    JsonNode node = OBJECT_MAPPER.readTree(dataStr);
                    if (!node.isObject()) {
                        continue;
                    }
                    if ("STREAM_ERROR".equals(currentEvent) || node.has("error_code")) {
                        Map<String, Object> err = new LinkedHashMap<>();
                        if (node.has("error_code")) err.put("error_code", node.get("error_code").asInt());
                        if (node.has("error_msg")) err.put("error_msg", node.get("error_msg").asText());
                        streamError = err;
                    }
                    JsonNode ackMeta = node.path("ack_client_meta");
                    if (ackMeta.isObject() && ackMeta.hasNonNull("conversation_id")) {
                        realConvId = ackMeta.get("conversation_id").asText();
                    }
                    JsonNode queryList = node.path("query_list");
                    if (queryList.isArray()) {
                        for (JsonNode q : queryList) {
                            if (q.hasNonNull("question_id")) {
                                String qid = q.get("question_id").asText();
                                if (!messageIds.contains(qid)) messageIds.add(qid);
                            }
                        }
                    }
                    if (node.hasNonNull("message_id")) {
                        String mid = node.get("message_id").asText();
                        if (!messageIds.contains(mid)) messageIds.add(mid);
                    }
                    JsonNode msgNode = node.path("message");
                    if (msgNode.isObject() && msgNode.hasNonNull("id")) {
                        String mid = msgNode.get("id").asText();
                        if (!messageIds.contains(mid)) messageIds.add(mid);
                    }
                    if ("CHUNK_DELTA".equals(currentEvent) && !node.has("patch_op")) {
                        if (node.hasNonNull("text")) {
                            replyText.append(node.get("text").asText());
                        }
                        if (node.hasNonNull("thinking")) {
                            thinkingText.append(node.get("thinking").asText());
                        }
                    }
                    JsonNode topBlocks = node.path("content").path("content_block");
                    if (topBlocks.isArray()) {
                        for (JsonNode cb : topBlocks) {
                            JsonNode contentNode = cb.path("content");
                            JsonNode tb = contentNode.path("text_block");
                            if (tb.hasNonNull("text")) {
                                replyText.append(tb.get("text").asText());
                            }
                            JsonNode thb = contentNode.path("thinking_block");
                            if (thb.hasNonNull("text")) {
                                thinkingText.append(thb.get("text").asText());
                            }
                        }
                    }
                    JsonNode patchOps = node.path("patch_op");
                    if (patchOps.isArray()) {
                        for (JsonNode po : patchOps) {
                            JsonNode blocks = po.path("patch_value").path("content_block");
                            if (blocks.isArray()) {
                                for (JsonNode cb : blocks) {
                                    JsonNode contentNode = cb.path("content");
                                    JsonNode tb = contentNode.path("text_block");
                                    if (tb.hasNonNull("text")) {
                                        replyText.append(tb.get("text").asText());
                                    }
                                    JsonNode thb = contentNode.path("thinking_block");
                                    if (thb.hasNonNull("text")) {
                                        thinkingText.append(thb.get("text").asText());
                                    }
                                }
                            }
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        if (realConvId != null && !realConvId.isEmpty()) {
            result.put("conversation_id", realConvId);
        }
        result.put("message_id_list", messageIds);
        result.put("reply_text", replyText.toString());
        if (thinkingText.length() > 0) {
            result.put("thinking_text", thinkingText.toString());
        }
        if (streamError != null) {
            result.put("stream_error", streamError);
        }
    }

    /**
     * 纯 Java 创建/拉取豆包主会话（对应 POST /im/conversation/main），完全不依赖 HAR 文件。
     */
    @PostMapping("/conversation/main")
    public ResponseEntity<Map<String, Object>> createMainConversation(
            @RequestBody(required = false) Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            Map<String, Object> req = request != null ? request : new HashMap<>();
            String rawUrl = extractOptionalString(req.get("url"), "url", result);
            String proxy = extractOptionalString(req.get("proxy"), "proxy", result);
            if (Boolean.FALSE.equals(result.get("success"))) {
                return ResponseEntity.badRequest().body(result);
            }
            Object rawExtraHeaders = req.get("headers");
            if (rawExtraHeaders != null && !(rawExtraHeaders instanceof Map)) {
                result.put("success", false);
                result.put("error", "字段 'headers' 必须是对象");
                return ResponseEntity.badRequest().body(result);
            }

            boolean send = !Boolean.FALSE.equals(req.get("send"));
            boolean includeAwsV4 = Boolean.TRUE.equals(req.get("includeAwsV4"));
            String targetUrl = rawUrl != null ? rawUrl : buildDefaultMainConvUrl();
            String cookie = extractCookie(req.get("cookie"), rawExtraHeaders);
            if ((cookie == null || cookie.isEmpty()) && rawUrl == null) {
                cookie = buildDefaultGuestCookie();
            }

            Map<String, Object> uplinkBody = new LinkedHashMap<>();
            Map<String, Object> inner = new LinkedHashMap<>();
            inner.put("ext", new LinkedHashMap<>());
            uplinkBody.put("get_conv_main_uplink_body", inner);

            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("cmd", 1118);
            payload.put("uplink_body", uplinkBody);
            payload.put("version", "1");
            payload.put("sequence_id", UUID.randomUUID().toString());
            String bodyJson = OBJECT_MAPPER.writeValueAsString(payload);

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest =
                unifiedCryptoService.generateCompleteRequest(targetUrl, bodyJson, null, cookie, includeAwsV4);

            Map<String, String> mergedHeaders = new LinkedHashMap<>(doubaoRequest.getHeaders());
            if (cookie != null && !cookie.isEmpty()) {
                putHeaderCaseInsensitive(mergedHeaders, "Cookie", cookie);
                putHeaderCaseInsensitive(mergedHeaders, "x-ss-cookie", cookie);
            }
            attachDefaultLoginToken(mergedHeaders);
            if (rawExtraHeaders instanceof Map) {
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) rawExtraHeaders).entrySet()) {
                    if (entry.getKey() != null && entry.getValue() != null) {
                        putHeaderCaseInsensitive(mergedHeaders,
                            String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
                    }
                }
            }
            doubaoRequest.setHeaders(mergedHeaders);

            if (send) {
                OutboundHttpClientService client = outboundHttpClientService != null
                    ? outboundHttpClientService
                    : new OutboundHttpClientService();
                OutboundHttpClientService.OutboundResponse upstream =
                    (proxy != null && !proxy.trim().isEmpty())
                        ? client.send("POST", targetUrl, doubaoRequest.getHeaders(), bodyJson.getBytes(StandardCharsets.UTF_8), proxy)
                        : client.send("POST", targetUrl, doubaoRequest.getHeaders(), bodyJson.getBytes(StandardCharsets.UTF_8));
                result.put("upstream", upstream.toMap());
                String maskedProxy = OutboundHttpClientService.maskProxySpec(proxy);
                if (maskedProxy != null) {
                    result.put("proxy", maskedProxy);
                }
                try {
                    JsonNode root = OBJECT_MAPPER.readTree(upstream.getBodyText());
                    JsonNode convInfo = root.path("downlink_body")
                        .path("get_conv_main_downlink_body")
                        .path("conversation_info");
                    if (convInfo.isObject()) {
                        if (convInfo.hasNonNull("conversation_id")) {
                            result.put("conversation_id", convInfo.get("conversation_id").asText());
                        }
                        if (convInfo.hasNonNull("last_section_id")) {
                            result.put("last_section_id", convInfo.get("last_section_id").asText());
                        }
                        if (convInfo.hasNonNull("creator_id")) {
                            result.put("creator_id", convInfo.get("creator_id").asText());
                        }
                    }
                } catch (Exception ignored) {
                }
            }

            result.put("success", true);
            result.put("sent", send);
            result.put("request", doubaoRequest.toMap());
            result.put("duration_ms", System.currentTimeMillis() - startTime);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("[HTTP-TRACE][POST /api/unified/conversation/main] status=ERROR err={}", e.getMessage(), e);
        }

        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    /**
     * 纯 Java 一站式游客链路：全新注册设备 → 创建主会话 → 生成分享链接（全链路走同一代理，零 HAR 依赖）。
     */
    @PostMapping("/guest/register-and-share")
    public ResponseEntity<Map<String, Object>> guestRegisterAndShare(
            @RequestBody(required = false) Map<String, Object> request) {
        Map<String, Object> result = new LinkedHashMap<>();
        long startTime = System.currentTimeMillis();
        try {
            if (enhancedDeviceController == null) {
                result.put("success", false);
                result.put("error", "EnhancedDeviceController 不可用");
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(result);
            }
            Map<String, Object> req = request != null ? request : new HashMap<>();
            boolean fresh = !Boolean.FALSE.equals(req.get("fresh"));
            String deviceModel = extractOptionalString(req.get("deviceModel"), "deviceModel", result);
            String iosVersion = extractOptionalString(req.get("iosVersion"), "iosVersion", result);
            String proxy = extractOptionalString(req.get("proxy"), "proxy", result);
            String message = extractOptionalString(req.get("message"), "message", result);
            if (Boolean.FALSE.equals(result.get("success"))) {
                return ResponseEntity.badRequest().body(result);
            }
            String maskedProxy = OutboundHttpClientService.maskProxySpec(proxy);
            if (maskedProxy != null) {
                result.put("proxy", maskedProxy);
            }

            // 1. 全新设备注册
            ResponseEntity<Map<String, Object>> regResp =
                enhancedDeviceController.testRegister(fresh, deviceModel, iosVersion, proxy);
            Map<String, Object> regBody = regResp.getBody();
            result.put("register", regBody);
            if (!regResp.getStatusCode().is2xxSuccessful() || regBody == null
                    || !(regBody.get("registered_identity") instanceof Map)) {
                result.put("success", false);
                result.put("stage", "register");
                result.put("error", "设备注册失败或未返回有效 device_id/install_id");
                result.put("duration_ms", System.currentTimeMillis() - startTime);
                return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(result);
            }
            result.put("registered_identity", regBody.get("registered_identity"));

            // 2. 创建主会话
            Map<String, Object> convReq = new LinkedHashMap<>();
            convReq.put("send", true);
            convReq.put("includeAwsV4", false);
            if (proxy != null) convReq.put("proxy", proxy);
            ResponseEntity<Map<String, Object>> convResp = createMainConversation(convReq);
            Map<String, Object> convBody = convResp.getBody();
            String convId = convBody != null && convBody.get("conversation_id") != null
                ? String.valueOf(convBody.get("conversation_id"))
                : null;
            if (convId == null || convId.trim().isEmpty()) {
                result.put("success", false);
                result.put("stage", "conversation_main");
                result.put("conversation", convBody);
                result.put("error", "创建主会话失败，未返回 conversation_id");
                result.put("duration_ms", System.currentTimeMillis() - startTime);
                return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(result);
            }
            result.put("conversation_id", convId);
            if (convBody.get("last_section_id") != null) {
                result.put("last_section_id", convBody.get("last_section_id"));
            }
            if (convBody.get("creator_id") != null) {
                result.put("creator_id", convBody.get("creator_id"));
            }

            // 2.5 可选：发起对话（纯 Java /chat/completion，零 HAR）
            List<?> chatMsgIds = null;
            if (message != null && !message.isEmpty()) {
                Map<String, Object> chatReq = new LinkedHashMap<>();
                chatReq.put("message", message);
                chatReq.put("conversation_id", convId);
                if (convBody.get("last_section_id") != null) {
                    chatReq.put("last_section_id", convBody.get("last_section_id"));
                }
                chatReq.put("send", true);
                chatReq.put("includeAwsV4", false);
                if (proxy != null) chatReq.put("proxy", proxy);
                for (String optKey : new String[]{"need_deep_think", "reasoning_effort", "model_item_key", "mode_id", "agent_mode", "support_chunk_delta", "click_clear_context"}) {
                    if (req.containsKey(optKey) && req.get(optKey) != null) {
                        chatReq.put(optKey, req.get(optKey));
                    }
                }
                ResponseEntity<Map<String, Object>> chatResp = chatCompletion(chatReq);
                Map<String, Object> chatBody = chatResp.getBody();
                Map<String, Object> chatSummary = new LinkedHashMap<>();
                if (chatBody != null) {
                    chatSummary.put("reply_text", chatBody.get("reply_text"));
                    chatSummary.put("message_id_list", chatBody.get("message_id_list"));
                    if (chatBody.get("stream_error") != null) {
                        chatSummary.put("stream_error", chatBody.get("stream_error"));
                    }
                    if (chatBody.get("upstream") instanceof Map) {
                        chatSummary.put("upstream_status", ((Map<?, ?>) chatBody.get("upstream")).get("status"));
                    }
                    if (chatBody.get("message_id_list") instanceof List) {
                        chatMsgIds = (List<?>) chatBody.get("message_id_list");
                    }
                }
                result.put("chat", chatSummary);
            }

            // 3. 生成分享链接
            Map<String, Object> shareReq = new LinkedHashMap<>();
            shareReq.put("conv_id", convId);
            if (chatMsgIds != null && !chatMsgIds.isEmpty()) {
                shareReq.put("message_id_list", chatMsgIds);
            }
            shareReq.put("share_total_conversation", true);
            shareReq.put("enable_generate_title", true);
            shareReq.put("is_allow_seo", false);
            shareReq.put("send", true);
            shareReq.put("includeAwsV4", false);
            if (proxy != null) shareReq.put("proxy", proxy);
            ResponseEntity<Map<String, Object>> shareResp = createShareLink(shareReq);
            Map<String, Object> shareBody = shareResp.getBody();
            String shareUrl = shareBody != null && shareBody.get("share_url") != null
                ? String.valueOf(shareBody.get("share_url"))
                : null;
            if (shareUrl == null || shareUrl.trim().isEmpty()) {
                result.put("success", false);
                result.put("stage", "share");
                result.put("share", shareBody);
                result.put("error", "生成分享链接失败，未返回 share_url");
                result.put("duration_ms", System.currentTimeMillis() - startTime);
                return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(result);
            }
            result.put("success", true);
            result.put("share_url", shareUrl);
            if (shareBody.get("qr_code_url") != null) {
                result.put("qr_code_url", shareBody.get("qr_code_url"));
            }
            if (shareBody.get("share_id") != null) {
                result.put("share_id", shareBody.get("share_id"));
            }
            result.put("duration_ms", System.currentTimeMillis() - startTime);
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            result.put("success", false);
            result.put("error", e.getMessage());
            result.put("duration_ms", System.currentTimeMillis() - startTime);
            log.error("[HTTP-TRACE][POST /api/unified/guest/register-and-share] status=ERROR err={}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
        }
    }

    /**
     * 发送手机短信/语音验证码（对应 POST /passport/mobile/send_code/v1/ 或 /passport/mobile/send_voice_code/），
     * 支持 +86 / +852 等国际区号，自动完成 mix_mode=1 XOR 0x05 编码与 MetaSec 签名。
     */
    @PostMapping("/passport/send-code")
    public ResponseEntity<Map<String, Object>> sendPassportSmsCode(
            @RequestBody(required = false) Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            Map<String, Object> req = request != null ? request : new HashMap<>();
            String rawMobile = extractOptionalString(req.get("mobile"), "mobile", result);
            String rawUrl = extractOptionalString(req.get("url"), "url", result);
            String proxy = extractOptionalString(req.get("proxy"), "proxy", result);
            String codeType = extractOptionalStringOrNumber(req.get("type"), "type", "24", result);
            String unbindExist = extractOptionalStringOrNumber(req.get("unbind_exist"), "unbind_exist", "0", result);
            String is6Digits = extractOptionalStringOrNumber(req.get("is6Digits"), "is6Digits", "1", result);
            String appName = extractOptionalString(req.get("app_name"), "app_name", result);
            Boolean voice = extractOptionalBoolean(req.get("voice"), "voice", Boolean.FALSE, result);
            if (Boolean.FALSE.equals(result.get("success"))) {
                return ResponseEntity.badRequest().body(result);
            }
            if (rawMobile == null || rawMobile.isEmpty()) {
                result.put("success", false);
                result.put("error", "字段 'mobile' 不能为空");
                return ResponseEntity.badRequest().body(result);
            }
            String normalizedMobile;
            try {
                normalizedMobile = DoubaoV16RequestSupport.normalizeMobile(rawMobile);
            } catch (IllegalArgumentException e) {
                result.put("success", false);
                result.put("error", e.getMessage());
                return ResponseEntity.badRequest().body(result);
            }
            Object rawExtraHeaders = req.get("headers");
            if (rawExtraHeaders != null && !(rawExtraHeaders instanceof Map)) {
                result.put("success", false);
                result.put("error", "字段 'headers' 必须是对象");
                return ResponseEntity.badRequest().body(result);
            }

            boolean send = !Boolean.FALSE.equals(req.get("send"));
            boolean includeAwsV4 = Boolean.TRUE.equals(req.get("includeAwsV4"));
            EnhancedDeviceFingerprintService.DeviceFingerprint fp = fingerprintService != null
                ? fingerprintService.generateFullFingerprint()
                : null;
            String defaultBase = Boolean.TRUE.equals(voice)
                ? DEFAULT_SEND_VOICE_CODE_BASE_URL
                : DEFAULT_SEND_CODE_BASE_URL;
            String targetUrl = rawUrl != null ? rawUrl : DoubaoV16RequestSupport.buildPassportUrl(defaultBase, fp);
            String cookie = extractCookie(req.get("cookie"), rawExtraHeaders);
            if ((cookie == null || cookie.isEmpty()) && rawUrl == null) {
                cookie = buildDefaultGuestCookie();
            }

            Map<String, String> form = new LinkedHashMap<>();
            form.put("mobile", DoubaoV16RequestSupport.xorHex(normalizedMobile));
            form.put("type", DoubaoV16RequestSupport.xorHex(codeType));
            form.put("unbind_exist", DoubaoV16RequestSupport.xorHex(unbindExist));
            form.put("mix_mode", "1");
            form.put("auto_read", "0");
            form.put("is6Digits", is6Digits);
            form.put("app_name", appName != null ? appName : DoubaoV16RequestSupport.APP_NAME);
            String formBody = DoubaoV16RequestSupport.encodeFormUrlEncoded(form);

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest =
                unifiedCryptoService.generateCompleteRequest(targetUrl, formBody, null, cookie, includeAwsV4);
            applyPassportHeaders(doubaoRequest, cookie, rawExtraHeaders);

            if (send) {
                OutboundHttpClientService client = outboundHttpClientService != null
                    ? outboundHttpClientService
                    : new OutboundHttpClientService();
                OutboundHttpClientService.OutboundResponse upstream =
                    (proxy != null && !proxy.trim().isEmpty())
                        ? client.send("POST", targetUrl, doubaoRequest.getHeaders(),
                            formBody.getBytes(StandardCharsets.UTF_8), proxy)
                        : client.send("POST", targetUrl, doubaoRequest.getHeaders(),
                            formBody.getBytes(StandardCharsets.UTF_8));
                result.put("upstream", upstream.toMap());
                String maskedProxy = OutboundHttpClientService.maskProxySpec(proxy);
                if (maskedProxy != null) {
                    result.put("proxy", maskedProxy);
                }
                syncPassportCookiesFromUpstream(upstream, null, null, normalizedMobile);
            }

            result.put("success", true);
            result.put("sent", send);
            result.put("mobile", normalizedMobile);
            result.put("request", doubaoRequest.toMap());
            result.put("duration_ms", System.currentTimeMillis() - startTime);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("[HTTP-TRACE][POST /api/unified/passport/send-code] status=ERROR err={}", e.getMessage(), e);
        }
        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    /**
     * 手机短信验证码登录（对应 POST /passport/mobile/sms_login/），支持 +86 / +852 等国际区号；
     * 登录成功后自动回填 uid / sec_user_id / x-tt-token 与全部 Session Cookie 到当前设备档案。
     */
    @PostMapping("/passport/sms-login")
    public ResponseEntity<Map<String, Object>> passportSmsLogin(
            @RequestBody(required = false) Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            Map<String, Object> req = request != null ? request : new HashMap<>();
            String rawMobile = extractOptionalString(req.get("mobile"), "mobile", result);
            String code = extractOptionalStringOrNumber(req.get("code"), "code", "", result);
            String rawUrl = extractOptionalString(req.get("url"), "url", result);
            String proxy = extractOptionalString(req.get("proxy"), "proxy", result);
            String authOpposite = extractOptionalStringOrNumber(req.get("auth_opposite"), "auth_opposite", "1", result);
            String appName = extractOptionalString(req.get("app_name"), "app_name", result);
            Boolean registerNewUser = extractOptionalBoolean(req.get("register_new_user"), "register_new_user", Boolean.FALSE, result);
            String smsCodeKey = extractOptionalString(req.get("sms_code_key"), "sms_code_key", result);
            String secUid = extractOptionalString(req.get("sec_uid"), "sec_uid", result);
            String mobileTicket = extractOptionalString(req.get("mobile_ticket"), "mobile_ticket", result);
            if (Boolean.FALSE.equals(result.get("success"))) {
                return ResponseEntity.badRequest().body(result);
            }
            if (rawMobile == null || rawMobile.isEmpty()) {
                result.put("success", false);
                result.put("error", "字段 'mobile' 不能为空");
                return ResponseEntity.badRequest().body(result);
            }
            if (code == null || code.isEmpty()) {
                result.put("success", false);
                result.put("error", "字段 'code' 不能为空");
                return ResponseEntity.badRequest().body(result);
            }
            String normalizedMobile;
            try {
                normalizedMobile = DoubaoV16RequestSupport.normalizeMobile(rawMobile);
            } catch (IllegalArgumentException e) {
                result.put("success", false);
                result.put("error", e.getMessage());
                return ResponseEntity.badRequest().body(result);
            }
            Object rawExtraHeaders = req.get("headers");
            if (rawExtraHeaders != null && !(rawExtraHeaders instanceof Map)) {
                result.put("success", false);
                result.put("error", "字段 'headers' 必须是对象");
                return ResponseEntity.badRequest().body(result);
            }

            boolean send = !Boolean.FALSE.equals(req.get("send"));
            boolean includeAwsV4 = Boolean.TRUE.equals(req.get("includeAwsV4"));
            EnhancedDeviceFingerprintService.DeviceFingerprint fp = fingerprintService != null
                ? fingerprintService.generateFullFingerprint()
                : null;
            String targetUrl = rawUrl != null
                ? rawUrl
                : DoubaoV16RequestSupport.buildPassportUrl(DEFAULT_SMS_LOGIN_BASE_URL, fp);
            String cookie = extractCookie(req.get("cookie"), rawExtraHeaders);
            if ((cookie == null || cookie.isEmpty()) && rawUrl == null) {
                cookie = buildDefaultGuestCookie();
            }

            Map<String, String> form = new LinkedHashMap<>();
            form.put("mobile", DoubaoV16RequestSupport.xorHex(normalizedMobile));
            form.put("code", DoubaoV16RequestSupport.xorHex(code));
            form.put("mix_mode", "1");
            form.put("auth_opposite", authOpposite);
            form.put("app_name", appName != null ? appName : DoubaoV16RequestSupport.APP_NAME);
            if (Boolean.TRUE.equals(registerNewUser)) {
                form.put("register_new_user", "true");
            }
            if (smsCodeKey != null) {
                form.put("sms_code_key", DoubaoV16RequestSupport.xorHex(smsCodeKey));
            }
            if (secUid != null) {
                form.put("sec_uid", secUid);
            }
            if (mobileTicket != null) {
                form.put("mobile_ticket", mobileTicket);
            }
            String formBody = DoubaoV16RequestSupport.encodeFormUrlEncoded(form);

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest =
                unifiedCryptoService.generateCompleteRequest(targetUrl, formBody, null, cookie, includeAwsV4);
            applyPassportHeaders(doubaoRequest, cookie, rawExtraHeaders);

            if (send) {
                OutboundHttpClientService client = outboundHttpClientService != null
                    ? outboundHttpClientService
                    : new OutboundHttpClientService();
                OutboundHttpClientService.OutboundResponse upstream =
                    (proxy != null && !proxy.trim().isEmpty())
                        ? client.send("POST", targetUrl, doubaoRequest.getHeaders(),
                            formBody.getBytes(StandardCharsets.UTF_8), proxy)
                        : client.send("POST", targetUrl, doubaoRequest.getHeaders(),
                            formBody.getBytes(StandardCharsets.UTF_8));
                result.put("upstream", upstream.toMap());
                String maskedProxy = OutboundHttpClientService.maskProxySpec(proxy);
                if (maskedProxy != null) {
                    result.put("proxy", maskedProxy);
                }
                Map<String, Object> loginState = parseAndPersistSmsLogin(upstream, normalizedMobile);
                if (!loginState.isEmpty()) {
                    result.put("login_state", loginState);
                }
            }

            result.put("success", true);
            result.put("sent", send);
            result.put("mobile", normalizedMobile);
            result.put("request", doubaoRequest.toMap());
            result.put("duration_ms", System.currentTimeMillis() - startTime);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("[HTTP-TRACE][POST /api/unified/passport/sms-login] status=ERROR err={}", e.getMessage(), e);
        }
        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    private void applyPassportHeaders(
            UnifiedCryptoService.DoubaoRequest doubaoRequest, String cookie, Object rawExtraHeaders) {
        Map<String, String> mergedHeaders = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : doubaoRequest.getHeaders().entrySet()) {
            if (!DoubaoV16RequestSupport.isDoubaoDeviceContextHeader(entry.getKey())) {
                mergedHeaders.put(entry.getKey(), entry.getValue());
            }
        }
        putHeaderCaseInsensitive(mergedHeaders, "Content-Type", "application/x-www-form-urlencoded");
        putHeaderCaseInsensitive(mergedHeaders, "x-tt-request-tag", "t=0;n=0;s=1");
        putHeaderCaseInsensitive(mergedHeaders, "passport-sdk-sign", "x-tt-token");
        putHeaderCaseInsensitive(mergedHeaders, "passport-sdk-settings",
            "device_transfer_s_0,device_transfer_ab_0,x-tt-token");
        if (cookie != null && !cookie.isEmpty()) {
            putHeaderCaseInsensitive(mergedHeaders, "Cookie", cookie);
            putHeaderCaseInsensitive(mergedHeaders, "x-ss-cookie", cookie);
        }
        attachDefaultLoginToken(mergedHeaders);
        if (rawExtraHeaders instanceof Map) {
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) rawExtraHeaders).entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null) {
                    putHeaderCaseInsensitive(mergedHeaders,
                        String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
                }
            }
        }
        doubaoRequest.setHeaders(mergedHeaders);
    }

    private void syncPassportCookiesFromUpstream(
            OutboundHttpClientService.OutboundResponse upstream, String uid, String secUserId, String mobile) {
        if (fingerprintService == null || upstream == null) {
            return;
        }
        String setCookie = findHeaderIgnoreCase(upstream.getHeaders(), "set-cookie");
        Map<String, String> cookies = DoubaoV16RequestSupport.parseSetCookieHeader(setCookie);
        String xTtToken = findHeaderIgnoreCase(upstream.getHeaders(), "x-tt-token");
        if (!cookies.isEmpty() || (xTtToken != null && !xTtToken.isEmpty()) || (uid != null && !uid.isEmpty())) {
            fingerprintService.applyLoginSession(uid, secUserId, mobile, xTtToken, cookies);
        }
    }

    private Map<String, Object> parseAndPersistSmsLogin(
            OutboundHttpClientService.OutboundResponse upstream, String normalizedMobile) {
        Map<String, Object> state = new LinkedHashMap<>();
        if (upstream == null) {
            return state;
        }
        String uid = null;
        String secUserId = null;
        try {
            JsonNode root = OBJECT_MAPPER.readTree(upstream.getBodyText());
            if ("success".equals(root.path("message").asText(""))) {
                JsonNode data = root.path("data");
                if (data.isObject()) {
                    if (data.hasNonNull("user_id_str") && !data.get("user_id_str").asText("").isEmpty()) {
                        uid = data.get("user_id_str").asText();
                    } else if (data.hasNonNull("user_id") && data.get("user_id").asLong(0L) > 0L) {
                        uid = String.valueOf(data.get("user_id").asLong());
                    }
                    if (data.hasNonNull("sec_user_id")) {
                        secUserId = data.get("sec_user_id").asText();
                    }
                    if (uid != null) state.put("uid", uid);
                    if (secUserId != null && !secUserId.isEmpty()) state.put("sec_user_id", secUserId);
                    if (data.hasNonNull("name")) state.put("name", data.get("name").asText());
                    if (data.hasNonNull("mobile")) state.put("masked_mobile", data.get("mobile").asText());
                    if (data.hasNonNull("country_code")) state.put("country_code", data.get("country_code").asInt());
                }
            }
        } catch (Exception ignored) {
        }
        String setCookie = findHeaderIgnoreCase(upstream.getHeaders(), "set-cookie");
        Map<String, String> cookies = DoubaoV16RequestSupport.parseSetCookieHeader(setCookie);
        String xTtToken = findHeaderIgnoreCase(upstream.getHeaders(), "x-tt-token");
        if (xTtToken != null && !xTtToken.isEmpty()) {
            state.put("x_tt_token", xTtToken);
        }
        if (!cookies.isEmpty()) {
            state.put("cookies", cookies);
        }
        if (fingerprintService != null && (!cookies.isEmpty() || (xTtToken != null && !xTtToken.isEmpty()) || uid != null)) {
            fingerprintService.applyLoginSession(uid, secUserId, normalizedMobile, xTtToken, cookies);
        }
        return state;
    }

    private static String findHeaderIgnoreCase(Map<String, String> headers, String name) {
        if (headers == null || name == null) {
            return null;
        }
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(name)) {
                return e.getValue();
            }
        }
        return null;
    }

    private boolean hasDefaultLoginToken() {
        if (fingerprintService == null) {
            return false;
        }
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = fingerprintService.generateFullFingerprint();
        return fp != null && fp.getXTtToken() != null && !fp.getXTtToken().isEmpty();
    }

    private void attachDefaultLoginToken(Map<String, String> headers) {
        if (fingerprintService == null || headers == null) {
            return;
        }
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = fingerprintService.generateFullFingerprint();
        if (fp != null && fp.getXTtToken() != null && !fp.getXTtToken().isEmpty()) {
            putHeaderCaseInsensitive(headers, "x-tt-token", fp.getXTtToken());
        }
    }

    private String buildDefaultGuestCookie() {
        if (fingerprintService == null) {
            return null;
        }
        EnhancedDeviceFingerprintService.DeviceFingerprint fp = fingerprintService.generateFullFingerprint();
        if (fp == null) {
            return null;
        }
        Map<String, String> ordered = new LinkedHashMap<>();
        if (fp.getOdinTt() != null && !fp.getOdinTt().isEmpty()) {
            ordered.put("odin_tt", fp.getOdinTt());
        }
        if (fp.getOdinTtV2() != null && !fp.getOdinTtV2().isEmpty()) {
            ordered.put("odin_tt_v2", fp.getOdinTtV2());
        }
        if (fp.getInstallId() != null && fp.getInstallId() > 0L) {
            ordered.put("install_id", String.valueOf(fp.getInstallId()));
        }
        if (fp.getTtreq() != null && !fp.getTtreq().isEmpty()) {
            ordered.put("ttreq", fp.getTtreq());
        }
        for (Map.Entry<String, String> entry : fp.getSessionCookies().entrySet()) {
            if (!ordered.containsKey(entry.getKey()) && entry.getValue() != null && !entry.getValue().isEmpty()) {
                ordered.put(entry.getKey(), entry.getValue());
            }
        }
        if (ordered.isEmpty()) {
            return null;
        }
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, String> entry : ordered.entrySet()) {
            parts.add(entry.getKey() + "=" + entry.getValue());
        }
        return String.join("; ", parts);
    }

    private static String extractOptionalString(Object raw, String fieldName, Map<String, Object> result) {
        if (raw == null) {
            return null;
        }
        if (!(raw instanceof String)) {
            result.put("success", false);
            result.put("error", "字段 '" + fieldName + "' 必须是字符串");
            return null;
        }
        String trimmed = ((String) raw).trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static String extractOptionalStringOrNumber(
            Object raw, String fieldName, String defaultValue, Map<String, Object> result) {
        if (raw == null) {
            return defaultValue;
        }
        if (raw instanceof String) {
            String trimmed = ((String) raw).trim();
            return trimmed.isEmpty() ? defaultValue : trimmed;
        }
        if (raw instanceof Number) {
            return String.valueOf(((Number) raw).longValue());
        }
        result.put("success", false);
        result.put("error", "字段 '" + fieldName + "' 必须是字符串或整数");
        return defaultValue;
    }

    private static Integer extractOptionalInt(
            Object raw, String fieldName, Integer defaultValue, Map<String, Object> result) {
        if (raw == null) {
            return defaultValue;
        }
        if (raw instanceof Integer) {
            return (Integer) raw;
        }
        if (raw instanceof Number) {
            double dv = ((Number) raw).doubleValue();
            if (dv != Math.floor(dv) || dv < Integer.MIN_VALUE || dv > Integer.MAX_VALUE) {
                result.put("success", false);
                result.put("error", "字段 '" + fieldName + "' 必须是整数");
                return defaultValue;
            }
            return (int) dv;
        }
        if (raw instanceof String) {
            String trimmed = ((String) raw).trim();
            if (trimmed.isEmpty()) {
                return defaultValue;
            }
            try {
                return Integer.parseInt(trimmed);
            } catch (NumberFormatException e) {
                result.put("success", false);
                result.put("error", "字段 '" + fieldName + "' 必须是整数");
                return defaultValue;
            }
        }
        result.put("success", false);
        result.put("error", "字段 '" + fieldName + "' 必须是整数");
        return defaultValue;
    }

    private static Boolean extractOptionalBoolean(
            Object raw, String fieldName, Boolean defaultValue, Map<String, Object> result) {
        if (raw == null) {
            return defaultValue;
        }
        if (raw instanceof Boolean) {
            return (Boolean) raw;
        }
        if (raw instanceof String) {
            String trimmed = ((String) raw).trim().toLowerCase(java.util.Locale.ROOT);
            if ("true".equals(trimmed)) return Boolean.TRUE;
            if ("false".equals(trimmed)) return Boolean.FALSE;
        }
        result.put("success", false);
        result.put("error", "字段 '" + fieldName + "' 必须是布尔值");
        return defaultValue;
    }
}
