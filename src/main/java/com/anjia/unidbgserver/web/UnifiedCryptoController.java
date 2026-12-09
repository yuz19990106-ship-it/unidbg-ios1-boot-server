package com.anjia.unidbgserver.web;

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

    @Autowired
    private UnifiedCryptoService unifiedCryptoService;

    @Autowired(required = false)
    private OutboundHttpClientService outboundHttpClientService;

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

            log.info("[HTTP-TRACE][POST /api/unified/request] method={} url={} bodyLen={} send={} hasCookie={} includeAwsV4={}",
                method, url, body != null ? body.length() : 0, send, cookie != null && !cookie.isEmpty(), includeAwsV4);

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest = (!includeAwsV4 || (cookie != null && !cookie.isEmpty()))
                ? unifiedCryptoService.generateCompleteRequest(url, body, locationData, cookie, includeAwsV4)
                : unifiedCryptoService.generateCompleteRequest(url, body, locationData);

            if (rawExtraHeaders instanceof Map || (cookie != null && !cookie.isEmpty())) {
                Map<String, String> mergedHeaders = new LinkedHashMap<>(doubaoRequest.getHeaders());
                if (cookie != null && !cookie.isEmpty()) {
                    putHeaderCaseInsensitive(mergedHeaders, "Cookie", cookie);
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
                    client.send(method, url, doubaoRequest.getHeaders(), bodyBytes);
                result.put("upstream", upstream.toMap());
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
                ? DEFAULT_SHARE_URL
                : ((String) rawUrl).trim();

            Object rawExtraHeaders = request.get("headers");
            if (rawExtraHeaders != null && !(rawExtraHeaders instanceof Map)) {
                result.put("success", false);
                result.put("error", "字段 'headers' 必须是对象");
                return ResponseEntity.badRequest().body(result);
            }

            boolean send = !Boolean.FALSE.equals(request.get("send"));

            Map<String, Object> sharePayload = new LinkedHashMap<>();
            sharePayload.put("message_id_list", messageIdList);
            sharePayload.put("enable_generate_title", enableGenerateTitle);
            sharePayload.put("is_allow_seo", isAllowSeo);
            sharePayload.put("share_total_conversation", shareTotal);
            sharePayload.put("conv_id", convId.trim());
            String bodyJson = OBJECT_MAPPER.writeValueAsString(sharePayload);

            log.info("[HTTP-TRACE][POST /api/unified/share] convId={} msgCount={} shareTotal={} send={}",
                convId, messageIdList.size(), shareTotal, send);

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest =
                unifiedCryptoService.generateCompleteRequest(targetUrl, bodyJson, null);

            if (rawExtraHeaders instanceof Map) {
                Map<String, String> mergedHeaders = new LinkedHashMap<>(doubaoRequest.getHeaders());
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) rawExtraHeaders).entrySet()) {
                    if (entry.getKey() != null && entry.getValue() != null) {
                        mergedHeaders.put(String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
                    }
                }
                doubaoRequest.setHeaders(mergedHeaders);
            }

            if (send) {
                OutboundHttpClientService client = outboundHttpClientService != null
                    ? outboundHttpClientService
                    : new OutboundHttpClientService();
                OutboundHttpClientService.OutboundResponse upstream = client.send(
                    "POST", targetUrl, doubaoRequest.getHeaders(), bodyJson.getBytes(StandardCharsets.UTF_8));
                result.put("upstream", upstream.toMap());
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
            exampleRequest.put("url", "https://api.doubao.com/v1/chat/send?conversation_id=123");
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
}
