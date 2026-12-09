package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.TTTopSignatureService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.anjia.unidbgserver.config.ApiKeyFilter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.TimeZone;

@RestController
@RequestMapping("/api/signature")
public class TTSignatureController {

    private static final Logger log = LoggerFactory.getLogger(TTSignatureController.class);

    @Autowired
    private TTTopSignatureService signatureService;

    @Autowired
    private ApiKeyFilter apiKeyFilter;

    /**
     * 生成 AWS V4 签名
     * POST /api/signature/generate
     *
     * 请求体:
     * {
     *   "method": "POST",
     *   "uri": "/api/endpoint",
     *   "queryParams": {},
     *   "headers": {
     *     "host": "api.example.com",
     *     "content-type": "application/json"
     *   },
     *   "payload": "{\"key\":\"value\"}",
     *   "dateTime": "20260809T025959Z"  // 可选，不提供则自动生成
     * }
     */
    @PostMapping("/generate")
    public ResponseEntity<Map<String, Object>> generateSignature(@RequestBody Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new HashMap<>();

        try {
            String method = extractString(request, "method", "POST");
            String uri = extractString(request, "uri", "/");
            Map<String, String> queryParams = extractStringMap(request, "queryParams");
            Map<String, String> headers = extractStringMap(request, "headers");
            String payload = extractString(request, "payload", "");

            // 生成或使用提供的时间戳
            String dateTime = extractString(request, "dateTime", null);
            if (dateTime == null) {
                dateTime = getCurrentDateTime();
            }

            log.info("生成签名请求 - method: {}, uri: {}", method, uri);

            long startTime = System.currentTimeMillis();
            String authHeader = signatureService.generateAuthorizationHeader(
                method, uri, queryParams, headers, payload, dateTime
            );
            long duration = System.currentTimeMillis() - startTime;
            int sigIdx = authHeader.indexOf("Signature=");
            String signature = sigIdx >= 0 ? authHeader.substring(sigIdx + "Signature=".length()) : "";

            result.put("success", true);
            result.put("signature", signature);
            result.put("authorization", authHeader);
            result.put("dateTime", dateTime);
            result.put("duration_ms", duration);

            log.info("签名生成成功，耗时 {} ms", duration);

        } catch (InvalidRequestFieldException e) {
            result.put("success", false);
            result.put("error", e.getMessage());
            log.warn("签名请求参数类型错误: {}", e.getMessage());
            return ResponseEntity.badRequest().body(result);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("签名生成失败", e);
        }

        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    /**
     * 生成授权头
     * POST /api/signature/authorization
     */
    @PostMapping("/authorization")
    public ResponseEntity<Map<String, Object>> generateAuthorization(@RequestBody Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new HashMap<>();

        try {
            String method = extractString(request, "method", "POST");
            String uri = extractString(request, "uri", "/");
            Map<String, String> queryParams = extractStringMap(request, "queryParams");
            Map<String, String> headers = extractStringMap(request, "headers");
            String payload = extractString(request, "payload", "");

            String dateTime = extractString(request, "dateTime", null);
            if (dateTime == null) {
                dateTime = getCurrentDateTime();
            }

            log.info("生成授权头请求 - method: {}, uri: {}", method, uri);

            long startTime = System.currentTimeMillis();
            String authHeader = signatureService.generateAuthorizationHeader(
                method, uri, queryParams, headers, payload, dateTime
            );
            long duration = System.currentTimeMillis() - startTime;

            result.put("success", true);
            result.put("authorization", authHeader);
            result.put("dateTime", dateTime);
            result.put("duration_ms", duration);

            log.info("授权头生成成功，耗时 {} ms", duration);

        } catch (InvalidRequestFieldException e) {
            result.put("success", false);
            result.put("error", e.getMessage());
            log.warn("授权头请求参数类型错误: {}", e.getMessage());
            return ResponseEntity.badRequest().body(result);
        } catch (Exception e) {
            failed = true;
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("授权头生成失败", e);
        }

        return failed || Boolean.FALSE.equals(result.get("success"))
            ? ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result)
            : ResponseEntity.ok(result);
    }

    /**
     * 配置签名密钥
     * POST /api/signature/config
     *
     * 请求体:
     * {
     *   "accessKey": "AKIAIOSFODNN7EXAMPLE",
     *   "secretKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
     * }
     */
    @PostMapping("/config")
    public ResponseEntity<Map<String, Object>> configureKeys(@RequestBody Map<String, String> request) {
        Map<String, Object> result = new HashMap<>();

        // 该接口会改写进程级全局签名密钥；未启用 API Key 鉴权时任何人都能调用，所以拒绝。
        if (!apiKeyFilter.isEnabled()) {
            result.put("success", false);
            result.put("error", "forbidden");
            result.put("message", "密钥配置需要先启用 API Key 鉴权（设置 UNIDBG_API_KEY）");
            log.warn("拒绝 /api/signature/config：未启用 API Key 鉴权");
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(result);
        }

        try {
            String accessKey = request != null ? request.get("accessKey") : null;
            String secretKey = request != null ? request.get("secretKey") : null;
            String regionName = request != null ? request.get("regionName") : null;
            String serviceName = request != null ? request.get("serviceName") : null;

            signatureService.updateConfig(accessKey, secretKey, regionName, serviceName);

            result.put("success", true);
            result.put("message", "密钥配置成功");

            log.info("签名密钥配置已更新");
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            result.put("success", false);
            result.put("error", e.getMessage());
            log.error("密钥配置失败", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
        }
    }

    private String extractString(Map<String, Object> request, String field, String defaultValue) {
        if (request == null) {
            return defaultValue;
        }
        Object val = request.get(field);
        if (val == null) {
            return defaultValue;
        }
        if (!(val instanceof String)) {
            throw new InvalidRequestFieldException("字段 '" + field + "' 必须是字符串");
        }
        return (String) val;
    }

    private Map<String, String> extractStringMap(Map<String, Object> request, String field) {
        if (request == null) {
            return new HashMap<>();
        }
        Object val = request.get(field);
        if (val == null) {
            return new HashMap<>();
        }
        if (!(val instanceof Map)) {
            throw new InvalidRequestFieldException("字段 '" + field + "' 必须是对象");
        }
        Map<?, ?> rawMap = (Map<?, ?>) val;
        Map<String, String> out = new HashMap<>();
        for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
            if (entry.getKey() == null) {
                continue;
            }
            String k = String.valueOf(entry.getKey());
            String v = entry.getValue() != null ? String.valueOf(entry.getValue()) : "";
            out.put(k, v);
        }
        return out;
    }

    private static final class InvalidRequestFieldException extends RuntimeException {
        InvalidRequestFieldException(String message) {
            super(message);
        }
    }

    /**
     * 健康检查
     */
    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new HashMap<>();
        result.put("service", "TTTopSignatureService");
        result.put("status", "running");
        result.put("algorithm", "AWS Signature V4");
        result.put("timestamp", System.currentTimeMillis());
        return result;
    }

    /**
     * 获取当前 ISO 8601 格式的时间戳
     * 格式: 20260809T025959Z
     */
    private String getCurrentDateTime() {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'");
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(new Date());
    }
}
