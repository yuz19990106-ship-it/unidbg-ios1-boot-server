package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.UnifiedCryptoService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 统一加密 API 控制器（暴露一站式请求生成与 unidbg 16.0.0 运行时诊断状态）
 */
@RestController
@RequestMapping("/api/unified")
public class UnifiedCryptoController {

    private static final Logger log = LoggerFactory.getLogger(UnifiedCryptoController.class);

    @Autowired
    private UnifiedCryptoService unifiedCryptoService;

    @PostMapping("/request")
    public ResponseEntity<Map<String, Object>> generateCompleteRequest(@RequestBody Map<String, Object> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();

        try {
            String url = (String) request.get("url");
            String body = (String) request.get("body");
            @SuppressWarnings("unchecked")
            Map<String, Object> locationData = (Map<String, Object>) request.get("locationData");

            if (url == null || url.isEmpty()) {
                result.put("success", false);
                result.put("error", "URL 不能为空");
                return ResponseEntity.badRequest().body(result);
            }

            log.info("[HTTP-TRACE][POST /api/unified/request] url={} bodyLen={}",
                url, body != null ? body.length() : 0);

            long startTime = System.currentTimeMillis();
            UnifiedCryptoService.DoubaoRequest doubaoRequest =
                unifiedCryptoService.generateCompleteRequest(url, body, locationData);
            long duration = System.currentTimeMillis() - startTime;

            result.put("success", true);
            result.put("request", doubaoRequest.toMap());
            result.put("curlCommand", doubaoRequest.toCurlCommand());
            result.put("duration_ms", duration);

            log.info("[HTTP-TRACE][POST /api/unified/request] status=OK durationMs={}", duration);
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

    @PostMapping("/gorgon")
    public ResponseEntity<Map<String, Object>> generateGorgonOnly(@RequestBody Map<String, String> request) {
        boolean failed = false;
        Map<String, Object> result = new LinkedHashMap<>();

        try {
            String url = request.get("url");
            String body = request.getOrDefault("body", "");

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
}
