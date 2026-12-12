package com.anjia.unidbgserver.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TimeZone;

/**
 * 统一加密服务（整合 16.0.0 IPA 原生 BDLEncryptUtil、MSManagerML 签名族与 TTTopSignature AWS V4 签名）。
 */
@Service
public class UnifiedCryptoService {
    private static final Logger log = LoggerFactory.getLogger(UnifiedCryptoService.class);

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    @Autowired
    private LocationEncryptService locationEncryptService;

    @Autowired
    private TTTopSignatureService signatureService;

    @Autowired
    private GorgonServiceWorker gorgonServiceWorker;

    @Autowired(required = false)
    private GraceIpaEngine graceIpaEngine;

    public DoubaoRequest generateCompleteRequest(String url, String body, Map<String, Object> locationData)
            throws Exception {
        return generateCompleteRequest(url, body, locationData, null, true);
    }

    public DoubaoRequest generateCompleteRequest(String url, String body, Map<String, Object> locationData,
                                                 String cookie)
            throws Exception {
        return generateCompleteRequest(url, body, locationData, cookie, true);
    }

    public DoubaoRequest generateCompleteRequest(String url, String body, Map<String, Object> locationData,
                                                 String cookie, boolean includeAwsV4)
            throws Exception {
        long t0 = System.currentTimeMillis();
        String safeBody = body != null ? body : "";

        log.info("[UNIDBG-TRACE][Unified][START] url={} bodyLen={} hasLocation={} hasCookie={} includeAwsV4={}",
            url, safeBody.length(), locationData != null && !locationData.isEmpty(),
            cookie != null && !cookie.isEmpty(), includeAwsV4);

        DoubaoRequest request = new DoubaoRequest();
        request.setUrl(url);
        request.setBody(safeBody);

        // 1. 加密 locinfo（优先调用 16.0.0 IPA 原生 BDLEncryptUtil）
        if (locationData != null && !locationData.isEmpty()) {
            long locStart = System.currentTimeMillis();
            String locationJson = OBJECT_MAPPER.writeValueAsString(locationData);
            String encryptedLocinfo = locationEncryptService.base64StringWithDictionary(locationJson);
            request.setLocinfo(encryptedLocinfo);
            log.info("[UNIDBG-TRACE][Unified][STEP-1-LOCINFO] locChars={} elapsedMs={}",
                encryptedLocinfo != null ? encryptedLocinfo.length() : 0,
                System.currentTimeMillis() - locStart);
        }

        // 2. 生成 Gorgon / MetaSec 签名族（16.0.0 IPA 原生 MSManagerML）
        long gorgonStart = System.currentTimeMillis();
        byte[] bodyBytes = safeBody.getBytes(StandardCharsets.UTF_8);
        Map<String, String> gorgonHeaders = (cookie != null && !cookie.isEmpty())
            ? gorgonServiceWorker.getGorgon(url, bodyBytes, cookie).get()
            : gorgonServiceWorker.getGorgon(url, bodyBytes).get();
        request.setGorgonHeaders(gorgonHeaders);
        log.info("[UNIDBG-TRACE][Unified][STEP-2-GORGON] headerCount={} keys={} elapsedMs={}",
            gorgonHeaders.size(), gorgonHeaders.keySet(), System.currentTimeMillis() - gorgonStart);

        // 3. 组装请求头；AWS V4 签名按需附加（真机 HAR 豆包业务接口不含 Authorization / x-date）
        // 真机 16.0.0 全量 JSON 接口（含 /im/*、/chat/completion）使用 application/json; encoding=utf-8，
        // 若传 charset=utf-8，IM 网关（如 /im/conversation/main）会拒绝并返回 712012002 "不支持编码类型"。
        String host = extractHost(url);
        String contentType = "application/json; encoding=utf-8";
        Map<String, String> completeHeaders = new LinkedHashMap<>();
        completeHeaders.putAll(gorgonHeaders);
        completeHeaders.put("Host", host);

        if (includeAwsV4) {
            long sigStart = System.currentTimeMillis();
            String dateTime = getCurrentDateTime();
            Map<String, String> signedHeaderMap = new HashMap<>();
            signedHeaderMap.put("host", host);
            signedHeaderMap.put("content-type", contentType);
            signedHeaderMap.put("x-date", dateTime);

            String authHeader = signatureService.generateAuthorizationHeader(
                "POST",
                extractPath(url),
                extractQueryParams(url),
                signedHeaderMap,
                safeBody,
                dateTime
            );
            request.setAuthorization(authHeader);
            completeHeaders.put("x-date", dateTime);
            completeHeaders.put("Authorization", authHeader);
            log.info("[UNIDBG-TRACE][Unified][STEP-3-AWSV4] host={} dateTime={} elapsedMs={}",
                host, dateTime, System.currentTimeMillis() - sigStart);
        }
        completeHeaders.put("Content-Type", contentType);

        // 16.0.0 标准链路头（按路径区分 x-tt-request-tag：/im/conversation/* 为 s=-1，其余业务接口为 s=1）
        DoubaoV16RequestSupport.addCommonHeaders(completeHeaders,
            DoubaoV16RequestSupport.DEFAULT_IOS_VERSION, false, extractPath(url));
        if (host != null && host.contains("doubao.com")) {
            DoubaoV16RequestSupport.addDeviceContextHeaders(completeHeaders,
                DoubaoV16RequestSupport.DEFAULT_DEVICE_MODEL,
                DoubaoV16RequestSupport.DEFAULT_IOS_VERSION);
        }

        request.setHeaders(completeHeaders);
        log.info("[UNIDBG-TRACE][Unified][DONE] totalHeaders={} totalElapsedMs={}",
            completeHeaders.size(), System.currentTimeMillis() - t0);
        return request;
    }

    public Map<String, String> generateGorgonOnly(String url, String body) throws Exception {
        byte[] bodyBytes = body != null ? body.getBytes(StandardCharsets.UTF_8) : new byte[0];
        return gorgonServiceWorker.getGorgon(url, bodyBytes).get();
    }

    public String encryptLocation(Map<String, Object> locationData) throws Exception {
        String locationJson = OBJECT_MAPPER.writeValueAsString(
            locationData != null ? locationData : new HashMap<String, Object>()
        );
        return locationEncryptService.base64StringWithDictionary(locationJson);
    }

    public boolean isEngineReady() {
        return graceIpaEngine != null && graceIpaEngine.isReady();
    }

    public Map<String, Object> getEngineDiagnostics() {
        if (graceIpaEngine == null) {
            Map<String, Object> empty = new LinkedHashMap<>();
            empty.put("ipaAvailable", false);
            empty.put("emulatorLoaded", false);
            empty.put("ready", false);
            empty.put("needsRestart", false);
            empty.put("maxRequests", 0L);
            return empty;
        }
        return graceIpaEngine.getRuntimeDiagnostics();
    }

    private String getCurrentDateTime() {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'");
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(new Date());
    }

    private String extractHost(String url) {
        try {
            URI u = URI.create(url);
            if (u.getHost() != null && !u.getHost().isEmpty()) {
                return u.getPort() > 0 ? u.getHost() + ":" + u.getPort() : u.getHost();
            }
        } catch (Exception ignored) {
        }
        return "api.doubao.com";
    }

    private String extractPath(String url) {
        try {
            URI u = URI.create(url);
            String path = u.getRawPath();
            return (path == null || path.isEmpty()) ? "/" : path;
        } catch (Exception e) {
            return "/";
        }
    }

    static Map<String, String> extractQueryParams(String url) {
        Map<String, String> params = new LinkedHashMap<>();
        try {
            URI u = URI.create(url);
            String rawQuery = u.getRawQuery();
            if (rawQuery != null && !rawQuery.isEmpty()) {
                for (String pair : rawQuery.split("&")) {
                    if (pair.isEmpty()) {
                        continue;
                    }
                    String[] kv = pair.split("=", 2);
                    String rawKey = kv[0];
                    String rawVal = kv.length > 1 ? kv[1] : "";
                    String key = percentDecode(rawKey);
                    String val = percentDecode(rawVal);
                    params.put(key, val);
                }
            }
        } catch (Exception ignored) {
        }
        return params;
    }

    private static String percentDecode(String raw) {
        try {
            return URLDecoder.decode(raw.replace("+", "%2B"), "UTF-8");
        } catch (Exception e) {
            return raw;
        }
    }

    public static class DoubaoRequest {
        private String url;
        private String body;
        private String locinfo;
        private Map<String, String> gorgonHeaders;
        private String authorization;
        private Map<String, String> headers;

        public String getUrl() { return url; }
        public void setUrl(String url) { this.url = url; }

        public String getBody() { return body; }
        public void setBody(String body) { this.body = body; }

        public String getLocinfo() { return locinfo; }
        public void setLocinfo(String locinfo) { this.locinfo = locinfo; }

        public Map<String, String> getGorgonHeaders() { return gorgonHeaders; }
        public void setGorgonHeaders(Map<String, String> gorgonHeaders) {
            this.gorgonHeaders = gorgonHeaders;
        }

        public String getAuthorization() { return authorization; }
        public void setAuthorization(String authorization) {
            this.authorization = authorization;
        }

        public Map<String, String> getHeaders() { return headers; }
        public void setHeaders(Map<String, String> headers) { this.headers = headers; }

        private static String shellQuote(String s) {
            if (s == null) {
                return "";
            }
            return s.replace("'", "'\\''");
        }

        public String toCurlCommand() {
            StringBuilder curl = new StringBuilder();
            curl.append("curl -X POST '").append(shellQuote(url)).append("' \\\n");

            if (headers != null) {
                headers.forEach((key, value) ->
                    curl.append("  -H '").append(shellQuote(key)).append(": ").append(shellQuote(value)).append("' \\\n")
                );
            }

            if (body != null) {
                curl.append("  -d '").append(shellQuote(body)).append("'");
            }

            return curl.toString();
        }

        public Map<String, Object> toMap() {
            Map<String, Object> map = new HashMap<>();
            map.put("url", url);
            map.put("body", body);
            map.put("locinfo", locinfo);
            map.put("headers", headers);
            return map;
        }
    }
}
