package com.anjia.unidbgserver.service;

import com.fasterxml.jackson.databind.ObjectMapper;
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
 * 统一加密服务
 * 整合所有豆包加密字段生成功能
 */
@Service
public class UnifiedCryptoService {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    @Autowired
    private LocationEncryptService locationEncryptService;

    @Autowired
    private TTTopSignatureService signatureService;

    @Autowired
    private GorgonServiceWorker gorgonServiceWorker;

    public DoubaoRequest generateCompleteRequest(String url, String body, Map<String, Object> locationData)
            throws Exception {

        String safeBody = body != null ? body : "";

        DoubaoRequest request = new DoubaoRequest();
        request.setUrl(url);
        request.setBody(safeBody);

        // 1. 加密 locinfo（如果提供了位置数据）
        if (locationData != null && !locationData.isEmpty()) {
            String locationJson = OBJECT_MAPPER.writeValueAsString(locationData);
            String encryptedLocinfo = locationEncryptService.encryptLocationData(locationJson);
            request.setLocinfo(encryptedLocinfo);
        }

        // 2. 生成 Gorgon 签名族
        byte[] bodyBytes = safeBody.getBytes(StandardCharsets.UTF_8);
        Map<String, String> gorgonHeaders = gorgonServiceWorker.getGorgon(url, bodyBytes).get();
        request.setGorgonHeaders(gorgonHeaders);

        // 3. 生成 AWS V4 签名
        String dateTime = getCurrentDateTime();
        String host = extractHost(url);
        String contentType = "application/json; charset=utf-8";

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

        // 4. 组装完整的请求头（必须包含参与 SignedHeaders 的 host / content-type / x-date）
        Map<String, String> completeHeaders = new LinkedHashMap<>();
        completeHeaders.putAll(gorgonHeaders);
        completeHeaders.put("Host", host);
        completeHeaders.put("x-date", dateTime);
        completeHeaders.put("Authorization", authHeader);
        completeHeaders.put("Content-Type", contentType);
        completeHeaders.put("User-Agent", "Doubao/16.0.0");

        request.setHeaders(completeHeaders);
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
        return locationEncryptService.encryptLocationData(locationJson);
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

    /**
     * 解析原始查询参数并解码一次，保留空值与包含 '='（如 Base64）的参数值，避免后续二次 URL 编码。
     */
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

        public String toCurlCommand() {
            StringBuilder curl = new StringBuilder();
            curl.append("curl -X POST '").append(url).append("' \\\n");

            if (headers != null) {
                headers.forEach((key, value) ->
                    curl.append("  -H '").append(key).append(": ").append(value).append("' \\\n")
                );
            }

            if (body != null) {
                curl.append("  -d '").append(body.replace("'", "'\\''")).append("'");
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
