package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * TTTopSignature 服务 - AWS Signature V4 实现
 */
@Service
public class TTTopSignatureService {

    private static final Logger log = LoggerFactory.getLogger(TTTopSignatureService.class);
    private static final String ALGORITHM = "AWS4-HMAC-SHA256";

    private static final class Config {
        final String serviceName;
        final String regionName;
        final String accessKey;
        final String secretKey;

        Config(String serviceName, String regionName, String accessKey, String secretKey) {
            this.serviceName = serviceName;
            this.regionName = regionName;
            this.accessKey = accessKey;
            this.secretKey = secretKey;
        }
    }

    private volatile Config config = new Config(
        "execute-api",
        "cn-north-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    );

    public String generateSignature(String method, String uri,
                                    Map<String, String> queryParams,
                                    Map<String, String> headers,
                                    String payload,
                                    String dateTime) {
        if (dateTime == null || dateTime.length() < 8) {
            throw new IllegalArgumentException("dateTime must be in ISO8601 basic format (e.g. 20260809T025959Z)");
        }
        Config cfg = this.config;
        TreeMap<String, String> normalizedHeaders = normalizeHeaders(headers);
        return generateSignatureInternal(cfg, method, uri, queryParams, normalizedHeaders, payload, dateTime);
    }

    public String generateAuthorizationHeader(String method, String uri,
                                              Map<String, String> queryParams,
                                              Map<String, String> headers,
                                              String payload,
                                              String dateTime) {
        if (dateTime == null || dateTime.length() < 8) {
            throw new IllegalArgumentException("dateTime must be in ISO8601 basic format (e.g. 20260809T025959Z)");
        }
        Config cfg = this.config;
        TreeMap<String, String> normalizedHeaders = normalizeHeaders(headers);
        String dateStamp = dateTime.substring(0, 8);
        String signature = generateSignatureInternal(cfg, method, uri, queryParams, normalizedHeaders, payload, dateTime);

        String credentialScope = dateStamp + "/" + cfg.regionName + "/" + cfg.serviceName + "/aws4_request";
        String signedHeaders = getSignedHeadersString(normalizedHeaders);
        log.debug("[AWS-V4] signed method={} uri={} scope={} signedHeaders={} payloadLen={}",
            method, uri, credentialScope, signedHeaders, payload != null ? payload.length() : 0);

        return String.format("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
            ALGORITHM, cfg.accessKey, credentialScope, signedHeaders, signature);
    }

    private String generateSignatureInternal(Config cfg, String method, String uri,
                                             Map<String, String> queryParams,
                                             TreeMap<String, String> normalizedHeaders,
                                             String payload,
                                             String dateTime) {
        try {
            String safeMethod = (method == null || method.trim().isEmpty()) ? "POST" : method.trim().toUpperCase();
            String safeUri = (uri == null || uri.isEmpty()) ? "/" : uri;
            String safePayload = payload != null ? payload : "";

            String canonicalRequest = prepareCanonicalRequest(
                safeMethod, safeUri, queryParams, normalizedHeaders, safePayload
            );
            String dateStamp = dateTime.substring(0, 8);
            String stringToSign = prepareStringToSign(cfg, canonicalRequest, dateTime, dateStamp);
            return calculateSignature(cfg, stringToSign, dateStamp);
        } catch (Exception e) {
            throw new RuntimeException("生成签名失败", e);
        }
    }

    /**
     * 统一将头部键名规范化为小写并按字典序排列，确保 CanonicalHeaders 与 SignedHeaders 顺序严格一致。
     */
    private TreeMap<String, String> normalizeHeaders(Map<String, String> headers) {
        TreeMap<String, String> normalized = new TreeMap<>();
        if (headers == null) {
            return normalized;
        }
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey() == null) {
                continue;
            }
            String key = entry.getKey().trim().toLowerCase();
            String value = entry.getValue() != null
                ? entry.getValue().trim().replaceAll("\\s+", " ")
                : "";
            normalized.merge(key, value, (oldVal, newVal) -> oldVal + "," + newVal);
        }
        return normalized;
    }

    private String prepareCanonicalRequest(String method, String uri,
                                           Map<String, String> queryParams,
                                           TreeMap<String, String> normalizedHeaders,
                                           String payload) throws Exception {
        String canonicalURI = uri.isEmpty() ? "/" : uri;
        String canonicalQueryString = getCanonicalQueryString(queryParams);
        String canonicalHeaders = getCanonicalHeaders(normalizedHeaders);
        String signedHeaders = getSignedHeadersString(normalizedHeaders);
        String hashedPayload = sha256Hex(payload);

        return String.format("%s\n%s\n%s\n%s\n%s\n%s",
            method, canonicalURI, canonicalQueryString,
            canonicalHeaders, signedHeaders, hashedPayload);
    }

    private String prepareStringToSign(Config cfg, String canonicalRequest, String dateTime, String dateStamp)
            throws Exception {
        String credentialScope = dateStamp + "/" + cfg.regionName + "/" + cfg.serviceName + "/aws4_request";
        String hashedCanonicalRequest = sha256Hex(canonicalRequest);

        return String.format("%s\n%s\n%s\n%s",
            ALGORITHM, dateTime, credentialScope, hashedCanonicalRequest);
    }

    private String calculateSignature(Config cfg, String stringToSign, String dateStamp) throws Exception {
        byte[] kDate = hmacSHA256(("AWS4" + cfg.secretKey).getBytes(StandardCharsets.UTF_8), dateStamp);
        byte[] kRegion = hmacSHA256(kDate, cfg.regionName);
        byte[] kService = hmacSHA256(kRegion, cfg.serviceName);
        byte[] kSigning = hmacSHA256(kService, "aws4_request");
        byte[] signature = hmacSHA256(kSigning, stringToSign);
        return bytesToHex(signature);
    }

    private String getCanonicalQueryString(Map<String, String> params) {
        if (params == null || params.isEmpty()) {
            return "";
        }
        return params.entrySet().stream()
            .filter(e -> e.getKey() != null)
            .map(e -> new String[]{
                urlEncode(e.getKey()),
                urlEncode(e.getValue() != null ? e.getValue() : "")
            })
            .sorted((a, b) -> {
                int cmp = a[0].compareTo(b[0]);
                return cmp != 0 ? cmp : a[1].compareTo(b[1]);
            })
            .map(pair -> pair[0] + "=" + pair[1])
            .collect(Collectors.joining("&"));
    }

    private String getCanonicalHeaders(TreeMap<String, String> normalizedHeaders) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : normalizedHeaders.entrySet()) {
            sb.append(entry.getKey()).append(':').append(entry.getValue()).append('\n');
        }
        return sb.toString();
    }

    private String getSignedHeadersString(TreeMap<String, String> normalizedHeaders) {
        if (normalizedHeaders == null || normalizedHeaders.isEmpty()) {
            return "";
        }
        return String.join(";", normalizedHeaders.keySet());
    }

    private String sha256Hex(String data) throws Exception {
        String safe = data != null ? data : "";
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(safe.getBytes(StandardCharsets.UTF_8));
        return bytesToHex(hash);
    }

    private byte[] hmacSHA256(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private String urlEncode(String value) {
        try {
            return java.net.URLEncoder.encode(value, "UTF-8")
                .replace("+", "%20")
                .replace("*", "%2A")
                .replace("%7E", "~");
        } catch (Exception e) {
            return value;
        }
    }

    public synchronized void updateConfig(String accessKey, String secretKey, String regionName, String serviceName) {
        Config cur = this.config;
        String nextAccessKey = (accessKey != null && !accessKey.isEmpty()) ? accessKey : cur.accessKey;
        String nextSecretKey = (secretKey != null && !secretKey.isEmpty()) ? secretKey : cur.secretKey;
        String nextRegionName = (regionName != null && !regionName.isEmpty()) ? regionName : cur.regionName;
        String nextServiceName = (serviceName != null && !serviceName.isEmpty()) ? serviceName : cur.serviceName;
        this.config = new Config(nextServiceName, nextRegionName, nextAccessKey, nextSecretKey);
        log.info("[AWS-V4] config updated region={} service={} accessKeyUpdated={} secretKeyUpdated={}",
            nextRegionName, nextServiceName,
            accessKey != null && !accessKey.isEmpty(),
            secretKey != null && !secretKey.isEmpty());
    }

    public synchronized void setAccessKey(String accessKey) {
        if (accessKey != null && !accessKey.isEmpty()) {
            Config cur = this.config;
            this.config = new Config(cur.serviceName, cur.regionName, accessKey, cur.secretKey);
        }
    }

    public synchronized void setSecretKey(String secretKey) {
        if (secretKey != null && !secretKey.isEmpty()) {
            Config cur = this.config;
            this.config = new Config(cur.serviceName, cur.regionName, cur.accessKey, secretKey);
        }
    }

    public synchronized void setRegionName(String regionName) {
        if (regionName != null && !regionName.isEmpty()) {
            Config cur = this.config;
            this.config = new Config(cur.serviceName, regionName, cur.accessKey, cur.secretKey);
        }
    }

    public synchronized void setServiceName(String serviceName) {
        if (serviceName != null && !serviceName.isEmpty()) {
            Config cur = this.config;
            this.config = new Config(serviceName, cur.regionName, cur.accessKey, cur.secretKey);
        }
    }
}
