package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * 对外真实 HTTP 请求客户端（基于 JDK HttpURLConnection，支持二进制请求体、GZIP 解压与超时控制）。
 */
@Service
public class OutboundHttpClientService {
    private static final Logger log = LoggerFactory.getLogger(OutboundHttpClientService.class);

    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
    private static final int DEFAULT_READ_TIMEOUT_MS = 65_000;
    private static final int MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

    public OutboundResponse send(String method, String targetUrl, Map<String, String> headers, byte[] body)
            throws IOException {
        String safeMethod = (method == null || method.trim().isEmpty()) ? "POST" : method.trim().toUpperCase();
        byte[] safeBody = body != null ? body : new byte[0];
        long t0 = System.currentTimeMillis();

        log.info("[OUTBOUND-HTTP][REQ] method={} url={} headerCount={} bodyBytes={}",
            safeMethod, targetUrl, headers != null ? headers.size() : 0, safeBody.length);

        HttpURLConnection conn = (HttpURLConnection) new URL(targetUrl).openConnection();
        try {
            conn.setRequestMethod(safeMethod);
            conn.setConnectTimeout(DEFAULT_CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(DEFAULT_READ_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);

            if (headers != null) {
                for (Map.Entry<String, String> entry : headers.entrySet()) {
                    if (entry.getKey() != null && entry.getValue() != null) {
                        // HttpURLConnection 自动计算 Content-Length，跳过手动设置的 Host（JDK 默认限制）外其余全部透传
                        if ("host".equalsIgnoreCase(entry.getKey())) {
                            continue;
                        }
                        conn.setRequestProperty(entry.getKey(), entry.getValue());
                    }
                }
            }

            if ("POST".equals(safeMethod) || "PUT".equals(safeMethod) || "PATCH".equals(safeMethod)) {
                conn.setDoOutput(true);
                try (OutputStream os = conn.getOutputStream()) {
                    if (safeBody.length > 0) {
                        os.write(safeBody);
                    }
                    os.flush();
                }
            }

            int status = conn.getResponseCode();
            Map<String, String> respHeaders = new LinkedHashMap<>();
            Map<String, List<String>> rawHeaders = conn.getHeaderFields();
            if (rawHeaders != null) {
                for (Map.Entry<String, List<String>> e : rawHeaders.entrySet()) {
                    if (e.getKey() != null && e.getValue() != null && !e.getValue().isEmpty()) {
                        respHeaders.put(e.getKey(), String.join(", ", e.getValue()));
                    }
                }
            }

            InputStream rawStream = (status >= 200 && status < 400)
                ? conn.getInputStream()
                : conn.getErrorStream();

            byte[] respBytes = new byte[0];
            if (rawStream != null) {
                String contentEncoding = conn.getContentEncoding();
                try (InputStream closeable = decodeResponseStream(rawStream, contentEncoding)) {
                    respBytes = readBounded(closeable, MAX_RESPONSE_BYTES);
                }
            }

            long elapsedMs = System.currentTimeMillis() - t0;
            log.info("[OUTBOUND-HTTP][RESP] method={} url={} status={} respBytes={} elapsedMs={}",
                safeMethod, targetUrl, status, respBytes.length, elapsedMs);

            return new OutboundResponse(status, respHeaders, respBytes, elapsedMs);
        } finally {
            conn.disconnect();
        }
    }

    static InputStream decodeResponseStream(InputStream rawStream, String contentEncoding) throws IOException {
        if (contentEncoding == null || contentEncoding.trim().isEmpty()) {
            return rawStream;
        }
        String enc = contentEncoding.trim().toLowerCase();
        if ("gzip".equals(enc)) {
            return new GZIPInputStream(rawStream);
        }
        if ("deflate".equals(enc)) {
            return new InflaterInputStream(rawStream);
        }
        return rawStream;
    }

    private static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) {
                throw new IOException("Upstream response exceeds " + maxBytes + " bytes");
            }
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    public static class OutboundResponse {
        private final int status;
        private final Map<String, String> headers;
        private final byte[] bodyBytes;
        private final long durationMs;

        public OutboundResponse(int status, Map<String, String> headers, byte[] bodyBytes, long durationMs) {
            this.status = status;
            this.headers = headers;
            this.bodyBytes = bodyBytes != null ? bodyBytes : new byte[0];
            this.durationMs = durationMs;
        }

        public int getStatus() {
            return status;
        }

        public Map<String, String> getHeaders() {
            return headers;
        }

        public byte[] getBodyBytes() {
            return bodyBytes;
        }

        public String getBodyText() {
            return new String(bodyBytes, StandardCharsets.UTF_8);
        }

        public long getDurationMs() {
            return durationMs;
        }

        public Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("status", status);
            map.put("headers", headers);
            map.put("body", getBodyText());
            map.put("bodyBase64", Base64.getEncoder().encodeToString(bodyBytes));
            map.put("bodyBytes", bodyBytes.length);
            map.put("duration_ms", durationMs);
            return map;
        }
    }
}
