package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * 对外真实 HTTP 请求客户端（基于 JDK HttpURLConnection，支持二进制请求体、GZIP 解压、HTTP/SOCKS5 代理与超时控制）。
 */
@Service
public class OutboundHttpClientService {
    private static final Logger log = LoggerFactory.getLogger(OutboundHttpClientService.class);

    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
    private static final int DEFAULT_READ_TIMEOUT_MS = 65_000;
    static final int MAX_RESPONSE_BODY_BYTES = 32 * 1024 * 1024;

    static void validateHeaderNameAndValue(String name, String value) {
        if (containsCrlf(name)) {
            throw new IllegalArgumentException("HTTP 请求头名称包含非法换行符 (CRLF)");
        }
        if (containsCrlf(value)) {
            throw new IllegalArgumentException("HTTP 请求头值包含非法换行符 (CRLF): " + name);
        }
    }

    static void validateHeaders(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return;
        }
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey() != null || entry.getValue() != null) {
                validateHeaderNameAndValue(entry.getKey(), entry.getValue());
            }
        }
    }

    private static boolean containsCrlf(String s) {
        if (s == null) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\r' || c == '\n') {
                return true;
            }
        }
        return false;
    }

    public OutboundResponse send(String method, String targetUrl, Map<String, String> headers, byte[] body)
            throws IOException {
        return send(method, targetUrl, headers, body, null);
    }

    public OutboundResponse send(String method, String targetUrl, Map<String, String> headers, byte[] body, String proxySpec)
            throws IOException {
        if (containsCrlf(method)) {
            throw new IllegalArgumentException("HTTP 方法包含非法换行符 (CRLF)");
        }
        String safeMethod = (method == null || method.trim().isEmpty()) ? "POST" : method.trim().toUpperCase();
        validateHeaders(headers);
        byte[] safeBody = body != null ? body : new byte[0];
        String effectiveProxy = resolveEffectiveProxy(proxySpec);
        ParsedProxy parsedProxy = parseProxy(effectiveProxy);
        long t0 = System.currentTimeMillis();

        log.info("[OUTBOUND-HTTP][REQ] method={} url={} headerCount={} bodyBytes={} proxy={}",
            safeMethod, targetUrl, headers != null ? headers.size() : 0, safeBody.length,
            parsedProxy != null ? parsedProxy.maskedLabel : "direct");

        // SOCKS5 代理走远端域名解析（ATYP=0x03，等价 curl --socks5-hostname），避免 JDK 本地 DNS 解析到 Fake-IP(198.18.x.x) 被代理拒连
        if (parsedProxy != null && parsedProxy.proxy.type() == Proxy.Type.SOCKS) {
            return sendViaSocks5(safeMethod, targetUrl, headers, safeBody, parsedProxy, t0);
        }

        URL urlObj = new URL(targetUrl);
        HttpURLConnection conn = parsedProxy != null
            ? (HttpURLConnection) urlObj.openConnection(parsedProxy.proxy)
            : (HttpURLConnection) urlObj.openConnection();
        try {
            conn.setRequestMethod(safeMethod);
            conn.setConnectTimeout(DEFAULT_CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(DEFAULT_READ_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);

            if (parsedProxy != null && parsedProxy.basicAuthHeader != null
                    && parsedProxy.proxy.type() == Proxy.Type.HTTP) {
                conn.setRequestProperty("Proxy-Authorization", parsedProxy.basicAuthHeader);
            }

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
                    respBytes = readAll(closeable);
                }
            }

            long elapsedMs = System.currentTimeMillis() - t0;
            log.info("[OUTBOUND-HTTP][RESP] method={} url={} status={} respBytes={} elapsedMs={} proxy={}",
                safeMethod, targetUrl, status, respBytes.length, elapsedMs,
                parsedProxy != null ? parsedProxy.maskedLabel : "direct");

            return new OutboundResponse(status, respHeaders, respBytes, elapsedMs);
        } finally {
            conn.disconnect();
        }
    }

    public static String maskProxySpec(String proxySpec) {
        String effective = resolveEffectiveProxy(proxySpec);
        if (effective == null) {
            return null;
        }
        try {
            ParsedProxy parsed = parseProxy(effective);
            return parsed != null ? parsed.maskedLabel : null;
        } catch (IllegalArgumentException e) {
            return "<invalid-proxy>";
        }
    }

    private static String resolveEffectiveProxy(String proxySpec) {
        if (proxySpec != null && !proxySpec.trim().isEmpty()) {
            String trimmed = proxySpec.trim();
            if ("direct".equalsIgnoreCase(trimmed) || "none".equalsIgnoreCase(trimmed)) {
                return null;
            }
            return trimmed;
        }
        String env = System.getenv("UNIDBG_OUTBOUND_PROXY");
        if (env != null && !env.trim().isEmpty()) {
            return env.trim();
        }
        String prop = System.getProperty("unidbg.outbound.proxy");
        if (prop != null && !prop.trim().isEmpty()) {
            return prop.trim();
        }
        return null;
    }

    static ParsedProxy parseProxy(String proxySpec) {
        if (proxySpec == null || proxySpec.trim().isEmpty()) {
            return null;
        }
        String normalized = proxySpec.trim();
        if (!normalized.contains("://")) {
            normalized = "http://" + normalized;
        }
        URI uri;
        try {
            uri = URI.create(normalized);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("代理地址格式非法: " + proxySpec, e);
        }
        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase() : "http";
        String host = uri.getHost();
        int port = uri.getPort();
        if (host == null || host.isEmpty() || port <= 0 || port > 65535) {
            throw new IllegalArgumentException("代理地址缺少合法 host:port: " + proxySpec);
        }
        Proxy.Type type;
        if ("socks5".equals(scheme) || "socks5h".equals(scheme) || "socks".equals(scheme) || "socks4".equals(scheme)) {
            type = Proxy.Type.SOCKS;
        } else if ("http".equals(scheme) || "https".equals(scheme)) {
            type = Proxy.Type.HTTP;
        } else {
            throw new IllegalArgumentException("不支持的代理协议: " + scheme + "（仅支持 http/https/socks5）");
        }
        String basicAuth = null;
        String username = null;
        String password = null;
        String userInfo = uri.getUserInfo();
        if (userInfo != null && !userInfo.isEmpty()) {
            basicAuth = "Basic " + Base64.getEncoder().encodeToString(userInfo.getBytes(StandardCharsets.UTF_8));
            int colon = userInfo.indexOf(':');
            if (colon >= 0) {
                username = userInfo.substring(0, colon);
                password = userInfo.substring(colon + 1);
            } else {
                username = userInfo;
                password = "";
            }
        }
        String masked = scheme + "://" + host + ":" + port;
        return new ParsedProxy(new Proxy(type, new InetSocketAddress(host, port)), host, port, masked, basicAuth, username, password);
    }

    private OutboundResponse sendViaSocks5(String method, String targetUrl, Map<String, String> headers,
                                           byte[] body, ParsedProxy proxyInfo, long t0) throws IOException {
        URL urlObj = new URL(targetUrl);
        boolean isHttps = "https".equalsIgnoreCase(urlObj.getProtocol());
        String targetHost = urlObj.getHost();
        int targetPort = urlObj.getPort() > 0 ? urlObj.getPort() : (isHttps ? 443 : 80);
        String requestTarget = (urlObj.getPath() == null || urlObj.getPath().isEmpty()) ? "/" : urlObj.getPath();
        if (urlObj.getQuery() != null && !urlObj.getQuery().isEmpty()) {
            requestTarget = requestTarget + "?" + urlObj.getQuery();
        }

        Socket rawSocket = new Socket();
        Socket ioSocket = rawSocket;
        try {
            rawSocket.connect(new InetSocketAddress(proxyInfo.host, proxyInfo.port), DEFAULT_CONNECT_TIMEOUT_MS);
            rawSocket.setSoTimeout(DEFAULT_READ_TIMEOUT_MS);

            OutputStream rawOut = rawSocket.getOutputStream();
            DataInputStream rawIn = new DataInputStream(rawSocket.getInputStream());

            // 1. SOCKS5 greeting (RFC 1928)
            boolean hasAuth = proxyInfo.username != null;
            if (hasAuth) {
                rawOut.write(new byte[]{0x05, 0x02, 0x00, 0x02});
            } else {
                rawOut.write(new byte[]{0x05, 0x01, 0x00});
            }
            rawOut.flush();
            int ver = rawIn.readUnsignedByte();
            int methodSelected = rawIn.readUnsignedByte();
            if (ver != 0x05) {
                throw new IOException("SOCKS5 协议版本异常: " + ver);
            }
            if (methodSelected == 0x02) {
                if (!hasAuth) {
                    throw new IOException("SOCKS5 代理要求用户名密码认证");
                }
                byte[] uBytes = proxyInfo.username.getBytes(StandardCharsets.UTF_8);
                byte[] pBytes = (proxyInfo.password != null ? proxyInfo.password : "").getBytes(StandardCharsets.UTF_8);
                ByteArrayOutputStream authBuf = new ByteArrayOutputStream();
                authBuf.write(0x01);
                authBuf.write(uBytes.length);
                authBuf.write(uBytes);
                authBuf.write(pBytes.length);
                authBuf.write(pBytes);
                rawOut.write(authBuf.toByteArray());
                rawOut.flush();
                rawIn.readUnsignedByte(); // auth version
                int authStatus = rawIn.readUnsignedByte();
                if (authStatus != 0x00) {
                    throw new IOException("SOCKS5 认证失败: status=" + authStatus);
                }
            } else if (methodSelected != 0x00) {
                throw new IOException("SOCKS5 不支持的认证方式: " + methodSelected);
            }

            // 2. SOCKS5 CONNECT with ATYP=0x03 (remote DNS resolution)
            byte[] hostBytes = targetHost.getBytes(StandardCharsets.UTF_8);
            if (hostBytes.length > 255) {
                throw new IOException("目标域名过长: " + targetHost);
            }
            ByteArrayOutputStream reqBuf = new ByteArrayOutputStream();
            reqBuf.write(0x05); // VER
            reqBuf.write(0x01); // CMD=CONNECT
            reqBuf.write(0x00); // RSV
            reqBuf.write(0x03); // ATYP=DOMAINNAME
            reqBuf.write(hostBytes.length);
            reqBuf.write(hostBytes);
            reqBuf.write((targetPort >> 8) & 0xFF);
            reqBuf.write(targetPort & 0xFF);
            rawOut.write(reqBuf.toByteArray());
            rawOut.flush();

            int repVer = rawIn.readUnsignedByte();
            int repCode = rawIn.readUnsignedByte();
            rawIn.readUnsignedByte(); // RSV
            int atyp = rawIn.readUnsignedByte();
            if (repVer != 0x05 || repCode != 0x00) {
                throw new IOException("SOCKS5 CONNECT 失败: ver=" + repVer + " rep=" + repCode);
            }
            if (atyp == 0x01) {
                rawIn.readFully(new byte[4]);
            } else if (atyp == 0x03) {
                int len = rawIn.readUnsignedByte();
                rawIn.readFully(new byte[len]);
            } else if (atyp == 0x04) {
                rawIn.readFully(new byte[16]);
            }
            rawIn.readFully(new byte[2]); // BND.PORT

            // 3. Upgrade to TLS with SNI if HTTPS
            if (isHttps) {
                SSLSocketFactory sslFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket sslSocket = (SSLSocket) sslFactory.createSocket(rawSocket, targetHost, targetPort, true);
                SSLParameters params = sslSocket.getSSLParameters();
                params.setServerNames(Collections.singletonList(new SNIHostName(targetHost)));
                params.setEndpointIdentificationAlgorithm("HTTPS");
                sslSocket.setSSLParameters(params);
                sslSocket.startHandshake();
                ioSocket = sslSocket;
            }

            // 4. Write HTTP/1.1 request
            if (containsCrlf(requestTarget) || containsCrlf(targetHost)) {
                throw new IllegalArgumentException("HTTP 请求目标或 Host 包含非法换行符 (CRLF)");
            }
            validateHeaders(headers);
            StringBuilder httpReq = new StringBuilder();
            httpReq.append(method).append(' ').append(requestTarget).append(" HTTP/1.1\r\n");
            String hostHeader = (urlObj.getPort() > 0 && urlObj.getPort() != (isHttps ? 443 : 80))
                ? (targetHost + ":" + urlObj.getPort())
                : targetHost;
            httpReq.append("Host: ").append(hostHeader).append("\r\n");
            httpReq.append("Connection: close\r\n");
            boolean hasBodyMethod = "POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method);
            if (headers != null) {
                for (Map.Entry<String, String> entry : headers.entrySet()) {
                    if (entry.getKey() == null || entry.getValue() == null) {
                        continue;
                    }
                    String lower = entry.getKey().toLowerCase();
                    if ("host".equals(lower) || "connection".equals(lower) || "content-length".equals(lower)) {
                        continue;
                    }
                    httpReq.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
                }
            }
            if (hasBodyMethod) {
                httpReq.append("Content-Length: ").append(body.length).append("\r\n");
            }
            httpReq.append("\r\n");

            OutputStream out = ioSocket.getOutputStream();
            out.write(httpReq.toString().getBytes(StandardCharsets.ISO_8859_1));
            if (hasBodyMethod && body.length > 0) {
                out.write(body);
            }
            out.flush();

            // 5. Read HTTP/1.1 response
            BufferedInputStream in = new BufferedInputStream(ioSocket.getInputStream());
            String statusLine = readHttpLine(in);
            if (statusLine == null || statusLine.isEmpty()) {
                throw new IOException("SOCKS5 上游未返回 HTTP 状态行");
            }
            int status = parseHttpStatusCode(statusLine);
            Map<String, List<String>> multiHeaders = new LinkedHashMap<>();
            String line;
            while ((line = readHttpLine(in)) != null && !line.isEmpty()) {
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String k = line.substring(0, colon).trim();
                    String v = line.substring(colon + 1).trim();
                    String existingKey = null;
                    for (String ek : multiHeaders.keySet()) {
                        if (ek.equalsIgnoreCase(k)) {
                            existingKey = ek;
                            break;
                        }
                    }
                    String storeKey = existingKey != null ? existingKey : k;
                    multiHeaders.computeIfAbsent(storeKey, ignored -> new ArrayList<>()).add(v);
                }
            }

            Map<String, String> respHeaders = new LinkedHashMap<>();
            String contentEncoding = null;
            String transferEncoding = null;
            long contentLength = -1L;
            for (Map.Entry<String, List<String>> e : multiHeaders.entrySet()) {
                String joined = String.join(", ", e.getValue());
                respHeaders.put(e.getKey(), joined);
                if ("content-encoding".equalsIgnoreCase(e.getKey())) {
                    contentEncoding = joined;
                } else if ("transfer-encoding".equalsIgnoreCase(e.getKey())) {
                    transferEncoding = joined;
                } else if ("content-length".equalsIgnoreCase(e.getKey())) {
                    try {
                        contentLength = Long.parseLong(e.getValue().get(0).trim());
                    } catch (NumberFormatException ignored) {
                    }
                }
            }

            byte[] rawBodyBytes;
            if (transferEncoding != null && transferEncoding.toLowerCase().contains("chunked")) {
                rawBodyBytes = readChunkedBody(in);
            } else if (contentLength >= 0L) {
                if (contentLength > MAX_RESPONSE_BODY_BYTES) {
                    throw new IOException("响应 Content-Length 超过上限 " + MAX_RESPONSE_BODY_BYTES + " 字节: " + contentLength);
                }
                rawBodyBytes = readExactBytes(in, (int) contentLength);
            } else {
                rawBodyBytes = readAll(in);
            }

            byte[] respBytes = rawBodyBytes;
            if (rawBodyBytes.length > 0 && contentEncoding != null && !contentEncoding.trim().isEmpty()) {
                try (InputStream decoded = decodeResponseStream(new ByteArrayInputStream(rawBodyBytes), contentEncoding)) {
                    respBytes = readAll(decoded);
                }
            }

            long elapsedMs = System.currentTimeMillis() - t0;
            log.info("[OUTBOUND-HTTP][RESP] method={} url={} status={} respBytes={} elapsedMs={} proxy={}",
                method, targetUrl, status, respBytes.length, elapsedMs, proxyInfo.maskedLabel);
            return new OutboundResponse(status, respHeaders, respBytes, elapsedMs);
        } finally {
            try {
                ioSocket.close();
            } catch (IOException ignored) {
            }
            if (ioSocket != rawSocket) {
                try {
                    rawSocket.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static String readHttpLine(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int prev = -1;
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') {
                byte[] arr = bos.toByteArray();
                int len = (prev == '\r' && arr.length > 0) ? arr.length - 1 : arr.length;
                return new String(arr, 0, len, StandardCharsets.ISO_8859_1);
            }
            bos.write(b);
            prev = b;
        }
        return bos.size() == 0 ? null : new String(bos.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    private static int parseHttpStatusCode(String statusLine) throws IOException {
        String[] parts = statusLine.trim().split("\\s+");
        if (parts.length < 2) {
            throw new IOException("非法 HTTP 状态行: " + statusLine);
        }
        try {
            return Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            throw new IOException("无法解析 HTTP 状态码: " + statusLine, e);
        }
    }

    static byte[] readChunkedBody(InputStream in) throws IOException {
        return readChunkedBody(in, MAX_RESPONSE_BODY_BYTES);
    }

    static byte[] readChunkedBody(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        long totalBytes = 0L;
        while (true) {
            String sizeLine = readHttpLine(in);
            if (sizeLine == null) {
                break;
            }
            int semi = sizeLine.indexOf(';');
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            if (hex.isEmpty()) {
                continue;
            }
            long chunkSize;
            try {
                chunkSize = Long.parseLong(hex, 16);
            } catch (NumberFormatException e) {
                throw new IOException("非法 chunk 长度: " + hex, e);
            }
            if (chunkSize < 0L) {
                throw new IOException("非法负 chunk 长度: " + chunkSize);
            }
            if (chunkSize == 0L) {
                // consume trailing headers until empty line
                String trailer;
                while ((trailer = readHttpLine(in)) != null && !trailer.isEmpty()) {
                    // ignore
                }
                break;
            }
            if (chunkSize > maxBytes || totalBytes + chunkSize > maxBytes) {
                throw new IOException("chunked 响应体超过上限 " + maxBytes + " 字节");
            }
            byte[] chunk = readExactBytes(in, (int) chunkSize);
            totalBytes += chunk.length;
            if (totalBytes > maxBytes) {
                throw new IOException("chunked 响应体超过上限 " + maxBytes + " 字节");
            }
            out.write(chunk);
            readHttpLine(in); // consume CRLF after chunk data
        }
        return out.toByteArray();
    }

    private static byte[] readExactBytes(InputStream in, int length) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(0, length));
        byte[] buf = new byte[Math.min(8192, Math.max(1, length))];
        int remaining = length;
        while (remaining > 0) {
            int n = in.read(buf, 0, Math.min(buf.length, remaining));
            if (n == -1) {
                break;
            }
            out.write(buf, 0, n);
            remaining -= n;
        }
        return out.toByteArray();
    }

    static final class ParsedProxy {
        final Proxy proxy;
        final String host;
        final int port;
        final String maskedLabel;
        final String basicAuthHeader;
        final String username;
        final String password;

        ParsedProxy(Proxy proxy, String host, int port, String maskedLabel,
                    String basicAuthHeader, String username, String password) {
            this.proxy = proxy;
            this.host = host;
            this.port = port;
            this.maskedLabel = maskedLabel;
            this.basicAuthHeader = basicAuthHeader;
            this.username = username;
            this.password = password;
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

    private static byte[] readAll(InputStream in) throws IOException {
        return readAll(in, MAX_RESPONSE_BODY_BYTES);
    }

    static byte[] readAll(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        long total = 0L;
        int n;
        while ((n = in.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) {
                throw new IOException("HTTP 响应体超过上限 " + maxBytes + " 字节");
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
