package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 离线集成测试：验证 Hook Grace+0x134d5fbc 捕获 MetaSec 原生 HTTP POST（/ri/report 与 /sdi/get_token）。
 */
class MssdkNativeCaptureTest {

    private static final String DEFAULT_IPA = "research/豆包-16.3.0.ipa";

    private static File resolveIpaFile() {
        String env = System.getenv("UNIDBG_IPA_PATH");
        String path = System.getProperty("ipa.path",
            (env != null && !env.isEmpty()) ? env : DEFAULT_IPA);
        return new File(path);
    }

    @Test
    void captureMetaSecHttpPostsLocally() throws Exception {
        File ipaFile = resolveIpaFile();
        Assumptions.assumeTrue(ipaFile.isFile(), "缺少本地 IPA: " + ipaFile.getAbsolutePath());

        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaFile.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(false);
        props.setAsync(false);
        props.setOpTimeoutMs(30_000L);

        try (GraceIpaEngine engine = new GraceIpaEngine(props)) {
            java.util.Map<String, String> signBefore = engine.generateNativeSecurityHeaders(
                "https://api-normal.doubao.com/service/2/device_register/?aid=482431",
                new byte[]{1, 2, 3});
            System.out.println("[CAP-CHECK] signBefore x-gorgon=" + (signBefore != null ? signBefore.get("x-gorgon") : "null")
                + " degraded=" + GraceIpaEngine.isDegradedSignature(signBefore)
                + " medusaLen=" + (signBefore != null && signBefore.get("x-medusa") != null ? signBefore.get("x-medusa").length() : -1));

            List<GraceIpaEngine.CapturedMsHttpRequest> captured = engine.triggerMsReportAndCapture(
                "3656300820434215", "3656300820438311", "did-iid-update", "");

            GraceIpaEngine.CapturedMsHttpRequest tokenReq = null;
            GraceIpaEngine.CapturedMsHttpRequest reportReq = null;
            for (GraceIpaEngine.CapturedMsHttpRequest req : captured) {
                if (req.url != null && req.url.contains("/sdi/get_token")) {
                    tokenReq = req;
                } else if (req.url != null && req.url.contains("/ri/report")) {
                    reportReq = req;
                }
            }

            assertNotNull(tokenReq, "应捕获到原生 /sdi/get_token POST");
            assertTrue(tokenReq.url.contains("device_id=3656300820434215"), "token URL 应含 device_id");
            assertTrue(tokenReq.url.contains("iid=3656300820438311"), "token URL 应含 iid");
            SecurityRequestWireBuilder.MssdkRequestEnvelope tokenEnv =
                SecurityRequestWireBuilder.parseMssdkRequestEnvelope(tokenReq.body);
            assertEquals(SecurityRequestWireBuilder.MSSDK_MAGIC, tokenEnv.getMagicVersion());
            assertEquals(2L, tokenEnv.getEnvelopeVer());
            assertEquals(Integer.valueOf(2), tokenEnv.getMode());
            assertNotNull(tokenEnv.getCipherBody());
            assertTrue(tokenEnv.getCipherBody().length >= 500,
                "get_token f4 应远大于 48B 截断值，实测=" + tokenEnv.getCipherBody().length);

            assertNotNull(reportReq, "应捕获到原生 /ri/report POST");
            assertTrue(reportReq.url.contains("device_id=3656300820434215"), "report URL 应含 device_id");
            assertTrue(reportReq.url.contains("iid=3656300820438311"), "report URL 应含 iid");
            SecurityRequestWireBuilder.MssdkRequestEnvelope reportEnv =
                SecurityRequestWireBuilder.parseMssdkRequestEnvelope(reportReq.body);
            assertEquals(SecurityRequestWireBuilder.MSSDK_MAGIC, reportEnv.getMagicVersion());
            assertEquals(2L, reportEnv.getEnvelopeVer());
            assertNull(reportEnv.getMode(), "/ri/report 外层信封不含 f3(mode)");
            assertNotNull(reportEnv.getCipherBody());
            assertTrue(reportEnv.getCipherBody().length >= 1000,
                "ri/report f4 应远大于 48B 截断值，实测=" + reportEnv.getCipherBody().length);

            // 验证捕获前后主引擎零污染：x-gorgon 维持 0000 (degraded=false) 且 Badger 正常出包 (>=1200B)
            assertNotNull(signBefore, "捕获前签名不应为空");
            assertEquals(Boolean.FALSE, GraceIpaEngine.isDegradedSignature(signBefore),
                "捕获前签名不应退化: " + signBefore.get("x-gorgon"));

            java.util.Map<String, String> signAfter = engine.generateNativeSecurityHeaders(
                "https://api-normal.doubao.com/chat/completion?device_id=3656300820434215&iid=3656300820438311&aid=482431",
                new byte[]{1, 2, 3});
            System.out.println("[CAP-CHECK] signAfter x-gorgon=" + (signAfter != null ? signAfter.get("x-gorgon") : "null")
                + " degraded=" + GraceIpaEngine.isDegradedSignature(signAfter)
                + " medusaLen=" + (signAfter != null && signAfter.get("x-medusa") != null ? signAfter.get("x-medusa").length() : -1));
            assertNotNull(signAfter, "捕获后签名不应为空");
            assertEquals(Boolean.FALSE, GraceIpaEngine.isDegradedSignature(signAfter),
                "隔离捕获后主引擎 x-gorgon 应保持 0000 不退化: " + signAfter.get("x-gorgon"));

            GraceIpaEngine.BadgerCollectResult badgerRes = engine.generateBadgerPayload(
                "3656300820434215", null, null, null, null, 1, false, 10_000L);
            System.out.println("[CAP-CHECK] badgerRes valid=" + badgerRes.valid
                + " decodedLen=" + badgerRes.decodedLen
                + " head8=" + badgerRes.head8Hex
                + " err=" + badgerRes.error);
            assertTrue(badgerRes.valid, "隔离捕获后主引擎 Badger 载荷应保持有效, err=" + badgerRes.error);
            assertTrue(badgerRes.decodedLen >= 1000, "Badger decodedLen 应 >= 1000, 实测=" + badgerRes.decodedLen);
        }
    }

    @Test
    void captureWithLoopbackRelayAndFreshSeedInjectsResponseIntoX3() throws Exception {
        File ipaFile = resolveIpaFile();
        Assumptions.assumeTrue(ipaFile.isFile(), "缺少本地 IPA: " + ipaFile.getAbsolutePath());

        // 真机抓包 HAR #67 (/sdi/get_token 76B) 与 HAR #70 (/ri/report 56B) 真实 Protobuf 响应样本
        final String harGetTokenRespB64 =
            "CKSMkIEEEAIoAjJAFp4qD+AgcEe/tq50ERJJ525tzW9nuJMefXkcnBcRD8FhdIs/botUfs5DXEjqArSEblSrVdwcVYFrRsBou8knsg==";
        final String harReportRespB64 =
            "CKSMkIEEEAIyIBMbIONWSASNUDhwVt7VrdX/+mqdTCBzsYbwqHDleIybOOCBopPLaEC8h9HJpTQ=";

        java.util.List<String> relayedUrls = new java.util.concurrent.CopyOnWriteArrayList<>();
        com.sun.net.httpserver.HttpServer server =
            com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/relay", exchange -> {
            byte[] reqBytes = exchange.getRequestBody().readAllBytes();
            com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
            java.util.Map<String, Object> reqMap = mapper.readValue(
                reqBytes, new com.fasterxml.jackson.core.type.TypeReference<java.util.Map<String, Object>>() {});
            String targetUrl = String.valueOf(reqMap.getOrDefault("url", ""));
            relayedUrls.add(targetUrl);
            String respB64 = targetUrl.contains("/sdi/get_token") ? harGetTokenRespB64 : harReportRespB64;
            java.util.Map<String, Object> outMap = new java.util.LinkedHashMap<>();
            outMap.put("status", 200);
            outMap.put("bodyBase64", respB64);
            byte[] outBytes = mapper.writeValueAsBytes(outMap);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, outBytes.length);
            try (java.io.OutputStream os = exchange.getResponseBody()) {
                os.write(outBytes);
            }
        });
        server.start();
        java.nio.file.Path exportDir = java.nio.file.Files.createTempDirectory("test-iphonems-export-");
        try {
            String relayUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/relay";
            UnidbgProperties props = new UnidbgProperties();
            props.setIpaPath(ipaFile.getAbsolutePath());
            props.setDynarmic(false);
            props.setVerbose(false);
            props.setAsync(false);
            props.setOpTimeoutMs(45_000L);

            try (GraceIpaEngine engine = new GraceIpaEngine(props)) {
                GraceIpaEngine.MsCaptureOutcome outcome = engine.triggerMsReportAndCaptureWithOptions(
                    "3656300820434215", "3656300820438311", "did-iid-update", "",
                    relayUrl, true, exportDir.toAbsolutePath().toString());
                System.out.println("[RELAY-CHECK] relayedUrls=" + relayedUrls.size()
                    + " captured=" + outcome.requests.size()
                    + " postMedusaChars=" + outcome.postMedusaChars
                    + " iphonemsFiles=" + outcome.iphonemsFiles);
                assertTrue(relayedUrls.size() >= 2, "应回灌至少 2 条 mssdk POST (/sdi/get_token + /ri/report)");
                assertTrue(outcome.requests.stream().anyMatch(r -> r.url.contains("/sdi/get_token") && r.relayStatus == 200 && r.relayRespLen == 76),
                    "应成功将 76B /sdi/get_token 响应写回 x3 并返回 200");
                assertTrue(outcome.requests.stream().anyMatch(r -> r.url.contains("/ri/report") && r.relayStatus == 200 && r.relayRespLen == 56),
                    "应成功将 56B /ri/report 响应写回 x3 并返回 200");
                assertTrue(outcome.postMedusaChars > 0, "回灌后应能正常产签 x-medusa");
            }
        } finally {
            server.stop(0);
            org.apache.commons.io.FileUtils.deleteQuietly(exportDir.toFile());
        }
    }
}
