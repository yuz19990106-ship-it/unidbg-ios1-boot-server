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

    private static final String DEFAULT_IPA = "research/豆包-16.0.0.ipa";

    @Test
    void captureMetaSecHttpPostsLocally() throws Exception {
        File ipaFile = new File(System.getProperty("ipa.path", DEFAULT_IPA));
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
}
