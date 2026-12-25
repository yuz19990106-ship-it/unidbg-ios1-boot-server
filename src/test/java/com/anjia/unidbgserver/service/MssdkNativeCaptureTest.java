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
        }
    }
}
