package com.anjia.unidbgserver.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import javax.crypto.Cipher;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真加载 16.0.0 IPA 的集成烟测（无 IPA 时自动跳过）：
 * 1. 两台不同 deviceId 走原生 dtrait/generate：测试侧临时 RSA 密钥对解密还原 30B 明文，
 *    断言结构完整（plain[21]=='_'）且 20B 摘要（plain[1..21)）互不相同；
 * 2. Badger sinr 原生生成不崩（generateBadgerPayload 正常返回）；
 * 3. /api/mssdk/capture 正常出包（捕获 /sdi/get_token 与 /ri/report）；
 * 4. 全过程日志无 [IFLIST] synthetic list failed（NET_RT_IFLIST 合成不抛异常）。
 */
class Doubao1630RealIpaSmokeTest {

    private static final String DEFAULT_IPA = "research/豆包-16.0.0.ipa";
    private static final String DEFAULT_HAR = "data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har";

    @Test
    void realIpaSmokeCoversDtraitDigestBadgerSinrCaptureAndIflist() throws Exception {
        String envIpa = System.getenv("UNIDBG_IPA_PATH");
        String ipaPath = System.getProperty("ipa.path",
            (envIpa != null && !envIpa.isEmpty()) ? envIpa : DEFAULT_IPA);
        File ipa = new File(ipaPath);
        Assumptions.assumeTrue(ipa.isFile(), "缺少本地 16.0.0 IPA: " + ipa.getAbsolutePath());

        // 临时 RSA-2048：公钥交给引擎 SecKeyEncrypt，私钥在测试侧解密还原 30B 明文
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        String pkB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        PrivateKey priv = kp.getPrivate();

        Logger engineLogger = (Logger) LoggerFactory.getLogger(GraceIpaEngine.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        engineLogger.addAppender(appender);

        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipa.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(false);
        props.setAsync(false);
        props.setOpTimeoutMs(60_000L);

        try (GraceIpaEngine engine = new GraceIpaEngine(props)) {
            File harFile = resolveHarFile(ipa);
            String gfConfig = loadGfConfigFromHar(harFile);
            if (gfConfig != null) {
                engine.setGfCollectConfig(gfConfig);
                assertTrue(engine.ensureGfCollectConfigInstalled(), "GF 采集配置应安装成功");
            }

            String devA = "2319294798814256";
            String devB = "4403988087183516";
            engine.registerDeviceTiming(devA, "1754714669.332471", 1754714644L, 1797402491L,
                332471000L, 941967341L, 181220677L, 688349L);
            engine.registerDeviceTiming(devB, "1755000000.123456", 1754999975L, 1797500000L,
                123456000L, 111222333L, 444555666L, 777888L);

            byte[] plainA = generateAndDecryptDtrait(engine, devA, pkB64, priv);
            byte[] plainB = generateAndDecryptDtrait(engine, devB, pkB64, priv);

            assertEquals(30, plainA.length, "devA dtrait 明文应为 30B");
            assertEquals(30, plainB.length, "devB dtrait 明文应为 30B");
            assertEquals((byte) '_', plainA[21], "devA plain[21] 应为 '_' 分隔符");
            assertEquals((byte) '_', plainB[21], "devB plain[21] 应为 '_' 分隔符");
            byte[] digestA = Arrays.copyOfRange(plainA, 1, 21);
            byte[] digestB = Arrays.copyOfRange(plainB, 1, 21);
            assertFalse(Arrays.equals(digestA, digestB),
                "两台不同 deviceId 的 20B 摘要不应相同: " + hex(digestA));
            System.out.println("[SMOKE] digestA=" + hex(digestA) + " digestB=" + hex(digestB));

            // Badger sinr 必须产出有效全量载荷（防止 KERN_USRSTACK64 等底层回归静默导致 invalid scene id）
            GraceIpaEngine.BadgerCollectResult badger = engine.generateBadgerPayload(
                devA, pkB64, pkB64, "a0", "b0", 1, false, 20_000L);
            assertNotNull(badger, "generateBadgerPayload 不应返回 null");
            System.out.println("[SMOKE] badger valid=" + badger.valid
                + " decodedLen=" + badger.decodedLen + " err=" + badger.error);
            assertTrue(badger.valid, "Badger sinr 应返回 valid=true，实际 err=" + badger.error);
            assertTrue(badger.decodedLen >= 1000, "Badger decodedLen 应 >= 1000，实际=" + badger.decodedLen);

            // /api/mssdk/capture 正常出包（隔离 worker 子进程）
            List<GraceIpaEngine.CapturedMsHttpRequest> captured = engine.triggerMsReportAndCapture(
                devA, "2319294798818352", "did-iid-update", "");
            assertNotNull(captured, "capture 结果不应为 null");
            boolean hasToken = captured.stream()
                .anyMatch(r -> r.url != null && r.url.contains("/sdi/get_token"));
            boolean hasReport = captured.stream()
                .anyMatch(r -> r.url != null && r.url.contains("/ri/report"));
            assertTrue(hasToken, "capture 应捕获 /sdi/get_token，实际捕获数=" + captured.size());
            assertTrue(hasReport, "capture 应捕获 /ri/report，实际捕获数=" + captured.size());
            System.out.println("[SMOKE] iflistHits=" + engine.getIflistHitCount());
            assertTrue(engine.getIflistHitCount() > 0,
                "NET_RT_IFLIST 合成路径应被实际执行（当前命中次数=0）");
        } finally {
            engineLogger.detachAppender(appender);
        }

        boolean iflistFailed = appender.list.stream()
            .map(ILoggingEvent::getFormattedMessage)
            .anyMatch(m -> m.contains("[IFLIST] synthetic list failed")
                || m.contains("ArrayIndexOutOfBoundsException"));
        assertFalse(iflistFailed, "NET_RT_IFLIST 合成过程不应抛异常");
    }

    private static byte[] generateAndDecryptDtrait(GraceIpaEngine engine, String deviceId,
                                                   String pkB64, PrivateKey priv) throws Exception {
        byte[] payload = engine.generateBdInstallDtraitPayload(
            deviceId, pkB64, pkB64, "a0", "b0", 1, false, 30_000L, 0);
        assertNotNull(payload, "dtrait payload 不应为 null (device=" + deviceId + ")");
        assertTrue(payload.length > 0, "dtrait payload 不应为空 (device=" + deviceId + ")");
        String text = new String(payload, StandardCharsets.UTF_8).trim();
        byte[] cipherBytes;
        if (text.startsWith("a0_")) {
            cipherBytes = Base64.getMimeDecoder().decode(text.substring(3).trim());
        } else if (text.startsWith("b0_")) {
            cipherBytes = Base64.getMimeDecoder().decode(text.substring(3).trim());
        } else {
            cipherBytes = payload;
        }
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsa.init(Cipher.DECRYPT_MODE, priv);
        return rsa.doFinal(cipherBytes);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(String.format("%02x", x & 0xFF));
        }
        return sb.toString();
    }

    private static File resolveHarFile(File ipaFile) {
        String envHar = System.getenv("UNIDBG_HAR_PATH");
        String harPath = System.getProperty("har.path",
            (envHar != null && !envHar.isEmpty()) ? envHar : DEFAULT_HAR);
        File direct = new File(harPath);
        if (direct.isFile()) {
            return direct;
        }
        // worktree 下通过 UNIDBG_IPA_PATH 指向主仓库 research/*.ipa 时，顺带查找主仓库的 data/captured/*.har
        if (ipaFile != null && ipaFile.getParentFile() != null && ipaFile.getParentFile().getParentFile() != null) {
            File sibling = new File(ipaFile.getParentFile().getParentFile(), DEFAULT_HAR);
            if (sibling.isFile()) {
                return sibling;
            }
        }
        return direct;
    }

    private static String loadGfConfigFromHar(File harFile) throws Exception {
        if (!harFile.isFile()) {
            return null;
        }
        JSONObject har = JSONObject.parseObject(
            new String(Files.readAllBytes(harFile.toPath()), StandardCharsets.UTF_8));
        JSONArray entries = har.getJSONObject("log").getJSONArray("entries");
        for (int i = 0; i < entries.size(); i++) {
            JSONObject entry = entries.getJSONObject(i);
            JSONObject req = entry.getJSONObject("request");
            if (req == null || req.getString("url") == null
                || !req.getString("url").contains("stats_collect")) {
                continue;
            }
            JSONObject content = entry.getJSONObject("response") != null
                ? entry.getJSONObject("response").getJSONObject("content") : null;
            String text = content != null ? content.getString("text") : null;
            if (text == null || text.isEmpty()) {
                continue;
            }
            JSONObject respObj = JSONObject.parseObject(text);
            String data = respObj != null ? respObj.getString("data") : null;
            if (data != null && !data.isEmpty()) {
                return data;
            }
        }
        return null;
    }
}
