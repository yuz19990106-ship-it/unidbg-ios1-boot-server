package com.anjia.unidbgserver.service;

import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 集成测试：验证 {@link GraceIpaEngine#swordPack(byte[])}（原生 {@code -[BDInstallGFManager swordData:]}）
 * 与 {@link GraceIpaEngine#generateGfCollectBody()}（原生 {@code -[BDInstallGFManager generateGFCollectBody]}）。
 * 前置条件：本地存在 16.0.0 IPA（缺失时自动跳过）；若存在本地 HAR 则顺带验证原生 GF 采集体与配置版本。
 */
class SwordPackIntegrationTest {

    private static final String DEFAULT_IPA_PATH = "research/豆包-16.0.0.ipa";
    private static final String DEFAULT_HAR_PATH = "data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har";

    @Test
    void swordPack_encodesFetchConfigJsonToSwordFrame() throws Exception {
        String envPath = System.getenv("UNIDBG_IPA_PATH");
        String ipaPath = System.getProperty("ipa.path",
            (envPath != null && !envPath.isEmpty()) ? envPath : DEFAULT_IPA_PATH);
        File ipaFile = new File(ipaPath);
        Assumptions.assumeTrue(ipaFile.isFile(), "缺少本地 IPA: " + ipaFile.getAbsolutePath());

        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaFile.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(false);
        props.setAsync(false);
        props.setOpTimeoutMs(60_000L);

        try (GraceIpaEngine engine = new GraceIpaEngine(props)) {
            String headerJson = "{\"aid\":\"482431\",\"os\":\"iOS\",\"os_version\":\"16.1.1\","
                + "\"device_brand\":\"Apple\",\"device_type\":\"iPhone13,2\",\"device_platform\":\"iphone\"}";
            String packedHeader = engine.swordPack(headerJson.getBytes(StandardCharsets.UTF_8));
            assertNotNull(packedHeader, "swordPack(header) 不应返回 null");
            byte[] headerBin = Base64.getDecoder().decode(packedHeader);
            assertTrue(headerBin.length > 16, "header Sword 帧长度异常: " + headerBin.length);
            assertEquals((byte) 0xAC, headerBin[0]);
            assertEquals((byte) 0x00, headerBin[1]);
            assertEquals((byte) 0x14, headerBin[2]);
            assertEquals((byte) 0x00, headerBin[3]);
            assertEquals(headerJson, new String(SwordCodec.decryptRequest(headerBin), StandardCharsets.UTF_8));

            String outerJson = "{\"fetch_config\":true,\"client_time\":" + (System.currentTimeMillis() / 1000L)
                + ",\"header\":\"" + packedHeader + "\"}";
            String packedOuter = engine.swordPack(outerJson.getBytes(StandardCharsets.UTF_8));
            assertNotNull(packedOuter, "swordPack(outer) 不应返回 null");
            byte[] outerBin = Base64.getDecoder().decode(packedOuter);
            assertTrue(outerBin.length > 200, "outer Sword 帧长度异常: " + outerBin.length);
            assertEquals((byte) 0xAC, outerBin[0]);
            assertEquals((byte) 0x00, outerBin[1]);
            assertEquals((byte) 0x14, outerBin[2]);
            assertEquals((byte) 0x00, outerBin[3]);
            assertEquals(outerJson, new String(SwordCodec.decryptRequest(outerBin), StandardCharsets.UTF_8));

            // 若本地存在 HAR 抓包，顺带在同一次 IPA 加载内验证原生 generateGfCollectBody 与 GFConfig.version
            String gfConfigCipher = loadGfConfigFromHar(new File(DEFAULT_HAR_PATH));
            if (gfConfigCipher != null) {
                JSONObject decodedGf = JSONObject.parseObject(
                    new String(SwordCodec.decryptResponseBase64(gfConfigCipher), StandardCharsets.UTF_8));
                assertNotNull(decodedGf, "SwordCodec 应离线解出 HAR GF 配置 JSON");
                assertTrue(decodedGf.getIntValue("version") > 0, "离线解密 GFConfig.version 应为正整数");

                engine.setGfCollectConfig(gfConfigCipher);
                assertTrue(engine.ensureGfCollectConfigInstalled(), "GF 配置应成功安装");
                Long cfgVersion = engine.getGfCollectConfigVersion();
                assertNotNull(cfgVersion, "已安装 GF 配置应返回 version");
                assertEquals(decodedGf.getLongValue("version"), cfgVersion.longValue(),
                    "原生安装 version 应与离线解密 GFConfig.version 一致");

                String bodyJson = engine.generateGfCollectBody();
                assertNotNull(bodyJson, "generateGfCollectBody 不应返回 null");
                JSONObject bodyObj = JSONObject.parseObject(bodyJson);
                assertNotNull(bodyObj, "generateGfCollectBody 应返回 JSON 对象");
                assertTrue(bodyObj.containsKey("d_o0") && bodyObj.containsKey("d_m1") && bodyObj.containsKey("d_c0"),
                    "应包含 d_o0/d_m1/d_c0 采集键: " + bodyObj.keySet());
                for (String key : new String[]{"d_o0", "d_m1", "d_c0"}) {
                    String b64 = bodyObj.getString(key);
                    assertNotNull(b64, key + " 不应为空");
                    byte[] raw = SwordCodec.decodeBase64(b64);
                    assertTrue(SwordCodec.isSwordFrame(raw), key + " 应为合法 Sword 帧");
                    JSONObject item = JSONObject.parseObject(
                        new String(SwordCodec.decryptRequest(raw), StandardCharsets.UTF_8));
                    assertNotNull(item, key + " 解密结果应为 JSON 对象");
                    assertTrue(item.containsKey("data") && item.containsKey("duration"),
                        key + " 解密结构异常: " + item.toJSONString());
                    double ts = Double.parseDouble(item.getString("data"));
                    assertTrue(ts > 1_000_000_000.0,
                        key + " 时间戳应为有效 Unix 时间（非 0.000000）: " + item.toJSONString());
                }
            }
        }
    }

    private static String loadGfConfigFromHar(File harFile) throws Exception {
        if (!harFile.isFile()) {
            return null;
        }
        JSONObject har = JSONObject.parseObject(new String(Files.readAllBytes(harFile.toPath()), StandardCharsets.UTF_8));
        JSONArray entries = har.getJSONObject("log").getJSONArray("entries");
        for (int i = 0; i < entries.size(); i++) {
            JSONObject entry = entries.getJSONObject(i);
            JSONObject req = entry.getJSONObject("request");
            if (req == null || req.getString("url") == null || !req.getString("url").contains("stats_collect")) {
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
