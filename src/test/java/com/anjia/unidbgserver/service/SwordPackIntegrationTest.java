package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 集成测试：验证 {@link GraceIpaEngine#swordPack(byte[])} 调用原生
 * {@code -[BDInstallGFManager swordData:]} 可将 stats_collect 第一段 JSON
 * 封装为 {@code AC 00 14 00} 开头的 Sword Base64 帧。
 * 前置条件：本地存在 16.0.0 IPA（缺失时自动跳过）。
 */
class SwordPackIntegrationTest {

    private static final String DEFAULT_IPA_PATH = "research/豆包-16.0.0.ipa";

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
        }
    }
}
