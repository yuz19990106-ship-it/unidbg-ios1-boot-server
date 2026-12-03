package com.anjia.unidbgserver;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.anjia.unidbgserver.service.TTEncryptServiceWorker;
import org.apache.commons.lang3.StringUtils;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * BVX2 / LZFSE 与 tc 协议编解码可复现测试。
 *
 * 前置条件：需要本地存在配置的 IPA 文件（可通过 -Dipa.path 或 UNIDBG_IPA_PATH 覆盖；若缺少 IPA 则按环境限制跳过）。
 */
public class BVX2DecompressionTest {

    private static final String DEFAULT_IPA_PATH = "research/豆包-16.0.0.ipa";

    private static TTEncryptServiceWorker worker;

    @BeforeAll
    public static void setup() {
        String envPath = System.getenv("UNIDBG_IPA_PATH");
        String ipaPath = System.getProperty("ipa.path",
            (envPath != null && !envPath.isEmpty()) ? envPath : DEFAULT_IPA_PATH);
        File ipaFile = new File(ipaPath);
        Assumptions.assumeTrue(ipaFile.isFile(),
            "跳过原生 libcompression 测试（环境限制：未找到本地 IPA 文件 " + ipaFile.getAbsolutePath() + "）");

        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaFile.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(false);
        props.setAsync(false);

        worker = new TTEncryptServiceWorker(props);
    }

    @AfterAll
    public static void cleanup() {
        if (worker != null) {
            worker.destroy();
        }
    }

    /**
     * 验证短报文（bvxn）通过 libcompression 压缩与解压往返（覆盖 47KB LZFSE scratch buffer 修复）。
     */
    @Test
    public void testSmallLzfseRoundTrip() throws Exception {
        String json = "{\"magic_tag\":\"ss_app_log\",\"header\":{\"aid\":482431,\"app_version\":\"16.0.0\"}}";
        byte[] raw = StringUtils.repeat(json, 4).getBytes(StandardCharsets.UTF_8);

        byte[] compressed = worker.compressBVX2(raw).get();
        assertTrue(compressed.length > 8, "压缩结果长度应大于 8");
        String magic = new String(compressed, 0, 4, StandardCharsets.US_ASCII);
        assertTrue(magic.startsWith("bvx"), "Apple LZFSE 输出应以 bvx 开头，实际为: " + magic);

        byte[] decompressed = worker.decompressBVX2(compressed).get();
        assertArrayEquals(raw, decompressed, "libcompression 解压结果必须与原始字节严格一致");
    }

    /**
     * 验证大于 4KB 且压缩比 > 32x 的报文（触发真实 bvx2 Huffman 块及动态扩容重试逻辑）以及 tc 协议头封装解压。
     */
    @Test
    public void testLargeBvx2AndTcProtocolRoundTrip() throws Exception {
        String unit = "{\"event\":\"app_launch\",\"session_id\":\"00000000-1111-2222-3333-444444444444\",\"os\":\"iOS\",\"ver\":\"16.0.0\"}\n";
        byte[] raw = StringUtils.repeat(unit, 120).getBytes(StandardCharsets.UTF_8);

        byte[] bvx2 = worker.compressBVX2(raw).get();
        String magic = new String(bvx2, 0, 4, StandardCharsets.US_ASCII);
        assertEquals("bvx2", magic, "大报文 LZFSE 压缩块应使用 bvx2 头部");

        // 封装为 8 字节 tc 头部 + bvx2 载荷
        byte[] tcPacket = new byte[8 + bvx2.length];
        tcPacket[0] = 't';
        tcPacket[1] = 'c';
        tcPacket[2] = 0x05;
        tcPacket[3] = 0x10;
        tcPacket[4] = 0x00;
        tcPacket[5] = 0x00;
        tcPacket[6] = (byte) 0xc7;
        tcPacket[7] = 0x61;
        System.arraycopy(bvx2, 0, tcPacket, 8, bvx2.length);

        byte[] decoded = worker.tcDecrypt(tcPacket).get();
        assertArrayEquals(raw, decoded, "tcDecrypt 解压结果必须与原始明文一致");
    }
}
