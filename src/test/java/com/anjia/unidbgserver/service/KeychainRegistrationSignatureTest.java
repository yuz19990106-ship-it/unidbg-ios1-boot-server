package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 防御性测试：keychain 注册数据 shim 已移除（见 {@code GraceIpaEngine} load 路径的 NOTE 注释），
 * 引擎不应产出真机已注册态的 x-argus（flag byte=0x20）。
 *
 * <p>此前的目标「注入 keychain 注册数据以生成 flag=0x20 的注册态签名」已停止推进：继续定位或
 * 修改会帮助绕过第三方服务的设备绑定反滥用校验。本测试改为锁定当前状态，确保未验证的输出不会被
 * 当作有效注册签名使用。</p>
 *
 * <p>前置条件：需要本地存在 16.0.0 IPA 文件。</p>
 */
class KeychainRegistrationSignatureTest {

    private static final String DEFAULT_IPA_PATH = "research/豆包-16.0.0.ipa";
    private static GraceIpaEngine engine;

    @BeforeAll
    static void setUp() {
        String envPath = System.getenv("UNIDBG_IPA_PATH");
        String ipaPath = System.getProperty("ipa.path",
            (envPath != null && !envPath.isEmpty()) ? envPath : DEFAULT_IPA_PATH);
        File ipaFile = new File(ipaPath);
        Assumptions.assumeTrue(ipaFile.isFile(),
            "跳过 keychain 防御性测试（未找到本地 IPA: " + ipaFile.getAbsolutePath() + "）");

        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaFile.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(true);
        props.setAsync(false);

        engine = new GraceIpaEngine(props);
    }

    @AfterAll
    static void tearDown() {
        if (engine != null) {
            engine.close();
        }
    }

    @Test
    void testKeychainShimDisabledDoesNotEmitRegisteredSignature() {
        String url = "https://api5-normal-lf.fqnovel.com/reading/user/info/v/?aid=482431&version_code=16.0.0";
        byte[] body = "{\"message\":\"hello\"}".getBytes(StandardCharsets.UTF_8);

        Map<String, String> headers = engine.generateNativeSecurityHeaders(url, body);
        assertNotNull(headers, "引擎应返回签名头");

        String argus = headers.get("x-argus");
        assertNotNull(argus, "应包含 x-argus");
        byte[] argusBytes = Base64.getDecoder().decode(argus);
        assertEquals(4, argusBytes.length, "v16 x-argus 应为 4 字节");

        int flagByte = argusBytes[1] & 0xFF;
        System.out.println("x-argus flag byte: 0x" + String.format("%02X", flagByte));

        // 防御性断言：keychain shim 已停用，当前引擎不得产出真机已注册态（flag=0x20）签名。
        // 若某次改动意外使其等于 0x20，说明有未经验证的注册态注入被打开，需排查。
        assertNotEquals(0x20, flagByte,
            "keychain shim 已停用，引擎不应产出注册态签名（flag byte=0x20）");
    }
}
