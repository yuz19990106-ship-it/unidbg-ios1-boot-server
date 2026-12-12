package com.anjia.unidbgserver.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.anjia.unidbgserver.service.SwordCodec.DecryptedFrame;
import com.anjia.unidbgserver.service.SwordCodec.Direction;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 纯离线单测 {@link SwordCodec}（无 IPA / HAR / 网络依赖）。
 * 覆盖 salt0(REQUEST) 与 salt1(RESPONSE) 双向加解密、确定性原生同构向量与异常校验。
 */
class SwordCodecTest {

    /**
     * 来自 16.0.0 IPA 原生 -[BDInstallGFManager generateGFCollectBody] 实产的 d_m1 Sword 帧
     * 及其经 hook 实证的明文，用于验证离线实现与原生二进制逐字节同构。
     */
    private static final String NATIVE_DM1_SWORD_B64 =
        "rAAUALwA1Q3+NSoLIGHcst73PBztiCZZ+xbX/Qf65rwwwGglEcUn38OMnSoWbxh3\r\n"
        + "sqvcuklTP4jeUTT3DSCkdrE29rZI/neFqYO62LOFjcIEYh5z";
    private static final String NATIVE_DM1_PLAINTEXT =
        "{\"duration\":5,\"data\":\"0.000000\",\"errorMsg\":\"\"}";

    /**
     * 来自 16.0.0 IPA 原生 -[BDInstallGFManager generateGFCollectBody] 实产的 d_o0 Sword 帧。
     */
    private static final String NATIVE_DO0_SWORD_B64 =
        "rAAUAJt6fYuVP8P/gR43tNLpiJ/CIYFOprVyMyecqkj8BdFNPlC+JLIKVYa1pulA\r\n"
        + "Q66RqnZ0NiBbc8I4Vg1YgsnXKspSRjLH9BJPt1fS1SdXljYkhIHHx3S4YWTzwv9+\r\n"
        + "ErZqtw==";
    private static final String NATIVE_DO0_PLAINTEXT =
        "{\"duration\":0,\"data\":\"1797109486.862000\",\"errorMsg\":\"\"}";

    @Test
    void decryptsNativeProducedSwordFramesByteForByte() {
        byte[] dm1Raw = SwordCodec.decodeBase64(NATIVE_DM1_SWORD_B64);
        assertTrue(SwordCodec.isSwordFrame(dm1Raw));
        assertEquals(84, dm1Raw.length);

        byte[] dm1Plain = SwordCodec.decryptRequest(dm1Raw);
        assertEquals(NATIVE_DM1_PLAINTEXT, new String(dm1Plain, StandardCharsets.UTF_8));

        // 使用同一 32B seed 重新加密，应与原生 swordData: 产出逐字节一致
        byte[] seed = java.util.Arrays.copyOfRange(dm1Raw, 4, 36);
        byte[] reEncrypted = SwordCodec.encrypt(dm1Plain, seed, Direction.REQUEST);
        assertArrayEquals(dm1Raw, reEncrypted);

        DecryptedFrame do0 = SwordCodec.decryptAutoBase64(NATIVE_DO0_SWORD_B64);
        assertEquals(Direction.REQUEST, do0.getDirection());
        assertEquals(NATIVE_DO0_PLAINTEXT, do0.getPlaintextUtf8());
    }

    @Test
    void roundTripRequestAndResponseDirections() {
        String reqJson = "{\"client_time\":1796792928,\"data\":{\"d_o0\":\"x\"},\"header\":\"h\",\"fetch_config\":false}";
        String reqB64 = SwordCodec.encryptRequestBase64(reqJson.getBytes(StandardCharsets.UTF_8));
        DecryptedFrame decReq = SwordCodec.decryptAutoBase64(reqB64);
        assertEquals(Direction.REQUEST, decReq.getDirection());
        assertEquals(reqJson, decReq.getPlaintextUtf8());

        String respJson = "{\"fields\":[{\"name\":\"d_o0\"}],\"version\":3,\"delay_sec\":10,\"dtrait_mem_ttl_sec\":3600}";
        String respB64 = SwordCodec.encryptResponseBase64(respJson.getBytes(StandardCharsets.UTF_8));
        DecryptedFrame decResp = SwordCodec.decryptAutoBase64(respB64);
        assertEquals(Direction.RESPONSE, decResp.getDirection());
        assertEquals(respJson, decResp.getPlaintextUtf8());

        JSONObject parsed = JSON.parseObject(decResp.getPlaintextUtf8());
        assertEquals(3, parsed.getIntValue("version"));
        assertEquals(3600, parsed.getIntValue("dtrait_mem_ttl_sec"));
    }

    @Test
    void rejectsWrongDirectionAndMalformedFrames() {
        byte[] respFrame = SwordCodec.encryptResponse("{\"version\":3}".getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class, () -> SwordCodec.decryptRequest(respFrame));

        assertFalse(SwordCodec.isSwordFrame(null));
        assertFalse(SwordCodec.isSwordFrame(new byte[10]));
        assertThrows(IllegalArgumentException.class, () -> SwordCodec.decryptRequest(new byte[10]));

        byte[] badMagic = new byte[52];
        badMagic[0] = 0x74;
        badMagic[1] = 0x63;
        assertFalse(SwordCodec.isSwordFrame(badMagic));
        assertThrows(IllegalArgumentException.class, () -> SwordCodec.decryptRequest(badMagic));

        byte[] unaligned = new byte[36 + 17];
        System.arraycopy(SwordCodec.MAGIC, 0, unaligned, 0, 4);
        assertFalse(SwordCodec.isSwordFrame(unaligned));
        assertThrows(IllegalArgumentException.class, () -> SwordCodec.decryptRequest(unaligned));

        assertThrows(IllegalArgumentException.class, () -> SwordCodec.decodeBase64("   "));
    }

    @Test
    void decryptsRequestWithWhitespaceInBase64() {
        String raw = "{\"fetch_config\":true,\"client_time\":1796792927}";
        byte[] frame = SwordCodec.encryptRequest(raw.getBytes(StandardCharsets.UTF_8));
        String mimeB64 = Base64.getMimeEncoder(64, new byte[]{'\r', '\n'}).encodeToString(frame);
        byte[] plain = SwordCodec.decryptRequestBase64(mimeB64);
        assertEquals(raw, new String(plain, StandardCharsets.UTF_8));
    }
}
