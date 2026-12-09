package com.anjia.unidbgserver.service;

import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * v16.0.0 真机 Reqable 抓包对齐的回归测试（纯 Java，无 IPA/设备依赖）。
 *
 * 真机实测结论（data/captured/api0_v16_real.json，12 条 api0-normal-hl.doubao.com）：
 *   - x-argus 恒为 8 字符 = base64([khronos&0xFF, flag, 0x18, 0x6B])；已注册设备 flag=0x20。
 *   - x-ladon 恒为 "AAAAAA=="。
 *   - 离线/未注册的 argus flag=0x30（0x10 位置位），用于 isDegradedSignature。
 */
class RealGorgonAlgorithmV16Test {

    @Test
    void javaFallbackProducesV16ArgusAndLadonFormat() {
        Map<String, String> h = RealGorgonAlgorithm.generateReal(
            "https://api0-normal-hl.doubao.com/im/report/consistency_data/?aid=482431",
            "{\"t\":1}".getBytes(),
            null);

        // x-ladon 恒为 "AAAAAA=="（4 个零字节）
        assertEquals("AAAAAA==", h.get("x-ladon"));

        // x-argus = base64([khronos&0xFF, 0x30, 0x18, 0x6B]) —— 离线未注册 flag
        long khronos = Long.parseLong(h.get("x-khronos"));
        byte[] argus = Base64.getDecoder().decode(h.get("x-argus"));
        assertArrayEquals(
            new byte[]{(byte) (khronos & 0xFF), 0x30, 0x18, 0x6B},
            argus,
            "Java 回退无设备注册身份，x-argus 应输出离线 flag=0x30（不得冒用 0x20）");
    }

    @Test
    void degradedSignatureDetectsOfflineFlagNotLength() {
        // 真机已注册：argus flag=0x20 → 非退化
        Map<String, String> registered = headersWithArgus(new byte[]{0x2F, 0x20, 0x18, 0x6B});
        assertFalse(GraceIpaEngine.isDegradedSignature(registered),
            "flag=0x20（已注册）不应判为退化，即使 x-argus 只有 8 字符");

        // 离线未注册：argus flag=0x30 → 退化
        Map<String, String> offline = headersWithArgus(new byte[]{0x2F, 0x30, 0x18, 0x6B});
        assertTrue(GraceIpaEngine.isDegradedSignature(offline),
            "flag=0x30（离线）应判为退化");

        // v16 x-ladon 恒为 "AAAAAA=="，不能作为退化信号
        Map<String, String> ladonOnly = new LinkedHashMap<>();
        ladonOnly.put("x-ladon", "AAAAAA==");
        assertFalse(GraceIpaEngine.isDegradedSignature(ladonOnly),
            "v16 的 x-ladon=\"AAAAAA==\" 是正常值，不应判为退化");
    }

    private static Map<String, String> headersWithArgus(byte[] argusBytes) {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("x-argus", Base64.getEncoder().encodeToString(argusBytes));
        m.put("x-ladon", "AAAAAA==");
        return m;
    }
}
