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
 * v16.0.0 真机抓包对齐的回归测试（纯 Java，无 IPA/设备依赖）。
 *
 * 真机实测结论（data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har，109 条带完整 7 头的请求）：
 *   - x-argus = base64(khronos 的小端 uint32)，109/109 逐字节相等。不含「注册态 flag」。
 *   - x-ladon 恒为 "AAAAAA=="。
 *   - x-gorgon 恒为 52 个小写十六进制字符，前缀 "8404"，bytes 4~5 为 "0000"（冷启）或 "0800"（MetaSec 激活后）。
 *   - x-helios 恒为 36 字节；x-medusa 长度随设备/会话状态分档（老设备 445/493/509/701，新注册设备 461~462），
 *     只判下界，不用长度白名单。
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

        // x-argus = base64(khronos 的小端 uint32)，109/109 真机全等
        long khronos = Long.parseLong(h.get("x-khronos"));
        byte[] argus = Base64.getDecoder().decode(h.get("x-argus"));
        assertArrayEquals(
            new byte[]{
                (byte) (khronos & 0xFF),
                (byte) ((khronos >> 8) & 0xFF),
                (byte) ((khronos >> 16) & 0xFF),
                (byte) ((khronos >> 24) & 0xFF)
            },
            argus,
            "x-argus 应等于 khronos 的小端 uint32");
    }

    @Test
    void degradedSignatureUsesStructuralInvariantsNotFlagBit() {
        // 真机形态：argus == LE(khronos)、gorgon 52 位 "8404..0000"、helios 36 字节 → 非退化
        Map<String, String> real = realShapedHeaders(1796792952L, 493);
        assertFalse(GraceIpaEngine.isDegradedSignature(real),
            "真机结构形态不应判为退化");

        // 16.3.0 MetaSec 激活后 bytes 4~5 翻转为 0800（guest2104 id=687..1054）→ 也是正常形态
        Map<String, String> activated = realShapedHeaders(1796792952L, 493);
        activated.put("x-gorgon", "840400c90800" + "a".repeat(40));
        assertFalse(GraceIpaEngine.isDegradedSignature(activated),
            "MetaSec 激活后 gorgon bytes4~5==0800 不应判为退化");

        // bytes 4~5 既非 0000 也非 0800（如离线 2000 / Java 回退 c064）→ 退化
        Map<String, String> badGorgonFlag = realShapedHeaders(1796792952L, 493);
        badGorgonFlag.put("x-gorgon", "840400c92000" + "a".repeat(40));
        assertTrue(GraceIpaEngine.isDegradedSignature(badGorgonFlag),
            "gorgon bytes4~5==2000 应判为退化");

        // argus 与 khronos 不一致 → 退化
        Map<String, String> badArgus = realShapedHeaders(1796792952L, 493);
        badArgus.put("x-argus", Base64.getEncoder().encodeToString(
            new byte[]{0x2F, 0x30, 0x18, 0x6B}));
        assertTrue(GraceIpaEngine.isDegradedSignature(badArgus),
            "argus != LE(khronos) 应判为退化");

        // gorgon 结构不符（Java 回退形式 "8404c064"+khronos hex）→ 退化
        Map<String, String> badGorgon = realShapedHeaders(1796792952L, 493);
        badGorgon.put("x-gorgon", "8404c064" + "6b18e278" + "a".repeat(32) + "0000");
        assertTrue(GraceIpaEngine.isDegradedSignature(badGorgon),
            "gorgon 非 8404+0000/0800 形态应判为退化");

        // medusa 长度过短（明显不是正常档位）→ 退化
        Map<String, String> badMedusa = realShapedHeaders(1796792952L, 493);
        badMedusa.put("x-medusa", Base64.getEncoder().encodeToString(new byte[100]));
        assertTrue(GraceIpaEngine.isDegradedSignature(badMedusa),
            "medusa 长度 100 低于下界应判为退化");

        // 新注册游客设备实测 462 字节（不在老设备四档内）必须判为正常 —— 服务端接受该长度
        Map<String, String> freshDeviceMedusa = realShapedHeaders(1796792952L, 462);
        assertFalse(GraceIpaEngine.isDegradedSignature(freshDeviceMedusa),
            "新注册设备的 medusa 462 字节是正常值，不应判为退化");

        // v16 x-ladon 恒为 "AAAAAA=="，不能作为退化信号
        Map<String, String> ladonOnly = new LinkedHashMap<>();
        ladonOnly.put("x-ladon", "AAAAAA==");
        assertFalse(GraceIpaEngine.isDegradedSignature(ladonOnly),
            "v16 的 x-ladon=\"AAAAAA==\" 是正常值，不应判为退化");

        // 同时存在合法 v16 x-argus 与非法短非零 x-ladon 时，x-ladon 检查必须可达并判为退化
        Map<String, String> badLadonWithValidArgus = realShapedHeaders(1796792952L, 493);
        badLadonWithValidArgus.put("x-ladon", "SHORT_STUB");
        assertTrue(GraceIpaEngine.isDegradedSignature(badLadonWithValidArgus),
            "即使 x-argus 合法，异常短的非零 x-ladon 也应被检出为退化");
    }

    @Test
    void sanitizeNativeTopSignatureHeadersRemovesAmzDateAndPreservesFallbackDateTime() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("host", "api.doubao.com");
        headers.put("X-Amz-Date", "20260809T025959Z");
        headers.put("x-custom", "val");

        Map<String, String> sanitized = GraceIpaEngine.sanitizeNativeTopSignatureHeaders(headers);
        assertEquals(2, sanitized.size());
        assertEquals("api.doubao.com", sanitized.get("host"));
        assertEquals("val", sanitized.get("x-custom"));
        assertFalse(sanitized.containsKey("X-Amz-Date"));

        assertEquals("20260809T025959Z",
            GraceIpaEngine.resolveNativeTopSignatureDateTime(null, headers));
        assertEquals("20261212T080000Z",
            GraceIpaEngine.resolveNativeTopSignatureDateTime("20261212T080000Z", headers));
    }

    private static Map<String, String> realShapedHeaders(long khronos, int medusaLen) {
        byte[] argus = new byte[]{
            (byte) (khronos & 0xFF), (byte) ((khronos >> 8) & 0xFF),
            (byte) ((khronos >> 16) & 0xFF), (byte) ((khronos >> 24) & 0xFF)
        };
        Map<String, String> m = new LinkedHashMap<>();
        m.put("x-khronos", String.valueOf(khronos));
        m.put("x-argus", Base64.getEncoder().encodeToString(argus));
        m.put("x-gorgon", "840440040000454f" + "e".repeat(32) + "fce6");
        m.put("x-helios", Base64.getEncoder().encodeToString(new byte[36]));
        m.put("x-medusa", Base64.getEncoder().encodeToString(new byte[medusaLen]));
        m.put("x-ladon", "AAAAAA==");
        return m;
    }
}
