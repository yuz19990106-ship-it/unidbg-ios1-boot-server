package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 纯 Java 单测：按设备隔离的时间上下文（P0-1 跨通道时间戳统一）。
 * 不依赖 IPA / 设备 / 网络。
 */
class DeviceTimingTest {

    private static GraceIpaEngine newEngine() {
        UnidbgProperties props = new UnidbgProperties();
        props.setPreload(false);
        props.setDynarmic(false);
        return new GraceIpaEngine(props);
    }

    @Test
    void mbTimeDerivesSysInstallAndMcmetaNsec() {
        GraceIpaEngine engine = newEngine();
        GraceIpaEngine.DeviceTiming t = engine.registerDeviceTiming(
            "2319294798814256", "1754714669.332471", null, null, null, null, null, null);
        assertEquals(1754714644L, t.sysInstallSec, "sysInstallSec 应等于 floor(mb_time) - 25");
        assertEquals(332471000L, t.mcmetaNsec, "mcmetaNsec 应等于 mb_time 小数位纳秒");
        assertTrue(t.bootTimeSec > t.sysInstallSec, "bootTime 必须晚于安装时间");
        assertNotNull(engine.getDeviceTiming("2319294798814256"));
        assertNull(engine.getDeviceTiming("unknown-device"));
    }

    @Test
    void sameMbTimeAcrossDevicesStillIsolatesNsecTails() {
        GraceIpaEngine engine = newEngine();
        GraceIpaEngine.DeviceTiming a = engine.registerDeviceTiming(
            "device-A", "1754714669.332471", null, null, null, null, null, null);
        GraceIpaEngine.DeviceTiming b = engine.registerDeviceTiming(
            "device-B", "1754714669.332471", null, null, null, null, null, null);
        assertEquals(a.sysInstallSec, b.sysInstallSec);
        assertNotEquals(a.carrierNsec, b.carrierNsec, "不同设备 Carrier Bundles 纳秒尾数必须不同");
        assertNotEquals(a.overlayNsec, b.overlayNsec, "不同设备 Overlay 纳秒尾数必须不同");
        assertNotEquals(a.bootUsec, b.bootUsec, "不同设备 boot usec 必须不同");
    }

    @Test
    void explicitFieldsArePreservedAndSerialized() {
        GraceIpaEngine engine = newEngine();
        GraceIpaEngine.DeviceTiming t = engine.registerDeviceTiming(
            "dev-explicit", "1754714669.332471", 1754714644L, 1797402491L,
            332471000L, 426448763L, 987448333L, 314159L);
        assertEquals(1754714644L, t.sysInstallSec);
        assertEquals(1797402491L, t.bootTimeSec);
        assertEquals(426448763L, t.carrierNsec);
        assertEquals(987448333L, t.overlayNsec);
        assertEquals(314159L, t.bootUsec);
        Map<String, Object> m = t.toMap();
        assertEquals("dev-explicit", m.get("device_id"));
        assertEquals(1754714644L, m.get("sys_install_sec"));
        assertEquals(1797402491L, m.get("boot_time_sec"));
    }

    @Test
    void explicitValuesOverrideDerivedValues() {
        GraceIpaEngine engine = newEngine();
        GraceIpaEngine.DeviceTiming t = engine.registerDeviceTiming(
            "dev-override", "1754714669.332471", 1700000000L, 1700000100L,
            111L, 222L, 333L, 444L);
        assertEquals(1700000000L, t.sysInstallSec);
        assertEquals(1700000100L, t.bootTimeSec);
        assertEquals(111L, t.mcmetaNsec);
        assertEquals(222L, t.carrierNsec);
        assertEquals(333L, t.overlayNsec);
        assertEquals(444L, t.bootUsec);
    }

    @Test
    void mode2PatchAlignsVendorIdAndRespectsModeGuard() throws Exception {
        assertTrue(GraceIpaEngine.shouldPatchMsF4Mode(0L));
        assertTrue(GraceIpaEngine.shouldPatchMsF4Mode(2L));
        assertFalse(GraceIpaEngine.shouldPatchMsF4Mode(1L));
        assertFalse(GraceIpaEngine.shouldPatchMsF4Mode(99L));

        GraceIpaEngine engine = newEngine();
        engine.registerDeviceTiming("9988776655", "1754714669.332471", null, null, null, null, null, null);
        String vendorId = "11223344-5566-7788-99AA-BBCCDDEEFF00";
        engine.setActiveVendorId(vendorId.toLowerCase());

        // 构造最小合法顶层 field 1 (wire=2) 子消息，内含占位 36B field 20
        byte[] oldUuid = "00000000-0000-0000-0000-000000000000".getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        // tag = (20 << 3) | 2 = 162 -> varint: 0xA2 0x01
        inner.write(0xA2);
        inner.write(0x01);
        inner.write(oldUuid.length);
        inner.write(oldUuid);
        byte[] innerBytes = inner.toByteArray();

        ByteArrayOutputStream top = new ByteArrayOutputStream();
        top.write((1 << 3) | 2);
        top.write(innerBytes.length);
        top.write(innerBytes);
        byte[] input = top.toByteArray();

        byte[] patched = engine.patchMode2Gaps(input);
        assertNotNull(patched, "合法 field 1 应产出补丁结果");
        assertFalse(Arrays.equals(input, patched), "补丁后字节应发生变化");
        String asText = new String(patched, StandardCharsets.ISO_8859_1);
        assertTrue(asText.contains(vendorId), "补丁后应包含大写的 activeVendorId");
        assertFalse(asText.contains("00000000-0000-0000-0000-000000000000"), "旧占位 UUID 应被替换");

        // 同时校验 /ri/report 形态：顶层 field 12 -> field 1 -> field 1 嵌套设备画像也能被补全
        ByteArrayOutputStream s12 = new ByteArrayOutputStream();
        s12.write((1 << 3) | 2);
        s12.write(input.length);
        s12.write(input);
        byte[] s12Bytes = s12.toByteArray();

        ByteArrayOutputStream riTop = new ByteArrayOutputStream();
        riTop.write((12 << 3) | 2);
        riTop.write(s12Bytes.length);
        riTop.write(s12Bytes);
        byte[] riPatched = engine.patchMode2Gaps(riTop.toByteArray());
        assertNotNull(riPatched, "/ri/report 嵌套 12.1.1 也应产出补丁结果");
        String riText = new String(riPatched, StandardCharsets.ISO_8859_1);
        assertTrue(riText.contains(vendorId), "/ri/report 12.1.1 补丁后应包含大写的 activeVendorId");
        assertFalse(riText.contains("00000000-0000-0000-0000-000000000000"), "/ri/report 12.1.1 旧占位 UUID 应被替换");
    }

    @Test
    void mobileGestaltPersonalizationIsolatesPerDeviceIdsWithoutBreakingPlist() throws Exception {
        byte[] raw;
        try (java.io.InputStream in = getClass().getResourceAsStream("/ms-baseline/MobileGestalt.plist")) {
            assertNotNull(in, "MobileGestalt.plist 基准资源应存在");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            raw = bos.toByteArray();
        }
        byte[] devA = GraceIpaEngine.personalizeMobileGestaltPlist(raw, "device-A-1001");
        byte[] devB = GraceIpaEngine.personalizeMobileGestaltPlist(raw, "device-B-2002");
        assertEquals(raw.length, devA.length, "原地等长替换不得改变 bplist 字节长度");
        assertEquals(raw.length, devB.length);
        assertEquals("bplist00", new String(devA, 0, 8, StandardCharsets.US_ASCII));
        assertFalse(Arrays.equals(devA, devB), "不同设备应派生不同的 MobileGestalt 唯一标识");
        String textA = new String(devA, StandardCharsets.ISO_8859_1);
        assertFalse(textA.contains("D9445696-AE95-4BE0-BB4D-B25803F49D92"), "静态 SIID 应被替换");
        assertFalse(textA.contains("79DC07EB-BA41-4D48-9ADF-354B00C8B7C7"), "静态 BID 应被替换");
        assertFalse(textA.contains("113D1E7E-F608-433D-95CA-D090AD96469D"), "静态 CacheUUID 应被替换");
    }
}
