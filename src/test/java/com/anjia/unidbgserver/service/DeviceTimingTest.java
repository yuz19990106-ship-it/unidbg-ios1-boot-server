package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
}
