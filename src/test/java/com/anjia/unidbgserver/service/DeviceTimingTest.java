package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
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

    @Test
    void sec10PatchAlignsD26D27WithGetTokenAndKeepsRealS100ToS102() throws Exception {
        // 真机 16.3.0：d26/d27 与 /sdi/get_token 1.140/1.141 同源（实测 83671304 / 48546387）
        String s10 = "{\"d14\":1797988212,\"d18\":691597356,\"d26\":302255165000,\"d27\":302255164000,\"d28\":\"no_switch\"}";
        String fixed10 = GraceIpaEngine.patchSec10Field10Json(s10, null, "dev-test-123", 83671304L, 48546387L);
        assertTrue(fixed10.contains("\"d26\":83671304"), "d26 应与 1.140 同源: " + fixed10);
        assertTrue(fixed10.contains("\"d27\":48546387"), "d27 应与 1.141 同源: " + fixed10);

        // 本地 native 原文 d26/d27 可能带 .0 小数或科学计数法（epoch 微秒），替换后不应残留
        String s10dec = "{\"d18\":691597356,\"d26\":1798628782812000.0,\"d27\":1798628782811000.0}";
        String fixed10dec = GraceIpaEngine.patchSec10Field10Json(s10dec, null, "dev-test-123", 83671304L, 48546387L);
        assertTrue(fixed10dec.contains("\"d26\":83671304,"), fixed10dec);
        assertTrue(fixed10dec.contains("\"d27\":48546387}"), fixed10dec);
        assertFalse(fixed10dec.contains(".0"), "不应残留 .0 小数: " + fixed10dec);

        String s10sci = "{\"d18\":691597356,\"d26\":1.798633210044e+15,\"d27\":1.798633210043e+15}";
        String fixed10sci = GraceIpaEngine.patchSec10Field10Json(s10sci, null, "dev-test-123", 83671304L, 48546387L);
        assertTrue(fixed10sci.contains("\"d26\":83671304,"), fixed10sci);
        assertTrue(fixed10sci.contains("\"d27\":48546387}"), fixed10sci);
        assertFalse(fixed10sci.contains("e+15"), "不应残留科学计数法后缀: " + fixed10sci);

        String untouched = "{\"d18\":449331550,\"d26\":449331550123,\"d27\":449331549123}";
        assertEquals(untouched, GraceIpaEngine.patchSec10Field10Json(untouched, null),
            "未传 1.140/1.141 时不应改写 d26/d27");

        // 真机 16.3.0 实测 s100=-1, s101=-1, s102=1, s111="45"
        String s11 = "{\"s0\":\"99745130\",\"s100\":0,\"s101\":0,\"s102\":0,\"s103\":0,\"s105\":0,\"s107\":\"6A61C5FC-0134-3F95-BA92-891DA4906538\"}";
        String fixed11 = GraceIpaEngine.patchSec10Field11Json(s11);
        assertTrue(fixed11.contains("\"s100\":-1"), "s100 应为 -1: " + fixed11);
        assertTrue(fixed11.contains("\"s101\":-1"), "s101 应为 -1: " + fixed11);
        assertTrue(fixed11.contains("\"s102\":1"), "s102 应为 1: " + fixed11);
        assertTrue(fixed11.contains("\"s107\":\"6A61C5FC-0134-3F95-BA92-891DA4906538\""), "s107 不应受影响");
    }

    @Test
    void f4Sec8AndSec10TimestampAndObjcPathPatchingNormalizesFreshContainerClocks() {
        long nowSec = System.currentTimeMillis() / 1000L;
        long histInstallSec = 1754714764L;

        String sec85 = "{\"a\":" + nowSec + ",\"m\":" + nowSec + ",\"c\":" + nowSec + ",\"b\":" + nowSec + "}";
        String fixed85 = GraceIpaEngine.patchSec8Field5Json(sec85, histInstallSec);
        assertTrue(fixed85.contains("\"a\":" + nowSec), "atime 应保持当前访问时间: " + fixed85);
        assertTrue(fixed85.contains("\"m\":" + histInstallSec), "mtime 应归一化为历史安装时间: " + fixed85);
        assertTrue(fixed85.contains("\"c\":" + histInstallSec), "ctime 应归一化为历史安装时间: " + fixed85);
        assertTrue(fixed85.contains("\"b\":" + histInstallSec), "birthtime 应归一化为历史安装时间: " + fixed85);

        String s11 = "{\"s100\":1,\"s111\":\"" + nowSec + "\",\"s112\":0}";
        String fixed11 = GraceIpaEngine.patchSec10Field11Json(s11, histInstallSec);
        assertTrue(fixed11.contains("\"s100\":-1"), "s100 应为 -1");
        assertTrue(fixed11.contains("\"s111\":\"45\""), "s111 真机为 \"45\": " + fixed11);

        String s12 = "{\"a103\":\"1796297688|1796297688|1796297688\",\"a104\":\"1796297689|1796297689|1796297689\",\"a105\":\""
            + nowSec + "|" + nowSec + "|" + nowSec + "\"}";
        String fixed12 = GraceIpaEngine.patchSec10Field12Json(s12, histInstallSec);
        assertTrue(fixed12.contains("\"a103\":\"" + histInstallSec + "|" + histInstallSec + "|" + histInstallSec + "\""), fixed12);
        assertTrue(fixed12.contains("\"a105\":\"" + (nowSec - 1L) + "|" + (nowSec + 1L) + "|" + (nowSec - 1L) + "\""),
            "a105 真机为当前秒: " + fixed12);

        String s101 = "{\"2003\":{\"oc\":[\"\",\"/usr/lib/libobjc.A.dylib\",\"\"]}}";
        String fixed101 = GraceIpaEngine.patchSec10Field1Json(s101);
        assertTrue(fixed101.contains("/usr/lib/libobjc.A.dylib"), "真机 oc 保留 libobjc 路径: " + fixed101);

        String s101Full = "{\"psrusg\":\"\",\"opps\":\"\",\"cpps\":\"\",\"fc\":\"[\\\"\\\",\\\"\\\",\\\"\\\",\\\"\\\",\\\"\\\",\\\"\\\"]\","
            + "\"tf_i\":\"{\\\"a\\\":false,\\\"b\\\":false,\\\"c\\\":false,\\\"d\\\":false,\\\"e\\\":false,\\\"f\\\":false,\\\"g\\\":{},\\\"h\\\":{},\\\"i\\\":[],\\\"j\\\":{}}\","
            + "\"dyn_feature\":{\"cfg_crc\":\"288b38e2\",\"2001\":{\"files\":[false,false],\"ver\":1},"
            + "\"2002\":{\"dylibs\":\"!empty!\",\"regionfns\":\"!empty!\",\"ver\":1},"
            + "\"2003\":{\"oc\":[\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\"],\"c\":[false,false,false,false,false,false],\"ver\":2},"
            + "\"2004\":{\"results\":[[0,\"\"],[0,\"\"]] ,\"ver\":1}}}";
        String fixed101Full = GraceIpaEngine.patchSec10Field1Json(s101Full, "dev-test-123",
            "/private/var/containers/Bundle/Application/UUID/Grace.app", histInstallSec);
        assertFalse(fixed101Full.contains("\"psrusg\":\"\""), fixed101Full);
        assertTrue(fixed101Full.contains("\"opps\":\"\""), "opps 真机为空串，不得反向补值: " + fixed101Full);
        assertTrue(fixed101Full.contains("\"cpps\":\"\""), "cpps 真机为空串，不得反向补值: " + fixed101Full);
        assertTrue(fixed101Full.contains("1031a6f000021fd6030100547f2303d5"), "fc 应替换为真机 6 段 hex: " + fixed101Full);
        assertTrue(fixed101Full.contains("FlowBasicDynamic.framework"), fixed101Full);
        assertTrue(fixed101Full.contains("\\\"a\\\":true"), "tf_i 应补全为真机形态: " + fixed101Full);
        assertTrue(fixed101Full.contains("/usr/lib/libobjc.A.dylib"), "2003.oc 应包含 libobjc: " + fixed101Full);
        assertTrue(fixed101Full.contains("503a80d2011000d4030100547f2303d5"), fixed101Full);
        assertTrue(fixed101Full.contains("\"dylibs\":\"!empty!\""), "2002 保持 !empty!: " + fixed101Full);

        String s1010Full = "{\"d18\":449331550,\"d20\":false,\"d21\":false,\"d23\":\"!noperm!\",\"d24\":\"!noperm!\",\"d25\":\"\"}";
        String fixed1010Full = GraceIpaEngine.patchSec10Field10Json(s1010Full, null, "dev-test-123");
        assertTrue(fixed1010Full.contains("\"d20\":false"), "d20 真机为 false，不得反转: " + fixed1010Full);
        assertTrue(fixed1010Full.contains("\"d21\":false"), "d21 真机为 false，不得反转: " + fixed1010Full);
        assertFalse(fixed1010Full.contains("!noperm!"), fixed1010Full);
        assertFalse(fixed1010Full.contains("\"d25\":\"\""), fixed1010Full);

        String s1011Full = "{\"s109\":\"\",\"s110\":\"\"}";
        String fixed1011Full = GraceIpaEngine.patchSec10Field11Json(s1011Full, histInstallSec, "dev-test-123");
        assertFalse(fixed1011Full.contains("\"s109\":\"\""), fixed1011Full);
        assertFalse(fixed1011Full.contains("\"s110\":\"\""), fixed1011Full);
    }

    @Test
    void darwinArm64KinfoProcHasStandardLayoutAndNoTracedFlag() {
        byte[] kp = GraceIpaEngine.buildDarwinArm64KinfoProc(1721, 1798450000L, 123456, "Grace");
        assertEquals(648, kp.length);
        java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(kp).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        assertEquals(1798450000L, bb.getLong(0x00));
        assertEquals(123456, bb.getInt(0x08));
        int pFlag = bb.getInt(0x20);
        assertEquals(0, pFlag & 0x800, "p_flag 不应包含 P_TRACED(0x800)");
        assertEquals(1721, bb.getInt(0x28));
        assertEquals("Grace", new String(kp, 0xf3, 5, StandardCharsets.US_ASCII));
        assertEquals(501, bb.getInt(0x188));
        assertEquals(501, bb.getInt(0x1a4));
        assertEquals(1, bb.getInt(0x230));
        assertEquals(0xe5000000L, GraceIpaEngine.resolveUsrStack64(0xe5000000L),
            "KERN_USRSTACK64 应返回模拟器真实栈顶，避免 libsystem_pthread 栈边界错位");
        assertEquals(0x16fdff000L, GraceIpaEngine.resolveUsrStack64(0L));
    }

    @Test
    void parseMsScenesSplitsCommaSeparatedCold2Scenes() {
        assertEquals(java.util.Collections.emptyList(), GraceIpaEngine.parseMsScenes(null));
        assertEquals(java.util.Collections.emptyList(), GraceIpaEngine.parseMsScenes(" , "));
        assertEquals(
            java.util.Arrays.asList("cold_start"),
            GraceIpaEngine.parseMsScenes("cold_start")
        );
        assertEquals(
            java.util.Arrays.asList("cold_start", "after_launch"),
            GraceIpaEngine.parseMsScenes(" cold_start , after_launch , ")
        );
    }

    @Test
    void keychainKeyExtractionAndBindPortGuardWorkCorrectly() {
        assertEquals(
            "com.bytedance.safeguard.data|1798458850645",
            GraceIpaEngine.extractKeychainKey("bplist00|com.bytedance.safeguard.data|1798458850645|NSDictionary")
        );
        assertEquals("", GraceIpaEngine.extractKeychainKey("16.1.1|Apple Inc."));
        assertEquals("", GraceIpaEngine.extractKeychainKey(null));

        assertFalse(GraceIpaEngine.isPrivilegedBindPort(0));
        assertTrue(GraceIpaEngine.isPrivilegedBindPort(80));
        assertTrue(GraceIpaEngine.isPrivilegedBindPort(443));
        assertFalse(GraceIpaEngine.isPrivilegedBindPort(1024));
        assertFalse(GraceIpaEngine.isPrivilegedBindPort(8080));
    }

    @Test
    void securityKeyHandleIsolationAndSeededWarmupGateWorkCorrectly() {
        byte[] pk1 = new byte[]{0x30, 0x01, 0x11};
        byte[] pk2 = new byte[]{0x30, 0x02, 0x22};
        java.util.Map<Long, byte[]> byData = new java.util.HashMap<>();
        java.util.Map<Long, byte[]> byHandle = new java.util.HashMap<>();
        byData.put(0x1001L, pk1);
        byData.put(0x2002L, pk2);

        long h1 = GraceIpaEngine.resolveSecurityKeyHandle(byData, byHandle, 0x1001L, 0xA001L, 0xB002L, pk1);
        long h2 = GraceIpaEngine.resolveSecurityKeyHandle(byData, byHandle, 0x2002L, 0xA001L, 0xB002L, pk1);
        assertEquals(0xA001L, h1, "pk1 dataPtr 应返回主句柄");
        assertEquals(0xB002L, h2, "pk2 dataPtr 应返回副句柄实现隔离");
        assertArrayEquals(pk1, GraceIpaEngine.resolveSecurityPublicKeyDer(byHandle, h1, pk1));
        assertArrayEquals(pk2, GraceIpaEngine.resolveSecurityPublicKeyDer(byHandle, h2, pk1));
        assertArrayEquals(pk1, GraceIpaEngine.resolveSecurityPublicKeyDer(byHandle, 0x9999L, pk1),
            "未知句柄应回退主公钥");

        assertFalse(GraceIpaEngine.shouldRunSeededMsWarmup(true, "/tmp/seed", null));
        assertFalse(GraceIpaEngine.shouldRunSeededMsWarmup(false, "", null));
        assertFalse(GraceIpaEngine.shouldRunSeededMsWarmup(false, "/tmp/seed", "false"));
        assertTrue(GraceIpaEngine.shouldRunSeededMsWarmup(false, "/tmp/seed", null));
        assertTrue(GraceIpaEngine.shouldRunSeededMsWarmup(false, "/tmp/seed", "true"));
    }

    @Test
    void sec6UptimeFieldsUseBootRelativeTimeAndSec8RemovesExtraFlags() {
        // 真机 16.3.0：6.18 为 CLOCK_UPTIME_RAW 活跃秒（sint64 ZigZag），6.2002 为活跃纳秒字符串；
        // 6.3=zh-Hans-CN, 6.6=kern.bootsessionuuid, 6.8=ARM64E
        java.util.List<GraceIpaEngine.PbField> sec6 = new java.util.ArrayList<>();
        sec6.add(new GraceIpaEngine.PbField(3, 2, 0, "zh".getBytes(StandardCharsets.UTF_8)));
        sec6.add(new GraceIpaEngine.PbField(8, 2, 0, "arm64e".getBytes(StandardCharsets.UTF_8)));
        sec6.add(new GraceIpaEngine.PbField(18, 0, 3597257574L, null)); // zigzag(Unix 纪元秒)
        sec6.add(new GraceIpaEngine.PbField(2002, 2, 0,
            "1798628787511000000".getBytes(StandardCharsets.UTF_8)));
        assertTrue(GraceIpaEngine.patchSec6Fields(sec6, "dev-test-123", 691_597_356L)); // d18≈8 天
        boolean found3 = false;
        boolean found6 = false;
        boolean found8 = false;
        boolean found18 = false;
        boolean found2002 = false;
        long activeSec = -1L;
        String activeNsStr = null;
        for (GraceIpaEngine.PbField f : sec6) {
            if (f.field == 3) {
                found3 = true;
                assertEquals("zh-Hans-CN", new String(f.bytes, StandardCharsets.UTF_8));
            } else if (f.field == 6) {
                found6 = true;
                assertEquals(36, f.bytes.length, "6.6 应为 36 字节标准 UUID");
            } else if (f.field == 8) {
                found8 = true;
                assertEquals("ARM64E", new String(f.bytes, StandardCharsets.UTF_8));
            } else if (f.field == 18) {
                found18 = true;
                activeSec = f.varint >>> 1;
            } else if (f.field == 2002) {
                found2002 = true;
                activeNsStr = new String(f.bytes, StandardCharsets.UTF_8);
            }
        }
        assertTrue(found3 && found6 && found8 && found18 && found2002);
        assertTrue(activeSec > 0L && activeSec < 691_597L, "6.18 应严格小于 d18/1000: " + activeSec);
        assertNotNull(activeNsStr);
        assertFalse(activeNsStr.endsWith("000000"), "6.2002 末尾不应为 6 个 0: " + activeNsStr);
        assertEquals(activeSec, Long.parseLong(activeNsStr) / 1_000_000_000L,
            "6.2002 秒位应与 6.18 一致: " + activeNsStr);

        // 真机 16.3.0 top.4.15 为豆包官方 Team ID base64；4.23 不存在
        java.util.List<GraceIpaEngine.PbField> sec4 = new java.util.ArrayList<>();
        assertTrue(GraceIpaEngine.patchSec4Fields(sec4));
        assertEquals(1, sec4.size());
        assertEquals(15, sec4.get(0).field);
        assertEquals("b64-OTZMNzhINkxNSA==", new String(sec4.get(0).bytes, StandardCharsets.UTF_8));
        assertFalse(GraceIpaEngine.patchSec4Fields(sec4), "已有 4.15 时不应重复写入");

        java.util.List<GraceIpaEngine.PbField> sec4With23 = new java.util.ArrayList<>();
        sec4With23.add(new GraceIpaEngine.PbField(23, 0, 3597068616L, null));
        assertTrue(GraceIpaEngine.patchSec4Fields(sec4With23));
        boolean has4_23 = false;
        boolean has4_15 = false;
        for (GraceIpaEngine.PbField f : sec4With23) {
            if (f.field == 23) {
                has4_23 = true;
            } else if (f.field == 15) {
                has4_15 = true;
            }
        }
        assertFalse(has4_23, "真机 16.3.0 无 4.23，应被移除");
        assertTrue(has4_15, "应补齐 4.15");

        // 真机 16.3.0 无 8.13 / 8.73；8.69 证书 Subject 顺序归一化
        java.util.List<GraceIpaEngine.PbField> sec8 = new java.util.ArrayList<>();
        sec8.add(new GraceIpaEngine.PbField(13, 0, 512L, null));
        sec8.add(new GraceIpaEngine.PbField(73, 0, 2L, null));
        sec8.add(new GraceIpaEngine.PbField(69, 2, 0,
            "KkhjZGNvbS5ib3QuZG91YmFvcXFD".getBytes(StandardCharsets.UTF_8)));
        assertTrue(GraceIpaEngine.patchSec8ExtraFields(sec8, "dev-test-123", "UUID"));
        boolean has13 = false;
        boolean has73 = false;
        boolean has69 = false;
        for (GraceIpaEngine.PbField f : sec8) {
            if (f.field == 13) {
                has13 = true;
            } else if (f.field == 73) {
                has73 = true;
            } else if (f.field == 69) {
                has69 = true;
                assertEquals("Y29tLmJvdC5kb3ViYW9zdWJqZWN0LkNOKkhjZHFx",
                    new String(f.bytes, StandardCharsets.UTF_8), "8.69 应为真机证书 Subject base64");
            }
        }
        assertFalse(has13, "8.13 应被移除");
        assertFalse(has73, "8.73 应被移除");
        assertTrue(has69);
    }
}
