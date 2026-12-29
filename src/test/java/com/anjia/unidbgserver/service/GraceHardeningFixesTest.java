package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.GraceRecycleFilter;
import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.arm.backend.BackendException;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 纯 Java 离线单元测试：覆盖 GraceIpaEngine / OutboundHttpClientService /
 * EnhancedDeviceFingerprintService / UnidbgProperties 的 P0/P1 加固修复。
 * 不依赖本地 IPA、设备或外部网络。
 */
class GraceHardeningFixesTest {

    private static GraceIpaEngine newEngine(long opTimeoutMs) {
        UnidbgProperties props = new UnidbgProperties();
        props.setPreload(false);
        props.setDynarmic(false);
        props.setOpTimeoutMs(opTimeoutMs);
        return new GraceIpaEngine(props);
    }

    @Test
    void secRandomCopyBytes_followsAppleAbiX0RndX1CountX2Bytes() {
        AtomicLong writtenPtr = new AtomicLong();
        AtomicReference<byte[]> writtenBytes = new AtomicReference<>();

        // Apple ABI: x0=rnd(kSecRandomDefault=0), x1=count(32), x2=bytes(0x16fd00000)
        long rc = GraceIpaEngine.fillSecRandomCopyBytes(
            0L, 32L, 0x16fd00000L, new SecureRandom(),
            (ptr, data) -> {
                writtenPtr.set(ptr);
                writtenBytes.set(data);
            }
        );
        assertEquals(0L, rc, "有效 count/bytesPtr 应返回 errSecSuccess(0)");
        assertEquals(0x16fd00000L, writtenPtr.get(), "必须写入 x2(bytes)，不能把 x1 当缓冲区指针");
        assertNotNull(writtenBytes.get());
        assertEquals(32, writtenBytes.get().length, "必须按 x1(count) 生成字节长度，不能把 x0 当长度");

        // count == 0 直接成功返回 0，不写内存
        writtenPtr.set(0L);
        assertEquals(0L, GraceIpaEngine.fillSecRandomCopyBytes(0L, 0L, 0x16fd00000L, new SecureRandom(),
            (ptr, data) -> writtenPtr.set(ptr)));
        assertEquals(0L, writtenPtr.get());

        // 非法参数（空指针、负长度、超长）返回 -1
        assertEquals(-1L, GraceIpaEngine.fillSecRandomCopyBytes(0L, 16L, 0L, new SecureRandom(), (p, d) -> {}));
        assertEquals(-1L, GraceIpaEngine.fillSecRandomCopyBytes(0L, -1L, 0x1000L, new SecureRandom(), (p, d) -> {}));
        assertEquals(-1L, GraceIpaEngine.fillSecRandomCopyBytes(0L, 100_000L, 0x1000L, new SecureRandom(), (p, d) -> {}));
    }

    @Test
    void graceBase_fallsBackTo0x100000000WhenZeroOrUnmapped() {
        assertEquals(0x100000000L, GraceIpaEngine.resolveGraceBase(0L));
        assertEquals(0x100000000L, GraceIpaEngine.resolveGraceBase(0x40000000L));
        assertEquals(0x100000000L, GraceIpaEngine.resolveGraceBase(0x100000000L));
        assertEquals(0x104000000L, GraceIpaEngine.resolveGraceBase(0x104000000L));

        try (GraceIpaEngine engine = newEngine(60_000L)) {
            assertEquals(0x100000000L, engine.graceBase());
            assertEquals(0x11ce00c70L, engine.graceBase() + 0x1ce00c70L,
                "ByteBuf vtable 偏移在 base==0 时仍必须落到 0x11ce00c70 而非未映射 0x1ce00c70");
        }
    }

    @Test
    void applyMsIdentityFromUrl_clearsStaleIdentityOnColdStartZeroOrMissingDeviceId() {
        try (GraceIpaEngine engine = newEngine(60_000L)) {
            List<String> calls = new ArrayList<>();
            java.util.function.BiPredicate<String, String> recorder = (sel, val) -> {
                calls.add(sel + "=" + val);
                return true;
            };

            // 1. 设备 A 正常注入
            engine.applyMsIdentityFromUrl(
                "https://api-normal.doubao.com/chat?device_id=111111&iid=222222&sessionid=sessA",
                recorder);
            assertEquals("111111", engine.getLastInjectedDeviceId());
            assertEquals("222222", engine.getLastInjectedInstallId());
            assertEquals("sessA", engine.getLastInjectedSessionId());
            assertEquals(
                Arrays.asList("setDeviceID=111111", "setBDDeviceID=111111", "setInstallID=222222", "setSessionID=sessA"),
                calls);

            // 2. 同设备幂等不重复注入
            calls.clear();
            engine.applyMsIdentityFromUrl(
                "https://api-normal.doubao.com/chat?device_id=111111&iid=222222&sessionid=sessA",
                recorder);
            assertTrue(calls.isEmpty(), "相同身份不应重复触发原生 setter");

            // 3. 新设备冷注册（device_id=0，无 iid/sessionid）：必须清空缓存并向原生写空串重置
            engine.applyMsIdentityFromUrl(
                "https://api-normal.doubao.com/service/2/device_register/?device_id=0&aid=482431",
                recorder);
            assertNull(engine.getLastInjectedDeviceId(), "冷启 device_id=0 后 lastInjectedDeviceId 必须清空");
            assertNull(engine.getLastInjectedInstallId(), "冷启无 iid 后 lastInjectedInstallId 必须清空");
            assertNull(engine.getLastInjectedSessionId(), "冷启无 sessionid 后 lastInjectedSessionId 必须清空");
            assertEquals(
                Arrays.asList("setDeviceID=", "setBDDeviceID=", "setInstallID=", "setSessionID="),
                calls);

            // 4. 再次冷注册（缺 device_id）：已清空状态，不重复调用
            calls.clear();
            engine.applyMsIdentityFromUrl(
                "https://api-normal.doubao.com/service/2/device_register/?aid=482431",
                recorder);
            assertTrue(calls.isEmpty());

            // 5. 新设备 B 注册后带上新 device_id 正常注入
            engine.applyMsIdentityFromUrl(
                "https://api-normal.doubao.com/chat?device_id=999999&iid=888888",
                recorder);
            assertEquals("999999", engine.getLastInjectedDeviceId());
            assertEquals("888888", engine.getLastInjectedInstallId());
            assertEquals(
                Arrays.asList("setDeviceID=999999", "setBDDeviceID=999999", "setInstallID=888888"),
                calls);
        }
    }

    @Test
    void poisonedCircuitBreaker_tripsOnTimeoutAndTriggersRecycleFilter503() throws Exception {
        try (GraceIpaEngine engine = newEngine(80L)) {
            // 默认 maxRequests=0 且未触发故障时 needsRestart 保持 false
            assertFalse(engine.isPoisoned());
            assertFalse(engine.needsRestart());

            // 普通业务异常不应毒化引擎
            assertThrows(IllegalArgumentException.class, () ->
                engine.executeOnEmulatorThread("normal-biz-err", () -> {
                    throw new IllegalArgumentException("bad param");
                }));
            assertFalse(engine.isPoisoned());
            assertFalse(engine.needsRestart());

            // 超时立即毒化引擎
            CountDownLatch release = new CountDownLatch(1);
            try {
                assertThrows(RuntimeException.class, () ->
                    engine.executeOnEmulatorThread("hung-native-call", () -> {
                        release.await(5, TimeUnit.SECONDS);
                        return "late";
                    }));
                assertTrue(engine.isPoisoned(), "TimeoutException 必须置 poisoned=true");
                assertTrue(engine.needsRestart(), "poisoned=true 时 needsRestart 必须返回 true");
                assertEquals(Boolean.TRUE, engine.getRuntimeDiagnostics().get("poisoned"));
                assertEquals(Boolean.TRUE, engine.getRuntimeDiagnostics().get("needsRestart"));

                // 验证 GraceRecycleFilter 立即返回 503 由 Nginx 摘流
                GraceRecycleFilter filter = new GraceRecycleFilter(engine);
                MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/gorgon/sign");
                req.setRequestURI("/api/gorgon/sign");
                MockHttpServletResponse res = new MockHttpServletResponse();
                MockFilterChain chain = new MockFilterChain();
                filter.doFilter(req, res, chain);
                assertEquals(503, res.getStatus());
                assertNull(chain.getRequest());
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void poisonedCircuitBreaker_tripsOnUnrecoverableNativeBackendException() {
        try (GraceIpaEngine engine = newEngine(5_000L)) {
            assertFalse(engine.isPoisoned());
            assertThrows(RuntimeException.class, () ->
                engine.executeOnEmulatorThread("native-crash", () -> {
                    throw new BackendException("UC_ERR_FETCH_UNMAPPED");
                }));
            assertTrue(engine.isPoisoned(), "BackendException 必须置 poisoned=true");
            assertTrue(engine.needsRestart(), "原生崩溃后 needsRestart 必须返回 true");
        }
    }

    @Test
    void boundedLruCaches_evictOldestBeyondCapacity() {
        Map<String, Integer> map = GraceIpaEngine.newBoundedLruMap(3);
        map.put("k1", 1);
        map.put("k2", 2);
        map.put("k3", 3);
        map.get("k1"); // touch k1 so k2 becomes eldest
        map.put("k4", 4);
        assertEquals(3, map.size());
        assertTrue(map.containsKey("k1"));
        assertFalse(map.containsKey("k2"));
        assertTrue(map.containsKey("k3"));
        assertTrue(map.containsKey("k4"));

        Set<String> set = GraceIpaEngine.newBoundedLruSet(2);
        set.add("a");
        set.add("b");
        set.add("c");
        assertEquals(2, set.size());
        assertFalse(set.contains("a"));
        assertTrue(set.contains("b"));
        assertTrue(set.contains("c"));
    }

    @Test
    void perDeviceVendorIdAndAtomicContextIsolation_neverBleedsAcrossDevices() throws Exception {
        try (GraceIpaEngine engine = newEngine(5_000L)) {
            String vendorA = "11111111-2222-3333-4444-555555555555";
            String vendorB = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
            engine.registerDeviceTiming("dev-A", "1754714669.111111", 1754714600L, 1797400000L,
                111111000L, 100L, 200L, 300L);
            engine.registerDeviceTiming("dev-B", "1754714999.222222", 1754714900L, 1797409999L,
                222222000L, 400L, 500L, 600L);
            engine.setDeviceVendorId("dev-A", vendorA.toLowerCase());
            engine.setDeviceVendorId("dev-B", vendorB.toLowerCase());
            engine.setGfCollectConfig("BASE_GF");

            assertEquals(vendorA, engine.getDeviceVendorId("dev-A"));
            assertEquals(vendorB, engine.getDeviceVendorId("dev-B"));
            assertEquals(vendorA, engine.resolveVendorIdForDevice("dev-A"));
            assertEquals(vendorB, engine.resolveVendorIdForDevice("dev-B"));

            // 在 emulator 单线程内原子绑定 dev-A + GF_A，并确认退出后还原为 BASE_GF
            String observedA = engine.executeOnEmulatorThread("ctx-A", () ->
                engine.runWithDeviceContextOnEmulatorThread("dev-A", null, "GF_A", () ->
                    engine.resolveVendorIdForDevice("dev-A") + "|" + engine.hasGfCollectConfig()
                ));
            assertEquals(vendorA + "|true", observedA);

            // 模拟 dev-A 与 dev-B 的模式2 补丁：各自拿到自己的 vendorId，互不串号
            byte[] oldUuid = "00000000-0000-0000-0000-000000000000".getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream inner = new ByteArrayOutputStream();
            inner.write(0xA2);
            inner.write(0x01);
            inner.write(oldUuid.length);
            inner.write(oldUuid);
            byte[] innerBytes = inner.toByteArray();
            ByteArrayOutputStream top = new ByteArrayOutputStream();
            top.write((1 << 3) | 2);
            top.write(innerBytes.length);
            top.write(innerBytes);
            byte[] proto = top.toByteArray();

            byte[] patchedA = engine.executeOnEmulatorThread("patch-A", () ->
                engine.runWithDeviceContextOnEmulatorThread("dev-A", null, null, () -> engine.patchMode2Gaps(proto)));
            byte[] patchedB = engine.executeOnEmulatorThread("patch-B", () ->
                engine.runWithDeviceContextOnEmulatorThread("dev-B", null, null, () -> engine.patchMode2Gaps(proto)));
            assertTrue(new String(patchedA, StandardCharsets.ISO_8859_1).contains(vendorA));
            assertFalse(new String(patchedA, StandardCharsets.ISO_8859_1).contains(vendorB));
            assertTrue(new String(patchedB, StandardCharsets.ISO_8859_1).contains(vendorB));
            assertFalse(new String(patchedB, StandardCharsets.ISO_8859_1).contains(vendorA));
        }
    }

    @Test
    void outboundHttpClient_rejectsCrlfInHeadersAndMethod() {
        OutboundHttpClientService client = new OutboundHttpClientService();

        Map<String, String> badVal = Collections.singletonMap("X-Test", "ok\r\nInjected: evil");
        assertThrows(IllegalArgumentException.class,
            () -> client.send("GET", "http://127.0.0.1:1/test", badVal, null));

        Map<String, String> badKey = Collections.singletonMap("X-Test\nEvil", "val");
        assertThrows(IllegalArgumentException.class,
            () -> client.send("GET", "http://127.0.0.1:1/test", badKey, null));

        assertThrows(IllegalArgumentException.class,
            () -> client.send("GET\r\n", "http://127.0.0.1:1/test", null, null));

        // 合法头不抛异常
        OutboundHttpClientService.validateHeaders(Collections.singletonMap("User-Agent", "Grace/16.0.0"));
    }

    @Test
    void outboundHttpClient_readChunkedBodyEnforces32MbCapAndParsesValidChunks() throws Exception {
        assertEquals(32 * 1024 * 1024, OutboundHttpClientService.MAX_RESPONSE_BODY_BYTES);

        // 正常多段 chunk 正常拼装
        String validChunked = "5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        byte[] decoded = OutboundHttpClientService.readChunkedBody(
            new ByteArrayInputStream(validChunked.getBytes(StandardCharsets.ISO_8859_1)));
        assertEquals("hello world", new String(decoded, StandardCharsets.UTF_8));

        // 单块声明超 32MB 直接拒绝（不分配 32MB+ 数组）
        String over32MbHeader = "2000001\r\n"; // 32MB + 1 byte
        assertThrows(IOException.class, () -> OutboundHttpClientService.readChunkedBody(
            new ByteArrayInputStream(over32MbHeader.getBytes(StandardCharsets.ISO_8859_1))));

        // 多块累计超过上限时拒绝
        String twoChunksOverLimit = "6\r\n123456\r\n6\r\n789012\r\n0\r\n\r\n";
        assertThrows(IOException.class, () -> OutboundHttpClientService.readChunkedBody(
            new ByteArrayInputStream(twoChunksOverLimit.getBytes(StandardCharsets.ISO_8859_1)), 10));

        // readAll 同样受上限保护
        InputStream bigStream = new ByteArrayInputStream(new byte[32]);
        assertThrows(IOException.class, () -> OutboundHttpClientService.readAll(bigStream, 16));
    }

    @Test
    void deviceFingerprint_sessionCookiesAreThreadSafeUnderConcurrentReadWrite() throws Exception {
        EnhancedDeviceFingerprintService.DeviceFingerprint fp =
            new EnhancedDeviceFingerprintService.DeviceFingerprint();
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Callable<Void>> tasks = new ArrayList<>();
            for (int t = 0; t < 4; t++) {
                final int tid = t;
                tasks.add(() -> {
                    for (int i = 0; i < 200; i++) {
                        Map<String, String> batch = new LinkedHashMap<>();
                        batch.put("k_" + tid + "_" + i, "v_" + i);
                        fp.putSessionCookies(batch);
                        for (Map.Entry<String, String> e : fp.getSessionCookies().entrySet()) {
                            assertNotNull(e.getKey());
                            assertNotNull(e.getValue());
                        }
                    }
                    return null;
                });
            }
            for (Future<Void> f : pool.invokeAll(tasks)) {
                f.get(10, TimeUnit.SECONDS);
            }
            assertEquals(800, fp.getSessionCookies().size());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void unidbgProperties_defaultsOpTimeoutTo60SecondsAndPreservesInCopy() {
        UnidbgProperties props = new UnidbgProperties();
        assertEquals(60_000L, props.getOpTimeoutMs());
        UnidbgProperties copy = props.copy();
        assertEquals(60_000L, copy.getOpTimeoutMs());
        assertNotEquals(0L, copy.getOpTimeoutMs());
    }
}
