package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Unicorn2 vs Dynarmic 性能与稳定性对比基准测试。
 *
 * <p>前置条件：本地存在 16.0.0 IPA（通过 -Dipa.path / UNIDBG_IPA_PATH / research/豆包-16.0.0.ipa 指定）。
 * 默认跳过，按需执行：
 * <pre>
 * sh ./mvnw test -Dmaven.test.skip=false -Dtest=GraceEngineBenchmarkTest -Dunidbg.benchmark=true
 * </pre>
 */
@EnabledIfSystemProperty(named = "unidbg.benchmark", matches = "true")
class GraceEngineBenchmarkTest {

    private static final String DEFAULT_IPA_PATH = "research/豆包-16.0.0.ipa";
    private static final String TEST_URL =
        "https://api5-normal-lf.doubao.com/samantha/chat/completion?aid=482431&version_code=16000047";
    private static final byte[] TEST_BODY = "{\"conversation_id\":\"bench\"}".getBytes(StandardCharsets.UTF_8);

    private static String resolveIpaPath() {
        String p = System.getProperty("ipa.path");
        if (p != null && !p.trim().isEmpty()) {
            return p;
        }
        String env = System.getenv("UNIDBG_IPA_PATH");
        if (env != null && !env.trim().isEmpty()) {
            return env;
        }
        return DEFAULT_IPA_PATH;
    }

    @Test
    void benchmarkUnicorn2VsDynarmic() {
        String ipaPath = resolveIpaPath();
        File ipaFile = new File(ipaPath);
        assumeTrue(ipaFile.isFile(), "IPA not found: " + ipaFile.getAbsolutePath());

        int warmup = Integer.getInteger("unidbg.benchmark.warmup", 10);
        int iterations = Integer.getInteger("unidbg.benchmark.iterations", 100);

        BenchResult unicorn = runBenchmark(ipaFile.getAbsolutePath(), false, warmup, iterations);
        assertNotNull(unicorn.sampleGorgon, "Unicorn2 should produce x-gorgon");
        assertTrue(unicorn.sampleGorgon.length() == 52 && unicorn.sampleGorgon.startsWith("8404"),
            "Unicorn2 x-gorgon format invalid: " + unicorn.sampleGorgon);

        BenchResult dynarmic = null;
        Throwable dynarmicError = null;
        boolean testDynarmic = Boolean.getBoolean("unidbg.benchmark.dynarmic");
        if (testDynarmic) {
            try {
                dynarmic = runBenchmark(ipaFile.getAbsolutePath(), true, warmup, iterations);
            } catch (Throwable t) {
                dynarmicError = t;
            }
        }

        System.out.println("============================================================");
        System.out.printf("IPA: %s (%.2f MiB), warmup=%d, iterations=%d%n",
            ipaFile.getName(), ipaFile.length() / (1024.0 * 1024.0), warmup, iterations);
        System.out.println(unicorn);
        if (testDynarmic) {
            if (dynarmic != null) {
                System.out.println(dynarmic);
                System.out.printf("Speedup (Dynarmic vs Unicorn2): %.2fx%n",
                    unicorn.avgMs / Math.max(0.001, dynarmic.avgMs));
            } else {
                System.out.println("Dynarmic FAILED: " + (dynarmicError != null ? dynarmicError.toString() : "unknown"));
            }
        }
        System.out.println("============================================================");
    }

    private BenchResult runBenchmark(String ipaPath, boolean dynarmic, int warmup, int iterations) {
        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaPath);
        props.setDynarmic(dynarmic);
        props.setVerbose(false);
        props.setPreload(false);

        long loadStart = System.nanoTime();
        try (GraceIpaEngine engine = new GraceIpaEngine(props)) {
            Map<String, String> first = engine.generateNativeSecurityHeaders(TEST_URL, TEST_BODY);
            long coldStartMs = (System.nanoTime() - loadStart) / 1_000_000L;
            if (first == null || first.get("x-gorgon") == null) {
                throw new IllegalStateException("Engine returned empty x-gorgon for dynarmic=" + dynarmic);
            }

            for (int i = 0; i < warmup; i++) {
                engine.generateNativeSecurityHeaders(TEST_URL + "&w=" + i, TEST_BODY);
            }

            long[] latenciesUs = new long[iterations];
            long totalStart = System.nanoTime();
            String lastGorgon = first.get("x-gorgon");
            for (int i = 0; i < iterations; i++) {
                long t0 = System.nanoTime();
                Map<String, String> h = engine.generateNativeSecurityHeaders(TEST_URL + "&i=" + i, TEST_BODY);
                latenciesUs[i] = (System.nanoTime() - t0) / 1_000L;
                if (h != null && h.get("x-gorgon") != null) {
                    lastGorgon = h.get("x-gorgon");
                }
            }
            long totalMs = (System.nanoTime() - totalStart) / 1_000_000L;
            Arrays.sort(latenciesUs);
            double avgMs = totalMs / (double) iterations;
            double p50Ms = latenciesUs[iterations / 2] / 1000.0;
            double p95Ms = latenciesUs[(int) (iterations * 0.95)] / 1000.0;
            double qps = iterations * 1000.0 / Math.max(1L, totalMs);
            return new BenchResult(dynarmic ? "Dynarmic" : "Unicorn2", coldStartMs, avgMs, p50Ms, p95Ms, qps, lastGorgon);
        }
    }

    private static final class BenchResult {
        final String backend;
        final long coldStartMs;
        final double avgMs;
        final double p50Ms;
        final double p95Ms;
        final double qps;
        final String sampleGorgon;

        BenchResult(String backend, long coldStartMs, double avgMs, double p50Ms, double p95Ms, double qps, String sampleGorgon) {
            this.backend = backend;
            this.coldStartMs = coldStartMs;
            this.avgMs = avgMs;
            this.p50Ms = p50Ms;
            this.p95Ms = p95Ms;
            this.qps = qps;
            this.sampleGorgon = sampleGorgon;
        }

        @Override
        public String toString() {
            return String.format("%-8s | coldStart=%5dms | avg=%6.2fms | p50=%6.2fms | p95=%6.2fms | QPS=%7.1f | gorgon=%s",
                backend, coldStartMs, avgMs, p50Ms, p95Ms, qps, sampleGorgon);
        }
    }
}
