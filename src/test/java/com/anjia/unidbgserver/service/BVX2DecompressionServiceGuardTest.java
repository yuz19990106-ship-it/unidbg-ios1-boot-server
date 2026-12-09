package com.anjia.unidbgserver.service;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.zip.Deflater;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * BVX2DecompressionService 安全边界与完整性单元测试（纯 Java，无外部依赖）。
 */
class BVX2DecompressionServiceGuardTest {

    private final BVX2DecompressionService service = new BVX2DecompressionService();

    @Test
    void testValidRawDeflateDecompressesAccurately() {
        byte[] expected = repeatSample("raw-deflate-payload-1234567890|", 64);
        byte[] compressed = deflate(expected, true);

        byte[] actual = service.decompress(compressed);
        assertArrayEquals(expected, actual);
    }

    @Test
    void testValidZlibDecompressesAccurately() {
        byte[] expected = repeatSample("zlib-deflate-payload-abcdefg|", 64);
        byte[] compressed = deflate(expected, false);

        byte[] actual = service.decompress(compressed);
        assertArrayEquals(expected, actual);
    }

    @Test
    void testValidGzipDecompressesAccurately() throws IOException {
        byte[] expected = repeatSample("gzip-payload-hello-bvx2|", 64);
        byte[] compressed = gzip(expected);

        byte[] actual = service.decompress(compressed);
        assertArrayEquals(expected, actual);
    }

    @Test
    void testTruncatedRawDeflateDoesNotReturnPartialBytes() {
        // 构造较长且低冗余的输入，使截断后的流在 needsInput 之前已经产出部分解压字节
        byte[] original = new byte[8192];
        for (int i = 0; i < original.length; i++) {
            original[i] = (byte) ((i * 31 + 17) & 0xFF);
        }
        byte[] fullDeflate = deflate(original, true);
        assertTrue(fullDeflate.length > 16, "压缩数据长度应足以构造截断测试");

        byte[] truncated = Arrays.copyOf(fullDeflate, fullDeflate.length / 2);

        RuntimeException ex = assertThrows(RuntimeException.class, () -> service.decompress(truncated));
        assertTrue(!(ex instanceof IllegalStateException), "截断流应返回普通失败以便上层回退，而非误报超限");
    }

    @Test
    void testTruncatedZlibDoesNotReturnPartialBytes() {
        byte[] original = new byte[8192];
        for (int i = 0; i < original.length; i++) {
            original[i] = (byte) ((i * 19 + 7) & 0xFF);
        }
        byte[] fullZlib = deflate(original, false);
        assertTrue(fullZlib.length > 16, "压缩数据长度应足以构造截断测试");

        byte[] truncated = Arrays.copyOf(fullZlib, fullZlib.length / 2);

        RuntimeException ex = assertThrows(RuntimeException.class, () -> service.decompress(truncated));
        assertTrue(!(ex instanceof IllegalStateException), "截断流应返回普通失败以便上层回退，而非误报超限");
    }

    @Test
    void testOversizedRawDeflateThrowsIllegalStateException() {
        byte[] oversized = new byte[BVX2DecompressionService.MAX_DECOMPRESSED_CAP + 65536];
        byte[] zipBomb = deflate(oversized, true);

        IllegalStateException ex = assertThrows(IllegalStateException.class, () -> service.decompress(zipBomb));
        assertTrue(ex.getMessage().contains("safety cap"));
    }

    @Test
    void testOversizedZlibThrowsIllegalStateException() {
        byte[] oversized = new byte[BVX2DecompressionService.MAX_DECOMPRESSED_CAP + 65536];
        byte[] zipBomb = deflate(oversized, false);

        IllegalStateException ex = assertThrows(IllegalStateException.class, () -> service.decompress(zipBomb));
        assertTrue(ex.getMessage().contains("safety cap"));
    }

    @Test
    void testOversizedGzipThrowsIllegalStateException() throws IOException {
        byte[] oversized = new byte[BVX2DecompressionService.MAX_DECOMPRESSED_CAP + 65536];
        byte[] zipBomb = gzip(oversized);

        IllegalStateException ex = assertThrows(IllegalStateException.class, () -> service.decompress(zipBomb));
        assertTrue(ex.getMessage().contains("safety cap"));
    }

    private static byte[] repeatSample(String unit, int times) {
        StringBuilder sb = new StringBuilder(unit.length() * times);
        for (int i = 0; i < times; i++) {
            sb.append(unit).append(i);
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] deflate(byte[] input, boolean nowrap) {
        Deflater deflater = new Deflater(Deflater.BEST_COMPRESSION, nowrap);
        try {
            deflater.setInput(input);
            deflater.finish();

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            while (!deflater.finished()) {
                int count = deflater.deflate(buffer);
                if (count > 0) {
                    out.write(buffer, 0, count);
                }
            }
            return out.toByteArray();
        } finally {
            deflater.end();
        }
    }

    private static byte[] gzip(byte[] input) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gos = new GZIPOutputStream(out)) {
            gos.write(input);
        }
        return out.toByteArray();
    }
}
