package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.file.ios.DarwinFileIO;
import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

class BadgerCryptoPipelineProbeTest {
    private static final String DEFAULT_IPA = "research/\u8c46\u5305-16.0.0.ipa";

    private static String hex(byte[] b) {
        if (b == null) return "null";
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte v : b) sb.append(String.format("%02x", v & 0xFF));
        return sb.toString();
    }

    private static byte[] readMem(Backend b, long addr, int len) {
        if (addr == 0L || len <= 0) return null;
        try {
            return b.mem_read(addr, len);
        } catch (Throwable t) {
            return null;
        }
    }

    private static void addPcHook(final Emulator<DarwinFileIO> emu, final long pc, final RunnableWithCtx fn) {
        emu.getBackend().hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                try {
                    fn.run(backend, emu.getContext());
                } catch (Throwable t) {
                    System.out.printf("[PIPE-ERR] pc=0x%x err=%s%n", address, t);
                }
            }

            @Override
            public void onAttach(UnHook unHook) {
            }

            @Override
            public void detach() {
            }
        }, pc, pc, null);
    }

    @FunctionalInterface
    interface RunnableWithCtx {
        void run(Backend b, EditableArm64RegisterContext c) throws Exception;
    }

    @Test
    void probeCryptoPipelineVectors() throws Exception {
        File ipaFile = new File(System.getProperty("ipa.path", DEFAULT_IPA));
        Assumptions.assumeTrue(ipaFile.isFile(), "IPA not found: " + ipaFile.getAbsolutePath());

        UnidbgProperties props = new UnidbgProperties();
        props.setIpaPath(ipaFile.getAbsolutePath());
        props.setDynarmic(false);
        props.setVerbose(false);
        props.setAsync(false);

        try (GraceIpaEngine engine = new GraceIpaEngine(props)) {
            Emulator<DarwinFileIO> emu = engine.ensureEmulatorLoaded();
            final AtomicInteger callSeq = new AtomicInteger(0);
            final AtomicLong lastOutPtr = new AtomicLong(0L);
            final AtomicLong lastInLen = new AtomicLong(0L);

            // 1) +4B hash entry & exit
            addPcHook(emu, 0x101077e90L, (b, c) -> {
                int seq = callSeq.incrementAndGet();
                long ptr = c.getXLong(0);
                int len = (int) c.getXLong(1);
                long seed = c.getXLong(2) & 0xffffffffL;
                byte[] plain = readMem(b, ptr, len);
                if (plain != null) {
                    Files.write(Paths.get("/tmp/badger_vec_plain_" + seq + ".bin"), plain);
                }
                System.out.printf("[PIPE#%d][HASH-IN] ptr=0x%x len=%d seed=0x%08x head=%s tail=%s%n",
                    seq, ptr, len, seed,
                    plain != null ? new String(plain, 0, Math.min(48, plain.length)) : "null",
                    plain != null && plain.length >= 32 ? new String(plain, plain.length - 32, 32) : "");
            });
            addPcHook(emu, 0x101077e94L, (b, c) ->
                System.out.printf("[PIPE#%d][HASH-RAW] w0=0x%08x%n", callSeq.get(), c.getXLong(0) & 0xffffffffL));
            addPcHook(emu, 0x101077e98L, (b, c) ->
                System.out.printf("[PIPE#%d][HASH-BE]  w0=0x%08x%n", callSeq.get(), c.getXLong(0) & 0xffffffffL));

            // 2) sub_101012fb4 entry
            addPcHook(emu, 0x101012fb4L, (b, c) -> {
                long inPtr = c.getXLong(0);
                long inLen = c.getXLong(1);
                long mode = c.getXLong(2) & 0xffffffffL;
                lastInLen.set(inLen);
                byte[] tail8 = readMem(b, inPtr + inLen - 8, 8);
                System.out.printf("[PIPE#%d][101012fb4-IN] in=0x%x len=%d mode=%d(0x%x) a3=0x%x a4=0x%x a5=%d tail8=%s%n",
                    callSeq.get(), inPtr, inLen, mode, mode, c.getXLong(3), c.getXLong(4), c.getXLong(5) & 0xffffffffL, hex(tail8));
            });

            // 3) After sub_10108e8b0(sp+0xb0, 12) -> 12B nonce
            addPcHook(emu, 0x1010132d8L, (b, c) -> {
                long sp = c.getStackPointer().peer;
                byte[] nonce = readMem(b, sp + 0xb0, 12);
                System.out.printf("[PIPE#%d][NONCE-12] %s%n", callSeq.get(), hex(nonce));
            });

            // 4) After sub_100fc11f4(x29-0xb0) -> 64B master material
            addPcHook(emu, 0x1010132f4L, (b, c) -> {
                long fp = c.getFp();
                byte[] m64 = readMem(b, fp - 0xb0, 64);
                System.out.printf("[PIPE#%d][MASTER-64] %s%n", callSeq.get(), hex(m64));
            });

            // 5) sub_100fc2678 KDF entry & exit
            addPcHook(emu, 0x10101342cL, (b, c) -> {
                long a0 = c.getXLong(0);
                long a1 = c.getXLong(1);
                long a2 = c.getXLong(2);
                long a3 = c.getXLong(3) & 0xffffffffL;
                long a4 = c.getXLong(4) & 0xffffffffL;
                byte[] a0Data = readMem(b, a0, 64);
                System.out.printf("[PIPE#%d][KDF-IN] a0=0x%x(64B=%s) a1=0x%x a2=0x%x nonceLen=%d mode=%d%n",
                    callSeq.get(), a0, hex(a0Data), a1, a2, a3, a4);
            });
            addPcHook(emu, 0x101013430L, (b, c) -> {
                long sp = c.getStackPointer().peer;
                byte[] k32 = readMem(b, sp + 0x90, 32);
                byte[] klenB = readMem(b, sp + 0x6c, 4);
                int klen = klenB != null ? ByteBuffer.wrap(klenB).order(ByteOrder.LITTLE_ENDIAN).getInt(0) : -1;
                System.out.printf("[PIPE#%d][KDF-OUT] ret=%d keyLen=%d key32=%s%n",
                    callSeq.get(), (int) c.getXLong(0), klen, hex(k32));
            });

            // 5b) Inside sub_100fc2678 at bl 0x100fc5ab4 (HKDF core!)
            addPcHook(emu, 0x100fc35c8L, (b, c) -> {
                long ikmPtr = c.getXLong(0);
                int ikmLen = (int) c.getXLong(1);
                long saltPtr = c.getXLong(2);
                int saltLen = (int) c.getXLong(3);
                long infoPtr = c.getXLong(4);
                int infoLen = (int) c.getXLong(5);
                long outPtr = c.getXLong(6);
                int outLen = (int) c.getXLong(7);
                byte[] ikm = readMem(b, ikmPtr, Math.min(ikmLen, 128));
                byte[] salt = readMem(b, saltPtr, Math.min(saltLen, 128));
                byte[] info = readMem(b, infoPtr, Math.min(infoLen, 256));
                System.out.printf("[PIPE#%d][HKDF-IN] ikmLen=%d ikm=%s | saltLen=%d salt=%s | infoLen=%d infoHex=%s infoAscii=%s | outPtr=0x%x outLen=%d%n",
                    callSeq.get(), ikmLen, hex(ikm), saltLen, hex(salt), infoLen, hex(info),
                    info != null ? new String(info, java.nio.charset.StandardCharsets.ISO_8859_1).replaceAll("[\\x00-\\x1f\\x7f-\\xff]", ".") : "null",
                    outPtr, outLen);
            });

            // 6) sub_101027910 stream cipher entry & exit
            addPcHook(emu, 0x1010138d4L, (b, c) -> {
                long keyPtr = c.getXLong(0);
                long noncePtr = c.getXLong(1);
                long ctr = c.getXLong(2) & 0xffffffffL;
                long inPtr = c.getXLong(3);
                long outPtr = c.getXLong(4);
                long len = c.getXLong(5);
                lastOutPtr.set(outPtr);
                byte[] key = readMem(b, keyPtr, 32);
                byte[] nonce = readMem(b, noncePtr, 12);
                byte[] inHead = readMem(b, inPtr, 32);
                System.out.printf("[PIPE#%d][CIPHER-IN] key=%s nonce=%s ctr=%d in=0x%x out=0x%x len=%d inHead32=%s%n",
                    callSeq.get(), hex(key), hex(nonce), ctr, inPtr, outPtr, len, hex(inHead));
            });

            // 7) Inside sub_101027910 right after sub_100fddb88(sp+0x50, key, nonce, ctr)
            addPcHook(emu, 0x101027f10L, (b, c) -> {
                long sp = c.getStackPointer().peer;
                byte[] state = readMem(b, sp + 0x50, 96);
                StringBuilder words = new StringBuilder();
                if (state != null) {
                    ByteBuffer bb = ByteBuffer.wrap(state).order(ByteOrder.LITTLE_ENDIAN);
                    for (int i = 0; i < 16; i++) {
                        if (i > 0) words.append(' ');
                        words.append(String.format("%08x", bb.getInt(i * 4)));
                    }
                }
                System.out.printf("[PIPE#%d][CIPHER-STATE] w[0..15]=[%s] tail32=%s%n",
                    callSeq.get(), words, state != null ? hex(java.util.Arrays.copyOfRange(state, 64, 96)) : "null");
            });

            // 8) After sub_101027910
            addPcHook(emu, 0x1010138d8L, (b, c) -> {
                long outPtr = lastOutPtr.get();
                int len = (int) lastInLen.get();
                byte[] ct = readMem(b, outPtr, len);
                if (ct != null) {
                    Files.write(Paths.get("/tmp/badger_vec_ct_" + callSeq.get() + ".bin"), ct);
                    System.out.printf("[PIPE#%d][CIPHER-OUT] len=%d head32=%s tail16=%s%n",
                        callSeq.get(), ct.length,
                        hex(java.util.Arrays.copyOfRange(ct, 0, Math.min(32, ct.length))),
                        hex(java.util.Arrays.copyOfRange(ct, Math.max(0, ct.length - 16), ct.length)));
                }
            });

            // 9) At memcpy(dst, nonce, 12) and right after
            addPcHook(emu, 0x10101395cL, (b, c) -> {
                long dst = c.getXLong(0);
                long src = c.getXLong(1);
                long n = c.getXLong(2);
                System.out.printf("[PIPE#%d][NONCE-COPY] dst=0x%x (offset=%d from out=0x%x) src=0x%x len=%d%n",
                    callSeq.get(), dst, dst - lastOutPtr.get(), lastOutPtr.get(), src, n);
            });
            addPcHook(emu, 0x101013960L, (b, c) -> {
                long outPtr = lastOutPtr.get();
                int totalLen = (int) lastInLen.get() + 12;
                byte[] wire = readMem(b, outPtr, totalLen);
                if (wire != null) {
                    Files.write(Paths.get("/tmp/badger_vec_wire_" + callSeq.get() + ".bin"), wire);
                    System.out.printf("[PIPE#%d][WIRE-FINAL] len=%d head24=%s tail24=%s%n",
                        callSeq.get(), wire.length,
                        hex(java.util.Arrays.copyOfRange(wire, 0, Math.min(24, wire.length))),
                        hex(java.util.Arrays.copyOfRange(wire, Math.max(0, wire.length - 24), wire.length)));
                }
            });

            // Run 2 rounds via production API: round 1 with secTs/secTsV2, round 2 without (verify clean zeroing!)
            String testSecTs = "#9xrcflr+iz3w9UrFFEeLqh5CGX/pTXWARmKaReXQnU+vqS6PpbxYUmHjh31H";
            Long testSecTsV2 = 1798125999L;
            for (int r = 1; r <= 2; r++) {
                GraceIpaEngine.BadgerCollectResult res = engine.generateBadgerPayload(
                    "2301699802836459", null, null, null, null, 1, false, 10000L,
                    r == 1 ? testSecTs : null, r == 1 ? testSecTsV2 : null);
                System.out.printf("[PIPE-RES#%d] valid=%s decodedLen=%d head8=%s signal=%d err=%s%n",
                    r, res.valid, res.decodedLen, res.head8Hex, res.signal, res.error);
                org.junit.jupiter.api.Assertions.assertTrue(res.valid, "Expected valid Badger payload");
                org.junit.jupiter.api.Assertions.assertTrue(res.decodedLen >= 1100, "Expected full Badger payload");
                if (res.payloadB64 != null) {
                    Files.write(Paths.get("/tmp/badger_prod_b64_" + r + ".txt"),
                        res.payloadB64.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
            }
        }
    }
}
