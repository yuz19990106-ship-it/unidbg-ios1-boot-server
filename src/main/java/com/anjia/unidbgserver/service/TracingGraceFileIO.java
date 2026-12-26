package com.anjia.unidbgserver.service;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.ios.file.SimpleFileIO;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;

/**
 * 追踪 MetaSec 对 Grace 主二进制的全部文件操作（open 之后的 read/lseek/llseek/fstat/mmap/fcntl），
 * 用于定位 f4 8.14/8.70 取 Code Signature Entitlements 时到底哪一步失败。
 * 只做观测，不改变任何返回语义。
 */
public class TracingGraceFileIO extends SimpleFileIO {

    private static final Logger log = LoggerFactory.getLogger(TracingGraceFileIO.class);

    private final String tag;
    private long trackPos;
    private int budget = 400;

    public TracingGraceFileIO(int oflags, File file, String path, String tag) {
        super(oflags, file, path);
        this.tag = tag;
    }

    private boolean take() {
        if (budget <= 0) {
            return false;
        }
        budget--;
        if (budget == 0) {
            log.info("[GRACEFD]{} trace budget exhausted", tag);
        }
        return true;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        long before = trackPos;
        int ret = super.read(backend, buffer, count);
        if (ret > 0) {
            trackPos += ret;
        }
        if (take()) {
            log.info("[GRACEFD]{} read pos={} count={} -> {} errno={}", tag, before, count, ret, ret < 0 ? "err" : 0);
        }
        return ret;
    }

    @Override
    public int lseek(int offset, int whence) {
        int ret = super.lseek(offset, whence);
        if (ret >= 0) {
            trackPos = ret;
        }
        if (take()) {
            log.info("[GRACEFD]{} lseek off={} whence={} -> {}", tag, offset, whence, ret);
        }
        return ret;
    }

    @Override
    public int llseek(long offset, Pointer out, int whence) {
        int ret = super.llseek(offset, out, whence);
        long result = out != null ? out.getLong(0) : -1L;
        if (ret == 0 && result >= 0) {
            trackPos = result;
        }
        if (take()) {
            log.info("[GRACEFD]{} llseek off={} whence={} -> ret={} pos={}", tag, offset, whence, ret, result);
        }
        return ret;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        int ret = super.fstat(emulator, stat);
        if (take()) {
            log.info("[GRACEFD]{} fstat -> {}", tag, ret);
        }
        return ret;
    }

    @Override
    protected byte[] getMmapData(long addr, int length, int prot) throws IOException {
        byte[] data = null;
        Throwable error = null;
        try {
            data = super.getMmapData(addr, length, prot);
            return data;
        } catch (Throwable t) {
            error = t;
            throw t;
        } finally {
            if (take()) {
                log.info("[GRACEFD]{} mmap off={} len={} prot={} -> {} {}", tag, addr, length, prot,
                    data != null ? data.length + "B" : "null",
                    error != null ? ("err=" + error.getMessage()) : "");
            }
        }
    }

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        int ret = super.fcntl(emulator, cmd, arg);
        if (take()) {
            log.info("[GRACEFD]{} fcntl cmd={} arg={} -> {}", tag, cmd, arg, ret);
        }
        return ret;
    }

    @Override
    public String toString() {
        return "TracingGraceFileIO(" + getPath() + ")";
    }
}
