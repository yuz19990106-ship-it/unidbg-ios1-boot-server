package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 轻量 Mach-O 64 位头与 {@code LC_DYLD_CHAINED_FIXUPS} 解析器。
 *
 * 用于在引擎加载 Grace 主二进制后，按符号名与 Section 名动态定位：
 * - 所有未解析/需打桩的 {@code __got} 与 {@code __data} 绑定槽（Security / POSIX / Notification / C++ 等）；
 * - 带非零 addend 的混淆绑定槽（例如 Badger fid=1005 的 {@code _SecKeyCreateRandomKey} / {@code _SecKeyCopyPublicKey}）；
 * - {@code __DATA_CONST,__objc_dictobj}、{@code __DATA_CONST,__got}、{@code __DATA,__bss} 等精确边界。
 *
 * 支持从本地 IPA（含磁盘小缓存加速，首次解析后二次启动 &lt; 2ms）或裸 Mach-O 文件解析。
 */
public final class MachOChainedFixupsIndex {
    private static final Logger log = LoggerFactory.getLogger(MachOChainedFixupsIndex.class);

    private static final int MH_MAGIC_64 = 0xfeedfacf;
    private static final int LC_SEGMENT_64 = 0x19;
    private static final int LC_DYLD_CHAINED_FIXUPS = 0x80000034;

    private static final int DYLD_CHAINED_IMPORT = 1;
    private static final int DYLD_CHAINED_IMPORT_ADDEND = 2;
    private static final int DYLD_CHAINED_IMPORT_ADDEND64 = 3;

    private static final int DYLD_CHAINED_PTR_64 = 2;
    private static final int DYLD_CHAINED_PTR_64_OFFSET = 6;

    private static final int CACHE_SCHEMA_VERSION = 2;

    /** 需要写入轻量磁盘缓存的目标符号集合（覆盖引擎全量动态绑定需求）。 */
    static final Set<String> TRACKED_SYMBOLS = buildTrackedSymbols();

    private static Set<String> buildTrackedSymbols() {
        Set<String> s = new HashSet<>();
        Collections.addAll(s,
            "_bd_log_write_OC",
            "_SecKeyCreateWithData",
            "_SecKeyDecrypt",
            "_SecKeyEncrypt",
            "_SecKeyGetBlockSize",
            "_SecRandomCopyBytes",
            "_SecAccessControlCreateWithFlags",
            "_SecItemDelete",
            "_SecItemAdd",
            "_SecItemUpdate",
            "_SecItemCopyMatching",
            "_SecKeyCreateRandomKey",
            "_SecKeyCopyPublicKey",
            "_SecKeyCopyExternalRepresentation",
            "_SecKeyCreateSignature",
            "_SecKeyCopyKeyExchangeResult",
            "_SecKeyVerifySignature",
            "_kSecAttrAccessControl",
            "_kSecAttrAccessibleAfterFirstUnlock",
            "_kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
            "_kSecAttrApplicationTag",
            "_kSecAttrIsPermanent",
            "_kSecAttrKeyClass",
            "_kSecAttrKeyClassPrivate",
            "_kSecAttrKeyClassPublic",
            "_kSecAttrKeySizeInBits",
            "_kSecAttrKeyType",
            "_kSecAttrKeyTypeEC",
            "_kSecAttrKeyTypeECSECPrimeRandom",
            "_kSecAttrKeyTypeRSA",
            "_kSecAttrTokenID",
            "_kSecAttrTokenIDSecureEnclave",
            "_kSecClass",
            "_kSecClassGenericPassword",
            "_kSecClassIdentity",
            "_kSecClassInternetPassword",
            "_kSecClassKey",
            "_kSecKeyAlgorithmECDHKeyExchangeStandard",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA1",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA224",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA256",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA384",
            "_kSecKeyAlgorithmECDSASignatureMessageX962SHA512",
            "_kSecKeyAlgorithmECIESEncryptionCofactorX963SHA256AESGCM",
            "_kSecPrivateKeyAttrs",
            "_kTTNetServerConfigChangeNotification",
            "_UIApplicationDidBecomeActiveNotification",
            "_UIApplicationDidFinishLaunchingNotification",
            "_UIApplicationWillEnterForegroundNotification",
            "_fstatat",
            "_faccessat",
            "_unlinkat",
            "_NXGetLocalArchInfo",
            "_res_9_ninit",
            "__ZNSt3__16chrono12steady_clock3nowEv",
            "_OBJC_CLASS_$_TTNetworkManager",
            "___NSArray0__struct",
            "___NSDictionary0__struct",
            "___kCFBooleanTrue",
            "___kCFBooleanFalse"
        );
        return Collections.unmodifiableSet(s);
    }

    public static final class SectionRange {
        public final long vmAddr;
        public final long size;
        public final long fileOff;

        public SectionRange(long vmAddr, long size, long fileOff) {
            this.vmAddr = vmAddr;
            this.size = size;
            this.fileOff = fileOff;
        }

        public long endVmAddr() {
            return vmAddr + size;
        }
    }

    public static final class BindSlot {
        public final long vmAddr;
        public final long addend;

        public BindSlot(long vmAddr, long addend) {
            this.vmAddr = vmAddr;
            this.addend = addend;
        }
    }

    private static final class SegmentInfo {
        final String name;
        final long vmAddr;
        final long vmSize;
        final long fileOff;
        final long fileSize;

        SegmentInfo(String name, long vmAddr, long vmSize, long fileOff, long fileSize) {
            this.name = name;
            this.vmAddr = vmAddr;
            this.vmSize = vmSize;
            this.fileOff = fileOff;
            this.fileSize = fileSize;
        }
    }

    private final Map<String, SectionRange> sections;
    private final Map<String, List<BindSlot>> symbolSlots;

    private MachOChainedFixupsIndex(Map<String, SectionRange> sections,
                                    Map<String, List<BindSlot>> symbolSlots) {
        this.sections = sections;
        this.symbolSlots = symbolSlots;
    }

    public SectionRange getSection(String segName, String sectName) {
        return sections.get(segName + "," + sectName);
    }

    public List<BindSlot> getBindSlots(String symbolName) {
        List<BindSlot> list = symbolSlots.get(symbolName);
        return list != null ? list : Collections.emptyList();
    }

    public long getFirstZeroAddendSlot(String symbolName) {
        for (BindSlot slot : getBindSlots(symbolName)) {
            if (slot.addend == 0L) {
                return slot.vmAddr;
            }
        }
        return 0L;
    }

    public List<Long> getAllZeroAddendSlots(String symbolName) {
        List<BindSlot> slots = getBindSlots(symbolName);
        if (slots.isEmpty()) {
            return Collections.emptyList();
        }
        List<Long> out = new ArrayList<>(slots.size());
        for (BindSlot slot : slots) {
            if (slot.addend == 0L) {
                out.add(slot.vmAddr);
            }
        }
        return out;
    }

    public List<BindSlot> getNonZeroAddendSlots(String symbolName) {
        List<BindSlot> slots = getBindSlots(symbolName);
        if (slots.isEmpty()) {
            return Collections.emptyList();
        }
        List<BindSlot> out = new ArrayList<>();
        for (BindSlot slot : slots) {
            if (slot.addend != 0L) {
                out.add(slot);
            }
        }
        return out;
    }

    public int getIndexedSymbolCount() {
        return symbolSlots.size();
    }

    /**
     * 从 IPA 内的 {@code Payload/Grace.app/Grace} 解析索引，优先读写轻量磁盘缓存。
     */
    public static MachOChainedFixupsIndex loadForIpa(File ipaFile, String bundleVersion) throws IOException {
        if (ipaFile == null || !ipaFile.isFile()) {
            throw new IOException("IPA file not found: " + ipaFile);
        }
        long t0 = System.currentTimeMillis();
        String verTag = (bundleVersion != null && !bundleVersion.isEmpty()) ? bundleVersion : "unknown";
        File cacheDir = new File(System.getProperty("unidbg.graceCacheDir",
            new File(System.getProperty("user.home"), ".unidbg-cache").getAbsolutePath()));
        String entrySizeTag;
        try (ZipFile zf = new ZipFile(ipaFile)) {
            ZipEntry ze = zf.getEntry("Payload/Grace.app/Grace");
            if (ze == null) {
                throw new IOException("Payload/Grace.app/Grace not found in " + ipaFile.getAbsolutePath());
            }
            entrySizeTag = Long.toString(ze.getSize());
        }
        File cacheFile = new File(cacheDir,
            "Grace-" + verTag + "-" + entrySizeTag + ".fixups.v" + CACHE_SCHEMA_VERSION + ".idx");
        if (cacheFile.isFile() && cacheFile.length() > 0) {
            try {
                MachOChainedFixupsIndex cached = readCache(cacheFile);
                if (cached != null) {
                    log.info("[MACH-O-INDEX] loaded cached fixups {} ({} symbols, {}ms)",
                        cacheFile.getName(), cached.symbolSlots.size(), System.currentTimeMillis() - t0);
                    return cached;
                }
            } catch (Throwable t) {
                log.warn("[MACH-O-INDEX] cache read failed ({}), rebuilding: {}", cacheFile.getName(), t.getMessage());
            }
        }

        // 若存在已完整解压的 Grace-<ver>.full，直接 RandomAccessFile 解析（< 80ms）；否则流式读取 IPA 内 Grace。
        File fullFile = new File(cacheDir, "Grace-" + verTag + ".full");
        MachOChainedFixupsIndex parsed;
        if (fullFile.isFile() && Long.toString(fullFile.length()).equals(entrySizeTag)) {
            parsed = parseMachOFile(fullFile, TRACKED_SYMBOLS);
        } else {
            parsed = parseFromIpaZip(ipaFile, "Payload/Grace.app/Grace", TRACKED_SYMBOLS);
        }

        try {
            if (!cacheDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                cacheDir.mkdirs();
            }
            writeCache(cacheFile, parsed);
        } catch (Throwable t) {
            log.warn("[MACH-O-INDEX] failed to write cache {}: {}", cacheFile.getName(), t.getMessage());
        }
        log.info("[MACH-O-INDEX] parsed fixups for ver={} ({} symbols, {}ms)",
            verTag, parsed.symbolSlots.size(), System.currentTimeMillis() - t0);
        return parsed;
    }

    /**
     * 直接从裸 Mach-O 64 位二进制文件解析（可用于单元测试或工具验证）。
     * {@code symbolFilter} 为 {@code null} 时索引全部导入符号。
     */
    public static MachOChainedFixupsIndex parseMachOFile(File machoFile, Set<String> symbolFilter) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(machoFile, "r")) {
            byte[] headerBuf = new byte[0x20000];
            int headRead = readFullyUpTo(raf, 0L, headerBuf);
            HeaderInfo hdr = parseHeader(headerBuf, headRead);

            byte[] fixupBlob = new byte[(int) hdr.fixupsSize];
            raf.seek(hdr.fixupsOff);
            raf.readFully(fixupBlob);

            Map<String, List<BindSlot>> slots = parseFixupChainsFromRaf(raf, hdr, fixupBlob, symbolFilter);
            return new MachOChainedFixupsIndex(hdr.sections, slots);
        }
    }

    private static MachOChainedFixupsIndex parseFromIpaZip(File ipaFile, String entryName,
                                                           Set<String> symbolFilter) throws IOException {
        try (ZipFile zf = new ZipFile(ipaFile)) {
            ZipEntry ze = zf.getEntry(entryName);
            if (ze == null) {
                throw new IOException("Zip entry missing: " + entryName);
            }
            try (InputStream in = zf.getInputStream(ze)) {
                byte[] headerBuf = readExactStream(in, 0x20000);
                HeaderInfo hdr = parseHeader(headerBuf, headerBuf.length);

                // 只缓存包含指针链的 __DATA_CONST 与 __DATA 段内容 + LC_DYLD_CHAINED_FIXUPS 段，跳过 450MB __TEXT
                List<SegmentInfo> chainSegs = new ArrayList<>();
                for (SegmentInfo seg : hdr.segments) {
                    if ("__DATA_CONST".equals(seg.name) || "__DATA".equals(seg.name)) {
                        chainSegs.add(seg);
                    }
                }
                chainSegs.sort((a, b) -> Long.compare(a.fileOff, b.fileOff));

                long pos = headerBuf.length;
                Map<Integer, byte[]> segDataMap = new HashMap<>();
                for (int i = 0; i < hdr.segments.size(); i++) {
                    SegmentInfo seg = hdr.segments.get(i);
                    if (!"__DATA_CONST".equals(seg.name) && !"__DATA".equals(seg.name)) {
                        continue;
                    }
                    if (seg.fileOff < pos) {
                        throw new IOException("Unexpected overlapping segment order at " + seg.name);
                    }
                    skipExactStream(in, seg.fileOff - pos);
                    pos = seg.fileOff;
                    byte[] segBytes = readExactStream(in, (int) seg.fileSize);
                    pos += segBytes.length;
                    segDataMap.put(i, segBytes);
                }

                if (hdr.fixupsOff < pos) {
                    throw new IOException("LC_DYLD_CHAINED_FIXUPS offset precedes data segments");
                }
                skipExactStream(in, hdr.fixupsOff - pos);
                byte[] fixupBlob = readExactStream(in, (int) hdr.fixupsSize);

                Map<String, List<BindSlot>> slots = parseFixupChainsFromMap(hdr, segDataMap, fixupBlob, symbolFilter);
                return new MachOChainedFixupsIndex(hdr.sections, slots);
            }
        }
    }

    private static final class HeaderInfo {
        final List<SegmentInfo> segments = new ArrayList<>();
        final Map<String, SectionRange> sections = new LinkedHashMap<>();
        long fixupsOff;
        long fixupsSize;
    }

    private static HeaderInfo parseHeader(byte[] buf, int len) throws IOException {
        if (len < 32) {
            throw new IOException("Truncated Mach-O header");
        }
        ByteBuffer bb = ByteBuffer.wrap(buf, 0, len).order(ByteOrder.LITTLE_ENDIAN);
        int magic = bb.getInt(0);
        if (magic != MH_MAGIC_64) {
            throw new IOException("Not a 64-bit little-endian Mach-O: 0x" + Integer.toHexString(magic));
        }
        int ncmds = bb.getInt(16);
        HeaderInfo hdr = new HeaderInfo();
        int off = 32;
        for (int i = 0; i < ncmds && off + 8 <= len; i++) {
            int cmd = bb.getInt(off);
            int cmdSize = bb.getInt(off + 4);
            if (cmdSize <= 0) {
                break;
            }
            if (cmd == LC_SEGMENT_64 && off + 72 <= len) {
                String segName = readFixedCString(buf, off + 8, 16);
                long vmAddr = bb.getLong(off + 24);
                long vmSize = bb.getLong(off + 32);
                long fileOff = bb.getLong(off + 40);
                long fileSize = bb.getLong(off + 48);
                int nsects = bb.getInt(off + 64);
                hdr.segments.add(new SegmentInfo(segName, vmAddr, vmSize, fileOff, fileSize));
                int soff = off + 72;
                for (int s = 0; s < nsects && soff + 80 <= len; s++) {
                    String sectName = readFixedCString(buf, soff, 16);
                    long sAddr = bb.getLong(soff + 32);
                    long sSize = bb.getLong(soff + 40);
                    long sFoff = bb.getInt(soff + 48) & 0xffffffffL;
                    if ("__DATA_CONST".equals(segName) || "__DATA".equals(segName)) {
                        if ("__objc_dictobj".equals(sectName)
                            || "__got".equals(sectName)
                            || "__const".equals(sectName)
                            || "__objc_classrefs".equals(sectName)
                            || "__data".equals(sectName)
                            || "__bss".equals(sectName)) {
                            hdr.sections.put(segName + "," + sectName, new SectionRange(sAddr, sSize, sFoff));
                        }
                    }
                    soff += 80;
                }
            } else if (cmd == LC_DYLD_CHAINED_FIXUPS && off + 16 <= len) {
                hdr.fixupsOff = bb.getInt(off + 8) & 0xffffffffL;
                hdr.fixupsSize = bb.getInt(off + 12) & 0xffffffffL;
            }
            off += cmdSize;
        }
        if (hdr.fixupsOff == 0L || hdr.fixupsSize == 0L) {
            throw new IOException("LC_DYLD_CHAINED_FIXUPS load command missing");
        }
        return hdr;
    }

    private static final class ImportEntry {
        final String name;
        final long addend;
        final boolean wanted;

        ImportEntry(String name, long addend, boolean wanted) {
            this.name = name;
            this.addend = addend;
            this.wanted = wanted;
        }
    }

    private static ImportEntry[] parseImports(byte[] fixupBlob, Set<String> symbolFilter) throws IOException {
        ByteBuffer fb = ByteBuffer.wrap(fixupBlob).order(ByteOrder.LITTLE_ENDIAN);
        int importsOff = fb.getInt(8);
        int symbolsOff = fb.getInt(12);
        int importsCount = fb.getInt(16);
        int importsFormat = fb.getInt(20);

        ImportEntry[] imports = new ImportEntry[importsCount];
        for (int i = 0; i < importsCount; i++) {
            int nameOff;
            long addend;
            if (importsFormat == DYLD_CHAINED_IMPORT) {
                int val = fb.getInt(importsOff + i * 4);
                nameOff = val >>> 9;
                addend = 0L;
            } else if (importsFormat == DYLD_CHAINED_IMPORT_ADDEND) {
                int val = fb.getInt(importsOff + i * 8);
                nameOff = val >>> 9;
                addend = fb.getInt(importsOff + i * 8 + 4);
            } else if (importsFormat == DYLD_CHAINED_IMPORT_ADDEND64) {
                long val = fb.getLong(importsOff + i * 16);
                nameOff = (int) (val >>> 32);
                addend = fb.getLong(importsOff + i * 16 + 8);
            } else {
                throw new IOException("Unsupported dyld chained imports_format: " + importsFormat);
            }
            String name = readNullTerminated(fixupBlob, symbolsOff + nameOff);
            boolean wanted = (symbolFilter == null) || symbolFilter.contains(name);
            imports[i] = new ImportEntry(name, addend, wanted);
        }
        return imports;
    }

    private static Map<String, List<BindSlot>> parseFixupChainsFromRaf(
            RandomAccessFile raf, HeaderInfo hdr, byte[] fixupBlob, Set<String> symbolFilter) throws IOException {
        ImportEntry[] imports = parseImports(fixupBlob, symbolFilter);
        ByteBuffer fb = ByteBuffer.wrap(fixupBlob).order(ByteOrder.LITTLE_ENDIAN);
        int startsOff = fb.getInt(4);
        int segCount = fb.getInt(startsOff);

        Map<String, List<BindSlot>> result = new LinkedHashMap<>();
        for (int segIdx = 0; segIdx < segCount && segIdx < hdr.segments.size(); segIdx++) {
            int infoOff = fb.getInt(startsOff + 4 + segIdx * 4);
            if (infoOff == 0) {
                continue;
            }
            SegmentInfo seg = hdr.segments.get(segIdx);
            byte[] segBytes = new byte[(int) seg.fileSize];
            raf.seek(seg.fileOff);
            raf.readFully(segBytes);
            walkSegmentChain(fb, startsOff + infoOff, seg, segBytes, imports, result);
        }
        return result;
    }

    private static Map<String, List<BindSlot>> parseFixupChainsFromMap(
            HeaderInfo hdr, Map<Integer, byte[]> segDataMap, byte[] fixupBlob,
            Set<String> symbolFilter) throws IOException {
        ImportEntry[] imports = parseImports(fixupBlob, symbolFilter);
        ByteBuffer fb = ByteBuffer.wrap(fixupBlob).order(ByteOrder.LITTLE_ENDIAN);
        int startsOff = fb.getInt(4);
        int segCount = fb.getInt(startsOff);

        Map<String, List<BindSlot>> result = new LinkedHashMap<>();
        for (int segIdx = 0; segIdx < segCount && segIdx < hdr.segments.size(); segIdx++) {
            int infoOff = fb.getInt(startsOff + 4 + segIdx * 4);
            if (infoOff == 0) {
                continue;
            }
            byte[] segBytes = segDataMap.get(segIdx);
            if (segBytes == null) {
                continue;
            }
            SegmentInfo seg = hdr.segments.get(segIdx);
            walkSegmentChain(fb, startsOff + infoOff, seg, segBytes, imports, result);
        }
        return result;
    }

    private static void walkSegmentChain(ByteBuffer fb, int segStartsPos, SegmentInfo seg, byte[] segBytes,
                                         ImportEntry[] imports, Map<String, List<BindSlot>> out) throws IOException {
        int pageSize = fb.getShort(segStartsPos + 4) & 0xffff;
        int pointerFormat = fb.getShort(segStartsPos + 6) & 0xffff;
        int pageCount = fb.getShort(segStartsPos + 20) & 0xffff;
        if (pointerFormat != DYLD_CHAINED_PTR_64 && pointerFormat != DYLD_CHAINED_PTR_64_OFFSET) {
            throw new IOException("Unsupported dyld chained pointer_format: " + pointerFormat);
        }
        ByteBuffer sb = ByteBuffer.wrap(segBytes).order(ByteOrder.LITTLE_ENDIAN);
        for (int pageIdx = 0; pageIdx < pageCount; pageIdx++) {
            int pageStart = fb.getShort(segStartsPos + 22 + pageIdx * 2) & 0xffff;
            if (pageStart == 0xffff) {
                continue;
            }
            int rel = pageIdx * pageSize + pageStart;
            while (rel >= 0 && rel + 8 <= segBytes.length) {
                long raw = sb.getLong(rel);
                boolean isBind = ((raw >>> 63) & 1L) != 0L;
                int next = (int) ((raw >>> 51) & 0xfffL);
                if (isBind) {
                    int ordinal = (int) (raw & 0xffffffL);
                    int inlineAddend = (int) ((raw >>> 24) & 0xffL);
                    if ((inlineAddend & 0x80) != 0) {
                        inlineAddend -= 0x100;
                    }
                    if (ordinal >= 0 && ordinal < imports.length) {
                        ImportEntry imp = imports[ordinal];
                        if (imp.wanted) {
                            long vm = seg.vmAddr + (rel & 0xffffffffL);
                            out.computeIfAbsent(imp.name, k -> new ArrayList<>())
                                .add(new BindSlot(vm, imp.addend + inlineAddend));
                        }
                    }
                }
                if (next == 0) {
                    break;
                }
                rel += next * 4;
            }
        }
    }

    private static void writeCache(File cacheFile, MachOChainedFixupsIndex idx) throws IOException {
        File tmp = new File(cacheFile.getParentFile(), cacheFile.getName() + ".tmp." + ProcessHandle.current().pid());
        try (BufferedWriter w = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8))) {
            w.write("V " + CACHE_SCHEMA_VERSION);
            w.newLine();
            for (Map.Entry<String, SectionRange> e : idx.sections.entrySet()) {
                SectionRange sr = e.getValue();
                w.write("SEC\t" + e.getKey() + "\t" + Long.toHexString(sr.vmAddr) + "\t"
                    + Long.toHexString(sr.size) + "\t" + Long.toHexString(sr.fileOff));
                w.newLine();
            }
            for (Map.Entry<String, List<BindSlot>> e : idx.symbolSlots.entrySet()) {
                for (BindSlot bs : e.getValue()) {
                    w.write("BIND\t" + e.getKey() + "\t" + Long.toHexString(bs.vmAddr) + "\t" + bs.addend);
                    w.newLine();
                }
            }
        }
        if (!tmp.renameTo(cacheFile)) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    private static MachOChainedFixupsIndex readCache(File cacheFile) throws IOException {
        Map<String, SectionRange> sections = new LinkedHashMap<>();
        Map<String, List<BindSlot>> slots = new LinkedHashMap<>();
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(cacheFile), StandardCharsets.UTF_8))) {
            String first = r.readLine();
            if (!("V " + CACHE_SCHEMA_VERSION).equals(first)) {
                return null;
            }
            String line;
            while ((line = r.readLine()) != null) {
                String[] parts = line.split("\t");
                if (parts.length == 5 && "SEC".equals(parts[0])) {
                    sections.put(parts[1], new SectionRange(
                        Long.parseUnsignedLong(parts[2], 16),
                        Long.parseUnsignedLong(parts[3], 16),
                        Long.parseUnsignedLong(parts[4], 16)));
                } else if (parts.length == 4 && "BIND".equals(parts[0])) {
                    slots.computeIfAbsent(parts[1], k -> new ArrayList<>())
                        .add(new BindSlot(Long.parseUnsignedLong(parts[2], 16), Long.parseLong(parts[3])));
                }
            }
        }
        if (sections.isEmpty() || slots.isEmpty()) {
            return null;
        }
        return new MachOChainedFixupsIndex(sections, slots);
    }

    private static String readFixedCString(byte[] buf, int off, int maxLen) {
        int end = off;
        int limit = Math.min(buf.length, off + maxLen);
        while (end < limit && buf[end] != 0) {
            end++;
        }
        return new String(buf, off, end - off, StandardCharsets.US_ASCII);
    }

    private static String readNullTerminated(byte[] buf, int off) {
        int end = off;
        while (end < buf.length && buf[end] != 0) {
            end++;
        }
        return new String(buf, off, end - off, StandardCharsets.UTF_8);
    }

    private static int readFullyUpTo(RandomAccessFile raf, long offset, byte[] dst) throws IOException {
        raf.seek(offset);
        int total = 0;
        while (total < dst.length) {
            int n = raf.read(dst, total, dst.length - total);
            if (n < 0) {
                break;
            }
            total += n;
        }
        return total;
    }

    private static byte[] readExactStream(InputStream in, int length) throws IOException {
        byte[] buf = new byte[length];
        int total = 0;
        while (total < length) {
            int n = in.read(buf, total, length - total);
            if (n < 0) {
                throw new IOException("Unexpected EOF at " + total + "/" + length);
            }
            total += n;
        }
        return buf;
    }

    private static void skipExactStream(InputStream in, long bytes) throws IOException {
        long remaining = bytes;
        byte[] scratch = new byte[65536];
        while (remaining > 0) {
            long skipped = in.skip(remaining);
            if (skipped > 0) {
                remaining -= skipped;
            } else {
                int n = in.read(scratch, 0, (int) Math.min(scratch.length, remaining));
                if (n < 0) {
                    throw new IOException("Unexpected EOF while skipping " + remaining + " bytes");
                }
                remaining -= n;
            }
        }
    }
}
