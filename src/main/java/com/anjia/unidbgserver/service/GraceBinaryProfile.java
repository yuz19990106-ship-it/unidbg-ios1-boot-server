package com.anjia.unidbgserver.service;

/**
 * 豆包 iOS 主二进制（Grace）按版本区分的少量内部非符号偏移表。
 *
 * 所有 GOT / __data import 绑定槽、混淆 addend 槽以及 {@code __objc_dictobj} section 边界
 * 均已改由 {@link MachOChainedFixupsIndex} 动态解析；本类仅维护无法直接从导入表获得的
 * 内部 C/C++ 函数与静态 BSS 缓存槽。
 */
public final class GraceBinaryProfile {

    public final String appVersion;
    public final String appVersionFull;
    public final String bundleVersion;

    // MetaSec（相对 Grace 基址 0x100000000 的偏移）
    public final long msGetFeatureHashOffset;
    public final long msReachabilityStatusOffset;
    public final long msF4EntryOffset;
    public final long msEventTimedWaitOffset;
    public final long msHttpPostOffset;
    public final long msByteBufVtableOffset;

    // Badger / TicketGuard 内部函数与全局槽（虚拟地址）
    public final long badgerSetFConfigAddr;
    public final long badgerSetDeviceIdAddr;
    public final long badgerFid32MotionAddr;
    public final long badgerFid32FreeAddr;
    public final long badgerFid1005DetectorAddr;
    /** Badger 全局 s_ts_v2 回调槽（0 表示运行时通过 setDeviceId 动态扫描 __bss 自动定位）。 */
    public final long badgerSecTsV2SlotAddr;
    /** Badger 全局 s_ts 字符串槽（0 表示运行时通过 setDeviceId 动态扫描 __bss 自动定位）。 */
    public final long badgerSecTsSlotAddr;

    // dtrait 原生采集器 dispatch_once / 摘要缓存 12 个 BSS 槽位
    public final long[] dtraitCollectorCacheSlots;

    private GraceBinaryProfile(String appVersion,
                               String appVersionFull,
                               String bundleVersion,
                               long msGetFeatureHashOffset,
                               long msReachabilityStatusOffset,
                               long msF4EntryOffset,
                               long msEventTimedWaitOffset,
                               long msHttpPostOffset,
                               long msByteBufVtableOffset,
                               long badgerSetFConfigAddr,
                               long badgerSetDeviceIdAddr,
                               long badgerFid32MotionAddr,
                               long badgerFid32FreeAddr,
                               long badgerFid1005DetectorAddr,
                               long badgerSecTsV2SlotAddr,
                               long badgerSecTsSlotAddr,
                               long[] dtraitCollectorCacheSlots) {
        this.appVersion = appVersion;
        this.appVersionFull = appVersionFull;
        this.bundleVersion = bundleVersion;
        this.msGetFeatureHashOffset = msGetFeatureHashOffset;
        this.msReachabilityStatusOffset = msReachabilityStatusOffset;
        this.msF4EntryOffset = msF4EntryOffset;
        this.msEventTimedWaitOffset = msEventTimedWaitOffset;
        this.msHttpPostOffset = msHttpPostOffset;
        this.msByteBufVtableOffset = msByteBufVtableOffset;
        this.badgerSetFConfigAddr = badgerSetFConfigAddr;
        this.badgerSetDeviceIdAddr = badgerSetDeviceIdAddr;
        this.badgerFid32MotionAddr = badgerFid32MotionAddr;
        this.badgerFid32FreeAddr = badgerFid32FreeAddr;
        this.badgerFid1005DetectorAddr = badgerFid1005DetectorAddr;
        this.badgerSecTsV2SlotAddr = badgerSecTsV2SlotAddr;
        this.badgerSecTsSlotAddr = badgerSecTsSlotAddr;
        this.dtraitCollectorCacheSlots = dtraitCollectorCacheSlots;
    }

    /** 豆包 iOS 16.0.0 (CFBundleVersion=16000047) */
    public static final GraceBinaryProfile V16_0_0 = new GraceBinaryProfile(
        "16.0.0",
        "16.0.0.47",
        "16000047",
        0x133d1540L,
        0x13430f0cL,
        0x133f5604L,
        0x1348c4bcL,
        0x134d5fbcL,
        0x1ce00c70L,
        0x100f969b8L,
        0x100fcb1e8L,
        0x101040150L,
        0x1010735d4L,
        0x100fa2158L,
        0x1219bcd48L,
        0x1219bcd50L,
        new long[]{
            0x1219bf7c8L, 0x1219bf7c0L,
            0x1219bf860L, 0x1219bf858L,
            0x1219bf870L, 0x1219bf868L,
            0x1219bf880L, 0x1219bf878L,
            0x1219bf890L, 0x1219bf888L,
            0x1219bf838L, 0x1219bf840L,
        }
    );

    /** 豆包 iOS 16.3.0 (CFBundleVersion=16030045) */
    public static final GraceBinaryProfile V16_3_0 = new GraceBinaryProfile(
        "16.3.0",
        "16.3.0.45",
        "16030045",
        0x14a36540L,
        0x14a95f0cL,
        0x14a5a604L,
        0x14af14bcL,
        0x14b3afbcL,
        0x1e17f780L,
        0x100c685f8L,
        0x100c2e634L,
        0x100ca92d4L,
        0x100d41934L,
        0x100e23960L,
        0x123057d38L,
        0x123057d40L,
        new long[]{
            0x12305abc8L, 0x12305abc0L,
            0x12305ac60L, 0x12305ac58L,
            0x12305ac70L, 0x12305ac68L,
            0x12305ac80L, 0x12305ac78L,
            0x12305ac90L, 0x12305ac88L,
            0x12305ac38L, 0x12305ac40L,
        }
    );

    public static GraceBinaryProfile forBundleVersion(String bundleVersion) {
        if ("16000047".equals(bundleVersion)) {
            return V16_0_0;
        }
        if ("16030045".equals(bundleVersion)) {
            return V16_3_0;
        }
        if (bundleVersion != null && bundleVersion.startsWith("1600")) {
            return V16_0_0;
        }
        return V16_3_0;
    }
}
