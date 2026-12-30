package com.anjia.unidbgserver.service;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 验证 {@link MachOChainedFixupsIndex} 在 16.0.0 与 16.3.0 IPA 上的动态符号与 Section 解析。
 * 前置条件：本地存在 research/doubao-16.0.0-slim.ipa 与 research/doubao-16.3.0-slim.ipa（缺失时跳过）。
 */
class MachOChainedFixupsIndexTest {

    @Test
    void parses1600FixupsAndMatchesKnownAddresses() throws Exception {
        File ipa = new File("research/doubao-16.0.0-slim.ipa");
        Assumptions.assumeTrue(ipa.isFile(), "missing 16.0.0 slim IPA");

        MachOChainedFixupsIndex idx = MachOChainedFixupsIndex.loadForIpa(ipa, "16000047");
        assertEquals(0x11dd1f6f8L, idx.getFirstZeroAddendSlot("_bd_log_write_OC"));
        assertEquals(0x11dd27500L, idx.getFirstZeroAddendSlot("_SecKeyCreateWithData"));
        assertEquals(0x11dd27510L, idx.getFirstZeroAddendSlot("_SecKeyEncrypt"));
        assertEquals(0x11dd27518L, idx.getFirstZeroAddendSlot("_SecKeyGetBlockSize"));
        assertEquals(0x11dd27d30L, idx.getFirstZeroAddendSlot("_NXGetLocalArchInfo"));
        assertEquals(0x11dd29c30L, idx.getFirstZeroAddendSlot("_res_9_ninit"));
        assertEquals(0x11dd22458L, idx.getFirstZeroAddendSlot("__ZNSt3__16chrono12steady_clock3nowEv"));
        assertEquals(0x11f69b170L, idx.getFirstZeroAddendSlot("_OBJC_CLASS_$_TTNetworkManager"));

        List<Long> fstatat = idx.getAllZeroAddendSlots("_fstatat");
        assertTrue(fstatat.contains(0x11dd28680L));
        assertTrue(fstatat.contains(0x120b3b580L));

        List<MachOChainedFixupsIndex.BindSlot> rkAddends = idx.getNonZeroAddendSlots("_SecKeyCreateRandomKey");
        assertEquals(2, rkAddends.size());

        MachOChainedFixupsIndex.SectionRange dict = idx.getSection("__DATA_CONST", "__objc_dictobj");
        assertNotNull(dict);
        assertEquals(0x11dc632b8L, dict.vmAddr);
        assertEquals(0x11dcb3060L, dict.endVmAddr());
    }

    @Test
    void parses1630FixupsAndMatchesKnownAddresses() throws Exception {
        File ipa = new File("research/doubao-16.3.0-slim.ipa");
        Assumptions.assumeTrue(ipa.isFile(), "missing 16.3.0 slim IPA");

        MachOChainedFixupsIndex idx = MachOChainedFixupsIndex.loadForIpa(ipa, "16030045");
        assertEquals(0x11f1421d8L, idx.getFirstZeroAddendSlot("_bd_log_write_OC"));
        assertEquals(0x11f148be8L, idx.getFirstZeroAddendSlot("_SecKeyCreateWithData"));
        assertEquals(0x11f148bf8L, idx.getFirstZeroAddendSlot("_SecKeyEncrypt"));
        assertEquals(0x11f148c00L, idx.getFirstZeroAddendSlot("_SecKeyGetBlockSize"));
        assertEquals(0x11f14ac98L, idx.getFirstZeroAddendSlot("_NXGetLocalArchInfo"));
        assertEquals(0x11f14cb28L, idx.getFirstZeroAddendSlot("_res_9_ninit"));
        assertEquals(0x11f145110L, idx.getFirstZeroAddendSlot("__ZNSt3__16chrono12steady_clock3nowEv"));
        assertEquals(0x120b42ce0L, idx.getFirstZeroAddendSlot("_OBJC_CLASS_$_TTNetworkManager"));

        List<Long> fstatat = idx.getAllZeroAddendSlots("_fstatat");
        assertTrue(fstatat.contains(0x11f14b5b0L));
        assertTrue(fstatat.contains(0x1220e0720L));

        List<MachOChainedFixupsIndex.BindSlot> rkAddends = idx.getNonZeroAddendSlots("_SecKeyCreateRandomKey");
        assertEquals(2, rkAddends.size());
        assertFalse(idx.getNonZeroAddendSlots("_SecKeyCopyPublicKey").isEmpty());

        MachOChainedFixupsIndex.SectionRange dict = idx.getSection("__DATA_CONST", "__objc_dictobj");
        assertNotNull(dict);
        assertEquals(0x11f0820c0L, dict.vmAddr);
        assertEquals(0x11f0d2660L, dict.endVmAddr());
    }
}
