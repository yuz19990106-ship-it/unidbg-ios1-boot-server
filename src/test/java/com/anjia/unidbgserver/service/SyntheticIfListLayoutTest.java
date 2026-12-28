package com.anjia.unidbgserver.service;

import com.github.unidbg.ios.struct.sysctl.IfMsgHeader;
import com.github.unidbg.ios.struct.sysctl.IfaMsgHeader;
import com.github.unidbg.ios.struct.sysctl.SockAddrDL;
import com.github.unidbg.ios.struct.sysctl.SockAddrIN;
import com.github.unidbg.pointer.UnidbgStructure;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 校验合成 NET_RT_IFLIST 路由消息布局（无需 IPA）：
 * 1. 每条消息的 if_msghdr/sockaddr_dl 与 IPv4/IPv6 ifa_msghdr 长度自洽；
 * 2. IPv4 块 ifam_addrs=164 (RTA_NETMASK|RTA_IFA|RTA_BRD) 按位升序依次为 netmask、IP、broadcast；
 * 3. lo0/pdp_ip0 无 MAC（sdl_alen=0，避免 pdp_ip0 7+6=13>12 越界），en0 MAC 按设备派生；
 * 4. en0 及 7 个系统接口（anpi0/awdl0/llw0/utun0..3）携带 IPv6 link-local (fe80::) 块；
 * 5. 总长与 syntheticIfListTotalSize() 一致（调用方据此在容量不足时回 ENOMEM）。
 */
class SyntheticIfListLayoutTest {

    private static final int IF_MSG_SIZE = UnidbgStructure.calculateSize(IfMsgHeader.class);
    private static final int SDL_SIZE = UnidbgStructure.calculateSize(SockAddrDL.class);
    private static final int IFA_SIZE = UnidbgStructure.calculateSize(IfaMsgHeader.class);
    private static final int SA_IN_SIZE = UnidbgStructure.calculateSize(SockAddrIN.class);
    private static final int SA_IN6_SIZE = 28;

    @Test
    void syntheticIfListLayoutMatchesDarwinRoutes() {
        byte[] en0Mac = new byte[]{0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
        byte[] raw = GraceIpaEngine.buildSyntheticIfListBytes(en0Mac, "device-A");
        assertEquals(GraceIpaEngine.syntheticIfListTotalSize(), raw.length);

        String[] names = {"lo0", "en0", "pdp_ip0", "anpi0", "awdl0", "llw0", "utun0", "utun1", "utun2", "utun3"};
        boolean[] hasIpv4 = {true, true, true, false, false, false, false, false, false, false};
        boolean[] hasIpv6 = {false, true, false, true, true, true, true, true, true, true};
        byte[][] expNetmask = {
            {(byte) 255, 0, 0, 0},
            {(byte) 255, (byte) 255, (byte) 255, 0},
            {(byte) 255, (byte) 255, (byte) 255, 0},
        };
        byte[][] expIp = {
            {127, 0, 0, 1},
            {(byte) 192, (byte) 168, 1, 100},
            {10, 0, 0, 1},
        };
        byte[][] expBrd = {
            {127, (byte) 255, (byte) 255, (byte) 255},
            {(byte) 192, (byte) 168, 1, (byte) 255},
            {10, 0, 0, (byte) 255},
        };

        int expectedTotal = 0;
        for (int i = 0; i < names.length; i++) {
            expectedTotal += IF_MSG_SIZE + SDL_SIZE;
            if (hasIpv4[i]) expectedTotal += IFA_SIZE + 3 * SA_IN_SIZE;
            if (hasIpv6[i]) expectedTotal += IFA_SIZE + SA_IN6_SIZE;
        }
        assertEquals(expectedTotal, raw.length);

        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        int off = 0;
        for (int i = 0; i < names.length; i++) {
            // if_msghdr
            assertEquals((short) (IF_MSG_SIZE + SDL_SIZE), buf.getShort(off));
            assertEquals((byte) 5, buf.get(off + 2));
            assertEquals((byte) 14, buf.get(off + 3));
            assertEquals((short) (i + 1), buf.getShort(off + 12));
            assertEquals((byte) 6, buf.get(off + 16), "ifm_data.ifi_type 应在 +16");
            off += IF_MSG_SIZE;

            // sockaddr_dl
            byte[] nameBytes = names[i].getBytes(StandardCharsets.UTF_8);
            assertEquals((byte) SDL_SIZE, buf.get(off));
            assertEquals((byte) 18, buf.get(off + 1));
            assertEquals((byte) nameBytes.length, buf.get(off + 5));
            int alen = buf.get(off + 6) & 0xFF;
            // SockAddrDL.sdl_data 固定 12B：pdp_ip0(7B 名字) 不得再写 6B MAC（否则 13>12 越界）
            assertTrue(nameBytes.length + alen <= 12,
                names[i] + " sdl_nlen+sdl_alen 越界: " + (nameBytes.length + alen));
            byte[] gotName = Arrays.copyOfRange(raw, off + 8, off + 8 + nameBytes.length);
            assertArrayEquals(nameBytes, gotName);
            if ("en0".equals(names[i])) {
                assertEquals(6, alen, "en0 应带 6 字节派生 MAC");
                byte[] gotMac = Arrays.copyOfRange(raw, off + 8 + nameBytes.length,
                    off + 8 + nameBytes.length + 6);
                assertArrayEquals(en0Mac, gotMac, "en0 MAC 应为传入的派生值");
            } else {
                assertEquals(0, alen, names[i] + " 无以太网 MAC，sdl_alen 应为 0");
            }
            off += SDL_SIZE;

            if (hasIpv4[i]) {
                // ifa_msghdr (IPv4)
                assertEquals((short) (IFA_SIZE + 3 * SA_IN_SIZE), buf.getShort(off));
                assertEquals((byte) 12, buf.get(off + 3));
                assertEquals(164, buf.getInt(off + 4));
                assertEquals((short) (i + 1), buf.getShort(off + 12));
                off += IFA_SIZE;

                // RTA_NETMASK -> RTA_IFA(IP) -> RTA_BRD
                assertSockAddrIn(buf, raw, off, expNetmask[i], names[i] + " netmask 错位");
                assertSockAddrIn(buf, raw, off + SA_IN_SIZE, expIp[i], names[i] + " IP 错位");
                assertSockAddrIn(buf, raw, off + 2 * SA_IN_SIZE, expBrd[i], names[i] + " broadcast 错位");
                assertFalse(Arrays.equals(expNetmask[i], expBrd[i]));
                off += 3 * SA_IN_SIZE;
            }

            if (hasIpv6[i]) {
                // ifa_msghdr (IPv6 link-local)
                assertEquals((short) (IFA_SIZE + SA_IN6_SIZE), buf.getShort(off));
                assertEquals((byte) 12, buf.get(off + 3));
                assertEquals(0x20, buf.getInt(off + 4));
                assertEquals((short) (i + 1), buf.getShort(off + 12));
                off += IFA_SIZE;

                assertEquals((byte) SA_IN6_SIZE, buf.get(off), names[i] + " sin6_len");
                assertEquals((byte) 30, buf.get(off + 1), names[i] + " sin6_family=AF_INET6");
                assertEquals((byte) 0xfe, buf.get(off + 8), names[i] + " fe80:: prefix[0]");
                assertEquals((byte) 0x80, buf.get(off + 9), names[i] + " fe80:: prefix[1]");
                assertEquals(i + 1, buf.getInt(off + 24), names[i] + " sin6_scope_id");
                off += SA_IN6_SIZE;
            }
        }
        assertEquals(raw.length, off, "解析偏移应精确覆盖全部 NET_RT_IFLIST 字节");

        byte[] rawOther = GraceIpaEngine.buildSyntheticIfListBytes(en0Mac, "device-B");
        assertFalse(Arrays.equals(raw, rawOther), "不同设备种子应派生不同的 IPv6 link-local 接口标识");
    }

    private static void assertSockAddrIn(ByteBuffer buf, byte[] raw, int off,
                                         byte[] expectedAddr, String msg) {
        assertEquals((byte) SA_IN_SIZE, buf.get(off), "sin_len");
        assertEquals((byte) 2, buf.get(off + 1), "sin_family");
        byte[] got = Arrays.copyOfRange(raw, off + 4, off + 8);
        assertArrayEquals(expectedAddr, got, msg);
    }

    @Test
    void en0MacIsDerivedPerDeviceAndLocallyAdministered() {
        byte[] a = GraceIpaEngine.deriveEn0Mac("device-A");
        byte[] b = GraceIpaEngine.deriveEn0Mac("device-B");
        assertEquals(6, a.length);
        assertEquals(0x02, a[0] & 0xFF, "应为 locally-administered unicast MAC");
        assertNotEquals(Arrays.toString(a), Arrays.toString(b), "不同设备 MAC 应不同");
        // 非连续哑值（旧 3c:22:fb:12:34:56）
        assertFalse(a[1] == 0x22 && a[2] == 0xfb && a[3] == 0x12 && a[4] == 0x34 && a[5] == 0x56);
        // 同设备确定性
        assertArrayEquals(a, GraceIpaEngine.deriveEn0Mac("device-A"));
    }
}
