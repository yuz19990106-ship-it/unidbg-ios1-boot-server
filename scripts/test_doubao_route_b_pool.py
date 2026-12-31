#!/usr/bin/env python3
"""路线 B 游客池管理器的离线单元测试（无需真机或网络）。"""

import base64
import json
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path

import doubao_route_b_pool as rb


def _make_binarycookies(entries):
    """构造最小合法的 Apple Cookies.binarycookies 字节流。"""
    records = []
    for domain, name, path, value in entries:
        # 56 字节定长头 + 字符串表
        url_b = domain.encode("utf-8") + b"\x00"
        name_b = name.encode("utf-8") + b"\x00"
        path_b = path.encode("utf-8") + b"\x00"
        val_b = value.encode("utf-8") + b"\x00"
        uoff = 48
        noff = uoff + len(url_b)
        poff = noff + len(name_b)
        voff = poff + len(path_b)
        size = voff + len(val_b)
        hdr = struct.pack("<IIII4I4I", size, 0, 0, 0, uoff, noff, poff, voff, 0, 0, 0, 0)
        records.append(hdr + url_b + name_b + path_b + val_b)

    page_hdr_len = 8 + 4 * len(records) + 4
    offs = []
    cur = page_hdr_len
    for r in records:
        offs.append(cur)
        cur += len(r)
    page = (
        struct.pack("<II", 0x00000100, len(records))
        + b"".join(struct.pack("<I", o) for o in offs)
        + struct.pack("<I", 0)
        + b"".join(records)
    )
    return b"cook" + struct.pack(">II", 1, len(page)) + page


class RouteBPoolUnitTest(unittest.TestCase):
    def test_parse_binarycookies_filters_doubao_domain(self):
        raw = _make_binarycookies([
            (".doubao.com", "odin_tt", "/", "odin_val_1"),
            (".doubao.com", "odin_tt_v2", "/", "odin_v2_val"),
            (".doubao.com", "install_id", "/", "876737167391004"),
            (".doubao.com", "ttreq", "/", "1$abc123"),
            (".doubao.com", "passport_csrf_token", "/", "csrf123"),
            (".douyin.com", "odin_tt", "/", "wrong_domain_odin"),
        ])
        ck = rb.parse_binarycookies(raw, domain_suffix=".doubao.com")
        self.assertEqual(ck["odin_tt"], "odin_val_1")
        self.assertEqual(ck["odin_tt_v2"], "odin_v2_val")
        self.assertEqual(ck["install_id"], "876737167391004")
        self.assertEqual(ck["ttreq"], "1$abc123")
        self.assertEqual(ck["passport_csrf_token"], "csrf123")

    def test_parse_ttinstall_ids_dtrait_and_build_device_info(self):
        ids_raw = plistlib.dumps({
            "kDeviceIDStorageKey": "2547994888532528",
            "kInstallIDStorageKey": "2547994888536624",
            "kDeviceTokenStorageKey": "AAA_TOKEN",
            "kKlinkEgdiStorageKey": "AAK_EGDI",
            "kClientDIDStorageKey": "9818B064-CFFE-4087-A6CC-0F53A26A26FD",
        }, fmt=plistlib.FMT_BINARY)
        ids = rb.parse_ttinstall_ids(ids_raw)
        self.assertEqual(ids["device_id"], "2547994888532528")
        self.assertEqual(ids["install_id"], "2547994888536624")
        self.assertEqual(ids["cdid"], "9818B064-CFFE-4087-A6CC-0F53A26A26FD")

        dtrait_raw = plistlib.dumps({
            "$version": 100000,
            "$archiver": "NSKeyedArchiver",
            "$top": {"root": plistlib.UID(1)},
            "$objects": [
                "$null",
                {
                    "dtraitPublicKey1": plistlib.UID(2),
                    "dtraitPublicKey2": plistlib.UID(3),
                    "dtraitPublicKey1Version": plistlib.UID(4),
                    "dtraitPublicKey2Version": plistlib.UID(5),
                    "dtraitVersion": 0,
                },
                b"\x30\x82\x01\x0a_PK1",
                b"\x30\x82\x01\x0a_PK2",
                "a0",
                "b0",
            ],
        }, fmt=plistlib.FMT_BINARY)
        dt = rb.parse_dtrait_config(dtrait_raw)
        self.assertEqual(dt["dtrait_pk1"], base64.b64encode(b"\x30\x82\x01\x0a_PK1").decode())
        self.assertEqual(dt["dtrait_pk2_version"], "b0")

        ttnet = rb.parse_ttnet_config("aid&#*482431@$*device_id&#*2547994888532528@$*tnc_abtest&#*111,222@$*")
        self.assertEqual(ttnet["tnc_abtest"], "111,222")

        info = rb.build_guest_device_info(
            ids=ids,
            cookies={"odin_tt": "od1", "odin_tt_v2": "od2", "install_id": "2547994888536624", "ttreq": "1$x"},
            dtrait=dt,
            ttnet=ttnet,
            device_meta={"devtype": "iPhone12,1", "sysversion": "16.2", "width": 828, "height": 1792},
        )
        self.assertEqual(info["device_id"], "2547994888532528")
        self.assertEqual(info["screen_width"], "414.0")
        self.assertEqual(info["screen_height"], "896.0")
        self.assertEqual(info["screen_scale"], 2)
        self.assertEqual(info["ab_sdk_version"], "111,222")
        self.assertIn("odin_tt=od1", info["cookie"])
        self.assertEqual(info["user_is_login"], "0")

    def test_pool_store_lifecycle_lru_and_expiry(self):
        with tempfile.TemporaryDirectory() as td:
            store = rb.GuestPoolStore(Path(td))
            t0 = 1_700_000_000.0
            d1 = {"device_id": "1001", "install_id": "1002", "cookie": "odin_tt=a"}
            d2 = {"device_id": "2001", "install_id": "2002", "cookie": "odin_tt=b"}
            store.add_device(d1, "10.10.10.10", "rb_1", warmup_sec=260, ttl_sec=3600, now=t0)
            store.add_device(d2, "10.10.10.10", "rb_2", warmup_sec=260, ttl_sec=3600, now=t0 + 10)

            self.assertEqual(store.due_for_verify(now=t0 + 100), [])
            due = store.due_for_verify(now=t0 + 265)
            self.assertEqual([e["device_id"] for e in due], ["1001"])

            store.mark_verified("1001", ok=True, now=t0 + 265)
            store.mark_verified("2001", ok=True, now=t0 + 275)
            self.assertEqual(store.stats(now=t0 + 280)["ready"], 2)

            # LRU 轮转领取
            a1 = store.acquire(now=t0 + 300)
            a2 = store.acquire(now=t0 + 301)
            a3 = store.acquire(now=t0 + 302)
            self.assertEqual([a1["device_id"], a2["device_id"], a3["device_id"]], ["1001", "2001", "1001"])
            self.assertTrue(Path(a1["device_file"]).exists())

            # 冷却恢复
            store.mark_cooldown("1001", cooldown_sec=60, error="710022002", now=t0 + 400)
            a4 = store.acquire(now=t0 + 410)
            self.assertEqual(a4["device_id"], "2001")
            self.assertEqual(store.stats(now=t0 + 470)["ready"], 2)

            # 过期淘汰
            self.assertIsNone(store.acquire(now=t0 + 4000))
            self.assertEqual(store.stats(now=t0 + 4000)["expired"], 2)

    def test_merged_ocr_substring_tap_offset(self):
        item = {
            "text": "飞书账号一键登录| 不登录直接使用",
            "cx": 415.0,
            "cy": 1688.0,
            "w": 828.0,
            "h": 1792.0,
            "box_w": 520.0,
            "box_h": 40.0,
        }
        x, y = rb.IosCraneDriver._compute_match_tap_xy(item, "不登录直接使用", 828.0, 1792.0)
        self.assertGreater(x, 530.0)
        self.assertLess(x, 660.0)
        self.assertAlmostEqual(y, 1688.0, places=1)

    def test_patch_ios_proxy_plist_enable_and_disable(self):
        orig = plistlib.dumps({
            "NetworkServices": {
                "S1": {"Interface": {"DeviceName": "en3"}, "Proxies": {"HTTPEnable": 0, "HTTPSEnable": 0}},
                "S2": {"Interface": {"DeviceName": "pdp_ip0"}, "Proxies": {"HTTPEnable": 0}},
            }
        }, fmt=plistlib.FMT_XML)
        enabled = plistlib.loads(rb.patch_ios_proxy_plist(orig, "127.0.0.1", 18990))
        p_en3 = enabled["NetworkServices"]["S1"]["Proxies"]
        self.assertEqual(p_en3["HTTPEnable"], 1)
        self.assertEqual(p_en3["HTTPProxy"], "127.0.0.1")
        self.assertEqual(p_en3["HTTPPort"], 18990)
        self.assertEqual(p_en3["HTTPSEnable"], 1)
        self.assertEqual(enabled["NetworkServices"]["S2"]["Proxies"]["HTTPEnable"], 0)

        disabled = plistlib.loads(rb.patch_ios_proxy_plist(rb.patch_ios_proxy_plist(orig, "127.0.0.1", 18990), None, 0))
        self.assertEqual(disabled["NetworkServices"]["S1"]["Proxies"]["HTTPEnable"], 0)
        self.assertNotIn("HTTPProxy", disabled["NetworkServices"]["S1"]["Proxies"])

    def test_multi_host_round_robin_and_daily_cap(self):
        specs = rb.parse_ios_host_specs("10.10.10.10:22, 10.10.10.3:1223:46952")
        self.assertEqual(len(specs), 2)
        self.assertEqual(specs[1], {"host": "10.10.10.3", "ssh_port": 1223, "xxt_port": 46952})
        with tempfile.TemporaryDirectory() as td:
            store = rb.GuestPoolStore(Path(td))
            t0 = 1_700_000_000.0
            self.assertEqual(store.pick_next_host(specs, max_per_day=2, now=t0)["host"], "10.10.10.10")
            store.add_device({"device_id": "1", "install_id": "2"}, "10.10.10.10", "c1", now=t0)
            self.assertEqual(store.pick_next_host(specs, max_per_day=2, now=t0 + 1)["host"], "10.10.10.3")
            store.add_device({"device_id": "3", "install_id": "4"}, "10.10.10.3", "c2", now=t0 + 2)
            store.add_device({"device_id": "5", "install_id": "6"}, "10.10.10.10", "c3", now=t0 + 3)
            store.add_device({"device_id": "7", "install_id": "8"}, "10.10.10.3", "c4", now=t0 + 4)
            # 两台均达日上限 2 -> 返回 None
            self.assertIsNone(store.pick_next_host(specs, max_per_day=2, now=t0 + 5))
            # 超过 24h 后自动恢复配额
            self.assertEqual(store.pick_next_host(specs, max_per_day=2, now=t0 + 90000)["host"], "10.10.10.10")

    def test_pick_recommendation_chip_skips_welcome_text(self):
        items = [
            {"text": "豆包〉", "cx": 426, "cy": 124, "w": 828, "h": 1792},
            {"text": "嗨，我是豆包，可以帮你解答问题", "cx": 402, "cy": 757, "w": 828, "h": 1792},
            {"text": "黄金首饰现在多少钱一克？", "cx": 214, "cy": 961, "w": 828, "h": 1792},
            {"text": "〇对话", "cx": 96, "cy": 1525, "w": 828, "h": 1792},
        ]
        chip = rb.IosCraneDriver._pick_recommendation_chip(items)
        self.assertIsNotNone(chip)
        self.assertEqual(chip["text"], "黄金首饰现在多少钱一克？")

    def test_single_flight_lease_prevents_concurrent_same_device_collision(self):
        with tempfile.TemporaryDirectory() as td:
            store = rb.GuestPoolStore(Path(td))
            t0 = 1_700_000_000.0
            store.add_device({"device_id": "d1", "install_id": "i1"}, "10.10.10.3", "c1", warmup_sec=0, ttl_sec=3600, now=t0)
            store.add_device({"device_id": "d2", "install_id": "i2"}, "10.10.10.10", "c2", warmup_sec=0, ttl_sec=3600, now=t0)
            store.mark_verified("d1", ok=True, now=t0)
            store.mark_verified("d2", ok=True, now=t0)

            a1 = store.acquire(lease_sec=30, now=t0 + 1)
            a2 = store.acquire(lease_sec=30, now=t0 + 2)
            # 两个都在途时第 3 次领取应返回 None，防止同号并发串话
            a3 = store.acquire(lease_sec=30, now=t0 + 3)
            self.assertEqual({a1["device_id"], a2["device_id"]}, {"d1", "d2"})
            self.assertIsNone(a3)
            # 主动释放 d1 后立刻可再次领取
            store.release("d1")
            a4 = store.acquire(lease_sec=30, now=t0 + 4)
            self.assertEqual(a4["device_id"], "d1")
            # 超过租约时间自动恢复可领
            a5 = store.acquire(lease_sec=30, now=t0 + 40)
            self.assertIsNotNone(a5)

    def test_verify_guest_device_rotates_proxy_on_dirty_ip_710022002(self):
        from unittest.mock import MagicMock, patch

        res1 = MagicMock(text="", error='{"error_code": 710022002}', error_code=710022002, conversation_id="c1")
        res2 = MagicMock(text="2", error=None, error_code=None, conversation_id="c1")
        chat_calls = []

        class FakeChat:
            def __init__(self, device_or_file=None, sign_service=None):
                self.conversation_id = "c1"

            def chat(self, prompt, skip_dtrait_sinr=True):
                chat_calls.append(skip_dtrait_sinr)
                return res1 if len(chat_calls) == 1 else res2

        with patch("doubao_device_manager.apply_app_profile"), \
             patch("doubao_device_manager.DouBaoDevice", return_value=MagicMock()), \
             patch("doubao_chat_complete.DouBaoChat", side_effect=FakeChat):
            ok, detail = rb.verify_guest_device(
                "/tmp/fake_dev.json",
                sign_service="http://127.0.0.1:19999",
                proxy="auto",
                retry_rotate_proxy=True,
            )
        self.assertTrue(ok)
        self.assertIn("rotated_proxy", detail)
        self.assertEqual(chat_calls, [True, False])

    def test_route_a_pool_mint_ready_acquire_and_release(self):
        from unittest.mock import patch
        import doubao_route_a_pool as ra

        fake_info = {
            "device_id": "999888777666",
            "install_id": "999888777999",
            "device_token": "AAA_TOK",
            "cookie": "odin_tt=abc",
            "user_is_login": "0",
            "_route_a_meta": {"source": "route_a_local_16.3.0", "first_chat_ok": True},
        }
        with tempfile.TemporaryDirectory() as td:
            with patch.object(rb, "mint_route_a_local_device", return_value=(fake_info, True, "text='2'")):
                rc = ra.main([
                    "--pool-dir", td,
                    "mint",
                    "--count", "1",
                    "--sign-service", "http://127.0.0.1:19999",
                    "--mint-proxy", "auto",
                    "--interaction-wait", "6",
                ])
            self.assertEqual(rc, 0)
            store = rb.GuestPoolStore(Path(td))
            st = store.stats()
            self.assertEqual(st["ready"], 1)
            self.assertEqual(st["warming"], 0)

            entry = store.acquire(lease_sec=60)
            self.assertIsNotNone(entry)
            self.assertEqual(entry["device_id"], "999888777666")
            self.assertEqual(entry["source_host"], "route_a_local")
            self.assertTrue(Path(entry["device_file"]).exists())
            # 租约期间不可重复领取
            self.assertIsNone(store.acquire(lease_sec=60))
            # 经 CLI 释放后立刻可再次领取
            self.assertEqual(ra.main(["--pool-dir", td, "release", "--device-id", "999888777666"]), 0)
            self.assertIsNotNone(store.acquire(lease_sec=60))

    def test_max_uses_and_710022013_auto_exhaust_retirement(self):
        from unittest.mock import MagicMock, patch
        import doubao_route_a_pool as ra

        with tempfile.TemporaryDirectory() as td:
            store = rb.GuestPoolStore(Path(td))
            t0 = 1_700_000_000.0
            store.add_device({"device_id": "u1", "install_id": "i1"}, "route_a_local", "local_16.3.0", warmup_sec=0, ttl_sec=3600, max_uses=2, now=t0)
            store.add_device({"device_id": "u2", "install_id": "i2"}, "route_a_local", "local_16.3.0", warmup_sec=0, ttl_sec=3600, max_uses=90, now=t0)
            store.add_device({"device_id": "u3", "install_id": "i3"}, "route_a_local", "local_16.3.0", warmup_sec=0, ttl_sec=3600, max_uses=90, now=t0)
            store.mark_verified("u1", ok=True, now=t0)
            store.mark_verified("u2", ok=True, now=t0)
            store.mark_verified("u3", ok=True, now=t0)

            # u1 达到 max_uses=2 后，在 release 时立刻转为 exhausted，不再被领取
            a1 = store.acquire(lease_sec=30, now=t0 + 1)
            self.assertEqual(a1["device_id"], "u1")
            store.release("u1", now=t0 + 2)
            self.assertEqual(store.stats(now=t0 + 2)["ready"], 3)

            # 强制把 u2/u3 的 last_used_at 推后，让 u1 再次被领（第 2 次使用）
            store.acquire(lease_sec=30, now=t0 + 3)  # u2
            store.acquire(lease_sec=30, now=t0 + 4)  # u3
            a_u1_second = store.acquire(lease_sec=30, now=t0 + 5)
            self.assertEqual(a_u1_second["device_id"], "u1")
            rel = store.release("u1", now=t0 + 6)
            self.assertEqual(rel["status"], "exhausted")
            st = store.stats(now=t0 + 6)
            self.assertEqual(st["exhausted"], 1)
            self.assertEqual(st["ready"], 2)

            # u2 在 mark_cooldown 收到 710022013 -> 直接转 exhausted 而非 cooldown
            res_u2 = store.mark_cooldown("u2", cooldown_sec=60, error='{"error_code": 710022013}', now=t0 + 7)
            self.assertEqual(res_u2["status"], "exhausted")
            self.assertEqual(store.stats(now=t0 + 7)["exhausted"], 2)

            # u3 经 CLI retire 立即退役
            self.assertEqual(ra.main(["--pool-dir", td, "retire", "--device-id", "u3", "--reason", "710022013"]), 0)
            st_end = store.stats(now=t0 + 8)
            self.assertEqual(st_end["exhausted"], 3)
            self.assertEqual(st_end["ready"], 0)
            self.assertIsNone(store.acquire(lease_sec=30, now=t0 + 9))

            # verify_guest_device 遇到 710022013 直接短路，不浪费代理重试
            chat_calls = []
            res_710022013 = MagicMock(
                text="",
                error='{"error_code": 710022013, "error_msg": "系统错误"}',
                error_code=710022013,
                conversation_id="c1",
            )

            class FakeChat:
                def __init__(self, device_or_file=None, sign_service=None):
                    self.conversation_id = "c1"

                def chat(self, prompt, skip_dtrait_sinr=True):
                    chat_calls.append(skip_dtrait_sinr)
                    return res_710022013

            with patch("doubao_device_manager.apply_app_profile"), \
                 patch("doubao_device_manager.DouBaoDevice", return_value=MagicMock()), \
                 patch("doubao_chat_complete.DouBaoChat", side_effect=FakeChat):
                ok, detail = rb.verify_guest_device(
                    "/tmp/fake.json",
                    sign_service="http://127.0.0.1:19999",
                    proxy="auto",
                    retry_rotate_proxy=True,
                    revive_interaction=True,
                )
            self.assertFalse(ok)
            self.assertIn("710022013", detail)
            self.assertEqual(len(chat_calls), 1)


if __name__ == "__main__":
    unittest.main()
