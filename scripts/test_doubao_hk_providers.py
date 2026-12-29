#!/usr/bin/env python3
"""
Redline 接码客户端、香港短效代理池（TrustSource / MiyaIP）及 auto_login 闭环离线单元测试。
"""

import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))

from doubao_device_manager import DouBaoDevice  # noqa: E402
from doubao_hk_providers import (  # noqa: E402
    HKProxyEndpoint,
    HKProxyError,
    HKProxyPool,
    MiyaIPProxyProvider,
    REDLINE_BACKUP_HOST,
    REDLINE_DEFAULT_DOCKQUY,
    REDLINE_DEFAULT_IID,
    REDLINE_PRIMARY_HOST,
    RedlineCodeResult,
    RedlineError,
    RedlinePhoneLease,
    RedlineSMSClient,
    TrustSourceProxyProvider,
    extract_redline_sms_code,
    mask_proxy_url,
    normalize_redline_hk_phone,
)
from doubao_sms_login import (  # noqa: E402
    ACCOUNT_INFO_PATH,
    SEND_CODE_PATH,
    SMS_LOGIN_PATH,
    run_redline_auto_login,
    run_register_and_hk_login,
)


class _FakeResp:
    def __init__(self, status_code=200, json_data=None, text="", headers=None):
        self.status_code = status_code
        self._json = json_data
        self.headers = headers or {}
        if text:
            self.text = text
        elif json_data is not None:
            self.text = json.dumps(json_data, ensure_ascii=False)
        else:
            self.text = ""

    def json(self):
        if self._json is None:
            raise ValueError("not json")
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class _FakeSession:
    def __init__(self, handler):
        self._handler = handler
        self.calls = []
        self.proxies = {}

    def get(self, url, params=None, headers=None, timeout=8.0, allow_redirects=False):
        self.calls.append({"url": url, "params": params, "headers": headers})
        return self._handler(url, params)


class RedlineAndHKProxyTest(unittest.TestCase):
    def test_normalize_hk_phone_and_extract_sms_code(self):
        self.assertEqual(normalize_redline_hk_phone("70434108"), ("+85270434108", "70434108"))
        self.assertEqual(normalize_redline_hk_phone("+852 7043-4108"), ("+85270434108", "70434108"))
        self.assertEqual(normalize_redline_hk_phone("85257058308"), ("+85257058308", "57058308"))
        with self.assertRaises(RedlineError):
            normalize_redline_hk_phone("13800138000")

        self.assertEqual(extract_redline_sms_code("705167", ""), "705167")
        self.assertEqual(
            extract_redline_sms_code("", "【豆包】验证码 618294，5分钟内有效，请勿泄露给他人。"),
            "618294",
        )
        self.assertEqual(
            extract_redline_sms_code("", "Your verification code is: 482910."),
            "482910",
        )
        # 含两个不同验证码时拒绝猜测
        self.assertEqual(extract_redline_sms_code("", "验证码 111111 或 验证码 222222"), "")

    def test_redline_primary_to_backup_failover_and_my_info(self):
        def handler(url, params):
            if REDLINE_PRIMARY_HOST in url:
                raise requests.ConnectionError("primary down")
            self.assertIn(REDLINE_BACKUP_HOST, url)
            self.assertEqual(params["act"], "myInfo")
            return _FakeResp(
                200,
                {
                    "code": 1,
                    "data": {"balance": "12.50", "level": "VIP1", "points": 88, "vip": 1},
                },
            )

        sess = _FakeSession(handler)
        client = RedlineSMSClient(token="a" * 32, session=sess)
        info = client.my_info()
        self.assertEqual(info.balance, 12.5)
        self.assertTrue(info.can_fetch)
        self.assertEqual(len(sess.calls), 2)

    def test_redline_get_phone_and_invalid_phone_auto_releases(self):
        released = []

        def handler(url, params):
            act = params["act"]
            if act == "getPhone":
                self.assertEqual(params["iid"], REDLINE_DEFAULT_IID)
                self.assertEqual(params["country"], "hkg")
                self.assertEqual(params["otpmode"], "sms")
                self.assertEqual(params["dockquy"], REDLINE_DEFAULT_DOCKQUY)
                self.assertEqual(params["maxPrice"], "1")
                return _FakeResp(
                    200,
                    {
                        "code": 1,
                        "data": {
                            "pkey": "PK_BAD_1",
                            "phone": "12345",
                            "country": "hkg",
                            "dialing_code": 852,
                            "docking": REDLINE_DEFAULT_DOCKQUY,
                            "price": 0.237,
                        },
                    },
                )
            if act == "setRel":
                released.append(params["pkey"])
                return _FakeResp(200, {"code": 1, "data": {}})
            raise AssertionError(f"unexpected act={act}")

        client = RedlineSMSClient(token="a" * 32, session=_FakeSession(handler))
        with self.assertRaises(RedlineError) as ctx:
            client.get_phone()
        self.assertEqual(ctx.exception.code, "redline_invalid_phone")
        self.assertEqual(released, ["PK_BAD_1"])

    def test_redline_poll_code_backoff_and_release_wait_seconds(self):
        now = [0.0]
        sleeps = []
        attempt = [0]

        def fake_monotonic():
            return now[0]

        def fake_sleep(sec):
            sleeps.append(sec)
            now[0] += sec

        def handler(url, params):
            act = params["act"]
            if act == "getPhoneCode":
                attempt[0] += 1
                if attempt[0] == 1:
                    return _FakeResp(200, {"code": 0, "error": -3})
                if attempt[0] in (2, 3):
                    # 主备域名均返回 busy -> get_phone_code 视为 waiting=True；65s 后进入 15s 退避段
                    now[0] = 65.0
                    return _FakeResp(200, {"code": 0, "reason": "busy"})
                return _FakeResp(
                    200,
                    {
                        "code": 1,
                        "data": {
                            "sms_code": "",
                            "sms_text": "【豆包】验证码 839201，5分钟内有效。",
                        },
                    },
                )
            if act == "setRel":
                return _FakeResp(200, {"code": 0, "reason": "请等待 45 秒后再释放"})
            raise AssertionError(act)

        client = RedlineSMSClient(token="b" * 32, session=_FakeSession(handler))
        res = client.poll_phone_code(
            "PK_100",
            timeout_sec=180.0,
            base_interval=5.0,
            sleep_fn=fake_sleep,
            monotonic_fn=fake_monotonic,
        )
        self.assertFalse(res.waiting)
        self.assertEqual(res.code, "839201")
        self.assertEqual(sleeps, [5.0, 15.0])

        rel = client.release_phone("PK_100")
        self.assertFalse(rel["released"])
        self.assertEqual(rel["retry_after_sec"], 45)

    def test_trustsource_generates_unique_sticky_hk_sessions_and_masks_password(self):
        provider = TrustSourceProxyProvider(
            endpoint="socks5://45.207.201.110:21090",
            username_prefix="ts_user_abc",
            password="s3cr3t@pass",
            region="香港",
            session_minutes=30,
        )
        ep1 = provider.acquire()
        ep2 = provider.acquire()
        self.assertEqual(ep1.host, "45.207.201.110")
        self.assertEqual(ep1.port, 21090)
        self.assertNotEqual(ep1.username, ep2.username)
        self.assertRegex(
            ep1.username,
            r"^ts_user_abc-region-HK-session-[0-9a-f]{12}-sessTime-30$",
        )
        self.assertIn("socks5h://", ep1.to_url())
        self.assertIn("s3cr3t%40pass", ep1.to_url())
        self.assertNotIn("s3cr3t", ep1.masked_url())
        self.assertNotIn("s3cr3t", mask_proxy_url(ep1.to_url()))

    def test_miyaip_batch_parse_buffer_and_rate_limit(self):
        req_url = (
            "https://miyaip.com/api/ProxyLogic/Generate?Key=demo&Num=2"
            "&Server=hk&Country=HK&SessionTime=30&GenType=socks5&Crc=XYZ"
        )
        sleeps = []
        clock = [100.0]

        def handler(url, params):
            self.assertEqual(url, req_url)  # 保持原 URL 不改参，不破坏 Crc
            return _FakeResp(
                200,
                text=(
                    "hk.miyaip.online:1112:user_sid1:pass1\n"
                    "hk.miyaip.online:1112:user_sid2:pass2\n"
                ),
            )

        sess = _FakeSession(handler)
        provider = MiyaIPProxyProvider(
            url=req_url,
            session=sess,
            min_fetch_interval_sec=6.0,
            monotonic_fn=lambda: clock[0],
            sleep_fn=lambda s: (sleeps.append(s), clock.__setitem__(0, clock[0] + s)),
        )
        e1 = provider.acquire()
        e2 = provider.acquire()
        self.assertEqual(len(sess.calls), 1)  # 一次批量拉取缓存两条
        self.assertEqual(e1.username, "user_sid1")
        self.assertEqual(e2.username, "user_sid2")
        self.assertEqual(e1.ttl_seconds, 1800)
        self.assertTrue(e1.to_url().startswith("socks5h://user_sid1:pass1@hk.miyaip.online:1112"))

        # 缓存耗尽后 2 秒内再拉触发 4 秒等待以满足 6 秒最小间隔
        clock[0] += 2.0
        _ = provider.acquire()
        self.assertEqual(len(sess.calls), 2)
        self.assertEqual(sleeps, [4.0])

    def test_hk_proxy_pool_priority_and_device_manager_hk_alias(self):
        class _FailTrustSource:
            kind = "trustsource"
            priority = 500

            def acquire(self):
                raise HKProxyError("ts broken")

        class _OkMiya:
            kind = "miyaip"
            priority = 999

            def acquire(self):
                return HKProxyEndpoint(
                    provider="miyaip",
                    protocol="socks5",
                    host="hk.miyaip.online",
                    port=1112,
                    username="u1",
                    password="p1",
                )

        pool = HKProxyPool([_OkMiya(), _FailTrustSource()])
        self.assertEqual(pool.configured_kinds(), ["trustsource", "miyaip"])
        ep = pool.acquire()
        self.assertEqual(ep.provider, "miyaip")

        # 测试 DouBaoDevice(proxy="hk:trustsource") 从环境变量接入并支持 refresh_proxy 换会话
        env_patch = {
            "TRUSTSOURCE_ENDPOINT": "socks5h://45.207.201.110:21090",
            "TRUSTSOURCE_USERNAME": "ts_demo",
            "TRUSTSOURCE_PASSWORD": "pw_demo",
        }
        with mock.patch.dict(os.environ, env_patch, clear=False):
            dev = DouBaoDevice(
                device_info={"device_id": "1001", "install_id": "2002"},
                proxy="hk:trustsource",
            )
            first_proxy = dev.proxy
            self.assertIn("ts_demo-region-HK-session-", first_proxy)
            self.assertTrue(dev.refresh_proxy())
            self.assertNotEqual(first_proxy, dev.proxy)

    def test_auto_login_rotates_hk_proxy_on_send_code_risk_and_persists_session(self):
        dev = DouBaoDevice(
            device_info={
                "device_id": "2231333484019308",
                "install_id": "2231333484285548",
                "odin_tt": "ODIN_INIT",
                "odin_tt_v2": "ODIN_V2",
                "ttreq": "TTREQ_1",
            }
        )
        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {
            "x-gorgon": "8404beef",
            "x-khronos": "1798500000",
        }

        proxies_seen = []
        send_count = [0]

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            proxies_seen.append(dev.proxy)
            if SEND_CODE_PATH in url:
                send_count[0] += 1
                if send_count[0] == 1:
                    return _FakeResp(200, {"message": "error", "data": {"error_code": 1105, "description": "请求受限"}})
                return _FakeResp(
                    200,
                    {"message": "success", "data": {"mobile": "+852******08", "mobile_ticket": "MT_OK", "retry_time": 60}},
                )
            if SMS_LOGIN_PATH in url:
                return _FakeResp(
                    200,
                    {
                        "message": "success",
                        "data": {
                            "user_id": 1730003550079772,
                            "user_id_str": "1730003550079772",
                            "sec_user_id": "SEC_HK_1",
                            "name": "香港测试号",
                            "mobile": "+852******08",
                            "country_code": 852,
                        },
                    },
                    headers={
                        "X-Tt-Token": "00token-hk-3.0.4",
                        "Set-Cookie": "sessionid=SID_HK_1; Path=/; Domain=doubao.com; HttpOnly, store-region=cn-hk; Path=/; Domain=doubao.com",
                    },
                )
            raise AssertionError(url)

        def fake_get(url, headers=None, timeout=30, stream=False):
            self.assertIn(ACCOUNT_INFO_PATH, url)
            return _FakeResp(200, {"message": "success", "data": {"user_id": 1730003550079772}})

        dev.session.post = fake_post
        dev.session.get = fake_get

        fake_redline = mock.MagicMock(spec=RedlineSMSClient)
        fake_redline.get_phone.return_value = RedlinePhoneLease(
            pkey="PK_AUTO_1",
            phone="+85270434108",
            local_phone="70434108",
            raw_phone="70434108",
            docking=REDLINE_DEFAULT_DOCKQUY,
            price=0.237,
        )
        fake_redline.poll_phone_code.return_value = RedlineCodeResult(
            waiting=False,
            code="705167",
            text="【豆包】验证码 705167",
        )

        pool = HKProxyPool(
            [
                TrustSourceProxyProvider(
                    endpoint="socks5h://45.207.201.110:21090",
                    username_prefix="ts_auto",
                    password="secret_password_never_leak",
                )
            ]
        )

        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "hk_logged_in.json")
            res = run_redline_auto_login(
                dev=dev,
                redline=fake_redline,
                hk_proxy_pool=pool,
                max_proxy_retries=3,
                persist_file=out_path,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["stage"], "done")
            self.assertEqual(len(res["send_code_attempts"]), 2)
            # 两轮发码用了两个不同的 TrustSource 会话代理
            self.assertNotEqual(proxies_seen[0], proxies_seen[1])
            # 输出与落盘文件绝不泄露代理密码
            self.assertNotIn("secret_password_never_leak", json.dumps(res, ensure_ascii=False))
            with open(out_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(saved["uid"], "1730003550079772")
            self.assertEqual(saved["x_tt_token"], "00token-hk-3.0.4")
            self.assertEqual(saved["redline_activation"]["pkey"], "PK_AUTO_1")
            self.assertNotIn("secret_password_never_leak", json.dumps(saved, ensure_ascii=False))
            fake_redline.release_phone.assert_not_called()

    def test_auto_login_releases_redline_phone_when_code_times_out(self):
        dev = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {"x-gorgon": "8404"}
        dev.session.post = lambda url, data=None, headers=None, timeout=30, stream=False: _FakeResp(
            200, {"message": "success", "data": {"retry_time": 60}}
        )

        fake_redline = mock.MagicMock(spec=RedlineSMSClient)
        fake_redline.get_phone.return_value = RedlinePhoneLease(
            pkey="PK_TIMEOUT_1",
            phone="+85257058308",
            local_phone="57058308",
            raw_phone="57058308",
        )
        fake_redline.poll_phone_code.side_effect = RedlineError("redline_code_timeout", "等待超时")
        fake_redline.release_phone.return_value = {"released": True, "retry_after_sec": 0, "note": "released"}

        res = run_redline_auto_login(dev=dev, redline=fake_redline, max_proxy_retries=1)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_code"], "redline_code_timeout")
        fake_redline.release_phone.assert_called_once_with("PK_TIMEOUT_1")
        self.assertTrue(res["release_result"]["released"])

    def test_register_and_hk_login_end_to_end_offline(self):
        class _FakeFlow:
            def __init__(self, sign_service, device_file=None, proxy=None):
                self.sign_service = sign_service
                self.device = DouBaoDevice(
                    device_info={
                        "device_id": "3333000011112222",
                        "install_id": "3333000011116666",
                        "odin_tt": "ODIN_COLD",
                        "odin_tt_v2": "ODIN_V2_COLD",
                        "ttreq": "TTREQ_COLD",
                        "dtrait_pk1": "PK1_B64",
                        "dtrait_pk2": "PK2_B64",
                        "encrypted_dtrait": "a0_ENC",
                        "x_ms_token": "MS_TOK_1",
                    },
                    sign_service=sign_service,
                    proxy=proxy,
                )
                self.device.generate_sign = lambda url, body_bytes=b"", cookie=None: {
                    "x-gorgon": "8404cold",
                    "x-khronos": "1798530000",
                }
                self.device.session.post = self._fake_post
                self.device.session.get = self._fake_get

            def _fake_post(self, url, data=None, headers=None, timeout=30, stream=False):
                if SEND_CODE_PATH in url:
                    return _FakeResp(
                        200,
                        {"message": "success", "data": {"mobile_ticket": "MT_COLD", "retry_time": 60}},
                    )
                if SMS_LOGIN_PATH in url:
                    return _FakeResp(
                        200,
                        {
                            "message": "success",
                            "data": {
                                "user_id": 998877665544,
                                "user_id_str": "998877665544",
                                "sec_user_id": "SEC_NEW_1",
                                "name": "新设备用户",
                                "mobile": "+852******88",
                                "country_code": 852,
                            },
                        },
                        headers={
                            "X-Tt-Token": "00new-token-3.0.4",
                            "Set-Cookie": "sessionid=SID_NEW; Path=/; Domain=doubao.com; HttpOnly, store-region=cn-hk; Path=/; Domain=doubao.com",
                        },
                    )
                raise AssertionError(url)

            def _fake_get(self, url, headers=None, timeout=30, stream=False):
                if ACCOUNT_INFO_PATH not in url:
                    raise AssertionError(f"unexpected GET url: {url}")
                return _FakeResp(200, {"message": "success", "data": {"user_id": 998877665544}})

            def run_cold_register_for_login(
                self, persist_file=None, mssdk_live_relay=False, mssdk_fresh_seed=False
            ):
                if persist_file:
                    self.device.save_device_file(persist_file)
                return {
                    "ok": True,
                    "stage": "device_ready",
                    "device_id": self.device.device_id,
                    "install_id": self.device.install_id,
                    "device_file": persist_file or "",
                }

        fake_redline = mock.MagicMock(spec=RedlineSMSClient)
        fake_redline.get_phone.return_value = RedlinePhoneLease(
            pkey="PK_CHAIN_1",
            phone="+85299887788",
            local_phone="99887788",
            raw_phone="99887788",
        )
        fake_redline.poll_phone_code.return_value = RedlineCodeResult(
            waiting=False, code="654321", text="[豆包] 验证码654321"
        )
        pool = HKProxyPool(
            [
                TrustSourceProxyProvider(
                    endpoint="socks5h://45.207.201.110:21090",
                    username_prefix="ts_chain",
                    password="chain_secret_pw",
                )
            ]
        )

        with tempfile.TemporaryDirectory() as td:
            out_dev = os.path.join(td, "device_hk_reg.json")
            res = run_register_and_hk_login(
                sign_service="http://127.0.0.1:9999",
                redline=fake_redline,
                output_device=out_dev,
                hk_proxy_pool=pool,
                flow_cls=_FakeFlow,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["stage"], "done")
            self.assertEqual(res["cold_register"]["device_id"], "3333000011112222")
            with open(out_dev, "r", encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(saved["device_id"], "3333000011112222")
            self.assertEqual(saved["uid"], "998877665544")
            self.assertEqual(saved["x_tt_token"], "00new-token-3.0.4")
            self.assertEqual(saved["dtrait_pk1"], "PK1_B64")
            self.assertEqual(saved["encrypted_dtrait"], "a0_ENC")
            self.assertEqual(saved["x_ms_token"], "MS_TOK_1")
            self.assertEqual(saved["redline_activation"]["pkey"], "PK_CHAIN_1")
            self.assertNotIn("chain_secret_pw", json.dumps(saved, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
