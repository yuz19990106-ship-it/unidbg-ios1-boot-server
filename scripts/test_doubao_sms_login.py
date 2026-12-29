#!/usr/bin/env python3
"""
豆包 16.0.0 短信登录与登录态 Cookie / x-tt-token 单元测试（纯离线，无网络/真机依赖）。
"""

import base64
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from doubao_chat_complete import (  # noqa: E402
    DouBaoChat,
    parse_sse_stream,
    resolve_chat_mode,
)
from doubao_device_manager import DouBaoDevice  # noqa: E402
from doubao_sms_login import (  # noqa: E402
    ACCOUNT_INFO_PATH,
    SEND_CODE_PATH,
    SEND_VOICE_CODE_PATH,
    SMS_LOGIN_PATH,
    DouBaoSmsAuth,
    build_passport_headers,
    normalize_mobile,
    xor_decode,
    xor_hex,
)


class FakeHttpResponse:
    def __init__(self, status_code=200, json_data=None, headers=None, cookies=None, text=""):
        self.status_code = status_code
        self._json = json_data
        self.headers = headers or {}
        self.cookies = cookies or {}
        self.text = text if text else (json.dumps(json_data, ensure_ascii=False) if json_data is not None else "")

    def json(self):
        return self._json


class DouBaoSmsLoginTest(unittest.TestCase):
    def test_normalize_mobile_and_xor_codec(self):
        self.assertEqual(normalize_mobile("+852 70434108"), "+85270434108")
        self.assertEqual(normalize_mobile("85257058308"), "+85257058308")
        self.assertEqual(normalize_mobile("+86 138-0013-8000"), "+8613800138000")
        with self.assertRaises(ValueError):
            normalize_mobile("123")

        encoded = xor_hex("+85270434108")
        self.assertEqual(xor_decode(encoded), "+85270434108")
        self.assertEqual(xor_hex("24"), "3731")
        self.assertEqual(xor_hex("0"), "35")

    def test_send_code_builds_expected_xor_form_and_headers(self):
        dev = DouBaoDevice(device_info={
            "device_id": "2231333484019308",
            "install_id": "2231333484285548",
            "odin_tt": "ODIN_1",
            "odin_tt_v2": "ODIN_V2",
            "ttreq": "TTREQ_1",
        })
        captured = {}

        def fake_sign(url, body_bytes=b"", cookie=None):
            captured["sign_url"] = url
            captured["sign_body"] = body_bytes
            return {"x-gorgon": "8404deadbeef", "x-khronos": "1798111900"}

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            captured["post_url"] = url
            captured["post_data"] = data
            captured["post_headers"] = headers
            return FakeHttpResponse(
                200,
                {"data": {"mobile": "+852******08", "retry_time": 60}, "message": "success"},
                headers={"Set-Cookie": "passport_csrf_token=b72fefc5917303b53127bc185b6a123d; Path=/; Domain=doubao.com"},
            )

        dev.generate_sign = fake_sign
        dev.session.post = fake_post

        auth = DouBaoSmsAuth(dev)
        res = auth.send_code("+852 70434108")
        self.assertTrue(res["ok"])
        self.assertIn(SEND_CODE_PATH, captured["post_url"])
        self.assertIn("passport-sdk-version=5.19.0", captured["post_url"])
        self.assertIn("app_version_in_dbact_sdk=16.0.0.47", captured["post_url"])
        self.assertEqual(captured["post_headers"]["x-ss-dp"], "482431")
        self.assertEqual(captured["post_headers"]["passport-sdk-sign"], "x-tt-token")
        self.assertEqual(
            captured["post_headers"]["passport-sdk-settings"],
            "device_transfer_s_0,device_transfer_ab_0,x-tt-token",
        )
        self.assertEqual(captured["post_headers"]["bd-ticket-guard-version"], "3")
        self.assertEqual(captured["post_headers"]["bd-ticket-guard-iteration-version"], "3")
        self.assertTrue(captured["post_headers"].get("bd-ticket-guard-ree-public-key"))
        self.assertTrue(captured["post_headers"].get("bd-ticket-guard-client-cert"))
        client_data = json.loads(
            base64.b64decode(captured["post_headers"]["bd-ticket-guard-client-data"]).decode("utf-8")
        )
        self.assertEqual(client_data["req_content"], "ticket,path,timestamp")
        self.assertTrue(client_data["req_sign_ree"])
        form = urllib.parse.parse_qs(captured["post_data"].decode("utf-8"))
        self.assertEqual(form["mobile"], [xor_hex("+85270434108")])
        self.assertEqual(form["type"], [xor_hex("24")])
        self.assertEqual(form["unbind_exist"], [xor_hex("0")])
        self.assertEqual(form["mix_mode"], ["1"])
        self.assertIn("passport_csrf_token=b72fefc5917303b53127bc185b6a123d", dev.cookie)

    def test_send_voice_code_targets_voice_endpoint(self):
        dev = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        seen = {}
        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {"x-gorgon": "8404"}
        dev.session.post = lambda url, data=None, headers=None, timeout=30, stream=False: (
            seen.setdefault("url", url),
            FakeHttpResponse(200, {"data": {"retry_time": 60}, "message": "success"}),
        )[1]

        res = DouBaoSmsAuth(dev).send_code("+852 70434108", voice=True)
        self.assertTrue(res["ok"])
        self.assertIn(SEND_VOICE_CODE_PATH, seen["url"])

    def test_sms_login_persists_session_cookies_and_chat_keeps_auth_headers(self):
        dev = DouBaoDevice(device_info={
            "device_id": "2231333484019308",
            "install_id": "2231333484285548",
            "odin_tt": "OLD_ODIN",
            "odin_tt_v2": "V2_VAL",
            "ttreq": "TTREQ_VAL",
        })
        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {
            "x-gorgon": "8404abcd",
            "x-khronos": "1798111900",
        }

        set_cookie_hdr = (
            "odin_tt=FIRST_ODIN; Path=/; Domain=doubao.com; HttpOnly, "
            "odin_tt=SECOND_ODIN; Path=/; Domain=doubao.com; HttpOnly, "
            "sessionid=4a9e85d092e958b305e94ef061a9d77e; Path=/; Domain=doubao.com; HttpOnly, "
            "sid_tt=4a9e85d092e958b305e94ef061a9d77e; Path=/; Domain=doubao.com; HttpOnly, "
            "uid_tt=cc1a55b11398db2e759aa16c41959a0a; Path=/; Domain=doubao.com; HttpOnly, "
            "sid_guard=4a9e85d092e958b305e94ef061a9d77e%7C1798111900%7C15552000%7CTue%2C+22-Jun-2027+11%3A31%3A40+GMT; Path=/; Domain=doubao.com; HttpOnly, "
            "store-region=cn-hk; Path=/; Domain=doubao.com; HttpOnly, "
            "reg-store-region=; Path=/; Domain=doubao.com; Max-Age=0; HttpOnly"
        )
        token_val = "004a9e85d092e958b305e94ef061a9d77e-test-3.0.4"
        login_calls = []

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            login_calls.append({"url": url, "data": data, "headers": headers})
            if SMS_LOGIN_PATH in url:
                return FakeHttpResponse(
                    200,
                    {
                        "message": "success",
                        "data": {
                            "user_id": 1730003550079772,
                            "user_id_str": "1730003550079772",
                            "sec_user_id": "MS4wLjABAAAA_TEST",
                            "name": "用户867999",
                            "mobile": "+852******08",
                            "country_code": 852,
                        },
                    },
                    headers={"Set-Cookie": set_cookie_hdr, "X-Tt-Token": token_val},
                )
            return FakeHttpResponse(200, {"code": 0})

        dev.session.post = fake_post

        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "device_logged_in.json")
            res = DouBaoSmsAuth(dev).sms_login("+852 70434108", "705167", persist_file=out_path)
            self.assertTrue(res["ok"])
            self.assertTrue(dev.is_logged_in)
            self.assertEqual(dev.uid, "1730003550079772")
            self.assertEqual(dev.user_is_login, "1")
            self.assertEqual(dev.odin_tt, "SECOND_ODIN")
            self.assertEqual(dev.x_tt_token, token_val)
            self.assertNotIn("reg-store-region", dev.cookie)
            self.assertIn("sessionid=4a9e85d092e958b305e94ef061a9d77e", dev.cookie)
            self.assertIn("store-region=cn-hk", dev.cookie)

            # 持久化文件重新加载后仍保留完整登录态
            with open(out_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(saved["uid"], "1730003550079772")
            self.assertEqual(saved["x_tt_token"], token_val)
            self.assertEqual(saved["user_is_login"], "1")

            reloaded = DouBaoDevice(device_file=out_path)
            self.assertTrue(reloaded.is_logged_in)
            captured_chat = {}

            def fake_sign_chat(url, body_bytes=b"", cookie=None):
                captured_chat["sign_cookie"] = cookie
                return {"x-gorgon": "8404chat"}

            def fake_post_chat(url, data=None, headers=None, timeout=30, stream=False):
                captured_chat["url"] = url
                captured_chat["headers"] = headers
                return FakeHttpResponse(200, {"code": 0})

            reloaded.generate_sign = fake_sign_chat
            reloaded.session.post = fake_post_chat
            reloaded.call_api("POST", "/chat/completion", body={"test": 1}, stream=True)

            # 登录态下 /chat/completion 不得把 Cookie 裁剪成 4 个游客键，且自动携带 x-tt-token 与 uid
            self.assertEqual(captured_chat["sign_cookie"], captured_chat["headers"]["Cookie"])
            self.assertIn("sessionid=4a9e85d092e958b305e94ef061a9d77e", captured_chat["headers"]["Cookie"])
            self.assertIn("sid_tt=4a9e85d092e958b305e94ef061a9d77e", captured_chat["headers"]["Cookie"])
            self.assertIn("sessionid=4a9e85d092e958b305e94ef061a9d77e", captured_chat["headers"]["x-ss-cookie"])
            self.assertEqual(captured_chat["headers"]["x-tt-token"], token_val)
            self.assertIn("uid=1730003550079772", captured_chat["url"])
            self.assertIn("user_is_login=1", captured_chat["url"])

    def test_guest_chat_still_trims_to_four_cookies_and_omits_token(self):
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "odin_tt": "ODIN",
            "odin_tt_v2": "ODIN_V2",
            "ttreq": "TTREQ",
            "cookie": "odin_tt=ODIN; odin_tt_v2=ODIN_V2; install_id=2002; ttreq=TTREQ; extra_guest=1",
        })
        self.assertFalse(dev.is_logged_in)
        captured = {}
        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {"x-gorgon": "8404"}
        dev.session.post = lambda url, data=None, headers=None, timeout=30, stream=False: (
            captured.setdefault("headers", headers),
            FakeHttpResponse(200, {"code": 0}),
        )[1]
        dev.call_api("POST", "/chat/completion", body={"x": 1}, stream=True)
        # 游客态 /chat/completion 对齐 HAR #14/#9：Cookie 仅带 odin_tt，
        # 完整四件套（odin_tt; odin_tt_v2; install_id; ttreq）由 x-ss-cookie 承载。
        self.assertEqual(captured["headers"]["Cookie"], "odin_tt=ODIN")
        self.assertEqual(
            captured["headers"]["x-ss-cookie"],
            "odin_tt=ODIN; odin_tt_v2=ODIN_V2; install_id=2002; ttreq=TTREQ",
        )
        self.assertNotIn("x-tt-token", captured["headers"])

    def test_account_info_uses_get_without_x_ss_stub(self):
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "uid": "1730003550079772",
            "x_tt_token": "TOK_1",
            "cookie": "install_id=2002; sessionid=S1",
        })
        seen = {}
        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {
            "x-gorgon": "8404",
            "x-ss-stub": "REMOVE_ON_GET",
        }
        dev.session.get = lambda url, headers=None, timeout=30, stream=False: (
            seen.update(url=url, headers=headers),
            FakeHttpResponse(200, {"message": "success", "data": {"user_id": 1730003550079772}}),
        )[1]
        res = DouBaoSmsAuth(dev).account_info()
        self.assertTrue(res["ok"])
        self.assertIn(ACCOUNT_INFO_PATH, seen["url"])
        self.assertEqual(seen["headers"]["x-ss-dp"], "482431")
        self.assertEqual(seen["headers"]["x-tt-token"], "TOK_1")
        self.assertEqual(seen["headers"]["bd-ticket-guard-version"], "3")
        self.assertEqual(seen["headers"]["bd-ticket-guard-iteration-version"], "3")
        self.assertNotIn("x-ss-stub", {k.lower() for k in seen["headers"]})

    def test_passport_headers_include_btg_v3_static_sign_when_sec_ts_present(self):
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "bd_ticket_server_cert_sn": "533240336124694022040808462028007165443034493949",
            "badger_sec_ts": "#testSecTsValue123456",
        })
        hdrs = build_passport_headers(dev, path=SMS_LOGIN_PATH)
        self.assertEqual(hdrs["x-ss-dp"], "482431")
        self.assertEqual(hdrs["bd-ticket-guard-version"], "3")
        self.assertEqual(hdrs["bd-ticket-guard-iteration-version"], "3")
        self.assertEqual(
            hdrs["bd-ticket-guard-server-cert-sn"],
            "533240336124694022040808462028007165443034493949",
        )
        self.assertEqual(hdrs["bd-ticket-guard-sec-ts"], "#testSecTsValue123456")
        self.assertTrue(hdrs.get("bd-ticket-guard-static-sign"))
        self.assertTrue(hdrs.get("bd-ticket-guard-client-cert"))
        self.assertTrue(hdrs.get("bd-ticket-guard-ree-public-key"))

        # 向后兼容：不传 path 时不抛错，仍保留 x-ss-dp 与 passport 头
        compat_hdrs = build_passport_headers(dev)
        self.assertEqual(compat_hdrs["x-ss-dp"], "482431")
        self.assertEqual(compat_hdrs["passport-sdk-sign"], "x-tt-token")
        self.assertNotIn("bd-ticket-guard-client-data", compat_hdrs)

    def test_parse_sse_stream_preserves_first_token_thinking_and_downgrade_meta(self):
        # 复现真机 16.0.0 SSE 顺序：STREAM_MSG_NOTIFY 含首字 "#" 与 content.ext，
        # 随后 STREAM_CHUNK 首次带出 message_id，再跟 CHUNK_DELTA 与 thinking_block。
        sse_lines = [
            "event: SSE_ACK",
            'data: {"ack_client_meta":{"conversation_id":"38449092354241538"}}',
            "event: STREAM_MSG_NOTIFY",
            "data: " + json.dumps({
                "content": {
                    "content_block": [
                        {
                            "block_type": 10040,
                            "block_id": "think-blk-1",
                            "content": {"thinking_block": {"text": "先"}},
                        }
                    ],
                    "ext": {
                        "model_id": "38",
                        "is_pro": "0",
                        "mode_downgrade_scene": "pro_mode",
                        "mode_downgrade_reason": "success",
                    },
                }
            }, ensure_ascii=False),
            "event: STREAM_CHUNK",
            "data: " + json.dumps({
                "message_id": "64991539518243586",
                "patch_op": [{
                    "patch_value": {
                        "content_block": [{
                            "block_type": 10040,
                            "block_id": "think-blk-1",
                            "content": {"thinking_block": {"text": "想一下"}},
                        }]
                    }
                }],
            }, ensure_ascii=False),
            "event: CHUNK_DELTA",
            'data: {"block_id":"think-blk-1","text":"再作答"}',
            "event: STREAM_CHUNK",
            "data: " + json.dumps({
                "message_id": "64991539518243586",
                "patch_op": [{
                    "patch_value": {
                        "content_block": [{
                            "block_type": 10000,
                            "block_id": "text-blk-1",
                            "content": {"text_block": {"text": "#"}},
                        }]
                    }
                }],
            }, ensure_ascii=False),
            "event: CHUNK_DELTA",
            'data: {"block_id":"text-blk-1","text":" 结论：乙说真话"}',
            "event: SSE_REPLY_END",
            'data: {"end_type":1,"msg_finish_attr":{"msgid":"64991539518243586"}}',
        ]
        # 同时测试纯正文首包（STREAM_MSG_NOTIFY 含 "#"，随后 STREAM_CHUNK 才带 message_id）
        text_only_lines = [
            "event: STREAM_MSG_NOTIFY",
            'data: {"content":{"content_block":[{"block_type":10000,"block_id":"b1","content":{"text_block":{"text":"1"}}}],"ext":{"model_id":"38","is_pro":"0"}}}',
            "event: STREAM_CHUNK",
            'data: {"message_id":"m100","patch_op":[{"patch_value":{"content_block":[{"block_type":10000,"block_id":"b1","content":{"text_block":{"text":"+1"}}}]}}]}',
            "event: CHUNK_DELTA",
            'data: {"text":"=2"}',
            "event: SSE_REPLY_END",
            'data: {"end_type":1,"msg_finish_attr":{"msgid":"m100"}}',
        ]

        res = parse_sse_stream(sse_lines)
        self.assertTrue(res.finished)
        self.assertEqual(res.reply_message_id, "64991539518243586")
        self.assertEqual(res.thinking, "先想一下再作答")
        self.assertEqual(res.text, "# 结论：乙说真话")
        self.assertEqual(res.model_id, "38")
        self.assertEqual(res.is_pro, "0")
        self.assertEqual(res.mode_downgrade_scene, "pro_mode")
        self.assertEqual(res.mode_downgrade_reason, "success")

        res2 = parse_sse_stream(text_only_lines)
        self.assertEqual(res2.text, "1+1=2")
        self.assertEqual(res2.replies, {"m100": "1+1=2"})

    def test_send_message_supports_fast_deep_and_expert_presets(self):
        self.assertEqual(resolve_chat_mode("fast")["model_item_key"], "0")
        self.assertEqual(resolve_chat_mode("fast")["need_deep_think"], 0)
        self.assertEqual(resolve_chat_mode("deep")["need_deep_think"], 1)
        self.assertEqual(resolve_chat_mode("deep")["reasoning_effort"], 4)
        self.assertEqual(resolve_chat_mode("expert")["model_item_key"], "3")
        self.assertEqual(resolve_chat_mode("expert")["need_deep_think"], 3)
        self.assertEqual(resolve_chat_mode("expert", reasoning_effort=5)["reasoning_effort"], 5)
        with self.assertRaises(ValueError):
            resolve_chat_mode("unknown_mode")

        dev = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        captured = {}

        class _StreamResp:
            status_code = 200
            text = ""

            def iter_lines(self, decode_unicode=False):
                yield b"event: SSE_REPLY_END"
                yield b'data: {"end_type":1,"msg_finish_attr":{"msgid":"m1","brief":"ok"}}'

        def fake_call_api(method, url, **kwargs):
            captured["url"] = url
            captured["body"] = kwargs.get("body")
            return _StreamResp()

        dev.call_api = fake_call_api
        chat = DouBaoChat(dev)
        chat.conversation_id = "38449092354241538"
        chat.send_message("测试专家模式", mode="expert", reasoning_effort=5)

        req_body = captured["body"]
        self.assertEqual(req_body["ext"]["need_deep_think"], "3")
        self.assertEqual(req_body["option"]["need_deep_think"], 3)
        self.assertEqual(req_body["option"]["model_config"]["model_item_key"], "3")
        self.assertEqual(req_body["option"]["model_config"]["reasoning_effort"], 5)
        self.assertEqual(req_body["option"]["aggregate_params"]["model_item_key"], "3")
        self.assertEqual(req_body["option"]["aggregate_params"]["reasoning_effort"], "5")

    def test_conversation_last_section_id_populated_and_sent(self):
        dev = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        captured = {}

        class _JsonResp:
            def __init__(self, payload):
                self.status_code = 200
                self._payload = payload

            def json(self):
                return self._payload

        class _StreamResp:
            status_code = 200
            text = ""

            def iter_lines(self, decode_unicode=False):
                yield b"event: SSE_REPLY_END"
                yield b'data: {"end_type":1,"msg_finish_attr":{"msgid":"m1","brief":"ok"}}'

        def fake_call_api(method, url, **kwargs):
            if url == "/im/conversation/main":
                return _JsonResp({
                    "downlink_body": {
                        "get_conv_main_downlink_body": {
                            "conversation_info": {
                                "conversation_id": "38462507020015618",
                                "last_section_id": "38462507020015874",
                            }
                        }
                    }
                })
            if url == "/im/chain/single":
                return _JsonResp({
                    "downlink_body": {
                        "pull_singe_chain_downlink_body": {
                            "messages": [
                                {"index_in_conv": 1, "section_id": "38462507020015874"},
                                {"index_in_conv": 2, "section_id": "38462507020015999"},
                            ]
                        }
                    }
                })
            if url == "/chat/completion":
                captured["body"] = kwargs.get("body")
                return _StreamResp()
            return _JsonResp({})

        dev.call_api = fake_call_api
        chat = DouBaoChat(dev)
        self.assertTrue(chat.get_conversation_main())
        self.assertEqual(chat.conversation_id, "38462507020015618")
        self.assertEqual(chat.last_section_id, "38462507020015874")

        self.assertTrue(chat.get_conversation_history())
        self.assertEqual(chat.last_message_index, 2)
        self.assertEqual(chat.last_section_id, "38462507020015999")

        chat.send_message("hello")
        self.assertEqual(captured["body"]["client_meta"]["last_section_id"], "38462507020015999")


if __name__ == "__main__":
    unittest.main()
