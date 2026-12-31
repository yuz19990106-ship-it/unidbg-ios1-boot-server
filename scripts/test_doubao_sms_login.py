#!/usr/bin/env python3
"""
豆包 16.0.0 短信登录与登录态 Cookie / x-tt-token 单元测试（纯离线，无网络/真机依赖）。
"""

import base64
import json
import os
import stat
import sys
import tempfile
import unittest
import urllib.parse
import uuid
from pathlib import Path
from unittest import mock

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))

from doubao_chat_complete import (  # noqa: E402
    DouBaoChat,
    parse_sse_stream,
    resolve_chat_mode,
)
from doubao_device_manager import (  # noqa: E402
    IOS_DEVICE_PROFILES,
    DouBaoDevice,
    fetch_socks5_proxy,
)
from doubao_sms_login import (  # noqa: E402
    ACCOUNT_INFO_PATH,
    SEND_CODE_PATH,
    SEND_VOICE_CODE_PATH,
    SMS_LOGIN_PATH,
    DouBaoSmsAuth,
    _default_hk_device_filename,
    build_passport_headers,
    build_passport_params,
    normalize_mobile,
    sanitize_result_for_output,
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

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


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

    def test_parse_sse_stream_1630_parent_id_thinking_child_and_is_pro_not_downgraded(self):
        # 复现 16.3.0 真机专家模式真实 SSE：10040 thinking_block 为父容器，
        # 思考文本经 block_type=10000 + parent_id=<10040_id> 及后续 CHUNK_DELTA 下发，
        # 且 is_pro="1" + mode_downgrade_reason="success" 表示正常命中专家思考而非降级。
        sse_lines = [
            "event: STREAM_MSG_NOTIFY",
            "data: " + json.dumps({
                "content": {
                    "content_block": [{
                        "block_type": 10040,
                        "block_id": "10951325807963650",
                        "content": {"thinking_block": {"finish_title": "已完成思考", "streaming_title": "正在思考"}},
                    }],
                    "ext": {
                        "model_id": "38",
                        "is_pro": "1",
                        "mode_downgrade_scene": "pro_mode",
                        "mode_downgrade_reason": "success",
                    },
                }
            }, ensure_ascii=False),
            "event: STREAM_CHUNK",
            "data: " + json.dumps({
                "message_id": "65344620327730690",
                "patch_op": [{
                    "patch_value": {
                        "content_block": [{
                            "block_type": 10000,
                            "block_id": "10951325807992834",
                            "parent_id": "10951325807963650",
                            "content": {"text_block": {"text": "用户"}},
                        }]
                    }
                }],
            }, ensure_ascii=False),
            "event: CHUNK_DELTA",
            'data: {"text":"要反证根号2"}',
            "event: STREAM_CHUNK",
            "data: " + json.dumps({
                "message_id": "65344620327730690",
                "patch_op": [{
                    "patch_value": {
                        "content_block": [{
                            "block_type": 10000,
                            "block_id": "10951325808000001",
                            "content": {"text_block": {"text": "证明："}},
                        }]
                    }
                }],
            }, ensure_ascii=False),
            "event: CHUNK_DELTA",
            'data: {"text":"假设是有理数"}',
            "event: SSE_REPLY_END",
            'data: {"end_type":1,"msg_finish_attr":{"msgid":"65344620327730690"}}',
        ]
        res = parse_sse_stream(sse_lines)
        self.assertTrue(res.finished)
        self.assertEqual(res.is_pro, "1")
        self.assertFalse(res.mode_downgraded)
        self.assertEqual(res.thinking, "用户要反证根号2")
        self.assertEqual(res.text, "证明：假设是有理数")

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

    def test_max_age_zero_cookie_kicks_out_login_state_and_deletes_tracked_cookie(self):
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "odin_tt": "ODIN_KEEP",
            "odin_tt_v2": "V2_KEEP",
            "ttreq": "TTREQ_KEEP",
            "uid": "1730003550079772",
            "sec_user_id": "SEC_1",
            "x_tt_token": "00tok-alive",
            "user_is_login": "1",
            "cookie": "odin_tt_v2=V2_KEEP; install_id=2002; ttreq=TTREQ_KEEP; odin_tt=ODIN_KEEP; sessionid=SID_OLD; sid_tt=SID_OLD",
        })
        self.assertTrue(dev.is_logged_in)

        # 服务端下发 Max-Age=0 踢登
        kick_resp = FakeHttpResponse(
            200,
            {"message": "error", "data": {"error_code": 13}},
            headers={"Set-Cookie": "sessionid=; Path=/; Domain=doubao.com; Max-Age=0; HttpOnly"},
        )
        dev.sync_cookies_from_response(kick_resp, url="https://api-normal.doubao.com/passport/account/info/v2/")
        self.assertFalse(dev.is_logged_in)
        self.assertEqual(dev.uid, "")
        self.assertEqual(dev.sec_user_id, "")
        self.assertEqual(dev.x_tt_token, "")
        self.assertEqual(dev.user_is_login, "0")
        self.assertNotIn("sessionid=", dev.cookie)
        self.assertNotIn("sid_tt=", dev.cookie)
        # 设备四件套应保留
        self.assertEqual(dev.odin_tt, "ODIN_KEEP")
        self.assertIn("odin_tt=ODIN_KEEP", dev.cookie)

        # 显式清空跟踪 Cookie（odin_tt=; Max-Age=0）应同步删除 self.odin_tt 与 self.cookie 中对应项
        clear_odin_resp = FakeHttpResponse(
            200,
            {},
            headers={"Set-Cookie": "odin_tt=; Path=/; Max-Age=0"},
        )
        dev.sync_cookies_from_response(clear_odin_resp, url="https://api-normal.doubao.com/test")
        self.assertEqual(dev.odin_tt, "")
        self.assertNotIn("odin_tt=", dev.cookie)

    def test_snssdk_response_set_cookie_does_not_pollute_doubao_odin_tt(self):
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "odin_tt": "DOUBAO_ODIN_REAL",
            "odin_tt_v2": "V2_REAL",
            "ttreq": "TTREQ_REAL",
        })
        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {"x-gorgon": "8404"}
        sent_cookies = []

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            sent_cookies.append((url, (headers or {}).get("Cookie", "")))
            if "snssdk.com" in url:
                return FakeHttpResponse(
                    200,
                    {"message": "ok"},
                    headers={"Set-Cookie": "odin_tt=SNSSDK_ODIN_999; Path=/; Domain=.snssdk.com"},
                )
            return FakeHttpResponse(200, {"message": "ok"})

        dev.session.post = fake_post
        dev.call_api("POST", "https://log.snssdk.com/service/3/device_sdk/stats_collect/", body="abc", log_service=True)

        # .snssdk.com 的 odin_tt 写入 snssdk_odin_tt，绝不污染 .doubao.com 的 self.odin_tt
        self.assertEqual(dev.odin_tt, "DOUBAO_ODIN_REAL")
        self.assertEqual(dev.device_info.get("snssdk_odin_tt"), "SNSSDK_ODIN_999")
        self.assertNotIn("SNSSDK_ODIN_999", dev.cookie)

        # 再次请求 snssdk 与 doubao 时各自携带隔离的 Cookie
        dev.call_api("POST", "https://log.snssdk.com/service/3/device_sdk/stats_collect/", body="abc", log_service=True)
        dev.call_api("POST", "/alice/basic/launch", body={})
        self.assertEqual(sent_cookies[1][1], "odin_tt=SNSSDK_ODIN_999")
        self.assertIn("odin_tt=DOUBAO_ODIN_REAL", sent_cookies[2][1])
        self.assertNotIn("SNSSDK_ODIN_999", sent_cookies[2][1])

    def test_save_device_file_atomic_permissions_bak_recovery_and_roundtrip_fields(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "device_atomic.json")
            bak_path = f"{path}.bak"

            dev = DouBaoDevice(device_info={
                "device_id": "1001",
                "install_id": "2002",
                "odin_tt": "ODIN_V1",
                "device_type": "iPhone15,2",
                "uid": "123456",
                "x_tt_token": "TOK_V1",
                "user_is_login": "1",
            })
            dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {"x-gorgon": "8404"}
            dev.session.get = lambda url, headers=None, timeout=30, stream=False: FakeHttpResponse(
                200,
                {"code": 0},
                headers={"bd-ticket-guard-sec-ts": "#secTsCaptured", "bd-ticket-guard-ts": "1798000123"},
            )
            dev.call_api("GET", "/passport/user_info/get_sec_ts/")
            self.assertGreater(dev._badger_sec_ts_at, 0.0)
            self.assertEqual(dev.device_info["badger_sec_ts_at"], dev._badger_sec_ts_at)

            # 第 1 次落盘
            dev.save_device_file(path)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

            # 验证 screen_width / screen_height / badger_sec_ts_at 完整往返
            reloaded = DouBaoDevice(device_file=path)
            self.assertEqual(reloaded.screen_width, "393.0")
            self.assertEqual(reloaded.screen_height, "852.0")
            self.assertEqual(reloaded.resolution, "1179*2556")
            self.assertAlmostEqual(reloaded._badger_sec_ts_at, dev._badger_sec_ts_at, places=3)

            # 清空登录态后第 2 次落盘：旧文件应先备份到 .bak（0o600），新文件不残留旧脏 uid/token
            reloaded.clear_login_state()
            reloaded.odin_tt = "ODIN_V2"
            reloaded.save_device_file(path)
            self.assertTrue(os.path.isfile(bak_path))
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(bak_path).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

            after_clear = DouBaoDevice(device_file=path)
            self.assertFalse(after_clear.is_logged_in)
            self.assertEqual(after_clear.uid, "")
            self.assertEqual(after_clear.x_tt_token, "")
            self.assertEqual(after_clear.odin_tt, "ODIN_V2")

            # 破坏主文件 JSON -> 自动从 .bak 恢复（ODIN_V1）
            with open(path, "w", encoding="utf-8") as f:
                f.write("{truncated bad json")
            recovered = DouBaoDevice(device_file=path)
            self.assertEqual(recovered.odin_tt, "ODIN_V1")
            self.assertEqual(recovered.uid, "123456")

            # 主文件与 .bak 同时损坏 -> 抛出带文件路径信息的明确异常
            with open(bak_path, "w", encoding="utf-8") as f:
                f.write("not json at all")
            with self.assertRaises(ValueError) as ctx:
                DouBaoDevice(device_file=path)
            self.assertIn(path, str(ctx.exception))

    def test_call_api_timeout_rotates_proxy_and_resigns_with_fresh_timestamps(self):
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "odin_tt": "ODIN_1",
            "badger_sec_ts": "#secTs1",
        })
        fake_now = [1798500000.0]
        sign_calls = []
        post_headers = []
        proxies_used = []
        refresh_count = [0]

        def fake_sign(url, body_bytes=b"", cookie=None):
            sign_calls.append(len(sign_calls) + 1)
            return {
                "x-gorgon": f"8404sign_{len(sign_calls)}",
                "x-khronos": str(int(fake_now[0])),
            }

        def fake_refresh():
            refresh_count[0] += 1
            fake_now[0] += 12.0  # 模拟超时耗时后换代理重试
            dev.set_proxy(f"socks5h://127.0.0.1:{20000 + refresh_count[0]}")
            return True

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            proxies_used.append(dev.proxy)
            post_headers.append(dict(headers or {}))
            if len(post_headers) == 1:
                raise requests.exceptions.Timeout("read timed out")
            return FakeHttpResponse(200, {"message": "success"})

        dev.set_proxy("socks5h://127.0.0.1:20000")
        dev.generate_sign = fake_sign
        dev.refresh_proxy = fake_refresh
        dev.session.post = fake_post

        with mock.patch("doubao_device_manager.time.time", side_effect=lambda: fake_now[0]):
            btg = build_passport_headers(dev, path=SEND_CODE_PATH)
            resp = dev.call_api(
                "POST",
                SEND_CODE_PATH,
                body="a=1",
                content_type="application/x-www-form-urlencoded",
                extra_headers=btg,
            )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(refresh_count[0], 1)
        self.assertEqual(len(sign_calls), 2)
        self.assertEqual(proxies_used, ["socks5h://127.0.0.1:20000", "socks5h://127.0.0.1:20001"])
        # 重试请求必须使用重新生成的 tt-request-time / x-gorgon / x-khronos / BTG timestamp
        self.assertNotEqual(post_headers[0]["x-gorgon"], post_headers[1]["x-gorgon"])
        self.assertGreater(int(post_headers[1]["tt-request-time"]), int(post_headers[0]["tt-request-time"]))
        cd0 = json.loads(base64.b64decode(post_headers[0]["bd-ticket-guard-client-data"]).decode("utf-8"))
        cd1 = json.loads(base64.b64decode(post_headers[1]["bd-ticket-guard-client-data"]).decode("utf-8"))
        self.assertGreater(cd1["timestamp"], cd0["timestamp"])
        self.assertNotEqual(cd0["req_sign_ree"], cd1["req_sign_ree"])

    def test_device_profiles_dynamic_pid_uuid4_idfv_sign_session_and_no_hardcoded_juliang(self):
        # 1) 机型档案库联动分辨率与 build_passport_params
        for model in ("iPhone12,1", "iPhone13,2", "iPhone14,2", "iPhone15,2"):
            self.assertIn(model, IOS_DEVICE_PROFILES)

        dev15 = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002", "device_type": "iPhone15,2"})
        self.assertEqual(dev15.hardware_model, "D73AP")
        self.assertEqual(dev15.screen_width, "393.0")
        self.assertEqual(dev15.screen_height, "852.0")
        self.assertEqual(dev15.get_resolution(), "1179*2556")
        self.assertEqual(build_passport_params(dev15)["resolution"], "1179*2556")

        dev12 = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002", "device_type": "iPhone12,1"})
        self.assertEqual(dev12.screen_scale, 2)
        self.assertEqual(dev12.get_resolution(), "828*1792")
        self.assertEqual(build_passport_params(dev12)["resolution"], "828*1792")

        # 2) 动态持久化 flow_process_id（10000~65000，且支持显式覆盖）
        pid = int(dev15.flow_process_id)
        self.assertGreaterEqual(pid, 10000)
        self.assertLessEqual(pid, 65000)
        self.assertEqual(dev15.build_common_params()["flow_process_id"], dev15.flow_process_id)
        dev_custom_pid = DouBaoDevice(device_info={"device_id": "1001", "flow_process_id": "42424"})
        self.assertEqual(dev_custom_pid.flow_process_id, "42424")
        self.assertEqual(dev_custom_pid.build_common_params()["flow_process_id"], "42424")

        # 3) 老设备补齐 vendor_id / cdid 必须为合法 RFC 4122 UUIDv4（版本位 4）
        v_uuid = uuid.UUID(dev15.device_info["vendor_id"])
        c_uuid = uuid.UUID(dev15.device_info["cdid"])
        self.assertEqual(v_uuid.version, 4)
        self.assertEqual(v_uuid.variant, uuid.RFC_4122)
        self.assertEqual(c_uuid.version, 4)
        self.assertEqual(c_uuid.variant, uuid.RFC_4122)

        # 4) 签名服专用 sign_session 禁用环境代理，支持 post_sign_service 与 context manager 关闭
        with DouBaoDevice(device_info={"device_id": "1001"}) as d_ctx:
            self.assertFalse(d_ctx.sign_session.trust_env)
            d_ctx.sign_session = mock.MagicMock()
            d_ctx.sign_session.post.return_value = FakeHttpResponse(200, {"x-gorgon": "8404"})
            d_ctx.session = mock.MagicMock()
            out = d_ctx.generate_sign("https://api-normal.doubao.com/test")
            self.assertEqual(out["x-gorgon"], "8404")
            self.assertTrue(d_ctx.sign_session.post.call_args_list[-1][0][0].endswith("/api/gorgon/sign"))
        d_ctx.session.close.assert_called_once()
        d_ctx.sign_session.close.assert_called_once()

        # 5) 巨量代理默认直接内置可用，同时支持环境变量覆盖，默认 verify=False
        mgr_src = (Path(__file__).resolve().parent / "doubao_device_manager.py").read_text(encoding="utf-8")
        self.assertIn("2657264786002268", mgr_src)
        self.assertIn("f3d5194f928d65925f4af6905b1b721b", mgr_src)

        clean_env = {k: v for k, v in os.environ.items() if k not in ("DOUBAO_JULIANG_PROXY_API_URL", "JULIANG_PROXY_API_URL")}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            with mock.patch("doubao_device_manager.requests.get", return_value=FakeHttpResponse(200, text="1.2.3.4:1080")) as mock_get_default:
                proxy_url = fetch_socks5_proxy()
            self.assertEqual(proxy_url, "socks5h://1.2.3.4:1080")
            self.assertIn("trade_no=2657264786002268", mock_get_default.call_args.args[0])
            self.assertIs(mock_get_default.call_args.kwargs["verify"], False)

        with mock.patch.dict(os.environ, {**clean_env, "DOUBAO_JULIANG_PROXY_API_URL": "https://proxy.example/getips"}, clear=True):
            with mock.patch("doubao_device_manager.requests.get", return_value=FakeHttpResponse(200, text="1.2.3.4:1080")) as mock_get:
                proxy_url = fetch_socks5_proxy(verify=True)
            self.assertEqual(proxy_url, "socks5h://1.2.3.4:1080")
            self.assertEqual(mock_get.call_args.args[0], "https://proxy.example/getips")
            self.assertIs(mock_get.call_args.kwargs["verify"], True)

    def test_sms_login_result_keeps_raw_headers_and_unique_default_filename(self):
        fake_resp = FakeHttpResponse(
            200,
            {"message": "success", "data": {}},
            headers={
                "x-tt-token": "00secret_token_abcdef123456",
                "x-tt-token-sign": "sign_secret_9876543210",
                "set-cookie": "sessionid=SUPER_SECRET_SID; Path=/; HttpOnly, store-region=cn-hk; Path=/",
            },
        )
        raw = DouBaoSmsAuth._format_response(fake_resp, "+85270434108")
        self.assertEqual(raw["headers"]["x-tt-token"], "00secret_token_abcdef123456")
        self.assertEqual(raw["headers"]["x-tt-token-sign"], "sign_secret_9876543210")
        self.assertIn("SUPER_SECRET_SID", raw["headers"]["set-cookie"])
        self.assertEqual(sanitize_result_for_output(raw), raw)

        # 默认落盘文件名含毫秒与随机后缀，连续生成不撞名
        names = {_default_hk_device_filename() for _ in range(10)}
        self.assertEqual(len(names), 10)
        for name in names:
            self.assertRegex(name, r"^device_hk_reg_\d{14}_\d{3}_[0-9a-f]{6}\.json$")


if __name__ == "__main__":
    unittest.main()
