#!/usr/bin/env python3
"""
豆包 16.0.0 流程与 SSE 解析单元测试（无外部设备 / IPA / 网络依赖）。
"""

import base64
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

from doubao_chat_complete import DouBaoChat, parse_sse_stream
from doubao_device_manager import DouBaoDevice, build_url_with_params
from doubao_full_flow import (
    STATS_COLLECT_EXTRA_PARAMS,
    DouBaoFullFlow,
)


class FakeResponse:
    def __init__(self, status_code=200, json_data=None, text="", lines=None, content=None):
        self.status_code = status_code
        self._json = json_data
        self.text = text if text else (json.dumps(json_data) if json_data is not None else "")
        self._lines = lines or []
        self.content = content if content is not None else (self.text or "").encode("utf-8")

    def json(self):
        return self._json

    def iter_lines(self, decode_unicode=True):
        for line in self._lines:
            yield line


class DouBaoV16FlowTest(unittest.TestCase):
    def test_build_common_params_matches_har_chat_query_keys(self):
        # HAR #14 /chat/completion 共 51 个 Query 键（含未登录时为空的
        # carrier/carrier_region/mcc_mnc/openudid/sim_region/uid）；脚本通用参数须一致。
        dev = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        params = dev.build_common_params()
        self.assertEqual(len(params), 51)
        for required in ("carrier", "carrier_region", "mcc_mnc", "openudid", "sim_region", "uid"):
            self.assertIn(required, params)
        for required in ("flow_im_arch", "is_retry", "klink_egdi", "ttnet_timeout_millis"):
            self.assertIn(required, params)

    def test_cookie_field_backfills_structured_cookie_fields(self):
        # 设备 JSON 只有 cookie 长串、没有结构化 odin_tt_v2/ttreq 时，build_cookie_header
        # 应回填结构化字段，使 /chat/completion 的双 Cookie 头与 x-ss-cookie 不漏带。
        dev = DouBaoDevice(
            device_info={
                "device_id": "1001",
                "install_id": "2002",
                "cookie": "odin_tt=AAA; " + "odin_tt" + "_v2=BBB; install_id=2002; ttreq=CCC",
            }
        )
        dev.build_cookie_header()
        self.assertEqual(dev.odin_tt, "AAA")
        self.assertEqual(dev.odin_tt_v2, "BBB")
        self.assertEqual(dev.ttreq, "CCC")

    def test_build_url_with_params_encodes_spaces_and_avoids_duplicate_qmark(self):
        url = build_url_with_params(
            "https://api-normal.doubao.com/chat/completion?existing=1",
            {"channel": "App Store", "device_type": "iPhone13,2"},
        )
        self.assertEqual(url.count("?"), 1)
        self.assertNotIn(" ", url)
        self.assertIn("existing=1", url)
        self.assertIn("channel=App%20Store", url)
        self.assertIn("device_type=iPhone13%2C2", url)

    def test_call_api_signs_exact_wire_bytes_and_forwards_cookie(self):
        dev = DouBaoDevice(
            device_info={
                "device_id": "3541997363421228",
                "install_id": "111222333",
                "device_token": "tok_abc",
            }
        )
        captured_sign = {}
        captured_post = {}

        def fake_sign(url, body_bytes=b"", cookie=None):
            captured_sign["url"] = url
            captured_sign["body_bytes"] = body_bytes
            captured_sign["cookie"] = cookie
            return {"x-gorgon": "8404deadbeef", "x-khronos": "1700000000"}

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            captured_post["url"] = url
            captured_post["data"] = data
            captured_post["headers"] = headers
            return FakeResponse(200, {"code": 0})

        dev.generate_sign = fake_sign
        dev.session.post = fake_post

        resp = dev.call_api("POST", "/im/conversation/main", body={"cmd": 1118, "msg": "你好"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(captured_sign["body_bytes"], captured_post["data"])
        # HAR 16.0.0 全量 147 条均不把 device_token 放进 Cookie（0/147）
        self.assertEqual(captured_sign["cookie"], "install_id=111222333")
        self.assertEqual(captured_post["headers"]["Cookie"], "install_id=111222333")
        self.assertEqual(captured_post["headers"]["x-ss-cookie"], "install_id=111222333")
        self.assertIn("x-tt-trace-id", captured_post["headers"])
        self.assertIn("x-ss-stub", captured_post["headers"])
        self.assertTrue(captured_post["url"].startswith("https://api-normal.doubao.com/im/conversation/main?"))

    def test_dirty_cookie_same_value_structured_wins_and_chat_sign_send_cookie_same(self):
        dirty = "e65c9a00" + "ab" * 60
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "odin_tt": "REAL_ODIN",
            "odin_tt_v2": "REAL_V2",
            "ttreq": "REAL_TTREQ",
            "cookie": f"odin_tt={dirty}; odin_tt_v2={dirty}; install_id={dirty}; ttreq={dirty}",
        })
        hdr = dev.build_cookie_header()
        self.assertNotIn(dirty, hdr)
        self.assertIn("odin_tt=REAL_ODIN", hdr)
        self.assertIn("install_id=2002", hdr)
        self.assertIn("ttreq=REAL_TTREQ", hdr)
        # chat/completion: 签名 Cookie 必须与发送 Cookie 逐字节一致
        captured = {}

        def fake_sign(url, body_bytes=b"", cookie=None):
            captured["sign_cookie"] = cookie
            return {"x-gorgon": "8404deadbeef"}

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            captured["headers"] = headers
            return FakeResponse(200, {"code": 0})

        dev.generate_sign = fake_sign
        dev.session.post = fake_post
        dev.call_api("POST", "/chat/completion", body={"x": 1}, stream=True)
        self.assertEqual(captured["sign_cookie"], captured["headers"]["Cookie"])
        self.assertNotIn(dirty, captured["headers"]["Cookie"])

    def test_get_strips_x_ss_stub_and_empty_post_uses_empty_md5(self):
        dev = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002", "device_token": "tok"})
        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {
            "x-gorgon": "8404abcd",
            "x-ss-stub": "SHOULD_BE_STRIPPED_ON_GET",
        }
        seen = {}
        dev.session.get = lambda url, headers=None, timeout=30, stream=False: (
            seen.setdefault("get_headers", headers),
            FakeResponse(200, {"code": 0}),
        )[1]
        dev.call_api("GET", "/alice/call/quota")
        self.assertNotIn("x-ss-stub", {k.lower() for k in seen["get_headers"]})

        dev.generate_sign = lambda url, body_bytes=b"", cookie=None: {"x-gorgon": "8404abcd"}
        dev.session.post = lambda url, data=None, headers=None, timeout=30, stream=False: (
            seen.setdefault("post_headers", headers),
            FakeResponse(200, {"code": 0}),
        )[1]
        dev.call_api("POST", "/service/2/app_alert_check/", body=None)
        self.assertEqual(seen["post_headers"]["x-ss-stub"], "D41D8CD98F00B204E9800998ECF8427E")

    def test_parse_sse_stream_handles_har_event_sequence(self):
        sse_lines = [
            "event: SSE_HEARTBEAT",
            "data: {}",
            "event: SSE_ACK",
            'data: {"query_list":[{"message_index":2}],"ack_client_meta":{"conversation_id":"38448569884954626","section_id":"38448569884954882"}}',
            "event: FULL_MSG_NOTIFY",
            'data: {"message":{"message_id":"64079914664965634"}}',
            "event: STREAM_MSG_NOTIFY",
            'data: {"content":{}}',
            "event: STREAM_CHUNK",
            'data: {"message_id":"64079914664969986","patch_op":[{"patch_value":{"content_block":[{"content":{"text_block":{"text":"你好，"}}}]}}]}',
            "event: CHUNK_DELTA",
            'data: {"text":"我是豆包！"}',
            "event: SSE_REPLY_END",
            'data: {"end_type":1,"msg_finish_attr":{"msgid":"64079914664969986","badge_count":5,"read_badge_count":4,"brief":"你好，我是豆包！"}}',
        ]
        res = parse_sse_stream(sse_lines)
        self.assertIsNone(res.error)
        self.assertTrue(res.finished)
        self.assertEqual(res.conversation_id, "38448569884954626")
        self.assertEqual(res.section_id, "38448569884954882")
        self.assertEqual(res.last_message_index, 2)
        self.assertEqual(res.badge_count, 5)
        self.assertEqual(res.text, "你好，我是豆包！")
        self.assertEqual(res.event_counts["CHUNK_DELTA"], 1)
        self.assertEqual(res.event_counts["SSE_REPLY_END"], 1)

    def test_parse_sse_stream_isolates_parallel_candidate_message_ids(self):
        sse_lines = [
            "event: STREAM_CHUNK",
            'data: {"message_id":"m1","patch_op":[{"patch_value":{"content_block":[{"content":{"text_block":{"text":"候选一："}}}]} }]}',
            "event: CHUNK_DELTA",
            'data: {"text":"内容A"}',
            "event: STREAM_CHUNK",
            'data: {"message_id":"m2","patch_op":[{"patch_value":{"content_block":[{"content":{"text_block":{"text":"候选二："}}}]} }]}',
            "event: CHUNK_DELTA",
            'data: {"text":"内容B"}',
            "event: SSE_REPLY_END",
            'data: {"end_type":1,"msg_finish_attr":{"msgid":"m1","badge_count":2}}',
        ]
        res = parse_sse_stream(sse_lines)
        self.assertEqual(res.text, "候选一：内容A")
        self.assertEqual(res.replies["m1"], "候选一：内容A")
        self.assertEqual(res.replies["m2"], "候选二：内容B")

    def test_doubao_chat_executes_full_har_aligned_sequence(self):
        dev = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002", "device_token": "tok"})
        calls = []

        def fake_call_api(method, url, **kwargs):
            calls.append((method, url, kwargs.get("body")))
            if url == "/alice/bot/get_bot_list_v2":
                return FakeResponse(200, {"code": 0, "data": {"bots": [{"bot_id": "7234781073513644036", "name": "豆包"}]}})
            if url == "/im/conversation/main":
                self.assertEqual(kwargs["body"]["cmd"], 1118)
                return FakeResponse(200, {"downlink_body": {"get_conv_main_downlink_body": {"conversation_info": {"conversation_id": "998877"}}}})
            if url == "/im/chain/single":
                self.assertEqual(kwargs["body"]["cmd"], 3100)
                return FakeResponse(200, {"downlink_body": {"pull_singe_chain_downlink_body": {"messages": [{"index_in_conv": 4}]}}})
            if url == "/chat/completion":
                self.assertTrue(kwargs.get("stream"))
                return FakeResponse(
                    200,
                    lines=[
                        "event: SSE_ACK",
                        'data: {"query_list":[{"message_index":5}],"ack_client_meta":{"conversation_id":"998877","section_id":"sec_1"}}',
                        "event: CHUNK_DELTA",
                        'data: {"text":"测试回复"}',
                        "event: SSE_REPLY_END",
                        'data: {"end_type":1,"msg_finish_attr":{"badge_count":6,"brief":"测试回复"}}',
                    ],
                )
            return FakeResponse(200, {"code": 0})

        dev.call_api = fake_call_api
        chat = DouBaoChat(dev)
        res = chat.chat("测试提问", close_after=True)

        self.assertEqual(res.text, "测试回复")
        self.assertEqual(chat.conversation_id, "998877")
        self.assertEqual(chat.last_message_index, 5)

        urls = [u for _, u, _ in calls]
        self.assertEqual(
            urls,
            [
                "/alice/bot/get_bot_list_v2",
                "/im/conversation/main",
                "/im/conversation/info",
                "/im/chain/single",
                "/alice/bot/action_bar_v3/list",
                "/im/conversation/in_out",  # enter (cmd=4210)
                "/chat/completion",
                "/alice/slot/action_bar_v3/thinkmode_memory_report",
                "/im/conversation/in_out",  # leave (cmd=4200)
                "/im/message/mark_conv_read",
                "/im/chain/recent_conv",
            ],
        )
        # Verify enter vs leave cmd codes
        self.assertEqual(calls[5][2]["cmd"], 4210)
        self.assertEqual(calls[8][2]["cmd"], 4200)
        self.assertEqual(calls[9][2]["cmd"], 2100)
        self.assertEqual(calls[10][2]["cmd"], 3200)

    def test_chain_single_carries_x_tt_device_dtrait_only_when_present(self):
        # HAR #886/#899：/im/chain/single 请求头带 x-tt-device-dtrait（值 = 设备 encrypted_dtrait，
        # 与 /service/2/dtrait/ 逐字节一致）；设备无 encrypted_dtrait 时不带该头（不伪造）。
        def run_history(dev, dtrait_attr=None):
            if dtrait_attr is not None:
                dev.encrypted_dtrait = dtrait_attr
            seen = {}

            def fake_call_api(method, url, **kwargs):
                seen.update(method=method, url=url, **kwargs)
                return FakeResponse(200, {"downlink_body": {"pull_singe_chain_downlink_body": {"messages": []}}})

            dev.call_api = fake_call_api
            chat = DouBaoChat(dev)
            chat.conversation_id = "998877"
            self.assertTrue(chat.get_conversation_history())
            self.assertEqual(seen["url"], "/im/chain/single")
            return seen.get("extra_headers") or {}

        # 1) 仅 device_info 有值：走 device_info 回退
        dev_info = DouBaoDevice(device_info={
            "device_id": "1001", "install_id": "2002", "encrypted_dtrait": "a0_INFO_DTRAIT",
        })
        self.assertEqual(run_history(dev_info).get("x-tt-device-dtrait"), "a0_INFO_DTRAIT")

        # 2) device 属性优先于 device_info
        dev_attr = DouBaoDevice(device_info={
            "device_id": "1001", "install_id": "2002", "encrypted_dtrait": "a0_INFO_DTRAIT",
        })
        self.assertEqual(
            run_history(dev_attr, dtrait_attr="a0_ATTR_DTRAIT").get("x-tt-device-dtrait"),
            "a0_ATTR_DTRAIT",
        )

        # 3) 属性/device_info 均为空：不传 x-tt-device-dtrait 头
        dev_empty = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        self.assertNotIn("x-tt-device-dtrait", run_history(dev_empty))
        dev_blank = DouBaoDevice(device_info={"device_id": "1001", "encrypted_dtrait": ""})
        self.assertNotIn("x-tt-device-dtrait", run_history(dev_blank))

    def test_full_flow_uses_v16_launch_endpoints(self):
        flow = DouBaoFullFlow()
        called_urls = []

        def fake_call_api(method, url, **kwargs):
            called_urls.append(url)
            if url == "/service/2/device_register/":
                return FakeResponse(200, {"device_id": 12345, "install_id": 67890, "device_token": "dtok"})
            if url == "/im/conversation/main":
                return FakeResponse(200, {"downlink_body": {"get_conv_main_downlink_body": {"conversation_info": {"conversation_id": "5566"}}}})
            if url == "/chat/completion":
                return FakeResponse(200, lines=["event: CHUNK_DELTA", 'data: {"text":"ok"}', "event: SSE_REPLY_END", 'data: {"end_type":1}'])
            return FakeResponse(200, {"code": 0})

        flow.device.call_api = fake_call_api
        with patch("doubao_full_flow.time.sleep", return_value=None):
            ok = flow.run_full_flow("你好")

        self.assertTrue(ok)
        self.assertIn("/service/2/device_register/", called_urls)
        self.assertIn("https://settings-api.doubao.com/service/settings/v3/", called_urls)
        self.assertIn("https://abtest-ch.snssdk.com/common", called_urls)
        self.assertIn("https://security.snssdk.com/api/byte/config/v5/", called_urls)
        self.assertIn("/alice/user/launch/core", called_urls)
        self.assertIn("/alice/basic/launch", called_urls)
        self.assertIn("/alice/im/launch", called_urls)
        self.assertIn("/alice/audio/launch", called_urls)
        self.assertIn("/creativity/new_user_landing", called_urls)
        self.assertIn("/chat/completion", called_urls)
        self.assertIn("/im/message/mark_conv_read", called_urls)

    def test_stats_collect_extra_params_align_with_har(self):
        # HAR #43/#46 的 59 个 Query = app_log 通用 49 个 + 以下 10 个
        self.assertEqual(
            STATS_COLLECT_EXTRA_PARAMS,
            {
                "ecom_sdk_version": "45500",
                "gamecp_sdk_version": "3730",
                "live_request_from_jsb": "1",
                "live_sdk_version": "12010001",
                "need_personal_recommend": "1",
                "webcast_app_id": "482431",
                "webcast_appid": "482431",
                "webcast_gps_access": "2",
                "webcast_language": "zh",
                "webcast_sdk_version": "3731",
            },
        )

    def test_app_log_reporting_calls_stats_collect_and_injects_gf_config(self):
        # 静态帧回退默认关闭，兼容包装测试显式开启以离线验证 stats_collect/GF 注入链路
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=True)
        flow.device.device_token = "dtok"
        calls = []

        def fake_call_api(method, url, **kwargs):
            calls.append((url, kwargs.get("params")))
            if "/service/2/log_settings/" in url:
                return FakeResponse(200, {"server_time": 1796792931}, content=b"x" * 16)
            if "/service/2/app_alert_check/" in url:
                return FakeResponse(200, {"message": "ok"}, content=b"ok")
            if "/service/2/app_log/" in url:
                return FakeResponse(200, {"message": "ok"}, content=b"x" * 16)
            if "/service/3/device_sdk/stats_collect/" in url:
                return FakeResponse(
                    200,
                    {"message": "ok", "data": "GFCFG0001"},
                    content=b"x" * 178,
                )
            return FakeResponse(200, {"code": 0})

        flow.device.call_api = fake_call_api

        # GF 注入改为直连 requests.post（不走 SOCKS 代理），patch doubao_full_flow.requests
        # 同时 mock 静态引导帧读取，保证干净仓库/CI（无本地 data/captured/）下也可离线复现
        with patch("doubao_full_flow.load_stats_collect_fetch_config_body", return_value="FAKE_FETCH_CFG_FRAME=="), \
             patch("doubao_full_flow.load_stats_collect_dtrait_body", return_value="FAKE_DTRAIT_FRAME=="), \
             patch("doubao_full_flow.requests.post", return_value=FakeResponse(200, {"config_len": 9, "engine_ready": True})) as mock_inject:
            ok = flow.step_app_log_reporting()

        self.assertTrue(ok)
        self.assertEqual(flow._stats_collect_gf_config, "GFCFG0001")

        urls = [u for u, _ in calls]
        self.assertIn("https://log.snssdk.com/service/3/device_sdk/stats_collect/", urls)
        stats_params = next(p for u, p in calls if "stats_collect" in u)
        self.assertEqual(stats_params, STATS_COLLECT_EXTRA_PARAMS)

        inject_url = mock_inject.call_args[0][0]
        self.assertEqual(inject_url, "http://127.0.0.1:9999/api/enhanced/gf-config")
        self.assertEqual(mock_inject.call_args[1]["params"], {"config": "GFCFG0001"})

    def test_app_log_reporting_skips_injection_when_stats_collect_fails(self):
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=True)
        flow.device.device_token = "dtok"

        def fake_call_api(method, url, **kwargs):
            if "stats_collect" in url:
                return FakeResponse(500, {"message": "err"}, content=b"")
            return FakeResponse(200, {"message": "ok"}, content=b"x" * 16)

        flow.device.call_api = fake_call_api
        flow.device.session.post = MagicMock()

        with patch(
            "doubao_full_flow.requests.post",
            return_value=FakeResponse(200, {"config_len": 9, "engine_ready": True}),
        ):
            ok = flow.step_app_log_reporting()

        self.assertFalse(ok)
        self.assertIsNone(flow._stats_collect_gf_config)
        flow.device.session.post.assert_not_called()


    def test_tc_encrypt_uses_v16_endpoint_with_gzip(self):
        import doubao_device_manager as manager

        device = DouBaoDevice()
        with patch.object(manager.requests, "post", return_value=FakeResponse(200, text="74630510")) as post:
            out = device.tc_encrypt('{"a":1}')

        url = post.call_args[0][0]
        self.assertTrue(url.endswith("/api/tt-encrypt/tc-encrypt"))
        self.assertEqual(post.call_args[1]["params"], {"gzip": "true"})
        self.assertEqual(post.call_args[1]["data"], b'{"a":1}')
        self.assertEqual(out, base64.b64decode("74630510"))

    def test_stats_collect_uses_dtrait_frame_body_when_available(self):
        import doubao_full_flow as full_flow

        frame = "rAAUAI6XW7EUvRk6"
        bodies = []

        # 显式开启静态帧回退（默认关闭），验证 dtrait 静态帧作为 stats_collect body 发送
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=True)
        flow.device.device_token = "dtok"

        def fake_call_api(method, url, **kwargs):
            if "stats_collect" in url:
                bodies.append(kwargs.get("body"))
                return FakeResponse(200, {"message": "ok", "data": "GFCFG0001"}, content=b"x" * 178)
            return FakeResponse(200, {"message": "ok"}, content=b"x" * 16)

        flow.device.call_api = fake_call_api
        with patch.object(full_flow, "load_stats_collect_fetch_config_body", return_value=None), \
             patch.object(full_flow, "load_stats_collect_dtrait_body", return_value=frame), \
             patch("doubao_full_flow.requests.post", return_value=FakeResponse(200, {"config_len": 9, "engine_ready": True})):
            ok = flow.step_app_log_reporting()

        self.assertTrue(ok)
        self.assertEqual(bodies, [frame])


    def test_bd_ticket_guard_headers_conditional_cert_fields(self):
        import urllib.parse

        # 无 TEE/App Attest 材料时整组头不发，不拼空签名 req_sign_ree:"" 的 client-data
        dev = DouBaoDevice(device_info={"device_id": "1001"})
        hdrs = dev.build_bd_ticket_guard_headers()
        self.assertEqual(hdrs, {})

        # 设备文件提供同名字段后才带对应头并填入 req_sign_ree
        dev2 = DouBaoDevice(device_info={
            "device_id": "1001",
            "bd_ree_public_key": "REEKEY",
            "bd_ticket_client_cert": "CERT",
            "bd_ticket_server_cert_sn": "SN123",
            "bd_ticket_req_sign_ree": "SIGN",
        })
        hdrs2 = dev2.build_bd_ticket_guard_headers()
        self.assertEqual(hdrs2["bd-ticket-guard-ree-public-key"], "REEKEY")
        self.assertEqual(hdrs2["bd-ticket-guard-client-cert"], "CERT")
        self.assertEqual(hdrs2["bd-ticket-guard-server-cert-sn"], "SN123")
        self.assertEqual(json.loads(base64.b64decode(hdrs2["bd-ticket-guard-client-data"]))["req_sign_ree"], "SIGN")

    def test_bd_ticket_guard_headers_from_sign_service_mock(self):
        # 签名服回 200 available 材料时（mock，直连 requests.post 不走代理 session）带全头
        dev = DouBaoDevice(device_info={"device_id": "1001"}, bd_ticket_guard_from_sign_service=True)
        fake = FakeResponse(200, {"available": True, "material": {
            "client_cert": "SCERT", "server_cert_sn": "SSN",
            "req_sign_ree": "SSIGN", "ree_public_key": "SREE"}})
        with patch("doubao_device_manager.requests.post", return_value=fake) as mock_post:
            hdrs = dev.build_bd_ticket_guard_headers()
        self.assertTrue(mock_post.call_args.args[0].endswith("/api/bd-ticket-guard/material"))
        self.assertEqual(hdrs["bd-ticket-guard-client-cert"], "SCERT")
        self.assertEqual(hdrs["bd-ticket-guard-server-cert-sn"], "SSN")
        self.assertEqual(hdrs["bd-ticket-guard-ree-public-key"], "SREE")
        self.assertEqual(json.loads(base64.b64decode(hdrs["bd-ticket-guard-client-data"]))["req_sign_ree"], "SSIGN")

        # 签名服 501 缺口（当前真实契约）时整组头不发、不伪造空签名、不抛异常
        dev2 = DouBaoDevice(device_info={"device_id": "1001"}, bd_ticket_guard_from_sign_service=True)
        fake501 = FakeResponse(501, {"available": False, "missing": ["no DCAppAttestService"]})
        with patch("doubao_device_manager.requests.post", return_value=fake501):
            hdrs2 = dev2.build_bd_ticket_guard_headers()
        self.assertEqual(hdrs2, {})

        # 默认不调签名服；设备文件有材料时也不调（设备字段优先）
        dev3 = DouBaoDevice(device_info={"device_id": "1001", "bd_ticket_client_cert": "CERT"})
        with patch("doubao_device_manager.requests.post") as mock_post3:
            dev3.build_bd_ticket_guard_headers()
            mock_post3.assert_not_called()
        dev4 = DouBaoDevice(
            device_info={"device_id": "1001", "bd_ticket_client_cert": "CERT"},
            bd_ticket_guard_from_sign_service=True)
        with patch("doubao_device_manager.requests.post") as mock_post4:
            dev4.build_bd_ticket_guard_headers()
            mock_post4.assert_not_called()

    def test_report_dtrait_sinr_form_and_fetch_fallback(self):
        import urllib.parse
        import doubao_chat_complete as chat_mod

        chat = DouBaoChat(DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"}))
        captured = {}

        def fake_call_api(method, url, **kwargs):
            captured.update(method=method, url=url, **kwargs)
            return FakeResponse(200, {"data": {"error_code": 0}, "message": "success"})

        chat.device.call_api = fake_call_api
        # 含特殊字符的载荷必须 URL 编码，且带齐 scene/signal、x-tt-request-tag 与 bd 头已有项
        self.assertTrue(chat.report_dtrait_sinr("abc+/=="))
        self.assertEqual(captured["url"], "/passport/dtrait/sinr/")
        self.assertEqual(captured["content_type"], "application/x-www-form-urlencoded")
        form = urllib.parse.parse_qs(captured["body"])
        self.assertEqual(form["badger_payload_data"], ["abc+/=="])
        self.assertEqual(form["badger_scene"], ["23"])
        self.assertTrue(form["badger_signal"][0].isdigit())
        self.assertNotIn("abc+/==", captured["body"])  # 原文不得裸出现（已编码）
        self.assertEqual(captured["extra_headers"]["x-tt-request-tag"], "t=0;n=0;s=1")
        # 软件态 bd-ticket-guard v3 双密钥：REE 私钥做 ECDH-HMAC req_sign_ree，
        # 客户端证书密钥做 client-cert/static-sign；对齐 HAR #126 携带完整项
        hdrs = captured["extra_headers"]
        self.assertEqual(hdrs["bd-ticket-guard-version"], "3")
        self.assertEqual(hdrs["bd-ticket-guard-iteration-version"], "3")
        self.assertIn("bd-ticket-guard-ree-public-key", hdrs)
        self.assertIn("bd-ticket-guard-client-cert", hdrs)
        self.assertNotIn("bd-ticket-guard-server-cert-sn", hdrs)
        # client-cert 为 base64("pub." + 65B 客户端公钥)，且与 REE 公钥分离（双密钥拆分）
        cert_raw = base64.b64decode(hdrs["bd-ticket-guard-client-cert"]).decode("ascii")
        self.assertTrue(cert_raw.startswith("pub."))
        self.assertEqual(len(base64.b64decode(cert_raw[4:])), 65)
        self.assertNotEqual(cert_raw[4:], hdrs["bd-ticket-guard-ree-public-key"])
        cd = json.loads(base64.b64decode(hdrs["bd-ticket-guard-client-data"]))
        self.assertEqual(cd["req_content"], "ticket,path,timestamp")
        # req_sign_ree = HMAC-SHA256(ECDH(REE priv, server_cert pub) → HKDF, ticket/path/timestamp)
        import hashlib
        import hmac as _hmac
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        ree_priv = serialization.load_pem_private_key(
            chat.device.device_info["bd_ree_private_key_pem"].encode("utf-8"), password=None
        )
        server_pub = x509.load_pem_x509_certificate(
            chat.device._tg_v3_server_cert_pem().encode("utf-8")
        ).public_key()
        shared = ree_priv.exchange(ec.ECDH(), server_pub)
        prk = _hmac.new(b"", shared, hashlib.sha256).digest()
        ecdh_key = _hmac.new(prk, b"\x01", hashlib.sha256).digest()
        expected_sig = _hmac.new(
            ecdh_key,
            f"ticket=&path=/passport/dtrait/sinr/&timestamp={cd['timestamp']}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        self.assertEqual(base64.b64decode(cd["req_sign_ree"]), expected_sig)

        # 无显式/设备载荷时走签名服 dtrait/generate 生成路径（mock 离线）
        chat2 = DouBaoChat(DouBaoDevice(device_info={"device_id": "1001", "dtrait_pk1": "PK1", "dtrait_pk2": "PK2"}))
        chat2.device.call_api = lambda method, url, **kw: FakeResponse(200, {"data": {"error_code": 0}, "message": "success"})
        with patch.object(chat_mod.requests, "post", return_value=FakeResponse(200, {"badger_payload_data": "GEN=="})) as post:
            self.assertTrue(chat2.report_dtrait_sinr())
        self.assertTrue(post.call_args[0][0].endswith("/api/enhanced/dtrait/generate"))
        self.assertEqual(chat2.device.badger_payload_data, "GEN==")

        # sinr 必须显式带 x-ss-dp（log_service 公共分支已不带）
        self.assertEqual(captured["extra_headers"].get("x-ss-dp"), "482431")
        self.assertEqual(chat2.device.build_common_headers(log_service=True).get("x-ss-dp"), None)
        self.assertEqual(chat2.device.build_common_headers().get("x-ss-dp"), "482431")
        self.assertEqual(
            chat2.device.build_common_headers(device_register=True).get("x-ss-dp"), None
        )

        # 签名服不可达/无 pk 时显式跳过：返回 False 且不发 sinr 请求
        chat3 = DouBaoChat(DouBaoDevice(device_info={"device_id": "1001"}))
        chat3.device.call_api = MagicMock(side_effect=AssertionError("不应发请求"))
        with patch.object(chat_mod.requests, "post", side_effect=RuntimeError("down")):
            self.assertFalse(chat3.report_dtrait_sinr())

    def test_fresh_devices_have_unique_timing_tails_and_same_device_id_is_deterministic(self):
        a = DouBaoDevice()
        b = DouBaoDevice()
        # 全新设备无 device_id 时也必须按各自 vendor_id 派生唯一尾数，不得碰撞
        self.assertNotEqual(a.device_info["vendor_id"], b.device_info["vendor_id"])
        self.assertNotEqual(a.carrier_nsec, b.carrier_nsec)
        self.assertNotEqual(a.overlay_nsec, b.overlay_nsec)
        self.assertNotEqual(a.boot_usec, b.boot_usec)
        # 直接调 ensure_device_timing 且无任何标识时用随机种子（不是固定 "pending"）
        import doubao_device_manager as dm
        raw1, raw2 = {}, {}
        dm.ensure_device_timing(raw1)
        dm.ensure_device_timing(raw2)
        self.assertNotEqual(raw1["_timing_seed"], raw2["_timing_seed"])
        self.assertFalse(str(raw1["_timing_seed"]).startswith("pending"))
        self.assertNotEqual(raw1["carrier_nsec"], raw2["carrier_nsec"])
        # 重复调用保持幂等（随机种子已持久化到 _timing_seed）
        before = dict(raw1)
        dm.ensure_device_timing(raw1)
        self.assertEqual(raw1["carrier_nsec"], before["carrier_nsec"])
        self.assertEqual(raw1["overlay_nsec"], before["overlay_nsec"])
        self.assertEqual(raw1["boot_usec"], before["boot_usec"])
        # 同 device_id 的两份设备文件必须确定性复现同一组尾数（设备级持久一致）
        d1 = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        d2 = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        self.assertEqual(d1.carrier_nsec, d2.carrier_nsec)
        self.assertEqual(d1.overlay_nsec, d2.overlay_nsec)
        self.assertEqual(d1.boot_usec, d2.boot_usec)
        self.assertEqual(d1.sys_install_sec, int(float(d1.mb_time) // 1) - 25)

    def test_legacy_single_key_device_reuses_ree_key_for_client_cert(self):
        # 旧单密钥设备：只有 REE 私钥/公钥，且 bd_ticket_client_cert 内嵌的就是 REE 公钥
        d = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        ree_priv, ree_pub = d._load_or_create_p256_key(
            "bd_ree_private_key_pem", "bd_ree_public_key"
        )
        legacy_cert = base64.b64encode(
            ("pub." + ree_pub).encode("ascii")
        ).decode("ascii")
        legacy_info = {
            "device_id": "1001",
            "install_id": "2002",
            "bd_ree_private_key_pem": d.device_info["bd_ree_private_key_pem"],
            "bd_ree_public_key": ree_pub,
            "bd_ticket_client_cert": legacy_cert,
        }
        legacy = DouBaoDevice(device_info=legacy_info)
        client_priv, client_pub, client_cert = legacy._ensure_local_client_cert_keys()
        # 复用旧 REE 私钥，不换密钥；cert 原样保留
        self.assertEqual(client_pub, ree_pub)
        self.assertEqual(client_cert, legacy_cert)
        self.assertEqual(
            legacy.device_info["bd_ticket_client_private_key_pem"],
            legacy.device_info["bd_ree_private_key_pem"],
        )
        # 全新设备（无旧 cert）仍走双密钥拆分：client 公钥 != REE 公钥
        fresh = DouBaoDevice(device_info={"device_id": "1002", "install_id": "2003"})
        _, fresh_client_pub, fresh_cert = fresh._ensure_local_client_cert_keys()
        _, fresh_ree_pub = fresh._load_or_create_p256_key(
            "bd_ree_private_key_pem", "bd_ree_public_key"
        )
        self.assertNotEqual(fresh_client_pub, fresh_ree_pub)
        self.assertEqual(
            base64.b64decode(fresh_cert).decode("ascii"), "pub." + fresh_client_pub
        )

    def test_mismatched_legacy_client_cert_is_refreshed_when_new_key_generated(self):
        # 旧文件有非空 bd_ticket_client_cert（由某把未落盘私钥生成），缺客户端私钥，
        # 且 cert 公钥 != bd_ree_public_key -> 新生成客户端私钥后必须同步刷新 cert。
        d = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        _, ree_pub = d._load_or_create_p256_key("bd_ree_private_key_pem", "bd_ree_public_key")
        d2 = DouBaoDevice(device_info={"device_id": "1002", "install_id": "2003"})
        _, other_pub = d2._load_or_create_p256_key("bd_ree_private_key_pem", "bd_ree_public_key")
        self.assertNotEqual(ree_pub, other_pub)
        stale_cert = base64.b64encode(("pub." + other_pub).encode("ascii")).decode("ascii")
        dev_info = {
            "device_id": "1001",
            "install_id": "2002",
            "bd_ree_private_key_pem": d.device_info["bd_ree_private_key_pem"],
            "bd_ree_public_key": ree_pub,
            "bd_ticket_client_cert": stale_cert,
        }
        legacy = DouBaoDevice(device_info=dev_info)
        _, client_pub, client_cert = legacy._ensure_local_client_cert_keys()
        # 生成了新的客户端密钥（与 REE 分离），并且 cert 已刷新为匹配该新公钥
        self.assertNotEqual(client_pub, ree_pub)
        self.assertNotEqual(client_pub, other_pub)
        self.assertNotEqual(client_cert, stale_cert)
        self.assertEqual(
            base64.b64decode(client_cert).decode("ascii"), "pub." + client_pub
        )
        self.assertEqual(
            legacy.device_info["bd_ticket_client_cert"], client_cert
        )

    def test_align_badger_fts_enabled_by_default_and_can_be_disabled(self):
        import badger_codec as bc
        import doubao_chat_complete as chat_mod

        dev = DouBaoDevice(device_info={"device_id": "1001", "install_id": "2002"})
        hw = dev.device_type or "iPhone13,2"
        raw = {"fts": {"1003": {"0": "0"}, "1012": 1, "1014": "-1"}, "foo": "bar"}
        payload = bc.encrypt_b64(
            json.dumps(raw, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
            device_id="1001", hw_machine=hw, sid=23,
        )

        # 默认开启：原生引擎未修完 1003/1012/1014 前，类属性/实例默认均为 True 并执行对齐
        self.assertTrue(DouBaoChat.align_badger_fts)
        chat = DouBaoChat(dev)
        self.assertTrue(chat.align_badger_fts)
        fixed = chat._align_badger_fts(payload)
        self.assertNotEqual(fixed, payload)
        plain, ok, _, _ = bc.decrypt_b64(fixed, device_id="1001", hw_machine=hw, sid=23)
        self.assertTrue(ok)
        obj = json.loads(plain.decode("utf-8"))
        self.assertEqual(obj["fts"]["1003"], {"0": "-1"})
        self.assertEqual(obj["fts"]["1012"], 109)
        self.assertEqual(obj["fts"]["1014"], "0")
        self.assertEqual(obj["foo"], "bar")

        # 显式关闭：原样返回（不解码、不重加密）
        chat_off = DouBaoChat(dev, align_badger_fts=False)
        self.assertFalse(chat_off.align_badger_fts)
        self.assertEqual(chat_off._align_badger_fts(payload), payload)

        # 签名服取回路径（_fetch_badger_payload_from_sign_service）：默认改写，显式关闭才不改写
        chat_fetch_on = DouBaoChat(dev)
        chat_fetch_on.device.dtrait_pk1, chat_fetch_on.device.dtrait_pk2 = "PK1", "PK2"
        chat_fetch_on.device.badger_sec_ts = "s_ts"
        with patch.object(
            chat_mod.requests, "post",
            return_value=FakeResponse(200, {"badger_payload_data": payload, "signal": 123}),
        ):
            got_on = chat_fetch_on._fetch_badger_payload_from_sign_service()
        self.assertNotEqual(got_on, payload)
        plain_on, ok_on, _, _ = bc.decrypt_b64(got_on, device_id="1001", hw_machine=hw, sid=23)
        self.assertTrue(ok_on)
        self.assertEqual(json.loads(plain_on.decode("utf-8"))["fts"]["1012"], 109)
        self.assertEqual(chat_fetch_on.device.badger_payload_data, got_on)

        chat_fetch_off = DouBaoChat(dev, align_badger_fts=False)
        chat_fetch_off.device.dtrait_pk1, chat_fetch_off.device.dtrait_pk2 = "PK1", "PK2"
        chat_fetch_off.device.badger_sec_ts = "s_ts"
        with patch.object(
            chat_mod.requests, "post",
            return_value=FakeResponse(200, {"badger_payload_data": payload, "signal": 123}),
        ):
            got_off = chat_fetch_off._fetch_badger_payload_from_sign_service()
        self.assertEqual(got_off, payload)
        self.assertEqual(chat_fetch_off.device.badger_payload_data, payload)

    def test_bd_ticket_guard_local_ree_v2_matches_real_har_signature_spec(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes

        # 1. 真机抓包 log.doubao.com_2026_12_13_21_48_42.har #126 (/passport/dtrait/sinr/) 验签锚点
        har_pub = base64.b64decode(
            "BKU6daXPJxhABwG33EeDbFt2j5KvJ24UpOK2u+Psgt32CbFCe7ohAUGxgBsWZxgnzVZ4emN1wFen/203YJBLtS4="
        )
        har_sig = base64.b64decode(
            "MEYCIQCXIVLO7pF/PgpK0Gq28W7BXwbwn3kCA/lKaGiH8PQI1gIhAIs9QafEE+IIdc8QpxTCdnYDI8URpjQNiAe/sERj2K2Y"
        )
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), har_pub).verify(
            har_sig,
            b"ticket=&path=/passport/dtrait/sinr/&timestamp=1797169688",
            ec.ECDSA(hashes.SHA256()),
        )

        # 2. 本地软件态 REE v2 生成：4 项 (device_register) 与 6 项 (sinr)，同设备复用密钥对
        dev = DouBaoDevice(device_info={"device_id": "1001"})
        h_reg = dev.build_bd_ticket_guard_headers(
            path="/service/2/device_register/", include_cert=False, use_local_ree_v2=True
        )
        self.assertEqual(set(h_reg.keys()), {
            "bd-ticket-guard-version",
            "bd-ticket-guard-iteration-version",
            "bd-ticket-guard-ree-public-key",
            "bd-ticket-guard-client-data",
        })
        self.assertEqual(h_reg["bd-ticket-guard-version"], "3")
        self.assertEqual(h_reg["bd-ticket-guard-iteration-version"], "2")

        h_sinr = dev.build_bd_ticket_guard_headers(
            path="/passport/dtrait/sinr/", include_cert=True, use_local_ree_v2=True
        )
        self.assertEqual(h_sinr["bd-ticket-guard-ree-public-key"], h_reg["bd-ticket-guard-ree-public-key"])
        cert_raw = base64.b64decode(h_sinr["bd-ticket-guard-client-cert"]).decode("ascii")
        self.assertTrue(cert_raw.startswith("pub."))
        self.assertEqual(len(base64.b64decode(cert_raw[4:])), 65)
        self.assertEqual(h_sinr["bd-ticket-guard-server-cert-sn"], "")

        cd = json.loads(base64.b64decode(h_sinr["bd-ticket-guard-client-data"]))
        pub = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), base64.b64decode(h_sinr["bd-ticket-guard-ree-public-key"])
        )
        pub.verify(
            base64.b64decode(cd["req_sign_ree"]),
            f"ticket=&path=/passport/dtrait/sinr/&timestamp={cd['timestamp']}".encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )

    def test_device_register_backfills_klink_egdi_dtrait_and_reuses_vendor_cdid(self):
        flow = DouBaoFullFlow()
        # 全新设备注册前 device_id / install_id 必须为空，绝不预造假 ID
        self.assertEqual(flow.device.device_id, "")
        self.assertEqual(flow.device.install_id, "")
        captured = {}

        def fake_call_api(method, url, **kwargs):
            # step1_device_register 在注册后还会调用 get_client_cert / get_sec_ts /
            # account/info/v2，这里只记录 device_register 本身，避免被后续空 body 覆盖。
            if url == "/service/2/device_register/":
                captured["url"] = url
                captured["body"] = kwargs.get("body")
            return FakeResponse(
                200,
                {
                    "device_id": 99887766,
                    "install_id": 99887799,
                    "device_token": "NEW_TOK",
                    "klink_egdi": "NEW_EGDI",
                    "dtrait_pk1": "PK1_VAL",
                    "dtrait_pk2": "PK2_VAL",
                    "new_user": 1,
                    "bind_dtrait": True,
                },
            )

        flow.device.call_api = fake_call_api
        self.assertTrue(flow.step1_device_register())

        reg_header = captured["body"]["header"]
        self.assertEqual(reg_header["vendor_id"], flow.app_log_vendor_id())
        self.assertEqual(reg_header["cdid"], flow.app_log_cdid())
        # Grace onTheFlyParameter (0x100389764-0x100389878): 新设备省略 device_id/install_id/klink_egdi/old_did，必传 device_token=""
        for omitted in ("device_id", "install_id", "klink_egdi", "old_did"):
            self.assertNotIn(omitted, reg_header)
        self.assertEqual(reg_header["device_token"], "")
        # HAR #146: device_register 布尔字段必须为 False，open_method 为 app_icon
        self.assertIs(reg_header["is_upgrade_user"], False)
        self.assertIs(reg_header["custom"]["is_minor_mode"], False)
        self.assertIs(reg_header["custom"]["is_screen_reader_enabled"], False)
        self.assertEqual(reg_header["custom"]["open_method"], "app_icon")
        # mb_time 为设备级固定历史时间戳（至少早于当前 1 天），与后续日志一致
        self.assertEqual(reg_header["mb_time"], flow.app_log_mb_time())
        self.assertLess(float(reg_header["mb_time"]), 1e12)

        self.assertEqual(flow.device.klink_egdi, "NEW_EGDI")
        self.assertEqual(flow.device.dtrait_pk1, "PK1_VAL")
        self.assertEqual(flow.device.dtrait_pk2, "PK2_VAL")
        self.assertEqual(flow.device.device_info["new_user"], 1)

    def test_new_device_app_log_and_alert_check_follow_apk_ipa_semantics(self):
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "99887766"
        flow.device.install_id = "99887799"
        flow.device.device_token = "dtok"
        flow.device.klink_egdi = "EGDI_1"
        captured = {}

        def fake_call_api(method, url, **kwargs):
            if "/service/2/log_settings/" in url:
                captured["log_settings"] = kwargs
                return FakeResponse(200, {"server_time": 1796792931}, content=b"x" * 16)
            if "/service/2/app_alert_check/" in url:
                captured["app_alert_check"] = kwargs
                return FakeResponse(200, {"message": "success", "data": {"is_activated": 1}})
            if "/service/2/app_log/" in url:
                captured["app_log"] = kwargs
                return FakeResponse(
                    200,
                    {"magic_tag": "ss_app_log", "message": "success", "uid": 1290197549727584, "server_time": 1796792931},
                )
            if "/service/3/device_sdk/stats_collect/" in url:
                captured["stats_collect"] = kwargs
                return FakeResponse(200, {"message": "ok"})
            return FakeResponse(200, {"code": 0})

        import doubao_full_flow as full_flow

        flow.device.call_api = fake_call_api
        # 无 fetch_config 帧且 allow_static_stats_collect_frame=False 时不发送老设备静态 stats_collect 帧
        with patch.object(full_flow, "load_stats_collect_fetch_config_body", return_value=None), \
             patch("doubao_full_flow.requests.post", return_value=FakeResponse(500, {})):
            ok = flow.step_app_log_reporting()
        self.assertFalse(ok)
        self.assertNotIn("stats_collect", captured)

        # 1. app_alert_check：新设备首次必须传 is_activated=0，收到 data.is_activated=1 后本地翻转为 1
        alert_params = captured["app_alert_check"]["params"]
        self.assertEqual(alert_params["is_activated"], "0")
        self.assertEqual(captured["app_alert_check"]["extra_headers"]["x-tt-request-tag"], "t=0;n=1;s=-1")
        self.assertEqual(flow.device.device_info["is_activated"], 1)

        # 2. log_settings & app_log：进程内复用 UUID[:32]/UUID[:16] 的 key/iv、固定 mb_time、open_method="app_icon"
        settings_body = captured["log_settings"]["body"]
        log_body = captured["app_log"]["body"]
        self.assertEqual(settings_body["key"], log_body["key"])
        self.assertEqual(settings_body["iv"], log_body["iv"])
        self.assertEqual(len(settings_body["key"]), 32)
        self.assertEqual(len(settings_body["iv"]), 16)
        self.assertEqual(settings_body["key"].count("-"), 4)
        self.assertEqual(settings_body["iv"].count("-"), 2)

        settings_hdr = settings_body["header"]
        log_hdr = log_body["header"]
        self.assertNotIn("old_did", settings_hdr)
        self.assertNotIn("old_did", log_hdr)
        self.assertEqual(settings_hdr["mb_time"], log_hdr["mb_time"])
        self.assertEqual(settings_hdr["custom"]["open_method"], "app_icon")
        self.assertEqual(log_hdr["klink_egdi"], "EGDI_1")
        self.assertEqual(log_hdr["custom"]["open_method"], "app_icon")
        self.assertEqual(captured["app_log"]["extra_headers"]["x-tt-request-tag"], "s=-1")

        # 3. iOS BDTrackerConfigHolder globalIncreaseIdentifier (0x1001e30f4) 三段编码：1 -> 1_000_002
        launch = log_body["launch"][0]
        event = log_body["event_v3"][0]
        self.assertEqual(launch["tea_event_index"], 1)
        self.assertEqual(event["tea_event_index"], 1_000_002)
        self.assertEqual(event["params"]["tea_event_index"], 1_000_002)
        self.assertEqual(event["params"]["is_tourist_mode"], 1)
        self.assertEqual(event["params"]["open_method"], "app_icon")
        self.assertEqual(event["params"]["status"], "start")
        self.assertEqual(event["params"]["step"], "launch")
        self.assertEqual(event["params"]["is_cold_launch"], 1)
        self.assertEqual(event["params"]["agree_privacy"], 1)
        self.assertTrue(event["params"]["trace_id"])
        self.assertEqual(event["ab_sdk_version"], "")
        self.assertEqual(event["event"], "launch_trace")
        # 4. app_log 响应返回的游客 uid 回填到设备态
        self.assertEqual(flow.device.device_info["tracker_guest_uid"], 1290197549727584)

    def test_query_and_cookie_isolation_for_register_log_and_snssdk_endpoints(self):
        import urllib.parse

        dev = DouBaoDevice(
            device_info={
                "device_id": "3541997363421228",
                "install_id": "3902583381432480",
                "device_token": "tok_never_in_cookie",
                "odin_tt_v2": "V2_VAL",
                "ttreq": "TTREQ_VAL",
            }
        )
        seen = []

        def fake_sign(url, body_bytes=b"", cookie=None):
            seen.append({"stage": "sign", "url": url, "cookie": cookie})
            return {"x-gorgon": "8404deadbeef"}

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            seen.append({"stage": "post", "url": url, "headers": headers})
            return FakeResponse(200, {"message": "ok"})

        dev.generate_sign = fake_sign
        dev.session.post = fake_post

        # 1. device_register：无 iid/flow_im_arch/is_retry（50 唯一键），无 Cookie/x-ss-cookie
        dev.call_api("POST", "/service/2/device_register/", params={"tt_data": "a", "is_activated": "0"}, body=b"abc", device_register=True)
        reg_post = seen[-1]
        reg_q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(reg_post["url"]).query, keep_blank_values=True))
        self.assertEqual(len(reg_q), 50)
        for forbidden in ("iid", "flow_im_arch", "is_retry"):
            self.assertNotIn(forbidden, reg_q)
        self.assertNotIn("Cookie", reg_post["headers"])
        self.assertNotIn("x-ss-cookie", reg_post["headers"])

        # 2. log_settings：49 键（无 flow_im_arch/is_retry），Cookie 无 device_token，初期带 x-ss-cookie
        dev.call_api("POST", "https://log.doubao.com/service/2/log_settings/", body=b"abc", log_service=True)
        ls_sign, ls_post = seen[-2], seen[-1]
        ls_q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(ls_post["url"]).query, keep_blank_values=True))
        self.assertEqual(len(ls_q), 49)
        self.assertNotIn("flow_im_arch", ls_q)
        self.assertNotIn("is_retry", ls_q)
        self.assertEqual(ls_sign["cookie"], ls_post["headers"]["Cookie"])
        self.assertNotIn("device_token", ls_post["headers"]["Cookie"])
        self.assertIn("install_id=3902583381432480", ls_post["headers"]["x-ss-cookie"])
        self.assertIn("odin_tt_v2=V2_VAL", ls_post["headers"]["x-ss-cookie"])
        self.assertIn("ttreq=TTREQ_VAL", ls_post["headers"]["x-ss-cookie"])

        # 3. stats_collect (log.snssdk.com)：59 键，不泄漏 .doubao.com Cookie
        dev.call_api(
            "POST",
            "https://log.snssdk.com/service/3/device_sdk/stats_collect/",
            params=STATS_COLLECT_EXTRA_PARAMS,
            body=b"abc",
            log_service=True,
        )
        sc_sign, sc_post = seen[-2], seen[-1]
        sc_q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(sc_post["url"]).query, keep_blank_values=True))
        self.assertEqual(len(sc_q), 59)
        self.assertNotIn("flow_im_arch", sc_q)
        self.assertNotIn("is_retry", sc_q)
        self.assertIsNone(sc_sign["cookie"])
        self.assertNotIn("Cookie", sc_post["headers"])
        self.assertNotIn("x-ss-cookie", sc_post["headers"])

    def test_cookie_order_and_two_batch_app_log_before_stats_collect_in_full_flow(self):
        # 1. Cookie 键序对齐 HAR：odin_tt_v2 -> install_id -> ttreq -> odin_tt
        dev = DouBaoDevice(
            device_info={
                "device_id": "1001",
                "install_id": "2002",
                "odin_tt": "ODIN1",
                "odin_tt_v2": "V2",
                "ttreq": "TT1",
            }
        )
        self.assertEqual(
            dev.build_cookie_header(),
            "odin_tt_v2=V2; install_id=2002; ttreq=TT1; odin_tt=ODIN1",
        )

        # 2. 全流程：即使注册已带回 odin_tt，batch#1 仍发 s=-1；batch#2 在 alice/launch 后发 s=1 并回传游客 uid；
        #    16.3.0 时序：stats_collect #1(fetch_config) 早于 device_register，stats_collect #2 在 batch#2 之后
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=True)
        call_seq = []
        app_log_calls = []

        def fake_call_api(method, url, **kwargs):
            call_seq.append(url)
            if url == "/service/2/device_register/":
                # 模拟实时日志中 device_register 已同步返回 odin_tt
                flow.device.odin_tt = "REG_ODIN"
                return FakeResponse(200, {"device_id": 12345, "install_id": 67890, "device_token": "dtok"})
            if "/service/2/app_log/" in url:
                app_log_calls.append(kwargs)
                return FakeResponse(
                    200,
                    {"magic_tag": "ss_app_log", "message": "success", "uid": 4403988087183516, "server_time": 1797100200},
                )
            if "/service/3/device_sdk/stats_collect/" in url:
                return FakeResponse(200, {"message": "ok", "data": "GFCFG_LIVE"})
            if url == "/im/conversation/main":
                return FakeResponse(200, {"downlink_body": {"get_conv_main_downlink_body": {"conversation_info": {"conversation_id": "5566"}}}})
            if url == "/chat/completion":
                return FakeResponse(200, lines=["event: CHUNK_DELTA", 'data: {"text":"ok"}', "event: SSE_REPLY_END", 'data: {"end_type":1}'])
            return FakeResponse(200, {"code": 0})

        flow.device.call_api = fake_call_api
        with patch("doubao_full_flow.load_stats_collect_fetch_config_body", return_value="FAKE_FETCH_CFG_FRAME=="), \
             patch("doubao_full_flow.load_stats_collect_dtrait_body", return_value="FAKE_DTRAIT_FRAME=="), \
             patch("doubao_full_flow.time.sleep", return_value=None), patch(
            "doubao_full_flow.requests.post",
            return_value=FakeResponse(200, {"config_len": 10, "engine_ready": True}),
        ):
            ok = flow.run_full_flow("你好")

        self.assertTrue(ok)
        self.assertEqual(len(app_log_calls), 2)

        b1, b2 = app_log_calls[0], app_log_calls[1]
        self.assertEqual(b1["extra_headers"]["x-tt-request-tag"], "s=-1")
        self.assertEqual(b2["extra_headers"]["x-tt-request-tag"], "s=1")
        # batch#1 含 launch 且 uid=0；batch#2 无 launch、复用 session_id/key/iv、回填游客 uid、tea_event_index 连续递增
        self.assertEqual(len(b1["body"]["launch"]), 1)
        self.assertEqual(b1["body"]["event_v3"][0]["uid"], 0)
        self.assertNotIn("launch", b2["body"])
        self.assertEqual(b1["body"]["key"], b2["body"]["key"])
        self.assertEqual(b1["body"]["iv"], b2["body"]["iv"])
        self.assertEqual(b1["body"]["event_v3"][0]["session_id"], b2["body"]["event_v3"][0]["session_id"])
        self.assertEqual([e["event"] for e in b2["body"]["event_v3"]], ["open_grace", "launch_trace"])
        self.assertEqual(b2["body"]["event_v3"][0]["uid"], 4403988087183516)
        self.assertEqual(b2["body"]["event_v3"][0]["user_id"], 0)
        b1_total = len(b1["body"]["launch"]) + len(b1["body"]["event_v3"])
        self.assertEqual(b2["body"]["event_v3"][0]["tea_event_index"], b1_total * 1_000_000 + (b1_total + 1))
        self.assertEqual(b2["body"]["event_v3"][1]["tea_event_index"], (b1_total + 1) * 1_000_000 + (b1_total + 2))

        # 时序校验：stats_collect#1(fetch_config) -> device_register -> app_log#1 -> alice/launch
        #          -> app_log#2 -> stats_collect#2 -> chat/completion
        app_log_indices = [i for i, u in enumerate(call_seq) if "/service/2/app_log/" in u]
        alice_idx = call_seq.index("/alice/audio/launch")
        stats_indices = [i for i, u in enumerate(call_seq) if "stats_collect" in u]
        register_idx = call_seq.index("/service/2/device_register/")
        chat_idx = call_seq.index("/chat/completion")
        self.assertGreaterEqual(len(stats_indices), 2)
        self.assertLess(stats_indices[0], register_idx)
        self.assertLess(app_log_indices[0], alice_idx)
        self.assertLess(alice_idx, app_log_indices[1])
        self.assertLess(app_log_indices[1], stats_indices[-1])
        self.assertLess(stats_indices[-1], chat_idx)

    def test_stats_collect_decodes_bdinstall_dtrait_for_bind_and_never_sends_it_as_sword_frame(self):
        import doubao_full_flow as full_flow

        raw_a0 = "a0_TEST_RSA_BASE64_PAYLOAD=="
        double_b64 = base64.b64encode(raw_a0.encode("utf-8")).decode("ascii")
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "123456"
        flow.device.device_token = "dtok"
        flow.device.dtrait_pk1 = "PK1"
        flow.device.dtrait_pk2 = "PK2"
        flow.device.device_info.update({
            "bind_dtrait": True,
            "dtrait_pk1_version": "a0",
            "dtrait_pk2_version": "b0",
        })

        api_calls = []
        sign_posts = []

        def fake_call_api(method, url, **kwargs):
            api_calls.append((url, kwargs.get("body")))
            if "stats_collect" in url:
                return FakeResponse(200, {"message": "ok", "data": "GFCFG_LIVE"}, content=b"x" * 178)
            if "/service/2/dtrait/" in url:
                return FakeResponse(200, {"message": "ok"}, content=b'{"message":"ok"}')
            return FakeResponse(200, {"message": "ok"})

        def fake_sign_post(url, params=None, data=None, timeout=10, **kwargs):
            sign_posts.append((url, dict(params or {}), data))
            if url.endswith("/api/enhanced/sword-pack"):
                payload_obj = json.loads(data.decode("utf-8"))
                if payload_obj.get("fetch_config") is True:
                    return FakeResponse(200, {"status": "success", "sword_b64": "rAAU_DYNAMIC_OUTER_FRAME"})
                return FakeResponse(200, {"status": "success", "sword_b64": "rAAU_DYNAMIC_INNER_HDR"})
            if url.endswith("/api/enhanced/gf-config"):
                return FakeResponse(200, {"config_len": 10, "engine_ready": True})
            if url.endswith("/api/enhanced/dtrait/generate"):
                # 仅返回 bdinstall_payload_data（模拟旧接口/二进制兼容字段），验证脚本会自动解开一层 base64
                return FakeResponse(200, {
                    "status": "success",
                    "chain": "bdinstall",
                    "bdinstall_payload_data": double_b64,
                    "payload_length": len(raw_a0),
                })
            return FakeResponse(404, {})

        flow.device.call_api = fake_call_api
        with patch.object(full_flow, "load_stats_collect_fetch_config_body", side_effect=AssertionError("不应回退静态 #46")), \
             patch("doubao_full_flow.requests.post", side_effect=fake_sign_post):
            ok = flow.step_stats_collect()

        self.assertTrue(ok)
        # 1. stats_collect 发送的是按当前设备动态 sword-pack 出的第一段帧（绝不复用静态 #46，也不把 a0_... 当 Sword 帧）
        stats_bodies = [b for u, b in api_calls if "stats_collect" in u]
        self.assertEqual(stats_bodies, ["rAAU_DYNAMIC_OUTER_FRAME"])
        sword_inputs = [json.loads(d.decode("utf-8")) for u, _, d in sign_posts if u.endswith("/api/enhanced/sword-pack")]
        self.assertEqual(len(sword_inputs), 2)
        self.assertEqual(sword_inputs[0]["aid"], 482431)
        self.assertIsInstance(sword_inputs[0]["aid"], int)
        self.assertEqual(sword_inputs[0]["device_model"], flow.device.device_type)
        self.assertEqual(sword_inputs[0]["device_brand"], "Apple")
        self.assertEqual(sword_inputs[0]["app_name"], "nova_ai")
        self.assertEqual(sword_inputs[0]["app_version"], "16.0.0.47")
        self.assertEqual(sword_inputs[0]["device_id"], "123456")
        self.assertEqual(sword_inputs[0]["os_version"], flow.device.os_version)
        self.assertTrue(sword_inputs[1]["fetch_config"])
        self.assertEqual(sword_inputs[1]["header"], "rAAU_DYNAMIC_INNER_HDR")
        self.assertIsInstance(sword_inputs[1]["client_time"], int)
        # 2. dtrait/generate 直传 gfConfig + pk1Version + pk2Version（消除多副本串台）
        gen_params = next(p for u, p, _ in sign_posts if u.endswith("/api/enhanced/dtrait/generate"))
        self.assertEqual(gen_params["gfConfig"], "GFCFG_LIVE")
        self.assertEqual(gen_params["pk1Version"], "a0")
        self.assertEqual(gen_params["pk2Version"], "b0")
        # 3. /service/2/dtrait/ 收到的是解开后的原始 a0_...，而不是双层 base64 YTBf...
        bind_bodies = [b for u, b in api_calls if "/service/2/dtrait/" in u]
        self.assertEqual(len(bind_bodies), 1)
        self.assertEqual(bind_bodies[0]["device_id"], "123456")
        self.assertEqual(bind_bodies[0]["encrypted_dtrait"], raw_a0)

    def test_bd_ticket_guard_caches_501_to_avoid_repeated_sign_service_probes(self):
        import doubao_device_manager as manager

        dev = DouBaoDevice(device_info={"device_id": "1001"}, bd_ticket_guard_from_sign_service=True)
        with patch.object(
            manager.requests,
            "post",
            return_value=FakeResponse(501, {"available": False, "missing": ["DCAppAttestService"]}),
        ) as mock_post:
            h1 = dev.build_bd_ticket_guard_headers()
            h2 = dev.build_bd_ticket_guard_headers()
            h3 = dev.build_bd_ticket_guard_headers()

        self.assertEqual(h1, {})
        self.assertEqual(h2, {})
        self.assertEqual(h3, {})
        self.assertEqual(mock_post.call_count, 1)

    def test_full_flow_init_with_device_file_and_no_ticket_guard_probe_in_app_log(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            existing_path = Path(tmpdir) / "existing_device.json"
            existing_path.write_text(
                json.dumps({"device_id": "99887766", "install_id": "55443322", "device_token": "tok"}),
                encoding="utf-8",
            )
            empty_path = Path(tmpdir) / "empty_device.json"
            empty_path.write_text(json.dumps({}), encoding="utf-8")

            flow_existing = DouBaoFullFlow(device_file=str(existing_path), allow_static_stats_collect_frame=False)
            self.assertFalse(flow_existing._is_fresh_device)
            self.assertEqual(flow_existing.device.device_id, "99887766")

            flow_empty = DouBaoFullFlow(device_file=str(empty_path), allow_static_stats_collect_frame=False)
            self.assertTrue(flow_empty._is_fresh_device)

        with (
            patch.object(flow_existing.device, "build_bd_ticket_guard_headers") as mock_tg,
            patch.object(
                flow_existing.device,
                "call_api",
                side_effect=[
                    FakeResponse(200, {"server_time": 1796792931, "config": {}}),
                    FakeResponse(200, {"message": "success", "data": {"is_activated": 1}}),
                    FakeResponse(200, {"message": "success", "uid": 123456, "server_time": 1796792932}),
                ],
            ),
        ):
            ok = flow_existing.step_app_log_reporting(include_stats_collect=False)

        self.assertTrue(ok)
        mock_tg.assert_not_called()

    def test_stats_collect_second_uses_native_sign_service_endpoint(self):
        import doubao_full_flow as full_flow

        raw_a0 = "a0_NATIVE_SECOND_STAGE_PAYLOAD=="
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "654321"
        flow.device.device_token = "dtok2"
        flow.device.dtrait_pk1 = "PK1"
        flow.device.dtrait_pk2 = "PK2"
        flow.device.device_info.update({
            "bind_dtrait": True,
            "dtrait_pk1_version": "a0",
            "dtrait_pk2_version": "b0",
        })

        api_calls = []
        second_reqs = []

        def fake_call_api(method, url, **kwargs):
            api_calls.append((url, kwargs.get("body")))
            if "stats_collect" in url:
                return FakeResponse(200, {"message": "ok", "data": "GFCFG_STAGE1"}, content=b"x" * 178)
            if "/service/2/dtrait/" in url:
                return FakeResponse(200, {"message": "ok"}, content=b'{"message":"ok"}')
            return FakeResponse(200, {"message": "ok"})

        def fake_sign_post(url, params=None, data=None, timeout=10, **kwargs):
            if url.endswith("/api/enhanced/sword-pack"):
                obj = json.loads(data.decode("utf-8"))
                if obj.get("fetch_config") is True:
                    return FakeResponse(200, {"status": "success", "sword_b64": "rAAU_STAGE1_OUTER"})
                return FakeResponse(200, {"status": "success", "sword_b64": "rAAU_STAGE1_HDR"})
            if url.endswith("/api/enhanced/gf-config"):
                return FakeResponse(200, {"config_len": 12, "engine_ready": True})
            if url.endswith("/api/enhanced/dtrait/generate"):
                return FakeResponse(200, {
                    "status": "success",
                    "chain": "bdinstall",
                    "encrypted_dtrait": raw_a0,
                    "payload_length": len(raw_a0),
                })
            if url.endswith("/api/enhanced/stats-collect/second"):
                second_reqs.append(dict(data or {}))
                return FakeResponse(200, {
                    "status": "success",
                    "sword_b64": "rAAU_STAGE2_NATIVE",
                    "header_source": "native-generateGFCollectHeader",
                    "data_source": "native-generateGFCollectBody",
                    "version_source": "native-gfConfigVersion",
                })
            return FakeResponse(404, {})

        flow.device.call_api = fake_call_api
        with patch.object(full_flow, "load_stats_collect_dtrait_body", side_effect=AssertionError("不应回退静态 #43")), \
             patch("doubao_full_flow.requests.post", side_effect=fake_sign_post):
            ok = flow.step_stats_collect()

        self.assertTrue(ok)
        stats_bodies = [b for u, b in api_calls if "stats_collect" in u]
        self.assertEqual(stats_bodies, ["rAAU_STAGE1_OUTER", "rAAU_STAGE2_NATIVE"])
        self.assertEqual(len(second_reqs), 1)
        self.assertEqual(second_reqs[0]["gfConfig"], "GFCFG_STAGE1")
        self.assertEqual(second_reqs[0]["encryptedDtrait"], raw_a0)
        self.assertTrue(second_reqs[0]["clientTime"].isdigit())

    def test_step_mssdk_report_and_token_sends_captured_envelopes_with_har_headers(self):
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "3656300820434215"
        flow.device.install_id = "3656300820438311"

        token_raw = b"\x08\xc4\x90\x80\x82\x04\x10\x02\x18\x02" + b"T" * 100
        report_raw = b"\x08\xc4\x90\x80\x82\x04\x10\x02" + b"R" * 300
        capture_payload = {
            "status": "ok",
            "captured_count": 2,
            "get_token": {
                "sendable": True,
                "envelope_status": "native_captured_complete",
                "url": "https://mssdk.bytedance.com/sdi/get_token?aid=482431&device_id=3656300820434215&iid=3656300820438311&mode=2",
                "body_base64": base64.b64encode(token_raw).decode("ascii"),
                "f4_length": 720,
                "headers": {
                    "user-agent": "ByteDance-MSSDK",
                    "sdk_aid": "3019",
                    "x-tt-request-tag": "t=1;n=1;s=-1",
                    "tt-request-time": "1798181285276",
                },
            },
            "report": {
                "sendable": True,
                "envelope_status": "native_captured_complete",
                "url": "https://mssdk.bytedance.com/ri/report?aid=482431&device_id=3656300820434215&iid=3656300820438311&mode=3",
                "body_base64": base64.b64encode(report_raw).decode("ascii"),
                "f4_length": 3200,
                "headers": {
                    "user-agent": "ByteDance-MSSDK",
                    "sdk_aid": "3019",
                    "x-tt-request-tag": "t=1;n=1;s=-1",
                    "tt-request-time": "1798181286725",
                },
            },
        }

        sent = []

        def fake_call_api(method, url, **kwargs):
            sent.append((method, url, kwargs))
            return FakeResponse(200, content=b"OK_RESP_56B")

        flow.device.call_api = fake_call_api
        with patch("doubao_full_flow.requests.post", return_value=FakeResponse(200, capture_payload)) as mock_cap:
            res = flow.step_mssdk_report_and_token()

        self.assertTrue(res["ok"])
        self.assertEqual(mock_cap.call_count, 1)
        self.assertTrue(mock_cap.call_args.args[0].endswith("/api/mssdk/capture"))
        self.assertEqual(len(sent), 2)
        self.assertIn("https://mssdk.doubao.com/sdi/get_token?", sent[0][1])
        self.assertIn("https://mssdk.doubao.com/ri/report?", sent[1][1])
        self.assertFalse(sent[0][2]["device_register"])
        self.assertFalse(sent[1][2]["device_register"])
        self.assertEqual(sent[0][2]["extra_headers"]["x-ss-dp"], "482431")
        self.assertNotIn("Cookie", sent[0][2]["extra_headers"])
        self.assertEqual(sent[0][2]["body"], token_raw)
        self.assertEqual(sent[0][2]["content_type"], "application/octet-stream")
        self.assertTrue(sent[0][2]["override_params"])
        self.assertEqual(sent[0][2]["extra_headers"]["User-Agent"], "ByteDance-MSSDK")
        self.assertEqual(sent[0][2]["extra_headers"]["sdk_aid"], "3019")
        self.assertEqual(sent[0][2]["extra_headers"]["x-tt-request-tag"], "t=1;n=1;s=-1")
        self.assertIn("/ri/report?", sent[1][1])
        self.assertEqual(sent[1][2]["body"], report_raw)

    def test_step_mssdk_report_and_token_skips_when_not_sendable(self):
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "3656300820434215"
        flow.device.call_api = MagicMock(side_effect=AssertionError("不可发送时不应发请求"))
        with patch(
            "doubao_full_flow.requests.post",
            return_value=FakeResponse(200, {
                "status": "capture_empty",
                "get_token": {"sendable": False, "envelope_status": "capture_empty"},
                "report": {"sendable": False, "envelope_status": "capture_empty"},
            }),
        ):
            res = flow.step_mssdk_report_and_token()
        self.assertFalse(res["ok"])
        flow.device.call_api.assert_not_called()

    def test_guest_chat_completion_cookie_is_single_odin_tt_while_xss_cookie_has_four_tuple(self):
        guest = DouBaoDevice(
            device_info={
                "device_id": "1001",
                "install_id": "2002",
                "odin_tt": "ODIN1",
                "odin_tt_v2": "V2",
                "ttreq": "TT1",
            }
        )
        seen = []

        def fake_sign(url, body_bytes=b"", cookie=None):
            seen.append({"stage": "sign", "cookie": cookie})
            return {"x-gorgon": "8404deadbeef"}

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            seen.append({"stage": "post", "headers": headers})
            return FakeResponse(200, {})

        guest.generate_sign = fake_sign
        guest.session.post = fake_post
        guest.call_api("POST", "/chat/completion", body={"messages": []})
        self.assertEqual(seen[0]["cookie"], "odin_tt=ODIN1")
        self.assertEqual(seen[1]["headers"]["Cookie"], "odin_tt=ODIN1")
        self.assertEqual(
            seen[1]["headers"]["x-ss-cookie"],
            "odin_tt=ODIN1; odin_tt_v2=V2; install_id=2002; ttreq=TT1",
        )

        # 登录态保留完整 session Cookie，不做游客裁剪
        logged_in = DouBaoDevice(
            device_info={
                "device_id": "1001",
                "install_id": "2002",
                "odin_tt": "ODIN1",
                "odin_tt_v2": "V2",
                "ttreq": "TT1",
                "user_is_login": "1",
                "cookie": "sessionid=SID123; odin_tt=ODIN1",
            }
        )
        seen_login = []
        logged_in.generate_sign = lambda url, body_bytes=b"", cookie=None: (
            seen_login.append({"stage": "sign", "cookie": cookie}) or {"x-gorgon": "8404deadbeef"}
        )
        logged_in.session.post = lambda url, data=None, headers=None, timeout=30, stream=False: (
            seen_login.append({"stage": "post", "headers": headers}) or FakeResponse(200, {})
        )
        logged_in.call_api("POST", "/chat/completion", body={"messages": []})
        self.assertIn("sessionid=SID123", seen_login[0]["cookie"])
        self.assertEqual(seen_login[1]["headers"]["Cookie"], seen_login[0]["cookie"])
        self.assertEqual(seen_login[1]["headers"]["x-ss-cookie"], seen_login[0]["cookie"])

    def test_step_mssdk_report_and_token_live_relay_forwards_and_returns_iphonems(self):
        import urllib.request

        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "3656300820434215"
        flow.device.install_id = "3656300820438311"

        sent = []

        def fake_call_api(method, url, **kwargs):
            sent.append((method, url, kwargs))
            if "/sdi/get_token" in url:
                return FakeResponse(200, content=b"T" * 76)
            return FakeResponse(200, content=b"R" * 56)

        flow.device.call_api = fake_call_api

        def fake_capture_post(url, params=None, timeout=90, **kwargs):
            self.assertTrue(url.endswith("/api/mssdk/capture"))
            self.assertEqual(params.get("freshSeed"), "true")
            self.assertEqual(params.get("exportIphonemsDir"), "/tmp/fake_export")
            relay_url = params.get("relayUrl")
            self.assertTrue(relay_url and relay_url.startswith("http://127.0.0.1:"))

            for ep, payload_bytes, expect_len in [
                ("https://mssdk.bytedance.com/sdi/get_token?aid=482431&mode=2", b"REQ_TOKEN", 76),
                ("https://mssdk.bytedance.com/ri/report?aid=482431&mode=3", b"REQ_REPORT", 56),
            ]:
                req_data = json.dumps({
                    "url": ep,
                    "bodyBase64": base64.b64encode(payload_bytes).decode("ascii"),
                }).encode("utf-8")
                req = urllib.request.Request(
                    relay_url, data=req_data, headers={"Content-Type": "application/json"}, method="POST"
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    body = json.loads(r.read().decode("utf-8"))
                self.assertEqual(body["status"], 200)
                self.assertEqual(len(base64.b64decode(body["bodyBase64"])), expect_len)

            return FakeResponse(200, {
                "status": "ok",
                "captured_count": 2,
                "post_medusa_chars": 660,
                "exported_iphonems_dir": "/tmp/fake_export",
                "iphonems_files": {"mssdk/ml/token": 64},
            })

        with patch("doubao_full_flow.requests.post", side_effect=fake_capture_post):
            res = flow.step_mssdk_report_and_token(
                scene="cold_start",
                live_relay=True,
                fresh_seed=True,
                export_iphonems_dir="/tmp/fake_export",
            )

        self.assertTrue(res["ok"])
        self.assertEqual(len(sent), 2)
        self.assertEqual(res["post_medusa_chars"], 660)
        self.assertEqual(res["exported_iphonems_dir"], "/tmp/fake_export")
        self.assertEqual(res["iphonems_files"], {"mssdk/ml/token": 64})
        self.assertEqual(res["get_token"]["resp_len"], 76)
        self.assertEqual(res["report"]["resp_len"], 56)

    def test_sync_timing_to_sign_service_forwards_vendor_id(self):
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "vendor_id": "11223344-5566-7788-99aa-bbccddeeff00",
        })
        captured = {}

        def fake_post(url, params=None, timeout=5):
            captured["url"] = url
            captured["params"] = dict(params or {})
            return FakeResponse(200, {"status": "success"})

        with patch("doubao_device_manager.requests.post", side_effect=fake_post):
            ok = dev.sync_timing_to_sign_service(force=True)

        self.assertTrue(ok)
        self.assertTrue(captured["url"].endswith("/api/enhanced/device-timing"))
        self.assertEqual(captured["params"].get("deviceId"), "1001")
        self.assertEqual(
            captured["params"].get("vendorId"),
            "11223344-5566-7788-99AA-BBCCDDEEFF00",
        )

    def test_step4_preload_calls_client_state_and_send_rate_limit(self):
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        calls = []

        def fake_call_api(method="POST", url="", body=None, **kwargs):
            calls.append((method, url, body))
            if url == "/im/message/send_rate_limit":
                return FakeResponse(200, {
                    "cmd": 2260,
                    "downlink_body": {
                        "check_message_send_rate_limit_downlink_body": {
                            "is_limit": False,
                            "limit_time": 0,
                        }
                    },
                })
            return FakeResponse(200, {"BaseResp": {"StatusCode": 0}})

        flow.device.call_api = fake_call_api
        self.assertTrue(flow.step4_preload_user_and_creativity())
        urls = [u for _, u, _ in calls]
        self.assertIn("/notice/user_client_state", urls)
        self.assertIn("/im/message/send_rate_limit", urls)
        cs_body = [b for _, u, b in calls if u == "/notice/user_client_state"][0]
        self.assertEqual(cs_body, {"conn_status_code": 1})
        rl_body = [b for _, u, b in calls if u == "/im/message/send_rate_limit"][0]
        self.assertEqual(rl_body["cmd"], 2260)
        self.assertEqual(rl_body["channel"], 2)
        self.assertIn("check_message_send_rate_limit_uplink_body", rl_body["uplink_body"])

    def test_cold2_device_register_refresh_aligns_with_real_capture_380(self):
        import urllib.parse

        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "1439686542506107"
        flow.device.install_id = "1298949053907433"
        flow.device.device_token = "DTOK_REAL"
        flow.device.klink_egdi = "EGDI_REAL"
        flow.device.odin_tt = "ODIN1"
        flow.device.odin_tt_v2 = "V2"
        flow.device.ttreq = "TT1"
        flow.device.badger_sec_ts = "#heXAugAIaxVccUaPt20QdbQdCgqPLC1EFCXt6qw"
        flow.device.device_info["bd_ticket_server_cert_sn"] = "123456789"
        flow._is_fresh_device = True

        seen = []

        def fake_sign(url, body_bytes=b"", cookie=None):
            seen.append({"stage": "sign", "url": url, "cookie": cookie})
            return {"x-gorgon": "840460cf0800deadbeef"}

        def fake_post(url, data=None, headers=None, timeout=30, stream=False):
            seen.append({"stage": "post", "url": url, "headers": dict(headers or {}), "data": data})
            return FakeResponse(200, {
                "device_id": 1439686542506107,
                "install_id": 1298949053907433,
                "device_token": "DTOK_REAL",
                "klink_egdi": "EGDI_REAL",
                "new_user": 0,
            })

        def fake_get(url, headers=None, timeout=30, stream=False):
            seen.append({"stage": "get", "url": url, "headers": dict(headers or {})})
            return FakeResponse(200, {"error_code": 13})

        flow.device.tc_encrypt = lambda s: s.encode("utf-8")
        flow.device.generate_sign = fake_sign
        flow.device.session.post = fake_post
        flow.device.session.get = fake_get
        flow.device.fetch_ticket_guard_client_cert = MagicMock(
            side_effect=AssertionError("冷启 #2 已有 server_cert_sn 时不应重复拉取 get_client_cert")
        )

        with patch("doubao_device_manager.has_brotli_decoder", return_value=True):
            self.assertTrue(flow.step1_device_register(force_refresh=True))
        self.assertFalse(flow._is_fresh_device)
        self.assertFalse(flow.device.xss_early_stage)

        dr_post = [x for x in seen if x["stage"] == "post" and "/service/2/device_register/" in x["url"]][0]
        dr_sign = [x for x in seen if x["stage"] == "sign" and "/service/2/device_register/" in x["url"]][0]
        qs = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(dr_post["url"]).query, keep_blank_values=True))
        self.assertEqual(qs.get("is_activated"), "0")
        self.assertEqual(qs.get("iid"), "1298949053907433")
        self.assertEqual(qs.get("device_id"), "1439686542506107")
        self.assertEqual(qs.get("klink_egdi"), "EGDI_REAL")
        self.assertNotIn("flow_im_arch", qs)
        self.assertNotIn("is_retry", qs)

        body = json.loads(dr_post["data"].decode("utf-8"))
        hdr = body["header"]
        self.assertEqual(hdr["device_id"], "1439686542506107")
        self.assertEqual(hdr["install_id"], "1298949053907433")
        self.assertEqual(hdr["old_did"], "1439686542506107")
        self.assertEqual(hdr["device_token"], "DTOK_REAL")
        self.assertEqual(hdr["custom"]["country"], "CN")
        self.assertEqual(hdr["custom"]["network_quality"], 8)

        req_hdrs = {k.lower(): v for k, v in dr_post["headers"].items()}
        self.assertEqual(req_hdrs.get("accept-encoding"), "gzip, deflate, br")
        self.assertNotIn("x-neptune", req_hdrs)
        self.assertNotIn("bd-ticket-guard-version", req_hdrs)
        self.assertNotIn("bd-ticket-guard-iteration-version", req_hdrs)
        self.assertNotIn("bd-ticket-guard-client-data", req_hdrs)
        self.assertNotIn("bd-ticket-guard-ree-public-key", req_hdrs)
        self.assertEqual(req_hdrs.get("bd-ticket-guard-sec-ts"), "#heXAugAIaxVccUaPt20QdbQdCgqPLC1EFCXt6qw")
        self.assertTrue(req_hdrs.get("bd-ticket-guard-static-sign"))
        self.assertIn("odin_tt=ODIN1", req_hdrs.get("cookie", ""))
        self.assertIn("install_id=1298949053907433", req_hdrs.get("cookie", ""))
        self.assertEqual(dr_sign["cookie"], req_hdrs.get("cookie"))
        self.assertIn("odin_tt=ODIN1", req_hdrs.get("x-ss-cookie", ""))

    def test_cold2_device_register_refresh_omits_br_when_brotli_missing(self):
        dev = DouBaoDevice(device_info={
            "device_id": "1439686542506107",
            "install_id": "1298949053907433",
        })
        with patch("doubao_device_manager.has_brotli_decoder", return_value=False):
            hdrs_no_br = dev.build_common_headers(
                device_register=True,
                device_register_refresh=True,
            )
        self.assertEqual(hdrs_no_br.get("Accept-Encoding"), "gzip, deflate")

        with patch("doubao_device_manager.has_brotli_decoder", return_value=True):
            hdrs_with_br = dev.build_common_headers(
                device_register=True,
                device_register_refresh=True,
            )
        self.assertEqual(hdrs_with_br.get("Accept-Encoding"), "gzip, deflate, br")

        # 若服务端仍返回无法解析的非 JSON 载荷（如未解压的 br 流），step1_device_register 应返回 False 而非抛异常
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "1439686542506107"
        flow.device.install_id = "1298949053907433"
        flow.device.device_info["bd_ticket_server_cert_sn"] = "123456789"
        bad_resp = MagicMock()
        bad_resp.status_code = 200
        bad_resp.headers = {"Content-Encoding": "br"}
        bad_resp.content = b"\x1b\x99\x00\xf8"
        bad_resp.json.side_effect = ValueError("Extra data: line 1 column 2 (char 1)")
        flow.device.call_api = MagicMock(return_value=bad_resp)
        self.assertFalse(flow.step1_device_register(force_refresh=True))

    def test_cold2_restart_cycle_requests_dual_ri_report_scenes(self):
        import time

        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        captured_mssdk = {}
        flow.step_stats_collect_fetch_config = MagicMock(return_value=True)
        flow.step1_device_register = MagicMock(return_value=True)
        flow.step_log_settings_and_alert = MagicMock(return_value=True)
        flow.step_app_log_batch1 = MagicMock(return_value=True)
        flow.step2_settings_and_risk_config = MagicMock(return_value=True)
        flow.step3_alice_launch_modules = MagicMock(return_value=True)
        flow.step_post_launch_app_log_batch = MagicMock(return_value=True)
        flow.step_stats_collect_second = MagicMock(return_value=True)

        def fake_mssdk(**kwargs):
            captured_mssdk.update(kwargs)
            return {"ok": True}

        flow.step_mssdk_report_and_token = fake_mssdk
        with patch("doubao_full_flow.time.sleep"):
            ok = flow.step_cold2_restart_cycle(
                cold1_started_at=time.time() - 100.0,
                cold1_min_seconds=75.0,
                cold2_wait_seconds=0.0,
                encrypted_dtrait="DTRAIT_HEX",
                mssdk_live_relay=True,
            )
        self.assertTrue(ok)
        flow.step1_device_register.assert_called_once_with(force_refresh=True)
        self.assertEqual(captured_mssdk.get("scene"), "cold_start,after_launch")
        self.assertTrue(captured_mssdk.get("live_relay"))
        self.assertFalse(captured_mssdk.get("fresh_seed"))

    def test_report_dtrait_sinr_refreshes_stale_cached_badger_signal(self):
        import time
        import urllib.parse
        import doubao_chat_complete as chat_mod

        now_ms = int(time.time() * 1000)
        stale_signal = now_ms - 3_600_000  # 1 小时前，已过期
        fresh_signal = now_ms
        dev = DouBaoDevice(device_info={
            "device_id": "1001",
            "install_id": "2002",
            "dtrait_pk1": "PK1",
            "dtrait_pk2": "PK2",
            "badger_payload_data": "STALE_PAYLOAD==",
            "badger_signal": stale_signal,
            "badger_sec_ts": "#sec_ts",
        })
        chat = DouBaoChat(dev)
        chat.align_badger_fts = False
        posted = {}

        def fake_call_api(method, url, **kwargs):
            posted.update(method=method, url=url, **kwargs)
            return FakeResponse(200, {"data": {"error_code": 0}, "message": "success"})

        chat.device.call_api = fake_call_api
        with patch.object(
            chat_mod.requests,
            "post",
            return_value=FakeResponse(200, {"badger_payload_data": "FRESH_PAYLOAD==", "signal": str(fresh_signal)}),
        ) as mock_gen:
            self.assertTrue(chat.report_dtrait_sinr())
        mock_gen.assert_called_once()
        form = urllib.parse.parse_qs(posted["body"])
        self.assertEqual(form["badger_payload_data"], ["FRESH_PAYLOAD=="])
        self.assertEqual(form["badger_signal"], [str(fresh_signal)])
        self.assertEqual(dev.device_info["badger_payload_data"], "FRESH_PAYLOAD==")
        self.assertEqual(dev.device_info["badger_signal"], fresh_signal)

        # 未过期的缓存直接复用，不重复请求签名服
        with patch.object(chat_mod.requests, "post", side_effect=AssertionError("新鲜缓存不应重复生成")):
            self.assertTrue(chat.report_dtrait_sinr())

    def test_bind_dtrait_service_checks_json_message_and_forwards_headers_and_version(self):
        flow = DouBaoFullFlow(allow_static_stats_collect_frame=False)
        flow.device.device_id = "1001"
        flow.device.dtrait_pk1 = "PK1"
        flow.device.dtrait_pk2 = "PK2"
        flow.device.device_info["dtrait_version"] = 2

        captured_gen = {}
        with patch(
            "doubao_full_flow.requests.post",
            side_effect=lambda url, params=None, timeout=30: (
                captured_gen.update(url=url, params=dict(params or {})),
                FakeResponse(200, {"encrypted_dtrait": "a0_TEST", "chain": "bdinstall"}),
            )[1],
        ):
            ed = flow._generate_bdinstall_dtrait_payload()
        self.assertEqual(ed, "a0_TEST")
        self.assertEqual(captured_gen["params"].get("dtraitVersion"), "2")

        calls = []

        def fake_call_api(method, url, **kwargs):
            calls.append((method, url, kwargs))
            if len(calls) == 1:
                return FakeResponse(200, {"message": "param invalid"})
            return FakeResponse(200, {"message": "success"})

        flow.device.call_api = fake_call_api
        # HTTP 200 + message="param invalid" 必须判为 False（不得误报成功）
        self.assertFalse(flow._bind_dtrait_service("a0_TEST"))
        self.assertEqual(calls[0][2]["extra_headers"].get("x-tt-request-tag"), "t=0;n=1")
        self.assertIn("ecom_sdk_version", calls[0][2]["params"])
        # HTTP 200 + message="success" 才判为 True
        self.assertTrue(flow._bind_dtrait_service("a0_TEST"))


if __name__ == "__main__":
    unittest.main()
