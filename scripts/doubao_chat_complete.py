#!/usr/bin/env python3
"""
豆包 16.0.0 完整对话流程实现（对齐真机 HAR 全链路）

流程：
1. 获取 Bot 列表 (/alice/bot/get_bot_list_v2)
2. 获取对话主界面 (/im/conversation/main, cmd=1118)
3. 进入会话初始化：
   - /im/conversation/info (cmd=1110)
   - /im/chain/single (cmd=3100)
   - /alice/bot/action_bar_v3/list (可选)
   - /im/conversation/in_out (cmd=4210 进房)
   - /passport/dtrait/sinr/ (当设备含 badger_payload_data 时)
4. 发起流式对话 (/chat/completion, text/event-stream) + 逐帧 SSE 解析 + thinkmode_memory_report
5. 结束收尾：
   - /im/conversation/in_out (cmd=4200 离场)
   - /im/message/mark_conv_read (cmd=2100 标记已读)
   - /im/chain/recent_conv (cmd=3200 刷新会话摘要)
"""

import argparse
import json
import os
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

import requests

from doubao_device_manager import DEFAULT_BOT_ID, DouBaoDevice

# 对齐线上 /alice/bot/action_bar_v3/list (mode_id="1" 对话模式)：
# - fast:   快速（item_id=0, model_item_key="0", reasoning_effort=3, need_deep_think=0）
# - deep:   深度思考（model_item_key="0", reasoning_effort=4, need_deep_think=1）
# - expert: 专家（item_id=3, model_item_key="3", need_login=True, reasoning_effort=4, need_deep_think=3）
CHAT_MODE_PRESETS: Dict[str, Dict[str, Any]] = {
    "fast": {
        "need_deep_think": 0,
        "reasoning_effort": 3,
        "model_item_key": "0",
        "mode_id": "1",
        "agent_mode": 2,
    },
    "deep": {
        "need_deep_think": 1,
        "reasoning_effort": 4,
        "model_item_key": "0",
        "mode_id": "1",
        "agent_mode": 2,
    },
    "expert": {
        "need_deep_think": 3,
        "reasoning_effort": 4,
        "model_item_key": "3",
        "mode_id": "1",
        "agent_mode": 2,
    },
}


def resolve_chat_mode(
    mode: str = "fast",
    need_deep_think: Optional[int] = None,
    reasoning_effort: Optional[int] = None,
    model_item_key: Optional[str] = None,
    mode_id: Optional[str] = None,
    agent_mode: Optional[int] = None,
) -> Dict[str, Any]:
    """合并模式预设（fast / deep / expert）与显式覆盖参数。"""
    key = (mode or "fast").strip().lower()
    if key not in CHAT_MODE_PRESETS:
        raise ValueError(f"不支持的对话模式: {mode!r}（可选: {', '.join(CHAT_MODE_PRESETS)}）")
    cfg = dict(CHAT_MODE_PRESETS[key])
    if need_deep_think is not None:
        cfg["need_deep_think"] = int(need_deep_think)
    if reasoning_effort is not None:
        cfg["reasoning_effort"] = int(reasoning_effort)
    if model_item_key is not None and str(model_item_key) != "":
        cfg["model_item_key"] = str(model_item_key)
    if mode_id is not None and str(mode_id) != "":
        cfg["mode_id"] = str(mode_id)
    if agent_mode is not None:
        cfg["agent_mode"] = int(agent_mode)
    return cfg


@dataclass
class SSEResult:
    """SSE /chat/completion 流式解析结果。"""
    text: str = ""
    thinking: str = ""
    brief: str = ""
    conversation_id: Optional[str] = None
    section_id: Optional[str] = None
    last_message_index: Optional[int] = None
    reply_message_id: Optional[str] = None
    badge_count: Optional[int] = None
    read_badge_count: Optional[int] = None
    model_id: Optional[str] = None
    is_pro: Optional[str] = None
    mode_downgrade_scene: Optional[str] = None
    mode_downgrade_reason: Optional[str] = None
    mode_downgraded: bool = False
    content_ext: Dict[str, Any] = field(default_factory=dict)
    event_counts: Dict[str, int] = field(default_factory=dict)
    replies: Dict[str, str] = field(default_factory=dict)
    error: Optional[str] = None
    error_code: Optional[Union[int, str]] = None
    error_type: Optional[str] = None
    finished: bool = False


# 结构化对话结果别名（与 SSEResult 保持同一类型）
ChatResult = SSEResult


def _extract_blocks(
    blocks: Any,
    block_types: Dict[str, str],
    last_block_type: str,
) -> Tuple[List[str], List[str], str]:
    """从 content_block 列表提取 text_block / thinking_block 并维护 block_id 类型映射。"""
    text_parts: List[str] = []
    thinking_parts: List[str] = []
    cur_type = last_block_type
    if not isinstance(blocks, list):
        return text_parts, thinking_parts, cur_type
    for blk in blocks:
        if not isinstance(blk, dict):
            continue
        bid = blk.get("block_id")
        pid = blk.get("parent_id")
        btype = blk.get("block_type")
        is_thinking_child = bool(pid and block_types.get(str(pid)) == "thinking")
        if btype == 10040 or is_thinking_child:
            cur_type = "thinking"
            if bid:
                block_types[str(bid)] = "thinking"
        elif btype == 10000:
            cur_type = "text"
            if bid:
                block_types[str(bid)] = "text"
        content = blk.get("content")
        if not isinstance(content, dict):
            continue
        thinking_block = content.get("thinking_block")
        if isinstance(thinking_block, dict):
            cur_type = "thinking"
            if bid:
                block_types[str(bid)] = "thinking"
            if thinking_block.get("text"):
                thinking_parts.append(str(thinking_block["text"]))
        text_block = content.get("text_block")
        if isinstance(text_block, dict):
            # 16.3.0 深度思考文本以 block_type=10000 + parent_id=<10040 thinking_block_id> 子块下发
            blk_kind = "thinking" if (is_thinking_child or (bid and block_types.get(str(bid)) == "thinking")) else "text"
            cur_type = blk_kind
            if bid:
                block_types[str(bid)] = blk_kind
            if text_block.get("text"):
                if blk_kind == "thinking":
                    thinking_parts.append(str(text_block["text"]))
                else:
                    text_parts.append(str(text_block["text"]))
    return text_parts, thinking_parts, cur_type


def _read_limited_error_body(response: Any, max_bytes: int = 4096) -> str:
    """限制错误响应体的最大读取字节数，避免 stream=True 下拉爆内存。"""
    iter_content = getattr(response, "iter_content", None)
    if callable(iter_content):
        try:
            buf = bytearray()
            for chunk in iter_content(chunk_size=1024):
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", errors="replace")
                need = max_bytes - len(buf)
                if need <= 0:
                    break
                buf.extend(chunk[:need])
                if len(buf) >= max_bytes:
                    break
            return buf.decode("utf-8", errors="replace")
        except Exception:
            pass
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)) and content:
        return bytes(content[:max_bytes]).decode("utf-8", errors="replace")
    text = getattr(response, "text", "") or ""
    return str(text)[:max_bytes]


def parse_sse_stream(lines: Iterable[Union[str, bytes]]) -> SSEResult:
    """解析豆包 16.0.0 /chat/completion SSE 事件流（含首包 STREAM_MSG_NOTIFY、thinking_block 与降级元数据）。"""
    result = SSEResult()
    chunks_by_mid: Dict[str, List[str]] = {}
    thinking_by_mid: Dict[str, List[str]] = {}
    mid_order: List[str] = []
    last_stream_mid: str = "_default"
    current_event: Optional[str] = None
    block_types: Dict[str, str] = {}
    last_block_type: str = "text"

    def _migrate_default_to(mid: str) -> None:
        """首包 STREAM_MSG_NOTIFY 通常未携带 message_id，首条 STREAM_CHUNK 到达时将暂存的首字并入该 mid。"""
        if mid == "_default":
            return
        if "_default" in chunks_by_mid:
            pending = chunks_by_mid.pop("_default")
            if "_default" in mid_order:
                mid_order.remove("_default")
            if mid not in chunks_by_mid:
                chunks_by_mid[mid] = []
                mid_order.append(mid)
            chunks_by_mid[mid] = pending + chunks_by_mid[mid]
        if "_default" in thinking_by_mid:
            pending_th = thinking_by_mid.pop("_default")
            thinking_by_mid[mid] = pending_th + thinking_by_mid.get(mid, [])

    def _append_chunk(mid: str, text: str) -> None:
        if mid not in chunks_by_mid:
            chunks_by_mid[mid] = []
            mid_order.append(mid)
        chunks_by_mid[mid].append(text)

    def _append_thinking(mid: str, text: str) -> None:
        thinking_by_mid.setdefault(mid, []).append(text)

    def _update_msg_index(raw_idx: Any) -> None:
        if raw_idx is None or isinstance(raw_idx, bool):
            return
        try:
            idx = int(raw_idx)
        except (TypeError, ValueError):
            return
        if result.last_message_index is None or idx > result.last_message_index:
            result.last_message_index = idx

    def _merge_ext(ext: Any) -> None:
        if not isinstance(ext, dict):
            return
        result.content_ext.update(ext)
        if ext.get("model_id") is not None:
            result.model_id = str(ext["model_id"])
        if ext.get("is_pro") is not None:
            result.is_pro = str(ext["is_pro"])
        if ext.get("mode_downgrade_scene"):
            result.mode_downgrade_scene = str(ext["mode_downgrade_scene"])
        if ext.get("mode_downgrade_reason"):
            result.mode_downgrade_reason = str(ext["mode_downgrade_reason"])
        # 16.3.0 实测：is_pro="1" 且 mode_downgrade_reason="success" 表示专家/深度思考正常命中而非降级
        if result.mode_downgrade_scene or result.mode_downgrade_reason:
            if result.is_pro == "1" and result.mode_downgrade_reason == "success":
                result.mode_downgraded = False
            else:
                result.mode_downgraded = True

    for raw_line in lines:
        line = raw_line.decode("utf-8", errors="replace") if isinstance(raw_line, bytes) else raw_line
        line = line.strip()
        if not line:
            current_event = None
            continue
        if line.startswith("event:"):
            current_event = line.split(":", 1)[1].strip()
            result.event_counts[current_event] = result.event_counts.get(current_event, 0) + 1
            continue
        if not line.startswith("data:"):
            continue

        raw_data = line.split(":", 1)[1].strip()
        if not raw_data:
            continue
        try:
            payload = json.loads(raw_data)
        except json.JSONDecodeError:
            if current_event == "STREAM_ERROR":
                result.error = raw_data
                result.error_type = "stream_error"
            continue

        if current_event == "SSE_ACK":
            ack_meta = payload.get("ack_client_meta") or {}
            if ack_meta.get("conversation_id"):
                result.conversation_id = str(ack_meta["conversation_id"])
            if ack_meta.get("section_id"):
                result.section_id = str(ack_meta["section_id"])
            _update_msg_index(ack_meta.get("last_message_index"))
            _update_msg_index(ack_meta.get("message_index"))
            for list_key in ("query_list", "reply_list"):
                items = payload.get(list_key) or []
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict):
                            _update_msg_index(item.get("message_index"))
                            _update_msg_index(item.get("index_in_conv"))
        elif current_event == "FULL_MSG_NOTIFY":
            msg_obj = payload.get("message") if isinstance(payload.get("message"), dict) else {}
            _update_msg_index(payload.get("message_index"))
            _update_msg_index(payload.get("index_in_conv"))
            _update_msg_index(msg_obj.get("message_index"))
            _update_msg_index(msg_obj.get("index_in_conv"))
            if not result.section_id:
                sec = payload.get("section_id") or msg_obj.get("section_id")
                if sec:
                    result.section_id = str(sec)
        elif current_event == "STREAM_MSG_NOTIFY":
            msg_obj = payload.get("message") if isinstance(payload.get("message"), dict) else {}
            _update_msg_index(payload.get("message_index"))
            _update_msg_index(payload.get("index_in_conv"))
            _update_msg_index(msg_obj.get("message_index"))
            _update_msg_index(msg_obj.get("index_in_conv"))
            _update_msg_index(msg_obj.get("index"))
            if not result.section_id:
                sec = payload.get("section_id") or msg_obj.get("section_id")
                if sec:
                    result.section_id = str(sec)
            raw_mid = payload.get("message_id") or msg_obj.get("message_id") or msg_obj.get("id")
            mid = str(raw_mid) if raw_mid else last_stream_mid
            if raw_mid:
                _migrate_default_to(mid)
                last_stream_mid = mid
                if not result.reply_message_id:
                    result.reply_message_id = mid
            content_obj = payload.get("content") if isinstance(payload.get("content"), dict) else {}
            msg_content = msg_obj.get("content") if isinstance(msg_obj.get("content"), dict) else {}
            _merge_ext(payload.get("ext"))
            _merge_ext(content_obj.get("ext"))
            _merge_ext(msg_obj.get("ext"))
            for blocks in (msg_content.get("content_block"), content_obj.get("content_block")):
                t_parts, th_parts, last_block_type = _extract_blocks(blocks, block_types, last_block_type)
                for tp in t_parts:
                    _append_chunk(mid, tp)
                for thp in th_parts:
                    _append_thinking(mid, thp)
        elif current_event == "CHUNK_DELTA":
            th_delta = payload.get("thinking")
            if th_delta:
                _append_thinking(last_stream_mid, str(th_delta))
            delta = payload.get("text")
            if delta:
                bid = payload.get("block_id")
                target = block_types.get(str(bid), last_block_type) if bid else last_block_type
                if target == "thinking":
                    _append_thinking(last_stream_mid, str(delta))
                else:
                    _append_chunk(last_stream_mid, str(delta))
        elif current_event == "STREAM_CHUNK":
            raw_mid = payload.get("message_id")
            mid = str(raw_mid) if raw_mid else last_stream_mid
            if raw_mid:
                _migrate_default_to(mid)
                if not result.reply_message_id:
                    result.reply_message_id = mid
            last_stream_mid = mid
            patch_ops = payload.get("patch_op")
            if isinstance(patch_ops, list):
                for op in patch_ops:
                    if not isinstance(op, dict):
                        continue
                    val = op.get("patch_value")
                    if not isinstance(val, dict):
                        continue
                    _merge_ext(val.get("ext"))
                    t_parts, th_parts, last_block_type = _extract_blocks(
                        val.get("content_block"), block_types, last_block_type
                    )
                    for tp in t_parts:
                        _append_chunk(mid, tp)
                    for thp in th_parts:
                        _append_thinking(mid, thp)
        elif current_event == "SSE_REPLY_END":
            result.finished = True
            attr = payload.get("msg_finish_attr") or {}
            if attr.get("msgid") and not result.reply_message_id:
                result.reply_message_id = str(attr["msgid"])
            if attr.get("badge_count") is not None:
                result.badge_count = int(attr["badge_count"])
            if attr.get("read_badge_count") is not None:
                result.read_badge_count = int(attr["read_badge_count"])
            if attr.get("brief") and not result.brief:
                result.brief = str(attr["brief"])
            _merge_ext(payload.get("ext"))
        elif current_event == "STREAM_ERROR":
            result.error = json.dumps(payload, ensure_ascii=False)
            if isinstance(payload, dict):
                raw_code = payload.get("error_code")
                if raw_code is None:
                    raw_code = payload.get("code")
                if raw_code is None:
                    raw_code = payload.get("status_code")
                if raw_code is not None and not isinstance(raw_code, bool):
                    try:
                        result.error_code = int(raw_code)
                    except (TypeError, ValueError):
                        result.error_code = str(raw_code)
                err_type = payload.get("error_type") or payload.get("type")
                if err_type:
                    result.error_type = str(err_type)
                elif result.error_code == 710022002:
                    result.error_type = "risk_control"
                else:
                    result.error_type = "stream_error"
            else:
                result.error_type = "stream_error"

    result.replies = {mid: "".join(parts) for mid, parts in chunks_by_mid.items()}
    primary_mid = result.reply_message_id if result.reply_message_id in result.replies else (mid_order[0] if mid_order else None)
    result.text = (result.replies.get(primary_mid, "") if primary_mid else "") or result.brief
    if primary_mid and primary_mid in thinking_by_mid:
        result.thinking = "".join(thinking_by_mid[primary_mid])
    elif thinking_by_mid:
        first_th_mid = next(iter(thinking_by_mid))
        result.thinking = "".join(thinking_by_mid[first_th_mid])
    return result


class DouBaoChat:
    """豆包 16.0.0 完整对话实现。"""

    # Badger fts 硬补丁默认开启：在原生引擎真正修完 fts 1003/1012/1014 之前，
    # Python 侧必须保持对齐，否则 sinr 载荷与真机不一致。
    # 可用 DouBaoChat(..., align_badger_fts=False) 或类属性临时关闭做对照。
    align_badger_fts: bool = True

    def __init__(
        self,
        device_or_file: Union[str, DouBaoDevice],
        sign_service: str = "http://127.0.0.1:9999",
        align_badger_fts: Optional[bool] = None,
    ):
        if isinstance(device_or_file, DouBaoDevice):
            self.device = device_or_file
        else:
            self.device = DouBaoDevice(device_file=device_or_file, sign_service=sign_service)
        if align_badger_fts is not None:
            self.align_badger_fts = bool(align_badger_fts)

        self.conversation_id: Optional[str] = None
        self.bot_id: str = DEFAULT_BOT_ID
        self.last_message_index: int = 0
        self.last_section_id: Optional[str] = None
        self.read_badge_count: int = 0
        self._badger_signal_invalid: bool = False
        self._fallback_sign_session = requests.Session()
        self._fallback_sign_session.trust_env = False

    def _post_sign_service(self, path: str, **kwargs) -> requests.Response:
        """向本地签名服发起 POST（禁用环境代理并复用连接）。"""
        if hasattr(self.device, "post_sign_service"):
            return self.device.post_sign_service(path, **kwargs)
        sess = getattr(self, "_fallback_sign_session", None)
        if sess is None:
            sess = requests.Session()
            sess.trust_env = False
            self._fallback_sign_session = sess
        norm_path = path if path.startswith("/") else f"/{path}"
        base = str(getattr(self.device, "sign_service", "http://127.0.0.1:9999")).rstrip("/")
        return sess.post(f"{base}{norm_path}", **kwargs)

    def _device_resolution(self) -> str:
        """动态读取设备物理分辨率（优先 device_info['resolution']，否则按 3x 换算）。"""
        info = getattr(self.device, "device_info", None) or {}
        if info.get("resolution"):
            return str(info["resolution"])
        try:
            width = int(round(float(self.device.screen_width) * 3))
            height = int(round(float(self.device.screen_height) * 3))
            return f"{width}*{height}"
        except (TypeError, ValueError, AttributeError):
            return "1170*2532"

    def _build_passport_sinr_params(self) -> Dict[str, str]:
        """构建 passport 域 get_sec_ts / dtrait/sinr 共用的 13 键 Query 参数。"""
        return {
            "app_version_in_dbact_sdk": "16.0.0.47",
            "doubao_account_sdk_version": "0.0.2",
            "identity_token_client_request": "1",
            "install_id": self.device.install_id,
            "is_from_ttaccountsdk": "1",
            "multi_login": "1",
            "os_type": "5",
            "passport-sdk-version": "5.19.0",
            "passport_support_flow": "flow_ban,verify",
            "resolution": self._device_resolution(),
            "ssmix": "a",
            "terminal_type": "4",
            "use_new_token_expire_rule": "1",
        }

    def get_bot_list(self, scene: str = "default") -> bool:
        """步骤 1: 获取 Bot 列表（对齐 HAR 16.0.0 payload）。"""
        print("\n[步骤 1] 获取 Bot 列表 (/alice/bot/get_bot_list_v2)...")
        try:
            response = self.device.call_api(
                method="POST",
                url="/alice/bot/get_bot_list_v2",
                body={
                    "bot_id_list": [self.bot_id],
                    "page_size": 1,
                    "scene": scene,
                    "page_index": 0,
                },
            )
            if response.status_code == 200:
                data = response.json()
                inner = data.get("data") if isinstance(data, dict) else None
                if isinstance(inner, dict):
                    bots = inner.get("bots") or inner.get("bot_info_list") or []
                elif isinstance(inner, list):
                    # 16.0.0 实际返回 data 直接就是 bot 数组
                    bots = inner
                else:
                    bots = []
                if bots and all(isinstance(b, dict) for b in bots):
                    default_bot = next((b for b in bots if b.get("is_default")), bots[0])
                    bot_id = default_bot.get("bot_id") or default_bot.get("id")
                    if bot_id:
                        self.bot_id = str(bot_id)
                    print(f"  ✓ 获取到 bot_id: {self.bot_id} ({default_bot.get('name', 'N/A')})")
                    return True
                if isinstance(data, dict) and data.get("code") == 0:
                    print(f"  ✓ 接口成功，保留默认 bot_id: {self.bot_id}")
                    return True

            print(f"  ✗ 失败: HTTP {response.status_code}")
            return False
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ get_bot_list 异常: {exc}")
            return False

    def get_conversation_main(self) -> bool:
        """步骤 2: 获取对话主界面（修复为 HAR 16.0.0 cmd=1118 信封格式）。"""
        print("\n[步骤 2] 获取对话主界面 (/im/conversation/main, cmd=1118)...")
        try:
            response = self.device.call_api(
                method="POST",
                url="/im/conversation/main",
                body={
                    "cmd": 1118,
                    "uplink_body": {
                        "get_conv_main_uplink_body": {
                            "ext": {},
                        }
                    },
                    "version": "1",
                    "sequence_id": str(uuid.uuid4()),
                },
            )
            if response.status_code == 200:
                data = response.json()
                downlink = data.get("downlink_body") or {}
                conv_body = downlink.get("get_conv_main_downlink_body") or {}
                conv_info = conv_body.get("conversation_info") or {}
                if conv_info.get("conversation_id"):
                    self.conversation_id = str(conv_info["conversation_id"])
                    if conv_info.get("last_section_id"):
                        self.last_section_id = str(conv_info["last_section_id"])
                    print(
                        f"  ✓ 获取到 conversation_id: {self.conversation_id}"
                        + (f", last_section_id: {self.last_section_id}" if self.last_section_id else "")
                    )
                    return True

            print(f"  ✗ 失败: HTTP {response.status_code}")
            return False
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ get_conversation_main 异常: {exc}")
            return False

    def get_conversation_info(self) -> bool:
        """步骤 3a: 获取会话详情 (/im/conversation/info, cmd=1110)。"""
        if not self.conversation_id:
            return False
        print("\n[步骤 3a] 获取会话详情 (/im/conversation/info, cmd=1110)...")
        try:
            response = self.device.call_api(
                method="POST",
                url="/im/conversation/info",
                body={
                    "cmd": 1110,
                    "uplink_body": {
                        "get_conv_info_uplink_body": {
                            "ext": {
                                "is_from_shortcuts": "0",
                                "push_content_id": "",
                                "ug_advertise_schema": "",
                            },
                            "conversation_id": self.conversation_id,
                            "bot_id": "",
                            "conversation_type": 3,
                        }
                    },
                    "sequence_id": str(uuid.uuid4()),
                    "version": "1",
                },
            )
            ok = response.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} conversation/info: HTTP {response.status_code}")
            return ok
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ conversation/info 异常: {exc}")
            return False

    def _device_dtrait_headers(self) -> Optional[Dict[str, str]]:
        """构造 /im/chain/single 的 x-tt-device-dtrait 头（值 = 设备 encrypted_dtrait）。

        取值优先级：device.encrypted_dtrait 属性 > device.device_info["encrypted_dtrait"]；
        两者均为空时返回 None（不传该头）。
        """
        dtrait = getattr(self.device, "encrypted_dtrait", "") or ""
        if not dtrait:
            info = getattr(self.device, "device_info", None) or {}
            dtrait = info.get("encrypted_dtrait") or ""
        dtrait = str(dtrait)
        if not dtrait:
            return None
        return {"x-tt-device-dtrait": dtrait}

    def get_conversation_history(self, limit: int = 20) -> bool:
        """步骤 3b: 获取单会话历史消息链 (/im/chain/single, cmd=3100)。

        对齐 HAR #886/#899：请求头带 x-tt-device-dtrait（值 = 设备 encrypted_dtrait，
        与 /service/2/dtrait/ 的 encrypted_dtrait 逐字节一致）；设备无该字段时不带。
        """
        if not self.conversation_id:
            return False
        print("\n[步骤 3b] 获取会话历史 (/im/chain/single, cmd=3100)...")
        try:
            response = self.device.call_api(
                method="POST",
                url="/im/chain/single",
                extra_headers=self._device_dtrait_headers(),
                body={
                    "cmd": 3100,
                    "uplink_body": {
                        "pull_singe_chain_uplink_body": {
                            "anchor_index": 1,
                            "option": {"lazy_load_strategy": 0},
                            "evaluate_common_params": "",
                            "ext": {"is_first_page": "1", "has_local_data": "0"},
                            "conversation_type": 3,
                            "limit": limit,
                            "conversation_id": self.conversation_id,
                            "evaluate_ab_params": "",
                            "direction": 1,
                        }
                    },
                    "version": "1",
                    "sequence_id": str(uuid.uuid4()),
                },
            )
            if response.status_code == 200:
                data = response.json()
                downlink = data.get("downlink_body") or {}
                chain_body = downlink.get("pull_singe_chain_downlink_body") or {}
                messages = chain_body.get("messages") or []
                indices = [int(m["index_in_conv"]) for m in messages if m.get("index_in_conv") is not None]
                self.last_message_index = max(indices) if indices else 0
                # 从最新消息（按 index_in_conv 最大值优先）回填 section_id，对齐真机 HAR #14 client_meta.last_section_id
                sec_candidates = [
                    (int(m["index_in_conv"]) if m.get("index_in_conv") is not None else -1, str(m["section_id"]))
                    for m in messages
                    if m.get("section_id")
                ]
                if sec_candidates:
                    sec_candidates.sort(key=lambda item: item[0])
                    self.last_section_id = sec_candidates[-1][1]
                print(
                    f"  ✓ 历史消息数: {len(messages)}, last_message_index: {self.last_message_index}"
                    + (f", last_section_id: {self.last_section_id}" if self.last_section_id else "")
                )
                return True

            print(f"  ✗ 失败: HTTP {response.status_code}")
            return False
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ get_conversation_history 异常: {exc}")
            return False

    def get_action_bar(self) -> bool:
        """步骤 3c: 加载输入框技能栏 (/alice/bot/action_bar_v3/list，对齐 HAR 16.0.0 payload)。"""
        print("\n[步骤 3c] 加载技能栏 (/alice/bot/action_bar_v3/list)...")
        try:
            response = self.device.call_api(
                method="POST",
                url="/alice/bot/action_bar_v3/list",
                body={
                    "language_code": "zh",
                    "bot_id": self.bot_id,
                    "conversation_id": self.conversation_id or "",
                    "instruction_code_version": {},
                },
            )
            ok = response.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} action_bar_v3/list: HTTP {response.status_code}")
            return ok
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ action_bar_v3/list 异常: {exc}")
            return False

    def enter_conversation(self) -> bool:
        """步骤 3d: 上报进入会话 (/im/conversation/in_out, cmd=4210)。"""
        if not self.conversation_id:
            return False
        print("\n[步骤 3d] 上报进房 (/im/conversation/in_out, cmd=4210)...")
        try:
            response = self.device.call_api(
                method="POST",
                url="/im/conversation/in_out",
                body={
                    "cmd": 4210,
                    "uplink_body": {
                        "send_conv_in_uplink_body": {
                            "conversation_type": 3,
                            "conversation_id": self.conversation_id,
                            "local_message_id": str(uuid.uuid4()),
                        }
                    },
                    "version": "1",
                    "sequence_id": str(uuid.uuid4()),
                },
            )
            ok = response.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} enter_conversation: HTTP {response.status_code}")
            return ok
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ enter_conversation 异常: {exc}")
            return False

    def fetch_sec_ts(self) -> bool:
        """调用 /passport/user_info/get_sec_ts/ 获取 bd-ticket-guard-sec-ts 与 bd-ticket-guard-ts（对齐 HAR #99）。"""
        sinr_params = self._build_passport_sinr_params()
        extra_headers = {
            "x-tt-request-tag": "t=0;n=0;s=-1",
            "passport-sdk-version": "5.19.0",
            "passport-sdk-settings": "device_transfer_s_0,device_transfer_ab_0",
            "scene": "0",
            **self.device.build_bd_ticket_guard_headers(
                path="/passport/user_info/get_sec_ts/",
                include_cert=False,
                use_local_ree_v3=True,
            ),
        }
        try:
            resp = self.device.call_api(
                method="POST",
                url="/passport/user_info/get_sec_ts/",
                params=sinr_params,
                body=b"",
                log_service=True,
                content_type="application/x-www-form-urlencoded",
                extra_headers=extra_headers,
            )
            ok = resp.status_code == 200 and bool(getattr(self.device, "badger_sec_ts", ""))
            btg_rsp = {
                k.lower(): v for k, v in (getattr(resp, "headers", None) or {}).items()
                if "ticket-guard" in k.lower() and k.lower() not in ("bd-ticket-guard-sec-ts", "bd-ticket-guard-ts")
            }
            if ok:
                print(f"  ✓ get_sec_ts: s_ts={self.device.badger_sec_ts[:18]}... s_ts_v2={self.device.badger_sec_ts_v2} btg_rsp={btg_rsp}")
            else:
                print(f"  ⚠️ get_sec_ts: HTTP {resp.status_code} (no bd-ticket-guard-sec-ts header, btg_rsp={btg_rsp})")
            return ok
        except Exception as e:
            print(f"  ⚠️ get_sec_ts 请求失败: {e}")
            return False

    def _align_badger_fts(self, payload_b64: str) -> str:
        """把 Badger 载荷最后 3 个 fid（1003/1012/1014）对齐真机取值（默认开启）。

        原生引擎尚未真正修完 fts 1003/1012/1014 之前，默认开启本补丁；
        仅在显式关闭（DouBaoChat(..., align_badger_fts=False) 或类/实例属性置 False）时跳过。

        真机 12-09 / 12-13 (iPhone13,2) 与 12-25 21:04 抓包一致的取值：
          - fid=1003 = {"0": "-1"}（整项折叠；unidbg 当前为展开形态）
          - fid=1012 = 109（unidbg 当前为 1）
          - fid=1014 = "0"（iPhone13,2 真机；unidbg 当前为 "-1"）
        解码→改 fts→用同算法重新封装（ChaCha20 + murmur3 校验 + 新 nonce）。
        """
        if not getattr(self, "align_badger_fts", False):
            return payload_b64
        try:
            import badger_codec as bc
            did = str(self.device.device_id)
            hw = str(self.device.device_type or "iPhone13,2")
            raw, ok, _sh, _ch = bc.decrypt_b64(payload_b64, device_id=did, hw_machine=hw, sid=23)
            if not ok:
                print("  ⚠️ Badger 载荷解码校验失败，跳过 fts 对齐")
                return payload_b64
            obj = json.loads(raw.decode("utf-8"))
            fts = obj.get("fts") or {}
            changed = []
            if fts.get("1003") != {"0": "-1"}:
                fts["1003"] = {"0": "-1"}; changed.append("1003")
            if fts.get("1012") != 109:
                fts["1012"] = 109; changed.append("1012")
            if fts.get("1014") != "0":
                fts["1014"] = "0"; changed.append("1014")
            obj["fts"] = fts
            if not changed:
                return payload_b64
            new_b64 = bc.encrypt_b64(
                json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
                device_id=did, hw_machine=hw, sid=23,
            )
            print(f"  ✓ Badger fts 对齐: {changed} (1003={fts['1003']}, 1012={fts['1012']}, 1014={fts['1014']})")
            return new_b64
        except Exception as exc:  # noqa: BLE001
            print(f"  ⚠️ Badger fts 对齐异常（用原载荷）: {exc}")
            return payload_b64

    def _fetch_badger_payload_from_sign_service(self) -> Optional[str]:
        """向签名服原生引擎请求 badger_payload_data（encryptDtraitWithType）。

        前置：设备需含 dtrait_pk1/pk2（设备文件或档案回填）。无 pk 或签名服
        不可用/未就绪时返回 None，由调用方显式打印跳过原因。

        副作用：成功时把响应的原生 signal 写入 self.device.badger_signal，
        供 report_dtrait_sinr 作为 badger_signal 字段原样发送。
        """
        pk1, pk2 = self.device.dtrait_pk1, self.device.dtrait_pk2
        if not pk1 or not pk2:
            return None
        if not getattr(self.device, "badger_sec_ts", ""):
            self.fetch_sec_ts()
        params: dict = {
            "deviceId": self.device.device_id,
            "timeoutMs": 15000,
            "pk1Override": pk1,
            "pk2Override": pk2,
            # 显式 Badger 链：不传时默认落 type=0(bind-dtrait)，其 bdinstall_payload_data
            # 不是 sinr 信封，不作为 badger_payload_data 发送。未就绪服务端返回 501。
            "scene": "23",
            "type": 0,
        }
        sec_ts = getattr(self.device, "badger_sec_ts", "")
        sec_ts_v2 = int(getattr(self.device, "badger_sec_ts_v2", 0) or 0)
        sec_ts_at = float(getattr(self.device, "_badger_sec_ts_at", 0.0) or 0.0)
        if sec_ts:
            params["secTs"] = sec_ts
            if sec_ts_v2 > 0:
                elapsed = max(0, int(time.time() - sec_ts_at)) if sec_ts_at > 0 else 0
                params["secTsV2"] = sec_ts_v2 + elapsed
        # 显式传版本号，对齐服务端 bPk1Ver/bPk2Ver 兜底（引擎内部默认 "a0"/"b0"，
        # 传出来保证与设备文件一致，避免多实例场景下内存状态脏写）。
        dev_info = getattr(self.device, "device_info", None) or {}
        pk1_ver = getattr(self.device, "dtrait_pk1_version", None) or dev_info.get("dtrait_pk1_version")
        pk2_ver = getattr(self.device, "dtrait_pk2_version", None) or dev_info.get("dtrait_pk2_version")
        if pk1_ver:
            params["pk1Version"] = str(pk1_ver)
        if pk2_ver:
            params["pk2Version"] = str(pk2_ver)
        dtrait_ver = dev_info.get("dtrait_version")
        if dtrait_ver is not None and str(dtrait_ver).strip() != "":
            params["dtraitVersion"] = str(dtrait_ver).strip()
        gf_cfg = dev_info.get("gf_config") or dev_info.get("gfConfig") or ""
        if gf_cfg:
            params["gfConfig"] = str(gf_cfg)
        self._badger_signal_invalid = False
        try:
            resp = self._post_sign_service(
                "/api/enhanced/dtrait/generate",
                params=params,
                timeout=30,
            )
            if resp.status_code != 200:
                print(f"  ⚠️ dtrait/generate HTTP {resp.status_code}: {resp.text[:200]}")
                return None
            data = resp.json() or {}
            # 仅接受 Badger 链字段；bdinstall_payload_data(type=0) 不是 sinr 信封，故意不读。
            if data.get("bdinstall_payload_data") and not data.get("badger_payload_data"):
                print("  ⚠️ dtrait/generate 返回 bdinstall_payload_data(type=0 绑定链)，"
                      "非 sinr badger_payload_data，跳过发送")
                return None
            payload = data.get("badger_payload_data")
            if payload:
                # fts 对齐默认开启（原生引擎未修完 1003/1012/1014 前保持）；显式关闭时跳过。
                if getattr(self, "align_badger_fts", True):
                    payload = self._align_badger_fts(payload)
                self.device.badger_payload_data = payload
                if isinstance(getattr(self.device, "device_info", None), dict):
                    self.device.device_info["badger_payload_data"] = payload
                # 保存原生回调 signal：仅 int(raw_signal) > 0 时采信写入 badger_signal；
                # 若返回 "0"（或 <=0），打印明确警告且标记失效，防止发送阶段静默伪造时间戳导致与载荷内嵌 signal 冲突。
                raw_signal = data.get("signal")
                if raw_signal is not None and str(raw_signal).strip() != "":
                    try:
                        parsed_signal = int(raw_signal)
                    except (ValueError, TypeError):
                        parsed_signal = None
                        print(f"  ⚠️ dtrait/generate 返回非整型 signal={raw_signal!r}，忽略")
                    if parsed_signal is not None:
                        if parsed_signal > 0:
                            self.device.badger_signal = parsed_signal
                            if isinstance(getattr(self.device, "device_info", None), dict):
                                self.device.device_info["badger_signal"] = parsed_signal
                        else:
                            self._badger_signal_invalid = True
                            print(
                                f"  ⚠️ dtrait/generate 返回无效 signal={raw_signal!r}（<=0），"
                                "不写入 badger_signal，发送阶段将拒绝伪造时间戳覆盖"
                            )
            return payload
        except Exception as e:
            print(f"  ⚠️ dtrait/generate 请求失败: {e}")
            return None

    def report_dtrait_sinr(self, badger_payload_data: Optional[str] = None) -> bool:
        """步骤 3e: 发消息后特征上报 (/passport/dtrait/sinr/，需有效 badger_payload_data)。对齐 HAR #15。

        对齐 HAR #15：表单三字段 badger_payload_data/badger_scene=23/badger_signal
        (毫秒时间戳)，body 须 URL 编码；extra 带 x-tt-request-tag=t=0;n=0;s=1 及
        build_bd_ticket_guard_headers() 已有项（client-cert/server-cert-sn/req_sign_ree
        需 TEE/App Attest，设备文件有同名字段才带，无则省略）。
        载荷优先级：显式参数 > 设备 badger_payload_data > 签名服原生生成；全无则
        打印明确跳过原因并返回 False。
        """
        print("\n[步骤 3e] 特征上报 (/passport/dtrait/sinr/)...")
        self._badger_signal_invalid = False
        now_ms = int(time.time() * 1000)
        cached_signal = int(getattr(self.device, "badger_signal", 0) or 0)
        max_age_ms = int(getattr(self, "badger_signal_max_age_ms", 120_000) or 120_000)
        if badger_payload_data:
            payload = badger_payload_data
        else:
            cached_payload = self.device.badger_payload_data
            signal_stale = (
                bool(cached_payload)
                and (cached_signal <= 0 or abs(now_ms - cached_signal) > max_age_ms)
            )
            if not cached_payload or signal_stale:
                if signal_stale:
                    age_s = (now_ms - cached_signal) / 1000.0 if cached_signal > 0 else -1.0
                    print(
                        f"  ℹ️ 缓存 badger_signal 已过期 (age={age_s:.1f}s > {max_age_ms/1000:.0f}s)，"
                        "尝试向签名服刷新 badger_payload_data..."
                    )
                fresh = self._fetch_badger_payload_from_sign_service()
                payload = fresh or cached_payload
            else:
                payload = cached_payload
        if not payload:
            print("  ⚠️ 跳过 dtrait/sinr：无 badger_payload_data（设备文件未提供，"
                  "且未能从签名服 dtrait/generate 生成——需 dtrait_pk1/pk2 且引擎就绪）")
            return False
        if self._badger_signal_invalid:
            print(
                "  ⚠️ 跳过 dtrait/sinr：签名服返回的 signal=0 无效，"
                "不以当前时间戳伪造 badger_signal 以免与载荷内嵌 signal 冲突"
            )
            return False
        # badger_signal 必须使用载荷生成时的原生回调 signal（>0），不以 time.time() 静默覆盖无效 0 值；
        # 仅在显式传参/旧设备文件未携带 signal 字段的兼容路径才回退当前毫秒时间。
        saved_signal = int(getattr(self.device, "badger_signal", 0) or 0)
        effective_signal = saved_signal if saved_signal > 0 else int(time.time() * 1000)
        body = urllib.parse.urlencode({
            "badger_payload_data": payload,
            "badger_scene": "23",
            "badger_signal": str(effective_signal),
        })
        extra_headers = {
            "x-tt-request-tag": "t=0;n=0;s=1",
            "x-ss-dp": "482431",
            # HAR #15/#126 sinr 专属：passport-sdk-sign + passport-sdk-settings 带 x-tt-token 后缀
            # （其余接口的 passport-sdk-settings 只有前两项，因此此处覆写而非改全局常量）
            "passport-sdk-sign": "x-tt-token",
            "passport-sdk-settings": "device_transfer_s_0,device_transfer_ab_0,x-tt-token",
            **self.device.build_bd_ticket_guard_headers(
                path="/passport/dtrait/sinr/",
                include_cert=True,
                use_local_ree_v3=True,
            ),
        }
        # HAR #15 sinr 专属 query：13 个缺失键（与 get_sec_ts 共用 _build_passport_sinr_params）。
        # 同时用 log_service=True 去掉 flow_im_arch/is_retry 与 x-omni-request/doubao_device_*
        # 头（HAR #15 sinr 均无），补齐后与 HAR #15 的 62 个唯一 query 键一致。
        sinr_params = self._build_passport_sinr_params()
        try:
            response = self.device.call_api(
                method="POST",
                url="/passport/dtrait/sinr/",
                params=sinr_params,
                body=body,
                log_service=True,
                content_type="application/x-www-form-urlencoded",
                extra_headers=extra_headers,
            )
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ dtrait/sinr 请求异常: {exc}")
            return False
        try:
            resp_json = response.json()
        except Exception:
            resp_json = None
        detail = ""
        if isinstance(resp_json, dict):
            detail = f" {resp_json}".strip()[:200]
        # 仅 HTTP 200 不足以判定成功：服务端可能返回 200 + message="error" +
        # data.error_code=-2（decode_fail，badger_payload_data 解不开）。必须三者同时满足。
        data_obj = resp_json.get("data") if isinstance(resp_json, dict) else None
        err_code = data_obj.get("error_code") if isinstance(data_obj, dict) else None
        ok = (
            response.status_code == 200
            and isinstance(resp_json, dict)
            and resp_json.get("message") == "success"
            and err_code == 0
        )
        btg_rsp = {
            k.lower(): v for k, v in (getattr(response, "headers", None) or {}).items()
            if "ticket-guard" in k.lower()
        }
        btg_note = f" btg_rsp={btg_rsp}" if btg_rsp else ""
        print(f"  {'✓' if ok else '⚠️'} dtrait/sinr: HTTP {response.status_code}{detail}{btg_note}")
        return ok

    def report_thinkmode_memory(
        self,
        mode: str = "fast",
        reasoning_effort: Optional[int] = None,
        model_item_key: Optional[str] = None,
        mode_id: Optional[str] = None,
        agent_mode: Optional[int] = None,
    ) -> bool:
        """步骤 4b: 伴随上报思考模式记忆 (/alice/slot/action_bar_v3/thinkmode_memory_report)。"""
        cfg = resolve_chat_mode(
            mode=mode,
            reasoning_effort=reasoning_effort,
            model_item_key=model_item_key,
            mode_id=mode_id,
            agent_mode=agent_mode,
        )
        try:
            response = self.device.call_api(
                method="POST",
                url="/alice/slot/action_bar_v3/thinkmode_memory_report",
                body={
                    "conversation_source": 1,
                    "memory_item": {
                        "model_reasoning_effort": cfg["reasoning_effort"],
                        "agent_mode": cfg["agent_mode"],
                        "selection_mode": "model",
                        "mode_id": cfg["mode_id"],
                        "model_item": {
                            "item_id": cfg["model_item_key"],
                            "model_item_key": cfg["model_item_key"],
                        },
                    },
                    "behavior_source": 2,
                },
            )
            return response.status_code == 200
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ thinkmode_memory_report 异常: {exc}")
            return False

    def send_message(
        self,
        message_text: str,
        need_create_conversation: Optional[bool] = None,
        mode: str = "fast",
        need_deep_think: Optional[int] = None,
        reasoning_effort: Optional[int] = None,
        model_item_key: Optional[str] = None,
        mode_id: Optional[str] = None,
        agent_mode: Optional[int] = None,
        clear_context: Optional[bool] = None,
    ) -> SSEResult:
        """步骤 4: 发送消息并按 SSE 状态机流式解析响应 (/chat/completion)，支持 fast / deep / expert 模式。"""
        cfg = resolve_chat_mode(
            mode=mode,
            need_deep_think=need_deep_think,
            reasoning_effort=reasoning_effort,
            model_item_key=model_item_key,
            mode_id=mode_id,
            agent_mode=agent_mode,
        )
        print(
            f"\n[步骤 4] 发送消息 (/chat/completion SSE, mode={mode}, "
            f"key={cfg['model_item_key']}, ndt={cfg['need_deep_think']}, effort={cfg['reasoning_effort']}): {message_text}"
        )

        create_conv = (self.conversation_id is None) if need_create_conversation is None else need_create_conversation
        if clear_context is None:
            effective_clear_ctx = bool(create_conv or self.last_message_index <= 0)
        else:
            effective_clear_ctx = bool(clear_context)
        conv_id = self.conversation_id or str(int(time.time() * 1000000))[-18:]
        local_message_id = str(uuid.uuid4()).upper()
        block_id = str(uuid.uuid4()).upper()
        now_ms = int(time.time() * 1000)
        _onboarding = bool(os.environ.get("DOUBAO_CHAT_ONBOARDING_SCENE"))
        _msg_scene = "onboarding_first_met" if _onboarding else "keyboard"
        _ext_source = "onboarding_first_met_sug" if _onboarding else ""
        _ext_recommend = "first_met" if _onboarding else ""
        _ext_douyin = "1" if _onboarding else "0"
        _ext_tts = "1" if _onboarding else "0"

        chat_request = {
            "chat_ability": {
                "ability_param": "",
                "ability_type": 0,
            },
            "ext": {
                "commerce_credit_config_enable": "0",
                "send_message_scene": _msg_scene,
                "tts": _ext_tts,
                "agent_mode": str(cfg["agent_mode"]),
                "is_app_background": "0",
                "wiki": "2",
                "create_time_ms": str(now_ms),
                "media_player_business_scene": "",
                "need_deep_think": str(cfg["need_deep_think"]),
                "need_net_search": "0",
                "media_search_type": "1",
                "is_luna_installed": "0",
                "search_engine_type": "4",
                "answer_with_suggest": "1",
                "is_douyin_installed": _ext_douyin,
                "record_status": "1",
                # HAR #14 补齐：click_clear_context / delay_request_interval_ms /
                # prompt_type / recommend_from / source（keyboard 场景值，非 onboarding 专属）
                "click_clear_context": "true" if effective_clear_ctx else "false",
                "delay_request_interval_ms": "",
                "prompt_type": "multi_one_line",
                "recommend_from": _ext_recommend,
                "source": _ext_source,
            },
            "user_context": [],
            "client_meta": {
                "scene_type": 0,
                "biz_type": "",
                "history_message_list": [],
                "last_section_id": self.last_section_id or "",
                "conversation_id": conv_id,
                "bot_id": self.bot_id,
                "last_message_index": self.last_message_index,
                # 对齐 HAR #14：local_permissions 8 项（iOS 权限名，status=3 已授权）
                "local_permissions": [
                    {"status": 3, "permission_name": "ACCESS_BACKGROUND_LOCATION"},
                    {"status": 3, "permission_name": "RECORD_AUDIO"},
                    {"status": 3, "permission_name": "CALENDAR"},
                    {"status": 3, "permission_name": "ACCESS_FINE_LOCATION"},
                    {"status": 3, "permission_name": "ACCESS_COARSE_LOCATION"},
                    {"status": 3, "permission_name": "WRITE_CONTACTS"},
                    {"status": 3, "permission_name": "BLUETOOTH"},
                    {"status": 3, "permission_name": "CAMERA"},
                ],
            },
            "option": {
                "agent_mode": cfg["agent_mode"],
                "is_replace": False,
                "conversation_init_option": {
                    "need_ack_conversation": True,
                    "independent_sites": [],
                },
                "edit_query_id": [],
                "from_suggest": False,
                "prompt_modification": "",
                "no_replace_for_regen": False,
                "regen_instruction": "",
                "shared_app_name": "",
                "answer_with_suggest": True,
                "select_text_action": "",
                "sse_recv_event_options": {
                    "support_chunk_delta": True,
                },
                "aggregate_params": {
                    "agent_mode": str(cfg["agent_mode"]),
                    "reasoning_effort": str(cfg["reasoning_effort"]),
                    "mode_id": cfg["mode_id"],
                    "model_item_key": cfg["model_item_key"],
                },
                "model_config": {
                    "additional_list": [],
                    "model_extra_params": {},
                    "reasoning_effort": cfg["reasoning_effort"],
                    "model_item_key": cfg["model_item_key"],
                },
                "need_deep_think": cfg["need_deep_think"],
                "need_create_conversation": create_conv,
                "message_from": 0,
                "is_audio": False,
                "history_messages": [],
                "is_regen": False,
                "unique_key": "0_" + str(uuid.uuid4()),
                "send_message_scene": _msg_scene,
                "create_time_ms": now_ms,
                "conversation_init_ext": {},
                "start_seq": 0,
                "click_clear_context": effective_clear_ctx,
                "regen_query_id": [],
                "resend_for_regen": False,
                "disable_sse_cache": False,
                "collect_id": "",
                "support_lazy_fetch_stream": True,
                "ab_launch_only": False,
                "is_from_click_option": False,
                "is_from_click_softlink": False,
                "is_eligible_for_intro_offer": True,
                "general_task_param": {
                    "action": 0,
                    "thread_local_message_id": [],
                    "skill_selections": [],
                    "selected_skills": [],
                    "source_type": 1,
                    "agent_task_param": {
                        "local_app_id": "",
                        "runtime_type": 0,
                        "workspace": "",
                        "local_device_id": "",
                        "folder_name": "",
                        "device_name": "",
                    },
                    "server_do_compare": True,
                    "project_id": "",
                },
                "banner_send_ext": {},
                "dora_vision_info": "",
                "connector_info_list": [],
                "related_deleted_message_ids": {},
                "append_system_prompts": [],
                "lark_mention": False,
                "permission_interact": 0,
                "user_ug_source_info": {},
            },
            "messages": [
                {
                    "message_status": 0,
                    "content_block": [
                        {
                            "is_finish": True,
                            "content": {
                                # 对齐 HAR #14：text_block 仅 text + text_block_scene
                                "text_block": {
                                    "text": message_text,
                                    "text_block_scene": 0,
                                },
                            },
                            "meta_info": [],
                            "block_id": block_id,
                            "block_type": 10000,
                            "append_fields": [],
                            "parent_id": "",
                        }
                    ],
                    "local_message_id": local_message_id,
                    "message_specific_ext": {
                        "before_content_type": 1,
                    },
                }
            ],
        }

        # 最新真机 16.3.0 成功对话 guest2104（id=1022）实测带全部 6 个 bd-ticket-guard 头与 x-ss-dp；
        # 对照 12-09 16.0.0 HAR #14 成功首聊不带任何 bd-ticket-guard-* 头也不带 x-ss-dp（A/B 开关对齐）。
        if os.environ.get("DOUBAO_CHAT_NO_BTG"):
            chat_btg_headers = {}
        else:
            chat_btg_headers = self.device.build_bd_ticket_guard_headers(
                path="/chat/completion",
                include_cert=False,
                use_local_ree_v3=True,
            )
        try:
            response = self.device.call_api(
                method="POST",
                url="/chat/completion",
                body=chat_request,
                stream=True,
                timeout=60,
                extra_headers=chat_btg_headers or None,
            )
        except requests.RequestException as exc:
            err = SSEResult(error=f"请求异常: {exc}", error_type="request_exception")
            print(f"  ✗ 失败: {err.error}")
            return err

        try:
            print(f"  响应状态: HTTP {response.status_code}")

            if response.status_code != 200:
                err_body = _read_limited_error_body(response, max_bytes=4096)
                err = SSEResult(
                    error=f"HTTP {response.status_code}: {err_body[:300]}",
                    error_code=response.status_code,
                    error_type="http_error",
                )
                print(f"  ✗ 失败: {err.error}")
                return err

            # decode_unicode=False：响应头无 charset 时 requests 会按 ISO-8859-1 解码，
            # 导致中文 error_msg 变乱码；交给 parse_sse_stream 统一按 UTF-8 解码。
            try:
                sse_result = parse_sse_stream(response.iter_lines(decode_unicode=False))
            except requests.RequestException as exc:
                sse_result = SSEResult(error=f"SSE 流读取异常: {exc}", error_type="stream_exception")
        finally:
            close_fn = getattr(response, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass

        if sse_result.conversation_id:
            self.conversation_id = sse_result.conversation_id
        if sse_result.section_id:
            self.last_section_id = sse_result.section_id
        if sse_result.last_message_index is not None:
            self.last_message_index = sse_result.last_message_index
        if sse_result.badge_count is not None:
            self.read_badge_count = sse_result.badge_count

        if sse_result.mode_downgraded or sse_result.mode_downgrade_scene:
            print(
                f"  ⚠️ 检测到对话模式被降级: scene={sse_result.mode_downgrade_scene!r}, "
                f"reason={sse_result.mode_downgrade_reason!r}, model_id={sse_result.model_id!r}"
            )

        if sse_result.error:
            print(f"  ✗ SSE 错误: {sse_result.error}")
        else:
            extra_info = ""
            if sse_result.mode_downgrade_scene:
                extra_info += f", downgrade={sse_result.mode_downgrade_scene}"
            if sse_result.model_id:
                extra_info += f", model_id={sse_result.model_id}"
            print(f"  ✓ SSE 完成: events={sse_result.event_counts}{extra_info}")
            if sse_result.thinking:
                print(f"  思考预览: {sse_result.thinking[:200]}")
            if sse_result.text:
                print(f"  回复预览: {sse_result.text[:300]}")

        return sse_result

    def leave_conversation(self) -> bool:
        """步骤 5a: 上报离开会话 (/im/conversation/in_out, cmd=4200)。"""
        if not self.conversation_id:
            return False
        print("\n[步骤 5a] 上报离场 (/im/conversation/in_out, cmd=4200)...")
        try:
            response = self.device.call_api(
                method="POST",
                url="/im/conversation/in_out",
                body={
                    "cmd": 4200,
                    "uplink_body": {
                        "send_conv_out_uplink_body": {
                            "conversation_type": 3,
                            "conversation_id": self.conversation_id,
                            "local_message_id": str(uuid.uuid4()),
                        }
                    },
                    "version": "1",
                    "sequence_id": str(uuid.uuid4()),
                },
            )
            ok = response.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} leave_conversation: HTTP {response.status_code}")
            return ok
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ leave_conversation 异常: {exc}")
            return False

    def mark_conversation_read(self) -> bool:
        """步骤 5b: 标记会话已读 (/im/message/mark_conv_read, cmd=2100)。"""
        if not self.conversation_id:
            return False
        print("\n[步骤 5b] 标记已读 (/im/message/mark_conv_read, cmd=2100)...")
        read_index = max(self.last_message_index, self.read_badge_count)
        try:
            response = self.device.call_api(
                method="POST",
                url="/im/message/mark_conv_read",
                body={
                    "cmd": 2100,
                    "uplink_body": {
                        "mark_conv_read_uplink_body": {
                            "read_badge_count": self.read_badge_count,
                            "read_index": read_index,
                            "conversation_id": self.conversation_id,
                            "conversation_type": 3,
                        }
                    },
                    "sequence_id": str(uuid.uuid4()),
                    "version": "1",
                },
            )
            ok = response.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} mark_conv_read: HTTP {response.status_code}")
            return ok
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ mark_conv_read 异常: {exc}")
            return False

    def refresh_recent_conversations(self) -> bool:
        """步骤 5c: 刷新最近会话列表 (/im/chain/recent_conv, cmd=3200)。"""
        print("\n[步骤 5c] 刷新会话摘要 (/im/chain/recent_conv, cmd=3200)...")
        try:
            response = self.device.call_api(
                method="POST",
                url="/im/chain/recent_conv",
                body={
                    "cmd": 3200,
                    "uplink_body": {
                        "pull_recent_conv_chain_uplink_body": {
                            "option": {
                                "exclude_archive": False,
                                "lazy_load_strategy": 0,
                                "only_archive": False,
                            },
                            "coco_only": False,
                            "limit_conv_version": 0,
                            "api_version": 1,
                            "limit": 10,
                            "direction": 3,
                            "conv_version": 0,
                            "message_count_per_conv": 5,
                            "need_bot": True,
                        }
                    },
                    "version": "1",
                    "sequence_id": str(uuid.uuid4()),
                },
            )
            ok = response.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} recent_conv: HTTP {response.status_code}")
            return ok
        except (requests.RequestException, ValueError) as exc:
            print(f"  ⚠️ recent_conv 异常: {exc}")
            return False

    def chat(
        self,
        message: str,
        close_after: bool = True,
        mode: str = "fast",
        need_deep_think: Optional[int] = None,
        reasoning_effort: Optional[int] = None,
        model_item_key: Optional[str] = None,
        mode_id: Optional[str] = None,
        agent_mode: Optional[int] = None,
        skip_dtrait_sinr: bool = False,
        sinr_wait_seconds: float = 0.0,
        retry_on_710022002_delay: float = 0.0,
        clear_context: Optional[bool] = None,
    ) -> SSEResult:
        """执行完整的 16.0.0 对话闭环（支持 fast / deep / expert 模式）。"""
        print("=" * 80)
        print(f"豆包 16.0.0 完整对话流程 (mode={mode})")
        print("=" * 80)

        self.get_bot_list()
        if self.get_conversation_main():
            self.get_conversation_info()
            self.get_conversation_history()
            self.get_action_bar()
            self.enter_conversation()
        # HAR 时序（entries 按 startedDateTime 升序）：#15 dtrait sinr 05:08:54.206
        # 在 #14 chat 05:08:55.247 之前约 1s，#13 thinkmode_memory_report 05:08:55.409 同期偏后。
        # 故顺序：sinr -> (可选等待异步放行窗口) -> chat -> thinkmode。
        sinr_ok = False
        if not skip_dtrait_sinr:
            sinr_ok = self.report_dtrait_sinr()
            if sinr_ok and sinr_wait_seconds > 0:
                print(f"  ⏳ sinr 上报成功，等待 {sinr_wait_seconds:.1f}s 异步放行窗口...")
                time.sleep(sinr_wait_seconds)

        effective_clear_ctx = clear_context
        if effective_clear_ctx is None and not close_after:
            effective_clear_ctx = False

        result = self.send_message(
            message,
            mode=mode,
            need_deep_think=need_deep_think,
            reasoning_effort=reasoning_effort,
            model_item_key=model_item_key,
            mode_id=mode_id,
            agent_mode=agent_mode,
            clear_context=effective_clear_ctx,
        )
        if (
            retry_on_710022002_delay > 0
            and result.error
            and "710022002" in str(result.error)
        ):
            print(f"  ⏳ 首次对话命中 710022002，等待 {retry_on_710022002_delay:.1f}s 后重试一次...")
            time.sleep(retry_on_710022002_delay)
            result = self.send_message(
                message,
                mode=mode,
                need_deep_think=need_deep_think,
                reasoning_effort=reasoning_effort,
                model_item_key=model_item_key,
                mode_id=mode_id,
                agent_mode=agent_mode,
                clear_context=effective_clear_ctx,
            )
        self.report_thinkmode_memory(
            mode=mode,
            reasoning_effort=reasoning_effort,
            model_item_key=model_item_key,
            mode_id=mode_id,
            agent_mode=agent_mode,
        )

        if close_after:
            self.leave_conversation()
            self.mark_conversation_read()
            self.refresh_recent_conversations()

        print("=" * 80)
        print("✅ 对话闭环结束" if not result.error else f"⚠️ 对话结束（含错误: {result.error}）")
        print("=" * 80)
        return result


def main() -> int:
    ap = argparse.ArgumentParser(description="豆包 16.0.0 完整对话 CLI（支持快速 / 深度思考 / 专家模式）")
    ap.add_argument("--device-file", default="../data/devices/device_2187372535750112.json", help="设备 JSON 文件路径")
    ap.add_argument("--sign-service", default="http://127.0.0.1:9999", help="unidbg 签名服务地址")
    ap.add_argument("--proxy", default=None, help="出口代理（如 auto / socks5h://ip:port）")
    ap.add_argument("--message", default="你好，请简单介绍一下你自己", help="发送的消息内容")
    ap.add_argument("--mode", choices=sorted(CHAT_MODE_PRESETS.keys()), default="fast", help="对话模式：fast / deep / expert")
    ap.add_argument("--need-deep-think", type=int, default=None, help="可选覆盖 need_deep_think")
    ap.add_argument("--reasoning-effort", type=int, default=None, help="可选覆盖 reasoning_effort (3/4/5)")
    ap.add_argument("--model-item-key", default=None, help="可选覆盖 model_item_key (0=快速, 3=专家)")
    ap.add_argument("--mode-id", default=None, help="可选覆盖 mode_id")
    ap.add_argument("--agent-mode", type=int, default=None, help="可选覆盖 agent_mode")
    ap.add_argument("--skip-sinr", action="store_true", help="跳过 dtrait/sinr 上报")
    ap.add_argument("--align-badger-fts", action="store_true",
                    help="兼容旧参数（Badger fts 1003/1012/1014 硬补丁默认已开启）")
    ap.add_argument("--no-align-badger-fts", action="store_true",
                    help="关闭 Badger fts 1003/1012/1014 硬补丁（仅对照诊断用）")
    ap.add_argument("--no-close", action="store_true", help="跳过离场/已读/刷新会话收尾步骤")
    args = ap.parse_args()

    dev = DouBaoDevice(device_file=args.device_file, sign_service=args.sign_service, proxy=args.proxy)
    chat = DouBaoChat(dev, align_badger_fts=not args.no_align_badger_fts)
    res = chat.chat(
        args.message,
        close_after=not args.no_close,
        mode=args.mode,
        need_deep_think=args.need_deep_think,
        reasoning_effort=args.reasoning_effort,
        model_item_key=args.model_item_key,
        mode_id=args.mode_id,
        agent_mode=args.agent_mode,
        skip_dtrait_sinr=args.skip_sinr,
    )
    print(json.dumps({
        "finished": res.finished,
        "error": res.error,
        "error_code": res.error_code,
        "error_type": res.error_type,
        "conversation_id": res.conversation_id or chat.conversation_id,
        "reply_message_id": res.reply_message_id,
        "model_id": res.model_id,
        "is_pro": res.is_pro,
        "mode_downgraded": res.mode_downgraded,
        "mode_downgrade_scene": res.mode_downgrade_scene,
        "mode_downgrade_reason": res.mode_downgrade_reason,
        "thinking": res.thinking,
        "text": res.text,
    }, ensure_ascii=False, indent=2))
    return 0 if (res.finished and not res.error) else 1


if __name__ == "__main__":
    raise SystemExit(main())
