#!/usr/bin/env python3
"""
豆包 16.0.0 完整端到端流程（首次打开 -> 对话结束）

对齐真机抓包 api-normal.doubao.com_2026_12_09_13_09_33.har：
1. 设备注册 (/service/2/device_register/, tt_data=a + ttEncrypt + 原始字节签名；或加载已有有效设备文件)
2. 日志配置与埋点上报 (/service/2/log_settings/, /service/2/app_alert_check/, /service/2/app_log/,
   /service/3/device_sdk/stats_collect/ @ log.snssdk.com)
3. 配置与策略拉取 (settings-api.doubao.com, abtest-ch.snssdk.com, security.snssdk.com)
4. 16.0.0 核心启动模块 (/alice/user/launch/core, /alice/basic/launch, /alice/im/launch, /alice/audio/launch)
5. 创意与用户配置预热 (/alice/user/config/pull, /creativity/new_user_landing)
6. 完整会话闭环 (via DouBaoChat: bot_list -> conversation/main -> info -> chain/single -> in_out进房
   -> /chat/completion SSE 流式解析 -> thinkmode_memory_report -> in_out离场 -> mark_conv_read -> recent_conv)
"""

import argparse
import base64
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import random
import re
import requests
import secrets
import string
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from doubao_chat_complete import DouBaoChat, SSEResult
from doubao_device_manager import DEFAULT_BASE_URL, V16_BUILD_META, DouBaoDevice, resolve_proxy

APP_LOG_BASE_URL = "https://log.doubao.com"
STATS_COLLECT_BASE_URL = "https://log.snssdk.com"
# stats_collect 在 app_log 49 个通用 Query 参数基础上额外携带的 10 个参数（对齐 HAR #43）
STATS_COLLECT_EXTRA_PARAMS = {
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
}
APP_LOG_APP_VERSION = "16.0.0.47"
APP_LOG_VERSION_MINOR = "16000047"
DEFAULT_IDFA = "00000000-0000-0000-0000-000000000000"


def current_app_log_app_version() -> str:
    """动态返回当前 profile 对应的 app_log app_version（16.0.0.47 / 16.3.0.45）。"""
    ver = str(V16_BUILD_META.get("app_version") or "16.0.0")
    build = str(V16_BUILD_META.get("build_number") or "16000047")
    tail = build[-2:] if len(build) >= 2 else "47"
    return f"{ver}.{tail}"


def current_app_log_version_minor() -> str:
    """动态返回当前 profile 对应的 app_log app_version_minor（16000047 / 16030045）。"""
    return str(V16_BUILD_META.get("update_version_code") or APP_LOG_VERSION_MINOR)

# stats_collect 的请求体并不是 JSON：真机发送 gzip(base64(BDInstall dtrait 二进制帧))。
# 在本工程尚未实现原生 dtrait 帧生成前，用 HAR #43 导出的帧作为引导（服务端只校验帧格式，
# 不校验帧内设备身份，返回的 response.data 是加密的 GF 采集配置）。
STATS_COLLECT_DTRAIT_FRAME_FILE = Path(__file__).resolve().parent.parent / "data/captured/stats_collect_dtrait_b64.txt"
# HAR #46 fetch_config=true 阶段的 Sword 帧（836B 原二进制帧的 base64）。帧内不含
# device_id 等明文标识（swordData 加密信封），与 #43 静态帧相比无老设备明文指纹，
# 故两段式第一段可直接复用作 fetch_config 引导；第二段仍无原生 Sword 生成器。
STATS_COLLECT_FETCH_CONFIG_FILE = (
    Path(__file__).resolve().parent.parent / "data/captured/stats_collect_fetch_config_b64.txt"
)


def load_stats_collect_dtrait_body() -> Optional[str]:
    """读取 stats_collect 引导用 dtrait 帧（base64 文本），可用环境变量覆盖路径。"""
    path = Path(os.environ.get("STATS_COLLECT_DTRAIT_FILE") or STATS_COLLECT_DTRAIT_FRAME_FILE)
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def load_stats_collect_fetch_config_body() -> Optional[str]:
    """读取 stats_collect 第一段 fetch_config=true 的 Sword 帧（HAR #46 导出）。"""
    path = Path(
        os.environ.get("STATS_COLLECT_FETCH_CONFIG_FILE") or STATS_COLLECT_FETCH_CONFIG_FILE
    )
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def random_ascii(length: int) -> str:
    """生成指定长度的 ASCII 随机串。"""
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def new_tracker_key_iv() -> Tuple[str, str]:
    """按 iOS BDTrackerConfigHolder init (0x1001d09f4-0x1001d0a80) 生成进程级 key/iv。

    Grace 16.0.0 实际调用 [[NSUUID UUID] UUIDString] 分别截取前 32 位与前 16 位
    （带连字符大写 UUID），并在单次进程生命周期内由 log_settings 与全部 app_log 复用。
    """
    return str(uuid.uuid4()).upper()[:32], str(uuid.uuid4()).upper()[:16]


def decrypt_app_log_response(resp: Any, key: str, iv: str) -> Dict[str, Any]:
    """解密 log_settings / app_log 响应：AES-256-CBC(PKCS#7) + 可选 GZIP + JSON。"""
    raw = resp.content or b""
    if not raw:
        raise ValueError("响应体为空")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass

    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:  # pragma: no cover - 环境依赖
        raise RuntimeError("响应解密需要 cryptography：pip install cryptography") from exc

    key_bytes, iv_bytes = key.encode("ascii"), iv.encode("ascii")
    if len(key_bytes) != 32 or len(iv_bytes) != 16:
        raise ValueError(f"非法 key/iv 长度: key={len(key_bytes)}, iv={len(iv_bytes)}")
    decryptor = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).decryptor()
    plain = decryptor.update(raw) + decryptor.finalize()
    pad = plain[-1]
    if 1 <= pad <= 16 and plain.endswith(bytes([pad]) * pad):
        plain = plain[:-pad]
    if plain[:2] == b"\x1f\x8b":
        plain = gzip.decompress(plain)
    return json.loads(plain.decode("utf-8"))


class DouBaoFullFlow:
    """豆包 16.0.0 从首次打开到对话结束的完整流程。"""

    def __init__(
        self,
        sign_service: str = "http://127.0.0.1:9999",
        device_file: Optional[str] = None,
        base_url: str = DEFAULT_BASE_URL,
        proxy: Optional[str] = None,
        allow_static_stats_collect_frame: bool = False,
        stats_collect_delay_seconds: Optional[float] = None,
        pin_proxy: bool = False,
    ):
        self.sign_service = sign_service
        self.device_file = device_file
        self.base_url = base_url.rstrip("/")
        self._proxy = proxy
        self.pin_proxy = bool(pin_proxy)
        # stats_collect 下发的加密 GF 采集配置（base64），供 dtrait 生成使用
        self._stats_collect_gf_config: Optional[str] = None
        # 是否允许在缺少原生 Sword 帧时回退 HAR #43 静态引导帧（注意：静态帧内含老设备指纹）
        # P1-7：默认关闭，仅在显式开启时才允许老设备静态帧回退。
        self.allow_static_stats_collect_frame = allow_static_stats_collect_frame
        # stats_collect 第一段响应 data 里的 delay_sec（第二段前等待秒数，默认 10）
        self._stats_collect_delay_sec: float = 10.0
        # 构造参数显式传入时覆盖服务端 delay_sec（便于测试/提速；None 表示使用服务端值）
        self.stats_collect_delay_seconds = stats_collect_delay_seconds
        # 最近一次 run_full_flow / step5 的会话结果（供分享步骤复用，避免重复对话）
        self.last_sse_result: Optional[SSEResult] = None
        self.last_chat: Optional[DouBaoChat] = None
        self.last_mssdk_result: Optional[Dict[str, Any]] = None
        # 单一编排入口各步骤结果（test_new_device_full_chain 写报告用）
        self.step_results: Dict[str, bool] = {}

        if device_file:
            self.device = DouBaoDevice(
                device_file=device_file,
                sign_service=sign_service,
                base_url=base_url,
                proxy=proxy,
                pin_proxy=self.pin_proxy,
            )
        else:
            # 对齐 iOS BDInstall registerDeviceWithCompletionHandler (0x1003889a8-0x100388a2c)：
            # 全新设备注册前 device_id / install_id 为空串，绝不预造随机假 ID。
            self.device = DouBaoDevice(
                sign_service=sign_service,
                base_url=base_url,
                proxy=proxy,
                device_info={},
                pin_proxy=self.pin_proxy,
            )
        # 本进程是否为全新设备冷启动：无设备文件或设备文件内无 device_id（见 step1_device_register）。
        # 决定 /alice/user/launch/core 的 is_first_*_cold_start 与首包事件数。
        self._is_fresh_device: bool = not bool(device_file and self.device.device_id)
        # 提前固定本设备的 vendor_id / cdid / mb_time，保证 device_register 与后续日志一致
        if not self.device.device_info.get("vendor_id"):
            if self.device.device_id:
                self.device.device_info["vendor_id"] = str(
                    uuid.uuid5(uuid.NAMESPACE_URL, f"doubao-vendor-{self.device.device_id}")
                ).upper()
            else:
                self.device.device_info["vendor_id"] = str(uuid.uuid4()).upper()
        if not self.device.device_info.get("cdid"):
            if self.device.device_id:
                self.device.device_info["cdid"] = str(
                    uuid.uuid5(uuid.NAMESPACE_URL, f"doubao-cdid-{self.device.device_id}")
                ).upper()
            else:
                self.device.device_info["cdid"] = str(uuid.uuid4()).upper()
        if not self.device.device_info.get("mb_time"):
            # 对齐 +[BDInstallAxtraLT getMB0] (0x10038a468)：读取 MCMeta.plist 的固定历史时间戳
            past_offset = random.uniform(30 * 86400, 300 * 86400)
            self.device.device_info["mb_time"] = f"{time.time() - past_offset:.6f}"
        # 进程级 BDTracker AES-256-CBC key/iv（HAR 17/17 复用同一对 UUID 截断串）
        self._tracker_key, self._tracker_iv = new_tracker_key_iv()
        self._session_id: str = str(uuid.uuid4()).upper()
        self._server_time: int = int(time.time())
        self._app_log_batch_count: int = 0
        self._launch_monotonic: float = time.monotonic()
        # 对齐 iOS -[BDTrackerConfigHolder globalIncreaseIdentifier] (0x1001e30f4, 模 1_000_000)：
        # tea_event_index = sessionIndex + inSessionIdx * 1_000_000 + persistedGlobalIdx
        self._session_event_idx: int = 0
        self._persisted_event_idx: int = int(self.device.device_info.get("tea_persisted_event_index") or 0)
        self._session_index: int = int(self.device.device_info.get("tea_session_index") or 0)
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
        base = str(getattr(self.device, "sign_service", self.sign_service) or self.sign_service).rstrip("/")
        return sess.post(f"{base}{norm_path}", **kwargs)

    def reset_cold_session_state(self) -> None:
        """模拟 App 杀掉重开（冷启 #2）：重置进程级会话态、BDTracker 密钥与旧 Badger 载荷。"""
        self._session_id = str(uuid.uuid4()).upper()
        self._tracker_key, self._tracker_iv = new_tracker_key_iv()
        self._launch_monotonic = time.monotonic()
        self._app_log_batch_count = 0
        self._session_event_idx = 0
        self._session_index += 1
        if isinstance(getattr(self.device, "device_info", None), dict):
            self.device.device_info["tea_session_index"] = self._session_index
            self.device.device_info.pop("badger_payload_data", None)
            self.device.device_info.pop("badger_signal", None)
        self.device.badger_payload_data = None
        self.device.badger_signal = 0

    def _next_tea_event_index(self) -> int:
        in_session = self._session_event_idx
        self._session_event_idx = (in_session + 1) % 1_000_000
        persisted = (self._persisted_event_idx + 1) % 1_000_000
        self._persisted_event_idx = persisted
        self.device.device_info["tea_persisted_event_index"] = persisted
        return self._session_index + in_session * 1_000_000 + persisted

    def app_log_mb_time(self) -> str:
        """设备级固定 mb_time（MCMeta.plist 时间戳，注册/配置/埋点全程不变）。"""
        return str(self.device.device_info["mb_time"])

    def _sync_device_timing(self, force: bool = False) -> None:
        """把设备时间上下文同步到签名服（device_manager 契约，缺失时静默兜底）。"""
        ensure = getattr(self.device, "ensure_timing_context", None)
        if callable(ensure):
            try:
                ensure()
            except Exception as exc:
                print(f"  ⚠️ ensure_timing_context 异常（继续流程）: {exc}")
        sync = getattr(self.device, "sync_timing_to_sign_service", None)
        if callable(sync):
            try:
                sync(force=force)
            except TypeError:
                try:
                    sync()
                except Exception:
                    pass
            except Exception as exc:
                print(f"  ⚠️ sync_timing_to_sign_service 异常（继续流程）: {exc}")

    def _remember_encrypted_dtrait(self, encrypted_dtrait: str) -> None:
        """持久化 encrypted_dtrait（优先 device.remember_encrypted_dtrait，缺失则写 device_info）。"""
        remember = getattr(self.device, "remember_encrypted_dtrait", None)
        if callable(remember):
            try:
                remember(encrypted_dtrait)
                return
            except Exception as exc:
                print(f"     ⚠️ remember_encrypted_dtrait 异常（回退写 device_info）: {exc}")
        try:
            setattr(self.device, "encrypted_dtrait", encrypted_dtrait)
        except Exception:
            pass
        try:
            self.device.device_info["encrypted_dtrait"] = encrypted_dtrait
        except Exception:
            pass

    def step1_device_register(self, force_refresh: bool = False) -> bool:
        """步骤 1/5: 设备注册（16.0.0 api-normal.doubao.com + tt_data=a + 原始密文字节签名）。

        force_refresh=True 时用于冷启 #2（对齐真机抓包 [380]）：
        - Query 仍传 is_activated=0，保留 iid/device_id/klink_egdi；
        - Body 复用已有 device_id/install_id/device_token/klink_egdi，回填 old_did=device_id，
          custom.country="CN" 且 custom.network_quality=8；
        - Header 携带四件套 Cookie/x-ss-cookie 与 sec-ts/static-sign（不带 x-neptune 与 v3 client-data）。
        """
        print("\n" + "=" * 80)
        print(
            "[步骤 1/5] 设备注册 (/service/2/device_register/)"
            if not force_refresh
            else "[冷启 #2] 刷新设备注册 (/service/2/device_register/, is_activated=0)"
        )
        print("=" * 80)

        if not force_refresh and self.device_file and self.device.device_id and self.device.device_token:
            print(f"✓ 复用已有设备文件: device_id={self.device.device_id}, install_id={self.device.install_id}")
            self._is_fresh_device = False
            return True

        if not force_refresh:
            # 全新冷注册：标记 x-ss-cookie 早期阶段（注册响应即下发 odin_tt 时，
            # log_settings/app_alert_check/batch#1 仍走 install_id; odin_tt_v2; ttreq）。
            self.device.xss_early_stage = True
            self.device.device_info["xss_early_stage"] = True
            self._is_fresh_device = True
        else:
            # 冷启 #2 非首次安装冷启，后续 alice/user/launch/core 与 Cookie 均走成熟设备态
            self._is_fresh_device = False
            self.device.xss_early_stage = False
            self.device.device_info["xss_early_stage"] = False

        info = self.device.device_info
        user_agent = (
            f"Grace {V16_BUILD_META['app_version']} rv:{V16_BUILD_META['build_number']} "
            f"(iPhone; iOS {self.device.os_version}; zh_CN) Cronet"
        )
        register_open_method = str(info.get("open_method") or "app_icon")
        register_header: Dict[str, Any] = {
            "sdk_version": "1.12.8-alpha.22-doubao",
            "aid": V16_BUILD_META["aid"],
            "tz_offset": 28800,
            "os_version": self.device.os_version,
            "app_region": "CNY",
            "timezone": 8,
            "app_version": current_app_log_app_version(),
            "device_model": self.device.device_type,
            "appName": V16_BUILD_META["app_name"],
            "custom": self.app_log_custom(
                open_method=register_open_method,
                network_quality=8 if force_refresh else 5,
                with_country=force_refresh,
                bool_flags=True,
            ),
            "access": "WIFI",
            "local_tz_name": "Asia/Shanghai",
            "os": "iOS",
            "resolution": self.app_log_resolution(),
            "app_language": "zh",
            "package": "com.bot.doubao",
            "tz_name": "Asia/Shanghai",
            "region": "CN",
            "channel": V16_BUILD_META["channel"],
            "display_name": "豆包",
            "vendor_id": self.app_log_vendor_id(),
            "cdid": self.app_log_cdid(),
            "device_token": self.device.device_token or "",
            "is_upgrade_user": False,
            "idfa": str(info.get("idfa") or DEFAULT_IDFA),
            "hardware_model": str(info.get("hardware_model") or "D53gAP"),
            "device_platform": "iphone",
            "user_agent": user_agent,
            "mb_time": self.app_log_mb_time(),
            "model_display_name": str(info.get("model_display_name") or self.device.device_type),
        }
        # 对齐 +[BDInstallNetworkUtility onTheFlyParameter] (0x100389764-0x100389878)：
        # device_id / install_id / klink_egdi / old_did 仅在非空时写入（全新设备均省略）；
        # 冷启 #2（真机 [380]）回填 old_did = device_id；device_token 必传（为空时传 ""）。
        if self.device.device_id:
            register_header["device_id"] = self.device.device_id
        if self.device.install_id:
            register_header["install_id"] = self.device.install_id
        old_did_val = str(info.get("old_did") or (self.device.device_id if force_refresh else "") or "")
        if old_did_val:
            register_header["old_did"] = old_did_val
        if self.device.klink_egdi:
            register_header["klink_egdi"] = self.device.klink_egdi
        body = {
            "magic_tag": "ss_app_log",
            "header": register_header,
        }

        reg_btg_headers = self.device.build_bd_ticket_guard_headers(
            path="/service/2/device_register/",
            include_cert=False,
            use_local_ree_v3=True,
        )
        if force_refresh and reg_btg_headers:
            # 真机冷启 #2 [380]：device_register 仅带 sec-ts + static-sign，不带 version/iteration/ree-public-key/client-data
            reg_btg_headers = {
                k: v for k, v in reg_btg_headers.items()
                if k in ("bd-ticket-guard-sec-ts", "bd-ticket-guard-static-sign")
            }
        resp = self.device.call_api(
            method="POST",
            url="/service/2/device_register/",
            params={"tt_data": "a", "is_activated": "0"},
            body=body,
            need_tc_encrypt=True,
            device_register=True,
            device_register_refresh=force_refresh,
            extra_headers=reg_btg_headers or None,
        )

        if resp.status_code != 200:
            print(f"❌ device_register 失败: HTTP {resp.status_code}")
            return False

        try:
            data = resp.json()
        except Exception as exc:
            ce = ""
            try:
                ce = str((resp.headers or {}).get("Content-Encoding") or "")
            except Exception:
                ce = ""
            preview = repr(getattr(resp, "content", b"")[:120])
            print(
                f"❌ device_register 响应 JSON 解析失败: {exc} "
                f"(content-encoding={ce or 'none'}, preview={preview})"
            )
            return False
        new_did = str(data.get("device_id") or "").strip()
        new_iid = str(data.get("install_id") or "").strip()
        new_token = str(data.get("device_token", "") or "")
        new_klink_egdi = str(data.get("klink_egdi", "") or "")
        print(
            f"  device_id={new_did or '0'}, install_id={new_iid or '0'}, has_token={bool(new_token)}, "
            f"has_klink_egdi={bool(new_klink_egdi)}, has_dtrait_pk={bool(data.get('dtrait_pk1') or self.device.dtrait_pk1)}, "
            f"new_user={data.get('new_user')}, bind_dtrait={data.get('bind_dtrait')}, "
            f"dtrait_version={data.get('dtrait_version')}"
        )
        if not new_did or new_did == "0":
            print(
                "❌ device_register 返回无效 device_id（为空或 0），立即中止注册后续步骤"
                "（16.0.0 冷注册需 tc 协议帧；或通过 --device-file 传入有效设备态）"
            )
            return False

        self.device.device_id = new_did
        self.device.device_info["device_id"] = new_did
        if new_iid and new_iid != "0":
            self.device.install_id = new_iid
            self.device.device_info["install_id"] = new_iid
        if new_token:
            self.device.device_token = new_token
            self.device.device_info["device_token"] = new_token
        if new_klink_egdi:
            self.device.klink_egdi = new_klink_egdi
            self.device.device_info["klink_egdi"] = new_klink_egdi
        if data.get("dtrait_pk1"):
            self.device.dtrait_pk1 = str(data["dtrait_pk1"])
            self.device.device_info["dtrait_pk1"] = self.device.dtrait_pk1
        if data.get("dtrait_pk2"):
            self.device.dtrait_pk2 = str(data["dtrait_pk2"])
            self.device.device_info["dtrait_pk2"] = self.device.dtrait_pk2
        for meta_key in ("new_user", "bind_dtrait", "dtrait_version", "dtrait_pk1_version", "dtrait_pk2_version"):
            if meta_key in data:
                self.device.device_info[meta_key] = data[meta_key]
        if not force_refresh and "new_user" in data:
            self.device.device_info["initial_new_user"] = data["new_user"]

        # 设备注册成功后立即走 bd-ticket-guard v3 证书签发（get_client_cert）：
        # 拿到 server_cert / server_cert_sn（十进制），后续 get_sec_ts / sinr 的 v3 头才可用。
        # 冷启 #2 已持有有效 server_cert_sn 时复用持久化证书，不再重复签发。
        try:
            if not (force_refresh and self.device.device_info.get("bd_ticket_server_cert_sn")):
                self.device.fetch_ticket_guard_client_cert()
        except Exception as exc:
            print(f"  ⚠️ get_client_cert 异常（继续流程）: {exc}")
        # 紧接 get_client_cert 立刻取 sec-ts（真机时序 +8.0s），后续请求即可带 static-sign
        try:
            if not getattr(self.device, "badger_sec_ts", ""):
                DouBaoChat(self.device).fetch_sec_ts()
        except Exception as exc:
            print(f"  ⚠️ 前置 get_sec_ts 异常（继续流程）: {exc}")
        # 真机时序：get_sec_ts 之后紧接 GET /passport/account/info/v2/（游客态回 error_code=13 属正常）
        try:
            acc_hdrs = self.device.build_bd_ticket_guard_headers(
                path="/passport/account/info/v2/",
                include_cert=True,
                use_local_ree_v3=True,
            )
            r_acc = self.device.call_api(
                method="GET",
                url="/passport/account/info/v2/",
                log_service=True,
                extra_headers=acc_hdrs or None,
            )
            print(f"  {'✓' if r_acc.status_code == 200 else '⚠️'} GET /passport/account/info/v2/ -> HTTP {r_acc.status_code}")
        except Exception as exc:
            print(f"  ⚠️ account/info/v2 异常（继续流程）: {exc}")
        # 真机 16.3.0 时序：T+1.67s GET timon 配置 + T+3.13s 首次 POST security.snssdk.com/api/byte/config/v5/
        if not force_refresh:
            self._step_timon_config()
            self._step_security_config_sync(stage="cold_start")
        return True

    def app_log_vendor_id(self) -> str:
        """vendor_id：设备文件/注册前固定值优先，否则按 device_id 稳定派生。"""
        info = self.device.device_info
        return str(
            info.get("vendor_id")
            or uuid.uuid5(uuid.NAMESPACE_URL, f"doubao-vendor-{self.device.device_id}")
        ).upper()

    def app_log_cdid(self) -> str:
        """cdid：设备文件/注册前固定值优先，否则按 device_id 稳定派生。"""
        info = self.device.device_info
        return str(
            info.get("cdid")
            or uuid.uuid5(uuid.NAMESPACE_URL, f"doubao-cdid-{self.device.device_id}")
        ).upper()

    def app_log_resolution(self) -> str:
        """物理分辨率（像素），对齐 HAR header.resolution；默认按 3x 从点坐标换算。"""
        info = self.device.device_info
        if info.get("resolution"):
            return str(info["resolution"])
        try:
            width = int(round(float(self.device.screen_width) * 3))
            height = int(round(float(self.device.screen_height) * 3))
            return f"{width}*{height}"
        except (TypeError, ValueError):
            return "1170*2532"

    def app_log_custom(
        self,
        open_method: str,
        network_quality: int,
        with_country: bool,
        bool_flags: bool = False,
    ) -> Dict[str, Any]:
        """构建 header.custom（对齐 HAR #146 布尔字段与 #141/#114 整数字段差异）。"""
        flag_zero: Any = False if bool_flags else 0
        custom = {
            "aid": V16_BUILD_META["aid"],
            "dora_series_no": "none",
            "update_version_code": int(V16_BUILD_META["update_version_code"]),
            "open_method": open_method,
            "group_id": "0",
            "tenant_id": "",
            "is_minor_mode": flag_zero,
            "app_version_minor": V16_BUILD_META["app_version"],
            "app_language": "zh",
            "is_push": 0,
            "flow_app_variant": V16_BUILD_META["flow_app_variant"],
            "system_language_detail": "zh-CN",
            "network_quality": network_quality,
            "dora_e_FW_version": "none",
            "is_screen_reader_enabled": flag_zero,
            "dora_g_proprietary_protocol": "none",
            "dora_g_series_no": "none",
            "subs_status": "free",
            "mcc_mnc": "",
            "rule_id": "0",
            "dora_e_series_no": "none",
            "carrier_region": "",
            "dora_FW_version": "none",
            "dora_proprietary_protocol": "none",
            "push_content_type": "default",
            "if_subscribed": "0",
            "sim_region": "",
            "dora_g_FW_version": "none",
            "dora_e_proprietary_protocol": "none",
        }
        if str(V16_BUILD_META.get("app_version") or "").startswith("16.3"):
            custom["dora_link_state"] = "0"
            custom["dora_product_id"] = "none"
            custom["dora_product_name"] = "none"
            custom["dora_fw_version"] = "none"
        if with_country:
            custom["country"] = "CN"
        return custom

    def app_log_header(
        self,
        open_method: str,
        network_quality: int,
        request_from: Optional[int] = None,
    ) -> Dict[str, Any]:
        """构建 log_settings / app_log 的 header（对齐 16.0.0 HAR #141 / #114）。"""
        info = self.device.device_info
        user_agent = (
            f"Grace {V16_BUILD_META['app_version']} rv:{V16_BUILD_META['build_number']} "
            f"(iPhone; iOS {self.device.os_version}; zh_CN) Cronet"
        )
        header = {
            "sdk_version": 21400,
            "aid": V16_BUILD_META["aid"],
            "tz_offset": 28800,
            "app_name": V16_BUILD_META["app_name"],
            "os_version": self.device.os_version,
            "app_region": "CNY",
            "timezone": 8,
            "app_version": current_app_log_app_version(),
            "device_model": self.device.device_type,
            "appName": V16_BUILD_META["app_name"],
            "custom": self.app_log_custom(open_method, network_quality, with_country=request_from is not None),
            "klink_egdi": self.device.klink_egdi,
            "app_version_minor": current_app_log_version_minor(),
            "device_token": self.device.device_token,
            "access": "WIFI",
            "local_tz_name": "Asia/Shanghai",
            "os": "iOS",
            "resolution": self.app_log_resolution(),
            "device_id": self.device.device_id,
            "app_language": "zh",
            "package": "com.bot.doubao",
            "tz_name": "Asia/Shanghai",
            "region": "CN",
            "channel": V16_BUILD_META["channel"],
            "display_name": "豆包",
            "vendor_id": self.app_log_vendor_id(),
            "install_id": self.device.install_id,
            "cdid": self.app_log_cdid(),
            "is_upgrade_user": 0,
            "idfa": str(info.get("idfa") or DEFAULT_IDFA),
            "hardware_model": str(info.get("hardware_model") or "D53gAP"),
            "device_platform": "iphone",
            "user_agent": user_agent,
            "mb_time": self.app_log_mb_time(),
            "model_display_name": str(info.get("model_display_name") or self.device.device_type),
        }
        # 对齐 APK ona/v.java:707 与 IPA kBDInstallOldDidKeychainService：仅存在历史 old_did 时才写入
        if info.get("old_did"):
            header["old_did"] = str(info["old_did"])
        if request_from is not None:
            header["request_from"] = request_from
        return header

    def _current_tracker_uid(self) -> int:
        """当前埋点 uid：已登录用 device.uid，否则优先回填 app_log 响应下发的游客 uid。"""
        if self.device.uid.isdigit():
            return int(self.device.uid)
        guest_uid = self.device.device_info.get("tracker_guest_uid")
        if guest_uid and str(guest_uid).isdigit() and int(guest_uid) > 0:
            return int(guest_uid)
        return 0

    def _build_event_v3(
        self,
        event_name: str,
        extra_params: Dict[str, Any],
        now: float,
        open_method: str,
    ) -> Dict[str, Any]:
        """构建对齐 HAR 16.0.0 的 event_v3 单条事件（复用进程 session_id 与游客 uid）。"""
        local_time_ms = int(now * 1000)
        event_index = self._next_tea_event_index()
        user_is_login = int(self.device.user_is_login or 0)
        uid_value = self._current_tracker_uid()
        is_tourist_mode = 0 if user_is_login else 1
        ab_sdk_version = str(self.device.device_info.get("ab_sdk_version") or "")
        datetime_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        params: Dict[str, Any] = {
            "tea_event_index": event_index,
            "group_id": "0",
            "open_method": open_method,
            "is_background": 0,
            "is_tourist_mode": is_tourist_mode,
            "is_push": 0,
            "dark_mode": "0",
            "push_content_type": "default",
            "rule_id": "0",
            "local_time_ms": local_time_ms,
            "env": "online",
            "text_size": "standard",
            "nt": 4,
        }
        params.update(extra_params)
        return {
            "tea_event_index": event_index,
            "session_id": self._session_id,
            "flow_process_id": int(V16_BUILD_META["flow_process_id"]),
            "params": params,
            "user_id": uid_value if user_is_login else 0,
            "nt": 4,
            "flow_git_commit_id": V16_BUILD_META["flow_git_commit_id"],
            "enterprise_mode": "0",
            "flow_build_job_id": V16_BUILD_META["flow_build_job_id"],
            "flow_process_name": V16_BUILD_META["flow_process_name"],
            "network_quality": 6,
            "datetime": datetime_str,
            "event": event_name,
            "is_minor_mode": 0,
            "user_is_login": user_is_login,
            "update_version_code": int(V16_BUILD_META["update_version_code"]),
            "uid": uid_value,
            "user_type": 12,
            "user_is_auth": 1 if user_is_login else 0,
            "local_time_ms": local_time_ms,
            "ab_sdk_version": ab_sdk_version,
            "tenant_id": "",
        }

    def send_app_log_batch(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        include_launch: bool = False,
        request_from: int = 7,
        request_tag: Optional[str] = None,
    ) -> bool:
        """发送单批 /service/2/app_log/ 并自动回填响应中的游客 uid 与 server_time。

        首包默认固定 x-tt-request-tag=s=-1（对齐 HAR #114~#64，不受注册 Set-Cookie 携带 odin_tt 干扰）；
        后续批次默认 s=1（对齐 HAR #54~#26）并自动回传首包下发的游客 uid。
        """
        key = self._tracker_key
        iv = self._tracker_iv
        now = time.time()
        local_time_ms = int(now * 1000)
        open_method = str(self.device.device_info.get("open_method") or "app_icon")
        user_is_login = int(self.device.user_is_login or 0)
        uid_value = self._current_tracker_uid()
        ab_sdk_version = str(self.device.device_info.get("ab_sdk_version") or "")
        datetime_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        app_duration = round(max(0.05, time.monotonic() - self._launch_monotonic), 6)

        log_body: Dict[str, Any] = {
            "magic_tag": "ss_app_log",
            "header": self.app_log_header(open_method=open_method, network_quality=6, request_from=request_from),
            "key": key,
            "iv": iv,
            "uid_enable": 1,
            "local_time": now,
            "time_sync": {"local_time": int(now), "server_time": self._server_time},
        }
        if include_launch:
            launch_event_index = self._next_tea_event_index()
            log_body["launch"] = [
                {
                    "uid": uid_value,
                    "datetime": datetime_str,
                    "tea_event_index": launch_event_index,
                    "ab_sdk_version": ab_sdk_version,
                    "session_id": self._session_id,
                    "user_type": 12,
                    "user_id": uid_value if user_is_login else 0,
                    "user_is_login": user_is_login,
                    "local_time_ms": local_time_ms,
                    "is_background": False,
                    "user_is_auth": 1 if user_is_login else 0,
                }
            ]
        if events is None:
            default_events: List[Dict[str, Any]] = [
                self._build_event_v3(
                    "launch_trace",
                    {
                        "status": "start",
                        "is_cold_launch": 1,
                        "step": "launch",
                        "app_duration": app_duration,
                        "agree_privacy": 1,
                        "is_login": user_is_login,
                        "trace_id": str(uuid.uuid4()).upper(),
                    },
                    now=now,
                    open_method=open_method,
                )
            ]
            if self._is_fresh_device:
                # 对齐 HAR #114 冷启动事件序：install_register_device_params →
                # privacy_window_show → first_launch_tracker → app_did_become_active →
                # sdk_session_launch（bd_ticket_guard SDK 4.0.2-alpha.64-anr-fix）。
                default_events.extend([
                    self._build_event_v3(
                        "install_register_device_params",
                        {
                            "has_install_id": 1 if self.device.install_id else 0,
                            "has_device_id": 1 if self.device.device_id else 0,
                            "klink_egdi_enable": 1,
                            "has_disk_total": 0,
                            "has_klink_egdi": 1 if self.device.klink_egdi else 0,
                            "has_ct_uuid": 0,
                            "has_mb_time": 1,
                            "has_device_init_time": 0,
                            "params_for_special": "uc_login",
                        },
                        now=now,
                        open_method=open_method,
                    ),
                    self._build_event_v3("privacy_window_show", {}, now=now, open_method=open_method),
                    self._build_event_v3(
                        "first_launch_tracker",
                        {"fst_feed_dur": round(app_duration * 1000, 3)},
                        now=now,
                        open_method=open_method,
                    ),
                    self._build_event_v3(
                        "app_did_become_active",
                        {
                            "state": 1,
                            "applicationState": "__C.UIApplicationState(rawValue: 1)",
                        },
                        now=now,
                        open_method=open_method,
                    ),
                    self._build_event_v3(
                        "sdk_session_launch",
                        {
                            "bd_ticket_sdk_version": "4.0.2-alpha.64-anr-fix",
                            "sdk_aid": "31749",
                            "sdk_version": "4.0.2-alpha.64-anr-fix",
                            "params_for_special": "uc_login",
                        },
                        now=now,
                        open_method=open_method,
                    ),
                ])
            events = default_events
        log_body["event_v3"] = events

        batch_idx = self._app_log_batch_count
        self._app_log_batch_count += 1
        app_log_req_tag = request_tag if request_tag is not None else ("s=-1" if batch_idx == 0 else "s=1")
        try:
            resp = self.device.call_api(
                method="POST",
                url=f"{APP_LOG_BASE_URL}/service/2/app_log/",
                body=log_body,
                need_tc_encrypt=True,
                log_service=True,
                extra_headers={
                    "aid": V16_BUILD_META["aid"],
                    "x-tt-request-tag": app_log_req_tag,
                },
            )
            ok = resp.status_code == 200
            print(
                f"  {'✓' if ok else '⚠️'} POST /service/2/app_log/ (batch#{batch_idx + 1}, {app_log_req_tag}) "
                f"-> HTTP {resp.status_code} ({len(resp.content)}B)"
            )
            if ok:
                result = decrypt_app_log_response(resp, key, iv)
                resp_uid = result.get("uid")
                if resp_uid and str(resp_uid).isdigit() and int(resp_uid) > 0:
                    self.device.device_info["tracker_guest_uid"] = int(resp_uid)
                if result.get("server_time"):
                    self._server_time = int(result["server_time"])
                print(
                    f"     message={result.get('message')}, uid={resp_uid}, "
                    f"server_time={result.get('server_time')}"
                )
            return ok
        except Exception as exc:
            print(f"  ⚠️ app_log 异常（可跳过）: {exc}")
            return False

    def step_post_launch_app_log_batch(self) -> bool:
        """在 settings / abtest / alice/launch 之后补发第 2 批 app_log（携带首包游客 uid 与 s=1）。"""
        now = time.time()
        open_method = str(self.device.device_info.get("open_method") or "app_icon")
        user_is_login = int(self.device.user_is_login or 0)
        app_duration = round(max(0.5, time.monotonic() - self._launch_monotonic), 6)
        events = [
            self._build_event_v3(
                "open_grace",
                {
                    "enter_method": "cold_start",
                    "login_status": user_is_login,
                    "enter_url": "",
                },
                now=now,
                open_method=open_method,
            ),
            self._build_event_v3(
                "launch_trace",
                {
                    "status": "start",
                    "is_cold_launch": 1,
                    "step": "enter_chat",
                    "app_duration": app_duration,
                    "agree_privacy": 1,
                    "is_login": user_is_login,
                    "trace_id": str(uuid.uuid4()).upper(),
                },
                now=now,
                open_method=open_method,
            ),
        ]
        return self.send_app_log_batch(events=events, include_launch=False, request_from=7, request_tag="s=1")

    def step_interaction_app_log_batch(
        self,
        conversation_id: str = "",
        bot_id: str = "7234781073513644036",
        question: str = "讲个笑话让我开心一下",
        request_from: int = 2,
    ) -> bool:
        """发送真机 16.3.0 交互后 60 秒定时批量 app_log（request_from=2，含 13 项共同交互 event_v3）。"""
        now = time.time()
        open_method = str(self.device.device_info.get("open_method") or "app_icon")
        user_is_login = int(self.device.user_is_login or 0)
        is_tourist_str = "0" if user_is_login else "1"
        conv_id = str(conversation_id or getattr(self.device, "conversation_id", "") or "0")
        local_msg_id = str(uuid.uuid4()).upper()
        c_trace_id = secrets.token_hex(16)
        trace_id = secrets.token_hex(16)
        span_id = secrets.token_hex(8)
        parent_id = secrets.token_hex(8)
        reco_req_id = time.strftime("%Y%m%d%H%M%S", time.localtime(now)) + secrets.token_hex(10).upper()
        app_ver_minor = current_app_log_version_minor()
        fg_ms = round(max(1000.0, (time.monotonic() - self._launch_monotonic) * 1000.0), 4)
        base_dora = {
            "dora_current_connect_devices": "",
            "dora_device_track_mode": "currentConnected",
            "dora_track_mode_specific_devices": "",
            "is_dora_platform": 0,
            "input_device": "other",
            "output_device": "builtin",
            "bluetooth_device_name": "",
        }
        start_ms = int(now * 1000)

        events = [
            self._build_event_v3(
                "message_send_by_user",
                {
                    **base_dora,
                    "agent_mode": "2",
                    "conversation_id": conv_id,
                    "bot_type": 1,
                    "local_message_id": local_msg_id,
                    "bot_id": bot_id,
                    "chat_type": "default",
                    "send_start_time": round(now * 1000.0, 3),
                    "enter_method": "first_met",
                    "c_trace_id": c_trace_id,
                },
                now=now,
                open_method=open_method,
            ),
            self._build_event_v3(
                "flow_query_resource_start",
                {**base_dora},
                now=now + 0.003,
                open_method=open_method,
            ),
            self._build_event_v3(
                "flow_trace_message",
                {
                    **base_dora,
                    "conversation_id": conv_id,
                    "trace_span_start_timestamp": int((now + 0.004) * 1_000_000),
                    "scene": "onboarding_first_met",
                    "trace_span_id": span_id,
                    "enter_method": "first_met",
                    "trace_id": trace_id,
                    "local_message_id": local_msg_id,
                    "trace_parent_id": parent_id,
                    "trace_span_scene": "message",
                    "trace_span_name": "message_send_by_user",
                },
                now=now + 0.004,
                open_method=open_method,
            ),
            self._build_event_v3(
                "permission_utils_first_send_cache_status",
                {
                    "is_legacy_prefetch_enabled": 1,
                    "is_cache_empty": 0,
                    "permission_count": 8,
                },
                now=now + 0.020,
                open_method=open_method,
            ),
            self._build_event_v3(
                "flow_chat_prequery_send",
                {
                    "app_version": app_ver_minor,
                    "duration_from_foreground": fg_ms,
                    "is_from_omni": "1",
                    "conversation_kind": "existing",
                    "event_time_ms": start_ms,
                    "platform": "ios",
                    "send_path": "completion",
                    "carry_state": "no_attempt",
                    "uk": f"0_{uuid.uuid4()}",
                },
                now=now + 0.032,
                open_method=open_method,
            ),
            self._build_event_v3(
                "flow_im_message_sent_start",
                {
                    "is_retry": "0",
                    "is_pocket_map": 0,
                    "agent_mode": "2",
                    "conversation_id": conv_id,
                    "general_task_source_type": "1",
                    "message_receive_sdk_latency_opt": "1",
                    "bot_type": 1,
                    "need_deep_think": "0",
                    "conversation_type": 3,
                    "local_message_id": local_msg_id,
                    "bot_id": bot_id,
                    "message_receive_sdk_latency_opt_v2": "1",
                    "retry_count": "0",
                    "event_timestamp_ms": start_ms + 31,
                    "business_to_sdk_duration": 25,
                    "duration_from_foreground": fg_ms,
                    "content_type": 1,
                    "pre_network_duration": 31,
                    "send_prepare_duration": 6,
                    "request_type": 0,
                    "thread_id": "",
                    "model_item_key": "0",
                    "c_trace_id": c_trace_id,
                    "is_async_task": "0",
                    "send_mode": "normal",
                    "is_from_omni": "1",
                    "scene": "onboarding_first_met",
                },
                now=now + 0.032,
                open_method=open_method,
            ),
            self._build_event_v3(
                "send_message",
                {
                    **base_dora,
                    "is_audio": 0,
                    "item_id": bot_id,
                    "current_page_status": "normal",
                    "current_page": "chat",
                    "connector_list": "",
                    "prompt_type": "multi_one_line",
                    "content_source_entrance": "",
                    "model_item_key": "0",
                    "additional_model": "[]",
                    "collect_id": "",
                    "is_input_sug_fill": 0,
                    "send_behavior": "normal",
                    "mention_plugin_list": "[]",
                    "connector_cnt": 0,
                    "mention_skill_list": "[]",
                    "message_type": "text",
                    "is_action_bar": 0,
                    "template_rec_req_id": reco_req_id,
                    "tag_code": "[21014,10001,10012,10041,10031]",
                    "is_mentioned": "0",
                    "is_tourist_mode": is_tourist_str,
                    "menu_id": "0",
                    "bot_id": bot_id,
                    "cited_from_user_type": "no_cite",
                    "content_source": "",
                    "enter_method": "first_met",
                    "scene": "onboarding_first_met",
                    "is_deep_thinking_switch_on": "0",
                    "chat_type": "default",
                    "if_edu_intention": "-1",
                    "agent_mode": "2",
                    "c_trace_id": c_trace_id,
                    "device_cnt": 0,
                    "mention_ext": "{}",
                    "is_immersive_background": 0,
                    "reco_request_id": reco_req_id,
                    "prompt_from": "first_met",
                    "conversation_id": conv_id,
                    "reasoning_effort": "3",
                    "is_call_bot": "0",
                    "original_content_source": "other",
                    "is_general_agent_add_thread": "0",
                    "collection_id": "",
                    "device_list": "",
                    "group_type": "private",
                    "is_internet_switch_on": "0",
                    "is_first_message_after_mode_switch": 0,
                    "previous_page": "login_home",
                    "onboarding_item_id": "621292874500610",
                    "item_type": "103",
                },
                now=now + 0.040,
                open_method=open_method,
            ),
            self._build_event_v3(
                "mode_menu_send_audit",
                {
                    **base_dora,
                    "send_stage": "dispatched",
                    "is_mismatch": 0,
                    "ui_mode_id": "1",
                    "override_reason": "none",
                    "logical_message_id": local_msg_id,
                    "scope": "global",
                    "req_agent_mode": 2,
                    "req_agent_mode_name": "chat",
                    "req_mode_id": "1",
                    "ui_agent_mode": 2,
                    "ui_model_item_key": "0",
                    "selection_source": "default",
                    "req_model_item_key": "0",
                    "ui_agent_mode_name": "chat",
                    "send_type": "normal",
                    "mismatch_fields": "",
                },
                now=now + 0.048,
                open_method=open_method,
            ),
            self._build_event_v3(
                "message_sent_start_to_sdk",
                {
                    **base_dora,
                    "conversation_id": conv_id,
                    "content_type": 1,
                    "scene": "onboarding_first_met",
                    "is_local_conversation": 0,
                    "duration": 25,
                    "enter_method": "first_met",
                    "query_type": "normal",
                    "start_time_mill_sec": start_ms,
                    "local_message_id": local_msg_id,
                    "send_pre_duration": 0,
                    "call_sdk_duration": 0.71,
                    "request_config_duration": 23.24,
                    "chat_type": "default",
                    "agent_mode": "2",
                    "bot_id": bot_id,
                    "c_trace_id": c_trace_id,
                },
                now=now + 0.088,
                open_method=open_method,
            ),
            self._build_event_v3(
                "message",
                {
                    **base_dora,
                    "is_retry": 0,
                    "event_type": "send_start",
                    "local_message_id": local_msg_id,
                    "is_streamming_message": 0,
                    "message_id": "",
                    "reply_message_id": "",
                },
                now=now + 0.139,
                open_method=open_method,
            ),
            self._build_event_v3(
                "click_onboarding_card",
                {
                    **base_dora,
                    "conversation_id": conv_id,
                    "onboarding_type": "first_met",
                    "item_type": "103",
                    "previous_page": "login_home",
                    "is_tourist_mode": is_tourist_str,
                    "is_call_bot": "0",
                    "is_immersive_background": 0,
                    "onboarding_question": question,
                    "item_id": "621292874500610",
                    "reco_request_id": reco_req_id,
                    "template_rec_extra": "",
                    "onboarding_request_id": reco_req_id,
                    "click_clear_context": "true",
                },
                now=now + 0.158,
                open_method=open_method,
            ),
            self._build_event_v3(
                "message_send_by_user_shown",
                {
                    **base_dora,
                    "agent_mode": "2",
                    "conversation_id": conv_id,
                    "duration": 161.68,
                    "bot_type": 1,
                    "local_message_id": local_msg_id,
                    "bot_id": bot_id,
                    "chat_type": "default",
                    "content_type": 1,
                    "enter_method": "first_met",
                    "c_trace_id": c_trace_id,
                },
                now=now + 0.162,
                open_method=open_method,
            ),
            self._build_event_v3(
                "mode_menu_report_result",
                {
                    **base_dora,
                    "source": "send_message",
                    "channel": "thinkmode_memory_report",
                    "latency_ms": 180,
                    "error_code": 0,
                    "scope": "global",
                    "result": "success",
                },
                now=now + 0.250,
                open_method=open_method,
            ),
        ]
        return self.send_app_log_batch(
            events=events,
            include_launch=False,
            request_from=request_from,
            request_tag="s=1",
        )

    def _stats_collect_headers(self) -> Dict[str, str]:
        """stats_collect 请求头：x-tt-request-tag + bd-ticket-guard-*（path 对齐 stats_collect）。"""
        stats_headers: Dict[str, str] = {"x-tt-request-tag": "t=0;n=0;s=1"}
        try:
            btg = self.device.build_bd_ticket_guard_headers(
                path="/service/3/device_sdk/stats_collect/",
                include_cert=False,
                use_local_ree_v3=True,
            )
            if btg:
                stats_headers.update(btg)
        except Exception as exc:
            print(f"     ⚠️ stats_collect bd-ticket-guard 头生成异常（继续）: {exc}")
        return stats_headers

    def _post_stats_collect(self, body: Any, label: str) -> Any:
        """POST /service/3/device_sdk/stats_collect/ 并打印结果。"""
        stats_url = f"{STATS_COLLECT_BASE_URL}/service/3/device_sdk/stats_collect/"
        resp = self.device.call_api(
            method="POST",
            url=stats_url,
            params=STATS_COLLECT_EXTRA_PARAMS,
            body=body,
            need_tc_encrypt=True,
            log_service=True,
            extra_headers=self._stats_collect_headers(),
        )
        print(
            f"  {'✓' if resp.status_code == 200 else '⚠️'} POST /service/3/device_sdk/stats_collect/ "
            f"({label}) -> HTTP {resp.status_code} ({len(resp.content)}B)"
        )
        return resp

    def _inject_gf_config(self, resp: Any) -> None:
        """解析 stats_collect 响应 data（GF 采集配置），注入签名服并解析 delay_sec。"""
        try:
            sc_result = resp.json()
            raw_data = sc_result.get("data") or ""
            gf_config = raw_data if isinstance(raw_data, str) else ""
            if raw_data and not gf_config:
                gf_config = json.dumps(raw_data, ensure_ascii=False)
            self._stats_collect_gf_config = gf_config
            if gf_config and isinstance(getattr(self.device, "device_info", None), dict):
                self.device.device_info["gf_config"] = gf_config
            print(f"     message={sc_result.get('message')}, gf_config_len={len(gf_config)}")
            self._update_stats_collect_delay_from(raw_data)
            if sc_result.get("delay_sec") is not None:
                self._update_stats_collect_delay_from({"delay_sec": sc_result.get("delay_sec")})
            if gf_config:
                try:
                    inject_resp = self._post_sign_service(
                        "/api/enhanced/gf-config",
                        params={"config": gf_config},
                        timeout=10,
                    )
                    if inject_resp.status_code == 200:
                        ir = inject_resp.json()
                        print(f"     ✓ GF config 注入 sign 服务: config_len={ir.get('config_len')} engine_ready={ir.get('engine_ready')}")
                    else:
                        print(f"     ⚠️ GF config 注入失败: HTTP {inject_resp.status_code}")
                except Exception as inject_exc:
                    print(f"     ⚠️ GF config 注入异常（后续 dtrait/generate 将直传 gfConfig）: {inject_exc}")
        except Exception as parse_exc:
            print(f"     ⚠️ stats_collect 响应解析异常: {parse_exc}")

    def _update_stats_collect_delay_from(self, gf_config: Any) -> None:
        """从第一段响应 data（加密/明文 GF 配置）尽力解出 delay_sec 整数，默认 10。"""
        delay: Optional[int] = None
        if isinstance(gf_config, dict):
            raw = gf_config.get("delay_sec")
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                delay = int(raw)
            elif isinstance(raw, str) and raw.strip().lstrip("-").isdigit():
                delay = int(raw.strip())
        elif isinstance(gf_config, str) and gf_config.strip():
            text = gf_config.strip()
            try:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    raw = obj.get("delay_sec")
                    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                        delay = int(raw)
                    elif isinstance(raw, str) and raw.strip().lstrip("-").isdigit():
                        delay = int(raw.strip())
            except (ValueError, TypeError):
                m = re.search(r'"delay_sec"\s*:\s*(-?\d+)', text)
                if m:
                    delay = int(m.group(1))
        if delay is not None:
            self._stats_collect_delay_sec = float(delay)
            print(f"     ✓ stats_collect delay_sec={delay}（第二段前等待秒数）")

    def step_stats_collect_fetch_config(self) -> bool:
        """stats_collect 第一段：fetch_config=true（优先动态 Sword 帧）。

        动态封装不可用时，仅在显式 allow_static_stats_collect_frame=True 时回退 HAR #46 静态帧。
        解析响应 data 里的 delay_sec（若能解出整数，默认 10）保存到 self._stats_collect_delay_sec。
        """
        print("\n" + "=" * 80)
        print("[步骤 stats_collect #1] fetch_config（拉取 GF 采集配置）")
        print("=" * 80)
        try:
            fetch_body = self._build_dynamic_stats_collect_fetch_config_body()
            fetch_label = "动态fetch_config"
            if not fetch_body and self.allow_static_stats_collect_frame:
                fetch_body = load_stats_collect_fetch_config_body()
                fetch_label = "静态#46回退"
                if fetch_body:
                    print(
                        f"     stats_collect 第一段回退使用 HAR #46 静态 Sword 帧（{len(fetch_body)} 字符 base64；"
                        "注意：帧内含样本老设备采集数据，非当前新设备动态 Sword 封装）"
                    )
            if not fetch_body:
                print("     ⚠️ 动态 fetch_config Sword 封装未就绪（静态帧回退已禁用），跳过第一段")
                return False
            resp1 = self._post_stats_collect(fetch_body, fetch_label)
            if resp1.status_code == 200:
                self._inject_gf_config(resp1)
                return True
            return False
        except Exception as exc:
            print(f"  ⚠️ stats_collect 第一段异常（可跳过）: {exc}")
            return False

    def step_dtrait_generate_and_bind(self) -> Optional[str]:
        """生成原生 BDInstallDtrait 并（bind_dtrait=true 时）绑定 /service/2/dtrait/。

        成功后把 encrypted_dtrait 持久化到设备（remember_encrypted_dtrait / device_info），
        返回 encrypted_dtrait 供第二段 stats_collect 复用。
        """
        print("\n" + "=" * 80)
        print("[步骤 dtrait] 生成 BDInstallDtrait 并绑定 (/service/2/dtrait/)")
        print("=" * 80)
        try:
            encrypted_dtrait = self._generate_bdinstall_dtrait_payload()
            if encrypted_dtrait:
                self._remember_encrypted_dtrait(encrypted_dtrait)
                if self.device.device_info.get("bind_dtrait") is True or str(
                    self.device.device_info.get("bind_dtrait")
                ).lower() == "true":
                    self._bind_dtrait_service(encrypted_dtrait)
                else:
                    print(
                        f"     bind_dtrait={self.device.device_info.get('bind_dtrait')!r}（非 true），跳过 /service/2/dtrait/ 绑定"
                    )
                return encrypted_dtrait
            print("     ⚠️ 未生成动态 BDInstallDtrait 载荷（缺 pk/GF 配置或引擎未就绪）")
            return None
        except Exception as exc:
            print(f"  ⚠️ dtrait 生成/绑定异常（可跳过）: {exc}")
            return None

    def step_stats_collect_second(self, encrypted_dtrait: Optional[str]) -> bool:
        """stats_collect 第二段：动态构建采集帧并上报。

        静态老设备帧回退仅在显式 allow_static_stats_collect_frame=True 时启用（默认关闭）。
        """
        print("\n" + "=" * 80)
        print("[步骤 stats_collect #2] 采集上报（第二段）")
        print("=" * 80)
        try:
            stats_body = self._build_dynamic_stats_collect_second_body(encrypted_dtrait)
            stats_label = "动态原生第二段"
            if not stats_body and self.allow_static_stats_collect_frame:
                stats_body = load_stats_collect_dtrait_body()
                stats_label = "静态#43回退"
                if stats_body:
                    print(
                        f"     stats_collect 第二段回退使用 HAR #43 静态 Sword 帧（{len(stats_body)} 字符 base64；"
                        "注意：帧内含样本老设备采集数据，非当前新设备动态 Sword 封装）"
                    )
            if stats_body:
                time.sleep(0.3)
                resp2 = self._post_stats_collect(stats_body, stats_label)
                if resp2.status_code == 200:
                    self._inject_gf_config(resp2)
                    return True
                return False
            if not self.allow_static_stats_collect_frame:
                print("     ⚠️ 动态 stats_collect 第二段未就绪且已禁用老设备静态帧回退，跳过第二段")
            else:
                print("     ⚠️ 未能生成动态第二段帧且未找到 HAR #43 静态帧，跳过第二段")
            return False
        except Exception as exc:
            print(f"  ⚠️ stats_collect 第二段异常（可跳过）: {exc}")
            return False

    def step_stats_collect(self) -> bool:
        """stats_collect 两段式（HAR #46 fetch_config → #43 静态 Sword 回退）+ /service/2/dtrait/ 绑定。

        真机时序：
        1. 第一段（无本地 GF 配置）：POST /service/3/device_sdk/stats_collect/ 发送
           Sword.clientPackedBase64({fetch_config:true, ...})（HAR #46）拉取 gf_config；
        2. 本地生成 BDInstallDtrait（a0_<RSA-2048 base64>）：通过签名服 /api/enhanced/dtrait/generate
           直传 gfConfig + dtrait_pk1/pk2 生成原始 encrypted_dtrait 字符串；
        3. 若注册返回 bind_dtrait=true，向 POST /service/2/dtrait/ 提交 {device_id, encrypted_dtrait}
           （注意必须是解开后的原始 a0_... 字符串，不得传双层 base64）；
        4. stats_collect 第二段要求完整的 Sword.clientPackedBase64({header: swordData({...+encrypted_dtrait}),
           client_time, data, version}) 采集帧，不能直接把 a0_... 原串当成 Sword 帧发给 stats_collect；
           离线无动态 Sword 封装时，仅在 allow_static_stats_collect_frame=True 时可选回退 HAR #43 静态帧。

        兼容包装：等价于 step_stats_collect_fetch_config + step_dtrait_generate_and_bind +
        step_stats_collect_second（保留原打印与返回值语义）。
        """
        any_ok = False
        try:
            if self.step_stats_collect_fetch_config():
                any_ok = True
            encrypted_dtrait = self.step_dtrait_generate_and_bind()
            if self.step_stats_collect_second(encrypted_dtrait):
                any_ok = True
            return any_ok
        except Exception as exc:
            print(f"  ⚠️ stats_collect 异常（可跳过）: {exc}")
            return False

    def _sword_pack(self, payload: Dict[str, Any]) -> Optional[str]:
        """调用签名服原生 -[BDInstallGFManager swordData:] 将 JSON 打包为 Sword Base64 帧。"""
        try:
            raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            resp = self._post_sign_service(
                "/api/enhanced/sword-pack",
                data=raw,
                headers={"Content-Type": "application/json"},
                timeout=30,
            )
            if resp.status_code != 200:
                print(f"     ⚠️ sword-pack HTTP {resp.status_code}: {resp.text[:160]}")
                return None
            data = resp.json() or {}
            sword_b64 = data.get("sword_b64")
            return str(sword_b64) if sword_b64 else None
        except Exception as exc:
            print(f"     ⚠️ sword-pack 请求失败: {exc}")
            return None

    @staticmethod
    def _apple_marketing_name(device_model: str) -> str:
        mapping = {
            "iPhone13,1": "iPhone 12 mini",
            "iPhone13,2": "iPhone 12",
            "iPhone13,3": "iPhone 12 Pro",
            "iPhone13,4": "iPhone 12 Pro Max",
            "iPhone14,2": "iPhone 13 Pro",
            "iPhone14,3": "iPhone 13 Pro Max",
            "iPhone14,4": "iPhone 13 mini",
            "iPhone14,5": "iPhone 13",
            "iPhone14,7": "iPhone 14",
            "iPhone14,8": "iPhone 14 Plus",
            "iPhone15,2": "iPhone 14 Pro",
            "iPhone15,3": "iPhone 14 Pro Max",
            "iPhone15,4": "iPhone 15",
            "iPhone15,5": "iPhone 15 Plus",
            "iPhone16,1": "iPhone 15 Pro",
            "iPhone16,2": "iPhone 15 Pro Max",
        }
        return mapping.get(device_model, device_model or "iPhone 12")

    def _build_dynamic_stats_collect_fetch_config_body(self) -> Optional[str]:
        """按当前新设备信息与实时 client_time 动态生成 stats_collect 第一段 fetch_config Sword 帧。

        对齐真机 HAR #46 与 IPA BDInstallGFManager（startStatusCollectWithFetchConfig:）：
        outer = {fetch_config: true, client_time: <unix_sec>, header: swordData(inner_header)}
        inner_header 对齐 HAR #46 字段集（aid 为整型 482431，附带 device_id/install_id 等）
        body  = swordData(outer)
        """
        device_model = self.device.device_type or "iPhone13,2"
        os_version = self.device.os_version or "16.1.1"
        platform = "ipad" if device_model.lower().startswith("ipad") else "iphone"
        ua_device = "iPad" if platform == "ipad" else "iPhone"
        inner_header: Dict[str, Any] = {
            "aid": int(V16_BUILD_META["aid"]),
            "app_name": V16_BUILD_META["app_name"],
            "app_version": current_app_log_app_version(),
            "version_code": current_app_log_app_version(),
            "channel": V16_BUILD_META["channel"],
            "display_name": "豆包",
            "package": "com.bot.doubao",
            "os": "iOS",
            "os_version": os_version,
            "device_brand": "Apple",
            "device_model": device_model,
            "device_type": self._apple_marketing_name(device_model),
            "device_platform": platform,
            "user_agent": f"Grace {V16_BUILD_META['app_version']} rv:{V16_BUILD_META['build_number']} ({ua_device}; iOS {os_version}; zh_CN) Cronet",
        }
        if self.device.device_id:
            inner_header["device_id"] = str(self.device.device_id)
        if self.device.install_id:
            inner_header["install_id"] = str(self.device.install_id)
        packed_header = self._sword_pack(inner_header)
        if not packed_header:
            return None
        outer = {
            "fetch_config": True,
            "client_time": int(time.time()),
            "header": packed_header,
        }
        packed_outer = self._sword_pack(outer)
        if packed_outer:
            print(
                f"     ✓ 动态 fetch_config Sword 帧已生成 (len={len(packed_outer)}, "
                f"prefix={packed_outer[:12]}..., device={device_model}/iOS {os_version})"
            )
        return packed_outer

    def _build_dynamic_stats_collect_second_body(self, encrypted_dtrait: Optional[str]) -> Optional[str]:
        """调用签名服 /api/enhanced/stats-collect/second 动态拼装第二段 Sword Base64 帧。

        由签名服原生直调 generateGFCollectHeader: + generateGFCollectBody + BDInstallGFConfig.version
        并经双层 swordData: 封装，返回可直接交 call_api(..., need_tc_encrypt=True) 发送的 sword_b64。
        """
        if not encrypted_dtrait or not self._stats_collect_gf_config:
            return None
        try:
            form = {
                "gfConfig": self._stats_collect_gf_config,
                "encryptedDtrait": encrypted_dtrait,
                "clientTime": str(int(time.time())),
            }
            if self.device.device_id:
                form["deviceId"] = str(self.device.device_id)
            if self.device.install_id:
                form["installId"] = str(self.device.install_id)
            if self.device.device_type:
                form["deviceModel"] = str(self.device.device_type)
            if self.device.os_version:
                form["osVersion"] = str(self.device.os_version)
            resp = self._post_sign_service(
                "/api/enhanced/stats-collect/second",
                data=form,
                timeout=30,
            )
            if resp.status_code != 200:
                print(f"     ⚠️ stats-collect/second HTTP {resp.status_code}: {resp.text[:160]}")
                return None
            payload = resp.json() or {}
            sword_b64 = payload.get("sword_b64")
            if sword_b64:
                print(
                    f"     ✓ 动态原生 stats_collect 第二段生成成功: sword_len={len(sword_b64)} "
                    f"header_src={payload.get('header_source')} data_src={payload.get('data_source')} "
                    f"ver_src={payload.get('version_source')}"
                )
                return str(sword_b64)
            return None
        except Exception as exc:
            print(f"     ⚠️ stats-collect/second 请求失败: {exc}")
            return None

    def _generate_bdinstall_dtrait_payload(self) -> Optional[str]:
        """调签名服原生引擎生成 BDInstallDtrait type=0 原始加密串（形如 a0_<base64>）。

        前置：设备含 dtrait_pk1/pk2 且已取得 gf_config（本次随请求直传 gfConfig，避免多副本串台）。
        自动优先读响应的 encrypted_dtrait，若仅返回 bdinstall_payload_data 则做一次 base64 解码，
        确保返回给 /service/2/dtrait/ 的是原始 a0_... 字符串而非双层 base64。
        """
        pk1 = self.device.dtrait_pk1 or self.device.device_info.get("dtrait_pk1")
        pk2 = self.device.dtrait_pk2 or self.device.device_info.get("dtrait_pk2")
        pk1_ver = self.device.device_info.get("dtrait_pk1_version")
        pk2_ver = self.device.device_info.get("dtrait_pk2_version")
        dtrait_ver = self.device.device_info.get("dtrait_version")
        params: Dict[str, Any] = {
            "deviceId": self.device.device_id,
            "timeoutMs": 15000,
            "type": 0,
            "bindDtrait": "true",
        }
        if pk1:
            params["pk1Override"] = pk1
        if pk2:
            params["pk2Override"] = pk2
        if pk1_ver:
            params["pk1Version"] = str(pk1_ver)
        if pk2_ver:
            params["pk2Version"] = str(pk2_ver)
        if dtrait_ver is not None and str(dtrait_ver).strip() != "":
            params["dtraitVersion"] = str(dtrait_ver)
        if self._stats_collect_gf_config:
            params["gfConfig"] = self._stats_collect_gf_config
        try:
            resp = self._post_sign_service(
                "/api/enhanced/dtrait/generate",
                params=params,
                timeout=30,
            )
            if resp.status_code != 200:
                print(f"     ⚠️ dtrait/generate HTTP {resp.status_code}: {resp.text[:200]}")
                return None
            data = resp.json() or {}
            plain_dtrait = data.get("encrypted_dtrait")
            if not plain_dtrait and data.get("bdinstall_payload_data"):
                raw_b64 = str(data["bdinstall_payload_data"])
                try:
                    decoded = base64.b64decode(raw_b64).decode("utf-8")
                    plain_dtrait = decoded
                except Exception:
                    plain_dtrait = raw_b64
            if plain_dtrait:
                print(
                    f"     ✓ 原生 BDInstallDtrait 已生成 (len={len(plain_dtrait)}, "
                    f"prefix={plain_dtrait[:12]}..., chain={data.get('chain')})"
                )
                return str(plain_dtrait)
            print(f"     ⚠️ dtrait/generate 未返回有效载荷: {str(data)[:200]}")
            return None
        except Exception as exc:
            print(f"     ⚠️ dtrait/generate 请求失败: {exc}")
            return None

    def _bind_dtrait_service(self, encrypted_dtrait: str) -> bool:
        """注册 bind_dtrait=true 时 POST /service/2/dtrait/ 提交绑定（log.snssdk.com）。

        对齐 requestBindDtrait（Grace 0x112cd8cd4）：{device_id, encrypted_dtrait}。
        仅当注册响应 bind_dtrait 为真时调用；调用方已保证。
        """
        try:
            dtrait_headers: Dict[str, str] = {"x-tt-request-tag": "t=0;n=1"}
            dtrait_btg = self.device.build_bd_ticket_guard_headers(
                path="/service/2/dtrait/",
                include_cert=False,
                use_local_ree_v3=True,
            )
            if dtrait_btg:
                dtrait_headers.update(dtrait_btg)
            resp = self.device.call_api(
                method="POST",
                url=f"{STATS_COLLECT_BASE_URL}/service/2/dtrait/",
                params=STATS_COLLECT_EXTRA_PARAMS,
                body={"device_id": self.device.device_id, "encrypted_dtrait": encrypted_dtrait},
                need_tc_encrypt=False,
                log_service=True,
                extra_headers=dtrait_headers,
            )
            ok = False
            if resp.status_code == 200:
                try:
                    resp_json = resp.json()
                except Exception:
                    resp_json = None
                if isinstance(resp_json, dict):
                    msg = str(resp_json.get("message") or "").strip().lower()
                    code = resp_json.get("code")
                    if msg in ("success", "ok"):
                        ok = True
                    elif msg == "" and (code in (None, 0, "0")):
                        ok = True
                else:
                    ok = False
            print(f"  {'✓' if ok else '⚠️'} POST /service/2/dtrait/ (bind_dtrait) -> HTTP {resp.status_code} {resp.text[:160]}")
            return ok
        except Exception as exc:
            print(f"  ⚠️ /service/2/dtrait/ 绑定异常（可跳过）: {exc}")
            return False

    def step_mssdk_report_and_token(
        self,
        scene: str = "did-iid-update",
        live_relay: bool = False,
        fresh_seed: bool = False,
        export_iphonems_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """步骤 1.5: 调用签名服原生 MetaSec 捕获通道上报 /sdi/get_token 与 /ri/report（对齐 HAR #66/#69）。

        默认模式：从签名服 POST /api/mssdk/capture 获取原生后台线程生成的完整 Protobuf 信封，
        签名并发送到 mssdk.bytedance.com。
        live_relay=True 模式：在本地 127.0.0.1 临时监听回灌回调，worker 捕获到请求时同步由本机
        签名并经当前设备代理实发 mssdk.bytedance.com，再将服务端真实返回的 76B/56B Protobuf
        响应写回 MetaSec (Grace+0x1134d5fbc x3)，让 MetaSec 原生解密并落盘新设备专属 .iphonems。
        """
        print("\n" + "=" * 80)
        mode_tag = " [LIVE-RELAY" + (" + FRESH-SEED" if fresh_seed else "") + "]" if live_relay else ""
        print(f"[步骤 1.5] MetaSec 上报 (mssdk.bytedance.com /sdi/get_token & /ri/report){mode_tag}")
        print("=" * 80)

        summary: Dict[str, Any] = {"ok": False, "get_token": None, "report": None}
        if not self.device.device_id:
            print("  ⚠️ 缺少 device_id，跳过 MetaSec 上报")
            return summary

        def _send_mssdk_request(
            target_url: str,
            body_bytes: bytes,
            raw_hdrs: Optional[Dict[str, Any]] = None,
            timeout: int = 20,
        ):
            hdrs_map = raw_hdrs if isinstance(raw_hdrs, dict) else {}
            extra_headers = {
                "User-Agent": str(hdrs_map.get("user-agent") or "ByteDance-MSSDK"),
                "Accept": str(hdrs_map.get("accept") or "*/*"),
                "Accept-Encoding": str(hdrs_map.get("accept-encoding") or "gzip, deflate"),
                "sdk-version": str(hdrs_map.get("sdk-version") or "2"),
                "sdk_aid": str(hdrs_map.get("sdk_aid") or "3019"),
                "passport-sdk-version": str(hdrs_map.get("passport-sdk-version") or "5.19.0"),
                "passport-sdk-settings": str(
                    hdrs_map.get("passport-sdk-settings") or "device_transfer_s_0,device_transfer_ab_0"
                ),
                "x-vc-bdturing-sdk-version": str(hdrs_map.get("x-vc-bdturing-sdk-version") or "4.0.2"),
                "x-tt-request-tag": str(hdrs_map.get("x-tt-request-tag") or "t=0;n=0;s=0"),
                "tt-request-time": str(hdrs_map.get("tt-request-time") or int(time.time() * 1000)),
                "x-ss-dp": "482431",
            }
            btg_path = urllib.parse.urlsplit(target_url).path or "/"
            # 对齐真机 16.3.0 guest2104 域名切分：/sdi/get_token 保持 mssdk.bytedance.com，
            # /ri/report 走 mssdk.doubao.com（设 DOUBAO_MSSDK_UNIFY_HOST=1 可切回全走 mssdk.doubao.com）。
            unify_host = os.environ.get("DOUBAO_MSSDK_UNIFY_HOST", "0") == "1"
            if "mssdk.bytedance.com" in target_url and (unify_host or "/ri/report" in btg_path):
                target_url = target_url.replace("mssdk.bytedance.com", "mssdk.doubao.com")
            extra_headers.update(
                self.device.build_bd_ticket_guard_headers(
                    path=btg_path,
                    include_cert=False,
                    use_local_ree_v3=True,
                )
            )
            return self.device.call_api(
                method="POST",
                url=target_url,
                params=None,
                body=body_bytes,
                content_type="application/octet-stream",
                override_params=True,
                device_register=False,
                log_service=True,
                extra_headers=extra_headers,
                timeout=timeout,
            )

        params: Dict[str, str] = {"deviceId": str(self.device.device_id), "scene": scene}
        if self.device.install_id:
            params["installId"] = str(self.device.install_id)
        vendor_id = str(self.device.device_info.get("vendor_id") or "").strip()
        if vendor_id:
            params["vendorId"] = vendor_id
        if fresh_seed:
            params["freshSeed"] = "true"
        if export_iphonems_dir:
            params["exportIphonemsDir"] = export_iphonems_dir

        relay_server = None
        relay_thread = None
        relayed_ok = [0]
        relayed_counts: Dict[str, int] = {"get_token": 0, "report": 0}
        relay_lock = threading.Lock()

        if live_relay:
            class _RelayHandler(BaseHTTPRequestHandler):
                timeout = 25

                def log_message(self, format, *args):  # noqa: A002
                    return

                def do_POST(self):  # noqa: N802
                    try:
                        if self.connection is not None:
                            self.connection.settimeout(25)
                    except OSError:
                        pass
                    length = int(self.headers.get("Content-Length") or 0)
                    raw = self.rfile.read(length) if length > 0 else b"{}"
                    out_payload: Dict[str, Any] = {"status": 0, "bodyBase64": ""}
                    try:
                        req_obj = json.loads(raw.decode("utf-8"))
                        t_url = str(req_obj.get("url") or "")
                        b_bytes = base64.b64decode(str(req_obj.get("bodyBase64") or ""))
                        raw_hdrs = req_obj.get("headers") if isinstance(req_obj.get("headers"), dict) else None
                        key = "get_token" if "/sdi/get_token" in t_url else ("report" if "/ri/report" in t_url else "other")
                        # 保护对 self.device（含代理刷新/Cookie）与 summary/relayed_counts 的并发访问
                        with relay_lock:
                            resp = _send_mssdk_request(t_url, b_bytes, raw_hdrs, timeout=20)
                            ok = resp.status_code == 200
                            resp_bytes = resp.content or b""
                            if ok:
                                relayed_ok[0] += 1
                            if key in ("get_token", "report"):
                                relayed_counts[key] += 1
                                summary[key] = {
                                    "ok": ok,
                                    "http_status": resp.status_code,
                                    "body_len": len(b_bytes),
                                    "resp_len": len(resp_bytes),
                                    "relayed": True,
                                    "count": relayed_counts[key],
                                }
                            seq_no = relayed_counts.get(key, 1)
                        print(
                            f"  {'✓' if ok else '⚠️'} [RELAY] POST mssdk {key}#{seq_no} (body={len(b_bytes)}B) "
                            f"-> HTTP {resp.status_code} ({len(resp_bytes)}B) 回灌 MetaSec"
                        )
                        out_payload = {
                            "status": resp.status_code,
                            "bodyBase64": base64.b64encode(resp_bytes).decode("ascii"),
                        }
                    except Exception as exc:
                        print(f"  ⚠️ [RELAY] 转发 mssdk 异常: {exc}")
                    resp_json = json.dumps(out_payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp_json)))
                    self.end_headers()
                    self.wfile.write(resp_json)

            relay_server = ThreadingHTTPServer(("127.0.0.1", 0), _RelayHandler)
            relay_server.daemon_threads = True
            relay_port = relay_server.server_address[1]
            relay_thread = threading.Thread(target=relay_server.serve_forever, daemon=True)
            relay_thread.start()
            params["relayUrl"] = f"http://127.0.0.1:{relay_port}/relay"

        try:
            cap_resp = self._post_sign_service(
                "/api/mssdk/capture",
                params=params,
                timeout=90,
            )
            if cap_resp.status_code != 200:
                print(f"  ⚠️ /api/mssdk/capture HTTP {cap_resp.status_code}: {cap_resp.text[:160]}")
                return summary
            cap_data = cap_resp.json() or {}
        except Exception as exc:
            print(f"  ⚠️ /api/mssdk/capture 请求失败（跳过）: {exc}")
            return summary
        finally:
            if relay_server is not None:
                try:
                    relay_server.shutdown()
                    relay_server.server_close()
                except Exception:
                    pass

        if "iphonems_files" in cap_data:
            summary["iphonems_files"] = cap_data.get("iphonems_files")
        if cap_data.get("exported_iphonems_dir"):
            summary["exported_iphonems_dir"] = cap_data.get("exported_iphonems_dir")
        if "post_medusa_chars" in cap_data:
            summary["post_medusa_chars"] = cap_data.get("post_medusa_chars")

        if live_relay:
            print(
                f"  ✓ [RELAY] 完成: relayed_ok={relayed_ok[0]} post_medusa_chars={summary.get('post_medusa_chars')} "
                f"iphonems_files={len(summary.get('iphonems_files') or {})} "
                f"exported={summary.get('exported_iphonems_dir')}"
            )
            summary["ok"] = relayed_ok[0] > 0
            return summary

        sent_ok = 0
        for key in ("get_token", "report"):
            entry = cap_data.get(key)
            if not isinstance(entry, dict) or not entry.get("sendable"):
                status = entry.get("envelope_status") if isinstance(entry, dict) else "missing"
                print(f"  ⚠️ mssdk {key} 不可发送（envelope_status={status}），跳过")
                continue
            target_url = str(entry.get("url") or "")
            body_b64 = str(entry.get("body_base64") or "")
            if not target_url or not body_b64:
                continue
            try:
                body_bytes = base64.b64decode(body_b64)
                raw_hdrs = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
                resp = _send_mssdk_request(target_url, body_bytes, raw_hdrs)
                ok = resp.status_code == 200
                if ok:
                    sent_ok += 1
                summary[key] = {
                    "ok": ok,
                    "http_status": resp.status_code,
                    "body_len": len(body_bytes),
                    "f4_len": entry.get("f4_length"),
                    "resp_len": len(resp.content or b""),
                }
                print(
                    f"  {'✓' if ok else '⚠️'} POST mssdk {key} (body={len(body_bytes)}B, f4={entry.get('f4_length')}B) "
                    f"-> HTTP {resp.status_code} ({len(resp.content or b'')}B)"
                )
            except Exception as exc:
                print(f"  ⚠️ POST mssdk {key} 异常（可跳过）: {exc}")
                summary[key] = {"ok": False, "error": str(exc)}
        summary["ok"] = sent_ok > 0
        return summary

    def step_log_settings_and_alert(self) -> bool:
        """冷启动日志配置 + 激活检查（log_settings / app_alert_check，真机时序在 dtrait 之前）。"""
        print("\n" + "=" * 80)
        print("[步骤 log_settings/app_alert_check] 日志配置与激活检查")
        print("=" * 80)

        key = self._tracker_key
        iv = self._tracker_iv
        # HAR #114 冷启动实测（is_cold_launch=1）：open_method 实值为 "app_icon"（真机无 "cold_launch"）
        open_method = str(self.device.device_info.get("open_method") or "app_icon")

        # 2.1 log_settings：日志配置 + 服务端时间
        log_settings_ok = False
        settings_body = {
            "magic_tag": "ss_app_log",
            "header": self.app_log_header(open_method=open_method, network_quality=5),
            "key": key,
            "iv": iv,
            "uid_enable": 1,
        }
        try:
            resp = self.device.call_api(
                method="POST",
                url=f"{APP_LOG_BASE_URL}/service/2/log_settings/",
                body=settings_body,
                need_tc_encrypt=True,
                log_service=True,
                extra_headers={
                    "aid": V16_BUILD_META["aid"],
                    "x-tt-request-tag": "t=0;n=0;s=-1",
                },
            )
            log_settings_ok = resp.status_code == 200
            print(f"  {'✓' if log_settings_ok else '⚠️'} POST /service/2/log_settings/ -> HTTP {resp.status_code} ({len(resp.content)}B)")
            if log_settings_ok:
                settings = decrypt_app_log_response(resp, key, iv)
                self._server_time = int(settings.get("server_time") or self._server_time)
                config = settings.get("config") or {}
                print(
                    f"     server_time={self._server_time}, batch_event_interval={config.get('batch_event_interval')}, "
                    f"use_new_encrypt={config.get('use_new_encrypt')}"
                )
        except Exception as exc:
            print(f"  ⚠️ log_settings 异常（继续后续流程）: {exc}")

        # 2.2 app_alert_check：激活状态检查（空 body，form 类型）
        # HAR #120 + IPA BDInstall.m (kTTInstallServiceIsActivated) + APK com.bytedance.bdinstall.c：
        # 新设备激活前必须传 is_activated=0，仅在服务端返回 data.is_activated=1 后本地才标记为 1。
        alert_ok = False
        is_activated_flag = "1" if self.device.device_info.get("is_activated") in (1, "1", True) else "0"
        try:
            alert_resp = self.device.call_api(
                method="POST",
                url="/service/2/app_alert_check/",
                params={
                    "iid": self.device.install_id,
                    "ac": "WIFI",
                    "app_name": V16_BUILD_META["app_name"],
                    "channel": V16_BUILD_META["channel"],
                    "device_platform": "iphone",
                    "idfa": str(self.device.device_info.get("idfa") or DEFAULT_IDFA),
                    "vid": self.app_log_vendor_id(),
                    "device_token": self.device.device_token,
                    "is_upgrade_user": "0",
                    "version_code": current_app_log_app_version(),
                    "device_id": self.device.device_id,
                    "timezone": "8",
                    "os_version": self.device.os_version,
                    "aid": V16_BUILD_META["aid"],
                    "is_activated": is_activated_flag,
                },
                body=None,
                content_type="application/x-www-form-urlencoded",
                log_service=True,
                override_params=True,
                extra_headers={
                    "x-tt-request-tag": "t=0;n=1;s=-1" if is_activated_flag == "0" else "t=0;n=0;s=-1",
                },
            )
            alert_ok = alert_resp.status_code == 200
            print(f"  {'✓' if alert_ok else '⚠️'} POST /service/2/app_alert_check/ (is_activated={is_activated_flag}) -> HTTP {alert_resp.status_code}")
            if alert_ok:
                try:
                    alert_json = alert_resp.json()
                    if isinstance(alert_json, dict) and (alert_json.get("data") or {}).get("is_activated") == 1:
                        self.device.device_info["is_activated"] = 1
                    print(f"     body={alert_resp.text[:120]}")
                except Exception:
                    pass
        except Exception as exc:
            print(f"  ⚠️ app_alert_check 异常（可跳过）: {exc}")
        return bool(log_settings_ok and alert_ok)

    def step_app_log_batch1(self) -> bool:
        """app_log 首包（launch + launch_trace，固定 s=-1；真机时序在 dtrait 之后）。"""
        print("\n" + "=" * 80)
        print("[步骤 app_log #1] 首包埋点上报 (launch + launch_trace, s=-1)")
        print("=" * 80)
        return self.send_app_log_batch(include_launch=True, request_from=7, request_tag="s=-1")

    def step_app_log_reporting(self, include_stats_collect: bool = True) -> bool:
        """步骤 2/6: 日志配置、激活检查与首包埋点上报（对齐 16.0.0 冷启动时序）。

        兼容包装：log_settings + app_alert_check + app_log#1（+ 可选 stats_collect）。
        """
        print("\n" + "=" * 80)
        print("[步骤 2/6] 日志配置与埋点上报 (log_settings / app_alert_check / app_log / stats_collect)")
        print("=" * 80)

        self.step_log_settings_and_alert()
        # 2.3 app_log 首包（launch + launch_trace，固定 s=-1）
        app_log_ok = self.step_app_log_batch1()
        if include_stats_collect:
            return self.step_stats_collect()
        return app_log_ok

    def step2_settings_and_risk_config(self) -> bool:
        """步骤 3/6: 拉取全局配置、AB 实验与策略配置。"""
        print("\n" + "=" * 80)
        print("[步骤 2/5] 配置中心 / AB 实验 / 策略配置")
        print("=" * 80)

        endpoints = [
            ("GET", "https://settings-api.doubao.com/service/settings/v3/", None, None),
            ("GET", "https://abtest-ch.snssdk.com/common", None, None),
            ("POST", "https://security.snssdk.com/api/byte/config/v5/", {"p1": []}, "application/json"),
            # 对齐 HAR entry #100：GET /model/api/arithmetics（www.doubao.com），响应 Set-Cookie 下发新 odin_tt
            ("GET", "https://www.doubao.com/model/api/arithmetics", None, None),
        ]
        ok_count = 0
        for method, url, payload, ct in endpoints:
            try:
                arith_params = None
                arith_override = False
                prev_odin_tt = str(getattr(self.device, "odin_tt", "") or "")
                if "arithmetics" in url:
                    # 对齐 HAR entry101(1-based; www.doubao.com,200) 的 14 键口径：
                    # status/app_name=Grace/channel/app_version/device_platform/sdk_version/
                    # device_type/package_name/region/platform_sdk_version/device_id/
                    # os_version/platformSDKVersion/aid。entry108(doubao.com,301) query 同为此 14 键。
                    # 仅在此调用点用 override_params=True 跳过 build_common_params 合并
                    # （脚本原 58 键合并 + app_name=nova_ai 与 HAR 不符），不改其他端点口径。
                    arith_params = {
                        "status": "0",
                        "app_name": "Grace",
                        "channel": V16_BUILD_META["channel"],
                        "app_version": V16_BUILD_META["app_version"],
                        "device_platform": "iphone",
                        "sdk_version": "19.6.0",
                        "device_type": self.device.device_type,
                        "package_name": "com.bot.doubao",
                        "region": "CN",
                        "platform_sdk_version": "2.9.115",
                        "device_id": self.device.device_id,
                        "os_version": self.device.os_version,
                        "platformSDKVersion": "2.9.115",
                        "aid": V16_BUILD_META["aid"],
                    }
                    arith_override = True
                resp = self.device.call_api(
                    method=method, url=url, body=payload, content_type=ct, params=arith_params,
                    override_params=arith_override,
                )
                print(f"  {'✓' if resp.status_code == 200 else '⚠️'} {method} {url} -> HTTP {resp.status_code}")
                if resp.status_code == 200:
                    ok_count += 1
                if "abtest-ch" in url and resp.status_code == 200:
                    self._backfill_ab_sdk_version(resp)
                # 通过 call_api 前后 self.device.odin_tt 变化判定是否由 arithmetics 下发了新 odin_tt
                # （call_api 内已调用 sync_cookies_from_response 完整解析 Set-Cookie）。
                if "arithmetics" in url and resp.status_code == 200:
                    curr_odin_tt = str(getattr(self.device, "odin_tt", "") or "")
                    odin_updated = bool(curr_odin_tt) and (curr_odin_tt != prev_odin_tt)
                    if odin_updated:
                        self.device.device_info["odin_tt"] = curr_odin_tt
                        print(f"     ✓ odin_tt 已刷新: len={len(curr_odin_tt)}")
                        if getattr(self.device, "xss_early_stage", False):
                            self.device.xss_early_stage = False
                            self.device.device_info["xss_early_stage"] = False
                            print("     ✓ x-ss-cookie 早期阶段已结束（切换 odin_tt 单值，依据：arithmetics 响应刷新了 odin_tt）")
                    elif getattr(self.device, "xss_early_stage", False):
                        print(
                            "     ⚠️ arithmetics HTTP 200 但响应无新 odin_tt，保持 xss_early_stage=True"
                            "（原因：call_api 后 device.odin_tt 未变化，不清标记）"
                        )
                    if self.device_file:
                        try:
                            self.device.save_device_file(self.device_file)
                        except Exception as save_exc:
                            print(f"     ⚠️ 持久化设备文件失败: {save_exc}")
            except (requests.RequestException, ValueError) as exc:
                print(f"  ⚠️ {method} {url} 异常（可跳过）: {exc}")
        return ok_count > 0

    def _backfill_ab_sdk_version(self, resp: Any) -> None:
        """解析 abtest 响应，把实验 vid 回填为 device_info["ab_sdk_version"]。

        HAR 实证（#139 → #54/#26 解密）：ab_sdk_version 是逗号拼接的实验 vid 列表，
        如 "19107806,18900581,19260756,18941076,16701861,18031001"（顺序不稳定，
        #114 为另一排列）。其中 16701861/18031001 不在本次 abtest 响应中（本地持久化
        的历史实验 vid），故规则：本次响应 type=1（AB 层）实验的 vid 按响应顺序拼接，
        再把 device_info 中已存的历史 vid（不在本次响应里）追加在后、去重保序；
        无任何元素时保持 ""（对齐未拉取 AB 实验前状态）。
        """
        try:
            payload = resp.json() if hasattr(resp, "json") else {}
        except Exception as exc:
            print(f"     ⚠️ abtest 响应解析失败，ab_sdk_version 保持为空: {exc}")
            return
        data = (payload or {}).get("data") if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            print("     ⚠️ abtest 响应无 data 实验字典，ab_sdk_version 保持为空")
            return
        vids: List[str] = []
        for exp in data.values():
            if not isinstance(exp, dict) or exp.get("type") != 1:
                continue
            vid = exp.get("vid")
            if vid is not None and str(vid) not in vids:
                vids.append(str(vid))
        existed = str(self.device.device_info.get("ab_sdk_version") or "")
        for old in (p.strip() for p in existed.split(",") if p.strip()):
            if old not in vids:
                vids.append(old)
        if vids:
            self.device.device_info["ab_sdk_version"] = ",".join(vids)
            print(f"     ✓ ab_sdk_version 已回填（{len(vids)} 个 vid）: {self.device.device_info['ab_sdk_version'][:96]}")
        else:
            print("     ⚠️ abtest 响应无 type=1 实验 vid，ab_sdk_version 保持为空")

    def step3_alice_launch_modules(self) -> bool:
        """步骤 3/5: 调用 16.0.0 四路 Alice 启动接口。"""
        print("\n" + "=" * 80)
        print("[步骤 3/5] Alice 启动模块 (user/launch/core, basic, im, audio)")
        print("=" * 80)

        # 全新设备冷启动首启为 true；复用设备文件（已有 device_id）为 false
        # （HAR #130 样本为已注册老设备 new_user=0，故 false/false）。
        is_fresh = bool(self._is_fresh_device)
        launches = [
            ("/alice/user/launch/core",
             {"is_first_install_cold_start": is_fresh, "is_first_cold_start": is_fresh}, True),
            ("/alice/basic/launch", {}, False),
            ("/alice/im/launch", {"im_config": False}, False),
            ("/alice/audio/launch", {}, False),
        ]
        core_ok = True
        for path, payload, required in launches:
            try:
                resp = self.device.call_api(method="POST", url=path, body=payload)
                ok = resp.status_code == 200
                code = None
                if ok:
                    try:
                        code = resp.json().get("code")
                    except (ValueError, AttributeError):
                        pass
                print(f"  {'✓' if ok else '⚠️'} {path} -> HTTP {resp.status_code} code={code}")
            except (requests.RequestException, ValueError) as exc:
                ok = False
                print(f"  ⚠️ {path} 异常: {exc}")
            if required and not ok:
                core_ok = False
        return core_ok

    def _step_timon_config(self) -> bool:
        """真机 16.3.0 T+1.67s: GET timon.zijieapi.com/api/timon_config_proxy/config/get。"""
        try:
            params = {
                "app_id": V16_BUILD_META["aid"],
                "channel": V16_BUILD_META["channel"],
                "client_version": V16_BUILD_META["update_version_code"],
                "did": str(self.device.device_id or "0"),
                "platform": "iphone",
                "uid": "0",
                "os_version": str(self.device.os_version or "16.1.1"),
                "device_type": str(self.device.device_type or "iPhone12,1"),
                "device_brand": "iPhone",
            }
            resp = self.device.call_api(
                method="GET",
                url="https://timon.zijieapi.com/api/timon_config_proxy/config/get",
                params=params,
                override_params=True,
                log_service=True,
            )
            ok = resp.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} GET timon.zijieapi.com/api/timon_config_proxy/config/get -> HTTP {resp.status_code}")
            return ok
        except Exception as exc:
            print(f"  ⚠️ timon_config_proxy 异常（可跳过）: {exc}")
            return False

    def _step_security_config_sync(self, stage: str = "refresh") -> bool:
        """POST security.snssdk.com/api/byte/config/v5/（真机冷启 + 前台/对话前多次同步）。"""
        try:
            resp = self.device.call_api(
                method="POST",
                url="https://security.snssdk.com/api/byte/config/v5/",
                body={"p1": []},
                content_type="application/json",
            )
            ok = resp.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} POST security.snssdk.com/api/byte/config/v5/ [{stage}] -> HTTP {resp.status_code}")
            return ok
        except Exception as exc:
            print(f"  ⚠️ security.snssdk.com [{stage}] 异常（可跳过）: {exc}")
            return False

    def _step_pitaya_distribute(self) -> bool:
        """真机 16.3.0 T+6.59s: POST pitaya.bytedance.com/api/v4/pitaya/distribute。"""
        try:
            body = {
                "fast": {"bridge": "3.16.0", "version": "2.16.0"},
                "sdk_version": "2.16.0",
                "model_selector": {"coreml": "1"},
                "app_version": current_app_log_app_version(),
                "update": "all",
                "native": {"operation": "1.0.0"},
                "local_lib_info": {},
                "channel": V16_BUILD_META["channel"],
                "use_mid_platform_dep": True,
                "device_id": str(self.device.device_id or ""),
                "aid": str(V16_BUILD_META["aid"]),
                "cep": {
                    "cep_exp_configs": [{"cep_exp_type": 1, "cep_exp_version": "1.7.0"}],
                    "cep_version": "1.7.0",
                },
                "protocol_version": "4.1.0",
                "platform": "ios",
                "uid": "",
                "os_version": str(self.device.os_version or "16.1.1"),
                "engine": {
                    "foundation": "3.1.0",
                    "libs": {"num": "3.0.0", "cv2": "2.0.0"},
                    "bridge": "3.16.0",
                    "version": "3.0.0",
                },
                "feature_engineering_version": "1.0.0",
                "package": {},
                "ml": {"ByteDT": "2.1.6", "ByteNN": "3.12.90"},
                "device": str(self.device.device_type or "iPhone12,1"),
            }
            resp = self.device.call_api(
                method="POST",
                url="https://pitaya.bytedance.com/api/v4/pitaya/distribute",
                params={"aid": str(V16_BUILD_META["aid"]), "device_id": str(self.device.device_id or "")},
                override_params=True,
                body=body,
                content_type="application/json; encoding=utf-8",
            )
            ok = resp.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} POST pitaya.bytedance.com/api/v4/pitaya/distribute -> HTTP {resp.status_code}")
            return ok
        except Exception as exc:
            print(f"  ⚠️ pitaya/distribute 异常（可跳过）: {exc}")
            return False

    def _send_location_info(self, upload_source: str = "bdlocation_background_switch") -> bool:
        """POST /location/info/（XOR-0x9d + base64 + locinfo= 编码）。"""
        try:
            payload = {
                "status": {
                    "restricted_mode": 2,
                    "permission": 40,
                    "is_bluetooth_open": True,
                    "system_region": "CN",
                    "system_language": "zh-Hans-CN",
                    "location_mode": 48,
                    "device_type": 1,
                },
                "is_vpn": False,
                "is_proxy": False,
                "timestamp": int(time.time()),
                "upload_source": upload_source,
                "region_info": {
                    "locale": "zh-CN",
                    "system_language": "zh",
                    "system_region": "CN",
                },
            }
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            xored = bytes(c ^ 0x9D for c in raw)
            enc = base64.b64encode(xored).decode("ascii")
            body = "locinfo=" + urllib.parse.quote(enc, safe="")
            resp = self.device.call_api(
                method="POST",
                url="/location/info/",
                body=body,
                content_type="application/x-www-form-urlencoded",
                params={"app_id": "482431", "sdk_version": "2.20.6", "use-olympus-account": "1"},
            )
            ok = resp.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} /location/info/ [{upload_source}] -> HTTP {resp.status_code}")
            return ok
        except Exception as exc:
            print(f"  ⚠️ /location/info/ [{upload_source}] 失败: {exc}")
            return False

    def _send_monitor_collect_batch(self, host: str = "mon.doubao.com", phase: str = "launch") -> bool:
        """POST https://{host}/monitor/collect/batch/（对齐真机 tc 帧 + settings_params + list 事件）。"""
        try:
            now_ms = int(time.time() * 1000)
            now_sec = str(now_ms // 1000)
            app_ver = str(V16_BUILD_META["app_version"])
            upd_ver = str(V16_BUILD_META["update_version_code"])
            dev_model = str(self.device.device_type or "iPhone12,1")
            os_ver = str(self.device.os_version or "16.1.1")
            session_id = str(uuid.uuid4()).upper()
            settings_params_482431 = {
                "is_dora_user": "0",
                "heimdallr_version": "34338756_0.8.107.0-alpha.2.Doubao",
                "sdk_version": "34338756_0.8.107.0-alpha.2.Doubao",
                "aid": "482431",
                "flow_process_name": "Grace",
                "ac": "WIFI",
                "app_name": "nova_ai",
                "doubao_update_version_code": upd_ver,
                "timezone": "8",
                "os_version": os_ver,
                "crash_version": "1.0",
                "is_env_abnormal": "0",
                "update_version_code": upd_ver,
                "app_version": app_ver,
                "device_model": dev_model,
                "appName": "nova_ai",
                "version_name": app_ver,
                "user_is_login": str(self.device.user_is_login or "0"),
                "klink_egdi": str(self.device.klink_egdi or ""),
                "access": "WIFI",
                "os": "iOS",
                "device_id": str(self.device.device_id or "0"),
                "device_brand": "iPhone",
                "resolution": self.app_log_resolution(),
                "app_language": "zh",
                "package_name": "com.bot.doubao",
                "flow_app_variant": "doubao",
                "system_language_detail": "zh-CN",
                "tz_name": "Asia/Shanghai",
                "region": "CN",
                "pkg_type": "release_version",
                "dora_status": "0",
                "carrier": "",
                "device_performance_level": "3",
                "channel": V16_BUILD_META["channel"],
                "is_mac_arm": "0",
                "display_name": "豆包",
                "install_id": str(self.device.install_id or "0"),
                "mcc_mnc": "",
                "openudid": "",
                "is_upgrade_user": "0",
                "carrier_region": "",
                "last_calculate_timestamp": now_sec,
                "doubao_device_type": dev_model,
                "version_code": app_ver,
                "doubao_device_brand": "iPhone",
                "uid": str(self.device.uid or ""),
                "minor_version": "1",
                "device_type": dev_model,
                "build_number": upd_ver,
                "enterprise_mode": "0",
                "device_platform": "iphone",
                "heimdallr_version_code": "8107",
                "use-olympus-account": "1",
                "language": "zh",
                "doubao_device_platform": "iphone",
                "sim_region": "",
                "doubao_os_version": os_ver,
            }
            if phase == "cold_zijie":
                event_data = [
                    {
                        "update_version_code": upd_ver,
                        "category": {
                            "current_page": "login_home",
                            "page_style": "full_screen",
                            "previous_page": "landing",
                            "is_tourist_mode": "0",
                            "enter_method": "landing",
                            "page": "login_home",
                        },
                        "seq_no_type": 1,
                        "single_point_only": 0,
                        "network_quality": 5,
                        "timestamp": now_ms,
                        "log_type": "service_monitor",
                        "service": "page_enter_monitor",
                        "app_version": app_ver,
                        "network_type": 4,
                        "session_id": session_id,
                    }
                ]
            elif phase == "post_launch":
                event_data = [
                    {
                        "update_version_code": upd_ver,
                        "category": {"phase": "default_check", "info": "default_miss_root"},
                        "seq_no_type": 1,
                        "single_point_only": 0,
                        "network_quality": 4,
                        "timestamp": now_ms,
                        "log_type": "service_monitor",
                        "service": "launch_check_monitor",
                        "sdk_version": "34338756_0.8.107.0-alpha.2.Doubao",
                        "app_version": app_ver,
                        "network_type": 4,
                        "session_id": session_id,
                    }
                ]
            else:
                event_data = [
                    {
                        "update_version_code": upd_ver,
                        "category": {"status": 1},
                        "extra": {"log": "jsworker init successfully", "timestamp": now_ms},
                        "seq_no_type": 1,
                        "single_point_only": 0,
                        "network_quality": 4,
                        "timestamp": now_ms,
                        "log_type": "service_monitor",
                        "service": "jsworker_init_monitor",
                        "app_version": app_ver,
                        "network_type": 4,
                        "session_id": session_id,
                    }
                ]
            monitor_body = {
                "settings_params": {"482431": settings_params_482431},
                "list": [{"data": event_data}],
            }
            resp = self.device.call_api(
                method="POST",
                url=f"https://{host}/monitor/collect/batch/",
                body=monitor_body,
                need_tc_encrypt=True,
                log_service=True,
                params={
                    "language": "zh",
                    "host_aid": "482431",
                    "device_performance_level": "3",
                    "is_upgrade_user": "0",
                    "region": "CN",
                    "mcc_mnc": "",
                },
            )
            ok = resp.status_code == 200
            print(f"  {'✓' if ok else '⚠️'} POST https://{host}/monitor/collect/batch/ [{phase}, tc] -> HTTP {resp.status_code}")
            return ok
        except Exception as exc:
            print(f"  ⚠️ https://{host}/monitor/collect/batch/ [{phase}] 失败: {exc}")
            return False

    def _step_pre_chat_reporting(self) -> None:
        """前置上报：真机 16.3.0 在 alice launch 后、stats_collect #2 前发出的接口。

        - /location/info/（XOR-0x9d + base64 + locinfo= 编码）
        - mon.doubao.com/monitor/collect/batch/（tc 帧加密 + settings_params + list 启动事件）
        - /biz/onboarding/is_hit_risk_word（新用户引导词校验）
        """
        self._send_location_info(upload_source="bdlocation_cold_start")
        self._send_monitor_collect_batch(host="mon.doubao.com", phase="post_launch")

        # /biz/onboarding/is_hit_risk_word
        try:
            risk_body = {
                "text": [
                    {"text": "你好", "is_hit": False, "item_id": 621559555702274},
                ],
                "scene": 1,
                "rule_type": 1,
            }
            resp = self.device.call_api(
                method="POST", url="/biz/onboarding/is_hit_risk_word", body=risk_body,
            )
            print(f"  {'✓' if resp.status_code == 200 else '⚠️'} /biz/onboarding/is_hit_risk_word -> HTTP {resp.status_code}")
        except Exception as exc:
            print(f"  ⚠️ /biz/onboarding/is_hit_risk_word 失败: {exc}")

    def step4_preload_user_and_creativity(self) -> bool:
        """步骤 4/5: 预热用户配置与创意入口（对齐 16.0.0 路径）。"""
        print("\n" + "=" * 80)
        print("[步骤 4/5] 用户配置与创意入口预热")
        print("=" * 80)

        preload_calls = [
            (
                "/alice/user/config/pull",
                {
                    "reason": 1,
                    "objects": [
                        1, 2, 3, 4, 5, 6, 7, 50, 60, 70, 71, 73, 74, 80, 90,
                        110, 112, 113, 116, 117, 120, 130, 131, 140, 141, 142,
                        149, 154, 143, 144, 153, 152, 177, 178, 1001, 1002,
                        1004, 1005, 147, 175, 210, 211,
                    ],
                },
            ),
            ("/creativity/new_user_landing", {}),
            ("/notice/user_client_state", {"conn_status_code": 1}),
            (
                "/im/message/send_rate_limit",
                {
                    "sequence_id": str(uuid.uuid4()).upper(),
                    "cmd": 2260,
                    "version": "1",
                    "uplink_body": {"check_message_send_rate_limit_uplink_body": {}},
                    "channel": 2,
                },
            ),
        ]
        ok_count = 0
        for path, payload in preload_calls:
            try:
                resp = self.device.call_api(method="POST", url=path, body=payload)
                ok = resp.status_code == 200
                extra = ""
                if path == "/im/message/send_rate_limit" and ok:
                    try:
                        rl = (
                            resp.json()
                            .get("downlink_body", {})
                            .get("check_message_send_rate_limit_downlink_body", {})
                        )
                        if rl:
                            extra = f" is_limit={rl.get('is_limit')} limit_time={rl.get('limit_time')}"
                    except (ValueError, AttributeError):
                        pass
                if ok:
                    ok_count += 1
                print(f"  {'✓' if ok else '⚠️'} {path} -> HTTP {resp.status_code}{extra}")
            except (requests.RequestException, ValueError) as exc:
                print(f"  ⚠️ {path} 异常（可跳过）: {exc}")
        return ok_count > 0

    def step5_chat_lifecycle(
        self,
        message: str = "你好",
        close_after: bool = True,
        sinr_wait_seconds: float = 0.0,
        retry_chat_delay: float = 0.0,
        skip_dtrait_sinr: bool = False,
    ) -> SSEResult:
        """步骤 5/5: 执行完整会话闭环（进房 -> SSE 流式对话 -> 离场已读）。"""
        print("\n" + "=" * 80)
        print("[步骤 5/5] 完整会话闭环 (DouBaoChat)")
        print("=" * 80)

        chat = DouBaoChat(self.device)
        self.last_chat = chat
        result = chat.chat(
            message,
            close_after=close_after,
            sinr_wait_seconds=sinr_wait_seconds,
            retry_on_710022002_delay=retry_chat_delay,
            skip_dtrait_sinr=skip_dtrait_sinr,
        )
        self.last_sse_result = result
        return result

    def step_cold2_restart_cycle(
        self,
        cold1_started_at: float,
        cold1_min_seconds: float = 75.0,
        cold2_wait_seconds: float = 11.0,
        encrypted_dtrait: Optional[str] = None,
        mssdk_live_relay: bool = False,
    ) -> bool:
        """模拟真机冷启 #2（对齐 fast-extract-doubao-guests.py 25/25 PASS 时序）。

        真机在冷启 #1 首问收到 710022002 后会继续停留（总冷启 #1 ~82s），随后杀掉重开进入冷启 #2：
        重置进程级会话态（session_id / tracker key&iv / batch 计数 / 旧 Badger 载荷），
        刷新 stats_collect fetch_config、is_activated=0 二次 device_register（真机 [380]）、
        app_log launch、settings/alice launch 及可选二次 mssdk 上报，再补等 cold2_wait_seconds。
        """
        elapsed_c1 = time.time() - float(cold1_started_at or 0.0)
        rem_c1 = float(cold1_min_seconds) - elapsed_c1
        if rem_c1 > 0:
            print(f"\n  ⏳ [冷启 #1 尾声] 当前已运行 {elapsed_c1:.1f}s，补等 {rem_c1:.1f}s 对齐真机冷启 #1 窗口...")
            time.sleep(rem_c1)

        self.reset_cold_session_state()

        print("\n" + "=" * 80)
        print("[冷启 #2] 二次冷启动刷新（fetch_config -> device_register(is_activated=0) -> app_log -> mssdk×2 -> alice）")
        print("=" * 80)
        self.step_stats_collect_fetch_config()
        time.sleep(0.3)
        ok_reg = self.step1_device_register(force_refresh=True)
        time.sleep(0.5)
        self.step_log_settings_and_alert()
        time.sleep(0.3)
        self.step_app_log_batch1()
        time.sleep(0.5)
        if mssdk_live_relay:
            # 对齐真机冷启 #2（real_10_2_pass/pass2）：/sdi/get_token 后连续发出 2 次 /ri/report
            self.step_mssdk_report_and_token(
                scene="cold_start,after_launch",
                live_relay=True,
                fresh_seed=False,
            )
            time.sleep(0.5)
        self.step2_settings_and_risk_config()
        time.sleep(0.5)
        ok_alice = self.step3_alice_launch_modules()
        time.sleep(0.5)
        self.step_post_launch_app_log_batch()
        if encrypted_dtrait:
            time.sleep(0.5)
            self.step_stats_collect_second(encrypted_dtrait)
        if cold2_wait_seconds > 0:
            print(f"\n  ⏳ [冷启 #2] 等待 {cold2_wait_seconds:.1f}s 对齐真机落盘补刷窗口...")
            time.sleep(cold2_wait_seconds)
        return bool(ok_reg and ok_alice)

    def run_full_flow(
        self,
        message: str = "你好",
        close_after: bool = True,
        sinr_wait_seconds: float = 0.0,
        retry_chat_delay: float = 0.0,
        mssdk_live_relay: bool = False,
        mssdk_fresh_seed: bool = False,
        export_iphonems_dir: Optional[str] = None,
        on_device_ready: Optional[Any] = None,
        on_mssdk_ready: Optional[Any] = None,
        cold2_cycle: bool = False,
        cold1_min_seconds: float = 75.0,
        cold2_wait_seconds: float = 11.0,
        interaction_app_log: bool = False,
        interaction_before_chat: bool = False,
        interaction_wait_seconds: float = 15.0,
    ) -> bool:
        """运行完整端到端流程（唯一编排入口，真机 16.3.0 冷启动时序）。

        stats_collect #1(fetch_config) → device_register(含 get_client_cert/get_sec_ts/account/info/v2)
        → log_settings/app_alert_check → dtrait → app_log #1 → mssdk /sdi/get_token + /ri/report
        → settings/risk + alice/*/launch → app_log #2 → (等待 delay_sec) stats_collect #2
        → preload → chat/completion（可选 interaction_before_chat 前置或 interaction_app_log 遇 710022002 补发）。
        """
        print("=" * 80)
        print(f"豆包 {V16_BUILD_META.get('app_version', '16.0.0')} 全链路流程：首次打开 -> 对话结束")
        print("=" * 80)
        self.step_results = {}
        cold1_started_at = time.time()

        # a. stats_collect 第一段（fetch_config）：真机最早发出，早于 device_register
        ok = self.step_stats_collect_fetch_config()
        self.step_results["stats_collect_fetch_config"] = ok
        time.sleep(0.3)

        # b. 设备注册（内部已含 get_client_cert → get_sec_ts → account/info/v2）
        ok = self.step1_device_register()
        did = str(getattr(self.device, "device_id", "") or "").strip()
        if not ok or not did or did == "0":
            self.step_results["device_register"] = False
            return False
        self.step_results["device_register"] = True
        self._sync_device_timing()
        if callable(on_device_ready):
            try:
                on_device_ready()
            except Exception as exc:
                print(f"  ⚠️ on_device_ready 回调异常（继续流程）: {exc}")
        time.sleep(0.5)

        # c. log_settings + app_alert_check（真机在 dtrait 之前；app_log #1 在 dtrait 之后）
        self.step_results["log_settings_and_alert"] = bool(self.step_log_settings_and_alert())
        time.sleep(0.5)

        # d. dtrait 生成并绑定（bind_dtrait=true 时 POST /service/2/dtrait/）
        encrypted_dtrait = self.step_dtrait_generate_and_bind()
        self.step_results["dtrait"] = bool(encrypted_dtrait)
        # 真机 T+3.72s：dtrait 之后、app_log #1 之前发出 mon.zijieapi.com/monitor/collect/batch/
        self._send_monitor_collect_batch(host="mon.zijieapi.com", phase="cold_zijie")
        time.sleep(0.5)

        # e. app_log #1（launch + launch_trace，固定 s=-1）
        ok = self.step_app_log_batch1()
        self.step_results["app_log_batch1"] = bool(ok)
        time.sleep(0.5)

        # f. MetaSec /sdi/get_token 与 /ri/report
        if mssdk_live_relay and not export_iphonems_dir and self.device.device_id:
            export_iphonems_dir = str(
                Path(__file__).resolve().parent.parent
                / "data"
                / "devices"
                / f"iphonems_{self.device.device_id}"
                / ".iphonems"
            )
        mssdk_res = self.step_mssdk_report_and_token(
            live_relay=mssdk_live_relay,
            fresh_seed=mssdk_fresh_seed,
            export_iphonems_dir=export_iphonems_dir,
        )
        self.last_mssdk_result = mssdk_res
        self.step_results["mssdk_report_and_token"] = bool(mssdk_res.get("ok"))
        if callable(on_mssdk_ready) and mssdk_res.get("exported_iphonems_dir"):
            try:
                new_signer = on_mssdk_ready(str(mssdk_res["exported_iphonems_dir"]), mssdk_res)
                if new_signer:
                    new_signer = str(new_signer).rstrip("/")
                    self.sign_service = new_signer
                    self.device.sign_service = new_signer
                    print(f"  ✓ 已切换后半段签名服到本设备专属 .iphonems 实例: {new_signer}")
                    self._sync_device_timing(force=True)
            except Exception as exc:
                print(f"  ⚠️ on_mssdk_ready 回调异常（继续使用原签名服）: {exc}")
        # 真机 T+6.59s：MetaSec 激活后立即拉取 Pitaya 端侧分发策略
        self._step_pitaya_distribute()
        time.sleep(0.5)

        # g. 配置中心 / AB 实验 / 策略配置 + Alice 启动模块
        self.step_results["settings_and_risk_config"] = bool(self.step2_settings_and_risk_config())
        time.sleep(0.8)
        if not self.step3_alice_launch_modules():
            print("❌ 核心启动步骤失败，终止流程")
            self.step_results["alice_launch"] = False
            return False
        self.step_results["alice_launch"] = True
        time.sleep(0.8)

        # h. 补发第 2 批 app_log（携带 batch#1 回填的游客 uid 与 s=1）
        ok = self.step_post_launch_app_log_batch()
        self.step_results["app_log_batch2"] = bool(ok)
        time.sleep(0.8)

        # h2. 前置上报（真机 16.3.0 在 alice launch 之后、stats_collect #2 之前发出）
        self._step_pre_chat_reporting()
        time.sleep(0.3)

        # i. 等待 delay_sec（构造参数 stats_collect_delay_seconds 优先覆盖）后 stats_collect #2
        delay = (
            float(self.stats_collect_delay_seconds)
            if self.stats_collect_delay_seconds is not None
            else float(self._stats_collect_delay_sec)
        )
        if delay > 0:
            print(f"\n  ⏳ stats_collect 第二段前等待 {delay:.1f}s（delay_sec）...")
            time.sleep(delay)
        ok = self.step_stats_collect_second(encrypted_dtrait)
        self.step_results["stats_collect_second"] = bool(ok)
        time.sleep(0.8)

        # i2. 前移 /passport/dtrait/sinr/（真机 T+24.78s，紧接 stats_collect #2 后、早于对话）
        early_sinr_ok = False
        try:
            early_sinr_ok = bool(DouBaoChat(self.device).report_dtrait_sinr())
        except Exception as exc:
            print(f"  ⚠️ 前置 dtrait/sinr 异常（将在对话前重试）: {exc}")
        self.step_results["dtrait_sinr"] = early_sinr_ok
        if early_sinr_ok and sinr_wait_seconds > 0:
            print(f"  ⏳ 前置 sinr 成功，等待 {sinr_wait_seconds:.1f}s 异步放行窗口...")
            time.sleep(sinr_wait_seconds)

        # i3. 对话前二次环境/监控/策略刷新（对齐真机 T+42s 前台活跃窗口）
        self._step_security_config_sync(stage="pre_chat")
        self._send_location_info(upload_source="bdlocation_background_switch")
        self._send_monitor_collect_batch(host="mon.doubao.com", phase="pre_chat")
        time.sleep(0.3)

        # j. 用户配置预热 + 会话闭环
        self.step_results["preload_user_and_creativity"] = bool(self.step4_preload_user_and_creativity())
        time.sleep(0.5)
        if interaction_before_chat:
            print("\n  📨 [16.3.0 app_log] 对话前前置发送交互 13 项 event_v3 批量上报 (request_from=2)...")
            ok_pre_inter = self.step_interaction_app_log_batch(
                conversation_id="",
                question=message,
                request_from=2,
            )
            self.step_results["app_log_interaction_rf2_before_chat"] = bool(ok_pre_inter)
            if interaction_wait_seconds > 0:
                print(f"  ⏳ [16.3.0 app_log] 前置上报完成，等待 {interaction_wait_seconds:.1f}s 后发起首聊...")
                time.sleep(interaction_wait_seconds)
        result = self.step5_chat_lifecycle(
            message=message,
            close_after=close_after,
            sinr_wait_seconds=0.0 if early_sinr_ok else sinr_wait_seconds,
            retry_chat_delay=retry_chat_delay,
            skip_dtrait_sinr=early_sinr_ok,
        )
        self.step_results["first_chat_ok"] = result.error is None
        if interaction_app_log and result.error and "710022002" in str(result.error):
            conv_id = str(
                getattr(result, "conversation_id", "")
                or getattr(getattr(self, "last_chat", None), "conversation_id", "")
                or getattr(self.device, "conversation_id", "")
                or ""
            )
            print("\n  📨 [16.3.0 app_log] 首聊触发 710022002，发送交互后 13 项 event_v3 批量上报 (request_from=2)...")
            ok_inter = self.step_interaction_app_log_batch(
                conversation_id=conv_id,
                question=message,
                request_from=2,
            )
            self.step_results["app_log_interaction_rf2"] = bool(ok_inter)
            if interaction_wait_seconds > 0:
                print(f"  ⏳ [16.3.0 app_log] 等待 {interaction_wait_seconds:.1f}s 服务端异步放行后复测对话...")
                time.sleep(interaction_wait_seconds)
            result = self.step5_chat_lifecycle(
                message=message,
                close_after=close_after,
                sinr_wait_seconds=0.0,
                retry_chat_delay=0.0,
                skip_dtrait_sinr=True,
            )
        if cold2_cycle and result.error and "710022002" in str(result.error):
            ok_c2 = self.step_cold2_restart_cycle(
                cold1_started_at=cold1_started_at,
                cold1_min_seconds=cold1_min_seconds,
                cold2_wait_seconds=cold2_wait_seconds,
                encrypted_dtrait=encrypted_dtrait,
                mssdk_live_relay=mssdk_live_relay,
            )
            self.step_results["cold2_restart"] = bool(ok_c2)
            self.step_results["preload_user_and_creativity"] = bool(self.step4_preload_user_and_creativity())
            time.sleep(0.5)
            result = self.step5_chat_lifecycle(
                message=message,
                close_after=close_after,
                sinr_wait_seconds=0.0,
                retry_chat_delay=retry_chat_delay,
            )
        self.step_results["chat"] = result.error is None
        return result.error is None

    def run_cold_register_for_login(
        self,
        persist_file: Optional[str] = None,
        mssdk_live_relay: bool = False,
        mssdk_fresh_seed: bool = False,
        include_launch_steps: bool = True,
    ) -> Dict[str, Any]:
        """纯本地冷注册新设备（为后续香港代理 + Redline 短信登录产出完整可用设备档案）。

        步骤：stats_collect #1 → device_register(含 get_client_cert/get_sec_ts/account/info/v2)
        → log_settings/app_alert_check → dtrait 绑定 → app_log #1 → mssdk → (可选) settings/risk + alice launch
        → 持久化完整设备 JSON。
        """
        print("=" * 80)
        print("豆包 16.0.0 新设备冷注册（登录前准备）")
        print("=" * 80)
        self.step_results = {}

        ok = self.step_stats_collect_fetch_config()
        self.step_results["stats_collect_fetch_config"] = bool(ok)
        time.sleep(0.2)

        ok = self.step1_device_register()
        did = str(getattr(self.device, "device_id", "") or "").strip()
        if not ok or not did or did == "0":
            self.step_results["device_register"] = False
            return {
                "ok": False,
                "stage": "device_register_failed",
                "device_id": self.device.device_id,
                "steps": dict(self.step_results),
            }
        self.step_results["device_register"] = True
        self._sync_device_timing()
        if persist_file:
            self.device.save_device_file(persist_file)
        time.sleep(0.3)

        self.step_results["log_settings_and_alert"] = bool(self.step_log_settings_and_alert())
        time.sleep(0.3)

        encrypted_dtrait = self.step_dtrait_generate_and_bind()
        self.step_results["dtrait"] = bool(encrypted_dtrait)
        time.sleep(0.3)

        ok = self.step_app_log_batch1()
        self.step_results["app_log_batch1"] = bool(ok)
        time.sleep(0.3)

        mssdk_res = self.step_mssdk_report_and_token(
            live_relay=mssdk_live_relay,
            fresh_seed=mssdk_fresh_seed,
        )
        self.last_mssdk_result = mssdk_res
        self.step_results["mssdk_report_and_token"] = bool(mssdk_res.get("ok"))

        if include_launch_steps:
            self.step_results["settings_and_risk_config"] = bool(self.step2_settings_and_risk_config())
            time.sleep(0.4)
            alice_ok = self.step3_alice_launch_modules()
            self.step_results["alice_launch"] = bool(alice_ok)

        if persist_file:
            self.device.save_device_file(persist_file)

        return {
            "ok": True,
            "stage": "device_ready",
            "device_id": self.device.device_id,
            "install_id": self.device.install_id,
            "device_file": persist_file or "",
            "has_dtrait": bool(encrypted_dtrait),
            "has_btg_cert": bool(self.device.device_info.get("bd_ticket_server_cert_sn")),
            "has_sec_ts": bool(getattr(self.device, "badger_sec_ts", "")),
            "steps": dict(self.step_results),
        }


def main():
    parser = argparse.ArgumentParser(description="豆包 16.0.0 首次打开到对话结束全链路脚本")
    parser.add_argument("--sign-service", default="http://127.0.0.1:9999", help="本地 unidbg 签名服务地址")
    parser.add_argument("--device-file", default=None, help="已有有效设备 JSON 文件路径（可选）")
    parser.add_argument("--message", default="你好", help="发送的测试消息")
    parser.add_argument("--allow-static-stats-collect-frame", action="store_true", default=False,
                        help="允许 stats_collect 第二段在动态构建失败时回退 HAR #43 静态老设备帧（默认关闭）")
    parser.add_argument("--stats-collect-delay-seconds", type=float, default=None,
                        help="覆盖 stats_collect 服务端 delay_sec（默认读取服务端值，缺省 10s）")
    parser.add_argument("--proxy", nargs="?", const="auto", default=None,
                        help="出口代理：不传直连；--proxy 自动取巨量IP；--proxy <巨量取IP链接|ip:port|socks5h://user:passip:port>；环境变量 DOUBAO_PROXY 同效（取IP链接会自动现取新IP，TTL约50秒）")
    parser.add_argument("--mssdk-live-relay", action="store_true", default=False,
                        help="mssdk 步骤启用真实中继（POST mssdk.bytedance.com /sdi/get_token + /ri/report，触发 mode=2 补全）")
    parser.add_argument("--mssdk-fresh-seed", action="store_true", default=False,
                        help="mssdk 步骤启用 fresh-seed（导出该设备专属 .iphonems 种子）")
    parser.add_argument("--auto-hk-login", action="store_true", default=False,
                        help="一条龙模式：冷注册新设备后自动走香港短效代理 + Redline 接码完成短信登录并对话分享")
    parser.add_argument("--output-device", default=None,
                        help="配合 --auto-hk-login：持久化已登录设备 JSON 路径（默认 data/devices/device_hk_reg_<ts>.json）")
    parser.add_argument("--register-new-user", action="store_true", default=False,
                        help="配合 --auto-hk-login：1454 场景自动注册新号")
    parser.add_argument("--no-chat", action="store_true", default=False,
                        help="配合 --auto-hk-login：仅完成冷注册 + 短信登录，不跑对话分享")
    args = parser.parse_args()

    if args.auto_hk_login:
        from doubao_hk_providers import HKProxyPool, RedlineSMSClient
        from doubao_sms_login import run_redline_auto_login

        out_device = args.output_device or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data",
            "devices",
            f"device_hk_reg_{time.strftime('%Y%m%d%H%M%S')}.json",
        )
        hk_pool = HKProxyPool.from_env(preferred="auto")
        initial_proxy = args.proxy
        if not initial_proxy and hk_pool.configured_kinds():
            initial_proxy = "hk"
        flow = DouBaoFullFlow(
            sign_service=args.sign_service,
            device_file=args.device_file,
            proxy=initial_proxy,
            allow_static_stats_collect_frame=args.allow_static_stats_collect_frame,
            stats_collect_delay_seconds=args.stats_collect_delay_seconds,
        )
        reg_res = flow.run_cold_register_for_login(
            persist_file=out_device,
            mssdk_live_relay=args.mssdk_live_relay,
            mssdk_fresh_seed=args.mssdk_fresh_seed,
        )
        if not reg_res.get("ok"):
            print(json.dumps({"ok": False, "cold_register": reg_res}, ensure_ascii=False, indent=2))
            raise SystemExit(1)
        redline = RedlineSMSClient.from_env()
        login_res = run_redline_auto_login(
            dev=flow.device,
            redline=redline,
            hk_proxy_pool=hk_pool if hk_pool.configured_kinds() else None,
            register_new_user=args.register_new_user,
            persist_file=out_device,
            with_chat=not args.no_chat,
            chat_message=args.message,
        )
        summary = {
            "ok": bool(login_res.get("ok")),
            "device_file": out_device,
            "cold_register": reg_res,
            "auto_login": login_res,
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        raise SystemExit(0 if summary["ok"] else 1)

    flow = DouBaoFullFlow(
        sign_service=args.sign_service,
        device_file=args.device_file,
        proxy=args.proxy,
        allow_static_stats_collect_frame=args.allow_static_stats_collect_frame,
        stats_collect_delay_seconds=args.stats_collect_delay_seconds,
    )
    flow.run_full_flow(
        message=args.message,
        mssdk_live_relay=args.mssdk_live_relay,
        mssdk_fresh_seed=args.mssdk_fresh_seed,
    )


if __name__ == "__main__":
    main()
