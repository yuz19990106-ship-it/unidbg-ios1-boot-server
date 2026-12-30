#!/usr/bin/env python3
"""
豆包 16.0.0 设备管理器与通用签名请求客户端

对齐真机抓包 api-normal.doubao.com_2026_12_09_13_09_33.har 与 Java 侧 DoubaoV16RequestSupport：
- 统一使用 api-normal.doubao.com（可按需覆盖）
- 规范化 Query 编码（App Store -> App%20Store，无重复 ?）
- 签名与发送使用完全一致的原始字节（修复 JSON 空格差异及 ttEncrypt 密文未参与签名的缺陷）
- 自动携带 Cookie（install_id / device_token / 可选登录态）并透传给 /api/gorgon/sign
- 支持 SSE 流式响应（stream=True）
"""

import base64
import contextlib
import hashlib
import importlib.util
import json
import math
import os
import random
import re
import secrets
import tempfile
import time
import urllib.parse
import uuid
from typing import Any, Dict, Optional, Set, Tuple, Union

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

import requests

DEFAULT_BASE_URL = "https://api-normal.doubao.com"
DEFAULT_BOT_ID = "7234781073513644036"

_PROXY_SOCKS_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}$")
_HK_PROXY_ALIASES = {
    "hk": "auto",
    "hk:auto": "auto",
    "hk:trustsource": "trustsource",
    "trustsource": "trustsource",
    "hk:miyaip": "miyaip",
    "miyaip": "miyaip",
}


# 巨量 IP 动态代理取 IP 接口（接口证书域名为 bd.juliangip.com，与主机名不匹配，
# 取 IP 时默认 verify=False）。pt=2 为 socks5，TTL 约 50 秒，须启动时现取。
JULIANG_PROXY_API_URL = (
    "https://v2.api.juliangip.com/company/dynamic/getips"
    "?auto_white=1&filter=1&num=1&pt=2&result_type=text&split=1"
    "&trade_no=2657264786002268&sign=f3d5194f928d65925f4af6905b1b721b"
)


def get_juliang_proxy_api_url() -> str:
    """获取巨量动态代理提取链接（支持环境变量覆盖，默认使用内置 JULIANG_PROXY_API_URL）。"""
    return (
        os.environ.get("DOUBAO_JULIANG_PROXY_API_URL")
        or os.environ.get("JULIANG_PROXY_API_URL")
        or JULIANG_PROXY_API_URL
    ).strip()


def _parse_hk_proxy_mode(proxy: Optional[str]) -> Optional[str]:
    if not proxy:
        return None
    return _HK_PROXY_ALIASES.get(str(proxy).strip().lower())


def _mask_proxy_display(proxy_url: Optional[str]) -> str:
    if not proxy_url:
        return ""
    try:
        from doubao_hk_providers import mask_proxy_url
        return mask_proxy_url(proxy_url)
    except Exception:
        return str(proxy_url)


def has_brotli_decoder() -> bool:
    """检查当前 Python 环境是否支持 urllib3 自动解码 Brotli (`Content-Encoding: br`)。"""
    return (
        importlib.util.find_spec("brotli") is not None
        or importlib.util.find_spec("brotlicffi") is not None
    )


def fetch_socks5_proxy(
    api_url: Optional[str] = None,
    timeout: int = 20,
    verify: bool = False,
) -> str:
    """向巨量 IP 接口取一个新 SOCKS5 出口，返回 ``socks5h://ip:port``。

    接口证书与主机名不匹配（CN=bd.juliangip.com），故默认 verify=False；
    该 IP TTL 仅约 50 秒，返回值应立即用于建连。
    """
    resolved_url = (api_url or "").strip() or get_juliang_proxy_api_url()
    resp = requests.get(resolved_url, timeout=timeout, verify=verify)
    resp.raise_for_status()
    text = resp.text.strip()
    m = _PROXY_SOCKS_RE.search(text)
    if not m:
        raise RuntimeError(f"取 IP 失败，巨量接口返回: {text[:200]!r}")
    return f"socks5h://{m.group(0)}"


def resolve_proxy(proxy: Optional[str]) -> Optional[str]:
    """把 --proxy 参数归一化为 requests 可用的代理 URL。

    - None/空 → None（直连）
    - ``hk`` / ``hk:auto`` / ``hk:trustsource`` / ``hk:miyaip`` → 从香港短效代理池（TrustSource -> MiyaIP）取出口
    - ``getips?...`` 巨量取 IP 链接（或 juliangip.com 域名）→ 现取一个新 IP
    - ``ip:port`` → 补 ``socks5h://`` 前缀
    - 已带 scheme 的完整代理 URL 原样返回
    """
    if not proxy:
        return None
    p = proxy.strip()
    hk_mode = _parse_hk_proxy_mode(p)
    if hk_mode is not None:
        from doubao_hk_providers import HKProxyPool
        with HKProxyPool.from_env(preferred=hk_mode) as pool:
            return pool.acquire().to_url()
    if p in ("auto", "juliang", "巨量"):
        return fetch_socks5_proxy()
    if "getips" in p or "juliangip.com" in p:
        return fetch_socks5_proxy(p if "://" in p else f"https://{p}")
    if _PROXY_SOCKS_RE.match(p):
        return f"socks5h://{p}"
    return p

# 真实 iOS 机型档案库（避免多设备碰撞于同一机型/分辨率/主板代号）
IOS_DEVICE_PROFILES: Dict[str, Dict[str, Any]] = {
    "iPhone12,1": {
        "device_type": "iPhone12,1",
        "hardware_model": "N104AP",
        "screen_width": "414.0",
        "screen_height": "896.0",
        "screen_scale": 2,
        "resolution": "828*1792",
        "os_version": "16.6.1",
    },
    "iPhone13,2": {
        "device_type": "iPhone13,2",
        "hardware_model": "D53gAP",
        "screen_width": "390.0",
        "screen_height": "844.0",
        "screen_scale": 3,
        "resolution": "1170*2532",
        "os_version": "16.1.1",
    },
    "iPhone13,3": {
        "device_type": "iPhone13,3",
        "hardware_model": "D53pAP",
        "screen_width": "390.0",
        "screen_height": "844.0",
        "screen_scale": 3,
        "resolution": "1170*2532",
        "os_version": "16.5.1",
    },
    "iPhone14,2": {
        "device_type": "iPhone14,2",
        "hardware_model": "D63AP",
        "screen_width": "390.0",
        "screen_height": "844.0",
        "screen_scale": 3,
        "resolution": "1170*2532",
        "os_version": "16.6.1",
    },
    "iPhone14,5": {
        "device_type": "iPhone14,5",
        "hardware_model": "D17AP",
        "screen_width": "390.0",
        "screen_height": "844.0",
        "screen_scale": 3,
        "resolution": "1170*2532",
        "os_version": "16.7.2",
    },
    "iPhone14,7": {
        "device_type": "iPhone14,7",
        "hardware_model": "D27AP",
        "screen_width": "390.0",
        "screen_height": "844.0",
        "screen_scale": 3,
        "resolution": "1170*2532",
        "os_version": "17.2.1",
    },
    "iPhone15,2": {
        "device_type": "iPhone15,2",
        "hardware_model": "D73AP",
        "screen_width": "393.0",
        "screen_height": "852.0",
        "screen_scale": 3,
        "resolution": "1179*2556",
        "os_version": "17.4.1",
    },
    "iPhone15,3": {
        "device_type": "iPhone15,3",
        "hardware_model": "D74AP",
        "screen_width": "430.0",
        "screen_height": "932.0",
        "screen_scale": 3,
        "resolution": "1290*2796",
        "os_version": "17.5.1",
    },
    "iPhone16,1": {
        "device_type": "iPhone16,1",
        "hardware_model": "D83AP",
        "screen_width": "393.0",
        "screen_height": "852.0",
        "screen_scale": 3,
        "resolution": "1179*2556",
        "os_version": "17.6.1",
    },
}


def get_ios_device_profile(device_type: Optional[str] = None) -> Dict[str, Any]:
    """按机型标识查找真实 iOS 设备档案；传 ``random`` 随机挑选，未命中回退 iPhone13,2。"""
    key = str(device_type or "").strip()
    if key.lower() == "random":
        chosen = secrets.choice(list(IOS_DEVICE_PROFILES.keys()))
        return dict(IOS_DEVICE_PROFILES[chosen])
    if key in IOS_DEVICE_PROFILES:
        return dict(IOS_DEVICE_PROFILES[key])
    return dict(IOS_DEVICE_PROFILES["iPhone13,2"])


def _deterministic_uuid4(seed: str) -> str:
    """从种子确定性派生合法 RFC 4122 UUIDv4（版本位固定为 4，变体位 10xx），用于老设备补齐 IDFV/CDID。"""
    raw = bytearray(hashlib.sha256(seed.encode("utf-8")).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40  # UUID version 4
    raw[8] = (raw[8] & 0x3F) | 0x80  # RFC 4122 variant
    return str(uuid.UUID(bytes=bytes(raw))).upper()


def _generate_flow_process_id() -> str:
    """生成合理区间内的随机 iOS 进程号（10000~65000）。"""
    return str(10000 + secrets.randbelow(55001))


@contextlib.contextmanager
def _exclusive_file_lock(lock_path: str):
    """POSIX 文件排他锁（fcntl.flock），保护设备文件原子写与备份免受并发竞争。"""
    if fcntl is None:
        yield
        return
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _atomic_write_private_bytes(target_path: str, payload: bytes) -> None:
    """同目录临时文件（0o600）+ flush/fsync + os.replace 原子落盘。"""
    abs_target = os.path.abspath(target_path)
    parent = os.path.dirname(abs_target) or "."
    os.makedirs(parent, exist_ok=True)
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{os.path.basename(abs_target)}.",
            suffix=".tmp",
            dir=parent,
        )
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        os.replace(tmp_path, abs_target)
        tmp_path = ""
        try:
            os.chmod(abs_target, 0o600)
        except OSError:
            pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _load_device_file_with_backup(device_file: str) -> Dict[str, Any]:
    """加载设备 JSON；若主文件 JSONDecodeError，自动尝试从 `<path>.bak` 恢复。"""
    def _read_dict(p: str) -> Dict[str, Any]:
        with open(p, "r", encoding="utf-8") as f:
            obj = json.load(f)
        if not isinstance(obj, dict):
            raise json.JSONDecodeError("设备 JSON 顶层必须为对象", "", 0)
        return obj

    try:
        return _read_dict(device_file)
    except json.JSONDecodeError as primary_err:
        bak_path = f"{device_file}.bak"
        if os.path.isfile(bak_path):
            try:
                recovered = _read_dict(bak_path)
                print(
                    f"⚠️ 设备文件损坏 ({device_file}: {primary_err})，"
                    f"已自动从备份恢复: {bak_path}"
                )
                return recovered
            except (OSError, json.JSONDecodeError) as bak_err:
                raise ValueError(
                    f"设备文件 JSON 损坏且备份不可用: path={device_file} ({primary_err}); "
                    f"bak={bak_path} ({bak_err})"
                ) from primary_err
        raise ValueError(
            f"设备文件 JSON 损坏且无可用备份: path={device_file} ({primary_err})"
        ) from primary_err


V16_BUILD_META = {
    "aid": "482431",
    "app_name": "nova_ai",
    "app_version": "16.0.0",
    "version_name": "16.0.0",
    "version_code": "16.0.0",
    "build_number": "16000047",
    "update_version_code": "16000047",
    "channel": "App Store",
    "sdk_version": "2",
    "passport_sdk_version": "5.19.0",
    "passport_sdk_settings": "device_transfer_s_0,device_transfer_ab_0",
    "bd_turing_sdk_version": "4.0.2",
    "flow_git_commit_id": "0106aa389b24b896b9f0f8b3d1148682c03ae4e0",
    "flow_build_job_id": "978353881",
    "flow_build_branch": "release/261123",
    "flow_process_id": "23848",
    "flow_process_name": "Grace",
    "flow_app_variant": "doubao",
    "device_type": "iPhone13,2",
    "os_version": "16.1.1",
    "screen_width": "390.0",
    "screen_height": "844.0",
}

# 真机 16.3.0 / build 16030045 基线（来源：2026-12-30 Reqable 全链路抓包 diag_reqable_chat_01，
# device_id=2301704263199705，/chat/completion id=541 的 requestLine + 45 个请求头）。
# 仅当 DOUBAO_APP_PROFILE=16.3.0 时整体覆盖 V16_BUILD_META 的对应键，默认仍走 16.0.0 基线，
# 以免影响既有 16.0.0 HAR 对齐用例。
V16_3_BUILD_META = {
    "app_version": "16.3.0",
    "version_name": "16.3.0",
    "version_code": "16.3.0",
    "build_number": "16030045",
    "update_version_code": "16030045",
    "flow_git_commit_id": "cbebe980312827637edb9246c93c7ac90f08136d",
    "flow_build_job_id": "1026699840",
    "flow_build_branch": "release/261214",
}
# 注：flow_process_id 不入 profile —— 它是每次进程启动派生的运行时值（真机抓包时为 4412），
# 由设备自身的 flow_process_id 字段承载，写死会在换容器后失真。

# 真机 16.3.0 相对 16.0.0 新增的业务请求头（同样仅 16.3.0 profile 下附加）。
V16_3_EXTRA_HEADERS = {
    "imsdk_is_auto": "0",
    "x-tt-cmcdv2": "pi=3",
    "x-tt-sse-monitor": (
        "cap=gw-ts_v1,kind_v1;event-level_v1=50,50,500,200;parser-ver=doubao-v2;v=1"
    ),
}


def apply_app_profile(profile: Optional[str] = None) -> str:
    """按 DOUBAO_APP_PROFILE 切换 16.0.0 / 16.3.0 构建基线，返回生效的 profile 名。

    profile 为空时读环境变量；取值 "16.3.0" 时把 V16_3_BUILD_META 覆盖进 V16_BUILD_META
    （原地更新，故 build_common_params / build_common_headers 等所有读取方自动生效），
    其余取值保持 16.0.0 基线不变。
    """
    name = (profile if profile is not None else os.environ.get("DOUBAO_APP_PROFILE") or "").strip()
    if name == "16.3.0":
        V16_BUILD_META.update(V16_3_BUILD_META)
    return name


def active_app_profile() -> str:
    """当前生效的 app profile 名（"" 表示默认 16.0.0 基线）。"""
    return (os.environ.get("DOUBAO_APP_PROFILE") or "").strip()


_V16_BUILD_META_DEFAULT = dict(V16_BUILD_META)


def reset_app_profile() -> None:
    """把 V16_BUILD_META 还原为 16.0.0 默认基线（撤销 apply_app_profile 的原地覆盖）。"""
    V16_BUILD_META.clear()
    V16_BUILD_META.update(_V16_BUILD_META_DEFAULT)


def new_trace_id() -> str:
    """生成 W3C traceparent 格式 x-tt-trace-id：00-{32hex}-{16hex}-01"""
    return f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01"


def build_url_with_params(base_url: str, params: Dict[str, Any], duplicate: bool = False) -> str:
    """合并 URL 已有 query 与附加参数，使用 %20 编码空格，避免重复 ?。

    duplicate=True 时模拟真机 TTNet 层行为：把公共参数整组再原样拼接一遍
    （真机 16.3.0 实测 /chat/completion 等接口 47 个公共参数出现 2 份 = 98 KV / 51 唯一键），
    仅改变 query 字符串，键值集合不变。
    """
    split = urllib.parse.urlsplit(base_url)
    merged = dict(urllib.parse.parse_qsl(split.query, keep_blank_values=True))
    for k, v in params.items():
        merged[str(k)] = "" if v is None else str(v)
    encoded_query = urllib.parse.urlencode(merged, quote_via=urllib.parse.quote)
    if duplicate:
        encoded_query = f"{encoded_query}&{encoded_query}"
    return urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, encoded_query, split.fragment))


def _existing_int(value: Any) -> Optional[int]:
    """解析设备 JSON 中的整型字段；缺失或非法返回 None。"""
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _device_timing_seed(device_info: Dict[str, Any], device_id: str = "") -> str:
    """设备时间上下文派生种子：device_id > 设备内 device_id > vendor_id > 已持久化随机种子。"""
    return str(
        device_id
        or device_info.get("device_id")
        or device_info.get("vendor_id")
        or device_info.get("_timing_seed")
        or ""
    )


def _derive_timing_tail(seed: str, label: str, modulo: int) -> int:
    """按 sha256("<seed>:<label>") 确定性派生 [0, modulo) 范围内的尾数。"""
    digest = hashlib.sha256(f"{seed}:{label}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % modulo


def ensure_device_timing(device_info: Dict[str, Any], device_id: str = "") -> Dict[str, Any]:
    """补齐/派生设备时间上下文并写回 device_info（跨端契约见 docs/REMEDIATION_2026-12-26.md）。

    字段：mb_time / sys_install_sec / mcmeta_nsec / carrier_nsec / overlay_nsec /
    boot_time_sec / boot_usec。已有字段保持不动，重复调用幂等。
    """
    # mb_time：MCMeta.plist 时间戳（全链路唯一基准）；缺失时生成距今 30~300 天的历史时间
    mb_time_raw = device_info.get("mb_time")
    if isinstance(mb_time_raw, (int, float)):
        mb_time = f"{float(mb_time_raw):.6f}"
    else:
        mb_time = str(mb_time_raw or "").strip()
    if not mb_time:
        past_offset = random.uniform(30 * 86400, 300 * 86400)
        mb_time = f"{time.time() - past_offset:.6f}"
    device_info["mb_time"] = mb_time

    try:
        mb_val = float(mb_time)
    except (TypeError, ValueError):
        past_offset = random.uniform(30 * 86400, 300 * 86400)
        mb_val = time.time() - past_offset
        mb_time = f"{mb_val:.6f}"
        device_info["mb_time"] = mb_time
    mb_sec = math.floor(mb_val)
    frac_nsec = int(round((mb_val - mb_sec) * 1e9))
    if frac_nsec >= 1_000_000_000:
        mb_sec += 1
        frac_nsec -= 1_000_000_000

    # 系统安装秒恒等于 floor(mb_time) - 25；MCMeta 纳秒 = mb_time 小数部分
    sys_install_sec = _existing_int(device_info.get("sys_install_sec"))
    if sys_install_sec is None:
        sys_install_sec = mb_sec - 25
    device_info["sys_install_sec"] = sys_install_sec

    mcmeta_nsec = _existing_int(device_info.get("mcmeta_nsec"))
    if mcmeta_nsec is None:
        mcmeta_nsec = frac_nsec
    device_info["mcmeta_nsec"] = mcmeta_nsec

    # Carrier/Overlay 纳秒与开机微秒按设备确定性派生
    seed = _device_timing_seed(device_info, device_id)
    prev_seed = str(device_info.get("_timing_seed") or "")
    if not seed:
        # 无任何稳定标识时用随机种子（绝不用固定占位值，否则多台新设备尾数全碰撞）
        seed = f"rand-{secrets.randbelow(1 << 63):x}"
    # 种子从随机占位升级为稳定标识（如新建设备拿到 vendor_id）时重算派生尾数
    reseed = bool(prev_seed) and prev_seed != seed and (
        prev_seed == "pending" or prev_seed.startswith("rand-")
    )
    carrier_nsec = None if reseed else _existing_int(device_info.get("carrier_nsec"))
    if carrier_nsec is None:
        carrier_nsec = _derive_timing_tail(seed, "carrier_nsec", 1_000_000_000)
    device_info["carrier_nsec"] = carrier_nsec

    overlay_nsec = None if reseed else _existing_int(device_info.get("overlay_nsec"))
    if overlay_nsec is None:
        overlay_nsec = _derive_timing_tail(seed, "overlay_nsec", 1_000_000_000)
    device_info["overlay_nsec"] = overlay_nsec

    boot_usec = None if reseed else _existing_int(device_info.get("boot_usec"))
    if boot_usec is None:
        boot_usec = _derive_timing_tail(seed, "boot_usec", 1_000_000)
    device_info["boot_usec"] = boot_usec
    device_info["_timing_seed"] = seed

    # 开机秒：距今 1~5 天，且必须晚于系统安装秒
    boot_time_sec = _existing_int(device_info.get("boot_time_sec"))
    if boot_time_sec is None:
        boot_time_sec = int(time.time()) - random.randint(86400, 5 * 86400)
    if boot_time_sec <= sys_install_sec:
        boot_time_sec = sys_install_sec + random.randint(60, 3600)
    device_info["boot_time_sec"] = boot_time_sec
    return device_info


class DouBaoDevice:
    """豆包 16.0.0 设备管理器（支持从文件或字典初始化）。"""

    def __init__(
        self,
        device_file: Optional[str] = None,
        sign_service: str = "http://127.0.0.1:9999",
        device_info: Optional[Dict[str, Any]] = None,
        base_url: str = DEFAULT_BASE_URL,
        proxy: Optional[str] = None,
        bd_ticket_guard_from_sign_service: bool = False,
        pin_proxy: bool = False,
    ):
        # DOUBAO_APP_PROFILE=16.3.0 时在此切换构建基线（而非模块导入时原地改全局），
        # 使 build_common_params / build_common_headers / User-Agent 全部同步生效。
        apply_app_profile()
        # bd-ticket-guard 材料取材开关：默认关闭。签名服当前无 App Attest 原生路径
        # （见 BdTicketGuardController 的 501 缺口契约），开启也只会拿到 available=false。
        self.bd_ticket_guard_from_sign_service = bd_ticket_guard_from_sign_service
        self.pin_proxy = bool(pin_proxy)
        self._bd_ticket_guard_unavailable = False
        # 设备时间上下文已同步到签名服的 device_id（仅在变更/force 时重新 POST，避免刷屏）
        self._timing_synced_device_id = ""
        self.sign_service = sign_service.rstrip("/")
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        # 外网业务会话不读取系统环境代理，由显式 proxy 控制
        self.session.trust_env = False
        # 本地签名服专用连接池：强制禁用系统代理并复用连接
        self.sign_session = requests.Session()
        self.sign_session.trust_env = False
        raw_proxy = proxy or os.environ.get("DOUBAO_PROXY")
        self._proxy_auto_url: Optional[str] = None
        self._hk_proxy_mode: Optional[str] = None
        self._hk_proxy_pool: Any = None
        self._owns_hk_proxy_pool: bool = False
        self._current_hk_endpoint: Any = None
        if raw_proxy:
            _rp = str(raw_proxy).strip()
            _hk_mode = _parse_hk_proxy_mode(_rp)
            if _hk_mode is not None:
                from doubao_hk_providers import HKProxyPool
                self._hk_proxy_mode = _hk_mode
                self._hk_proxy_pool = HKProxyPool.from_env(preferred=_hk_mode)
                self._owns_hk_proxy_pool = True
                ep = self._hk_proxy_pool.acquire()
                self._current_hk_endpoint = ep
                self.proxy = ep.to_url()
            else:
                if _rp in ("auto", "juliang", "巨量"):
                    self._proxy_auto_url = get_juliang_proxy_api_url() or None
                elif "getips" in _rp or "juliangip.com" in _rp:
                    self._proxy_auto_url = _rp if "://" in _rp else f"https://{_rp}"
                self.proxy = resolve_proxy(raw_proxy)
        else:
            self.proxy = None
        if self.proxy:
            self.session.proxies = {"http": self.proxy, "https": self.proxy}

        if device_info is not None:
            self.device_info = dict(device_info)
        elif device_file is not None:
            self.device_info = _load_device_file_with_backup(device_file)
        else:
            self.device_info = {}

        self.device_id = str(self.device_info.get("device_id", "") or "")
        self.install_id = str(self.device_info.get("install_id", "") or "")
        self.device_token = str(self.device_info.get("device_token", "") or "")
        self.klink_egdi = str(self.device_info.get("klink_egdi", "") or "")
        self.cookie = str(self.device_info.get("cookie", "") or "")
        self.odin_tt = str(self.device_info.get("odin_tt", "") or "")
        self.odin_tt_v2 = str(self.device_info.get("odin_tt_v2", "") or "")
        self.ttreq = str(self.device_info.get("ttreq", "") or "")
        self.uid = str(self.device_info.get("uid", "") or "")
        self.sec_user_id = str(self.device_info.get("sec_user_id", "") or "")
        self.mobile = str(self.device_info.get("mobile", "") or "")
        self.x_tt_token = str(self.device_info.get("x_tt_token", "") or "")
        # 响应头 x-ms-token 捕获值（P1-5，随请求链路透传/持久化）
        self.x_ms_token = str(self.device_info.get("x_ms_token") or "")
        # x-tt-device-dtrait 持久化值（/service/2/dtrait/ 返回的 encrypted_dtrait）
        self.encrypted_dtrait = str(self.device_info.get("encrypted_dtrait") or "")
        self.user_is_login = str(
            self.device_info.get("user_is_login")
            or ("1" if (self.uid or self.x_tt_token) else "0")
        )

        # 机型档案库联动：显式指定 device_type 时自动匹配真实主板代号/逻辑分辨率/像素倍率/系统版本
        raw_device_type = str(self.device_info.get("device_type") or "").strip()
        if raw_device_type.lower() == "random":
            profile = get_ios_device_profile("random")
            self.device_type = profile["device_type"]
            self.device_info["device_type"] = self.device_type
        elif raw_device_type:
            profile = get_ios_device_profile(raw_device_type)
            self.device_type = raw_device_type
        else:
            profile = get_ios_device_profile(V16_BUILD_META["device_type"])
            self.device_type = profile["device_type"]

        explicit_sw = str(self.device_info.get("screen_width") or "").strip()
        explicit_sh = str(self.device_info.get("screen_height") or "").strip()
        explicit_scale = _existing_int(self.device_info.get("screen_scale"))
        self.hardware_model = str(self.device_info.get("hardware_model") or profile["hardware_model"])
        self.os_version = str(self.device_info.get("os_version") or profile["os_version"])
        self.screen_width = explicit_sw or str(profile["screen_width"])
        self.screen_height = explicit_sh or str(profile["screen_height"])
        self.screen_scale = explicit_scale if (explicit_scale and explicit_scale > 0) else int(profile["screen_scale"])

        explicit_res = str(self.device_info.get("resolution") or "").strip()
        if explicit_res:
            self.resolution = explicit_res
        elif explicit_sw or explicit_sh or explicit_scale:
            self.resolution = self._compute_resolution(self.screen_width, self.screen_height, self.screen_scale)
        else:
            self.resolution = str(profile["resolution"])

        # 写回 device_info 以便下游模块（doubao_full_flow / doubao_sms_login 等）自动读到一致档案
        self.device_info.setdefault("device_type", self.device_type)
        self.device_info.setdefault("hardware_model", self.hardware_model)
        self.device_info.setdefault("os_version", self.os_version)
        self.device_info.setdefault("screen_width", self.screen_width)
        self.device_info.setdefault("screen_height", self.screen_height)
        self.device_info.setdefault("screen_scale", self.screen_scale)
        self.device_info.setdefault("resolution", self.resolution)

        # 动态按设备持久化 flow_process_id（10000~65000，保留显式指定覆盖）
        existing_pid = str(self.device_info.get("flow_process_id") or "").strip()
        self.flow_process_id = existing_pid or _generate_flow_process_id()
        self.device_info["flow_process_id"] = self.flow_process_id

        self.dtrait_pk1 = self.device_info.get("dtrait_pk1")
        self.dtrait_pk2 = self.device_info.get("dtrait_pk2")
        self.dtrait_pk1_version = str(self.device_info.get("dtrait_pk1_version") or "")
        self.dtrait_pk2_version = str(self.device_info.get("dtrait_pk2_version") or "")
        self.badger_payload_data = self.device_info.get("badger_payload_data")
        # signal 由签名服 dtrait/generate 响应的原生回调真实值填入，用作 sinr 的 badger_signal。
        # 0 表示尚未生成或未保存。
        self.badger_signal: int = int(self.device_info.get("badger_signal") or 0)
        # s_ts / s_ts_v2 来自前置接口响应头 bd-ticket-guard-sec-ts / bd-ticket-guard-ts（如 /passport/user_info/get_sec_ts/）
        self.badger_sec_ts: str = str(self.device_info.get("badger_sec_ts") or "")
        self.badger_sec_ts_v2: int = int(self.device_info.get("badger_sec_ts_v2") or 0)
        self._badger_sec_ts_at: float = float(self.device_info.get("badger_sec_ts_at") or 0.0)
        # x-ss-cookie 早期阶段标记：全新设备冷注册响应即下发 odin_tt 时，log_settings/
        # app_alert_check/app_log batch#1 仍须走 HAR #141/#120/#114 的
        # install_id; odin_tt_v2; ttreq 分支（延至 arithmetics 刷新 odin_tt 后再清除）。
        self.xss_early_stage = bool(self.device_info.get("xss_early_stage"))

        # 设备时间上下文：统一补齐/派生 mb_time 及跨端契约字段并挂到实例属性。
        # 先固定合法 UUIDv4 格式的 vendor_id / cdid 再派生时间尾数，确保全新设备也有唯一种子。
        if not self.device_info.get("vendor_id"):
            if self.device_id:
                self.device_info["vendor_id"] = _deterministic_uuid4(f"doubao-vendor-{self.device_id}")
            else:
                self.device_info["vendor_id"] = str(uuid.uuid4()).upper()
        if not self.device_info.get("cdid"):
            if self.device_id:
                self.device_info["cdid"] = _deterministic_uuid4(f"doubao-cdid-{self.device_id}")
            else:
                self.device_info["cdid"] = str(uuid.uuid4()).upper()
        self.ensure_timing_context()

        if self.device_id:
            print(f"✓ 设备已加载: device_id={self.device_id}, install_id={self.install_id}")

    @staticmethod
    def _compute_resolution(screen_width: Any, screen_height: Any, screen_scale: Any = 3) -> str:
        try:
            scale = int(screen_scale or 3)
            w = int(round(float(screen_width) * scale))
            h = int(round(float(screen_height) * scale))
            if w > 0 and h > 0:
                return f"{w}*{h}"
        except (TypeError, ValueError):
            pass
        return "1170*2532"

    def get_resolution(self) -> str:
        """返回当前设备的物理像素分辨率（如 ``1170*2532``、``1179*2556``）。"""
        if getattr(self, "resolution", ""):
            return str(self.resolution)
        return self._compute_resolution(
            getattr(self, "screen_width", "390.0"),
            getattr(self, "screen_height", "844.0"),
            getattr(self, "screen_scale", 3),
        )

    def post_sign_service(self, path: str, **kwargs) -> requests.Response:
        """向本地 Java 签名服发起 POST 请求（禁用环境代理、复用 sign_session 连接池）。"""
        if path.startswith(("http://", "https://")):
            url = path
        else:
            clean_path = path if path.startswith("/") else f"/{path}"
            url = f"{self.sign_service}{clean_path}"
        return self.sign_session.post(url, **kwargs)

    def close(self) -> None:
        """关闭外网 session、签名服 sign_session 及自建代理池资源。"""
        for sess in (getattr(self, "session", None), getattr(self, "sign_session", None)):
            if sess is not None and hasattr(sess, "close"):
                try:
                    sess.close()
                except Exception:
                    pass
        if (
            getattr(self, "_owns_hk_proxy_pool", False)
            and self._hk_proxy_pool is not None
            and hasattr(self._hk_proxy_pool, "close")
        ):
            try:
                self._hk_proxy_pool.close()
            except Exception:
                pass

    def __enter__(self) -> "DouBaoDevice":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def ensure_timing_context(self) -> Dict[str, Any]:
        """重新计算设备时间上下文并同步 self 属性，返回时间字段字典。"""
        ensure_device_timing(self.device_info, self.device_id)
        self.mb_time = str(self.device_info["mb_time"])
        self.sys_install_sec = int(self.device_info["sys_install_sec"])
        self.mcmeta_nsec = int(self.device_info["mcmeta_nsec"])
        self.carrier_nsec = int(self.device_info["carrier_nsec"])
        self.overlay_nsec = int(self.device_info["overlay_nsec"])
        self.boot_time_sec = int(self.device_info["boot_time_sec"])
        self.boot_usec = int(self.device_info["boot_usec"])
        return {
            "mb_time": self.mb_time,
            "sys_install_sec": self.sys_install_sec,
            "mcmeta_nsec": self.mcmeta_nsec,
            "carrier_nsec": self.carrier_nsec,
            "overlay_nsec": self.overlay_nsec,
            "boot_time_sec": self.boot_time_sec,
            "boot_usec": self.boot_usec,
        }

    def set_proxy(self, proxy_url: Optional[str]) -> None:
        """动态切换当前设备的出口代理（供短效代理换 IP 重试使用）。"""
        self.proxy = proxy_url or None
        if self.proxy:
            self.session.proxies = {"http": self.proxy, "https": self.proxy}
        else:
            self.session.proxies = {}

    def refresh_proxy(self) -> bool:
        """刷新自动取 IP 的出口代理（支持香港短效池与巨量动态代理，未 pin_proxy 时生效）。"""
        if self.pin_proxy:
            print("  🔒 已锁定出口代理（pin_proxy=True），跳过中途换 IP")
            return False
        if self._hk_proxy_pool is not None:
            try:
                ep = self._hk_proxy_pool.acquire()
                self._current_hk_endpoint = ep
                new_proxy = ep.to_url()
            except Exception as exc:  # noqa: BLE001
                print(f"⚠️ 刷新香港短效代理失败: {exc}")
                return False
            self.set_proxy(new_proxy)
            print(f"  ↻ 已刷新香港短效代理({ep.provider}): {ep.masked_url()}")
            return True
        if not self._proxy_auto_url:
            return False
        try:
            new_proxy = fetch_socks5_proxy(self._proxy_auto_url)
        except Exception as exc:  # noqa: BLE001
            print(f"⚠️ 刷新出口代理失败: {exc}")
            return False
        self.set_proxy(new_proxy)
        print(f"  ↻ 已刷新出口代理: {_mask_proxy_display(new_proxy)}")
        return True

    def sync_timing_to_sign_service(self, force: bool = False) -> bool:
        """把设备时间上下文同步到签名服 /api/enhanced/device-timing。

        仅在 self.device_id 非空且（force 或 device_id 变更）时发送；
        任何异常静默降级（不抛），成功或失败都记录 _timing_synced_device_id 避免刷屏。
        """
        if not self.device_id:
            return False
        if not force and self._timing_synced_device_id == self.device_id:
            return False
        self._timing_synced_device_id = self.device_id
        self.ensure_timing_context()
        params = {
            "deviceId": self.device_id,
            "mbTime": self.mb_time,
            "sysInstallSec": self.sys_install_sec,
            "bootTimeSec": self.boot_time_sec,
            "mcmetaNsec": self.mcmeta_nsec,
            "carrierNsec": self.carrier_nsec,
            "overlayNsec": self.overlay_nsec,
            "bootUsec": self.boot_usec,
        }
        vendor_id = str(self.device_info.get("vendor_id") or "").strip()
        if vendor_id:
            params["vendorId"] = vendor_id.upper()
        try:
            resp = self.post_sign_service(
                "/api/enhanced/device-timing",
                params=params,
                timeout=5,
            )
            return resp.status_code == 200
        except Exception:
            return False

    def remember_encrypted_dtrait(self, value: Any) -> None:
        """持久化 encrypted_dtrait：同步 self.encrypted_dtrait 与 device_info。"""
        val = str(value or "").strip()
        self.encrypted_dtrait = val
        self.device_info["encrypted_dtrait"] = val

    # Cookie 四件套的跟踪键：结构化字段为权威来源，cookie 长串仅作回填/补充。
    _COOKIE_TRACKED_KEYS = ("odin_tt", "odin_tt_v2", "install_id", "ttreq")
    # 登录态/Passport 常见 Cookie 键（随 sms_login / send_code 下发并需原样保序透传）
    _AUTH_COOKIE_KEYS = (
        "sessionid",
        "sessionid_ss",
        "sid_tt",
        "uid_tt",
        "uid_tt_ss",
        "sid_guard",
        "d_ticket",
        "multi_sids",
        "n_mh",
        "session_tlb_tag",
        "passport_mfa_token",
        "passport_csrf_token",
        "passport_csrf_token_default",
        "is_staff_user",
        "has_biz_token",
        "store-region",
        "store-region-src",
    )
    _SESSION_INDICATOR_KEYS = ("sessionid", "sessionid_ss", "sid_tt", "uid_tt", "uid_tt_ss")

    @property
    def is_logged_in(self) -> bool:
        """判定当前设备是否处于账号登录态（支持 uid / x-tt-token / session Cookie 任一命中）。"""
        if self.user_is_login == "1" or bool(self.uid) or bool(self.x_tt_token):
            return True
        if self.cookie:
            for item in self.cookie.split(";"):
                item = item.strip()
                if "=" not in item:
                    continue
                k, v = item.split("=", 1)
                if k.strip() in self._SESSION_INDICATOR_KEYS and v.strip():
                    return True
        return False

    @staticmethod
    def _extract_set_cookie_changes(resp) -> Tuple[Dict[str, str], Set[str]]:
        """从响应 CookieJar 与原始 Set-Cookie 头提取 (有效键值字典, 被清空/Max-Age<=0 的键集合)。"""
        found: Dict[str, str] = {}
        cleared: Set[str] = set()
        # 1) 原始 Set-Cookie 头（先解析，保证多 Set-Cookie 头不丢，同名后者覆盖前者）
        raw_headers = getattr(resp, "headers", None)
        set_cookie_list = []
        raw_obj = getattr(resp, "raw", None)
        raw_orig = getattr(raw_obj, "headers", None)
        if raw_orig is not None and hasattr(raw_orig, "getlist"):
            set_cookie_list = [s for s in raw_orig.getlist("Set-Cookie") if s]
        elif raw_headers is not None and hasattr(raw_headers, "get"):
            raw_sc = raw_headers.get("Set-Cookie") or raw_headers.get("set-cookie") or ""
            if raw_sc:
                # 处理 urllib3 逗号拼接的多条 Set-Cookie，跳过 Expires=Tue, 22-Jun-2027 中的逗号
                set_cookie_list = re.split(
                    r",\s*(?=[A-Za-z0-9_.-]+=)",
                    raw_sc,
                )
        for line in set_cookie_list:
            first = line.split(";", 1)[0].strip()
            if "=" not in first:
                continue
            k, v = first.split("=", 1)
            k = k.strip()
            v = v.strip()
            if not k:
                continue
            max_age_match = re.search(r"(?:^|;\s*)max-age\s*=\s*(-?\d+)(?:\s*;|$)", line, re.I)
            is_expired_max_age = bool(max_age_match and int(max_age_match.group(1)) <= 0)
            # Max-Age<=0 或显式空值视为服务端清 Cookie（踢登/删除）
            if not v or is_expired_max_age:
                found.pop(k, None)
                cleared.add(k)
                continue
            cleared.discard(k)
            found[k] = v

        # 2) CookieJar 兜底（不覆盖已被 Set-Cookie 显式清空的键）
        jar = getattr(resp, "cookies", None)
        if jar is not None:
            try:
                for c in jar:
                    cname = getattr(c, "name", None)
                    cval = getattr(c, "value", None)
                    if cname and cval and str(cname) not in cleared:
                        found[str(cname)] = str(cval)
            except TypeError:
                if hasattr(jar, "get"):
                    for name in (*DouBaoDevice._COOKIE_TRACKED_KEYS, *DouBaoDevice._AUTH_COOKIE_KEYS):
                        if name in cleared:
                            continue
                        val = jar.get(name)
                        if val:
                            found[name] = str(val)
        return found, cleared

    @staticmethod
    def _extract_set_cookie_pairs(resp) -> Dict[str, str]:
        """从响应 CookieJar 与原始 Set-Cookie 头提取所有非空键值（同名后值覆盖前值）。"""
        found, _ = DouBaoDevice._extract_set_cookie_changes(resp)
        return found

    def _remove_cookies_from_string(self, keys_to_remove: Set[str]) -> str:
        """从 self.cookie 中删除指定键集合，保留其余键的原有顺序。"""
        if not self.cookie or not keys_to_remove:
            return self.cookie
        kept = []
        for item in self.cookie.split(";"):
            item = item.strip()
            if not item:
                continue
            if "=" in item:
                k, v = item.split("=", 1)
                if k.strip() in keys_to_remove:
                    continue
                kept.append(f"{k.strip()}={v.strip()}")
            else:
                kept.append(item)
        return "; ".join(kept)

    def clear_login_state(self, persist_file: Optional[str] = None) -> None:
        """清空登录态（服务端踢登或主动登出），保留设备基础标识与四件套 Cookie。"""
        self.uid = ""
        self.sec_user_id = ""
        self.x_tt_token = ""
        self.user_is_login = "0"
        self.device_info["uid"] = ""
        self.device_info["sec_user_id"] = ""
        self.device_info["x_tt_token"] = ""
        self.device_info["user_is_login"] = "0"
        for extra_key in ("x_tt_token_sign", "x_tt_token_supplement"):
            if extra_key in self.device_info:
                self.device_info[extra_key] = ""
        auth_keys = set(self._AUTH_COOKIE_KEYS) | set(self._SESSION_INDICATOR_KEYS)
        self.cookie = self._remove_cookies_from_string(auth_keys)
        rebuilt = self.build_cookie_header()
        self.cookie = rebuilt
        self.device_info["cookie"] = rebuilt
        if persist_file:
            self.save_device_file(persist_file)

    @staticmethod
    def _find_header_ignore_case(headers, target: str) -> str:
        if not headers or not hasattr(headers, "items"):
            return ""
        target_low = target.lower()
        for k, v in headers.items():
            if k and str(k).lower() == target_low and v:
                return str(v).strip()
        return ""

    def _merge_cookies_into_string(self, updates: Dict[str, str]) -> str:
        """按原有顺序就地更新 self.cookie 中的键值，并把新增键值追加在末尾。"""
        ordered = []
        seen = set()
        if self.cookie:
            for item in self.cookie.split(";"):
                item = item.strip()
                if not item:
                    continue
                if "=" in item:
                    k, v = item.split("=", 1)
                    k = k.strip()
                    v = v.strip()
                    if k in updates:
                        ordered.append((k, updates[k]))
                    else:
                        ordered.append((k, v))
                    seen.add(k)
                else:
                    ordered.append((None, item))
        for k, v in updates.items():
            if k not in seen and v:
                ordered.append((k, v))
                seen.add(k)
        return "; ".join(f"{k}={v}" if k is not None else v for k, v in ordered)

    def sync_cookies_from_response(
        self,
        resp,
        persist_file: Optional[str] = None,
        url: Optional[str] = None,
    ) -> Dict[str, str]:
        """从响应 Set-Cookie 与响应头同步四件套、登录态 Cookie 及 x-tt-token 到设备对象。

        支持：
        - 域名隔离：``*.snssdk.com`` 响应下发的 ``odin_tt`` 仅写入 ``device_info["snssdk_odin_tt"]``，
          绝不污染 ``.doubao.com`` 的 ``self.odin_tt`` 与登录态；
        - 服务端踢登 / 删 Cookie：遇到 ``Max-Age=0``（或空值）的 Cookie 时，真正从
          ``self.cookie`` 与结构化属性中移除；若核心会话 Cookie 被清除则自动调用 ``clear_login_state()``。
        """
        updated: Dict[str, str] = {}
        auth_updates: Dict[str, str] = {}
        cleared_cookies: Set[str] = set()
        token_updated = False
        state_changed = False

        resp_url = url or getattr(resp, "url", None) or ""
        host = ""
        if resp_url:
            try:
                host = (urllib.parse.urlsplit(str(resp_url)).hostname or "").lower()
            except Exception:
                host = ""
        is_snssdk_host = host.endswith(".snssdk.com") or host == "snssdk.com"

        try:
            all_cookies, cleared_cookies = self._extract_set_cookie_changes(resp)
            if is_snssdk_host:
                if "odin_tt" in cleared_cookies:
                    if "snssdk_odin_tt" in self.device_info:
                        self.device_info["snssdk_odin_tt"] = ""
                        state_changed = True
                elif all_cookies.get("odin_tt"):
                    self.device_info["snssdk_odin_tt"] = all_cookies["odin_tt"]
                    updated["snssdk_odin_tt"] = all_cookies["odin_tt"]
                if (updated or state_changed) and persist_file:
                    self.save_device_file(persist_file)
                return updated

            for name in self._COOKIE_TRACKED_KEYS:
                if name in all_cookies and all_cookies[name]:
                    updated[name] = all_cookies[name]
            for name in self._AUTH_COOKIE_KEYS:
                if name in all_cookies and all_cookies[name]:
                    auth_updates[name] = all_cookies[name]
                    updated[name] = all_cookies[name]

            raw_headers = getattr(resp, "headers", None)
            x_tt_token = self._find_header_ignore_case(raw_headers, "x-tt-token")
            if x_tt_token:
                self.x_tt_token = x_tt_token
                self.device_info["x_tt_token"] = x_tt_token
                token_updated = True
            for hdr_name, field_name in (
                ("x-tt-token-sign", "x_tt_token_sign"),
                ("x-tt-token-supplement", "x_tt_token_supplement"),
            ):
                hv = self._find_header_ignore_case(raw_headers, hdr_name)
                if hv:
                    self.device_info[field_name] = hv
        except Exception:
            pass

        # 处理 Max-Age<=0 / 空值删除的 Cookie（先删除，再应用本次新下发值）
        if cleared_cookies:
            before_cookie = self.cookie
            self.cookie = self._remove_cookies_from_string(cleared_cookies)
            if self.cookie != before_cookie:
                state_changed = True
            for name in self._COOKIE_TRACKED_KEYS:
                if name in cleared_cookies:
                    if self._structured_cookie_value(name) or name in self.device_info:
                        self._set_structured_cookie_value(name, "")
                        self.device_info[name] = ""
                        state_changed = True

        for name in self._COOKIE_TRACKED_KEYS:
            val = updated.get(name)
            if not val:
                continue
            self._set_structured_cookie_value(name, val)
            self.device_info[name] = val

        if auth_updates:
            self.cookie = self._merge_cookies_into_string(auth_updates)
            if any(k in auth_updates for k in self._SESSION_INDICATOR_KEYS):
                self.user_is_login = "1"
                self.device_info["user_is_login"] = "1"

        # 服务端踢登检测：核心会话 Cookie 被清除且同响应未下发新的有效会话/token
        cleared_session_keys = cleared_cookies & set(self._SESSION_INDICATOR_KEYS)
        active_session_keys = set(auth_updates.keys()) & set(self._SESSION_INDICATOR_KEYS)
        if cleared_session_keys and not active_session_keys and not token_updated:
            remaining_session = False
            if self.cookie:
                for item in self.cookie.split(";"):
                    item = item.strip()
                    if "=" not in item:
                        continue
                    k, v = item.split("=", 1)
                    if k.strip() in self._SESSION_INDICATOR_KEYS and v.strip():
                        remaining_session = True
                        break
            if ("sessionid" in cleared_session_keys or "sid_tt" in cleared_session_keys) or not remaining_session:
                self.clear_login_state()
                state_changed = True

        if updated or state_changed:
            # 结构化字段与登录态 Cookie 已刷新：重建 cookie 长串，避免旧脏串继续被优先发送
            rebuilt = self.build_cookie_header()
            self.cookie = rebuilt
            if rebuilt or "cookie" in self.device_info:
                self.device_info["cookie"] = rebuilt

        if (updated or token_updated or state_changed) and persist_file:
            self.save_device_file(persist_file)
        return updated

    def save_device_file(self, path: str) -> str:
        """将当前设备与登录态原子持久化到 JSON 文件（0o600 + flock + .bak 备份）。"""
        info = dict(self.device_info)
        for field in (
            "device_id",
            "install_id",
            "device_token",
            "klink_egdi",
            "odin_tt",
            "odin_tt_v2",
            "ttreq",
            "dtrait_pk1",
            "dtrait_pk2",
            "dtrait_pk1_version",
            "dtrait_pk2_version",
            "encrypted_dtrait",
            "x_ms_token",
            "badger_sec_ts",
            "badger_sec_ts_v2",
            "badger_signal",
            "badger_payload_data",
            "device_type",
            "hardware_model",
            "os_version",
            "screen_width",
            "screen_height",
            "screen_scale",
            "resolution",
            "flow_process_id",
            "uid",
            "sec_user_id",
            "mobile",
            "x_tt_token",
            "user_is_login",
        ):
            val = getattr(self, field, "")
            # 非空写入；若原字典已有该键而当前被显式清空，覆盖写回以消除旧脏值
            if val not in ("", None, 0) or field in info:
                info[field] = val
        # badger_sec_ts_at 补齐落盘（来自 _badger_sec_ts_at）
        sec_ts_at = float(getattr(self, "_badger_sec_ts_at", 0.0) or 0.0)
        if sec_ts_at > 0.0 or "badger_sec_ts_at" in info:
            info["badger_sec_ts_at"] = sec_ts_at
        info["xss_early_stage"] = bool(getattr(self, "xss_early_stage", False))
        rebuilt = self.build_cookie_header()
        self.cookie = rebuilt
        if rebuilt or "cookie" in info:
            info["cookie"] = rebuilt
        self.device_info = info

        abs_path = os.path.abspath(path)
        parent = os.path.dirname(abs_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        lock_path = f"{abs_path}.lock"
        bak_path = f"{abs_path}.bak"
        payload = json.dumps(info, ensure_ascii=False, indent=2).encode("utf-8")

        with _exclusive_file_lock(lock_path):
            # 若旧文件存在且为合法 JSON 对象，先原子保存 0o600 备份，避免写入异常损坏唯一副本
            if os.path.isfile(abs_path):
                try:
                    with open(abs_path, "rb") as old_f:
                        old_raw = old_f.read()
                    old_obj = json.loads(old_raw.decode("utf-8"))
                    if isinstance(old_obj, dict):
                        _atomic_write_private_bytes(bak_path, old_raw)
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    pass
            _atomic_write_private_bytes(abs_path, payload)
        return path

    def apply_login_state(
        self,
        resp,
        resp_json: Optional[Dict[str, Any]] = None,
        mobile: Optional[str] = None,
        persist_file: Optional[str] = None,
    ) -> Dict[str, Any]:
        """从登录响应（/passport/mobile/sms_login/ 等）同步账号态、Cookie 与 x-tt-token。"""
        synced_cookies = self.sync_cookies_from_response(resp)
        if resp_json is None:
            try:
                resp_json = resp.json()
            except Exception:
                resp_json = {}
        data = resp_json.get("data") if isinstance(resp_json, dict) else None
        if isinstance(data, dict):
            uid = str(data.get("user_id_str") or data.get("user_id") or "").strip()
            sec_uid = str(data.get("sec_user_id") or "").strip()
            if uid and uid != "0":
                self.uid = uid
                self.device_info["uid"] = uid
                self.user_is_login = "1"
                self.device_info["user_is_login"] = "1"
            if sec_uid:
                self.sec_user_id = sec_uid
                self.device_info["sec_user_id"] = sec_uid
            if data.get("name"):
                self.device_info["account_name"] = str(data["name"])
            if data.get("country_code") is not None:
                self.device_info["country_code"] = data["country_code"]
            if data.get("mobile"):
                self.device_info["masked_mobile"] = str(data["mobile"])
        if mobile:
            self.mobile = mobile
            self.device_info["mobile"] = mobile
        if self.is_logged_in:
            self.user_is_login = "1"
            self.device_info["user_is_login"] = "1"
        if persist_file:
            self.save_device_file(persist_file)
        return {
            "uid": self.uid,
            "sec_user_id": self.sec_user_id,
            "user_is_login": self.user_is_login,
            "has_x_tt_token": bool(self.x_tt_token),
            "synced_cookies": sorted(synced_cookies.keys()),
        }

    def _structured_cookie_value(self, key: str) -> str:
        return {
            "odin_tt": self.odin_tt,
            "odin_tt_v2": self.odin_tt_v2,
            "install_id": self.install_id,
            "ttreq": self.ttreq,
        }.get(key, "")

    def _set_structured_cookie_value(self, key: str, value: str) -> None:
        if key == "odin_tt":
            self.odin_tt = value
        elif key == "odin_tt_v2":
            self.odin_tt_v2 = value
        elif key == "ttreq":
            self.ttreq = value
        elif key == "install_id":
            self.install_id = value

    def build_cookie_header(self, include_device_token: bool = False) -> str:
        """组装 Cookie：结构化字段优先，cookie 长串只补充未跟踪键并回填空缺。

        脏 cookie 判定：四件套中同一值被 ≥2 个键共用（如 odin_tt/odin_tt_v2/
        install_id/ttreq 全填同一个 128 位串），或与结构化字段冲突——该键的
        长串值直接丢弃、改用结构化值，绝不让脏值参与签名与发送。结构化字段
        为空时才从长串回填（且须非脏值）。

        HAR 16.0.0 全量 147 条实证：真机 Cookie 从不携带 device_token（0/147），
        因此默认 include_device_token=False。
        """
        parsed = []  # (key, value) 保序，键缺失时 key=None
        if self.cookie:
            for item in self.cookie.split(";"):
                item = item.strip()
                if not item:
                    continue
                if "=" in item:
                    k, v = item.split("=", 1)
                    parsed.append((k.strip(), v.strip()))
                else:
                    parsed.append((None, item))

        tracked_in_cookie = {k: v for k, v in parsed if k in self._COOKIE_TRACKED_KEYS and v}
        # 同一值被多个四件套键共用 => 脏值
        by_value: Dict[str, list] = {}
        for k, v in tracked_in_cookie.items():
            by_value.setdefault(v, []).append(k)
        dirty_values = {v for v, ks in by_value.items() if len(ks) >= 2}

        def _is_dirty(k: str, v: str) -> bool:
            if v in dirty_values:
                return True
            structured = self._structured_cookie_value(k)
            return bool(structured) and structured != v

        parts = []
        existing_keys = set()
        changed = False
        for k, v in parsed:
            if k is None:
                parts.append(v)
                continue
            if k in self._COOKIE_TRACKED_KEYS:
                structured = self._structured_cookie_value(k)
                if _is_dirty(k, v):
                    changed = True
                    if not structured:
                        continue  # 脏值且无结构化来源：整键丢弃，不回填
                    parts.append(f"{k}={structured}")
                elif structured:
                    if structured != v:
                        changed = True
                    parts.append(f"{k}={structured}")
                else:
                    self._set_structured_cookie_value(k, v)
                    parts.append(f"{k}={v}")
            else:
                parts.append(f"{k}={v}")
            existing_keys.add(k)

        # 结构化四件套若不在长串中，按 HAR 16.0.0 顺序补齐（odin_tt_v2; install_id; ttreq; odin_tt）
        for k in ("odin_tt_v2", "install_id", "ttreq", "odin_tt"):
            structured = self._structured_cookie_value(k)
            if structured and k not in existing_keys and k not in tracked_in_cookie:
                # 长串中存在但已被判脏的键上已用结构化值回填（existing_keys 已含），此处仅补未出现的键
                if k not in {kk for kk, _ in parsed if kk}:
                    parts.append(f"{k}={structured}")
                    existing_keys.add(k)

        if self.install_id and "install_id" not in existing_keys:
            parts.append(f"install_id={self.install_id}")
            existing_keys.add("install_id")
        if include_device_token and self.device_token and "device_token" not in existing_keys:
            parts.append(f"device_token={self.device_token}")
            existing_keys.add("device_token")

        result = "; ".join(parts)
        if changed:
            # 脏 cookie 就地修复，后续保存/签名不再复用脏串
            self.cookie = result
            self.device_info["cookie"] = result
        return result

    def _build_xss_cookie_header(self, is_chat_completion: bool = False) -> str:
        """构建 x-ss-cookie（对齐 HAR 16.0.0）。

        - /chat/completion：odin_tt + odin_tt_v2 + install_id + ttreq（已有项）
        - 其余 .doubao.com 接口：已有 odin_tt 时发 odin_tt=...（HAR #67~#26）；
          尚无 odin_tt（注册刚完成阶段，HAR #141/#120/#114）时发 install_id; odin_tt_v2; ttreq。
          全新设备冷注册即下发 odin_tt 时置 xss_early_stage=True 强制走早期分支，直到
          arithmetics 刷新 odin_tt（HAR #100）后由调用方清除，避免 _build_xss_cookie_header
          因 odin_tt 非空提前切到 odin_tt=... 而与 HAR #141/#120/#114 不一致。
        """
        if is_chat_completion:
            xss_parts = []
            if self.odin_tt:
                xss_parts.append(f"odin_tt={self.odin_tt}")
            if self.odin_tt_v2:
                xss_parts.append(f"odin_tt_v2={self.odin_tt_v2}")
            if self.install_id:
                xss_parts.append(f"install_id={self.install_id}")
            if self.ttreq:
                xss_parts.append(f"ttreq={self.ttreq}")
            return "; ".join(xss_parts)
        if self.odin_tt and not getattr(self, "xss_early_stage", False):
            return f"odin_tt={self.odin_tt}"
        early_parts = []
        if self.install_id:
            early_parts.append(f"install_id={self.install_id}")
        if self.odin_tt_v2:
            early_parts.append(f"odin_tt_v2={self.odin_tt_v2}")
        if self.ttreq:
            early_parts.append(f"ttreq={self.ttreq}")
        return "; ".join(early_parts)

    def generate_sign(self, url: str, body_bytes: bytes = b"", cookie: Optional[str] = None) -> Dict[str, str]:
        """调用本地 unidbg /api/gorgon/sign，按原始线上字节与 Cookie 生成签名头。"""
        if self.device_id:
            self.sync_timing_to_sign_service()
        sign_params: Dict[str, str] = {"url": url}
        if cookie:
            sign_params["cookie"] = cookie
        resp = self.post_sign_service(
            "/api/gorgon/sign",
            params=sign_params,
            data=body_bytes,
            headers={"Content-Type": "application/octet-stream"},
            timeout=10,
        )
        if resp.status_code != 200:
            raise RuntimeError(f"签名失败: HTTP {resp.status_code} {resp.text[:200]}")
        return resp.json()

    def tc_encrypt(self, data: Union[str, bytes], gzip_payload: bool = True) -> bytes:
        """调用本地 unidbg /api/tt-encrypt/tc-encrypt 生成 16.0.0 tc 帧。

        真机 16.0.0 的所有 tc 请求体在进入 AES 信封前都先做 GZIP（HAR 20 条 tc 帧全部以
        1f8b 开头），因此默认 gzip_payload=True；服务端对未压缩的 JSON 信封会返回
        {"message":"error data"}。
        """
        payload = data.encode("utf-8") if isinstance(data, str) else data
        resp = self.post_sign_service(
            "/api/tt-encrypt/tc-encrypt",
            params={"gzip": "true"} if gzip_payload else None,
            data=payload,
            headers={"Content-Type": "application/octet-stream"},
            timeout=10,
        )
        if resp.status_code != 200:
            raise RuntimeError(f"TC 加密失败: HTTP {resp.status_code} {resp.text[:200]}")
        encrypted_b64 = resp.text.strip().strip('"')
        return base64.b64decode(encrypted_b64)

    def build_common_params(self) -> Dict[str, str]:
        """构建对齐 HAR 16.0.0 的通用 Query 参数。"""
        return {
            "device_id": self.device_id,
            "iid": self.install_id,
            "aid": V16_BUILD_META["aid"],
            "app_name": V16_BUILD_META["app_name"],
            "app_version": V16_BUILD_META["app_version"],
            "version_name": V16_BUILD_META["version_name"],
            "version_code": V16_BUILD_META["version_code"],
            "build_number": V16_BUILD_META["build_number"],
            "update_version_code": V16_BUILD_META["update_version_code"],
            "doubao_update_version_code": V16_BUILD_META["update_version_code"],
            "device_type": self.device_type,
            "doubao_device_type": self.device_type,
            "device_brand": "iPhone",
            "doubao_device_brand": "iPhone",
            "device_platform": "iphone",
            "doubao_device_platform": "iphone",
            "os_version": self.os_version,
            "doubao_os_version": self.os_version,
            "screen_width": self.screen_width,
            "screen_height": self.screen_height,
            "language": "zh",
            "app_language": "zh",
            "system_language_detail": "zh-CN",
            "region": "CN",
            "tz_name": "Asia/Shanghai",
            "ac": "WIFI",
            "channel": V16_BUILD_META["channel"],
            "cellularProvider": V16_BUILD_META["channel"],
            "klink_egdi": self.klink_egdi,
            "user_is_login": self.user_is_login,
            "dora_status": "0",
            "is_dora_user": "0",
            "enterprise_mode": "0",
            "use-olympus-account": "1",
            "flow_process_name": V16_BUILD_META["flow_process_name"],
            "flow_process_id": self.flow_process_id,
            "flow_git_commit_id": V16_BUILD_META["flow_git_commit_id"],
            "flow_build_branch": V16_BUILD_META["flow_build_branch"],
            "flow_build_job_id": V16_BUILD_META["flow_build_job_id"],
            "flow_app_variant": V16_BUILD_META["flow_app_variant"],
            "flow_im_arch": "v2",
            "is_retry": "0",
            "pkg_type": "release_version",
            "ttnet_timeout_millis": "15000",
            "ttnet_heartbeat_interval": "15",
            # HAR #14 /chat/completion 实测另带以下 6 键（未登录时均为空串）：
            # carrier/carrier_region/mcc_mnc/openudid/sim_region/uid。
            "carrier": "",
            "carrier_region": "",
            "mcc_mnc": "",
            "openudid": "",
            "sim_region": "",
            "uid": self.uid,
        }

    def build_common_headers(
        self,
        device_register: bool = False,
        log_service: bool = False,
        device_register_refresh: bool = False,
    ) -> Dict[str, str]:
        """构建对齐 HAR 16.0.0 与 DoubaoV16RequestSupport 的通用请求头。

        log_service=True：日志/埋点接口（log_settings / app_alert_check / app_log /
        stats_collect），不携带 doubao_* 设备头与 x-omni-request；
        per-interface 的 aid、x-tt-request-tag、bd-ticket-guard-* 通过 extra_headers 传入。
        """
        headers = {
            "sdk-version": V16_BUILD_META["sdk_version"],
            "passport-sdk-version": V16_BUILD_META["passport_sdk_version"],
            "passport-sdk-settings": V16_BUILD_META["passport_sdk_settings"],
            "x-vc-bdturing-sdk-version": V16_BUILD_META["bd_turing_sdk_version"],
            "tt-request-time": str(int(time.time() * 1000)),
            "x-tt-trace-id": new_trace_id(),
            "Accept": "application/json",
            "Accept-Encoding": (
                "gzip, deflate, br"
                if (device_register_refresh and has_brotli_decoder())
                else "gzip, deflate"
            ),
            "User-Agent": (
                f"Grace {V16_BUILD_META['app_version']} rv:{V16_BUILD_META['build_number']} "
                f"(iPhone; iOS {self.os_version}; zh_CN) Cronet"
            ),
        }
        if device_register and device_register_refresh:
            # 对齐真机冷启 #2 [380]：无 x-neptune / bd-ticket-guard-version / iteration-version，
            # BTG 仅由调用方通过 extra_headers 传入 sec-ts + static-sign。
            headers.update({
                "aid": V16_BUILD_META["aid"],
                "x-tt-request-tag": "t=0;n=1;s=-1",
            })
        elif device_register:
            headers.update({
                "aid": V16_BUILD_META["aid"],
                "x-tt-request-tag": "t=0;n=1;s=-1",
                "x-neptune": "-11|50:51:59",
                "bd-ticket-guard-version": "3",
                "bd-ticket-guard-iteration-version": "3",
            })
        elif log_service:
            # 日志服务接口：HAR 显示不带 doubao_* / x-omni-request / x-ss-dp；
            # aid、x-tt-request-tag、bd-ticket-guard-* 因接口而异，由调用方通过 extra_headers 注入。
            # （guest2104 实测：stats_collect / service/2/dtrait / log_settings / app_log /
            #   /sdi/get_token 均不带 x-ss-dp；仅 /ri/report、/passport/dtrait/sinr/ 和业务接口带）
            pass
        else:
            headers.update({
                "x-tt-request-tag": "s=1",
                "x-omni-request": "1",
                "x-ss-dp": V16_BUILD_META["aid"],
                "doubao_device_brand": "iPhone",
                "doubao_device_type": self.device_type,
                "doubao_device_platform": "iphone",
                "doubao_os_version": self.os_version,
                "doubao_update_version_code": V16_BUILD_META["update_version_code"],
            })
        # 真机 16.3.0 新增的 3 个业务头（仅业务接口分支，日志接口真机同样不带）
        if active_app_profile() == "16.3.0" and not (device_register or log_service):
            headers.update(V16_3_EXTRA_HEADERS)
        return headers

    # 签名服返回的 bd-ticket-guard 材料字段 -> 设备文件字段（设备文件显式字段优先）
    _BD_TICKET_FIELD_MAP = {
        "bd_ticket_client_cert": "client_cert",
        "bd_ticket_server_cert_sn": "server_cert_sn",
        "bd_ticket_req_sign_ree": "req_sign_ree",
        "bd_ree_public_key": "ree_public_key",
    }

    def _fetch_bd_ticket_guard_material_from_sign_service(self) -> Dict[str, str]:
        """直连签名服取 bd-ticket-guard 材料（不走代理 session）。

        签名服当前恒回 501 available=false（见 BdTicketGuardController），此时返回空 dict
        并打印缺口；未来签名服接入真机 App Attest 原生路径后返回 material 时才取材。
        本方法通过 self.post_sign_service(...) 使用独立的 sign_session（trust_env=False）
        直连本地签名服，绝不使用 self.session（其代理指向外网出口），也不填充任何假 cert/sn/签名值。
        """
        if self._bd_ticket_guard_unavailable:
            return {}
        try:
            resp = self.post_sign_service(
                "/api/bd-ticket-guard/material",
                json={"device_id": self.device_id},
                timeout=10,
            )
        except requests.RequestException as exc:
            print(f"⚠ bd-ticket-guard 签名服取材失败（保持无材料头）: {exc}")
            return {}
        if resp.status_code != 200:
            if resp.status_code == 501:
                self._bd_ticket_guard_unavailable = True
            try:
                detail = (resp.json() or {}).get("missing") or resp.text[:200]
            except ValueError:
                detail = resp.text[:200]
            print(f"⚠ bd-ticket-guard 签名服无原生 App Attest 材料 (HTTP {resp.status_code}): {detail}")
            return {}
        data = resp.json() or {}
        material = data.get("material") or {}
        out: Dict[str, str] = {}
        for device_field, material_field in self._BD_TICKET_FIELD_MAP.items():
            value = str(material.get(material_field) or "")
            if value:
                out[device_field] = value
        return out

    def _load_or_create_p256_key(
        self, private_field: str, public_field: Optional[str] = None
    ):
        """加载或生成设备持久化的 P-256 (SECP256R1) 密钥对，返回 (private_key, public_b64)。"""
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization

        priv_pem = str(self.device_info.get(private_field) or "").strip()
        created = False
        if priv_pem:
            priv_key = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
        else:
            priv_key = ec.generate_private_key(ec.SECP256R1())
            priv_pem = priv_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode("ascii")
            self.device_info[private_field] = priv_pem
            created = True

        # 新建私钥时必须重算公钥，避免与旧公钥字段错配；已有私钥时保留显式公钥
        pub_b64 = (
            ""
            if created or not public_field
            else str(self.device_info.get(public_field) or "").strip()
        )
        if not pub_b64:
            pub_bytes = priv_key.public_key().public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint,
            )
            pub_b64 = base64.b64encode(pub_bytes).decode("ascii")
            if public_field:
                self.device_info[public_field] = pub_b64
        return priv_key, pub_b64

    def _ensure_local_client_cert_keys(self, force_regenerate_cert: bool = False):
        """确保客户端证书密钥与 client_cert（与 REE 密钥分离，P1-6）。

        - 私钥：bd_ticket_client_private_key_pem（旧设备 JSON 缺该字段时自动生成并写回 device_info）
        - 公钥：bd_ticket_client_public_key
        - bd_ticket_client_cert = base64("pub." + base64(65B 未压缩 P-256 公钥))；
          设备文件已有非空 bd_ticket_client_cert 且未要求重生成时保留。
        该密钥仅用于 get_client_cert CSR 与 bd-ticket-guard-static-sign；req_sign_ree 仍走 REE 密钥。

        兼容旧设备 JSON（单密钥时代）：旧文件只有 bd_ree_private_key_pem / bd_ree_public_key，
        且 bd_ticket_client_cert 内嵌的公钥就是 REE 公钥；此时缺 bd_ticket_client_private_key_pem 则平滑
        复用 REE 私钥（不换密钥，避免破坏已注册/已绑定设备的证书链）。全新设备走双密钥拆分。
        """
        client_priv_field = "bd_ticket_client_private_key_pem"
        client_pub_field = "bd_ticket_client_public_key"
        existing_client_priv = str(self.device_info.get(client_priv_field) or "").strip()
        existing_cert = str(self.device_info.get("bd_ticket_client_cert") or "").strip()
        legacy_reuse = False
        if not force_regenerate_cert and not existing_client_priv and existing_cert:
            try:
                raw = base64.b64decode(existing_cert).decode("ascii")
                if raw.startswith("pub."):
                    cert_pub_b64 = raw[4:]
                    ree_pub = str(self.device_info.get("bd_ree_public_key") or "").strip()
                    if not ree_pub:
                        _, ree_pub = self._load_or_create_p256_key(
                            "bd_ree_private_key_pem", "bd_ree_public_key"
                        )
                    if ree_pub and cert_pub_b64 == ree_pub:
                        ree_priv_pem = str(
                            self.device_info.get("bd_ree_private_key_pem") or ""
                        )
                        if ree_priv_pem.strip():
                            # 旧单密钥设备：客户端证书密钥复用 REE 私钥/公钥，保持 cert 匹配
                            self.device_info[client_priv_field] = ree_priv_pem
                            self.device_info[client_pub_field] = ree_pub
                            legacy_reuse = True
            except Exception:
                legacy_reuse = False
        if legacy_reuse:
            from cryptography.hazmat.primitives import serialization

            client_priv = serialization.load_pem_private_key(
                str(self.device_info[client_priv_field]).encode("utf-8"), password=None
            )
            client_pub_b64 = str(self.device_info.get(client_pub_field) or "")
            return client_priv, client_pub_b64, existing_cert

        client_priv, client_pub_b64 = self._load_or_create_p256_key(
            client_priv_field, client_pub_field
        )
        client_cert_b64 = existing_cert
        cert_matches = False
        if client_cert_b64:
            try:
                raw = base64.b64decode(client_cert_b64).decode("ascii")
                cert_matches = raw.startswith("pub.") and raw[4:] == client_pub_b64
            except Exception:
                cert_matches = False
        # 现有 cert 与客户端私钥不匹配（例如旧版随机生成过未落盘私钥的 client_key）时
        # 必须同步刷新 cert，否则私钥与 bd_ticket_client_cert 错配。
        if (not cert_matches) or force_regenerate_cert:
            client_cert_raw = "pub." + client_pub_b64
            client_cert_b64 = base64.b64encode(client_cert_raw.encode("ascii")).decode("ascii")
            self.device_info["bd_ticket_client_cert"] = client_cert_b64
        return client_priv, client_pub_b64, client_cert_b64

    def _ensure_local_ree_v2_keys(self):
        """确保当前设备拥有持久化的软件态 P-256 (SECP256R1) REE 密钥对与客户端证书。

        对齐真机抓包 log.doubao.com_2026_12_13_21_48_42.har #126 (/passport/dtrait/sinr/):
          - bd-ticket-guard-version = 3
          - bd-ticket-guard-iteration-version = 2 (无需 server_cert_sn 与 App Attest TEE)
          - bd-ticket-guard-ree-public-key = Base64(65B 未压缩 SECP256R1 公钥 0x04||X||Y)
            （REE 密钥，仅用于 req_sign_ree）
          - bd-ticket-guard-client-cert = Base64("pub." + Base64(65B 客户端 P-256 公钥))
            （客户端证书密钥派生，不再复用 REE 公钥）
        """
        ree_priv, ree_pub_b64 = self._load_or_create_p256_key(
            "bd_ree_private_key_pem", "bd_ree_public_key"
        )
        _, _, client_cert_b64 = self._ensure_local_client_cert_keys()
        return ree_priv, ree_pub_b64, client_cert_b64

    def _build_local_ree_v2_headers(
        self, path: str, include_cert: bool = False, ticket: str = ""
    ) -> Dict[str, str]:
        """按真机 HAR #126 (iteration-version=2) 规范生成标准 ECDSA-P256-SHA256 bd-ticket-guard 头。

        req_sign_ree 使用 REE 私钥签名；client-cert 使用客户端证书密钥派生的 bd_ticket_client_cert。
        """
        try:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import hashes
        except Exception:
            return {}
        if not path:
            return {}
        priv_key, ree_pub_b64, client_cert_b64 = self._ensure_local_ree_v2_keys()
        ts = int(time.time())
        sign_msg = f"ticket={ticket}&path={path}&timestamp={ts}"
        sig_der = priv_key.sign(sign_msg.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        req_sign_ree = base64.b64encode(sig_der).decode("ascii")
        payload = json.dumps(
            {
                "req_content": "ticket,path,timestamp",
                "req_sign_ree": req_sign_ree,
                "timestamp": ts,
            },
            separators=(",", ":"),
        )
        client_data = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        hdrs: Dict[str, str] = {
            "bd-ticket-guard-version": "3",
            "bd-ticket-guard-iteration-version": "2",
            "bd-ticket-guard-ree-public-key": ree_pub_b64,
            "bd-ticket-guard-client-data": client_data,
        }
        if include_cert:
            hdrs["bd-ticket-guard-client-cert"] = client_cert_b64
            hdrs["bd-ticket-guard-server-cert-sn"] = str(
                self.device_info.get("bd_ticket_server_cert_sn") or ""
            )
        return hdrs

    _TG_V3_SERVER_CERT_FILE = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "doubao_ticket_guard_server_cert.pem"
    )

    def _tg_v3_server_cert_pem(self) -> str:
        pem = str(self.device_info.get("bd_ticket_server_cert_pem") or "").strip()
        if pem:
            return pem
        try:
            with open(self._TG_V3_SERVER_CERT_FILE, "r", encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""

    def _ensure_local_ree_v3_state(self):
        """v3 (iteration-version=3) 本地软件态密钥：REE 私钥负责 ECDH-HMAC req_sign_ree，
        客户端证书密钥负责 client-cert 与 static-sign（P1-6 双密钥拆分）。"""
        ree_priv, ree_pub_b64 = self._load_or_create_p256_key(
            "bd_ree_private_key_pem", "bd_ree_public_key"
        )
        _, _, client_cert_b64 = self._ensure_local_client_cert_keys()
        return ree_priv, ree_pub_b64, client_cert_b64

    def _tg_v3_ecdh_key(self) -> bytes:
        """v3: ECDH(REE priv, server_cert pub) → HKDF-SHA256(salt="", info="", L=32, offset=1)。"""
        import hmac as _hmac
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization

        pem = self._tg_v3_server_cert_pem()
        priv_pem = str(self.device_info.get("bd_ree_private_key_pem") or "")
        if not pem or not priv_pem:
            return b""
        priv = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
        server_pub = x509.load_pem_x509_certificate(pem.encode("utf-8")).public_key()
        shared = priv.exchange(ec.ECDH(), server_pub)
        prk = _hmac.new(b"", shared, hashlib.sha256).digest()
        return _hmac.new(prk, b"\x01", hashlib.sha256).digest()

    def _build_local_ree_v3_headers(
        self, path: str, include_cert: bool = True, ticket: str = ""
    ) -> Dict[str, str]:
        """bd-ticket-guard v3 头（已实网验收：static-sign 校验返回 0）。

        req_sign_ree 由 REE 私钥做 ECDH-HMAC（_tg_v3_ecdh_key）；static-sign 由
        客户端证书私钥（bd_ticket_client_private_key_pem）签名，client-cert 用客户端证书公钥派生。
        """
        import hmac as _hmac
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes

        if not path:
            return {}
        ree_priv, pub_b64, client_cert_b64 = self._ensure_local_ree_v3_state()
        client_priv, _, _ = self._ensure_local_client_cert_keys()
        ecdh_key = self._tg_v3_ecdh_key()
        ts = int(time.time())
        content = f"ticket={ticket}&path={path}&timestamp={ts}"
        sig = _hmac.new(ecdh_key, content.encode("utf-8"), hashlib.sha256).digest() if ecdh_key else b""
        client_data = base64.b64encode(
            json.dumps(
                {
                    "req_content": "ticket,path,timestamp",
                    "req_sign_ree": base64.b64encode(sig).decode("ascii"),
                    "timestamp": ts,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii")
        hdrs: Dict[str, str] = {
            "bd-ticket-guard-version": "3",
            "bd-ticket-guard-iteration-version": "3",
            "bd-ticket-guard-ree-public-key": pub_b64,
            "bd-ticket-guard-client-data": client_data,
        }
        if include_cert:
            hdrs["bd-ticket-guard-client-cert"] = client_cert_b64
            sn = str(self.device_info.get("bd_ticket_server_cert_sn") or "").strip()
            if sn:
                hdrs["bd-ticket-guard-server-cert-sn"] = sn
        sec_ts = str(
            getattr(self, "badger_sec_ts", "") or self.device_info.get("badger_sec_ts") or ""
        ).strip()
        if sec_ts:
            hdrs["bd-ticket-guard-sec-ts"] = sec_ts
            hdrs["bd-ticket-guard-static-sign"] = base64.b64encode(
                client_priv.sign(
                    hashlib.sha256(f"sec_ts={sec_ts}".encode("utf-8")).digest(),
                    ec.ECDSA(hashes.SHA256()),
                )
            ).decode("ascii")
        return hdrs

    def fetch_ticket_guard_client_cert(self) -> bool:
        """POST /passport/ticket_guard/get_client_cert/：CSR 换 server_cert / server_cert_sn。"""
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
        except Exception as exc:
            print(f"  ⚠️ ticket_guard 依赖缺失: {exc}")
            return False
        self._ensure_local_ree_v3_state()
        client_priv, _, _ = self._ensure_local_client_cert_keys()
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bd-ticket-guard")]))
            .sign(client_priv, hashes.SHA256())
        )
        csr_b64 = base64.b64encode(csr.public_bytes(serialization.Encoding.PEM)).decode("ascii")
        body = urllib.parse.urlencode({"csr": csr_b64, "server_data": "1"})
        hdrs = self._build_local_ree_v3_headers("/passport/ticket_guard/get_client_cert/", include_cert=True)
        try:
            resp = self.call_api(
                method="POST",
                url="/passport/ticket_guard/get_client_cert/",
                body=body,
                content_type="application/x-www-form-urlencoded",
                extra_headers=hdrs,
            )
        except Exception as exc:
            print(f"  ⚠️ get_client_cert 请求异常: {exc}")
            return False
        if resp.status_code != 200:
            print(f"  ⚠️ get_client_cert HTTP {resp.status_code}: {resp.text[:200]}")
            return False
        try:
            data = (resp.json() or {}).get("data") or {}
        except ValueError:
            print(f"  ⚠️ get_client_cert 响应非 JSON: {resp.text[:200]}")
            return False
        server_cert = str(data.get("server_cert") or "")
        server_sn = str(data.get("server_sn") or "")
        client_cert = str(data.get("cert") or "")
        if server_cert:
            self.device_info["bd_ticket_server_cert_pem"] = server_cert
        if server_sn:
            self.device_info["bd_ticket_server_cert_sn"] = server_sn
        if client_cert:
            self.device_info["bd_ticket_client_cert_x509"] = client_cert
        btg = {k.lower(): v for k, v in resp.headers.items() if "ticket-guard" in k.lower()}
        print(f"  {'✓' if server_cert else '⚠️'} get_client_cert: server_sn={server_sn} btg_rsp={btg}")
        return bool(server_cert and server_sn)

    def build_bd_ticket_guard_headers(
        self,
        path: Optional[str] = None,
        include_cert: bool = False,
        use_local_ree_v2: bool = False,
        ticket: str = "",
        use_local_ree_v3: bool = False,
    ) -> Dict[str, str]:
        """生成 bd-ticket-guard-* 头（对齐 HAR device_register/#146、get_sec_ts/#99、sinr/#126）。

        优先级：
        1. 设备文件显式静态材料（bd_ticket_req_sign_ree 等，沿用 version=3 / iteration=3）；
        2. 签名服材料（需显式开启 bd_ticket_guard_from_sign_service 且回 200）；
        3. 本地软件态 ECDSA P-256 REE v2 签名（需显式传入 path 且 use_local_ree_v2=True，
           已对照真机 HAR #126 验签吻合：ticket=&path=<path>&timestamp=<ts>，无需 App Attest）。
        """
        material: Dict[str, str] = {}
        if use_local_ree_v3 and path:
            return self._build_local_ree_v3_headers(
                path=path, include_cert=include_cert, ticket=ticket
            )
        has_device_material = any(
            str(self.device_info.get(field) or "") for field in self._BD_TICKET_FIELD_MAP
        )
        if not has_device_material and self.bd_ticket_guard_from_sign_service:
            material = self._fetch_bd_ticket_guard_material_from_sign_service()

        def _pick(device_field: str) -> str:
            # 设备文件显式字段优先；否则用签名服材料（可为空 -> 该头省略）
            return str(self.device_info.get(device_field) or material.get(device_field) or "")

        req_sign = _pick("bd_ticket_req_sign_ree")
        if not req_sign:
            if use_local_ree_v2 and path:
                return self._build_local_ree_v2_headers(
                    path=path, include_cert=include_cert, ticket=ticket
                )
            # 无真实 req_sign_ree 材料：整组头不发，不填充空串 client-data
            return {}
        payload = json.dumps(
            {
                "req_content": "ticket,path,timestamp",
                "req_sign_ree": req_sign,
                "timestamp": int(time.time()),
            },
            separators=(",", ":"),
        )
        client_data = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        hdrs: Dict[str, str] = {
            "bd-ticket-guard-version": "3",
            "bd-ticket-guard-iteration-version": "3",
            "bd-ticket-guard-client-data": client_data,
        }
        ree_key = _pick("bd_ree_public_key")
        if ree_key:
            hdrs["bd-ticket-guard-ree-public-key"] = ree_key
        client_cert = _pick("bd_ticket_client_cert")
        if client_cert:
            hdrs["bd-ticket-guard-client-cert"] = client_cert
        server_cert_sn = _pick("bd_ticket_server_cert_sn")
        if server_cert_sn:
            hdrs["bd-ticket-guard-server-cert-sn"] = server_cert_sn
        return hdrs

    def _serialize_body(
        self,
        body: Optional[Union[Dict[str, Any], bytes, str]],
        need_tc_encrypt: bool,
    ) -> bytes:
        if body is None:
            return b""
        if isinstance(body, bytes):
            return body
        if isinstance(body, str):
            return self.tc_encrypt(body) if need_tc_encrypt else body.encode("utf-8")
        json_str = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        return self.tc_encrypt(json_str) if need_tc_encrypt else json_str.encode("utf-8")

    def call_api(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        body: Optional[Union[Dict[str, Any], bytes, str]] = None,
        need_tc_encrypt: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
        device_register: bool = False,
        device_register_refresh: bool = False,
        log_service: bool = False,
        override_params: bool = False,
        content_type: Optional[str] = None,
        stream: bool = False,
        timeout: int = 30,
    ) -> requests.Response:
        """通用 API 调用：统一编码 URL、按原始字节签名、自动附加 Cookie 与 16.0.0 标准头。

        log_service=True：日志/埋点接口，build_common_headers 跳过 doubao_*/x-omni 头。
        override_params=True：跳过 build_common_params()，仅使用调用方传入的 params（用于
        精简 Query 的接口，如 app_alert_check HAR #120 仅 15 个键）。
        """
        if url.startswith("/"):
            url = f"{self.base_url}{url}"

        if override_params:
            final_params = {k: "" if v is None else str(v) for k, v in (params or {}).items()}
        else:
            final_params = self.build_common_params()
            if device_register:
                # 冷启 #1（HAR #146）：无 iid / flow_im_arch / is_retry；
                # 冷启 #2（device_register_refresh=True，真机 [380]）：保留 iid / device_id / klink_egdi，
                # 仅去除 flow_im_arch / is_retry。
                drop_keys = ("flow_im_arch", "is_retry") if device_register_refresh else ("iid", "flow_im_arch", "is_retry")
                for drop_key in drop_keys:
                    final_params.pop(drop_key, None)
            elif log_service:
                # HAR #141 log_settings / #114 app_log（49 键）与 #46/#43 stats_collect（59 键）：无 flow_im_arch / is_retry
                for drop_key in ("flow_im_arch", "is_retry"):
                    final_params.pop(drop_key, None)
            if params:
                final_params.update({k: "" if v is None else str(v) for k, v in params.items()})
        # 真机 16.3.0 在 TTNet 层把 47 个公共参数重复拼接 2 份（98 KV / 51 唯一键），
        # 实测出现在 /chat/completion、/im/conversation/main、/im/chain/single、/dtrait/sinr。
        _dup_query = active_app_profile() == "16.3.0" and any(
            _p in url for _p in ("/chat/completion", "/im/conversation/main",
                                 "/im/chain/single", "/dtrait/sinr")
        )
        full_url = build_url_with_params(url, final_params, duplicate=_dup_query)

        body_bytes = self._serialize_body(body, need_tc_encrypt)

        # 先定最终上线 Cookie 字符串，再用同一字符串签名与发送（禁止签后覆写 Cookie）。
        # 域名隔离与 HAR 16.0.0 对齐：
        # - device_register 冷启 #1（HAR #146）：无 Cookie / 无 x-ss-cookie；
        # - device_register 冷启 #2（device_register_refresh=True，真机 [380]）：携带四件套 Cookie 与 x-ss-cookie；
        # - *.snssdk.com（如 stats_collect HAR #46/#43）：不泄漏 .doubao.com 的 odin_tt_v2/install_id/ttreq，
        #   仅在设备存有 snssdk_odin_tt 时发送；
        # - .doubao.com 接口：结构化四件套优先、不混入 device_token（HAR 0/147）。
        host = (urllib.parse.urlsplit(full_url).hostname or "").lower()
        is_snssdk_host = host.endswith(".snssdk.com") or host == "snssdk.com"
        is_chat_completion = "/chat/completion" in url
        if device_register and not device_register_refresh:
            cookie_header = ""
            xss_cookie_header = ""
        elif is_snssdk_host:
            snssdk_odin = str(self.device_info.get("snssdk_odin_tt") or "")
            cookie_header = f"odin_tt={snssdk_odin}" if snssdk_odin else ""
            xss_cookie_header = cookie_header
        else:
            cookie_header = self.build_cookie_header()
            logged_in = self.is_logged_in
            if is_chat_completion and not logged_in:
                # 游客态对齐 HAR #14 / #9 /chat/completion：Cookie 仅带 odin_tt（168B），
                # 完整四件套（odin_tt; install_id; odin_tt_v2; ttreq）由 x-ss-cookie 承载。
                if active_app_profile() == "16.3.0":
                    # 真机 16.3.0（2026-12-30 Reqable id=541）游客态 /chat/completion 实发 6 条
                    # cookie 头：odin_tt + odin_tt_v2 + install_id + ttreq +
                    # passport_csrf_token + passport_csrf_token_default（后两者由 get_client_cert
                    # 的 Set-Cookie 下发）。缺这两个 csrf 键是本地与真机的已知 Cookie 差异。
                    cookie_parts = []
                    for _k, _v in (
                        ("odin_tt", self.odin_tt),
                        ("odin_tt_v2", self.odin_tt_v2),
                        ("install_id", self.install_id),
                        ("ttreq", self.ttreq),
                    ):
                        if _v:
                            cookie_parts.append(f"{_k}={_v}")
                    _cookie_map = {}
                    for _item in (self.cookie or "").split(";"):
                        if "=" in _item:
                            _ck, _cv = _item.split("=", 1)
                            _cookie_map[_ck.strip()] = _cv.strip()
                    for _k in ("passport_csrf_token", "passport_csrf_token_default"):
                        if _cookie_map.get(_k):
                            cookie_parts.append(f"{_k}={_cookie_map[_k]}")
                    cookie_header = "; ".join(cookie_parts)
                elif self.odin_tt:
                    cookie_header = f"odin_tt={self.odin_tt}"
            elif getattr(self, "xss_early_stage", False) and not logged_in:
                # 早期阶段（HAR #141/#120/#114/#100）：Cookie 仅带 odin_tt_v2/install_id/ttreq，
                # 不带 odin_tt —— 否则 arithmetics 看到已有 odin_tt 就不再下发新值，
                # 导致 xss_early_stage 永远清不掉（实测：带 odin_tt → 无 Set-Cookie；
                # 去掉 odin_tt → Set-Cookie 下发新 odin_tt）。
                cookie_header = "; ".join(
                    p for p in cookie_header.split("; ")
                    if p.strip() and not p.strip().startswith("odin_tt=")
                )
            # 登录态保留完整 session Cookie（含 sessionid/sid_tt/uid_tt/sid_guard 等），不裁剪
            xss_cookie_header = (
                cookie_header
                if logged_in
                else self._build_xss_cookie_header(is_chat_completion=is_chat_completion)
            )
        wire_cookie = cookie_header

        upper_method = method.upper()
        req_path = urllib.parse.urlsplit(full_url).path

        def _refresh_btg_headers_if_present(hdrs: Dict[str, str]) -> None:
            low_map = {k.lower(): k for k in hdrs}
            if "bd-ticket-guard-client-data" not in low_map:
                return
            iter_ver = str(hdrs.get(low_map.get("bd-ticket-guard-iteration-version", ""), "")).strip()
            has_cert = "bd-ticket-guard-client-cert" in low_map
            if iter_ver == "3" and self.device_info.get("bd_ree_private_key_pem"):
                refreshed = self._build_local_ree_v3_headers(path=req_path, include_cert=has_cert)
                if refreshed:
                    hdrs.update(refreshed)
                    return
            if iter_ver == "2" and self.device_info.get("bd_ree_private_key_pem"):
                refreshed = self._build_local_ree_v2_headers(path=req_path, include_cert=has_cert)
                if refreshed:
                    hdrs.update(refreshed)
                    return
            if self.device_info.get("bd_ticket_req_sign_ree"):
                refreshed = self.build_bd_ticket_guard_headers()
                if refreshed:
                    hdrs.update(refreshed)
                    return
            # 兜底：若调用方手传自定义 client-data，刷新其中的 timestamp 字段
            cd_key = low_map["bd-ticket-guard-client-data"]
            try:
                cd_obj = json.loads(base64.b64decode(hdrs[cd_key]).decode("utf-8"))
                if isinstance(cd_obj, dict) and "timestamp" in cd_obj:
                    cd_obj["timestamp"] = int(time.time())
                    hdrs[cd_key] = base64.b64encode(
                        json.dumps(cd_obj, separators=(",", ":")).encode("utf-8")
                    ).decode("ascii")
            except Exception:
                pass

        def _build_signed_headers(is_retry: bool = False) -> Dict[str, str]:
            # 始终使用最终线上发送的原始字节与 wire_cookie 参与签名（重试时重新生成时间戳与签名）
            signs = self.generate_sign(full_url, body_bytes=body_bytes, cookie=wire_cookie or None)
            if upper_method == "GET":
                # 对齐 HAR 16.0.0：GET 请求不携带 x-ss-stub（0/38）
                signs = {k: v for k, v in signs.items() if k.lower() != "x-ss-stub"}
            elif "x-ss-stub" not in {k.lower() for k in signs}:
                signs["x-ss-stub"] = hashlib.md5(body_bytes).hexdigest().upper()

            hdrs = self.build_common_headers(
                device_register=device_register,
                log_service=log_service,
                device_register_refresh=device_register_refresh,
            )
            hdrs.update(signs)
            # Cookie 头直接用签名时的 wire_cookie，不再覆写（签发一致）。
            if wire_cookie:
                hdrs["Cookie"] = wire_cookie
            if xss_cookie_header:
                hdrs["x-ss-cookie"] = xss_cookie_header
            if self.x_tt_token and not device_register and not is_snssdk_host:
                hdrs["x-tt-token"] = self.x_tt_token

            if content_type:
                hdrs["Content-Type"] = content_type
            elif need_tc_encrypt and body_bytes:
                hdrs["Content-Type"] = "application/octet-stream;tt-data=a"
            elif body is not None:
                hdrs["Content-Type"] = "application/json; encoding=utf-8"

            if extra_headers:
                hdrs.update(extra_headers)
                if is_retry:
                    _refresh_btg_headers_if_present(hdrs)
            if is_chat_completion and os.environ.get("DOUBAO_CHAT_NO_XSSDP"):
                for _k in list(hdrs):
                    if _k.lower() == "x-ss-dp":
                        hdrs.pop(_k, None)
            return hdrs

        def _send_once(req_headers: Dict[str, str]) -> requests.Response:
            if upper_method == "GET":
                return self.session.get(full_url, headers=req_headers, timeout=timeout, stream=stream)
            if upper_method == "POST":
                return self.session.post(full_url, data=body_bytes, headers=req_headers, timeout=timeout, stream=stream)
            raise ValueError(f"不支持的 HTTP 方法: {method}")

        headers = _build_signed_headers(is_retry=False)

        _dump_req = os.environ.get("DOUBAO_DUMP_REQ")
        if _dump_req:
            try:
                with open(_dump_req, "a", encoding="utf-8") as _f:
                    _f.write(json.dumps({
                        "method": upper_method,
                        "url": full_url,
                        "headers": {k: v for k, v in headers.items()},
                        "body_len": len(body_bytes),
                        "body_text": body_bytes.decode("utf-8", "replace")[:200000],
                    }, ensure_ascii=False) + "\n")
            except Exception:
                pass
        _btg_keys = sorted(k for k in headers if k.lower().startswith("bd-ticket-guard"))
        if _btg_keys:
            print(f"  [BTG] {req_path} hdrs={_btg_keys} static_sign={'bd-ticket-guard-static-sign' in _btg_keys}")

        # GET/POST 后自动从 Set-Cookie 同步（支持域名隔离、Max-Age=0 踢登与断连/超时换代理重签）
        try:
            _resp = _send_once(headers)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
            if self._hk_proxy_pool is not None and hasattr(self._hk_proxy_pool, "report_failure"):
                try:
                    self._hk_proxy_pool.report_failure(
                        self._current_hk_endpoint or self.proxy,
                        reason=f"{type(exc).__name__}: {exc}",
                    )
                except Exception:
                    pass
            if self.pin_proxy:
                # 锁定单出口模式：不换 IP，短暂退避后重新生成时间戳与签名再重试一次
                time.sleep(1.0)
                headers = _build_signed_headers(is_retry=True)
                _resp = _send_once(headers)
            else:
                # 短效代理断连或超时：刷新出口代理，重新生成时间戳/BTG/签名后重试
                if not self.refresh_proxy():
                    raise
                headers = _build_signed_headers(is_retry=True)
                _resp = _send_once(headers)

        if self._hk_proxy_pool is not None and self._current_hk_endpoint is not None and hasattr(self._hk_proxy_pool, "report_success"):
            try:
                self._hk_proxy_pool.report_success(self._current_hk_endpoint)
            except Exception:
                pass
        try:
            self.sync_cookies_from_response(_resp, url=full_url)
        except Exception:
            pass
        # 捕获响应头 x-ms-token（大小写不敏感）并持久化到设备对象与 device_info（P1-5）
        try:
            x_ms_token = self._find_header_ignore_case(getattr(_resp, "headers", None), "x-ms-token")
            if x_ms_token:
                self.x_ms_token = x_ms_token
                self.device_info["x_ms_token"] = x_ms_token
        except Exception:
            pass
        # 自动捕获响应头中的 bd-ticket-guard-sec-ts / bd-ticket-guard-ts，供 Badger s_ts / s_ts_v2 注入
        try:
            resp_hdrs = {k.lower(): v for k, v in _resp.headers.items()}
            _res_btg = {k: v for k, v in resp_hdrs.items()
                        if "ticket-guard" in k and k not in ("bd-ticket-guard-sec-ts", "bd-ticket-guard-ts")}
            if _res_btg:
                print(f"  [BTG-RES] {req_path} {_res_btg}")
            sec_ts_hdr = (resp_hdrs.get("bd-ticket-guard-sec-ts") or "").strip()
            ts_hdr = (resp_hdrs.get("bd-ticket-guard-ts") or "").strip()
            if sec_ts_hdr:
                now_ts = time.time()
                self.badger_sec_ts = sec_ts_hdr
                self.device_info["badger_sec_ts"] = sec_ts_hdr
                self._badger_sec_ts_at = now_ts
                self.device_info["badger_sec_ts_at"] = now_ts
            if ts_hdr and ts_hdr.isdigit():
                now_ts = time.time()
                self.badger_sec_ts_v2 = int(ts_hdr)
                self.device_info["badger_sec_ts_v2"] = int(ts_hdr)
                self._badger_sec_ts_at = now_ts
                self.device_info["badger_sec_ts_at"] = now_ts
        except Exception:
            pass
        return _resp

    def get_device_info(self) -> Dict[str, Any]:
        return {
            "device_id": self.device_id,
            "install_id": self.install_id,
            "device_token": self.device_token,
            "klink_egdi": self.klink_egdi,
            "dtrait_pk1": self.dtrait_pk1,
            "dtrait_pk2": self.dtrait_pk2,
            "uid": self.uid,
            "sec_user_id": self.sec_user_id,
            "user_is_login": self.user_is_login,
            "has_x_tt_token": bool(self.x_tt_token),
        }


def example_usage():
    print("=" * 80)
    print("豆包 16.0.0 设备管理器 - 使用示例")
    print("=" * 80)
    device = DouBaoDevice("../data/devices/device_3172535064069600.json")
    resp = device.call_api(method="POST", url="/service/2/app_alert_check/", body={})
    print(f"HTTP 状态: {resp.status_code}")
    print(f"响应: {resp.text[:200]}")


if __name__ == "__main__":
    example_usage()
