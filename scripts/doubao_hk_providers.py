#!/usr/bin/env python3
"""
豆包香港短信登录上游接入：
1. Redline 接码客户端（api.redline.fun 主 / api.gersi.net 备）：
   - myInfo / getPhoneCount / getPhone / getPhoneCode / setRel / addBlack
   - 默认豆包项目 iid=2545、country=hkg、dockquy=hkg-2545-jnd8i8wywyfl1its、maxPrice=1
   - 轮询退避策略：<60s 每 5s，60~180s 每 15s，>=180s 每 30s
2. 香港短效代理提供方（按优先级 TrustSource -> MiyaIP）：
   - TrustSource（priority=500）：本地随机 12 位 hex 会话，粘性用户名
     `{prefix}-region-{REGION}-session-{sid}-sessTime-{minutes}`，默认出口
     `socks5h://45.207.201.110:21090`
   - MiyaIP（priority=999）：HTTP GET 控制台预签直连 URL（保持原参数不破坏 Crc），
     解析 `host:port:username:password`，带 6 秒最小拉取间隔与本地缓冲队列
"""

import json
import os
import re
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import requests

# ---------------------------------------------------------------------------
# Redline 常量（对齐 cloud/internal/core/pc_redline_config.go）
# ---------------------------------------------------------------------------

REDLINE_PRIMARY_HOST = "api.redline.fun"
REDLINE_BACKUP_HOST = "api.gersi.net"
REDLINE_BUYER_PATH = "/api/buyer.ashx"
REDLINE_DEFAULT_IID = "2545"
REDLINE_COUNTRY_HKG = "hkg"
REDLINE_DEFAULT_DOCKQUY = "hkg-2545-jnd8i8wywyfl1its"
REDLINE_DEFAULT_MAX_PRICE = 1.0
REDLINE_MIN_PURCHASE_BALANCE = 5.0

_REDLINE_PURE_CODE_RE = re.compile(r"^[0-9]{4,8}$")
_DOUBAO_SMS_CODE_RE = re.compile(r"验证码\s*([0-9]{4,8})(?:[^0-9]|$)")
_FALLBACK_SMS_CODE_RE = re.compile(
    r"(?i)(?:验证码|驗[證証]碼|verification\s+code|code)\s*(?:为|為|爲|是|is)?[：:\s]*([0-9]{4,8})(?:[^0-9]|$)"
)
_WAIT_SECONDS_RE = re.compile(r"([1-9][0-9]{0,3})\s*秒")
_HK_LOCAL_8_RE = re.compile(r"^[0-9]{8}$")

# ---------------------------------------------------------------------------
# TrustSource / MiyaIP 常量
# ---------------------------------------------------------------------------

TRUSTSOURCE_DEFAULT_ENDPOINT = "socks5h://45.207.201.110:21090"
TRUSTSOURCE_DEFAULT_REGION = "HK"
TRUSTSOURCE_DEFAULT_SESSION_MINUTES = 30
MIYAIP_DEFAULT_MIN_FETCH_INTERVAL_SEC = 6.0

_REGION_CODE_MAP = {
    "香港": "HK",
    "美国": "US",
    "日本": "JP",
    "新加坡": "SG",
    "台湾": "TW",
    "英国": "GB",
    "韩国": "KR",
    "德国": "DE",
}


class RedlineError(RuntimeError):
    """Redline 上游或参数错误（带结构化错误码）。"""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class HKProxyError(RuntimeError):
    """香港短效代理提取或配置错误。"""


@dataclass
class RedlineBalanceInfo:
    balance: float
    level: str = ""
    points: float = 0.0
    vip: int = 0
    vip_until: str = ""
    can_fetch: bool = False
    warning: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "balance": self.balance,
            "level": self.level,
            "points": self.points,
            "vip": self.vip,
            "can_fetch": self.can_fetch,
        }
        if self.vip_until:
            out["vip_until"] = self.vip_until
        if self.warning:
            out["warning"] = self.warning
        return out


@dataclass
class RedlineDocking:
    docking: str
    price: float
    online: int
    free: int
    mine: bool = False
    paused: bool = False
    otpmode: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "docking": self.docking,
            "price": self.price,
            "online": self.online,
            "free": self.free,
            "mine": self.mine,
            "paused": self.paused,
            "otpmode": self.otpmode,
        }


@dataclass
class RedlinePhoneLease:
    pkey: str
    phone: str
    local_phone: str
    raw_phone: str
    country: str = REDLINE_COUNTRY_HKG
    dialing_code: str = "852"
    docking: str = ""
    price: float = 0.0
    iid: str = REDLINE_DEFAULT_IID

    def activation_payload_json(self) -> str:
        """与 Cloud `login_managed_accounts.sms_url` 兼容的激活凭证 JSON。"""
        return json.dumps(
            {
                "v": 1,
                "iid": self.iid,
                "country": self.country,
                "pkey": self.pkey,
            },
            separators=(",", ":"),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pkey": self.pkey,
            "phone": self.phone,
            "local_phone": self.local_phone,
            "raw_phone": self.raw_phone,
            "country": self.country,
            "dialing_code": self.dialing_code,
            "docking": self.docking,
            "price": self.price,
            "iid": self.iid,
        }


@dataclass
class RedlineCodeResult:
    waiting: bool
    code: str = ""
    text: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "waiting": self.waiting,
            "code": self.code,
            "text": self.text,
        }


def _parse_int_or_none(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return None


def _parse_float(val: Any) -> float:
    if val is None or isinstance(val, bool):
        return 0.0
    try:
        return float(str(val).strip())
    except (TypeError, ValueError):
        return 0.0


def normalize_redline_hk_phone(raw_phone: str) -> Tuple[str, str]:
    """归一化 Redline 返回的香港号码，返回 (`+852XXXXXXXX`, `XXXXXXXX`)。"""
    cleaned = re.sub(r"[\s\-()]+", "", str(raw_phone or "").strip())
    if cleaned.startswith("+"):
        cleaned = cleaned[1:]
    if len(cleaned) == 11 and cleaned.startswith("852"):
        cleaned = cleaned[3:]
    if not _HK_LOCAL_8_RE.match(cleaned):
        raise RedlineError(
            "redline_invalid_phone",
            f"Redline 返回了非标准 8 位香港手机号: {raw_phone!r}",
        )
    return f"+852{cleaned}", cleaned


def extract_redline_sms_code(sms_code: str = "", sms_text: str = "") -> str:
    """按线上策略提取豆包短信验证码：纯 4-8 位数字 -> 豆包模板 -> 通用唯一验证码正则。"""
    trimmed_code = str(sms_code or "").strip()
    if _REDLINE_PURE_CODE_RE.match(trimmed_code):
        return trimmed_code
    trimmed_text = str(sms_text or "").strip()
    if not trimmed_text:
        return ""

    doubao_matches = _DOUBAO_SMS_CODE_RE.findall(trimmed_text)
    unique_doubao = list(dict.fromkeys(doubao_matches))
    if len(unique_doubao) == 1:
        return unique_doubao[0]

    fallback_matches = _FALLBACK_SMS_CODE_RE.findall(trimmed_text)
    unique_fallback = list(dict.fromkeys(fallback_matches))
    if len(unique_fallback) == 1:
        return unique_fallback[0]

    return ""


def _map_redline_common_reason(reason: str) -> Optional[RedlineError]:
    trimmed = str(reason or "").strip()
    if not trimmed:
        return None
    low = trimmed.lower()
    if low == "ip_denied":
        return RedlineError("redline_ip_denied", "当前出口 IP 不在 Redline 白名单内（ip_denied）")
    if low == "api_purchases_disabled" or "PIN" in trimmed:
        return RedlineError("redline_purchases_disabled", "Redline 账户尚未开启 API 购买或未确认 PIN 码")
    if "频繁" in trimmed:
        return RedlineError("redline_rate_limited", "Redline 请求过于频繁，请稍后重试")
    if "待收码号码已满" in trimmed:
        return RedlineError("redline_channels_limit", "Redline 待收码号码已达上限，请释放未完成号码")
    if "每日消费上限" in trimmed:
        return RedlineError("redline_daily_limit", "Redline 账户已达到每日消费上限（含待收码冻结金额）")
    if "maxPrice" in trimmed:
        return RedlineError("redline_invalid_max_price", "Redline 最高单价参数无效")
    if "仅限私有或隐藏对接" in trimmed:
        return RedlineError("redline_private_docking_only", "当前项目仅限私有或隐藏对接码取号，请配置有效对接码")
    return RedlineError("redline_rejected", f"Redline 接口返回错误：{trimmed}")


def _parse_wait_seconds(reason: str) -> int:
    m = _WAIT_SECONDS_RE.search(str(reason or ""))
    if not m:
        return 0
    return min(int(m.group(1)), 300)


class RedlineSMSClient:
    """Redline（红线）接码 API 客户端，主备域名自动故障切换。"""

    def __init__(
        self,
        token: str,
        hosts: Sequence[str] = (REDLINE_PRIMARY_HOST, REDLINE_BACKUP_HOST),
        timeout: float = 8.0,
        session: Optional[requests.Session] = None,
        proxies: Optional[Dict[str, str]] = None,
    ):
        self.token = str(token or "").strip()
        if not self.token:
            raise RedlineError("redline_not_configured", "Redline API 令牌不能为空（请设置 REDLINE_API_TOKEN 或 --redline-token）")
        self.hosts = [h.strip() for h in hosts if str(h).strip()] or [
            REDLINE_PRIMARY_HOST,
            REDLINE_BACKUP_HOST,
        ]
        self.timeout = float(timeout)
        self._owns_session = session is None
        self.session = session or requests.Session()
        if proxies is not None:
            self.session.proxies = proxies

    def close(self) -> None:
        """关闭内部 HTTP 会话连接池。"""
        if self.session is not None and hasattr(self.session, "close"):
            try:
                self.session.close()
            except Exception:
                pass

    def __enter__(self) -> "RedlineSMSClient":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    @classmethod
    def from_env(
        cls,
        token: Optional[str] = None,
        timeout: float = 8.0,
        proxies: Optional[Dict[str, str]] = None,
    ) -> "RedlineSMSClient":
        resolved = str(token or os.environ.get("REDLINE_API_TOKEN") or "").strip()
        return cls(token=resolved, timeout=timeout, proxies=proxies)

    def _fetch_host(self, host: str, query: Dict[str, str]) -> Tuple[Dict[str, Any], bool, Optional[Exception]]:
        url = f"https://{host}{REDLINE_BUYER_PATH}"
        try:
            resp = self.session.get(
                url,
                params=query,
                headers={"Accept": "application/json"},
                timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            return {}, True, RedlineError("redline_unreachable", f"连接 {host} 失败: {exc}")

        if resp.status_code == 429:
            return {}, False, RedlineError("redline_rate_limited", "Redline 请求过于频繁，请稍后重试")
        if resp.status_code >= 500:
            return {}, True, RedlineError("redline_unreachable", f"Redline 上游 HTTP {resp.status_code}")
        if resp.status_code != 200:
            return {}, False, RedlineError(
                "redline_http_rejected",
                f"Redline 接口拒绝请求（HTTP {resp.status_code}）",
            )
        try:
            env = resp.json()
        except ValueError as exc:
            return {}, False, RedlineError("redline_invalid_response", f"Redline 响应非合法 JSON: {exc}")
        if not isinstance(env, dict):
            return {}, False, RedlineError("redline_invalid_response", "Redline 响应顶层非 JSON 对象")

        code = _parse_int_or_none(env.get("code"))
        reason_str = str(env.get("reason") or "").strip()
        err_str = str(env.get("error") or "").strip()
        if code == 0 and (reason_str.lower() == "busy" or err_str.lower() == "busy"):
            return env, True, RedlineError("redline_busy", "Redline 服务繁忙，请稍后重试")
        return env, False, None

    def _call(self, query: Dict[str, str]) -> Dict[str, Any]:
        last_err: Optional[Exception] = None
        for host in self.hosts:
            env, retryable, err = self._fetch_host(host, query)
            if err is None:
                return env
            last_err = err
            if not retryable:
                raise err
        if isinstance(last_err, RedlineError):
            raise last_err
        raise RedlineError("redline_unreachable", "无法连接 Redline 接口（主备域名均不可达）")

    def my_info(self) -> RedlineBalanceInfo:
        env = self._call({"act": "myInfo", "token": self.token})
        if _parse_int_or_none(env.get("code")) != 1:
            err_code = _parse_int_or_none(env.get("error"))
            if err_code in (-1, -2):
                raise RedlineError("redline_invalid_token", "Redline API 令牌无效或账户已停用")
            if err_code == -3:
                raise RedlineError("redline_rate_limited", "Redline 请求过于频繁，请稍后重试")
            reason_err = _map_redline_common_reason(str(env.get("reason") or ""))
            if reason_err:
                raise reason_err
            raise RedlineError("redline_myinfo_failed", f"Redline 账户信息查询失败: {env}")

        data = env.get("data")
        if not isinstance(data, dict):
            raise RedlineError("redline_invalid_response", "Redline myInfo data 字段异常")
        balance = _parse_float(data.get("balance"))
        can_fetch = balance >= REDLINE_MIN_PURCHASE_BALANCE
        warning = "" if can_fetch else "Redline 要求账户余额不少于 5 元才允许 API 取号，请先充值"
        return RedlineBalanceInfo(
            balance=balance,
            level=str(data.get("level") or "").strip(),
            points=_parse_float(data.get("points")),
            vip=_parse_int_or_none(data.get("vip")) or 0,
            vip_until=str(data.get("vip_until") or "").strip(),
            can_fetch=can_fetch,
            warning=warning,
        )

    def list_dockings(
        self,
        iid: str = REDLINE_DEFAULT_IID,
        country: str = REDLINE_COUNTRY_HKG,
    ) -> List[RedlineDocking]:
        env = self._call(
            {
                "act": "getPhoneCount",
                "token": self.token,
                "iid": str(iid or REDLINE_DEFAULT_IID),
                "country": str(country or REDLINE_COUNTRY_HKG),
            }
        )
        if _parse_int_or_none(env.get("code")) != 1:
            err_code = _parse_int_or_none(env.get("error"))
            if err_code == -1:
                raise RedlineError("redline_invalid_token", "Redline API 令牌无效或账户已停用")
            if err_code == -3:
                raise RedlineError("redline_item_unavailable", "Redline 项目不存在，请检查项目 ID")
            if err_code == -4:
                raise RedlineError("redline_country_unavailable", "Redline 国家代码不可用")
            reason_err = _map_redline_common_reason(str(env.get("reason") or ""))
            if reason_err:
                raise reason_err
            raise RedlineError("redline_dockings_failed", f"Redline 对接码列表查询失败: {env}")

        rows = env.get("data")
        if not rows:
            return []
        if not isinstance(rows, list):
            raise RedlineError("redline_invalid_response", "Redline getPhoneCount data 非列表")
        items: List[RedlineDocking] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            items.append(
                RedlineDocking(
                    docking=str(row.get("docking") or "").strip(),
                    price=_parse_float(row.get("price")),
                    online=int(_parse_float(row.get("online"))),
                    free=int(_parse_float(row.get("free"))),
                    mine=bool(row.get("mine")),
                    paused=bool(row.get("paused")),
                    otpmode=str(row.get("otpmode") or "").strip(),
                )
            )
        return items

    def get_phone(
        self,
        iid: str = REDLINE_DEFAULT_IID,
        country: str = REDLINE_COUNTRY_HKG,
        dockquy: str = REDLINE_DEFAULT_DOCKQUY,
        max_price: float = REDLINE_DEFAULT_MAX_PRICE,
    ) -> RedlinePhoneLease:
        eff_iid = str(iid or REDLINE_DEFAULT_IID).strip()
        eff_country = str(country or REDLINE_COUNTRY_HKG).strip()
        q: Dict[str, str] = {
            "act": "getPhone",
            "token": self.token,
            "iid": eff_iid,
            "country": eff_country,
            "otpmode": "sms",
        }
        if dockquy and str(dockquy).strip():
            q["dockquy"] = str(dockquy).strip()
        if max_price and float(max_price) > 0:
            q["maxPrice"] = f"{float(max_price):g}"

        env = self._call(q)
        if _parse_int_or_none(env.get("code")) != 1:
            err_code = _parse_int_or_none(env.get("error"))
            mapping = {
                -1: ("redline_no_numbers", "Redline 当前无符合筛选条件的可用香港号码（可检查库存、对接码或最高单价）"),
                -2: ("redline_invalid_token", "Redline API 令牌无效或账户已停用"),
                -7: ("redline_invalid_token", "Redline API 令牌无效或账户已停用"),
                -3: ("redline_item_unavailable", "Redline 项目不存在或已停用"),
                -6: ("redline_item_unavailable", "Redline 项目不存在或已停用"),
                -4: ("redline_country_unavailable", "Redline 国家代码不可用"),
                -8: ("redline_no_balance", "Redline 账户余额不足（需不少于 5 元且足以覆盖取号冻结金额）"),
                -9: ("redline_balance_frozen", "Redline 可用余额被未完成收码的号码冻结占用，请释放未用号码"),
            }
            if err_code in mapping:
                raise RedlineError(*mapping[err_code])
            reason_err = _map_redline_common_reason(str(env.get("reason") or ""))
            if reason_err:
                raise reason_err
            raise RedlineError("redline_get_phone_failed", f"Redline 取号失败: {env}")

        data = env.get("data")
        if not isinstance(data, dict):
            raise RedlineError("redline_invalid_response", "Redline getPhone data 字段异常")
        pkey = str(data.get("pkey") or "").strip()
        if not pkey:
            raise RedlineError("redline_invalid_response", "Redline getPhone 响应缺少 pkey")

        raw_phone = str(data.get("phone") or "").strip()
        try:
            full_phone, local_phone = normalize_redline_hk_phone(raw_phone)
        except RedlineError:
            # 非标准 8 位香港号立即尝试释放，避免冻结余额
            try:
                self.release_phone(pkey)
            except Exception:
                pass
            raise

        return RedlinePhoneLease(
            pkey=pkey,
            phone=full_phone,
            local_phone=local_phone,
            raw_phone=raw_phone,
            country=str(data.get("country") or eff_country).strip(),
            dialing_code=str(data.get("dialing_code") or "852").strip(),
            docking=str(data.get("docking") or "").strip(),
            price=_parse_float(data.get("price")),
            iid=eff_iid,
        )

    def get_phone_code(self, pkey: str) -> RedlineCodeResult:
        try:
            env = self._call({"act": "getPhoneCode", "token": self.token, "pkey": str(pkey).strip()})
        except RedlineError as exc:
            if exc.code == "redline_busy":
                return RedlineCodeResult(waiting=True)
            raise

        if _parse_int_or_none(env.get("code")) != 1:
            err_code = _parse_int_or_none(env.get("error"))
            if err_code == -3:
                return RedlineCodeResult(waiting=True)
            if err_code in (-1, -2, -4, -5):
                raise RedlineError("redline_code_rejected", f"Redline 取码被拒绝 (error={err_code}, reason={env.get('reason', '')})")
            if "频繁" in str(env.get("reason") or ""):
                raise RedlineError("redline_rate_limited", "Redline 取码请求过于频繁")
            raise RedlineError("redline_code_rejected", f"Redline 取码失败: {env}")

        data = env.get("data")
        if isinstance(data, str):
            code = extract_redline_sms_code(data, data)
            if not code:
                raise RedlineError("redline_invalid_sms", f"未能从短信正文提取验证码: {data!r}")
            return RedlineCodeResult(waiting=False, code=code, text=data.strip())
        if isinstance(data, dict):
            sms_code = str(data.get("sms_code") or "")
            sms_text = str(data.get("sms_text") or "")
            code = extract_redline_sms_code(sms_code, sms_text)
            if not code:
                raise RedlineError("redline_invalid_sms", f"未能从 Redline 响应提取验证码: {data!r}")
            return RedlineCodeResult(waiting=False, code=code, text=sms_text.strip())
        raise RedlineError("redline_invalid_response", f"Redline getPhoneCode data 格式异常: {data!r}")

    def poll_phone_code(
        self,
        pkey: str,
        timeout_sec: float = 180.0,
        base_interval: float = 5.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> RedlineCodeResult:
        """轮询等待验证码到达（对齐线上退避：<60s 5s、60~180s 15s、>=180s 30s）。"""
        started = monotonic_fn()
        deadline = started + max(1.0, float(timeout_sec))
        while True:
            try:
                res = self.get_phone_code(pkey)
                if not res.waiting and res.code:
                    return res
            except RedlineError as exc:
                if exc.code not in ("redline_rate_limited", "redline_unreachable", "redline_busy"):
                    raise

            now = monotonic_fn()
            if now >= deadline:
                raise RedlineError(
                    "redline_code_timeout",
                    f"等待 Redline 验证码超时（>{int(timeout_sec)}s, pkey={pkey}）",
                )
            elapsed = now - started
            if elapsed >= 180.0:
                interval = max(base_interval, 30.0)
            elif elapsed >= 60.0:
                interval = max(base_interval, 15.0)
            else:
                interval = base_interval
            sleep_for = min(interval, max(0.0, deadline - now))
            if sleep_for > 0:
                sleep_fn(sleep_for)

    def release_phone(self, pkey: str) -> Dict[str, Any]:
        """释放未使用的号码（act=setRel），返回 {'released': bool, 'retry_after_sec': int, 'note': str}。"""
        env = self._call({"act": "setRel", "token": self.token, "pkey": str(pkey).strip()})
        if _parse_int_or_none(env.get("code")) == 1:
            return {"released": True, "retry_after_sec": 0, "note": "released"}

        err_code = _parse_int_or_none(env.get("error"))
        if err_code is not None:
            if err_code > 0:
                return {"released": False, "retry_after_sec": min(err_code, 300), "note": "wait_before_release"}
            if err_code in (-2, -3, -6):
                return {"released": True, "retry_after_sec": 0, "note": f"already_inactive({err_code})"}
            if err_code == -4:
                return {"released": False, "retry_after_sec": 0, "note": "code_already_received"}
            if err_code == -5:
                return {"released": False, "retry_after_sec": 0, "note": "release_not_allowed"}
            if err_code == -1:
                raise RedlineError("redline_invalid_token", "Redline API 令牌无效")

        wait_sec = _parse_wait_seconds(str(env.get("reason") or ""))
        if wait_sec > 0:
            return {"released": False, "retry_after_sec": wait_sec, "note": str(env.get("reason") or "")}
        raise RedlineError("redline_release_failed", f"Redline 释放号码失败: {env}")

    def blacklist_phone(self, pkey: str, reason: str = "used") -> Dict[str, Any]:
        """拉黑号码（act=addBlack）。"""
        env = self._call(
            {
                "act": "addBlack",
                "token": self.token,
                "pkey": str(pkey).strip(),
                "reason": str(reason or "used").strip(),
            }
        )
        if _parse_int_or_none(env.get("code")) == 1:
            return {"blacklisted": True, "retry_after_sec": 0}
        err_code = _parse_int_or_none(env.get("error"))
        if err_code is not None:
            if err_code > 0:
                return {"blacklisted": False, "retry_after_sec": min(err_code, 300)}
            if err_code in (-2, -3, -4, -5, -6):
                return {"blacklisted": True, "retry_after_sec": 0}
            if err_code == -1:
                raise RedlineError("redline_invalid_token", "Redline API 令牌无效")
        wait_sec = _parse_wait_seconds(str(env.get("reason") or ""))
        if wait_sec > 0:
            return {"blacklisted": False, "retry_after_sec": wait_sec}
        raise RedlineError("redline_blacklist_failed", f"Redline 拉黑号码失败: {env}")


# ---------------------------------------------------------------------------
# 香港短效代理提供方：TrustSource (priority=500) + MiyaIP (priority=999)
# ---------------------------------------------------------------------------


@dataclass
class HKProxyEndpoint:
    provider: str
    protocol: str
    host: str
    port: int
    username: str = ""
    password: str = ""
    region: str = "HK"
    ttl_seconds: int = 1800
    acquired_at: float = field(default_factory=time.time)

    def _requests_scheme(self) -> str:
        proto = self.protocol.lower().strip()
        if proto in ("socks5", "socks5h"):
            return "socks5h"
        if proto in ("http", "https"):
            return proto
        return "socks5h"

    def to_url(self) -> str:
        scheme = self._requests_scheme()
        if self.username and self.password:
            u = urllib.parse.quote(self.username, safe="")
            p = urllib.parse.quote(self.password, safe="")
            return f"{scheme}://{u}:{p}@{self.host}:{self.port}"
        return f"{scheme}://{self.host}:{self.port}"

    def masked_url(self) -> str:
        scheme = self._requests_scheme()
        if self.username:
            return f"{scheme}://{self.username}:***@{self.host}:{self.port}"
        return f"{scheme}://{self.host}:{self.port}"

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "protocol": self._requests_scheme(),
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "region": self.region,
            "ttl_seconds": self.ttl_seconds,
            "masked_url": self.masked_url(),
        }


def _normalize_region_code(region: str) -> str:
    r = str(region or "").strip()
    if not r:
        return TRUSTSOURCE_DEFAULT_REGION
    up = r.upper()
    if len(up) == 2 and up.isascii() and up.isalpha():
        return up
    for zh, code in _REGION_CODE_MAP.items():
        if zh in r:
            return code
    return up


class TrustSourceProxyProvider:
    """TrustSource 香港粘性短效代理适配器（priority=500，本地生成随机 12 位 hex 会话，零外部 API 调用）。"""

    kind = "trustsource"
    priority = 500

    def __init__(
        self,
        endpoint: str = TRUSTSOURCE_DEFAULT_ENDPOINT,
        username_prefix: str = "",
        password: str = "",
        region: str = TRUSTSOURCE_DEFAULT_REGION,
        session_minutes: int = TRUSTSOURCE_DEFAULT_SESSION_MINUTES,
    ):
        raw_ep = str(endpoint or TRUSTSOURCE_DEFAULT_ENDPOINT).strip()
        if "://" not in raw_ep:
            raw_ep = f"socks5h://{raw_ep}"
        parsed = urllib.parse.urlsplit(raw_ep)
        if not parsed.hostname or not parsed.port:
            raise HKProxyError(f"TrustSource endpoint 必须包含 host:port: {endpoint!r}")

        q = urllib.parse.parse_qs(parsed.query)
        self.protocol = "socks5" if parsed.scheme.lower() in ("", "socks5", "socks5h") else parsed.scheme.lower()
        self.host = parsed.hostname
        self.port = int(parsed.port)
        self.username_prefix = str(username_prefix or parsed.username or "").strip()
        self.password = str(password or parsed.password or "").strip()
        if not self.username_prefix or not self.password:
            raise HKProxyError(
                "TrustSource 缺少账密（请设置 TRUSTSOURCE_USERNAME / TRUSTSOURCE_PASSWORD）"
            )

        q_region = (q.get("region") or q.get("Region") or [""])[0]
        self.region = _normalize_region_code(q_region or region or TRUSTSOURCE_DEFAULT_REGION)
        q_min = (q.get("session_minutes") or q.get("SessionTime") or q.get("sessTime") or [""])[0]
        try:
            resolved_min = int(q_min) if q_min else int(session_minutes)
        except ValueError:
            resolved_min = TRUSTSOURCE_DEFAULT_SESSION_MINUTES
        self.session_minutes = max(1, resolved_min)

    @classmethod
    def from_env(
        cls,
        endpoint: Optional[str] = None,
        username_prefix: Optional[str] = None,
        password: Optional[str] = None,
        region: Optional[str] = None,
        session_minutes: Optional[int] = None,
    ) -> Optional["TrustSourceProxyProvider"]:
        ep = str(endpoint or os.environ.get("TRUSTSOURCE_ENDPOINT") or TRUSTSOURCE_DEFAULT_ENDPOINT).strip()
        user = str(username_prefix or os.environ.get("TRUSTSOURCE_USERNAME") or "").strip()
        pw = str(password or os.environ.get("TRUSTSOURCE_PASSWORD") or "").strip()
        if not user or not pw:
            # 也支持直接把 user:pass 写在 TRUSTSOURCE_ENDPOINT 中
            parsed = urllib.parse.urlsplit(ep if "://" in ep else f"socks5h://{ep}")
            user = user or str(parsed.username or "").strip()
            pw = pw or str(parsed.password or "").strip()
        if not user or not pw:
            return None
        reg = str(region or os.environ.get("TRUSTSOURCE_REGION") or TRUSTSOURCE_DEFAULT_REGION).strip()
        env_min = os.environ.get("TRUSTSOURCE_SESSION_MINUTES")
        mins = session_minutes if session_minutes is not None else (int(env_min) if (env_min and env_min.isdigit()) else TRUSTSOURCE_DEFAULT_SESSION_MINUTES)
        return cls(
            endpoint=ep,
            username_prefix=user,
            password=pw,
            region=reg,
            session_minutes=mins,
        )

    def acquire(self) -> HKProxyEndpoint:
        sid = secrets.token_hex(6)  # 12 位随机 hex
        username = f"{self.username_prefix}-region-{self.region}-session-{sid}-sessTime-{self.session_minutes}"
        return HKProxyEndpoint(
            provider=self.kind,
            protocol=self.protocol,
            host=self.host,
            port=self.port,
            username=username,
            password=self.password,
            region=self.region,
            ttl_seconds=self.session_minutes * 60,
        )


class MiyaIPProxyProvider:
    """米亚 IP 香港 30 分钟短效代理适配器（priority=999，保留预签 URL 原样不破坏 Crc 签名）。"""

    kind = "miyaip"
    priority = 999

    def __init__(
        self,
        url: str,
        fallback_username: str = "",
        fallback_password: str = "",
        timeout: float = 15.0,
        min_fetch_interval_sec: float = MIYAIP_DEFAULT_MIN_FETCH_INTERVAL_SEC,
        session: Optional[requests.Session] = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        time_fn: Callable[[], float] = time.time,
    ):
        self.url = str(url or "").strip()
        if not self.url:
            raise HKProxyError("MiyaIP 缺少提取链接（请设置 MIYAIP_URL）")
        self.fallback_username = str(fallback_username or "").strip()
        self.fallback_password = str(fallback_password or "").strip()
        self.timeout = float(timeout)
        self.min_fetch_interval_sec = max(0.0, float(min_fetch_interval_sec))
        self._owns_session = session is None
        self.session = session or requests.Session()
        self._monotonic = monotonic_fn
        self._sleep = sleep_fn
        self._time = time_fn
        self._lock = threading.Lock()
        self._last_fetch_at: float = 0.0
        self._buffer: List[HKProxyEndpoint] = []

    def close(self) -> None:
        """关闭 MiyaIP HTTP 会话连接池。"""
        if self.session is not None and hasattr(self.session, "close"):
            try:
                self.session.close()
            except Exception:
                pass

    def __enter__(self) -> "MiyaIPProxyProvider":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    @classmethod
    def from_env(
        cls,
        url: Optional[str] = None,
        fallback_username: Optional[str] = None,
        fallback_password: Optional[str] = None,
    ) -> Optional["MiyaIPProxyProvider"]:
        resolved_url = str(url or os.environ.get("MIYAIP_URL") or "").strip()
        if not resolved_url:
            return None
        return cls(
            url=resolved_url,
            fallback_username=str(fallback_username or os.environ.get("MIYAIP_USERNAME") or "").strip(),
            fallback_password=str(fallback_password or os.environ.get("MIYAIP_PASSWORD") or "").strip(),
        )

    @staticmethod
    def _parse_url_meta(req_url: str) -> Tuple[str, int, str]:
        parsed = urllib.parse.urlsplit(req_url)
        q = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(parsed.query).items() if v}
        gentype = str(q.get("gentype") or "http").strip().lower()
        proto = "socks5" if gentype in ("socks5", "socks5h") else (gentype if gentype in ("http", "https") else "http")
        try:
            sess_min = int(str(q.get("sessiontime") or "30").strip())
        except ValueError:
            sess_min = 30
        region = _normalize_region_code(str(q.get("country") or q.get("server") or "HK"))
        return proto, max(60, sess_min * 60), region

    @classmethod
    def parse_batch(
        cls,
        text: str,
        req_url: str,
        fallback_username: str = "",
        fallback_password: str = "",
    ) -> List[HKProxyEndpoint]:
        stripped = str(text or "").strip()
        if not stripped:
            raise HKProxyError("miyaip: 空响应")
        if stripped.startswith("{") or stripped.startswith("["):
            raise HKProxyError(f"miyaip: 供应商返回异常 JSON: {stripped[:200]}")

        proto, ttl_sec, region = cls._parse_url_meta(req_url)
        out: List[HKProxyEndpoint] = []
        for raw_line in stripped.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split(":", 3)
            if len(parts) not in (2, 4):
                raise HKProxyError(f"miyaip: 非法代理格式: {line!r}")
            host = parts[0].strip()
            try:
                port = int(parts[1].strip())
            except ValueError as exc:
                raise HKProxyError(f"miyaip: 非法端口: {line!r}") from exc
            if not host or port < 1 or port > 65535:
                raise HKProxyError(f"miyaip: 非法 host/port: {line!r}")
            user = fallback_username
            pw = fallback_password
            if len(parts) == 4:
                user = parts[2].strip()
                pw = parts[3].strip()
                if not user or not pw:
                    raise HKProxyError(f"miyaip: 条目账密缺失: {line!r}")
            out.append(
                HKProxyEndpoint(
                    provider=cls.kind,
                    protocol=proto,
                    host=host,
                    port=port,
                    username=user,
                    password=pw,
                    region=region,
                    ttl_seconds=ttl_sec,
                )
            )
        if not out:
            raise HKProxyError("miyaip: 响应中没有有效代理条目")
        return out

    def _fetch_batch_locked(self) -> List[HKProxyEndpoint]:
        now = self._monotonic()
        if self._last_fetch_at > 0 and self.min_fetch_interval_sec > 0:
            wait = self.min_fetch_interval_sec - (now - self._last_fetch_at)
            if wait > 0:
                self._sleep(wait)
        self._last_fetch_at = self._monotonic()
        try:
            resp = self.session.get(self.url, timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise HKProxyError(f"miyaip: 请求提取链接失败: {exc}") from exc
        endpoints = self.parse_batch(
            resp.text,
            req_url=self.url,
            fallback_username=self.fallback_username,
            fallback_password=self.fallback_password,
        )
        acquired_now = self._time()
        for ep in endpoints:
            ep.acquired_at = acquired_now
        return endpoints

    def fetch_batch(self) -> List[HKProxyEndpoint]:
        with self._lock:
            return self._fetch_batch_locked()

    def _is_expired(self, ep: HKProxyEndpoint, now_wall: float) -> bool:
        return ep.ttl_seconds > 0 and (now_wall - ep.acquired_at) >= ep.ttl_seconds

    def acquire(self) -> HKProxyEndpoint:
        with self._lock:
            now_wall = self._time()
            while self._buffer:
                ep = self._buffer.pop(0)
                if not self._is_expired(ep, now_wall):
                    return ep
            batch = self._fetch_batch_locked()
            now_wall = self._time()
            valid = [ep for ep in batch if not self._is_expired(ep, now_wall)] or batch
            self._buffer = valid[1:]
            return valid[0]


class HKProxyPool:
    """香港短效代理池（默认按优先级 TrustSource(500) -> MiyaIP(999) 自动选择、故障冷却与回退）。"""

    def __init__(
        self,
        providers: Sequence[Any],
        failure_threshold: int = 2,
        cooldown_seconds: float = 60.0,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ):
        self.providers = sorted(list(providers), key=lambda p: getattr(p, "priority", 999))
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._monotonic = monotonic_fn
        self._lock = threading.Lock()
        self._consecutive_failures: Dict[str, int] = {}
        self._cooldown_until: Dict[str, float] = {}
        self._last_failure_reason: Dict[str, str] = {}
        self._endpoint_provider_map: Dict[str, str] = {}

    def close(self) -> None:
        """关闭所有内置代理源的连接池资源。"""
        for provider in self.providers:
            if hasattr(provider, "close"):
                try:
                    provider.close()
                except Exception:
                    pass

    def __enter__(self) -> "HKProxyPool":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _resolve_provider_kind(self, provider_name_or_endpoint: Any) -> Optional[str]:
        if provider_name_or_endpoint is None:
            return None
        if isinstance(provider_name_or_endpoint, HKProxyEndpoint):
            return str(provider_name_or_endpoint.provider)
        if hasattr(provider_name_or_endpoint, "kind"):
            return str(provider_name_or_endpoint.kind)
        raw = str(provider_name_or_endpoint).strip()
        if not raw:
            return None
        low = raw.lower()
        for p in self.providers:
            pk = str(getattr(p, "kind", ""))
            if pk and pk.lower() == low:
                return pk
        if raw in self._endpoint_provider_map:
            return self._endpoint_provider_map[raw]
        masked = mask_proxy_url(raw)
        if masked in self._endpoint_provider_map:
            return self._endpoint_provider_map[masked]
        # 按特征回退识别
        if "miyaip" in low:
            return "miyaip"
        if "-region-" in raw and "-session-" in raw:
            return "trustsource"
        try:
            sp = urllib.parse.urlsplit(raw if "://" in raw else f"socks5h://{raw}")
            if sp.hostname and sp.port:
                for p in self.providers:
                    if getattr(p, "host", None) == sp.hostname and getattr(p, "port", None) == sp.port:
                        return str(getattr(p, "kind", ""))
        except Exception:
            pass
        return None

    def report_failure(self, provider_name_or_endpoint: Any, reason: str = "") -> bool:
        """上报某个代理源/出口的运行时建连或风控故障；达到阈值后进入冷却期，返回是否进入冷却。"""
        with self._lock:
            kind = self._resolve_provider_kind(provider_name_or_endpoint)
            if not kind:
                return False
            count = self._consecutive_failures.get(kind, 0) + 1
            self._consecutive_failures[kind] = count
            self._last_failure_reason[kind] = str(reason or "")
            if count >= self.failure_threshold:
                self._cooldown_until[kind] = self._monotonic() + self.cooldown_seconds
                return True
            return False

    def report_success(self, provider_name_or_endpoint: Any) -> None:
        """上报某个代理源/出口成功，清零其连续失败计数并提前解除冷却。"""
        with self._lock:
            kind = self._resolve_provider_kind(provider_name_or_endpoint)
            if not kind:
                return
            self._consecutive_failures[kind] = 0
            self._cooldown_until.pop(kind, None)
            self._last_failure_reason.pop(kind, None)

    def is_in_cooldown(self, provider_kind: str) -> bool:
        with self._lock:
            return self._cooldown_until.get(str(provider_kind), 0.0) > self._monotonic()

    @classmethod
    def from_env(
        cls,
        preferred: str = "auto",
        trustsource_endpoint: Optional[str] = None,
        trustsource_username: Optional[str] = None,
        trustsource_password: Optional[str] = None,
        trustsource_region: Optional[str] = None,
        trustsource_session_minutes: Optional[int] = None,
        miyaip_url: Optional[str] = None,
        miyaip_username: Optional[str] = None,
        miyaip_password: Optional[str] = None,
    ) -> "HKProxyPool":
        pref = str(preferred or "auto").strip().lower()
        providers: List[Any] = []
        if pref in ("auto", "hk", "trustsource"):
            ts = TrustSourceProxyProvider.from_env(
                endpoint=trustsource_endpoint,
                username_prefix=trustsource_username,
                password=trustsource_password,
                region=trustsource_region,
                session_minutes=trustsource_session_minutes,
            )
            if ts is not None:
                providers.append(ts)
        if pref in ("auto", "hk", "miyaip"):
            miya = MiyaIPProxyProvider.from_env(
                url=miyaip_url,
                fallback_username=miyaip_username,
                fallback_password=miyaip_password,
            )
            if miya is not None:
                providers.append(miya)
        return cls(providers)

    def configured_kinds(self) -> List[str]:
        return [str(getattr(p, "kind", "unknown")) for p in self.providers]

    def acquire(self) -> HKProxyEndpoint:
        if not self.providers:
            raise HKProxyError(
                "未配置任何香港短效代理源：请设置 TrustSource "
                "(TRUSTSOURCE_USERNAME / TRUSTSOURCE_PASSWORD，可选 TRUSTSOURCE_ENDPOINT) "
                "或 MiyaIP (MIYAIP_URL)"
            )
        with self._lock:
            now = self._monotonic()
            active: List[Any] = []
            cooling: List[Tuple[float, int, Any]] = []
            for idx, provider in enumerate(self.providers):
                kind = str(getattr(provider, "kind", "unknown"))
                until = self._cooldown_until.get(kind, 0.0)
                if until > now:
                    cooling.append((until, idx, provider))
                else:
                    if until > 0.0:
                        # 冷却已自然到期：重置连续失败计数给一次恢复机会
                        self._cooldown_until.pop(kind, None)
                        self._consecutive_failures[kind] = 0
                    active.append(provider)
            cooling.sort(key=lambda item: (item[0], item[1]))
            ordered_candidates = active + [item[2] for item in cooling]

        errors: List[str] = []
        for provider in ordered_candidates:
            kind = str(getattr(provider, "kind", "unknown"))
            try:
                ep = provider.acquire()
                with self._lock:
                    if len(self._endpoint_provider_map) > 512:
                        self._endpoint_provider_map.clear()
                    self._endpoint_provider_map[ep.to_url()] = ep.provider
                    self._endpoint_provider_map[ep.masked_url()] = ep.provider
                return ep
            except Exception as exc:
                self.report_failure(provider, reason=str(exc))
                errors.append(f"{kind}: {exc}")
        raise HKProxyError("所有香港短效代理源均提取失败: " + "; ".join(errors))


def mask_proxy_url(proxy_url: Optional[str]) -> str:
    """掩码代理 URL（隐藏账密密码），用于日志与 JSON 报告输出。"""
    if not proxy_url:
        return ""
    try:
        sp = urllib.parse.urlsplit(proxy_url)
        if sp.password is not None:
            user = sp.username or ""
            netloc = f"{user}:***@{sp.hostname}" + (f":{sp.port}" if sp.port else "")
            return urllib.parse.urlunsplit((sp.scheme, netloc, sp.path, sp.query, sp.fragment))
    except Exception:
        pass
    return proxy_url
