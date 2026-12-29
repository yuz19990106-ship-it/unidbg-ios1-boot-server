#!/usr/bin/env python3
"""
豆包 16.0.0 手机短信验证码登录客户端（支持 +86 / +852 等国际区号）。

协议链路（对照 豆包 16.0.0 APK + IPA 逆向与实测）：
1. POST /passport/mobile/send_code/v1/   （或 /passport/mobile/send_voice_code/）
   - mobile = xor_0x05("+85270434108")
   - type   = xor_0x05("24")              # 24=短信登录, 8=绑定, 28=换绑旧号, 20=换绑新号
   - unbind_exist = xor_0x05("0")
   - mix_mode=1, auto_read=0, is6Digits=1, app_name=nova_ai
2. POST /passport/mobile/sms_login/
   - mobile = xor_0x05("+85270434108")
   - code   = xor_0x05("<6位验证码>")
   - mix_mode=1, auth_opposite=1, app_name=nova_ai
   - 若命中 1454（多账号/关联飞书企业号发现），可附带 sms_code_key（XOR）/ sec_uid /
     mobile_ticket / register_new_user 再次提交。
3. 登录成功后自动捕获 Set-Cookie（sessionid / sid_tt / uid_tt / sid_guard / d_ticket /
   multi_sids / n_mh / session_tlb_tag / store-region 等）与 X-Tt-Token 响应头，
   连同 uid / sec_user_id / user_is_login="1" 持久化到设备 JSON 文件。
"""

import argparse
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
from typing import Any, Callable, Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from doubao_chat_complete import CHAT_MODE_PRESETS, DouBaoChat  # noqa: E402
from doubao_device_manager import DouBaoDevice  # noqa: E402
from doubao_hk_providers import (  # noqa: E402
    HKProxyError,
    HKProxyPool,
    REDLINE_COUNTRY_HKG,
    REDLINE_DEFAULT_DOCKQUY,
    REDLINE_DEFAULT_IID,
    REDLINE_DEFAULT_MAX_PRICE,
    RedlineError,
    RedlineSMSClient,
    mask_proxy_url,
)

SEND_CODE_PATH = "/passport/mobile/send_code/v1/"
SEND_VOICE_CODE_PATH = "/passport/mobile/send_voice_code/"
SMS_LOGIN_PATH = "/passport/mobile/sms_login/"
ACCOUNT_INFO_PATH = "/passport/account/info/v2/"
SHARE_SAVE_PATH = "/im/message/share/save"

_NON_PHONE_CHARS_RE = re.compile(r"[\s\-()]+")
_SENSITIVE_HEADER_KEYS = frozenset(
    {"x-tt-token", "x-tt-token-sign", "x-tt-token-supplement", "set-cookie"}
)
# ByteDance Passport 确定性非重试错误码（如手机号格式非法、不支持该号段、参数错误等）
_NON_RETRYABLE_SEND_CODE_ERRORS = frozenset({1001, 1002, 1003, 1004, 1005, 1006, 1009, 1023})
_NON_RETRYABLE_SEND_CODE_KEYWORDS = (
    "手机号格式",
    "号码格式",
    "非法手机号",
    "手机号无效",
    "不支持该号段",
    "invalid mobile",
    "invalid phone",
)


def _should_log_raw_secrets() -> bool:
    return os.environ.get("DOUBAO_LOG_RAW_SECRETS", "").strip() == "1"


def mask_secret_value(value: Any) -> str:
    """对 token / sign 等敏感值做脱敏掩码（默认隐藏主体，保留极短前后缀便于排障）。"""
    s = str(value or "")
    if not s:
        return ""
    if len(s) <= 8:
        return "***"
    return f"{s[:3]}***{s[-3:]}"


def mask_set_cookie_header(raw_header: Any) -> str:
    """对 Set-Cookie 响应头做脱敏：保留 Cookie 名与属性（Path/Domain/Max-Age/HttpOnly），掩码 Cookie 值。"""
    s = str(raw_header or "").strip()
    if not s:
        return ""
    directives = re.split(r",\s*(?=[A-Za-z0-9_.-]+=)", s)
    masked_parts = []
    for item in directives:
        segs = item.split(";")
        first = segs[0].strip()
        if "=" in first:
            k, v = first.split("=", 1)
            k = k.strip()
            v = v.strip()
            masked_first = f"{k}=" if not v else f"{k}=***"
        else:
            masked_first = first
        rest = [seg.strip() for seg in segs[1:] if seg.strip()]
        masked_parts.append("; ".join([masked_first, *rest]))
    return ", ".join(masked_parts)


def sanitize_result_for_output(data: Any, *, raw_secrets: Optional[bool] = None) -> Any:
    """递归脱敏结果字典中的 x-tt-token / x-tt-token-sign / set-cookie（除非开启 DOUBAO_LOG_RAW_SECRETS=1）。"""
    allow_raw = _should_log_raw_secrets() if raw_secrets is None else bool(raw_secrets)
    if allow_raw:
        return data
    if isinstance(data, dict):
        out: Dict[str, Any] = {}
        for k, v in data.items():
            kl = str(k).lower()
            if kl == "set-cookie" and isinstance(v, str):
                out[k] = mask_set_cookie_header(v)
            elif kl in _SENSITIVE_HEADER_KEYS and isinstance(v, str):
                out[k] = mask_secret_value(v)
            else:
                out[k] = sanitize_result_for_output(v, raw_secrets=False)
        return out
    if isinstance(data, list):
        return [sanitize_result_for_output(item, raw_secrets=False) for item in data]
    return data


def _default_hk_device_filename() -> str:
    """生成带毫秒时间戳与随机后缀的默认设备文件名，避免同秒并发覆盖。"""
    now = time.time()
    ts = time.strftime("%Y%m%d%H%M%S", time.localtime(now))
    ms = int((now % 1.0) * 1000)
    rand = secrets.token_hex(3)
    return f"device_hk_reg_{ts}_{ms:03d}_{rand}.json"


def _is_non_retryable_send_code_error(send_res: Optional[Dict[str, Any]]) -> bool:
    """判断 send_code 失败是否属于确定性业务/参数错误（如非法手机号），无需换代理重试。"""
    if not isinstance(send_res, dict):
        return False
    body = send_res.get("body")
    if not isinstance(body, dict):
        return False
    data = body.get("data")
    if not isinstance(data, dict):
        return False
    err_code = data.get("error_code")
    try:
        if err_code is not None and int(err_code) in _NON_RETRYABLE_SEND_CODE_ERRORS:
            return True
    except (TypeError, ValueError):
        pass
    desc = f"{data.get('description') or ''} {body.get('message') or ''}".lower()
    return any(kw in desc for kw in _NON_RETRYABLE_SEND_CODE_KEYWORDS)


def normalize_mobile(mobile: str) -> str:
    """规范化手机号为 `+<区号><号码>`（去空格/横杠，缺省 `+` 自动补齐）。"""
    if not mobile or not mobile.strip():
        raise ValueError("手机号不能为空")
    cleaned = _NON_PHONE_CHARS_RE.sub("", mobile.strip())
    if not cleaned.startswith("+"):
        cleaned = f"+{cleaned}"
    digits = cleaned[1:]
    if not digits.isdigit() or len(digits) < 7:
        raise ValueError(f"非法手机号格式: {mobile!r}")
    return cleaned


def xor_hex(text: str, key: int = 0x05) -> str:
    """字节 Passport mix_mode=1 的 StringUtils.encryptWithXor（逐字节异或 0x05 转小写 hex）。"""
    return "".join(f"{b ^ key:02x}" for b in text.encode("utf-8"))


def xor_decode(hex_str: str, key: int = 0x05) -> str:
    """mix_mode=1 XOR 0x05 解码辅助函数。"""
    raw = bytes.fromhex(hex_str)
    return bytes(b ^ key for b in raw).decode("utf-8")


def build_passport_params(dev: DouBaoDevice) -> Dict[str, str]:
    """构建 Passport 接口专属 Query 扩展参数（对齐 HAR 16.0.0 AccountSDK，动态读取设备分辨率）。"""
    if hasattr(dev, "get_resolution"):
        resolution = dev.get_resolution()
    else:
        resolution = str(
            getattr(dev, "resolution", "")
            or (getattr(dev, "device_info", {}) or {}).get("resolution")
            or "1170*2532"
        )
    return {
        "app_version_in_dbact_sdk": "16.0.0.47",
        "doubao_account_sdk_version": "0.0.2",
        "identity_token_client_request": "1",
        "install_id": dev.install_id,
        "is_from_ttaccountsdk": "1",
        "multi_login": "1",
        "os_type": "5",
        "passport-sdk-version": "5.19.0",
        "passport_support_flow": "flow_ban,verify",
        "resolution": resolution,
        "ssmix": "a",
        "terminal_type": "4",
        "use_new_token_expire_rule": "1",
    }


def build_passport_headers(
    dev: DouBaoDevice, path: Optional[str] = None
) -> Dict[str, str]:
    """构建 Passport 接口专属 Header（含 x-ss-dp、x-tt-token 设置与 BTG v3 签名头）。"""
    btg_headers = (
        dev.build_bd_ticket_guard_headers(
            path=path,
            include_cert=True,
            use_local_ree_v3=True,
        )
        if path
        else dev.build_bd_ticket_guard_headers()
    )
    return {
        "x-tt-request-tag": "t=0;n=0;s=1",
        "x-ss-dp": "482431",
        "passport-sdk-sign": "x-tt-token",
        "passport-sdk-settings": "device_transfer_s_0,device_transfer_ab_0,x-tt-token",
        **btg_headers,
    }


class DouBaoSmsAuth:
    """豆包 16.0.0 短信验证码登录与登录态校验封装。"""

    def __init__(self, device: DouBaoDevice):
        self.device = device

    def send_code(
        self,
        mobile: str,
        code_type: str = "24",
        unbind_exist: str = "0",
        is6digits: str = "1",
        app_name: str = "nova_ai",
        voice: bool = False,
        persist_file: Optional[str] = None,
    ) -> Dict[str, Any]:
        """发送短信（或语音）登录验证码，支持 +86 / +852 等国际区号。"""
        normalized = normalize_mobile(mobile)
        form = {
            "mobile": xor_hex(normalized),
            "type": xor_hex(str(code_type)),
            "unbind_exist": xor_hex(str(unbind_exist)),
            "mix_mode": "1",
            "auto_read": "0",
            "is6Digits": str(is6digits),
            "app_name": app_name,
        }
        url = SEND_VOICE_CODE_PATH if voice else SEND_CODE_PATH
        resp = self.device.call_api(
            method="POST",
            url=url,
            params=build_passport_params(self.device),
            body=urllib.parse.urlencode(form),
            log_service=True,
            content_type="application/x-www-form-urlencoded",
            extra_headers=build_passport_headers(self.device, path=url),
        )
        if persist_file:
            self.device.sync_cookies_from_response(resp, persist_file=persist_file)
        return self._format_response(resp, normalized)

    def sms_login(
        self,
        mobile: str,
        code: str,
        app_name: str = "nova_ai",
        auth_opposite: str = "1",
        register_new_user: bool = False,
        sms_code_key: str = "",
        sec_uid: str = "",
        mobile_ticket: str = "",
        persist_file: Optional[str] = None,
    ) -> Dict[str, Any]:
        """提交短信验证码登录，并自动回填完整登录态 Cookie / x-tt-token / uid。"""
        normalized = normalize_mobile(mobile)
        clean_code = str(code or "").strip()
        if not clean_code:
            raise ValueError("短信验证码不能为空")

        form: Dict[str, str] = {
            "mobile": xor_hex(normalized),
            "code": xor_hex(clean_code),
            "mix_mode": "1",
            "auth_opposite": str(auth_opposite),
            "app_name": app_name,
        }
        if register_new_user:
            form["register_new_user"] = "true"
        if sms_code_key:
            form["sms_code_key"] = xor_hex(sms_code_key)
        if sec_uid:
            form["sec_uid"] = sec_uid
        if mobile_ticket:
            form["mobile_ticket"] = mobile_ticket

        resp = self.device.call_api(
            method="POST",
            url=SMS_LOGIN_PATH,
            params=build_passport_params(self.device),
            body=urllib.parse.urlencode(form),
            log_service=True,
            content_type="application/x-www-form-urlencoded",
            extra_headers=build_passport_headers(self.device, path=SMS_LOGIN_PATH),
        )
        formatted = self._format_response(resp, normalized)
        if formatted["ok"]:
            formatted["login_state"] = self.device.apply_login_state(
                resp,
                resp_json=formatted.get("body"),
                mobile=normalized,
                persist_file=persist_file,
            )
        elif persist_file:
            self.device.sync_cookies_from_response(resp, persist_file=persist_file)
        return formatted

    def account_info(self) -> Dict[str, Any]:
        """调用 GET /passport/account/info/v2/ 校验当前登录态是否有效。"""
        resp = self.device.call_api(
            method="GET",
            url=ACCOUNT_INFO_PATH,
            params=build_passport_params(self.device),
            log_service=True,
            extra_headers=build_passport_headers(self.device, path=ACCOUNT_INFO_PATH),
        )
        return self._format_response(resp, self.device.mobile)

    @staticmethod
    def _format_response(resp, mobile: str) -> Dict[str, Any]:
        try:
            body_json = resp.json()
        except Exception:
            body_json = None
        headers_summary = {}
        raw_headers = getattr(resp, "headers", None) or {}
        raw_secrets = _should_log_raw_secrets()
        for hk in (
            "x-tt-logid",
            "x-tt-verify-passport-decision",
            "x-tt-token",
            "x-tt-token-sign",
            "x-tt-token-supplement",
            "set-cookie",
        ):
            val = DouBaoDevice._find_header_ignore_case(raw_headers, hk)
            if val:
                if raw_secrets:
                    headers_summary[hk] = val
                elif hk == "set-cookie":
                    headers_summary[hk] = mask_set_cookie_header(val)
                elif hk in _SENSITIVE_HEADER_KEYS:
                    headers_summary[hk] = mask_secret_value(val)
                else:
                    headers_summary[hk] = val
        ok = (
            resp.status_code == 200
            and isinstance(body_json, dict)
            and body_json.get("message") == "success"
        )
        return {
            "ok": ok,
            "http_status": resp.status_code,
            "mobile": mobile,
            "headers": headers_summary,
            "body": body_json if body_json is not None else resp.text[:1000],
        }


def run_authenticated_chat(
    dev: DouBaoDevice,
    message: str,
    do_share: bool = True,
    mode: str = "fast",
    need_deep_think: Optional[int] = None,
    reasoning_effort: Optional[int] = None,
    model_item_key: Optional[str] = None,
    skip_dtrait_sinr: bool = False,
    close_after: bool = True,
) -> Dict[str, Any]:
    """用已登录设备执行一次完整对话（支持快速/深度思考/专家模式，并可选生成分享链接）。"""
    chat = DouBaoChat(dev)
    sse = chat.chat(
        message,
        close_after=close_after,
        mode=mode,
        need_deep_think=need_deep_think,
        reasoning_effort=reasoning_effort,
        model_item_key=model_item_key,
        skip_dtrait_sinr=skip_dtrait_sinr,
    )
    conv_id = sse.conversation_id or chat.conversation_id
    out: Dict[str, Any] = {
        "mode": mode,
        "finished": sse.finished,
        "error": sse.error,
        "conversation_id": conv_id,
        "reply_message_id": sse.reply_message_id,
        "model_id": sse.model_id,
        "is_pro": sse.is_pro,
        "mode_downgrade_scene": sse.mode_downgrade_scene,
        "mode_downgrade_reason": sse.mode_downgrade_reason,
        "event_counts": sse.event_counts,
        "thinking": sse.thinking,
        "text": sse.text,
    }
    if do_share and conv_id:
        msg_ids = [sse.reply_message_id] if sse.reply_message_id else []
        r_share = dev.call_api(
            method="POST",
            url=SHARE_SAVE_PATH,
            body={
                "message_id_list": msg_ids,
                "enable_generate_title": True,
                "is_allow_seo": False,
                "share_total_conversation": True,
                "conv_id": conv_id,
            },
        )
        try:
            share_json = r_share.json()
        except Exception:
            share_json = r_share.text[:500]
        out["share"] = {
            "http_status": r_share.status_code,
            "body": share_json,
        }
    return out


def run_redline_auto_login(
    dev: DouBaoDevice,
    redline: RedlineSMSClient,
    hk_proxy_pool: Optional[HKProxyPool] = None,
    iid: str = REDLINE_DEFAULT_IID,
    country: str = REDLINE_COUNTRY_HKG,
    dockquy: str = REDLINE_DEFAULT_DOCKQUY,
    max_price: float = REDLINE_DEFAULT_MAX_PRICE,
    code_type: str = "24",
    is6digits: str = "1",
    app_name: str = "nova_ai",
    voice: bool = False,
    register_new_user: bool = False,
    max_proxy_retries: int = 5,
    code_timeout_sec: float = 180.0,
    poll_interval_sec: float = 5.0,
    persist_file: Optional[str] = None,
    with_chat: bool = False,
    chat_message: str = "你好，请用一句话介绍一下你自己",
    chat_mode: str = "fast",
    do_share: bool = True,
    blacklist_on_fail: bool = False,
    retry_backoff_sec: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """全自动香港短效代理 + Redline 取号/轮询取码 + 豆包短信登录（失败自动故障上报、短退避换代理重试与退号）。"""
    auth = DouBaoSmsAuth(dev)
    lease = redline.get_phone(
        iid=iid,
        country=country,
        dockquy=dockquy,
        max_price=max_price,
    )
    out: Dict[str, Any] = {
        "ok": False,
        "mobile": lease.phone,
        "redline_lease": lease.to_dict(),
        "send_code_attempts": [],
        "proxy_used": mask_proxy_url(dev.proxy),
    }

    code_received = False
    logged_in = False
    max_rounds = max(1, int(max_proxy_retries))

    try:
        # 1. 发送验证码（区分确定性错误与可重试网络/代理/风控失败，上报故障并短退避换代理）
        send_res: Optional[Dict[str, Any]] = None
        current_ep: Any = None
        for attempt in range(1, max_rounds + 1):
            if hk_proxy_pool is not None and (attempt > 1 or not dev.proxy):
                current_ep = hk_proxy_pool.acquire()
                dev.set_proxy(current_ep.to_url())
                out["proxy_used"] = current_ep.masked_url()
            try:
                send_res = auth.send_code(
                    mobile=lease.phone,
                    code_type=code_type,
                    is6digits=is6digits,
                    app_name=app_name,
                    voice=voice,
                    persist_file=persist_file,
                )
            except ValueError as exc:
                # 确定性参数错误（例如非法手机号），不归咎代理也不盲目重试
                out["send_code_attempts"].append(
                    {
                        "attempt": attempt,
                        "ok": False,
                        "retryable": False,
                        "proxy": mask_proxy_url(dev.proxy),
                        "error": str(exc),
                    }
                )
                send_res = None
                break
            except Exception as exc:
                out["send_code_attempts"].append(
                    {
                        "attempt": attempt,
                        "ok": False,
                        "retryable": True,
                        "proxy": mask_proxy_url(dev.proxy),
                        "error": str(exc),
                    }
                )
                send_res = None
                if hk_proxy_pool is not None and hasattr(hk_proxy_pool, "report_failure"):
                    hk_proxy_pool.report_failure(current_ep or dev.proxy, reason=str(exc))
                if hk_proxy_pool is None:
                    break
                if attempt < max_rounds and retry_backoff_sec > 0:
                    sleep_fn(min(retry_backoff_sec * attempt, 5.0))
                continue

            non_retryable = (not send_res.get("ok")) and _is_non_retryable_send_code_error(send_res)
            out["send_code_attempts"].append(
                {
                    "attempt": attempt,
                    "ok": bool(send_res.get("ok")),
                    "retryable": not non_retryable,
                    "http_status": send_res.get("http_status"),
                    "proxy": mask_proxy_url(dev.proxy),
                    "body": send_res.get("body"),
                }
            )
            if send_res.get("ok"):
                if hk_proxy_pool is not None and hasattr(hk_proxy_pool, "report_success"):
                    hk_proxy_pool.report_success(current_ep or dev.proxy)
                break
            if non_retryable:
                break
            if hk_proxy_pool is not None and hasattr(hk_proxy_pool, "report_failure"):
                body_obj = send_res.get("body") if isinstance(send_res.get("body"), dict) else {}
                data_obj = body_obj.get("data") if isinstance(body_obj.get("data"), dict) else {}
                reason = (
                    f"send_code_failed(http={send_res.get('http_status')},"
                    f"code={data_obj.get('error_code')},desc={data_obj.get('description') or ''})"
                )
                hk_proxy_pool.report_failure(current_ep or dev.proxy, reason=reason)
            if hk_proxy_pool is None:
                break
            if attempt < max_rounds and retry_backoff_sec > 0:
                sleep_fn(min(retry_backoff_sec * attempt, 5.0))

        out["send_code"] = send_res
        if not send_res or not send_res.get("ok"):
            out["stage"] = "send_code_failed"
            return out

        # 2. 轮询 Redline 获取短信验证码（5s -> 15s -> 30s 退避）
        code_res = redline.poll_phone_code(
            lease.pkey,
            timeout_sec=code_timeout_sec,
            base_interval=poll_interval_sec,
        )
        code_received = True
        out["sms_code"] = code_res.to_dict()

        # 3. 提交短信验证码登录
        send_body = send_res.get("body") if isinstance(send_res.get("body"), dict) else {}
        send_data = send_body.get("data") if isinstance(send_body.get("data"), dict) else {}
        mobile_ticket = str(send_data.get("mobile_ticket") or "")

        login_res = auth.sms_login(
            mobile=lease.phone,
            code=code_res.code,
            app_name=app_name,
            register_new_user=register_new_user,
            mobile_ticket=mobile_ticket,
            persist_file=persist_file,
        )
        # 若命中 1454（多账号/企业号关联发现）且允许自动注册新号，则自动补发第二阶段请求
        login_body = login_res.get("body") if isinstance(login_res.get("body"), dict) else {}
        login_data = login_body.get("data") if isinstance(login_body.get("data"), dict) else {}
        if (
            not login_res.get("ok")
            and register_new_user
            and login_data.get("error_code") == 1454
            and login_data.get("sms_code_key")
        ):
            login_res = auth.sms_login(
                mobile=lease.phone,
                code=code_res.code,
                app_name=app_name,
                register_new_user=True,
                sms_code_key=str(login_data.get("sms_code_key") or ""),
                mobile_ticket=str(login_data.get("mobile_ticket") or mobile_ticket),
                persist_file=persist_file,
            )

        out["sms_login"] = login_res
        if not login_res.get("ok"):
            out["stage"] = "sms_login_failed"
            return out

        logged_in = True
        # 持久化兼容 Cloud 的 Redline 激活凭证（不含任何令牌或代理密码）
        dev.device_info["redline_activation"] = json.loads(lease.activation_payload_json())
        if persist_file:
            dev.save_device_file(persist_file)

        out["account_info"] = auth.account_info()
        if with_chat:
            out["chat"] = run_authenticated_chat(
                dev,
                message=chat_message,
                do_share=do_share,
                mode=chat_mode,
            )
        out["ok"] = True
        out["stage"] = "done"
        return out
    except (RedlineError, HKProxyError) as exc:
        out["error"] = str(exc)
        out["error_code"] = getattr(exc, "code", "provider_error")
        out["stage"] = "provider_error"
        return out
    finally:
        if not logged_in:
            try:
                if code_received and blacklist_on_fail:
                    out["blacklist_result"] = redline.blacklist_phone(lease.pkey, reason="login_failed")
                else:
                    out["release_result"] = redline.release_phone(lease.pkey)
            except Exception as rel_exc:
                out["release_error"] = str(rel_exc)


def run_register_and_hk_login(
    sign_service: str,
    redline: RedlineSMSClient,
    output_device: str,
    hk_proxy_pool: Optional[HKProxyPool] = None,
    proxy: Optional[str] = None,
    iid: str = REDLINE_DEFAULT_IID,
    country: str = REDLINE_COUNTRY_HKG,
    dockquy: str = REDLINE_DEFAULT_DOCKQUY,
    max_price: float = REDLINE_DEFAULT_MAX_PRICE,
    code_type: str = "24",
    is6digits: str = "1",
    app_name: str = "nova_ai",
    register_new_user: bool = False,
    max_proxy_retries: int = 5,
    code_timeout_sec: float = 180.0,
    poll_interval_sec: float = 5.0,
    with_chat: bool = False,
    chat_message: str = "你好，请用一句话介绍一下你自己",
    chat_mode: str = "fast",
    do_share: bool = True,
    blacklist_on_fail: bool = False,
    mssdk_live_relay: bool = False,
    mssdk_fresh_seed: bool = False,
    flow_cls: Any = None,
) -> Dict[str, Any]:
    """一条龙：纯本地冷注册新设备 → 香港短效代理 + Redline 自动短信登录 → 落盘可用登录态设备（可选对话+分享）。"""
    if flow_cls is None:
        from doubao_full_flow import DouBaoFullFlow
        flow_cls = DouBaoFullFlow

    initial_proxy = proxy
    if not initial_proxy and hk_proxy_pool is not None and hk_proxy_pool.configured_kinds():
        ep0 = hk_proxy_pool.acquire()
        initial_proxy = ep0.to_url()

    flow = flow_cls(
        sign_service=sign_service,
        device_file=None,
        proxy=initial_proxy,
    )
    if hk_proxy_pool is not None:
        flow.device._hk_proxy_pool = hk_proxy_pool

    reg_res = flow.run_cold_register_for_login(
        persist_file=output_device,
        mssdk_live_relay=mssdk_live_relay,
        mssdk_fresh_seed=mssdk_fresh_seed,
    )
    out: Dict[str, Any] = {
        "ok": False,
        "device_file": output_device,
        "cold_register": reg_res,
    }
    if not reg_res.get("ok"):
        out["stage"] = "cold_register_failed"
        return out

    login_res = run_redline_auto_login(
        dev=flow.device,
        redline=redline,
        hk_proxy_pool=hk_proxy_pool,
        iid=iid,
        country=country,
        dockquy=dockquy,
        max_price=max_price,
        code_type=code_type,
        is6digits=is6digits,
        app_name=app_name,
        register_new_user=register_new_user,
        max_proxy_retries=max_proxy_retries,
        code_timeout_sec=code_timeout_sec,
        poll_interval_sec=poll_interval_sec,
        persist_file=output_device,
        with_chat=with_chat,
        chat_message=chat_message,
        chat_mode=chat_mode,
        do_share=do_share,
        blacklist_on_fail=blacklist_on_fail,
    )
    out["auto_login"] = login_res
    out["ok"] = bool(login_res.get("ok"))
    out["stage"] = login_res.get("stage", "done" if out["ok"] else "auto_login_failed")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(
        description="豆包 16.0.0 短信验证码登录与登录态对话验证工具（支持 +86 / +852、Redline 接码与香港短效代理）"
    )
    ap.add_argument(
        "action",
        choices=[
            "send_code",
            "send_voice_code",
            "sms_login",
            "account_info",
            "chat",
            "redline_check",
            "auto_login",
            "register_and_login",
        ],
        help="执行动作",
    )
    ap.add_argument("--mobile", default="", help="手机号（含区号，如 +85270434108 或 +8613800138000）")
    ap.add_argument("--code", default="", help="短信验证码（action=sms_login 必填）")
    ap.add_argument("--device-file", default="", help="设备 JSON 文件路径（除 redline_check 外必填）")
    ap.add_argument(
        "--output-device",
        default="",
        help="登录成功后另存设备 JSON 路径（留空则原地更新 --device-file）",
    )
    ap.add_argument("--sign-service", default="http://127.0.0.1:9999", help="unidbg 签名服务地址")
    ap.add_argument(
        "--proxy",
        default=None,
        help="代理地址（支持 hk / hk:trustsource / hk:miyaip / auto / socks5h://ip:port）",
    )
    # Redline 接码配置
    ap.add_argument("--redline-token", default="", help="Redline API 令牌（默认读环境变量 REDLINE_API_TOKEN）")
    ap.add_argument("--redline-iid", default=os.environ.get("REDLINE_IID", REDLINE_DEFAULT_IID), help="Redline 项目 ID（豆包默认 2545）")
    ap.add_argument("--redline-country", default=os.environ.get("REDLINE_COUNTRY", REDLINE_COUNTRY_HKG), help="Redline 国家代码（默认 hkg）")
    ap.add_argument("--redline-dockquy", default=os.environ.get("REDLINE_DOCKQUY", REDLINE_DEFAULT_DOCKQUY), help="Redline 对接码（默认 hkg-2545-jnd8i8wywyfl1its）")
    ap.add_argument("--redline-max-price", type=float, default=float(os.environ.get("REDLINE_MAX_PRICE", str(REDLINE_DEFAULT_MAX_PRICE))), help="Redline 最高单价（默认 1.0）")
    ap.add_argument("--code-timeout", type=float, default=180.0, help="auto_login 等待短信验证码超时秒数（默认 180）")
    ap.add_argument("--poll-interval", type=float, default=5.0, help="auto_login 初始轮询间隔秒数（默认 5）")
    ap.add_argument("--max-proxy-retries", type=int, default=5, help="auto_login 发码异常/网络失败时最多换香港代理重试轮数（默认 5）")
    ap.add_argument("--blacklist-on-fail", action="store_true", help="auto_login 已收码但登录失败时调用 Redline addBlack")
    # 香港短效代理配置（可选覆写环境变量）
    ap.add_argument("--hk-proxy-provider", choices=["auto", "trustsource", "miyaip"], default="auto", help="香港短效代理源优先级（默认 auto: TrustSource -> MiyaIP）")
    ap.add_argument("--trustsource-endpoint", default="", help="TrustSource 网关地址（默认 TRUSTSOURCE_ENDPOINT 或 socks5h://45.207.201.110:21090）")
    ap.add_argument("--trustsource-username", default="", help="TrustSource 用户名 prefix（默认读 TRUSTSOURCE_USERNAME）")
    ap.add_argument("--trustsource-password", default="", help="TrustSource 密码（默认读 TRUSTSOURCE_PASSWORD）")
    ap.add_argument("--miyaip-url", default="", help="米亚 IP 预签提取链接（默认读 MIYAIP_URL）")
    # 登录与对话参数
    ap.add_argument("--code-type", default="24", help="验证码业务类型（默认 24=短信登录）")
    ap.add_argument("--is6digits", default="1", help="是否 6 位验证码（默认 1）")
    ap.add_argument("--app-name", default="nova_ai", help="app_name（默认 nova_ai）")
    ap.add_argument("--register-new-user", action="store_true", help="1454 场景强制注册新号")
    ap.add_argument("--sms-code-key", default="", help="1454 场景透传 sms_code_key（明文，自动 XOR）")
    ap.add_argument("--sec-uid", default="", help="1454 场景选定账号 sec_uid")
    ap.add_argument("--mobile-ticket", default="", help="1454 场景透传 mobile_ticket")
    ap.add_argument("--with-chat", action="store_true", help="auto_login/register_and_login 登录成功后顺带执行一次对话+分享验证")
    ap.add_argument("--mssdk-live-relay", action="store_true", help="register_and_login 冷注册阶段启用 mssdk 真实中继")
    ap.add_argument("--mssdk-fresh-seed", action="store_true", help="register_and_login 冷注册阶段启用 mssdk fresh-seed")
    ap.add_argument("--message", default="你好，请用一句话介绍一下你自己", help="action=chat/auto_login 发送的消息")
    ap.add_argument("--mode", choices=sorted(CHAT_MODE_PRESETS.keys()), default="fast", help="action=chat 对话模式：fast / deep / expert")
    ap.add_argument("--need-deep-think", type=int, default=None, help="action=chat 可选覆盖 need_deep_think")
    ap.add_argument("--reasoning-effort", type=int, default=None, help="action=chat 可选覆盖 reasoning_effort (3/4/5)")
    ap.add_argument("--model-item-key", default=None, help="action=chat 可选覆盖 model_item_key (0=快速, 3=专家)")
    ap.add_argument("--skip-sinr", action="store_true", help="action=chat 跳过 dtrait/sinr 上报")
    ap.add_argument("--no-close", action="store_true", help="action=chat 跳过离场/已读/刷新会话收尾步骤")
    ap.add_argument("--no-share", action="store_true", help="action=chat/auto_login 时跳过分享链接生成")
    ap.add_argument("--save-result", default="", help="可选：把完整响应 JSON 落盘到指定路径")
    args = ap.parse_args()

    # 若 --proxy 显式指定了 hk:trustsource / hk:miyaip，则同步覆盖 --hk-proxy-provider
    effective_hk_pref = args.hk_proxy_provider
    if args.proxy:
        _p_low = str(args.proxy).strip().lower()
        if _p_low in ("hk:trustsource", "trustsource"):
            effective_hk_pref = "trustsource"
        elif _p_low in ("hk:miyaip", "miyaip"):
            effective_hk_pref = "miyaip"

    hk_pool = HKProxyPool.from_env(
        preferred=effective_hk_pref,
        trustsource_endpoint=args.trustsource_endpoint or None,
        trustsource_username=args.trustsource_username or None,
        trustsource_password=args.trustsource_password or None,
        miyaip_url=args.miyaip_url or None,
    )

    if args.action == "redline_check":
        result: Dict[str, Any] = {
            "ok": False,
            "hk_proxy_providers": hk_pool.configured_kinds(),
        }
        try:
            with RedlineSMSClient.from_env(token=args.redline_token or None) as redline:
                info = redline.my_info()
                dockings = redline.list_dockings(iid=args.redline_iid, country=args.redline_country)
            result["redline"] = {
                "my_info": info.to_dict(),
                "iid": args.redline_iid,
                "country": args.redline_country,
                "default_dockquy": args.redline_dockquy,
                "dockings": [d.to_dict() for d in dockings],
            }
            result["ok"] = True
        except RedlineError as exc:
            result["error_code"] = exc.code
            result["error"] = exc.message
    elif args.action == "register_and_login":
        root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        out_device = args.output_device or args.device_file or os.path.join(
            root_dir, "data", "devices", _default_hk_device_filename()
        )
        initial_proxy = args.proxy
        is_hk_alias = bool(initial_proxy) and str(initial_proxy).strip().lower() in (
            "hk",
            "hk:auto",
            "hk:trustsource",
            "hk:miyaip",
            "trustsource",
            "miyaip",
        )
        active_hk_pool: Optional[HKProxyPool] = None
        if (not initial_proxy or is_hk_alias) and hk_pool.configured_kinds():
            active_hk_pool = hk_pool
            initial_proxy = None
        with RedlineSMSClient.from_env(token=args.redline_token or None) as redline:
            result = run_register_and_hk_login(
                sign_service=args.sign_service,
                redline=redline,
                output_device=out_device,
                hk_proxy_pool=active_hk_pool,
                proxy=initial_proxy,
                iid=args.redline_iid,
                country=args.redline_country,
                dockquy=args.redline_dockquy,
                max_price=args.redline_max_price,
                code_type=args.code_type,
                is6digits=args.is6digits,
                app_name=args.app_name,
                register_new_user=args.register_new_user,
                max_proxy_retries=args.max_proxy_retries,
                code_timeout_sec=args.code_timeout,
                poll_interval_sec=args.poll_interval,
                with_chat=args.with_chat,
                chat_message=args.message,
                chat_mode=args.mode,
                do_share=not args.no_share,
                blacklist_on_fail=args.blacklist_on_fail,
                mssdk_live_relay=args.mssdk_live_relay,
                mssdk_fresh_seed=args.mssdk_fresh_seed,
            )
    else:
        if not args.device_file:
            ap.error(f"action={args.action} 必须提供 --device-file")

        # 若使用香港代理别名（或 auto_login 未显式指定外部代理），复用上面含 CLI 覆写的 hk_pool
        initial_proxy = args.proxy
        is_hk_alias = bool(initial_proxy) and str(initial_proxy).strip().lower() in (
            "hk",
            "hk:auto",
            "hk:trustsource",
            "hk:miyaip",
            "trustsource",
            "miyaip",
        )
        active_hk_pool: Optional[HKProxyPool] = None
        if args.action == "auto_login" and (not initial_proxy or is_hk_alias):
            if hk_pool.configured_kinds():
                active_hk_pool = hk_pool
                initial_proxy = None  # 由 run_redline_auto_login 按轮次从池取新会话并支持多轮换 IP
        elif is_hk_alias and hk_pool.configured_kinds():
            active_hk_pool = hk_pool
            initial_proxy = None

        with DouBaoDevice(
            device_file=args.device_file,
            sign_service=args.sign_service,
            proxy=initial_proxy,
        ) as dev:
            if active_hk_pool is not None and args.action != "auto_login":
                dev._hk_proxy_pool = active_hk_pool
                ep = active_hk_pool.acquire()
                dev._current_hk_endpoint = ep
                dev.set_proxy(ep.to_url())
            auth = DouBaoSmsAuth(dev)
            persist_path = args.output_device or args.device_file

            if args.action in ("send_code", "send_voice_code"):
                result = auth.send_code(
                    mobile=args.mobile,
                    code_type=args.code_type,
                    is6digits=args.is6digits,
                    app_name=args.app_name,
                    voice=(args.action == "send_voice_code"),
                    persist_file=persist_path,
                )
            elif args.action == "sms_login":
                result = auth.sms_login(
                    mobile=args.mobile,
                    code=args.code,
                    app_name=args.app_name,
                    register_new_user=args.register_new_user,
                    sms_code_key=args.sms_code_key,
                    sec_uid=args.sec_uid,
                    mobile_ticket=args.mobile_ticket,
                    persist_file=persist_path,
                )
            elif args.action == "account_info":
                result = auth.account_info()
            elif args.action == "auto_login":
                with RedlineSMSClient.from_env(token=args.redline_token or None) as redline:
                    result = run_redline_auto_login(
                        dev=dev,
                        redline=redline,
                        hk_proxy_pool=active_hk_pool,
                        iid=args.redline_iid,
                        country=args.redline_country,
                        dockquy=args.redline_dockquy,
                        max_price=args.redline_max_price,
                        code_type=args.code_type,
                        is6digits=args.is6digits,
                        app_name=args.app_name,
                        register_new_user=args.register_new_user,
                        max_proxy_retries=args.max_proxy_retries,
                        code_timeout_sec=args.code_timeout,
                        poll_interval_sec=args.poll_interval,
                        persist_file=persist_path,
                        with_chat=args.with_chat,
                        chat_message=args.message,
                        chat_mode=args.mode,
                        do_share=not args.no_share,
                        blacklist_on_fail=args.blacklist_on_fail,
                    )
            else:
                result = run_authenticated_chat(
                    dev,
                    message=args.message,
                    do_share=not args.no_share,
                    mode=args.mode,
                    need_deep_think=args.need_deep_think,
                    reasoning_effort=args.reasoning_effort,
                    model_item_key=args.model_item_key,
                    skip_dtrait_sinr=args.skip_sinr,
                    close_after=not args.no_close,
                )

    safe_result = sanitize_result_for_output(result)
    if args.save_result:
        out_dir = os.path.dirname(os.path.abspath(args.save_result))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.save_result, "w", encoding="utf-8") as f:
            json.dump(safe_result, f, ensure_ascii=False, indent=2)

    print(json.dumps(safe_result, ensure_ascii=False, indent=2))
    hk_pool.close()
    if args.action == "chat":
        return 0 if (result.get("finished") and not result.get("error")) else 1
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
