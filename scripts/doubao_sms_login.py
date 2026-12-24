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
import sys
import urllib.parse
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from doubao_chat_complete import CHAT_MODE_PRESETS, DouBaoChat  # noqa: E402
from doubao_device_manager import DouBaoDevice  # noqa: E402

SEND_CODE_PATH = "/passport/mobile/send_code/v1/"
SEND_VOICE_CODE_PATH = "/passport/mobile/send_voice_code/"
SMS_LOGIN_PATH = "/passport/mobile/sms_login/"
ACCOUNT_INFO_PATH = "/passport/account/info/v2/"
SHARE_SAVE_PATH = "/im/message/share/save"

_NON_PHONE_CHARS_RE = re.compile(r"[\s\-()]+")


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
    """构建 Passport 接口专属 Query 扩展参数（对齐 HAR 16.0.0 AccountSDK）。"""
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
        "resolution": "1170*2532",
        "ssmix": "a",
        "terminal_type": "4",
        "use_new_token_expire_rule": "1",
    }


def build_passport_headers(dev: DouBaoDevice) -> Dict[str, str]:
    """构建 Passport 接口专属 Header（含 x-tt-token 设置与可用 TicketGuard 头）。"""
    return {
        "x-tt-request-tag": "t=0;n=0;s=1",
        "passport-sdk-sign": "x-tt-token",
        "passport-sdk-settings": "device_transfer_s_0,device_transfer_ab_0,x-tt-token",
        **dev.build_bd_ticket_guard_headers(),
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
            extra_headers=build_passport_headers(self.device),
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
            extra_headers=build_passport_headers(self.device),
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
            extra_headers=build_passport_headers(self.device),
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


def main() -> int:
    ap = argparse.ArgumentParser(
        description="豆包 16.0.0 短信验证码登录与登录态对话验证工具（支持 +86 / +852 等国际区号）"
    )
    ap.add_argument(
        "action",
        choices=["send_code", "send_voice_code", "sms_login", "account_info", "chat"],
        help="执行动作",
    )
    ap.add_argument("--mobile", default="", help="手机号（含区号，如 +85270434108 或 +8613800138000）")
    ap.add_argument("--code", default="", help="短信验证码（action=sms_login 必填）")
    ap.add_argument("--device-file", required=True, help="设备 JSON 文件路径")
    ap.add_argument(
        "--output-device",
        default="",
        help="登录成功后另存设备 JSON 路径（留空则原地更新 --device-file）",
    )
    ap.add_argument("--sign-service", default="http://127.0.0.1:9999", help="unidbg 签名服务地址")
    ap.add_argument("--proxy", default=None, help="代理地址（如 auto / socks5h://ip:port）")
    ap.add_argument("--code-type", default="24", help="验证码业务类型（默认 24=短信登录）")
    ap.add_argument("--is6digits", default="1", help="是否 6 位验证码（默认 1）")
    ap.add_argument("--app-name", default="nova_ai", help="app_name（默认 nova_ai）")
    ap.add_argument("--register-new-user", action="store_true", help="1454 场景强制注册新号")
    ap.add_argument("--sms-code-key", default="", help="1454 场景透传 sms_code_key（明文，自动 XOR）")
    ap.add_argument("--sec-uid", default="", help="1454 场景选定账号 sec_uid")
    ap.add_argument("--mobile-ticket", default="", help="1454 场景透传 mobile_ticket")
    ap.add_argument("--message", default="你好，请用一句话介绍一下你自己", help="action=chat 发送的消息")
    ap.add_argument("--mode", choices=sorted(CHAT_MODE_PRESETS.keys()), default="fast", help="action=chat 对话模式：fast / deep / expert")
    ap.add_argument("--need-deep-think", type=int, default=None, help="action=chat 可选覆盖 need_deep_think")
    ap.add_argument("--reasoning-effort", type=int, default=None, help="action=chat 可选覆盖 reasoning_effort (3/4/5)")
    ap.add_argument("--model-item-key", default=None, help="action=chat 可选覆盖 model_item_key (0=快速, 3=专家)")
    ap.add_argument("--skip-sinr", action="store_true", help="action=chat 跳过 dtrait/sinr 上报")
    ap.add_argument("--no-close", action="store_true", help="action=chat 跳过离场/已读/刷新会话收尾步骤")
    ap.add_argument("--no-share", action="store_true", help="action=chat 时跳过分享链接生成")
    ap.add_argument("--save-result", default="", help="可选：把完整响应 JSON 落盘到指定路径")
    args = ap.parse_args()

    dev = DouBaoDevice(
        device_file=args.device_file,
        sign_service=args.sign_service,
        proxy=args.proxy,
    )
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

    if args.save_result:
        out_dir = os.path.dirname(os.path.abspath(args.save_result))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.save_result, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)

    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.action == "chat":
        return 0 if (result.get("finished") and not result.get("error")) else 1
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
