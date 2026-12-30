#!/usr/bin/env python3
"""新设备全链路实测：全新设备注册 -> 日志上报 -> 对话 -> 分享。

链路（无 --device-file，强制冷注册）完全复用 `DouBaoFullFlow.run_full_flow` 单一编排入口
（真机 16.3.0 冷启动时序）：
  stats_collect #1(fetch_config) -> device_register(含 get_client_cert/get_sec_ts/account/info/v2)
  -> log_settings/app_alert_check -> dtrait -> app_log #1
  -> mssdk /sdi/get_token + /ri/report -> settings/risk + alice/*/launch -> app_log #2
  -> (等待 delay_sec) stats_collect #2 -> preload -> chat/completion
  -> share  POST /im/message/share/save
结果 JSON 落 reports/new-device-chain-<ts>.json，控制台打印逐步结论。
"""
import argparse
import atexit
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from doubao_device_manager import resolve_proxy  # noqa: E402
from doubao_chat_complete import DouBaoChat  # noqa: E402
from doubao_full_flow import DouBaoFullFlow  # noqa: E402


def _unique_file_suffix() -> str:
    """生成带毫秒与短随机串的文件后缀，防止并发运行文件名冲突。"""
    now = time.time()
    ms = int((now - int(now)) * 1000)
    ts = time.strftime("%Y%m%d%H%M%S", time.localtime(now))
    return f"{ts}_{ms:03d}_{secrets.token_hex(3)}"


def persist_device(flow, path):
    saved_path = flow.device.save_device_file(path)
    print(f"设备已落盘: {saved_path} device_id={flow.device.device_info.get('device_id')}")
    return saved_path


def step_share(flow: DouBaoFullFlow, sse, chat_conv_id=None) -> dict:
    """对话后分享：复用已注册设备的 Cookie/签名通道直调 share/save。"""
    conv_id = sse.conversation_id or chat_conv_id or getattr(flow.device, "conversation_id", None)
    msg_ids = [sse.reply_message_id] if sse.reply_message_id else []
    body = {
        "message_id_list": msg_ids,
        "enable_generate_title": True,
        "is_allow_seo": False,
        "share_total_conversation": True,
        "conv_id": conv_id or "",
    }
    print("\n" + "=" * 80)
    print(f"[步骤 6/6] 分享 (/im/message/share/save) conv={conv_id} msgs={msg_ids}")
    print("=" * 80)
    out = {"request": body, "ok": False}
    if not conv_id:
        out["error"] = "无 conversation_id，跳过分享"
        print(f"❌ {out['error']}")
        return out
    try:
        resp = flow.device.call_api(method="POST", url="/im/message/share/save", body=body)
        out["http_status"] = resp.status_code
        try:
            out["response"] = resp.json()
        except Exception:
            out["response_text"] = resp.text[:2000]
        data = (out.get("response") or {}).get("data") or {}
        out["share_url"] = data.get("share_url")
        out["share_id"] = data.get("share_id")
        out["qr_code_url"] = data.get("qr_code_url")
        out["ok"] = resp.status_code == 200 and bool(out["share_url"])
        print(f"  HTTP {resp.status_code} share_url={out['share_url']}")
        if not out["ok"]:
            print(f"  响应: {str(out.get('response') or out.get('response_text'))[:1000]}")
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)
        print(f"❌ 分享异常: {exc}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="新设备注册->日志上报->对话->分享 全链路实测")
    ap.add_argument("--sign-service", default="http://127.0.0.1:9999")
    ap.add_argument("--message", default="你好，请简单介绍一下你自己")
    ap.add_argument("--proxy", nargs="?", const="auto", default=None,
                    help="出口代理，同 doubao_full_flow.py；不传直连")
    ap.add_argument("--device-file", default=None,
                    help="复用已有设备文件（只重试对话+分享）；不传则全新冷注册并落盘新设备")
    ap.add_argument("--chat-only", action="store_true", help="跳过注册/日志阶段，直接对话+分享")
    ap.add_argument("--sinr-wait", type=float, default=0.0,
                    help="sinr 返回 error_code=0 后等待秒数再发 /chat/completion（如 22，对齐真机 HAR #9 异步放行窗口）")
    ap.add_argument("--retry-chat-delay", type=float, default=0.0,
                    help="若首次 /chat/completion 返回 710022002，等待指定秒数后同会话重试一次")
    ap.add_argument("--mssdk-relay", action="store_true",
                    help="开启 mssdk 本机回灌：把真实 76B/56B 响应写回 MetaSec x3 并导出该设备专属 .iphonems")
    ap.add_argument("--mssdk-fresh-seed", action="store_true",
                    help="配合 --mssdk-relay：在空白容器（不灌旧种子 .iphonems）下驱动 MetaSec 签发新设备 .iphonems")
    ap.add_argument("--pin-proxy", action="store_true",
                    help="全链路锁定同一出口代理，遇到断连仅同出口重试，禁止中途切换 IP")
    ap.add_argument("--per-device-signer", action="store_true",
                    help="配合 --mssdk-relay：导出本设备 .iphonems 后自动拉起独立 Phase-2 签名服并切换后半段签名")
    ap.add_argument("--per-device-port", type=int, default=19998,
                    help="Phase-2 本设备专属签名服监听端口（默认 19998）")
    ap.add_argument("--signer-jar", default=None,
                    help="Phase-2 签名服 JAR 路径（默认 target/unidbg-boot-server-0.0.1-SNAPSHOT.jar）")
    ap.add_argument("--stats-collect-delay-seconds", type=float, default=None,
                    help="覆盖 stats_collect 服务端 delay_sec（默认读取服务端值，缺省 10s）")
    ap.add_argument("--cold2-cycle", action="store_true",
                    help="首问收到 710022002 后执行对齐真机的冷启 #2 刷新周期并复测对话")
    ap.add_argument("--cold1-min-seconds", type=float, default=75.0,
                    help="配合 --cold2-cycle：冷启 #1 最小总停留秒数（默认 75s）")
    ap.add_argument("--cold2-wait-seconds", type=float, default=11.0,
                    help="配合 --cold2-cycle：冷启 #2 落盘后补等秒数（默认 11s）")
    ap.add_argument("--interaction-app-log", action="store_true",
                    help="首聊遇 710022002 后补发 16.3.0 交互 13 项 event_v3 (request_from=2) 批次并等待复测对话")
    ap.add_argument("--interaction-before-chat", action="store_true",
                    help="在首次 /chat/completion 之前先发送 16.3.0 交互 13 项 event_v3 (request_from=2) 批次并等待 --interaction-wait")
    ap.add_argument("--interaction-wait", type=float, default=15.0,
                    help="配合 --interaction-app-log / --interaction-before-chat：发送 request_from=2 后等待秒数（默认 15s）")
    args = ap.parse_args()

    flow = DouBaoFullFlow(
        sign_service=args.sign_service,
        device_file=args.device_file,
        proxy=args.proxy,
        stats_collect_delay_seconds=args.stats_collect_delay_seconds,
        pin_proxy=args.pin_proxy,
    )
    report = {"started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "steps": {}}

    # 全新设备落盘路径：register-and-chat 中途失败也能用同一设备只重试对话/分享
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    new_device_file = os.path.join(root, "data", "devices",
                                   f"device_chain_{_unique_file_suffix()}.json")
    phase2_proc = [None]
    phase2_log_fp = [None]

    def _cleanup_phase2():
        proc = phase2_proc[0]
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        phase2_proc[0] = None
        if phase2_log_fp[0] is not None:
            try:
                phase2_log_fp[0].close()
            except Exception:
                pass
            phase2_log_fp[0] = None

    atexit.register(_cleanup_phase2)
    prev_handlers = {}

    def _signal_cleanup_handler(signum, _frame):
        _cleanup_phase2()
        raise SystemExit(128 + signum)

    for _sig in (signal.SIGTERM, signal.SIGINT):
        try:
            prev_handlers[_sig] = signal.getsignal(_sig)
            signal.signal(_sig, _signal_cleanup_handler)
        except (ValueError, OSError):
            pass

    def _start_per_device_signer(exported_dir: str, _mssdk_res: dict):
        jar_path = args.signer_jar or os.path.join(root, "target", "unidbg-boot-server-0.0.1-SNAPSHOT.jar")
        if not os.path.exists(jar_path):
            print(f"  ⚠️ 找不到签名服 JAR: {jar_path}，跳过切换 Phase-2 签名服")
            return None
        port = int(args.per_device_port)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                print(f"  ❌ 端口 {port} 已被占用（疑似残留签名服），拒绝误连旧实例，请更换 --per-device-port 或先清理端口")
                return None
        except OSError:
            pass
        log_path = f"/tmp/unidbg_phase2_{port}.log"
        fp = open(log_path, "w", encoding="utf-8")
        phase2_log_fp[0] = fp
        env = dict(os.environ)
        env["UNIDBG_MS_FILL_MODE2"] = env.get("UNIDBG_MS_FILL_MODE2", "1")
        env["UNIDBG_MS_FILL_814"] = env.get("UNIDBG_MS_FILL_814", "1")
        vendor_id = str(flow.device.device_info.get("vendor_id") or "").strip().upper()
        device_id = str(flow.device.device_id or flow.device.device_info.get("device_id") or "").strip()
        cmd = [
            "java",
            "-Xmx2g",
            f"-Dunidbg.ms.seedDir={exported_dir}",
        ]
        if device_id:
            cmd.append(f"-Ddtrait.deviceId={device_id}")
        if vendor_id:
            cmd.append(f"-Ddtrait.idfv={vendor_id}")
        cmd.extend([
            "-jar",
            jar_path,
            f"--server.port={port}",
        ])
        print(f"\n  🚀 启动本设备专属 Phase-2 签名服 (port={port}, seedDir={exported_dir}, idfv={vendor_id or '<default>'})...")
        proc = subprocess.Popen(cmd, cwd=root, env=env, stdout=fp, stderr=subprocess.STDOUT)
        phase2_proc[0] = proc
        url = f"http://127.0.0.1:{port}"
        deadline = time.time() + 120
        probe_session = requests.Session()
        probe_session.trust_env = False
        try:
            while time.time() < deadline:
                if proc.poll() is not None:
                    print(f"  ❌ Phase-2 签名服异常退出 rc={proc.returncode}，日志: {log_path}")
                    _cleanup_phase2()
                    return None
                try:
                    r = probe_session.get(f"{url}/api/unified/ready", timeout=2)
                    if r.status_code == 200:
                        print(f"  ✓ Phase-2 签名服就绪: {url}")
                        report["phase2_signer"] = {
                            "url": url,
                            "seed_dir": exported_dir,
                            "idfv": vendor_id or None,
                            "log": log_path,
                        }
                        return url
                except Exception:
                    pass
                time.sleep(1.5)
        finally:
            probe_session.close()
        print(f"  ❌ Phase-2 签名服启动超时，已清理进程，日志: {log_path}")
        _cleanup_phase2()
        return None

    def _persist_new_device():
        try:
            persist_device(flow, new_device_file)
            report["device_file"] = new_device_file
        except Exception as exc:  # noqa: BLE001
            print(f"⚠️ 设备落盘失败: {exc}")

    try:
        if args.chat_only:
            if not flow.device.device_id:
                report["result"] = "FAIL: --chat-only 需要带 device_id 的 --device-file"
                return finish(report)
            report["steps"]["device_register"] = True
            report["steps"]["app_log_batch1"] = True
            report["steps"]["alice_launch"] = True
            report["steps"]["app_log_batch2_stats_collect"] = True
            chat = DouBaoChat(flow.device)
            sse = chat.chat(
                args.message,
                close_after=True,
                sinr_wait_seconds=args.sinr_wait,
                retry_on_710022002_delay=args.retry_chat_delay,
            )
            chat_conv_id = chat.conversation_id
        else:
            # 非 chat-only 路径完全复用单一编排入口 run_full_flow（真机冷启动时序）
            ok = flow.run_full_flow(
                message=args.message,
                close_after=True,
                sinr_wait_seconds=args.sinr_wait,
                retry_chat_delay=args.retry_chat_delay,
                mssdk_live_relay=args.mssdk_relay,
                mssdk_fresh_seed=args.mssdk_fresh_seed,
                on_device_ready=_persist_new_device,
                on_mssdk_ready=_start_per_device_signer if (args.per_device_signer and args.mssdk_relay) else None,
                cold2_cycle=args.cold2_cycle,
                cold1_min_seconds=args.cold1_min_seconds,
                cold2_wait_seconds=args.cold2_wait_seconds,
                interaction_app_log=args.interaction_app_log,
                interaction_before_chat=args.interaction_before_chat,
                interaction_wait_seconds=args.interaction_wait,
            )
            step_results = dict(getattr(flow, "step_results", {}) or {})
            report["flow_steps"] = step_results
            report["steps"]["device_register"] = bool(step_results.get("device_register"))
            report["steps"]["mssdk_report_and_token"] = bool(step_results.get("mssdk_report_and_token"))
            report["steps"]["app_log_batch1"] = bool(step_results.get("app_log_batch1"))
            report["steps"]["alice_launch"] = bool(step_results.get("alice_launch"))
            report["steps"]["app_log_batch2_stats_collect"] = bool(
                step_results.get("app_log_batch2") and step_results.get("stats_collect_second")
            )
            if getattr(flow, "last_mssdk_result", None):
                report["mssdk"] = flow.last_mssdk_result
            report["device"] = {
                "device_id": flow.device.device_id,
                "install_id": flow.device.install_id,
                "has_device_token": bool(flow.device.device_token),
                "initial_new_user": flow.device.device_info.get("initial_new_user"),
                "new_user": flow.device.device_info.get("new_user"),
                "has_encrypted_dtrait": bool(
                    getattr(flow.device, "encrypted_dtrait", "")
                    or flow.device.device_info.get("encrypted_dtrait")
                ),
                "has_x_ms_token": bool(
                    getattr(flow.device, "x_ms_token", "")
                    or flow.device.device_info.get("x_ms_token")
                ),
            }
            print(f"device_id={flow.device.device_id} install_id={flow.device.install_id}")
            # 日志阶段已刷新 odin_tt / encrypted_dtrait / x_ms_token 等，落盘更新后的设备态以便复用
            if flow.device.device_id:
                _persist_new_device()
            if not flow.device.device_id or flow.device.device_id == "0":
                report["result"] = "FAIL: device_register"
                return finish(report)
            sse = flow.last_sse_result
            chat = getattr(flow, "last_chat", None)
            chat_conv_id = getattr(chat, "conversation_id", None) if chat is not None else None
            if sse is None:
                report["result"] = "FAIL: run_full_flow 未产出对话结果"
                return finish(report)

        report["chat"] = {
            "error": sse.error, "finished": sse.finished, "text": sse.text[:500],
            "conversation_id": sse.conversation_id or chat_conv_id,
            "reply_message_id": sse.reply_message_id,
            "event_counts": sse.event_counts,
        }
        report["steps"]["chat"] = sse.error is None and sse.finished
        report.setdefault("device", {
            "device_id": flow.device.device_id, "install_id": flow.device.install_id,
            "has_device_token": bool(flow.device.device_token),
        })
        if "device_file" not in report and os.path.exists(new_device_file):
            report["device_file"] = new_device_file

        share = step_share(flow, sse, chat_conv_id=chat_conv_id)
        report["share"] = share
        report["steps"]["share"] = share["ok"]

        all_ok = all(report["steps"].values()) and share["ok"]
        report["result"] = "PASS" if all_ok else "FAIL"
        report["share_url"] = share.get("share_url")
        return finish(report)
    finally:
        _cleanup_phase2()
        atexit.unregister(_cleanup_phase2)
        for _sig, _prev in prev_handlers.items():
            try:
                signal.signal(_sig, _prev)
            except (ValueError, OSError):
                pass


def finish(report: dict) -> int:
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_dir = os.path.join(root, "reports")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"new-device-chain-{_unique_file_suffix()}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("\n" + "=" * 80)
    print(f"结论: {report['result']}  steps={report['steps']}")
    print(f"share_url: {report.get('share_url')}")
    print(f"报告: {path}")
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
