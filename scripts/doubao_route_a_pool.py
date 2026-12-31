#!/usr/bin/env python3
"""
豆包路线 A 纯本地无真机游客池管理器（16.3.0 单 Unidbg 签名服 + 前置 13 项交互 app_log）。

复用与路线 B 相同的 GuestPoolStore（默认目录 data/guest_pool），支持：
- mint   : 零真机连续冷注册 + 首聊一次验活并直接入池为 ready（免 --per-device-signer）
- daemon : 自动巡检验活 + 自动补号维持目标水位
- verify : 验活（遇动态代理脏 IP / 断流自动换出口重试，支持 --revive 补发 request_from=2 续活）
- status / acquire (--lease-sec) / release : 与路线 B 池完全互通
"""

import argparse
import sys
from pathlib import Path
from typing import List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from doubao_route_b_pool import (  # noqa: E402
    DEFAULT_MAX_USES,
    DEFAULT_POOL_DIR,
    DEFAULT_TTL_SEC,
    GuestPoolStore,
    cmd_acquire,
    cmd_daemon_local,
    cmd_mint_local,
    cmd_release,
    cmd_retire,
    cmd_status,
    cmd_verify,
)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="豆包路线 A 纯本地无真机游客池管理器（16.3.0 单服务）")
    p.add_argument("--pool-dir", default=str(DEFAULT_POOL_DIR), help="游客池持久化目录（默认与路线 B 互通）")
    sub = p.add_subparsers(dest="cmd", required=True)

    def _add_local_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--sign-service", default="http://127.0.0.1:9999", help="常驻 16.3.0 Unidbg 签名服务地址")
        sp.add_argument("--mint-proxy", default="auto", help="造号出口代理（auto=住宅代理，direct/none=直连）")
        sp.add_argument("--interaction-wait", type=float, default=6.0, help="前置 13 项交互 app_log 后等待秒数（默认 6s）")
        sp.add_argument("--ttl-sec", type=int, default=DEFAULT_TTL_SEC, help="游客号有效期秒数（默认 23.5h）")
        sp.add_argument("--max-uses", type=int, default=DEFAULT_MAX_USES, help="单游客号最大使用次数上限（默认 90，0=不限）")
        sp.add_argument("--message", default="1+1等于几？只回答数字", help="首聊验活问题")

    sp_mint = sub.add_parser("mint", help="零真机纯本地造号并直接入池 (ready)")
    _add_local_args(sp_mint)
    sp_mint.add_argument("--count", type=int, default=1, help="连续造号数量")

    sp_daemon = sub.add_parser("daemon", help="长期守护维护纯本地游客池水位")
    _add_local_args(sp_daemon)
    sp_daemon.add_argument("--target-ready", type=int, default=5, help="目标活跃水位（ready + warming）")
    sp_daemon.add_argument("--batch-limit", type=int, default=3, help="单轮最多连续补号数量")
    sp_daemon.add_argument("--check-interval", type=int, default=30, help="巡检间隔秒数")
    sp_daemon.add_argument("--proxy", default=None, help="验活出口代理（默认复用 --mint-proxy）")

    sp_verify = sub.add_parser("verify", help="验活 warming/cooldown 游客号（支持脏 IP 换出口重试与 --revive 续活）")
    sp_verify.add_argument("--sign-service", default="http://127.0.0.1:9999")
    sp_verify.add_argument("--proxy", default=None)
    sp_verify.add_argument("--device-id", default=None)
    sp_verify.add_argument("--force", action="store_true")
    sp_verify.add_argument("--no-retry-rotate-proxy", action="store_true")
    sp_verify.add_argument("--revive", action="store_true")

    sp_status = sub.add_parser("status", help="查看游客池各状态水位与明细")
    sp_status.add_argument("--json", action="store_true")

    sp_acq = sub.add_parser("acquire", help="原子领取一个 ready 游客设备 JSON 路径")
    sp_acq.add_argument("--json", action="store_true")
    sp_acq.add_argument("--lease-sec", type=int, default=0)

    sp_rel = sub.add_parser("release", help="提前释放已领取设备的单飞租约")
    sp_rel.add_argument("--device-id", required=True)

    sp_ret = sub.add_parser("retire", help="将触达 710022013 硬配额上限的游客号直接标记退役 (exhausted)")
    sp_ret.add_argument("--device-id", required=True)
    sp_ret.add_argument("--reason", default="710022013")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    store = GuestPoolStore(Path(args.pool_dir))
    if args.cmd == "status":
        return cmd_status(store, as_json=args.json)
    if args.cmd == "verify":
        return cmd_verify(
            store,
            sign_service=args.sign_service,
            proxy=args.proxy,
            device_id=args.device_id,
            force=args.force,
            retry_rotate_proxy=not args.no_retry_rotate_proxy,
            revive_interaction=bool(args.revive),
        )
    if args.cmd == "mint":
        return cmd_mint_local(args, store)
    if args.cmd == "daemon":
        return cmd_daemon_local(args, store)
    if args.cmd == "acquire":
        return cmd_acquire(store, as_json=args.json, lease_sec=args.lease_sec)
    if args.cmd == "release":
        return cmd_release(store, device_id=args.device_id)
    if args.cmd == "retire":
        return cmd_retire(store, device_id=args.device_id, reason=args.reason)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
