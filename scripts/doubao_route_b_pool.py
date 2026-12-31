#!/usr/bin/env python3
"""
豆包路线 B 游客设备池管理器（真机 0 首聊冷启 + 4 分钟异步放行 + 本地 Unidbg 并发复用）。

核心原理（已由 2026-12-30 真机对照实验实锤）：
1. 越狱真机新建干净 Crane 容器 → 冷启豆包 → 点「同意」→ 点「不登录直接使用」→ 停留完成冷启上报（0 首聊点击、0 Reqable、0 Frida）；
2. 直接经 SSH 从容器磁盘提取 4 个极小文件（共 <20KB）：
   - Documents/_ttinstall_document/ttinstall_ids.plist（device_id / install_id / device_token / klink_egdi / cdid）
   - Library/Cookies/Cookies.binarycookies（.doubao.com 全 6 项 Cookie：odin_tt / odin_tt_v2 / ttreq / passport_csrf_token*）
   - Documents/_ttinstall_document/kBDInstallGFManagerDtraitConfigFilePath（dtrait_pk1 / pk2）
   - Documents/tt_net_config.config（ab_sdk_version）
3. 导出为标准 DouBaoDevice JSON 后立即清理临时 Crane 容器，可无缝流水线切换下一个容器；
4. 等待服务端异步评估生效（约 4~4.5 分钟）后，用本地 Unidbg 签名服 + 普通明文 HTTP/1.1 验活，进入 ready 池供 24 小时并发复用。
"""

import argparse
import base64
import contextlib
import fcntl
import json
import os
import plistlib
import random
import re
import select
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

DEFAULT_POOL_DIR = REPO_ROOT / "data" / "guest_pool"
DEFAULT_BUNDLE_ID = "com.bot.doubao"
DEFAULT_WARMUP_SEC = 10           # 前台首聊+保活 80s（全程 ~120s）结束后已即刻放行，无需再等 4 分钟
DEFAULT_STAY_SEC = 80             # 首聊后前台保活秒数（实测 75s 越过首个 60s app_log 周期即 100% 放行）
DEFAULT_TTL_SEC = int(23.5 * 3600)  # 23.5 小时安全边际（实际放行窗 24 小时）
DEFAULT_COOLDOWN_SEC = 180
DEFAULT_LEASE_SEC = 60            # 单设备单飞租约默认时长（实测同号并发会串话，1 设备同时仅允许 1 路在途请求）
DEFAULT_MAX_USES = 90             # 单游客号安全对话上限（1000 条压测实锤 ~95-100 条触发 710022013 硬配额，预留安全边际）
DEFAULT_MAX_PER_DEVICE_DAY = 4    # 单台物理真机自然日安全造号上限（实测 00:00 自然日重置）


def is_quota_exhausted_error(detail: Optional[str]) -> bool:
    """判定是否为单游客号配额耗尽硬错（710022013，新建会话亦不可恢复，须直接退役补新号）。"""
    return "710022013" in str(detail or "")


def parse_ios_host_specs(raw: str, default_ssh_port: int = 22, default_xxt_port: int = 46952) -> List[Dict[str, Any]]:
    """解析逗号分隔的多机列表，支持 `host` / `host:ssh_port` / `host:ssh_port:xxt_port`。"""
    specs: List[Dict[str, Any]] = []
    for part in (raw or "").split(","):
        item = part.strip()
        if not item:
            continue
        segs = item.split(":")
        host = segs[0].strip()
        ssh_port = int(segs[1]) if len(segs) >= 2 and segs[1].strip() else int(default_ssh_port)
        xxt_port = int(segs[2]) if len(segs) >= 3 and segs[2].strip() else int(default_xxt_port)
        specs.append({"host": host, "ssh_port": ssh_port, "xxt_port": xxt_port})
    return specs

# Apple Vision OCR Swift 脚本（仅 macOS 宿主机运行，自动定位「同意」「不登录直接使用」按钮）
_VISION_OCR_SWIFT = r"""
import Foundation
import Vision
import AppKit

guard CommandLine.arguments.count >= 2 else {
    fputs("usage: ocr <image_path>\n", stderr)
    exit(2)
}
let path = CommandLine.arguments[1]
guard let img = NSImage(contentsOfFile: path),
      let cg = img.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    fputs("failed to load image\n", stderr)
    exit(1)
}
let w = Double(cg.width)
let h = Double(cg.height)
let req = VNRecognizeTextRequest()
req.recognitionLanguages = ["zh-Hans", "en-US"]
req.recognitionLevel = .accurate
req.usesLanguageCorrection = false
let handler = VNImageRequestHandler(cgImage: cg, options: [:])
try handler.perform([req])
var items: [[String: Any]] = []
for obs in req.results ?? [] {
    guard let top = obs.topCandidates(1).first else { continue }
    let b = obs.boundingBox
    // Vision origin is bottom-left; convert to top-left pixel coords
    let cx = (Double(b.origin.x) + Double(b.size.width) / 2.0) * w
    let cy = (1.0 - (Double(b.origin.y) + Double(b.size.height) / 2.0)) * h
    items.append([
        "text": top.string,
        "cx": cx,
        "cy": cy,
        "w": w,
        "h": h,
        "box_w": Double(b.size.width) * w,
        "box_h": Double(b.size.height) * h,
    ])
}
let data = try JSONSerialization.data(withJSONObject: items, options: [])
print(String(data: data, encoding: .utf8)!)
"""


# ---------------------------------------------------------------------------
# 1. 纯解析函数（可完全离线单元测试）
# ---------------------------------------------------------------------------

def parse_binarycookies(raw: bytes, domain_suffix: str = ".doubao.com") -> Dict[str, str]:
    """解析 iOS Cookies.binarycookies，提取匹配域名的 Cookie 键值对。"""
    if not raw or len(raw) < 8 or raw[:4] != b"cook":
        return {}
    num_pages = struct.unpack(">I", raw[4:8])[0]
    header_end = 8 + 4 * num_pages
    if len(raw) < header_end:
        return {}
    page_sizes = [struct.unpack(">I", raw[8 + 4 * i:12 + 4 * i])[0] for i in range(num_pages)]
    cookies: Dict[str, str] = {}
    pos = header_end

    def _read_cstr(buf: bytes, off: int) -> str:
        if off < 0 or off >= len(buf):
            return ""
        end = buf.find(b"\x00", off)
        if end < 0:
            end = len(buf)
        return buf[off:end].decode("utf-8", errors="replace")

    for ps in page_sizes:
        if pos + ps > len(raw) or ps < 8:
            break
        page = raw[pos:pos + ps]
        pos += ps
        num_cookies = struct.unpack("<I", page[4:8])[0]
        if 8 + 4 * num_cookies > len(page):
            continue
        offsets = [struct.unpack("<I", page[8 + 4 * i:12 + 4 * i])[0] for i in range(num_cookies)]
        for off in offsets:
            if off + 32 > len(page):
                continue
            rec = page[off:]
            url_off, name_off, _path_off, val_off = struct.unpack("<4I", rec[16:32])
            domain = _read_cstr(rec, url_off)
            name = _read_cstr(rec, name_off)
            value = _read_cstr(rec, val_off)
            if not name:
                continue
            if not domain_suffix or domain == domain_suffix or domain.endswith(domain_suffix):
                cookies[name] = value
    return cookies


def parse_ttinstall_ids(raw: bytes) -> Dict[str, str]:
    """解析 Documents/_ttinstall_document/ttinstall_ids.plist。"""
    if not raw:
        return {}
    pl = plistlib.loads(raw)
    if not isinstance(pl, dict):
        return {}
    mapping = {
        "kDeviceIDStorageKey": "device_id",
        "kInstallIDStorageKey": "install_id",
        "kDeviceTokenStorageKey": "device_token",
        "kKlinkEgdiStorageKey": "klink_egdi",
        "kClientDIDStorageKey": "cdid",
    }
    out: Dict[str, str] = {}
    for src, dst in mapping.items():
        val = pl.get(src)
        if val is not None and str(val).strip():
            out[dst] = str(val).strip()
    return out


def parse_dtrait_config(raw: bytes) -> Dict[str, Any]:
    """解析 NSKeyedArchiver 格式的 kBDInstallGFManagerDtraitConfigFilePath。"""
    if not raw:
        return {}
    pl = plistlib.loads(raw)
    objects = pl.get("$objects")
    if not isinstance(objects, list) or len(objects) < 2:
        return {}

    def _resolve(v: Any) -> Any:
        if isinstance(v, plistlib.UID):
            idx = int(v.data)
            return objects[idx] if 0 <= idx < len(objects) else None
        return v

    root_ref = pl.get("$top", {}).get("root")
    root = _resolve(root_ref) if root_ref is not None else objects[1]
    if not isinstance(root, dict):
        return {}

    out: Dict[str, Any] = {}
    pk1 = _resolve(root.get("dtraitPublicKey1"))
    pk2 = _resolve(root.get("dtraitPublicKey2"))
    if isinstance(pk1, (bytes, bytearray)) and pk1:
        out["dtrait_pk1"] = base64.b64encode(bytes(pk1)).decode("ascii")
    if isinstance(pk2, (bytes, bytearray)) and pk2:
        out["dtrait_pk2"] = base64.b64encode(bytes(pk2)).decode("ascii")
    pk1_ver = _resolve(root.get("dtraitPublicKey1Version"))
    pk2_ver = _resolve(root.get("dtraitPublicKey2Version"))
    dt_ver = _resolve(root.get("dtraitVersion"))
    if pk1_ver is not None and str(pk1_ver) != "$null":
        out["dtrait_pk1_version"] = str(pk1_ver)
    if pk2_ver is not None and str(pk2_ver) != "$null":
        out["dtrait_pk2_version"] = str(pk2_ver)
    if dt_ver is not None and str(dt_ver) != "$null":
        out["dtrait_version"] = dt_ver
    return out


def parse_ttnet_config(text: str) -> Dict[str, str]:
    """解析 Documents/tt_net_config.config（键与值由 &#* 分隔，项之间由 @$* 分隔）。"""
    out: Dict[str, str] = {}
    if not text:
        return out
    for part in text.split("@$*"):
        if "&#*" in part:
            k, v = part.split("&#*", 1)
            k = k.strip()
            if k:
                out[k] = v.strip()
    return out


def _infer_screen_profile(width_px: Optional[int], height_px: Optional[int]) -> Tuple[str, str, int]:
    """由 XXTouch 物理像素推断逻辑宽高与缩放倍率。"""
    if width_px and height_px:
        scale = 3 if width_px >= 1080 else 2
        return f"{width_px / scale:.1f}", f"{height_px / scale:.1f}", scale
    return "414.0", "896.0", 2


def build_guest_device_info(
    ids: Dict[str, str],
    cookies: Dict[str, str],
    dtrait: Optional[Dict[str, Any]] = None,
    ttnet: Optional[Dict[str, str]] = None,
    device_meta: Optional[Dict[str, Any]] = None,
    route_b_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """构造与 scripts/doubao_device_manager.py 完全兼容的 DouBaoDevice JSON 字典。"""
    device_id = str(ids.get("device_id") or (ttnet or {}).get("device_id") or "").strip()
    install_id = str(ids.get("install_id") or cookies.get("install_id") or "").strip()
    if not device_id or not install_id:
        raise ValueError(f"缺少必要标识: device_id={device_id!r}, install_id={install_id!r}")

    meta = device_meta or {}
    sw, sh, scale = _infer_screen_profile(meta.get("width"), meta.get("height"))

    ordered_cookie_keys = [
        "odin_tt_v2",
        "install_id",
        "ttreq",
        "passport_csrf_token",
        "passport_csrf_token_default",
        "odin_tt",
    ]
    ck_parts: List[str] = []
    seen = set()
    for k in ordered_cookie_keys:
        v = cookies.get(k)
        if v:
            ck_parts.append(f"{k}={v}")
            seen.add(k)
    for k, v in cookies.items():
        if k not in seen and v:
            ck_parts.append(f"{k}={v}")

    info: Dict[str, Any] = {
        "device_id": device_id,
        "install_id": install_id,
        "device_token": str(ids.get("device_token") or ""),
        "klink_egdi": str(ids.get("klink_egdi") or ""),
        "cdid": str(ids.get("cdid") or ""),
        "odin_tt": str(cookies.get("odin_tt") or ""),
        "odin_tt_v2": str(cookies.get("odin_tt_v2") or ""),
        "ttreq": str(cookies.get("ttreq") or ""),
        "cookie": "; ".join(ck_parts),
        "user_is_login": "0",
        "uid": "",
        "sec_user_id": "",
        "x_tt_token": "",
        "device_type": str(meta.get("devtype") or "iPhone12,1"),
        "os_version": str(meta.get("sysversion") or "16.2"),
        "screen_width": sw,
        "screen_height": sh,
        "screen_scale": scale,
        "ab_sdk_version": str((ttnet or {}).get("tnc_abtest") or ""),
        "xss_early_stage": False,
    }
    if dtrait:
        for k in ("dtrait_pk1", "dtrait_pk1_version", "dtrait_pk2", "dtrait_pk2_version", "dtrait_version"):
            if k in dtrait:
                info[k] = dtrait[k]
    if route_b_meta:
        info["_route_b_meta"] = dict(route_b_meta)
    return info


# ---------------------------------------------------------------------------
# 2. 游客池状态机（原子持久化 + 文件锁）
# ---------------------------------------------------------------------------

class GuestPoolStore:
    """线程/进程安全的本地游客池元数据与设备 JSON 存储。"""

    def __init__(self, pool_dir: Path = DEFAULT_POOL_DIR):
        self.pool_dir = Path(pool_dir)
        self.devices_dir = self.pool_dir / "devices"
        self.index_path = self.pool_dir / "pool.json"
        self.lock_path = self.pool_dir / "pool.lock"
        self.pool_dir.mkdir(parents=True, exist_ok=True)
        self.devices_dir.mkdir(parents=True, exist_ok=True)

    @contextlib.contextmanager
    def _locked(self):
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.lock_path, "a+", encoding="utf-8") as fp:
            fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)

    def _load_unlocked(self) -> Dict[str, Any]:
        if not self.index_path.exists():
            return {"version": 1, "entries": []}
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("entries"), list):
                return data
        except Exception:
            pass
        return {"version": 1, "entries": []}

    def _save_unlocked(self, data: Dict[str, Any]) -> None:
        tmp = self.index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.index_path)

    def add_device(
        self,
        device_info: Dict[str, Any],
        source_host: str,
        crane_name: str,
        warmup_sec: int = DEFAULT_WARMUP_SEC,
        ttl_sec: int = DEFAULT_TTL_SEC,
        max_uses: int = DEFAULT_MAX_USES,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = float(time.time() if now is None else now)
        did = str(device_info["device_id"])
        dev_path = self.devices_dir / f"guest_{did}.json"
        tmp = dev_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(device_info, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, dev_path)

        entry = {
            "device_id": did,
            "install_id": str(device_info.get("install_id") or ""),
            "device_file": str(dev_path),
            "source_host": source_host,
            "crane_name": crane_name,
            "status": "warming",
            "minted_at": ts,
            "ready_at": ts + max(0, int(warmup_sec)),
            "expires_at": ts + max(60, int(ttl_sec)),
            "verified_at": None,
            "verify_attempts": 0,
            "last_error": None,
            "cooldown_until": None,
            "leased_until": 0.0,
            "use_count": 0,
            "max_uses": max(0, int(max_uses)),
            "exhausted_at": None,
            "last_used_at": 0.0,
        }
        with self._locked():
            data = self._load_unlocked()
            data["entries"] = [e for e in data["entries"] if e.get("device_id") != did]
            data["entries"].append(entry)
            self._save_unlocked(data)
        return entry

    @staticmethod
    def _is_entry_quota_reached(entry: Dict[str, Any]) -> bool:
        max_u = int(entry.get("max_uses") or 0)
        return max_u > 0 and int(entry.get("use_count") or 0) >= max_u

    def refresh_states(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        ts = float(time.time() if now is None else now)
        with self._locked():
            data = self._load_unlocked()
            changed = False
            for e in data["entries"]:
                st = e.get("status")
                if st in ("warming", "ready", "cooldown") and self._is_entry_quota_reached(e):
                    e["status"] = "exhausted"
                    e["leased_until"] = 0.0
                    e["exhausted_at"] = e.get("exhausted_at") or ts
                    e["last_error"] = e.get("last_error") or f"max_uses_reached({e.get('use_count')}/{e.get('max_uses')})"
                    changed = True
                elif st in ("warming", "ready", "cooldown") and ts >= float(e.get("expires_at") or 0):
                    e["status"] = "expired"
                    changed = True
                elif st == "cooldown" and ts >= float(e.get("cooldown_until") or 0):
                    e["status"] = "ready"
                    e["cooldown_until"] = None
                    changed = True
            if changed:
                self._save_unlocked(data)
            return list(data["entries"])

    def due_for_verify(self, now: Optional[float] = None, max_attempts: int = 3) -> List[Dict[str, Any]]:
        ts = float(time.time() if now is None else now)
        entries = self.refresh_states(now=ts)
        due = []
        for e in entries:
            if e.get("status") != "warming":
                continue
            if ts < float(e.get("ready_at") or 0):
                continue
            if int(e.get("verify_attempts") or 0) >= max_attempts:
                continue
            due.append(e)
        return due

    def mark_exhausted(
        self,
        device_id: str,
        error: Optional[str] = "710022013",
        now: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        """将已触达单号配额上限（710022013 或 max_uses）的游客设备直接标记退役。"""
        ts = float(time.time() if now is None else now)
        with self._locked():
            data = self._load_unlocked()
            for e in data["entries"]:
                if e.get("device_id") == str(device_id):
                    e["status"] = "exhausted"
                    e["leased_until"] = 0.0
                    e["cooldown_until"] = None
                    e["exhausted_at"] = ts
                    if error:
                        e["last_error"] = error
                    self._save_unlocked(data)
                    return dict(e)
        return None

    def mark_verified(
        self,
        device_id: str,
        ok: bool,
        error: Optional[str] = None,
        max_attempts: int = 3,
        retry_delay_sec: int = 60,
        now: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        ts = float(time.time() if now is None else now)
        with self._locked():
            data = self._load_unlocked()
            target = None
            for e in data["entries"]:
                if e.get("device_id") == str(device_id):
                    target = e
                    break
            if target is None:
                return None
            target["verify_attempts"] = int(target.get("verify_attempts") or 0) + 1
            if ok:
                target["status"] = "ready"
                target["verified_at"] = ts
                target["last_error"] = None
            elif is_quota_exhausted_error(error):
                target["status"] = "exhausted"
                target["leased_until"] = 0.0
                target["cooldown_until"] = None
                target["exhausted_at"] = ts
                target["last_error"] = error or "710022013"
            else:
                target["last_error"] = error or "verify_failed"
                if target["verify_attempts"] >= max_attempts:
                    target["status"] = "failed"
                else:
                    target["status"] = "warming"
                    target["ready_at"] = ts + retry_delay_sec
            self._save_unlocked(data)
            return dict(target)

    def mark_cooldown(
        self,
        device_id: str,
        cooldown_sec: int = DEFAULT_COOLDOWN_SEC,
        error: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        if is_quota_exhausted_error(error):
            return self.mark_exhausted(device_id, error=error, now=now)
        ts = float(time.time() if now is None else now)
        with self._locked():
            data = self._load_unlocked()
            for e in data["entries"]:
                if e.get("device_id") == str(device_id):
                    e["status"] = "cooldown"
                    e["cooldown_until"] = ts + max(10, int(cooldown_sec))
                    if error:
                        e["last_error"] = error
                    self._save_unlocked(data)
                    return dict(e)
        return None

    def acquire(self, lease_sec: int = 0, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """原子领取一个 ready 且未过期的游客设备（LRU 轮转；传入 lease_sec>0 可启用单设备单飞锁防 SSE 串话）。"""
        ts = float(time.time() if now is None else now)
        with self._locked():
            data = self._load_unlocked()
            candidates = []
            changed = False
            for e in data["entries"]:
                st = e.get("status")
                if st in ("warming", "ready", "cooldown") and self._is_entry_quota_reached(e):
                    e["status"] = "exhausted"
                    e["leased_until"] = 0.0
                    e["exhausted_at"] = e.get("exhausted_at") or ts
                    e["last_error"] = e.get("last_error") or f"max_uses_reached({e.get('use_count')}/{e.get('max_uses')})"
                    changed = True
                    continue
                if st in ("warming", "ready", "cooldown") and ts >= float(e.get("expires_at") or 0):
                    e["status"] = "expired"
                    changed = True
                    continue
                if st == "cooldown" and ts >= float(e.get("cooldown_until") or 0):
                    e["status"] = "ready"
                    e["cooldown_until"] = None
                    changed = True
                if e.get("status") == "ready" and Path(str(e.get("device_file") or "")).exists():
                    if float(e.get("leased_until") or 0.0) > ts:
                        continue
                    candidates.append(e)
            if not candidates:
                if changed:
                    self._save_unlocked(data)
                return None
            candidates.sort(key=lambda x: (float(x.get("last_used_at") or 0.0), int(x.get("use_count") or 0)))
            chosen = candidates[0]
            chosen["use_count"] = int(chosen.get("use_count") or 0) + 1
            chosen["last_used_at"] = ts
            if lease_sec and int(lease_sec) > 0:
                chosen["leased_until"] = ts + int(lease_sec)
            self._save_unlocked(data)
            return dict(chosen)

    def release(self, device_id: str, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """对话完成后提前释放单设备单飞租约；若已达 max_uses 上限则同步置为 exhausted 触发补号。"""
        ts = float(time.time() if now is None else now)
        with self._locked():
            data = self._load_unlocked()
            for e in data["entries"]:
                if e.get("device_id") == str(device_id):
                    e["leased_until"] = 0.0
                    if e.get("status") == "ready" and self._is_entry_quota_reached(e):
                        e["status"] = "exhausted"
                        e["exhausted_at"] = e.get("exhausted_at") or ts
                        e["last_error"] = e.get("last_error") or f"max_uses_reached({e.get('use_count')}/{e.get('max_uses')})"
                    self._save_unlocked(data)
                    return dict(e)
        return None

    def stats(self, now: Optional[float] = None) -> Dict[str, int]:
        entries = self.refresh_states(now=now)
        counts = {
            "ready": 0,
            "warming": 0,
            "cooldown": 0,
            "exhausted": 0,
            "expired": 0,
            "failed": 0,
            "total": len(entries),
        }
        for e in entries:
            st = str(e.get("status") or "failed")
            counts[st] = counts.get(st, 0) + 1
        return counts

    def count_minted_since(self, source_host: str, window_sec: float = 86400.0, now: Optional[float] = None) -> int:
        """统计单台物理真机在最近 window_sec（默认 24h）内已造号次数，用于日配额熔断保护。"""
        ts = float(time.time() if now is None else now)
        cutoff = ts - float(window_sec)
        entries = self.refresh_states(now=ts)
        return sum(
            1
            for e in entries
            if e.get("source_host") == source_host and float(e.get("minted_at") or 0.0) >= cutoff
        )

    def count_minted_today(self, source_host: str, now: Optional[float] = None) -> int:
        """统计单台物理真机在当前自然日（本地 00:00 起）已造号次数（实测 00:00 自动重置物理机配额）。"""
        ts = float(time.time() if now is None else now)
        lt = time.localtime(ts)
        midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, lt.tm_wday, lt.tm_yday, lt.tm_isdst))
        entries = self.refresh_states(now=ts)
        return sum(
            1
            for e in entries
            if e.get("source_host") == source_host and float(e.get("minted_at") or 0.0) >= midnight
        )

    def pick_next_host(
        self,
        host_specs: List[Dict[str, Any]],
        max_per_day: int = DEFAULT_MAX_PER_DEVICE_DAY,
        now: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        """在多台真机中选择当前自然日造号最少且未达日上限的物理设备。"""
        ts = float(time.time() if now is None else now)
        candidates: List[Tuple[int, int, Dict[str, Any]]] = []
        for idx, spec in enumerate(host_specs):
            used = self.count_minted_today(spec["host"], now=ts)
            if max_per_day <= 0 or used < max_per_day:
                candidates.append((used, idx, spec))
        if not candidates:
            return None
        candidates.sort(key=lambda x: (x[0], x[1]))
        return candidates[0][2]


# ---------------------------------------------------------------------------
# 3. 真机 SSH + Crane + XXTouch 驱动（0 Reqable / 0 Frida / 0 首聊）
# ---------------------------------------------------------------------------

def _run_vision_ocr(image_path: str) -> List[Dict[str, Any]]:
    """调用 macOS 原生 Vision 框架识别截屏中的文字与像素中心点。"""
    script_path = Path(tempfile.gettempdir()) / "route_b_vision_ocr.swift"
    if not script_path.exists() or script_path.read_text(encoding="utf-8") != _VISION_OCR_SWIFT:
        script_path.write_text(_VISION_OCR_SWIFT, encoding="utf-8")
    proc = subprocess.run(
        ["swift", str(script_path), image_path],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Vision OCR 失败: {proc.stderr.strip()}")
    return json.loads(proc.stdout.strip() or "[]")


class IosCraneDriver:
    """单台越狱 iOS 设备（SSH + cranectl + XXTouch 46952）零抓包造号驱动。"""

    def __init__(
        self,
        host: str,
        ssh_user: str = "root",
        ssh_pass: str = "alpine",
        ssh_port: int = 22,
        xxt_port: int = 46952,
        bundle_id: str = DEFAULT_BUNDLE_ID,
        verbose: bool = True,
    ):
        self.host = host
        self.ssh_user = ssh_user
        self.ssh_pass = ssh_pass
        self.ssh_port = int(ssh_port)
        self.xxt_port = int(xxt_port)
        self.bundle_id = bundle_id
        self.verbose = verbose
        self.tap_mode = "pixel"
        self._app_data_dir: Optional[str] = None
        self._cranectl_bin: Optional[str] = None
        self._device_meta: Optional[Dict[str, Any]] = None

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"[route-b:{self.host}] {msg}", flush=True)

    def ssh(self, remote_cmd: str, timeout: int = 30) -> str:
        cmd: List[str] = []
        if self.ssh_pass:
            sshpass_bin = shutil.which("sshpass") or "/Users/tbs/.homebrew/bin/sshpass"
            cmd.extend([sshpass_bin, "-p", self.ssh_pass])
        cmd.extend([
            "ssh",
            "-p", str(self.ssh_port),
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8",
        ])
        if self.ssh_pass:
            cmd.extend(["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"])
        cmd.extend([f"{self.ssh_user}@{self.host}", remote_cmd])
        last_err = ""
        for attempt in range(3):
            proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
            if proc.returncode == 0:
                return proc.stdout
            last_err = proc.stderr.strip()[:300]
            if proc.returncode == 255 and attempt < 2:
                time.sleep(1.0 * (attempt + 1))
                continue
            break
        raise RuntimeError(f"SSH 失败 (rc={proc.returncode}): {last_err}")

    def start_reverse_tunnel(self, port: int) -> subprocess.Popen:
        """建立 ssh -R 127.0.0.1:<port>:127.0.0.1:<port>，让真机无需直连宿主机局域网 IP。"""
        cmd: List[str] = []
        if self.ssh_pass:
            sshpass_bin = shutil.which("sshpass") or "/Users/tbs/.homebrew/bin/sshpass"
            cmd.extend([sshpass_bin, "-p", self.ssh_pass])
        cmd.extend([
            "ssh",
            "-N",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8",
            "-p", str(self.ssh_port),
            "-R", f"127.0.0.1:{port}:127.0.0.1:{port}",
        ])
        if self.ssh_pass:
            cmd.extend(["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"])
        cmd.append(f"{self.ssh_user}@{self.host}")
        return subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def read_system_preferences_plist(self) -> bytes:
        b64 = self.ssh(
            "PATH=\"/var/jb/usr/bin:/usr/bin:/bin:$PATH\"; "
            "for p in /rootfs/Library/Preferences/SystemConfiguration/preferences.plist /Library/Preferences/SystemConfiguration/preferences.plist; do "
            "  if [ -f \"$p\" ]; then base64 \"$p\"; break; fi; done",
            timeout=15,
        )
        return base64.b64decode("".join(b64.split()))

    def write_system_preferences_plist(self, raw: bytes) -> None:
        b64 = base64.b64encode(raw).decode("ascii")
        # 约 10KB，单条命令写临时文件后原子覆盖并重载 configd
        self.ssh(
            f"PATH=\"/var/jb/usr/bin:/usr/bin:/bin:$PATH\"; "
            f"TARGET=/Library/Preferences/SystemConfiguration/preferences.plist; "
            f"[ -f /rootfs/Library/Preferences/SystemConfiguration/preferences.plist ] && TARGET=/rootfs/Library/Preferences/SystemConfiguration/preferences.plist; "
            f"printf '%s' {shlex.quote(b64)} | base64 -d > /tmp/rb_prefs.plist && "
            f"cat /tmp/rb_prefs.plist > \"$TARGET\" && "
            f"rm -f /tmp/rb_prefs.plist && "
            f"(killall configd 2>/dev/null || true)",
            timeout=20,
        )
        time.sleep(2.5)

    def xxt_request(
        self,
        path: str,
        method: str = "GET",
        json_body: Optional[Dict[str, Any]] = None,
        timeout: int = 10,
    ) -> Tuple[int, bytes]:
        url = f"http://{self.host}:{self.xxt_port}{path}"
        data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        # 显式绕过本机环境变量代理，直连局域网设备
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()

    def get_device_meta(self) -> Dict[str, Any]:
        if self._device_meta is None:
            _, raw = self.xxt_request("/device_info")
            payload = json.loads(raw.decode("utf-8", errors="replace"))
            self._device_meta = payload.get("data") or {}
        return dict(self._device_meta)

    def ensure_touch_daemon(self) -> None:
        try:
            self.xxt_request("/daemon_spawn", method="POST", json_body={"filename": "bin/web-screen.lua"}, timeout=6)
        except Exception:
            pass

    def tap_logical(self, x_pt: float, y_pt: float) -> int:
        status, _ = self.xxt_request(
            "/api/touch/tap",
            method="POST",
            json_body={"finger": 1, "x": int(round(x_pt)), "y": int(round(y_pt))},
            timeout=6,
        )
        return status

    def snapshot_ocr(self) -> Tuple[List[Dict[str, Any]], float, float]:
        """截屏并执行 macOS Vision OCR，返回 (ocr_items, target_w, target_h)。"""
        meta = self.get_device_meta()
        w_px = float(meta.get("width") or 828)
        h_px = float(meta.get("height") or 1792)
        if self.tap_mode == "logical":
            sw_str, sh_str, _ = _infer_screen_profile(int(w_px), int(h_px))
            target_w, target_h = float(sw_str), float(sh_str)
        else:
            target_w, target_h = w_px, h_px
        _, img_bytes = self.xxt_request("/snapshot?ext=jpg&compress=0.85", timeout=10)
        with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tf:
            tf.write(img_bytes)
            tmp_path = tf.name
        try:
            items = _run_vision_ocr(tmp_path)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return items, target_w, target_h

    @staticmethod
    def _compute_match_tap_xy(
        item: Dict[str, Any], keyword: str, target_w: float, target_h: float
    ) -> Tuple[float, float]:
        """计算匹配文本在屏幕坐标系中的点击点；若关键词位于合并行局部（如 `飞书 | 不登录直接使用`），按字符比例偏移 X。"""
        text = str(item.get("text") or "").strip()
        cx = float(item["cx"])
        cy = float(item["cy"])
        box_w = float(item.get("box_w") or 0.0)
        if keyword and keyword in text and len(text) > len(keyword) and box_w > 0.0:
            pos = text.find(keyword)
            rel_center = (pos + len(keyword) / 2.0) / float(len(text))
            cx = (cx - box_w / 2.0) + box_w * rel_center
        x_out = cx * target_w / max(1.0, float(item["w"]))
        y_out = cy * target_h / max(1.0, float(item["h"]))
        return x_out, y_out

    def tap_text(
        self,
        keywords: List[str],
        exact_first: bool = True,
        min_y_ratio: float = 0.0,
        max_y_ratio: float = 1.0,
        retries: int = 4,
        interval_sec: float = 2.0,
    ) -> Optional[str]:
        """OCR 查找按钮文字并点击；命中返回匹配到的文本，否则返回 None。"""
        self.ensure_touch_daemon()
        for attempt in range(retries):
            items, tw, th = self.snapshot_ocr()
            matched = None
            matched_kw = ""
            if exact_first:
                for kw in keywords:
                    for it in items:
                        t = str(it.get("text") or "").strip()
                        yr = float(it["cy"]) / max(1.0, float(it["h"]))
                        if t == kw and min_y_ratio <= yr <= max_y_ratio:
                            matched = it
                            matched_kw = kw
                            break
                    if matched:
                        break
            if matched is None:
                for kw in keywords:
                    for it in items:
                        t = str(it.get("text") or "").strip()
                        yr = float(it["cy"]) / max(1.0, float(it["h"]))
                        if kw in t and min_y_ratio <= yr <= max_y_ratio:
                            matched = it
                            matched_kw = kw
                            break
                    if matched:
                        break
            if matched is not None:
                x_tap, y_tap = self._compute_match_tap_xy(matched, matched_kw, tw, th)
                code = self.tap_logical(x_tap, y_tap)
                self._log(
                    f"OCR 命中并点击 {matched['text']!r} (kw={matched_kw!r}) -> "
                    f"{self.tap_mode}=({x_tap:.0f},{y_tap:.0f}) http={code}"
                )
                return str(matched["text"])
            if attempt + 1 < retries:
                time.sleep(interval_sec)
        return None

    def discover_cranectl(self) -> str:
        if self._cranectl_bin:
            return self._cranectl_bin
        out = self.ssh(
            "for p in /usr/local/bin/cranectl /var/jb/usr/local/bin/cranectl /var/jb/usr/bin/cranectl; do "
            "if [ -x \"$p\" ]; then echo \"$p\"; break; fi; done"
        ).strip()
        if not out:
            raise RuntimeError("设备上未找到 cranectl 可执行文件")
        self._cranectl_bin = out.splitlines()[0].strip()
        return self._cranectl_bin

    def discover_app_data_dir(self, known_crane_uuid: Optional[str] = None) -> str:
        if self._app_data_dir:
            return self._app_data_dir
        if known_crane_uuid:
            cu_q = shlex.quote(known_crane_uuid)
            out_cu = self.ssh(
                f"for base in /rootfs/var/mobile/Containers/Data/Application /var/mobile/Containers/Data/Application; do "
                f"  [ -d \"$base\" ] || continue; "
                f"  for d in \"$base\"/*; do "
                f"    if [ -d \"$d/Library/___Crane_Containers/{cu_q}\" ]; then echo \"$d\"; exit 0; fi; "
                f"  done; "
                f"done",
                timeout=15,
            ).strip()
            if out_cu:
                self._app_data_dir = out_cu.splitlines()[0].strip()
                return self._app_data_dir
        bid_q = shlex.quote(self.bundle_id)
        out = self.ssh(
            f"for base in /rootfs/var/mobile/Containers/Data/Application /var/mobile/Containers/Data/Application; do "
            f"  [ -d \"$base\" ] || continue; "
            f"  for d in \"$base\"/*; do "
            f"    if grep -aq {bid_q} \"$d/.com.apple.mobile_container_manager.metadata.plist\" 2>/dev/null "
            f"       || [ -f \"$d/Library/Preferences/{self.bundle_id}.plist\" ]; then "
            f"      echo \"$d\"; exit 0; "
            f"    fi; "
            f"  done; "
            f"done",
            timeout=25,
        ).strip()
        if not out:
            raise RuntimeError(f"设备上未找到 {self.bundle_id} 的数据容器目录")
        self._app_data_dir = out.splitlines()[0].strip()
        return self._app_data_dir

    def create_container(self, name: str) -> str:
        ctl = self.discover_cranectl()
        out = self.ssh(f"{shlex.quote(ctl)} --create {shlex.quote(self.bundle_id)} {shlex.quote(name)}").strip()
        # cranectl --create 输出 UUID，或在 --list 中检索
        m = re.search(r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}", out, re.I)
        if m:
            return m.group(0).upper()
        listing = self.ssh(f"{shlex.quote(ctl)} --list {shlex.quote(self.bundle_id)}")
        for line in listing.splitlines():
            if line.strip().startswith(f"{name} ("):
                m2 = re.search(r"\(([0-9A-F-]+)\)", line, re.I)
                if m2:
                    return m2.group(1).upper()
        raise RuntimeError(f"创建 Crane 容器 {name} 后未解析到 UUID: {out!r}")

    def switch_container(self, container_id: str) -> None:
        ctl = self.discover_cranectl()
        self.ssh(f"{shlex.quote(ctl)} --switch {shlex.quote(self.bundle_id)} {shlex.quote(container_id)}")

    def delete_container(self, container_id: str) -> None:
        ctl = self.discover_cranectl()
        self.ssh(f"{shlex.quote(ctl)} --delete {shlex.quote(self.bundle_id)} {shlex.quote(container_id)}")

    def kill_and_launch_app(self) -> None:
        self.ssh(
            f"PATH=\"/var/jb/usr/bin:/var/jb/usr/local/bin:/usr/local/bin:/usr/bin:/bin:$PATH\"; "
            f"killall -9 Grace 2>/dev/null || true; sleep 1; "
            f"nohup uiopen -b {shlex.quote(self.bundle_id)} >/dev/null 2>&1 &"
        )

    def kill_app(self) -> None:
        self.ssh("PATH=\"/var/jb/usr/bin:/usr/bin:/bin:$PATH\"; killall -9 Grace 2>/dev/null || true")

    def harvest_container_identity(self, container_uuid: str) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, Any], Dict[str, str]]:
        """单次 SSH 拉取容器内的 4 个核心文件并解析，零 Reqable / 零 Frida。"""
        data_dir = self.discover_app_data_dir(known_crane_uuid=container_uuid)
        cdir = f"{data_dir}/Library/___Crane_Containers/{container_uuid}"
        cdir_q = shlex.quote(cdir)
        remote = (
            f"PATH=\"/var/jb/usr/bin:/var/jb/usr/local/bin:/usr/local/bin:/usr/bin:/bin:$PATH\"; "
            f"C={cdir_q}; "
            "echo '===IDS==='; [ -f \"$C/Documents/_ttinstall_document/ttinstall_ids.plist\" ] && base64 \"$C/Documents/_ttinstall_document/ttinstall_ids.plist\"; "
            "echo '===COOKIES==='; [ -f \"$C/Library/Cookies/Cookies.binarycookies\" ] && base64 \"$C/Library/Cookies/Cookies.binarycookies\"; "
            "echo '===DTRAIT==='; [ -f \"$C/Documents/_ttinstall_document/kBDInstallGFManagerDtraitConfigFilePath\" ] && base64 \"$C/Documents/_ttinstall_document/kBDInstallGFManagerDtraitConfigFilePath\"; "
            "echo '===TTNET==='; [ -f \"$C/Documents/tt_net_config.config\" ] && cat \"$C/Documents/tt_net_config.config\"; "
            "echo '===END==='"
        )
        out = self.ssh(remote, timeout=20)

        def _sec(start_tag: str, end_tag: str) -> str:
            a = out.find(start_tag)
            b = out.find(end_tag, a + len(start_tag)) if a >= 0 else -1
            if a < 0 or b < 0:
                return ""
            return out[a + len(start_tag):b].strip()

        def _safe_b64(raw_s: str) -> bytes:
            cleaned = re.sub(r"[^A-Za-z0-9+/=]", "", raw_s or "")
            if not cleaned:
                return b""
            try:
                return base64.b64decode(cleaned)
            except Exception:
                return b""

        ids_raw = _safe_b64(_sec("===IDS===", "===COOKIES==="))
        ck_raw = _safe_b64(_sec("===COOKIES===", "===DTRAIT==="))
        dt_raw = _safe_b64(_sec("===DTRAIT===", "===TTNET==="))
        ttnet_txt = _sec("===TTNET===", "===END===")

        try:
            ids = parse_ttinstall_ids(ids_raw) if ids_raw else {}
        except Exception:
            ids = {}
        try:
            cookies = parse_binarycookies(ck_raw) if ck_raw else {}
        except Exception:
            cookies = {}
        try:
            dtrait = parse_dtrait_config(dt_raw) if dt_raw else {}
        except Exception:
            dtrait = {}
        ttnet = parse_ttnet_config(ttnet_txt)
        return ids, cookies, dtrait, ttnet

    @staticmethod
    def _pick_recommendation_chip(items: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """从游客首页 OCR 结果中挑出一个位于中部（y_ratio 0.48~0.72）的推荐问气泡。"""
        skip_words = ("嗨，我是豆包", "可以帮你的吗", "立即登录", "和学习提供帮助", "AI 生成")
        for it in items:
            text = str(it.get("text") or "").strip()
            h = max(1.0, float(it.get("h") or 1792.0))
            yr = float(it.get("cy") or 0.0) / h
            if 0.48 <= yr <= 0.72 and len(text) >= 6 and not any(sw in text for sw in skip_words):
                return it
        return None

    def mint_one(
        self,
        stay_sec: int = DEFAULT_STAY_SEC,
        first_chat: bool = True,
        keep_container: bool = False,
        restore_container: str = "DEFAULT",
    ) -> Tuple[Dict[str, Any], str]:
        """在真机上用全新 Crane 容器完成「二启建连 + 真机首聊 + 前台保活 >120s」并直提完整游客身份。"""
        cname = f"rb_{int(time.time())}_{random.randint(100, 999)}"
        self._log(f"创建干净容器 {cname} ...")
        cuuid = self.create_container(cname)
        self._log(f"切换容器 {cname} ({cuuid}) 并冷启豆包 ...")
        try:
            self.kill_app()
            self.switch_container(cuuid)
            self.kill_and_launch_app()
            time.sleep(4.0)

            # 1) 点击隐私弹窗「同意」（若出现）
            hit = self.tap_text(["同意", "同意并继续"], min_y_ratio=0.45, max_y_ratio=0.92, retries=5, interval_sec=2.0)
            if not hit:
                self._log("未检测到「同意」弹窗（可能已跳过或正在加载）")

            # 2) 轮询等待 device_register 落盘 ttinstall_ids.plist
            ids: Dict[str, str] = {}
            cookies: Dict[str, str] = {}
            dtrait: Dict[str, Any] = {}
            ttnet: Dict[str, str] = {}
            deadline = time.time() + 30.0
            while time.time() < deadline:
                ids, cookies, dtrait, ttnet = self.harvest_container_identity(cuuid)
                if ids.get("device_id") and ids.get("install_id"):
                    self._log(f"device_register 已落盘: device_id={ids['device_id']} install_id={ids['install_id']}")
                    break
                time.sleep(2.0)
            if not ids.get("device_id"):
                raise RuntimeError("等待 30s 未检测到 ttinstall_ids.plist 落盘（device_register 可能失败）")

            # 3) 点击「不登录直接使用」进入游客首页
            guest_hit = self.tap_text(
                ["不登录直接使用", "暂不登录", "游客体验", "先逛逛"],
                min_y_ratio=0.0,
                max_y_ratio=0.95,
                retries=5,
                interval_sec=2.0,
            )
            if guest_hit:
                self._log(f"已点击 {guest_hit!r} 进入游客首页")
            else:
                self._log("未检测到登录引导按钮（可能已在游客首页）")

            # 4) 同容器热重启一次退出首次冷启「连接中...」态，确保 IM/SDK 建连就绪
            time.sleep(4.0)
            self._log("同容器二次拉起豆包（退出首次冷启「连接中...」态）...")
            self.kill_and_launch_app()
            time.sleep(8.0)

            connected_seen = False
            home_items: List[Dict[str, Any]] = []
            for _ in range(4):
                try:
                    home_items, tw, th = self.snapshot_ocr()
                    top_texts = [str(it.get("text") or "") for it in home_items if float(it["cy"]) / max(1.0, float(it["h"])) < 0.25]
                    if top_texts and not any("连接中" in t for t in top_texts):
                        connected_seen = True
                        self._log("✓ 顶部「连接中」已消失（游客首页建连就绪）")
                        break
                except Exception:
                    pass
                time.sleep(3.0)

            # 5) 2x2 对照实锤：真机首聊 + 前台保活 >120s（越过 2 个 60s app_log 上报周期）两者缺一不可
            first_chat_tapped = None
            if first_chat:
                chip = self._pick_recommendation_chip(home_items)
                if chip is None:
                    home_items, tw, th = self.snapshot_ocr()
                    chip = self._pick_recommendation_chip(home_items)
                if chip is not None:
                    meta_tmp = self.get_device_meta()
                    w_px = float(meta_tmp.get("width") or 828)
                    h_px = float(meta_tmp.get("height") or 1792)
                    x_tap = float(chip["cx"]) * w_px / max(1.0, float(chip["w"]))
                    y_tap = float(chip["cy"]) * h_px / max(1.0, float(chip["h"]))
                    self.ensure_touch_daemon()
                    code = self.tap_logical(x_tap, y_tap)
                    first_chat_tapped = str(chip["text"])
                    self._log(f"点击推荐问触发真机首聊: {first_chat_tapped!r} -> ({x_tap:.0f},{y_tap:.0f}) http={code}")
                    time.sleep(14.0)
                else:
                    self._log("⚠️ 未在游客首页定位到推荐问气泡，继续保活流程")

            # 6) 保持豆包前台存活 stay_sec 秒（严禁提前 killall，确保 60s/120s 周期上报完整发完）
            self._log(f"保持豆包前台存活 {stay_sec}s（越过 60s/120s 周期上报，不强杀）...")
            stay_end = time.time() + max(10, int(stay_sec))
            while time.time() < stay_end:
                time.sleep(min(30.0, max(1.0, stay_end - time.time())))
                try:
                    self.xxt_request("/device_info", timeout=5)
                except Exception:
                    pass

            # 终次抓取（确保拿到首聊与保活后的完整 Cookie 与 dtrait）
            ids, cookies, dtrait, ttnet = self.harvest_container_identity(cuuid)
            meta = self.get_device_meta()
            now_ts = time.time()
            dev_info = build_guest_device_info(
                ids=ids,
                cookies=cookies,
                dtrait=dtrait,
                ttnet=ttnet,
                device_meta=meta,
                route_b_meta={
                    "source_host": self.host,
                    "crane_name": cname,
                    "crane_uuid": cuuid,
                    "minted_at": now_ts,
                    "stay_sec": stay_sec,
                    "connected_seen": connected_seen,
                    "relaunch_done": True,
                    "first_chat_tapped": first_chat_tapped,
                },
            )
            self._log(
                f"提取完成: device_id={dev_info['device_id']} install_id={dev_info['install_id']} "
                f"odin_tt={'OK' if dev_info['odin_tt'] else 'EMPTY'} dtrait={'OK' if dev_info.get('dtrait_pk1') else 'NONE'}"
            )
            return dev_info, cname
        finally:
            self.kill_app()
            try:
                self.switch_container(restore_container)
            except Exception as e:
                self._log(f"切回容器 {restore_container} 警告: {e}")
            if not keep_container:
                try:
                    self.delete_container(cuuid)
                    self._log(f"已清理临时容器 {cname} ({cuuid})")
                except Exception as e:
                    self._log(f"清理临时容器 {cuuid} 警告: {e}")


# ---------------------------------------------------------------------------
# 3b. 零 MITM 纯 TCP HTTP CONNECT 代理中继（每容器可独立切换住宅出口 IP）
# ---------------------------------------------------------------------------

def patch_ios_proxy_plist(raw: bytes, proxy_host: Optional[str], proxy_port: int = 0) -> bytes:
    """修改 iOS SystemConfiguration/preferences.plist 中 en0/en3 服务的 HTTP/HTTPS 代理配置。"""
    pl = plistlib.loads(raw)
    svcs = pl.get("NetworkServices")
    if isinstance(svcs, dict):
        for svc in svcs.values():
            if not isinstance(svc, dict):
                continue
            iface = (svc.get("Interface") or {}).get("DeviceName")
            if iface not in ("en0", "en3"):
                continue
            proxies = svc.setdefault("Proxies", {})
            if proxy_host and proxy_port > 0:
                proxies["HTTPEnable"] = 1
                proxies["HTTPProxy"] = str(proxy_host)
                proxies["HTTPPort"] = int(proxy_port)
                proxies["HTTPSEnable"] = 1
                proxies["HTTPSProxy"] = str(proxy_host)
                proxies["HTTPSPort"] = int(proxy_port)
            else:
                proxies["HTTPEnable"] = 0
                proxies["HTTPSEnable"] = 0
                for k in ("HTTPProxy", "HTTPPort", "HTTPSProxy", "HTTPSPort"):
                    proxies.pop(k, None)
    return plistlib.dumps(pl, fmt=plistlib.FMT_XML)


def _open_socks5_tunnel(socks_url: str, dst_host: str, dst_port: int, timeout: float = 12.0) -> socket.socket:
    """通过标准 SOCKS5(h) 代理建立到 dst_host:dst_port 的纯 TCP 隧道（不解密 TLS）。"""
    parsed = urllib.parse.urlparse(socks_url)
    shost = parsed.hostname or "127.0.0.1"
    sport = parsed.port or 1080
    user = urllib.parse.unquote(parsed.username) if parsed.username else None
    pwd = urllib.parse.unquote(parsed.password) if parsed.password else None

    sock = socket.create_connection((shost, sport), timeout=timeout)
    try:
        if user is not None:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        resp = sock.recv(2)
        if len(resp) < 2 or resp[0] != 5:
            raise OSError(f"SOCKS5 握手响应异常: {resp!r}")
        method = resp[1]
        if method == 2 and user is not None:
            ub = user.encode("utf-8")
            pb = (pwd or "").encode("utf-8")
            sock.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            aresp = sock.recv(2)
            if len(aresp) < 2 or aresp[1] != 0:
                raise OSError("SOCKS5 鉴权失败")
        elif method != 0:
            raise OSError(f"不支持的 SOCKS5 认证方式: {method}")

        hb = dst_host.encode("idna")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", int(dst_port))
        sock.sendall(req)
        hdr = sock.recv(4)
        if len(hdr) < 4 or hdr[1] != 0:
            raise OSError(f"SOCKS5 CONNECT 失败: code={hdr[1] if len(hdr) > 1 else -1}")
        atyp = hdr[3]
        if atyp == 1:
            sock.recv(6)
        elif atyp == 3:
            alen = sock.recv(1)[0]
            sock.recv(alen + 2)
        elif atyp == 4:
            sock.recv(18)
        return sock
    except Exception:
        sock.close()
        raise


class LocalConnectRelay:
    """本机轻量级纯 TCP HTTP/HTTPS CONNECT 代理（零 MITM，支持动态切换上游住宅 SOCKS5 代理）。"""

    def __init__(self, listen_host: str = "127.0.0.1", listen_port: int = 0, upstream_proxy: Optional[str] = None):
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self._upstream_proxy = upstream_proxy
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._srv: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self.connect_count = 0

    @property
    def port(self) -> int:
        if self._srv is not None:
            return int(self._srv.getsockname()[1])
        return self.listen_port

    def set_upstream(self, proxy_url: Optional[str]) -> None:
        with self._lock:
            self._upstream_proxy = proxy_url

    def get_upstream(self) -> Optional[str]:
        with self._lock:
            return self._upstream_proxy

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.listen_host, self.listen_port))
        srv.listen(128)
        srv.settimeout(1.0)
        self._srv = srv
        self._stop.clear()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
            self._srv = None

    def _accept_loop(self) -> None:
        while not self._stop.is_set() and self._srv is not None:
            try:
                client, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _dial(self, host: str, port: int) -> socket.socket:
        up = self.get_upstream()
        if up and up.startswith(("socks5://", "socks5h://")):
            return _open_socks5_tunnel(up, host, port, timeout=12.0)
        return socket.create_connection((host, port), timeout=12.0)

    def _handle_client(self, client: socket.socket) -> None:
        upstream: Optional[socket.socket] = None
        try:
            client.settimeout(10.0)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 16384:
                chunk = client.recv(4096)
                if not chunk:
                    return
                buf += chunk
            head_end = buf.find(b"\r\n\r\n")
            if head_end < 0:
                return
            head = buf[:head_end].decode("latin1", errors="replace")
            rest = buf[head_end + 4:]
            first = head.splitlines()[0]
            parts = first.split()
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]
            with self._lock:
                self.connect_count += 1
            if method == "CONNECT":
                host, _, pstr = target.rpartition(":")
                port = int(pstr or "443")
                upstream = self._dial(host, port)
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
            else:
                parsed = urllib.parse.urlparse(target)
                host = parsed.hostname or ""
                port = parsed.port or 80
                if not host:
                    return
                upstream = self._dial(host, port)
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                lines = head.splitlines()
                lines[0] = f"{method} {path} HTTP/1.1"
                upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + rest)

            client.setblocking(False)
            upstream.setblocking(False)
            conns = [client, upstream]
            while not self._stop.is_set():
                rlist, _, _ = select.select(conns, [], [], 2.0)
                if not rlist:
                    continue
                for s in rlist:
                    other = upstream if s is client else client
                    data = s.recv(16384)
                    if not data:
                        return
                    other.setblocking(True)
                    other.sendall(data)
                    other.setblocking(False)
        except Exception:
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass
        finally:
            for s in (client, upstream):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass


@contextlib.contextmanager
def ios_mint_proxy_session(driver: IosCraneDriver, mint_proxy: str):
    """为真机造号挂载零 MITM 反向隧道代理（auto=每容器换干净住宅IP / direct=走宿主机IP / none=真机直连）。"""
    mode = (mint_proxy or "none").strip()
    if mode.lower() in ("", "none", "off"):
        yield None
        return

    relay = LocalConnectRelay(listen_host="127.0.0.1", listen_port=0)
    port = relay.start()
    orig_plist = driver.read_system_preferences_plist()
    tun: Optional[subprocess.Popen] = None
    try:
        tun = driver.start_reverse_tunnel(port)
        time.sleep(1.5)
        if tun.poll() is not None:
            err = (tun.stderr.read().decode("utf-8", errors="replace") if tun.stderr else "").strip()
            raise RuntimeError(f"SSH 反向隧道启动失败: {err}")
        patched = patch_ios_proxy_plist(orig_plist, "127.0.0.1", port)
        driver.write_system_preferences_plist(patched)
        driver._log(f"已为真机挂载零 MITM 纯 TCP 出口中继: 127.0.0.1:{port} (mode={mode})")

        def _rotate_for_container() -> Optional[str]:
            if mode.lower() == "direct":
                relay.set_upstream(None)
                driver._log("本容器出口: 宿主机直连 (direct)")
                return "direct"
            from doubao_device_manager import resolve_proxy
            resolved = resolve_proxy(mode)
            relay.set_upstream(resolved)
            driver._log(f"本容器已切换独立出口代理: {resolved}")
            return resolved

        yield _rotate_for_container
    finally:
        try:
            driver.write_system_preferences_plist(orig_plist)
            driver._log("已恢复真机原 SystemConfiguration 代理配置")
        except Exception as exc:
            driver._log(f"⚠️ 恢复真机代理配置失败: {exc}")
        if tun is not None:
            try:
                tun.terminate()
                tun.wait(timeout=5)
            except Exception:
                try:
                    tun.kill()
                except Exception:
                    pass
        relay.stop()


# ---------------------------------------------------------------------------
# 4. 本地 Unidbg 验活（普通明文 HTTP/1.1 + /chat/completion）与路线 A 纯本地造号
# ---------------------------------------------------------------------------

def _is_transient_proxy_or_ip_err(detail: str) -> bool:
    low = (detail or "").lower()
    return any(k in low for k in (
        "710022002",
        "response ended prematurely",
        "connection",
        "timed out",
        "timeout",
        "proxy",
        "remote end closed",
        "eof",
    ))


def verify_guest_device(
    device_file: str,
    sign_service: str = "http://127.0.0.1:9999",
    proxy: Optional[str] = None,
    prompt: str = "1+1等于几？只回答数字",
    retry_rotate_proxy: bool = True,
    revive_interaction: bool = False,
    revive_wait_sec: float = 6.0,
) -> Tuple[bool, str]:
    """使用本地 Unidbg 签名服 + 普通明文 /chat/completion 验活游客设备。

    实测表明短效住宅代理池偶发单个脏 IP 触发 710022002 或 SSE 中段断连，并非设备本身失效；
    因此当使用动态代理且 retry_rotate_proxy=True 时，遇瞬态错误/710022002 会先换新出口 IP 重试一次。
    """
    from doubao_chat_complete import DouBaoChat
    from doubao_device_manager import DouBaoDevice, apply_app_profile

    apply_app_profile(os.environ.get("DOUBAO_APP_PROFILE") or "16.3.0")

    def _run_once(skip_sinr: bool = True) -> Tuple[bool, str, Optional[str]]:
        dev = DouBaoDevice(device_file=device_file, sign_service=sign_service, proxy=proxy)
        chat = DouBaoChat(device_or_file=dev, sign_service=sign_service)
        res = chat.chat(prompt, skip_dtrait_sinr=skip_sinr)
        text = str(getattr(res, "text", "") or "").strip()
        err = getattr(res, "error", None)
        err_code = getattr(res, "error_code", None)
        conv_id = getattr(res, "conversation_id", None) or getattr(chat, "conversation_id", None)
        if text and not err and not err_code:
            return True, f"text={text[:40]!r}", conv_id
        return False, f"err={err or err_code or 'empty_reply'}", conv_id

    ok, detail, conv_id = _run_once(skip_sinr=True)
    if ok:
        return True, detail

    # 710022013 为单游客号 ~100 条硬配额耗尽（跨新会话亦不可恢复），直接短路返回以便立即退役
    if is_quota_exhausted_error(detail):
        return False, detail

    # 动态代理脏 IP / 断流时换新出口立刻复测一次
    if retry_rotate_proxy and proxy and _is_transient_proxy_or_ip_err(detail):
        ok2, detail2, conv_id = _run_once(skip_sinr=False)
        if ok2:
            return True, f"{detail2} (rotated_proxy)"
        detail = detail2

    # 可选续活兜底：补发一次 16.3.0 交互 13 项 app_log (request_from=2) 后等待复测
    if revive_interaction and "710022002" in detail:
        from doubao_full_flow import DouBaoFullFlow
        flow = DouBaoFullFlow(sign_service=sign_service, device_file=device_file, proxy=proxy)
        flow.step_interaction_app_log_batch(
            conversation_id=str(conv_id or ""),
            question=prompt,
            request_from=2,
        )
        if revive_wait_sec > 0:
            time.sleep(float(revive_wait_sec))
        ok3, detail3, _ = _run_once(skip_sinr=True)
        if ok3:
            return True, f"{detail3} (revived_rf2)"
        detail = detail3

    return False, detail


def mint_route_a_local_device(
    sign_service: str = "http://127.0.0.1:9999",
    mint_proxy: Optional[str] = "auto",
    interaction_wait_sec: float = 6.0,
    prompt: str = "1+1等于几？只回答数字",
    stats_collect_delay_seconds: Optional[float] = None,
) -> Tuple[Dict[str, Any], bool, str]:
    """路线 A 纯本地无真机造号（16.3.0 单签名服 + 前置 13 项交互 app_log）。

    经 13/13（含 2/2 单服务消融）实测验证：无需物理 iOS 真机、无需每设备 Phase-2 JVM，
    单台常驻 16.3.0 Unidbg 签名服即可在 ~105s 内完成冷注册 + 首聊一次 PASS，并产出 ~20h+ 可复用设备态。
    """
    from doubao_device_manager import apply_app_profile
    from doubao_full_flow import DouBaoFullFlow

    apply_app_profile("16.3.0")
    effective_proxy = None if (not mint_proxy or str(mint_proxy).strip().lower() in ("none", "off", "direct")) else mint_proxy
    flow = DouBaoFullFlow(
        sign_service=sign_service,
        device_file=None,
        proxy=effective_proxy,
        stats_collect_delay_seconds=stats_collect_delay_seconds,
    )
    ok = flow.run_full_flow(
        message=prompt,
        close_after=True,
        mssdk_live_relay=True,
        mssdk_fresh_seed=True,
        interaction_before_chat=True,
        interaction_app_log=True,
        interaction_wait_seconds=float(interaction_wait_sec),
    )
    did = str(getattr(flow.device, "device_id", "") or "").strip()
    iid = str(getattr(flow.device, "install_id", "") or "").strip()
    sse = getattr(flow, "last_sse_result", None)
    text = str(getattr(sse, "text", "") or "").strip() if sse is not None else ""
    err = getattr(sse, "error", None) if sse is not None else "no_sse_result"
    if not did or did == "0" or not iid:
        return {}, False, f"device_register_failed: {err}"

    info = dict(flow.device.device_info or {})
    info["device_id"] = did
    info["install_id"] = iid
    if getattr(flow.device, "device_token", None):
        info["device_token"] = flow.device.device_token
    if getattr(flow.device, "klink_egdi", None):
        info["klink_egdi"] = flow.device.klink_egdi
    if getattr(flow.device, "encrypted_dtrait", None):
        info["encrypted_dtrait"] = flow.device.encrypted_dtrait
    if getattr(flow.device, "x_ms_token", None):
        info["x_ms_token"] = flow.device.x_ms_token
    if getattr(flow.device, "cookie", None):
        info["cookie"] = flow.device.cookie
    info["user_is_login"] = "0"
    info["_route_a_meta"] = {
        "source": "route_a_local_16.3.0",
        "minted_at": time.time(),
        "interaction_wait_sec": float(interaction_wait_sec),
        "first_chat_ok": bool((flow.step_results or {}).get("first_chat_ok")),
        "chat_ok": bool(ok and text and not err),
        "chat_text": text[:60],
    }
    chat_ok = bool(ok and text and not err)
    detail = f"text={text[:40]!r}" if chat_ok else f"err={err or 'empty_reply'}"
    return info, chat_ok, detail


# ---------------------------------------------------------------------------
# 5. CLI 入口（mint / verify / status / acquire / daemon）
# ---------------------------------------------------------------------------

def _fmt_rem(sec: float) -> str:
    if sec <= 0:
        return "0s"
    if sec < 3600:
        return f"{int(sec // 60)}m{int(sec % 60):02d}s"
    return f"{sec / 3600:.1f}h"


def cmd_status(store: GuestPoolStore, as_json: bool = False) -> int:
    now = time.time()
    entries = store.refresh_states(now=now)
    st = store.stats(now=now)
    if as_json:
        print(json.dumps({"stats": st, "entries": entries}, ensure_ascii=False, indent=2))
        return 0
    print(
        f"游客池汇总 ({store.pool_dir}): "
        f"ready={st['ready']} | warming={st['warming']} | cooldown={st['cooldown']} | "
        f"exhausted={st['exhausted']} | expired={st['expired']} | failed={st['failed']} | total={st['total']}"
    )
    if not entries:
        return 0
    print(f"{'device_id':<20} {'status':<10} {'rem_warm':<9} {'rem_ttl':<8} {'uses':<9} {'source':<14} {'last_err'}")
    for e in sorted(entries, key=lambda x: float(x.get("minted_at") or 0), reverse=True):
        rem_w = _fmt_rem(float(e.get("ready_at") or 0) - now) if e.get("status") == "warming" else "-"
        rem_t = _fmt_rem(float(e.get("expires_at") or 0) - now)
        uses_s = f"{int(e.get('use_count') or 0)}/{int(e.get('max_uses') or 0) or 'inf'}"
        print(
            f"{str(e.get('device_id')):<20} {str(e.get('status')):<10} {rem_w:<9} {rem_t:<8} "
            f"{uses_s:<9} {str(e.get('source_host') or ''):<14} "
            f"{str(e.get('last_error') or '')[:40]}"
        )
    return 0


def cmd_verify(
    store: GuestPoolStore,
    sign_service: str,
    proxy: Optional[str],
    device_id: Optional[str] = None,
    force: bool = False,
    retry_rotate_proxy: bool = True,
    revive_interaction: bool = False,
) -> int:
    entries = store.refresh_states()
    if device_id:
        targets = [e for e in entries if e.get("device_id") == device_id]
    elif force:
        targets = [e for e in entries if e.get("status") in ("warming", "cooldown")]
    else:
        targets = store.due_for_verify()
    if not targets:
        print("没有到期待验活的 warming 设备。")
        return 0
    passed = 0
    for e in targets:
        did = e["device_id"]
        print(f"验活 {did} ({e['device_file']}) ...", flush=True)
        try:
            ok, detail = verify_guest_device(
                e["device_file"],
                sign_service=sign_service,
                proxy=proxy,
                retry_rotate_proxy=retry_rotate_proxy,
                revive_interaction=revive_interaction,
            )
        except Exception as exc:
            ok, detail = False, f"exception: {exc}"
        store.mark_verified(did, ok=ok, error=None if ok else detail)
        print(f"  -> {'PASS (ready)' if ok else 'FAIL'} | {detail}", flush=True)
        if ok:
            passed += 1
    print(f"验活完成: {passed}/{len(targets)} 通过")
    return 0 if passed == len(targets) else 1


def cmd_mint_local(args: argparse.Namespace, store: GuestPoolStore) -> int:
    """路线 A 纯本地无真机造号并直接入池（首聊通过即标记为 ready）。"""
    ok_count = 0
    for i in range(int(args.count)):
        print(
            f"\n=== [路线 A 无真机造号] {i + 1}/{args.count} "
            f"(sign={args.sign_service}, proxy={args.mint_proxy}, wait={args.interaction_wait}s) ===",
            flush=True,
        )
        info, chat_ok, detail = mint_route_a_local_device(
            sign_service=args.sign_service,
            mint_proxy=args.mint_proxy,
            interaction_wait_sec=args.interaction_wait,
            prompt=args.message,
        )
        if not info or not info.get("device_id"):
            print(f"❌ 第 {i + 1} 台冷注册失败: {detail}", flush=True)
            continue
        entry = store.add_device(
            device_info=info,
            source_host="route_a_local",
            crane_name="local_16.3.0",
            warmup_sec=0,
            ttl_sec=args.ttl_sec,
            max_uses=getattr(args, "max_uses", DEFAULT_MAX_USES),
        )
        if chat_ok:
            store.mark_verified(entry["device_id"], ok=True)
            ok_count += 1
            print(f"✓ 已入池 (ready): device_id={entry['device_id']} file={entry['device_file']} ({detail})", flush=True)
        else:
            store.mark_verified(entry["device_id"], ok=False, error=detail, retry_delay_sec=30)
            print(f"⚠️ 已入池 (warming/待复验): device_id={entry['device_id']} ({detail})", flush=True)
    print(f"\n路线 A 造号完成: {ok_count}/{args.count} 直接就绪 (ready)")
    return 0 if ok_count > 0 else 1


def cmd_daemon_local(args: argparse.Namespace, store: GuestPoolStore) -> int:
    """路线 A 纯本地无真机游客池守护进程（自动验活 + 自动补号，零真机依赖）。"""
    print(
        f"启动路线 A 无真机游客池守护进程: sign={args.sign_service} "
        f"mint_proxy={args.mint_proxy} target_ready={args.target_ready} "
        f"wait={args.interaction_wait}s interval={args.check_interval}s",
        flush=True,
    )
    while True:
        due = store.due_for_verify()
        for e in due:
            did = e["device_id"]
            try:
                ok, detail = verify_guest_device(
                    e["device_file"],
                    sign_service=args.sign_service,
                    proxy=args.proxy or (None if args.mint_proxy in ("none", "off", "direct") else args.mint_proxy),
                    retry_rotate_proxy=True,
                    revive_interaction=True,
                )
            except Exception as exc:
                ok, detail = False, f"exception: {exc}"
            store.mark_verified(did, ok=ok, error=None if ok else detail)
            print(f"[daemon-local] 验活 {did}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

        st = store.stats()
        active = st["ready"] + st["warming"]
        if active < args.target_ready:
            need = min(args.batch_limit, args.target_ready - active)
            print(
                f"[daemon-local] 水位不足 (ready={st['ready']}, warming={st['warming']}, "
                f"target={args.target_ready})，纯本地补造 {need} 个...",
                flush=True,
            )
            for _ in range(need):
                try:
                    info, chat_ok, detail = mint_route_a_local_device(
                        sign_service=args.sign_service,
                        mint_proxy=args.mint_proxy,
                        interaction_wait_sec=args.interaction_wait,
                        prompt=args.message,
                    )
                    if not info or not info.get("device_id"):
                        print(f"[daemon-local] ⚠️ 补号失败: {detail}", flush=True)
                        break
                    entry = store.add_device(
                        device_info=info,
                        source_host="route_a_local",
                        crane_name="local_16.3.0",
                        warmup_sec=0,
                        ttl_sec=args.ttl_sec,
                        max_uses=getattr(args, "max_uses", DEFAULT_MAX_USES),
                    )
                    if chat_ok:
                        store.mark_verified(entry["device_id"], ok=True)
                        print(f"[daemon-local] ✓ 新游客号就绪 (ready): {entry['device_id']} ({detail})", flush=True)
                    else:
                        store.mark_verified(entry["device_id"], ok=False, error=detail, retry_delay_sec=30)
                        print(f"[daemon-local] ⚠️ 新号入池待复验: {entry['device_id']} ({detail})", flush=True)
                except Exception as exc:
                    print(f"[daemon-local] ⚠️ 补号异常: {exc}", flush=True)
                    break
        time.sleep(max(5, int(args.check_interval)))


def _resolve_host_specs(args: argparse.Namespace) -> List[Dict[str, Any]]:
    raw = getattr(args, "ios_hosts", None) or args.ios_host
    specs = parse_ios_host_specs(raw, default_ssh_port=args.ssh_port, default_xxt_port=args.xxt_port)
    if not specs:
        raise ValueError("未指定任何真机地址（--ios-host 或 --ios-hosts）")
    return specs


def cmd_mint(args: argparse.Namespace, store: GuestPoolStore) -> int:
    host_specs = _resolve_host_specs(args)
    drivers: Dict[str, IosCraneDriver] = {}
    minted: List[Dict[str, Any]] = []
    for i in range(args.count):
        spec = store.pick_next_host(host_specs, max_per_day=args.max_per_device_day)
        if spec is None:
            print(
                f"⚠️ 所有物理真机均已达到 24h 安全造号上限 (max_per_device_day={args.max_per_device_day})，"
                f"提前结束本轮造号（已造 {len(minted)}/{args.count}）。",
                flush=True,
            )
            break
        host = spec["host"]
        drv = drivers.get(host)
        if drv is None:
            drv = IosCraneDriver(
                host=host,
                ssh_user=args.ssh_user,
                ssh_pass=args.ssh_pass,
                ssh_port=spec["ssh_port"],
                xxt_port=spec["xxt_port"],
                bundle_id=args.bundle_id,
            )
            drivers[host] = drv
        print(f"\n=== 造号进度 {i + 1}/{args.count} (设备 {host}:{spec['ssh_port']}) ===", flush=True)
        with ios_mint_proxy_session(drv, args.mint_proxy) as rotate_proxy:
            if rotate_proxy is not None:
                rotate_proxy()
            info, cname = drv.mint_one(
                stay_sec=args.stay_sec,
                first_chat=not args.no_first_chat,
                keep_container=args.keep_container,
                restore_container=args.restore_container,
            )
        entry = store.add_device(
            device_info=info,
            source_host=host,
            crane_name=cname,
            warmup_sec=args.warmup_sec,
            ttl_sec=args.ttl_sec,
            max_uses=getattr(args, "max_uses", DEFAULT_MAX_USES),
        )
        minted.append(entry)
        print(f"✓ 已入池 (warming): device_id={entry['device_id']} file={entry['device_file']}", flush=True)

    if args.wait_verify and minted:
        for e in minted:
            wait_s = max(0.0, float(e["ready_at"]) - time.time())
            if wait_s > 0:
                print(f"⏳ 等待 {e['device_id']} 服务端异步评估生效（还需 {wait_s:.0f}s）...", flush=True)
                time.sleep(wait_s)
            cmd_verify(store, sign_service=args.sign_service, proxy=args.proxy, device_id=e["device_id"], force=True)
    return 0


def cmd_acquire(store: GuestPoolStore, as_json: bool = False, lease_sec: int = 0) -> int:
    entry = store.acquire(lease_sec=lease_sec)
    if not entry:
        if as_json:
            print(json.dumps({"ok": False, "error": "no_ready_guest"}, ensure_ascii=False))
        else:
            print("NO_READY_GUEST", file=sys.stderr)
        return 1
    if as_json:
        print(json.dumps({"ok": True, "entry": entry}, ensure_ascii=False))
    else:
        print(entry["device_file"])
    return 0


def cmd_release(store: GuestPoolStore, device_id: str) -> int:
    entry = store.release(device_id)
    if not entry:
        print(f"NOT_FOUND: {device_id}", file=sys.stderr)
        return 1
    print(f"RELEASED: {device_id} (status={entry.get('status')})")
    return 0


def cmd_retire(store: GuestPoolStore, device_id: str, reason: str = "710022013") -> int:
    entry = store.mark_exhausted(device_id, error=reason)
    if not entry:
        print(f"NOT_FOUND: {device_id}", file=sys.stderr)
        return 1
    print(f"RETIRED: {device_id} (status={entry.get('status')}, reason={reason})")
    return 0


def cmd_daemon(args: argparse.Namespace, store: GuestPoolStore) -> int:
    host_specs = _resolve_host_specs(args)
    drivers: Dict[str, IosCraneDriver] = {}
    print(
        f"启动路线 B 游客池守护进程: hosts={[s['host'] for s in host_specs]} "
        f"target_ready={args.target_ready} max_per_device_day={args.max_per_device_day} "
        f"warmup={args.warmup_sec}s interval={args.check_interval}s",
        flush=True,
    )
    while True:
        # 1) 验活所有到期的 warming 设备
        due = store.due_for_verify()
        for e in due:
            did = e["device_id"]
            try:
                ok, detail = verify_guest_device(e["device_file"], sign_service=args.sign_service, proxy=args.proxy)
            except Exception as exc:
                ok, detail = False, f"exception: {exc}"
            store.mark_verified(did, ok=ok, error=None if ok else detail)
            print(f"[daemon] 验活 {did}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

        # 2) 检查水位并按多机日配额轮转补号
        st = store.stats()
        active = st["ready"] + st["warming"]
        if active < args.target_ready:
            need = min(args.batch_limit, args.target_ready - active)
            print(f"[daemon] 水位不足 (ready={st['ready']}, warming={st['warming']}, target={args.target_ready})，尝试补造 {need} 个...", flush=True)
            for _ in range(need):
                spec = store.pick_next_host(host_specs, max_per_day=args.max_per_device_day)
                if spec is None:
                    print(f"[daemon] 所有真机已达 24h 日配额 ({args.max_per_device_day}/台)，等待次日释放。", flush=True)
                    break
                host = spec["host"]
                drv = drivers.get(host)
                if drv is None:
                    drv = IosCraneDriver(
                        host=host,
                        ssh_user=args.ssh_user,
                        ssh_pass=args.ssh_pass,
                        ssh_port=spec["ssh_port"],
                        xxt_port=spec["xxt_port"],
                        bundle_id=args.bundle_id,
                    )
                    drivers[host] = drv
                try:
                    with ios_mint_proxy_session(drv, args.mint_proxy) as rotate_proxy:
                        if rotate_proxy is not None:
                            rotate_proxy()
                        info, cname = drv.mint_one(
                            stay_sec=args.stay_sec,
                            keep_container=args.keep_container,
                            restore_container=args.restore_container,
                        )
                    entry = store.add_device(
                        device_info=info,
                        source_host=host,
                        crane_name=cname,
                        warmup_sec=args.warmup_sec,
                        ttl_sec=args.ttl_sec,
                        max_uses=getattr(args, "max_uses", DEFAULT_MAX_USES),
                    )
                    print(f"[daemon] ✓ 新游客号入池 ({host}): {entry['device_id']}", flush=True)
                except Exception as exc:
                    print(f"[daemon] ⚠️ 造号失败 ({host}): {exc}", flush=True)
                    break
        time.sleep(max(5, int(args.check_interval)))


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="豆包路线 B 游客池管理器（真机 0 首聊冷启 + 4 分钟异步放行）")
    p.add_argument("--pool-dir", default=str(DEFAULT_POOL_DIR), help="游客池持久化目录")
    sub = p.add_subparsers(dest="cmd", required=True)

    def _add_ios_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--ios-host", default="10.10.10.10", help="单台越狱真机 IP")
        sp.add_argument("--ios-hosts", default=None, help="多台真机轮转列表，逗号分隔，如 10.10.10.10:22,10.10.10.3:1223")
        sp.add_argument("--max-per-device-day", type=int, default=DEFAULT_MAX_PER_DEVICE_DAY, help="单台物理真机 24h 安全造号上限（默认 4，0=不限）")
        sp.add_argument("--ssh-user", default="root")
        sp.add_argument("--ssh-pass", default="alpine")
        sp.add_argument("--ssh-port", type=int, default=22)
        sp.add_argument("--xxt-port", type=int, default=46952)
        sp.add_argument("--bundle-id", default=DEFAULT_BUNDLE_ID)
        sp.add_argument("--stay-sec", type=int, default=DEFAULT_STAY_SEC, help="首聊后前台保活秒数（默认 125s，越过 2 个 60s 周期上报）")
        sp.add_argument("--no-first-chat", action="store_true", help="跳过真机首聊点击（仅对照调试用；2x2 实测需首聊+保活）")
        sp.add_argument("--warmup-sec", type=int, default=DEFAULT_WARMUP_SEC, help="造完后额外等待秒数（默认 10s，首聊+保活 125s 后已即刻放行）")
        sp.add_argument("--ttl-sec", type=int, default=DEFAULT_TTL_SEC, help="游客号有效期秒数（默认 23.5h）")
        sp.add_argument("--max-uses", type=int, default=DEFAULT_MAX_USES, help="单游客号最大使用次数上限（默认 90，0=不限；~100 条会触 710022013 硬配额）")
        sp.add_argument("--keep-container", action="store_true", help="保留临时 Crane 容器（调试用）")
        sp.add_argument("--restore-container", default="DEFAULT", help="造号结束后切回的容器 ID/名称")
        sp.add_argument(
            "--mint-proxy",
            default="auto",
            help="真机造号出口（auto=每容器换独立住宅代理避免单IP配额耗尽，direct=走宿主机出口，none=真机直连）",
        )

    sp_mint = sub.add_parser("mint", help="在真机流水线造新游客号并入池")
    _add_ios_args(sp_mint)
    sp_mint.add_argument("--count", type=int, default=1, help="连续造号数量")
    sp_mint.add_argument("--wait-verify", action="store_true", help="造完后等待满 warmup-sec 并用本地 Unidbg 自动验活")
    sp_mint.add_argument("--sign-service", default="http://127.0.0.1:9999")
    sp_mint.add_argument("--proxy", default=None)

    sp_verify = sub.add_parser("verify", help="用本地 Unidbg 验活到期的 warming 游客号")
    sp_verify.add_argument("--sign-service", default="http://127.0.0.1:9999")
    sp_verify.add_argument("--proxy", default=None)
    sp_verify.add_argument("--device-id", default=None, help="只验活指定 device_id")
    sp_verify.add_argument("--force", action="store_true", help="忽略 ready_at 立即验活全部 warming/cooldown")
    sp_verify.add_argument("--no-retry-rotate-proxy", action="store_true", help="禁用动态代理遇 710022002/断连自动换 IP 重试")
    sp_verify.add_argument("--revive", action="store_true", help="复验遇 710022002 时补发 13 项交互 app_log (request_from=2) 续活")

    def _add_route_a_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--sign-service", default="http://127.0.0.1:9999", help="常驻 16.3.0 Unidbg 签名服务地址")
        sp.add_argument("--mint-proxy", default="auto", help="造号出口代理（auto=住宅代理，direct/none=直连）")
        sp.add_argument("--interaction-wait", type=float, default=6.0, help="前置 13 项交互 app_log 后等待秒数（默认 6s）")
        sp.add_argument("--ttl-sec", type=int, default=DEFAULT_TTL_SEC, help="游客号有效期秒数（默认 23.5h）")
        sp.add_argument("--max-uses", type=int, default=DEFAULT_MAX_USES, help="单游客号最大使用次数上限（默认 90，0=不限）")
        sp.add_argument("--message", default="1+1等于几？只回答数字", help="首聊验活问题")

    sp_mint_local = sub.add_parser("mint-local", help="路线 A 纯本地无真机造号并直接入池 (ready)")
    _add_route_a_args(sp_mint_local)
    sp_mint_local.add_argument("--count", type=int, default=1, help="连续造号数量")

    sp_daemon_local = sub.add_parser("daemon-local", help="路线 A 纯本地无真机游客池守护进程（零真机自动补号+验活）")
    _add_route_a_args(sp_daemon_local)
    sp_daemon_local.add_argument("--target-ready", type=int, default=5, help="目标活跃水位（ready + warming）")
    sp_daemon_local.add_argument("--batch-limit", type=int, default=3, help="单轮最多连续补号数量")
    sp_daemon_local.add_argument("--check-interval", type=int, default=30, help="巡检间隔秒数")
    sp_daemon_local.add_argument("--proxy", default=None, help="验活出口代理（默认复用 --mint-proxy）")

    sp_status = sub.add_parser("status", help="查看游客池各状态水位与明细")
    sp_status.add_argument("--json", action="store_true")

    sp_acq = sub.add_parser("acquire", help="原子领取一个 ready 游客设备 JSON 路径")
    sp_acq.add_argument("--json", action="store_true")
    sp_acq.add_argument("--lease-sec", type=int, default=0, help="单设备单飞租约秒数（并发场景建议传 30~60 防止同号 SSE 串话）")

    sp_rel = sub.add_parser("release", help="提前释放已领取设备的单飞租约")
    sp_rel.add_argument("--device-id", required=True)

    sp_ret = sub.add_parser("retire", help="将触达 710022013 硬配额上限的游客号直接标记退役 (exhausted)")
    sp_ret.add_argument("--device-id", required=True)
    sp_ret.add_argument("--reason", default="710022013")

    sp_daemon = sub.add_parser("daemon", help="长期守护维护游客池水位（自动验活 + 自动补号）")
    _add_ios_args(sp_daemon)
    sp_daemon.add_argument("--target-ready", type=int, default=5, help="目标活跃水位（ready + warming）")
    sp_daemon.add_argument("--batch-limit", type=int, default=3, help="单轮最多连续补号数量")
    sp_daemon.add_argument("--check-interval", type=int, default=30, help="巡检间隔秒数")
    sp_daemon.add_argument("--sign-service", default="http://127.0.0.1:9999")
    sp_daemon.add_argument("--proxy", default=None)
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
            retry_rotate_proxy=not getattr(args, "no_retry_rotate_proxy", False),
            revive_interaction=bool(getattr(args, "revive", False)),
        )
    if args.cmd == "mint":
        return cmd_mint(args, store)
    if args.cmd == "mint-local":
        return cmd_mint_local(args, store)
    if args.cmd == "acquire":
        return cmd_acquire(store, as_json=args.json, lease_sec=args.lease_sec)
    if args.cmd == "release":
        return cmd_release(store, device_id=args.device_id)
    if args.cmd == "retire":
        return cmd_retire(store, device_id=args.device_id, reason=args.reason)
    if args.cmd == "daemon":
        return cmd_daemon(args, store)
    if args.cmd == "daemon-local":
        return cmd_daemon_local(args, store)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
