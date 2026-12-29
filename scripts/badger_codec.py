#!/usr/bin/env python3
"""
Badger v3.0 payload codec (Grace 16.0.0 iOS) — 100% pure-Python stdlib implementation.

Wire format (Base64-encoded):
    wire = ChaCha20(key, counter=5, nonce, plaintext_json || u32_le(MurmurHash3_x86_32(plaintext_json, 0x1313abcd))) || nonce

Key derivation (sub_100fc2678 -> sub_100fc5ab4):
    IKM  = 32-byte static secret from sub_100ff8844
    salt = nonce (12 bytes, tail of wire)
    info = device_id.encode("ascii") + hw_machine.encode("ascii") + struct.pack("<I", sid)
           # e.g. b"3541997363421228" + b"iPhone13,2" + u32_le(23)
    key  = HKDF-SHA256(ikm=IKM, salt=nonce, info=info, length=32)

Cipher (sub_101027910 -> sub_100fddb88 / sub_10108fb7c / sub_101090340):
    Standard RFC 8439 ChaCha20 (20 rounds, sigma="expand 32-byte k", initial block counter=5).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import sys

BADGER_HKDF_IKM = bytes.fromhex(
    "cf161dd10e8e358182be7eab2f43ba2c701be4120c01c248be320e405c67f41a"
)
BADGER_MURMUR3_SEED = 0x1313ABCD
BADGER_CHACHA20_COUNTER = 5


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def murmur3_x86_32(data: bytes, seed: int = BADGER_MURMUR3_SEED) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h1 = seed & 0xFFFFFFFF
    nblocks = len(data) // 4
    for i in range(nblocks):
        k1 = struct.unpack_from("<I", data, i * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = _rotl32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= len(data)
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    t = b""
    okm = bytearray()
    i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm.extend(t)
        i += 1
    return bytes(okm[:length])


def _chacha20_qr(x: list, a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = BADGER_CHACHA20_COUNTER) -> bytes:
    const4 = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    out = bytearray()
    for blk in range((len(data) + 63) // 64):
        state = list(const4) + list(key_words) + [(counter + blk) & 0xFFFFFFFF] + list(nonce_words)
        x = list(state)
        for _ in range(10):
            _chacha20_qr(x, 0, 4, 8, 12)
            _chacha20_qr(x, 1, 5, 9, 13)
            _chacha20_qr(x, 2, 6, 10, 14)
            _chacha20_qr(x, 3, 7, 11, 15)
            _chacha20_qr(x, 0, 5, 10, 15)
            _chacha20_qr(x, 1, 6, 11, 12)
            _chacha20_qr(x, 2, 7, 8, 13)
            _chacha20_qr(x, 3, 4, 9, 14)
        ks = struct.pack("<16I", *((x[i] + state[i]) & 0xFFFFFFFF for i in range(16)))
        chunk = data[blk * 64 : (blk + 1) * 64]
        out.extend(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def derive_session_key(
    nonce: bytes,
    device_id: str = "",
    hw_machine: str = "iPhone13,2",
    sid: int = 23,
) -> bytes:
    if len(nonce) != 12:
        raise ValueError(f"Expected 12-byte nonce, got {len(nonce)}")
    info = device_id.encode("ascii") + hw_machine.encode("ascii") + struct.pack("<I", sid)
    return hkdf_sha256(BADGER_HKDF_IKM, nonce, info, 32)


def encrypt_wire(
    plaintext: bytes,
    device_id: str = "",
    hw_machine: str = "iPhone13,2",
    sid: int = 23,
    nonce: bytes | None = None,
) -> bytes:
    if nonce is None:
        nonce = os.urandom(12)
    h = murmur3_x86_32(plaintext, BADGER_MURMUR3_SEED)
    key = derive_session_key(nonce, device_id=device_id, hw_machine=hw_machine, sid=sid)
    ct = chacha20_xor(key, nonce, plaintext + struct.pack("<I", h), counter=BADGER_CHACHA20_COUNTER)
    return ct + nonce


def decrypt_wire(
    wire: bytes,
    device_id: str = "",
    hw_machine: str = "iPhone13,2",
    sid: int = 23,
) -> tuple[bytes, bool, int, int]:
    if len(wire) < 16:
        raise ValueError(f"Wire payload too short: {len(wire)}B")
    ct, nonce = wire[:-12], wire[-12:]
    key = derive_session_key(nonce, device_id=device_id, hw_machine=hw_machine, sid=sid)
    dec = chacha20_xor(key, nonce, ct, counter=BADGER_CHACHA20_COUNTER)
    plaintext, stored_hash = dec[:-4], struct.unpack("<I", dec[-4:])[0]
    calc_hash = murmur3_x86_32(plaintext, BADGER_MURMUR3_SEED)
    return plaintext, (stored_hash == calc_hash), stored_hash, calc_hash


def encrypt_b64(
    plaintext: bytes,
    device_id: str = "",
    hw_machine: str = "iPhone13,2",
    sid: int = 23,
    nonce: bytes | None = None,
) -> str:
    return base64.b64encode(
        encrypt_wire(plaintext, device_id=device_id, hw_machine=hw_machine, sid=sid, nonce=nonce)
    ).decode("ascii")


def decrypt_b64(
    b64_text: str,
    device_id: str = "",
    hw_machine: str = "iPhone13,2",
    sid: int = 23,
) -> tuple[bytes, bool, int, int]:
    wire = base64.b64decode(b64_text.strip())
    return decrypt_wire(wire, device_id=device_id, hw_machine=hw_machine, sid=sid)


def _format_decrypted_output(out_str: str, pretty: bool) -> str:
    if not pretty:
        return out_str
    try:
        return json.dumps(json.loads(out_str), ensure_ascii=False, indent=2)
    except json.JSONDecodeError:
        return out_str


def run_self_test(
    device_id: str = "",
    hw_machine: str = "iPhone13,2",
    sid: int = 23,
) -> bool:
    """内置自包含加解密往返测试向量（不依赖外部 /tmp 文件）。"""
    effective_did = device_id or "3541997363421228"
    vectors = [
        (
            b'{"fts":{"1003":{"0":"-1"},"1012":109,"1014":"0"},"sid":23,"signal":1797169688123}',
            bytes.fromhex("00112233445566778899aabb"),
            effective_did,
            hw_machine,
            sid,
        ),
        (
            '{"msg":"豆包Badger编解码自测","empty":"","arr":[1,2,3]}'.encode("utf-8"),
            bytes.fromhex("deadbeefcafebabe01020304"),
            device_id,
            hw_machine,
            sid,
        ),
        (
            b"x" * 200,
            bytes.fromhex("0102030405060708090a0b0c"),
            "1000000000000001",
            "iPhone15,2",
            23,
        ),
    ]
    for idx, (plain, nonce, did, hw, vec_sid) in enumerate(vectors, start=1):
        wire = encrypt_wire(plain, device_id=did, hw_machine=hw, sid=vec_sid, nonce=nonce)
        dec, ok, sh, ch = decrypt_wire(wire, device_id=did, hw_machine=hw, sid=vec_sid)
        re_wire = encrypt_wire(plain, device_id=did, hw_machine=hw, sid=vec_sid, nonce=wire[-12:])
        assert dec == plain and ok and sh == ch and re_wire == wire, f"Vec#{idx} wire roundtrip failed!"

        b64_text = encrypt_b64(plain, device_id=did, hw_machine=hw, sid=vec_sid, nonce=nonce)
        dec_b64, ok_b64, sh_b64, ch_b64 = decrypt_b64(b64_text, device_id=did, hw_machine=hw, sid=vec_sid)
        assert dec_b64 == plain and ok_b64 and sh_b64 == ch_b64, f"Vec#{idx} b64 roundtrip failed!"

        # 篡改 1 字节密文必须触发校验失败
        tampered = bytearray(wire)
        tampered[0] ^= 0x01
        _, ok_tampered, _, _ = decrypt_wire(bytes(tampered), device_id=did, hw_machine=hw, sid=vec_sid)
        assert not ok_tampered, f"Vec#{idx} tamper check failed!"

        # 错误 device_id 必须触发校验失败
        _, ok_wrong_did, _, _ = decrypt_wire(wire, device_id=f"{did}_wrong", hw_machine=hw, sid=vec_sid)
        assert not ok_wrong_did, f"Vec#{idx} wrong device_id check failed!"

        print(f"[OK] Vec#{idx}: wire={len(wire)}B plain={len(plain)}B hash=0x{sh:08x} exact_roundtrip=True")
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description="Badger v3.0 payload decrypt/encrypt tool")
    ap.add_argument("mode", choices=["decrypt", "encrypt", "self-test"])
    ap.add_argument("input", nargs="?", help="Base64 string or file path (for decrypt/encrypt)")
    ap.add_argument("--device-id", default="", help="Device ID (did) included in HKDF info (e.g. 3541997363421228)")
    ap.add_argument("--hw-machine", default="iPhone13,2", help="Hardware machine string (default: iPhone13,2)")
    ap.add_argument("--sid", type=int, default=23, help="Badger scene ID (default: 23)")
    ap.add_argument("--pretty", action="store_true", help="Pretty-print decrypted JSON")
    args = ap.parse_args()

    if args.mode == "self-test":
        run_self_test(device_id=args.device_id, hw_machine=args.hw_machine, sid=args.sid)
        return 0

    if not args.input:
        data = sys.stdin.read().strip()
    elif os.path.isfile(args.input):
        with open(args.input, "rb") as fp:
            raw = fp.read()
        if args.mode == "decrypt":
            try:
                data = raw.decode("ascii").strip()
            except UnicodeDecodeError:
                dec, ok, sh, ch = decrypt_wire(
                    raw, device_id=args.device_id, hw_machine=args.hw_machine, sid=args.sid
                )
                print(f"# hash_ok={ok} stored=0x{sh:08x} calc=0x{ch:08x}", file=sys.stderr)
                out_str = dec.decode("utf-8", "replace")
                print(_format_decrypted_output(out_str, args.pretty))
                return 0 if ok else 2
        else:
            print(encrypt_b64(raw, device_id=args.device_id, hw_machine=args.hw_machine, sid=args.sid))
            return 0
    else:
        data = args.input

    if args.mode == "decrypt":
        dec, ok, sh, ch = decrypt_b64(
            data, device_id=args.device_id, hw_machine=args.hw_machine, sid=args.sid
        )
        print(f"# hash_ok={ok} stored=0x{sh:08x} calc=0x{ch:08x}", file=sys.stderr)
        out_str = dec.decode("utf-8", "replace")
        print(_format_decrypted_output(out_str, args.pretty))
        return 0 if ok else 2
    else:
        print(encrypt_b64(data.encode("utf-8"), device_id=args.device_id, hw_machine=args.hw_machine, sid=args.sid))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
