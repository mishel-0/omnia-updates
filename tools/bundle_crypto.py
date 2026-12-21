#!/usr/bin/env python3
"""Encrypt/decrypt the Omnia source bundle for CI.

Source stays private: the bundle in this public repo is encrypted to
Mishel's Ed25519 update public key (converted to X25519, libsodium
style). Only the signing seed -- held as the Actions secret
OMNIA_UPDATE_SIGNING_SEED_HEX -- can decrypt it, inside the CI job.
The seed is never printed or written to disk here.

Construction: ephemeral X25519 -> HKDF-SHA256 -> SHAKE256 keystream
(unique ephemeral key per bundle) + HMAC-SHA256 encrypt-then-MAC.
Stdlib only.
"""
import base64
import hashlib
import hmac
import os
import sys

P = 2**255 - 19
A24 = 121665  # (486662 - 2) / 4


def x25519(scalar_bytes: bytes, u: int) -> bytes:
    k = bytearray(scalar_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        kt = (n >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, P - 2, P) % P
    return result.to_bytes(32, "little")


def ed_pub_to_x25519_u(pub: bytes) -> int:
    y = int.from_bytes(pub, "little") & (2**255 - 1)
    return (1 + y) * pow(1 - y, P - 2, P) % P


def seed_to_x25519_scalar(seed: bytes) -> bytes:
    return hashlib.sha512(seed).digest()[:32]


def _keys(shared: bytes, eph_pub: bytes):
    prk = hmac.new(b"omnia-bundle-v1", shared, hashlib.sha256).digest()
    enc_key = hmac.new(prk, b"enc" + eph_pub, hashlib.sha256).digest()
    mac_key = hmac.new(prk, b"mac" + eph_pub, hashlib.sha256).digest()
    return enc_key, mac_key


def encrypt(data: bytes, ed_pub_hex: str) -> bytes:
    recipient_u = ed_pub_to_x25519_u(bytes.fromhex(ed_pub_hex))
    eph_scalar = os.urandom(32)
    eph_pub = x25519(eph_scalar, 9)
    shared = x25519(eph_scalar, recipient_u)
    if shared == b"\x00" * 32:
        raise ValueError("bad recipient key")
    enc_key, mac_key = _keys(shared, eph_pub)
    keystream = hashlib.shake_256(enc_key).digest(len(data))
    ct = bytes(a ^ b for a, b in zip(data, keystream))
    tag = hmac.new(mac_key, eph_pub + ct, hashlib.sha256).digest()
    return b"OMNIABND1" + eph_pub + tag + ct


def decrypt(blob: bytes, seed_hex: str) -> bytes:
    if not blob.startswith(b"OMNIABND1"):
        raise ValueError("bad bundle magic")
    eph_pub, tag, ct = blob[9:41], blob[41:73], blob[73:]
    scalar = seed_to_x25519_scalar(bytes.fromhex(seed_hex.strip()))
    shared = x25519(scalar, int.from_bytes(eph_pub, "little"))
    if shared == b"\x00" * 32:
        raise ValueError("bad ephemeral key")
    enc_key, mac_key = _keys(shared, eph_pub)
    expect = hmac.new(mac_key, eph_pub + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise ValueError("bundle MAC mismatch (wrong seed or tampered)")
    keystream = hashlib.shake_256(enc_key).digest(len(ct))
    return bytes(a ^ b for a, b in zip(ct, keystream))


def main() -> int:
    cmd = sys.argv[1]
    if cmd == "encrypt":
        # encrypt <in> <out.b64> <ed_pub_hex>
        data = open(sys.argv[2], "rb").read()
        blob = encrypt(data, sys.argv[4])
        open(sys.argv[3], "wb").write(base64.b64encode(blob))
        print(f"encrypted {len(data)} -> {len(blob)} bytes")
    elif cmd == "decrypt-chunks":
        # decrypt-chunks <chunk...> <out>; seed from env only
        seed = os.environ.get("OMNIA_UPDATE_SIGNING_SEED_HEX", "")
        if not seed:
            sys.exit("error: OMNIA_UPDATE_SIGNING_SEED_HEX not set")
        b64 = b"".join(open(p, "rb").read() for p in sys.argv[2:-1])
        data = decrypt(base64.b64decode(b64), seed)
        open(sys.argv[-1], "wb").write(data)
        print(f"decrypted {len(data)} bytes")
    else:
        sys.exit("usage: encrypt|decrypt-chunks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
