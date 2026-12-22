"""ECDSA on secp256k1 for this classroom game only, in plain Python.

The curve points use affine coordinates and Python's own whole numbers. This is slow next to a
real library, and it makes no attempt to hide its timing. Do not sign anything real with it.
P-256 is here only so that the tests can check this code against the published RFC 6979 values.
"""

import hashlib
import hmac
from collections import namedtuple

Curve = namedtuple("Curve", "name p a b n gx gy")

SECP256K1 = Curve(
    "secp256k1",
    p=2**256 - 2**32 - 977,
    a=0,
    b=7,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

P256 = Curve(
    "P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _add(curve, first, second):
    """Add two points. None is the point at infinity."""
    if first is None:
        return second
    if second is None:
        return first
    (x1, y1), (x2, y2) = first, second
    p = curve.p
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        slope = (3 * x1 * x1 + curve.a) * pow(2 * y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    return x3, (slope * (x1 - x3) - y1) % p


def multiply(curve, k, point=None):
    """k times a point (by default the generator G), by doubling and adding."""
    point = (curve.gx, curve.gy) if point is None else point
    result = None
    for bit in bin(k)[2:]:
        result = _add(curve, result, result)
        if bit == "1":
            result = _add(curve, result, point)
    return result


def public_key(curve, d):
    """The public key d*G as 65 bytes: 04, then x and y with 32 bytes each."""
    x, y = multiply(curve, d)
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def digest_to_int(curve, digest):
    """The hash of a message as a number below n (the bits2int of RFC 6979, then mod n)."""
    value = int.from_bytes(digest, "big")
    extra = len(digest) * 8 - curve.n.bit_length()
    return (value >> extra if extra > 0 else value) % curve.n


def rfc6979_nonce(curve, d, digest):
    """The nonce k of RFC 6979, section 3.2, with HMAC-SHA-256."""
    size = (curve.n.bit_length() + 7) // 8
    secret = d.to_bytes(size, "big")
    hashed = digest_to_int(curve, digest).to_bytes(size, "big")

    def mac(key, *parts):
        return hmac.new(key, b"".join(parts), hashlib.sha256).digest()

    v, k = b"\x01" * 32, b"\x00" * 32
    k = mac(k, v, b"\x00", secret, hashed)
    v = mac(k, v)
    k = mac(k, v, b"\x01", secret, hashed)
    v = mac(k, v)
    while True:
        t = b""
        while len(t) < size:
            v = mac(k, v)
            t += v
        candidate = digest_to_int_unreduced(curve, t[:size])
        if 0 < candidate < curve.n:
            return candidate
        k = mac(k, v, b"\x00")
        v = mac(k, v)


def digest_to_int_unreduced(curve, data):
    """bits2int of RFC 6979: the leftmost bits of the data as a number, not reduced mod n."""
    value = int.from_bytes(data, "big")
    extra = len(data) * 8 - curve.n.bit_length()
    return value >> extra if extra > 0 else value


def sign(curve, d, message, nonce):
    """Sign a text message. nonce(digest) gives k. Returns (h, r, s) as numbers."""
    digest = hashlib.sha256(message.encode("utf-8")).digest()
    h = digest_to_int(curve, digest)
    for _ in range(8):
        k = nonce(digest)
        if not 0 < k < curve.n:
            continue
        r = multiply(curve, k)[0] % curve.n
        s = pow(k, -1, curve.n) * (h + r * d) % curve.n
        if r and s:
            return h, r, s
    raise RuntimeError("could not make a valid signature")
