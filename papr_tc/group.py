"""Prime-order group backend.

Primary backend: BLS12-381 G1 through the `py_arkworks_bls12381` wheel
(pip install py_arkworks_bls12381; wheels exist for Windows, Linux, macOS).
Fallback backend (no extra package): the order-q subgroup of the 2048-bit
MODP group 14 (RFC 3526). The fallback is much slower and only meant to keep
the code runnable everywhere; timings in the paper use the primary backend.

All scalars are Python ints modulo `ORDER`.
"""
import hashlib
import secrets

try:  # primary backend
    from py_arkworks_bls12381 import G1Point, Scalar  # type: ignore
    BACKEND = "bls12-381-g1 (arkworks)"
    ORDER = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
    ELEMENT_BYTES = 48  # compressed G1 point
    SCALAR_BYTES = 32

    def _sc(x: int):
        return Scalar(x % ORDER)

    class Elem:
        __slots__ = ("p",)

        def __init__(self, p):
            self.p = p

        def __mul__(self, other):  # group operation
            return Elem(self.p + other.p)

        def __truediv__(self, other):
            return Elem(self.p - other.p)

        def __pow__(self, e: int):
            return Elem(self.p * _sc(e))

        def __eq__(self, other):
            return self.p == other.p

        def __hash__(self):
            return hash(self.p.to_compressed_bytes())

        def to_bytes(self) -> bytes:
            return bytes(self.p.to_compressed_bytes())

    G = Elem(G1Point())
    IDENTITY = Elem(G1Point.identity())

    def hash_to_group(tag: bytes) -> "Elem":
        return Elem(G1Point.hash_to_curve(b"PAPR-TC-V01", tag))

    def multiexp(bases, exps):
        if not bases:
            return IDENTITY
        pts = [b.p for b in bases]
        scs = [_sc(e) for e in exps]
        return Elem(G1Point.multiexp_unchecked(pts, scs))

except Exception:  # fallback backend
    BACKEND = "modp-2048 subgroup (fallback)"
    _P = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
    ORDER = (_P - 1) // 2
    ELEMENT_BYTES = 256
    SCALAR_BYTES = 256

    class Elem:
        __slots__ = ("v",)

        def __init__(self, v):
            self.v = v % _P

        def __mul__(self, other):
            return Elem(self.v * other.v)

        def __truediv__(self, other):
            return Elem(self.v * pow(other.v, -1, _P))

        def __pow__(self, e: int):
            return Elem(pow(self.v, e % ORDER, _P))

        def __eq__(self, other):
            return self.v == other.v

        def __hash__(self):
            return hash(self.v)

        def to_bytes(self) -> bytes:
            return self.v.to_bytes(256, "big")

    G = Elem(4)  # 4 = 2^2 generates the order-q subgroup
    IDENTITY = Elem(1)

    def hash_to_group(tag: bytes) -> "Elem":
        h = int.from_bytes(hashlib.sha512(b"PAPR-TC-V01" + tag).digest() * 4, "big")
        return Elem(pow(h % _P, 2, _P))

    def multiexp(bases, exps):
        acc = IDENTITY
        for b, e in zip(bases, exps):
            acc = acc * (b ** e)
        return acc


H = hash_to_group(b"pedersen-h")


def rand_scalar(rng=None) -> int:
    if rng is not None:
        return rng.randrange(1, ORDER)
    return secrets.randbelow(ORDER - 1) + 1


def hash_to_scalar(*parts) -> int:
    h = hashlib.sha512()
    for p in parts:
        if isinstance(p, Elem):
            p = p.to_bytes()
        elif isinstance(p, int):
            p = p.to_bytes((p.bit_length() + 8) // 8 or 1, "big", signed=False)
        elif isinstance(p, str):
            p = p.encode()
        h.update(len(p).to_bytes(4, "big"))
        h.update(p)
    return int.from_bytes(h.digest(), "big") % ORDER


def inv(x: int) -> int:
    return pow(x % ORDER, -1, ORDER)
