"""Cryptographic primitives: tagged hashing, Bech32m addresses and the signature-scheme registry.

Crypto agility: every key carries a one-byte scheme ID, and an address commits to
(scheme ID, public key). New schemes are added by activating a reserved ID, and existing
coins never have to move to keep working.

Backends: signing and verification use `pqcrypto` (Rust implementations of FIPS 204/205).
Deterministic key derivation uses `dilithium-py` (FIPS 204 KeyGen_internal) and
`slh_keygen` (FIPS 205). The two ML-DSA implementations are cross-checked in the tests.
"""
import hashlib
from dataclasses import dataclass, field

from dilithium_py.ml_dsa import ML_DSA_44 as _REF44, ML_DSA_65 as _REF65, ML_DSA_87 as _REF87
from pqcrypto.sign import ml_dsa_44 as _ml44, ml_dsa_65 as _ml65, ml_dsa_87 as _ml87
from pqcrypto.sign import slh_dsa_shake_128s as _slh128s

from . import params, slh_keygen
from .encoding import varint


# ------------------------------------------------------------------ hashing
def sha3(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def tagged_hasher(tag: str):
    """SHA3-256 pre-loaded with a domain-separation tag."""
    t = tag.encode()
    h = hashlib.sha3_256()
    h.update(bytes([len(t)]))
    h.update(t)
    return h


def tagged_hash(tag: str, *parts: bytes) -> bytes:
    """Domain-separated SHA3-256. Callers pass parts that are fixed-size or self-delimiting."""
    h = tagged_hasher(tag)
    for p in parts:
        h.update(p)
    return h.digest()


CHAIN_ID_PREFIX = varint(len(params.CHAIN_ID)) + params.CHAIN_ID


# ------------------------------------------------------------------ signature schemes
SIG_CONTEXT = b"HLV/tx/v1"        # FIPS 204/205 context string: binds signatures to Halvane txs


def _derive_slh(seed: bytes):
    material = hashlib.shake_256(b"HLV/slh-dsa-seed" + seed).digest(48)
    sk, pk = slh_keygen.keygen_internal(material[:16], material[16:32], material[32:])
    return pk, sk


@dataclass(frozen=True)
class Scheme:
    id: int
    name: str
    family: str                 # "lattice" or "hash"
    nist_category: int
    pk_len: int
    sig_len: int
    active: bool
    backend: object = field(default=None, repr=False)
    derive: object = field(default=None, repr=False)

    def keygen(self, seed: bytes):
        """Deterministic key pair from a 32-byte seed. Returns (public_key, secret_key)."""
        if not self.active:
            raise ValueError(f"{self.name} is not active")
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        return self.derive(seed)

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        return self.backend.sign(secret_key, message, context=SIG_CONTEXT)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if not self.active or len(public_key) != self.pk_len or len(signature) != self.sig_len:
            return False
        try:
            self.backend.verify(public_key, message, signature, context=SIG_CONTEXT)
            return True
        except Exception:
            return False


ML_DSA_44, ML_DSA_65, ML_DSA_87 = 0x01, 0x02, 0x03
SLH_DSA_SHAKE_128S = 0x11
FN_DSA_512, FN_DSA_1024 = 0x21, 0x22      # reserved until NIST publishes FIPS 206

SCHEMES = {
    ML_DSA_44: Scheme(ML_DSA_44, "ML-DSA-44", "lattice", 2, 1312, 2420, True, _ml44, _REF44.key_derive),
    ML_DSA_65: Scheme(ML_DSA_65, "ML-DSA-65", "lattice", 3, 1952, 3309, True, _ml65, _REF65.key_derive),
    ML_DSA_87: Scheme(ML_DSA_87, "ML-DSA-87", "lattice", 5, 2592, 4627, True, _ml87, _REF87.key_derive),
    SLH_DSA_SHAKE_128S: Scheme(SLH_DSA_SHAKE_128S, "SLH-DSA-SHAKE-128s", "hash", 1, 32, 7856, True,
                               _slh128s, _derive_slh),
    FN_DSA_512: Scheme(FN_DSA_512, "FN-DSA-512", "lattice", 1, 897, 666, False),
    FN_DSA_1024: Scheme(FN_DSA_1024, "FN-DSA-1024", "lattice", 5, 1793, 1280, False),
}
DEFAULT_SCHEME = ML_DSA_44


def get_scheme(scheme_id: int) -> Scheme:
    s = SCHEMES.get(scheme_id)
    if s is None or not s.active:
        raise ValueError(f"unknown or inactive signature scheme 0x{scheme_id:02x}")
    return s


def scheme_by_name(name: str) -> Scheme:
    for s in SCHEMES.values():
        if s.name.lower() == name.lower() and s.active:
            return s
    raise ValueError(f"unknown signature scheme {name!r}")


# ------------------------------------------------------------------ Bech32m (BIP-350)
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


def _polymod(values):
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for b in data:
        acc = (acc << frombits) | b
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return out


def bech32m_encode(hrp: str, payload: bytes) -> str:
    data = _convertbits(payload, 8, 5)
    pm = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ _BECH32M_CONST
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + checksum)


def bech32m_decode(addr: str):
    """Returns (hrp, payload) or None. Only the canonical lowercase spelling is accepted."""
    if not isinstance(addr, str) or len(addr) > 120 or addr != addr.lower():
        return None
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr):
        return None
    hrp, rest = addr[:pos], addr[pos + 1:]
    if any(c not in _CHARSET for c in rest):
        return None
    data = [_CHARSET.find(c) for c in rest]
    if _polymod(_hrp_expand(hrp) + data) != _BECH32M_CONST:
        return None
    payload = _convertbits(data[:-6], 5, 8, pad=False)
    return None if payload is None else (hrp, bytes(payload))


# ------------------------------------------------------------------ addresses
ADDRESS_VERSION = 1               # v1: single key; payload = version || H(scheme_id || public_key)
ADDRESS_PAYLOAD_LEN = 33


def address_payload(scheme_id: int, public_key: bytes) -> bytes:
    return bytes([ADDRESS_VERSION]) + tagged_hash("HLV/key", bytes([scheme_id]), public_key)


def is_address_payload(payload: bytes) -> bool:
    return len(payload) == ADDRESS_PAYLOAD_LEN and payload[0] == ADDRESS_VERSION


def encode_address(payload: bytes) -> str:
    return bech32m_encode(params.HRP, payload)


def decode_address(addr: str) -> bytes:
    d = bech32m_decode(addr)
    if d is None or d[0] != params.HRP or not is_address_payload(d[1]):
        raise ValueError("invalid address (check for typos and the network prefix)")
    return d[1]


def is_valid_address(addr: str) -> bool:
    try:
        decode_address(addr)
        return True
    except ValueError:
        return False
