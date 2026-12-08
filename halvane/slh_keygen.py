"""Deterministic SLH-DSA-SHAKE-128s key generation (FIPS 205, Algorithm 18).

Signing and verification use an optimized library; this module only exists so that hash-based
keys can be derived from a wallet's recovery phrase. It computes PK.root, the root of the top
XMSS tree, from (SK.seed, SK.prf, PK.seed). The test suite checks the result end to end: keys
derived here must produce signatures that the library verifies.
"""
import hashlib

N = 16           # security parameter (bytes)
HP = 9           # height of each XMSS tree (h')
D = 7            # hypertree layers
W = 16           # Winternitz parameter
WOTS_LEN = 35    # len1 (32) + len2 (3)

WOTS_HASH, WOTS_PK, TREE, WOTS_PRF = 0, 1, 2, 5


def _h(pk_seed: bytes, adrs: bytearray, data: bytes) -> bytes:
    # F, H, T_l and PRF all instantiate SHAKE256(PK.seed || ADRS || data) truncated to n bytes.
    return hashlib.shake_256(pk_seed + bytes(adrs) + data).digest(N)


def _set(adrs: bytearray, start: int, value: int, width: int = 4):
    adrs[start:start + width] = value.to_bytes(width, "big")


def _set_type_and_clear(adrs: bytearray, adrs_type: int):
    _set(adrs, 16, adrs_type)
    adrs[20:32] = bytes(12)


def _wots_pk_gen(sk_seed: bytes, pk_seed: bytes, adrs: bytearray) -> bytes:
    keypair = adrs[20:24]
    sk_adrs = bytearray(adrs)
    _set_type_and_clear(sk_adrs, WOTS_PRF)
    sk_adrs[20:24] = keypair
    tops = []
    for i in range(WOTS_LEN):
        _set(sk_adrs, 24, i)
        x = _h(pk_seed, sk_adrs, sk_seed)            # PRF(PK.seed, SK.seed, ADRS)
        _set(adrs, 24, i)                            # chain address
        for j in range(W - 1):
            _set(adrs, 28, j)                        # hash address
            x = _h(pk_seed, adrs, x)
        tops.append(x)
    pk_adrs = bytearray(adrs)
    _set_type_and_clear(pk_adrs, WOTS_PK)
    pk_adrs[20:24] = keypair
    return _h(pk_seed, pk_adrs, b"".join(tops))


def _xmss_node(sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: bytearray) -> bytes:
    if z == 0:
        _set_type_and_clear(adrs, WOTS_HASH)
        _set(adrs, 20, i)                            # key pair address
        return _wots_pk_gen(sk_seed, pk_seed, adrs)
    left = _xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    right = _xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    _set_type_and_clear(adrs, TREE)
    _set(adrs, 24, z)                                # tree height
    _set(adrs, 28, i)                                # tree index
    return _h(pk_seed, adrs, left + right)


def keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes):
    """Returns (secret_key, public_key) in FIPS 205 encoding."""
    if not (len(sk_seed) == len(sk_prf) == len(pk_seed) == N):
        raise ValueError("seeds must be 16 bytes each")
    adrs = bytearray(32)
    _set(adrs, 0, D - 1)                             # layer address of the top tree
    root = _xmss_node(sk_seed, 0, HP, pk_seed, adrs)
    return sk_seed + sk_prf + pk_seed + root, pk_seed + root
