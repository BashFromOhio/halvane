"""`halvane bench`: signature speed, transaction sizes and throughput on this machine."""
import json
import time

from . import crypto, params
from .tx import KEY_INCLUDED, KEY_REGISTERED, Transaction


def _timeit(fn, seconds=0.5):
    n, start = 0, time.perf_counter()
    while time.perf_counter() - start < seconds:
        fn()
        n += 1
    return (time.perf_counter() - start) / n * 1e6


def tx_size(scheme, include_key: bool) -> int:
    tx = Transaction(bytes([1]) + bytes(32), bytes([1]) + bytes(32), 12_345_678, 3_000, 7, b"",
                     KEY_INCLUDED if include_key else KEY_REGISTERED, scheme.id,
                     bytes(scheme.pk_len) if include_key else b"", bytes(scheme.sig_len))
    return tx.size


def v02_size() -> int:
    """Size of a v0.2 transaction: JSON with hex-encoded ML-DSA-65 key and signature."""
    return len(json.dumps({"to": "thlv1" + "q" * 58, "amount": 12_345_678, "fee": 3_000, "nonce": 7,
                           "pubkey": "00" * 1952, "sig": "00" * 3309, "memo": ""},
                          separators=(",", ":")))


def results(seconds=0.3):
    rows = []
    msg = bytes(32)
    for s in crypto.SCHEMES.values():
        if not s.active:
            continue
        pk, sk = s.backend.keygen()
        sig = s.sign(sk, msg)
        verify_us = _timeit(lambda s=s, pk=pk, sig=sig: s.verify(pk, msg, sig), seconds)
        first, later = tx_size(s, True), tx_size(s, False)
        rows.append({"scheme": s.name, "family": s.family, "nist_category": s.nist_category,
                     "public_key": s.pk_len, "signature": s.sig_len, "verify_us": round(verify_us, 1),
                     "first_tx_bytes": first, "tx_bytes": later,
                     "tps_at_1bps": int((params.MAX_BLOCK_BYTES - 512) / (later + 3) * 1000 / params.TARGET_BLOCK_MS)})
    return rows


def run():
    rows = results()
    print(f"{'scheme':20}{'key B':>7}{'sig B':>7}{'verify':>10}{'1st tx B':>10}{'tx B':>7}{'tx/s @1bps':>12}")
    for r in rows:
        print(f"{r['scheme']:20}{r['public_key']:>7}{r['signature']:>7}{r['verify_us']:>8.0f}us"
              f"{r['first_tx_bytes']:>10}{r['tx_bytes']:>7}{r['tps_at_1bps']:>12}")
    base = v02_size()
    best = rows[0]
    print(f"\nv0.2 transaction (JSON + hex, ML-DSA-65): {base} bytes")
    print(f"v0.3 transaction (binary, ML-DSA-44, registered key): {best['tx_bytes']} bytes "
          f"({base / best['tx_bytes']:.1f}x smaller)")
