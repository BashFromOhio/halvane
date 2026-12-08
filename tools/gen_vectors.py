"""Generate cross-implementation test vectors from the Python reference node.

The Rust node (rust/) must reproduce every value in rust/vectors/core.json byte for byte.
Run from the repository root:  python tools/gen_vectors.py
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from halvane import crypto, difficulty, params  # noqa: E402
from halvane.block import Header, build_header, genesis_block, merkle_root  # noqa: E402
from halvane.tx import KEY_INCLUDED, KEY_REGISTERED, Transaction  # noqa: E402

if params.NETWORK != "testnet":
    sys.exit("unset HALVANE_GENESIS_* so vectors are generated for testnet")


def seed(label: str) -> bytes:
    return hashlib.sha3_256(b"HLV/test-vector/" + label.encode()).digest()


def h(b: bytes) -> str:
    return b.hex()


out = {"chain_id": params.CHAIN_ID.decode(), "hrp": params.HRP}

out["varint"] = [{"n": n, "hex": h(crypto.varint(n))}
                 for n in (0, 1, 127, 128, 255, 300, 16383, 16384, 2**32, 2**63 - 1, 2**64 - 1)]
out["varint_invalid"] = ["8000", "ff00", "80", "ffffffffffffffffffff01", "ffffffffffffffffff7f"]

out["tagged_hash"] = [
    {"tag": t, "parts": [h(p) for p in parts], "hash": h(crypto.tagged_hash(t, *parts))}
    for t, parts in (("HLV/key", [b"\x01", b"abc"]), ("HLV/txid", [b""]), ("x" * 40, [bytes(range(70))]))
]

# keys and addresses
keys = {}
out["keys"] = []
for sid in (crypto.ML_DSA_44, crypto.ML_DSA_65, crypto.ML_DSA_87, crypto.SLH_DSA_SHAKE_128S):
    s = crypto.SCHEMES[sid]
    sd = seed(s.name)
    pk, sk = s.keygen(sd)
    keys[sid] = (pk, sk)
    payload = crypto.address_payload(sid, pk)
    out["keys"].append({"scheme_id": sid, "name": s.name, "seed": h(sd), "pk_sha3": h(crypto.sha3(pk)),
                        "pk_len": len(pk), "address": crypto.encode_address(payload), "payload": h(payload)})
out["address_invalid"] = [
    out["keys"][0]["address"].upper(),
    out["keys"][0]["address"][:-1] + ("q" if out["keys"][0]["address"][-1] != "q" else "p"),
    "hlv1" + out["keys"][0]["address"][5:],
    crypto.bech32m_encode(params.HRP, b"\x02" + bytes(32)),
    crypto.bech32m_encode(params.HRP, b"\x01" + bytes(31)),
]

# transactions
pk44, sk44 = keys[crypto.ML_DSA_44]
pkslh, skslh = keys[crypto.SLH_DSA_SHAKE_128S]
a44 = crypto.address_payload(crypto.ML_DSA_44, pk44)
aslh = crypto.address_payload(crypto.SLH_DSA_SHAKE_128S, pkslh)
txs = [
    Transaction(a44, aslh, 250_000_000, 2_600, 0, b"hello quantum world", KEY_INCLUDED, crypto.ML_DSA_44, pk44),
    Transaction(a44, aslh, 1, 2_500, 1, b"", KEY_REGISTERED, crypto.ML_DSA_44),
    Transaction(aslh, a44, 99, 8_000, 0, b"vault", KEY_INCLUDED, crypto.SLH_DSA_SHAKE_128S, pkslh),
]
txs[0].sign(sk44)
txs[1].sign(sk44)
txs[2].sign(skslh)
out["txs"] = []
for tx, signer in zip(txs, (crypto.ML_DSA_44, crypto.ML_DSA_44, crypto.SLH_DSA_SHAKE_128S), strict=True):
    assert tx.verify_signature(signer, keys[signer][0])
    tx.check_form()
    out["txs"].append({"hex": h(tx.encode()), "size": tx.size, "txid": h(tx.txid), "wtxid": h(tx.wtxid),
                       "sighash": h(tx.sighash()), "signer_scheme": signer})

# merkle
leaves = [crypto.tagged_hash("HLV/test-leaf", bytes([i])) for i in range(9)]
out["merkle"] = [{"n": n, "root": h(merkle_root(leaves[:n]))} for n in range(10)]
out["merkle_leaves"] = [h(x) for x in leaves]

# difficulty
out["bits"] = []
for t in (1, 0x7F, 0x80, 0xFFFF, 1 << 200, (1 << 238), params.POW_LIMIT, 123456789 << 100):
    b = difficulty.target_to_bits(t)
    out["bits"].append({"target": hex(t), "bits": b, "target_back": hex(difficulty.bits_to_target(b)),
                        "work": hex(difficulty.block_work(b))})
out["genesis_bits"] = difficulty.GENESIS_BITS
out["asert"] = [{"parent_time_ms": params.GENESIS_TIME_MS + dt, "daa_score": d,
                 "bits": difficulty.asert_bits(params.GENESIS_TIME_MS + dt, d)}
                for dt, d in ((0, 1), (1000, 1), (60_000, 10), (10_000, 3600), (7_200_000, 3600),
                              (-500, 5), (86_400_000, 86_400), (3_600_000, 0))]

# blocks
g = genesis_block()
out["genesis"] = {"header_hex": h(g.header.encode()), "hash": h(g.hash), "block_hex": h(g.encode())}
hdr = build_header([g.hash, crypto.tagged_hash("HLV/test-parent", b"")], params.GENESIS_TIME_MS + 1234,
                   difficulty.GENESIS_BITS, txs[:2], a44)
hdr.set_nonce(0xDEADBEEF)
from halvane.block import Block  # noqa: E402
blk = Block(hdr, txs[:2])
out["block"] = {"header_hex": h(hdr.encode()), "hash": h(hdr.hash), "block_hex": h(blk.encode()),
                "tx_root": h(hdr.tx_root), "witness_root": h(hdr.witness_root)}
assert isinstance(Header.read, object)

path = os.path.join(os.path.dirname(__file__), "..", "rust", "vectors", "core.json")
os.makedirs(os.path.dirname(path), exist_ok=True)
with open(path, "w") as f:
    json.dump(out, f, indent=1)
print("wrote", os.path.normpath(path))
