"""Block headers, blocks, Merkle commitments and proof of work.

Header layout (v1)
  u8 version | u8 n_parents | parents[32]*n (strictly ascending) | u64 timestamp_ms | u32 bits |
  tx_root[32] | witness_root[32] | miner[33] | u64 nonce

The block hash (also the proof-of-work hash) is SHA3("HLV/block" | chain ID | header).
tx_root commits to txids and witness_root commits to wtxids, so signatures can later be
pruned while the transaction history stays verifiable.
"""
from . import crypto, params
from .difficulty import GENESIS_BITS, bits_to_target
from .encoding import DecodeError, Reader, Writer, varint
from .tx import Transaction

BLOCK_VERSION = 1
NULL_MINER = bytes(crypto.ADDRESS_PAYLOAD_LEN)


def merkle_root(leaves) -> bytes:
    """Merkle root with domain-separated leaves and nodes, an unpaired node promoted unchanged
    (no duplication, avoiding CVE-2012-2459), and the leaf count bound into the root."""
    layer = [crypto.tagged_hash("HLV/merkle-leaf", x) for x in leaves]
    count = len(layer)
    while len(layer) > 1:
        nxt = [crypto.tagged_hash("HLV/merkle-node", layer[i], layer[i + 1]) for i in range(0, len(layer) - 1, 2)]
        if len(layer) % 2:
            nxt.append(layer[-1])
        layer = nxt
    return crypto.tagged_hash("HLV/merkle-root", varint(count), layer[0] if layer else bytes(32))


class Header:
    __slots__ = ("version", "parents", "timestamp_ms", "bits", "tx_root", "witness_root", "miner",
                 "nonce", "_hash")

    def __init__(self, parents, timestamp_ms, bits, tx_root, witness_root, miner, nonce=0,
                 version=BLOCK_VERSION):
        self.version = version
        self.parents = tuple(parents)
        self.timestamp_ms = timestamp_ms
        self.bits = bits
        self.tx_root = tx_root
        self.witness_root = witness_root
        self.miner = miner
        self.nonce = nonce
        self._hash = None

    def prefix(self) -> bytes:
        w = Writer().u8(self.version).u8(len(self.parents))
        for p in self.parents:
            w.raw(p)
        return (w.u64(self.timestamp_ms).u32(self.bits).raw(self.tx_root).raw(self.witness_root)
                .raw(self.miner).getvalue())

    def encode(self) -> bytes:
        return self.prefix() + self.nonce.to_bytes(8, "little")

    @property
    def hash(self) -> bytes:
        if self._hash is None:
            self._hash = crypto.tagged_hash("HLV/block", crypto.CHAIN_ID_PREFIX, self.encode())
        return self._hash

    def set_nonce(self, nonce: int):
        self.nonce = nonce
        self._hash = None

    @staticmethod
    def read(r: Reader) -> "Header":
        version = r.u8()
        if version != BLOCK_VERSION:
            raise DecodeError("unsupported block version")
        n = r.u8()
        parents = [r.take(32) for _ in range(n)]
        return Header(parents, r.u64(), r.u32(), r.take(32), r.take(32), r.take(crypto.ADDRESS_PAYLOAD_LEN),
                      r.u64(), version)


class Block:
    __slots__ = ("header", "txs", "_raw")

    def __init__(self, header: Header, txs=()):
        self.header = header
        self.txs = list(txs)
        self._raw = None

    @property
    def hash(self) -> bytes:
        return self.header.hash

    def encode(self) -> bytes:
        if self._raw is None:
            w = Writer().raw(self.header.encode()).varint(len(self.txs))
            for tx in self.txs:
                w.var_bytes(tx.encode())
            self._raw = w.getvalue()
        return self._raw

    @property
    def size(self) -> int:
        return len(self.encode())

    @staticmethod
    def decode(data: bytes) -> "Block":
        if len(data) > params.MAX_BLOCK_BYTES:
            raise DecodeError("block too large")
        r = Reader(data)
        header = Header.read(r)
        n = r.varint()
        if n > params.MAX_BLOCK_TXS:
            raise DecodeError("too many transactions")
        txs = [Transaction.decode(r.var_bytes(params.MAX_TX_BYTES)) for _ in range(n)]
        r.done()
        block = Block(header, txs)
        block._raw = bytes(data)
        return block


def build_header(parents, timestamp_ms, bits, txs, miner) -> Header:
    return Header(sorted(parents), timestamp_ms, bits, merkle_root([t.txid for t in txs]),
                  merkle_root([t.wtxid for t in txs]), miner)


def meets_target(header: Header) -> bool:
    return int.from_bytes(header.hash, "big") <= bits_to_target(header.bits)


def mine(header: Header, max_iters: int = None, start_nonce: int = 0) -> bool:
    """Search nonces. The hasher is pre-loaded with everything except the nonce."""
    target = bits_to_target(header.bits)
    base = crypto.tagged_hasher("HLV/block")
    base.update(crypto.CHAIN_ID_PREFIX)
    base.update(header.prefix())
    nonce, end = start_nonce, None if max_iters is None else start_nonce + max_iters
    while end is None or nonce < end:
        h = base.copy()
        h.update(nonce.to_bytes(8, "little"))
        if int.from_bytes(h.digest(), "big") <= target:
            header.set_nonce(nonce)
            return True
        nonce += 1
    header.set_nonce(nonce)
    return False


def genesis_block() -> Block:
    """Hard-coded, never mined. tx_root commits to the genesis message instead of transactions."""
    header = Header((), params.GENESIS_TIME_MS, GENESIS_BITS,
                    crypto.tagged_hash("HLV/genesis", params.GENESIS_MESSAGE), merkle_root([]), NULL_MINER)
    return Block(header, [])
