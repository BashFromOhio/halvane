"""Transactions: compact canonical encoding, identifiers and stateless checks.

Layout (v1)
  body     u8 version | sender[33] | recipient[33] | varint amount | varint fee | varint nonce | bytes memo
  witness  u8 key_mode | u8 scheme_id | [public key, only if key_mode = INCLUDED] | bytes signature

* txid excludes the witness, so a transaction's ID can never be changed by altering its
  signature (no malleability). wtxid covers everything and is committed in the block header.
* An account's first transaction includes its public key (KEY_INCLUDED), which registers the
  key on-chain. Later transactions omit it (KEY_REGISTERED), saving 1,312 bytes with ML-DSA-44.
* The signature covers SHA3("HLV/sighash" | chain ID | body) under the FIPS 204/205 context
  string "HLV/tx/v1", so signatures cannot be replayed on another chain or in another protocol.
"""
from . import crypto, params
from .encoding import DecodeError, Reader, Writer

TX_VERSION = 1
KEY_REGISTERED = 0
KEY_INCLUDED = 1
MAX_NONCE = (1 << 63) - 1


class TxError(ValueError):
    pass


class Transaction:
    __slots__ = ("version", "sender", "recipient", "amount", "fee", "nonce", "memo",
                 "key_mode", "scheme_id", "pubkey", "signature", "_cache")

    def __init__(self, sender: bytes, recipient: bytes, amount: int, fee: int, nonce: int,
                 memo: bytes = b"", key_mode: int = KEY_INCLUDED, scheme_id: int = crypto.DEFAULT_SCHEME,
                 pubkey: bytes = b"", signature: bytes = b"", version: int = TX_VERSION):
        self.version = version
        self.sender = bytes(sender)
        self.recipient = bytes(recipient)
        self.amount = amount
        self.fee = fee
        self.nonce = nonce
        self.memo = bytes(memo)
        self.key_mode = key_mode
        self.scheme_id = scheme_id
        self.pubkey = bytes(pubkey)
        self.signature = bytes(signature)
        self._cache = {}

    # ---- encoding
    def body(self) -> bytes:
        if "body" not in self._cache:
            self._cache["body"] = (Writer().u8(self.version).raw(self.sender).raw(self.recipient)
                                   .varint(self.amount).varint(self.fee).varint(self.nonce)
                                   .var_bytes(self.memo).getvalue())
        return self._cache["body"]

    def witness(self) -> bytes:
        if "witness" not in self._cache:
            w = Writer().u8(self.key_mode).u8(self.scheme_id)
            if self.key_mode == KEY_INCLUDED:
                w.raw(self.pubkey)
            self._cache["witness"] = w.var_bytes(self.signature).getvalue()
        return self._cache["witness"]

    def encode(self) -> bytes:
        return self.body() + self.witness()

    @property
    def size(self) -> int:
        return len(self.body()) + len(self.witness())

    @property
    def txid(self) -> bytes:
        if "txid" not in self._cache:
            self._cache["txid"] = crypto.tagged_hash("HLV/txid", self.body())
        return self._cache["txid"]

    @property
    def wtxid(self) -> bytes:
        if "wtxid" not in self._cache:
            self._cache["wtxid"] = crypto.tagged_hash("HLV/wtxid", self.body(), self.witness())
        return self._cache["wtxid"]

    def sighash(self) -> bytes:
        return crypto.tagged_hash("HLV/sighash", crypto.CHAIN_ID_PREFIX, self.body())

    def sign(self, secret_key: bytes):
        self.signature = crypto.get_scheme(self.scheme_id).sign(secret_key, self.sighash())
        self._cache.clear()
        return self

    @staticmethod
    def decode(data: bytes) -> "Transaction":
        r = Reader(data)
        tx = Transaction.read(r)
        r.done()
        return tx

    @staticmethod
    def read(r: Reader) -> "Transaction":
        version = r.u8()
        if version != TX_VERSION:
            raise DecodeError("unsupported transaction version")
        sender, recipient = r.take(33), r.take(33)
        amount, fee, nonce = r.varint(), r.varint(), r.varint()
        memo = r.var_bytes(params.MAX_MEMO_BYTES)
        key_mode, scheme_id = r.u8(), r.u8()
        try:
            scheme = crypto.get_scheme(scheme_id)
        except ValueError as e:
            raise DecodeError(str(e)) from None
        if key_mode == KEY_INCLUDED:
            pubkey = r.take(scheme.pk_len)
        elif key_mode == KEY_REGISTERED:
            pubkey = b""
        else:
            raise DecodeError("invalid key mode")
        signature = r.var_bytes(scheme.sig_len)
        return Transaction(sender, recipient, amount, fee, nonce, memo, key_mode, scheme_id, pubkey,
                           signature, version)

    # ---- validation
    def check_form(self):
        """Stateless structure checks (no signature verification). Raises TxError."""
        if self.version != TX_VERSION:
            raise TxError("unsupported version")
        if not (crypto.is_address_payload(self.sender) and crypto.is_address_payload(self.recipient)):
            raise TxError("bad address")
        if not 0 < self.amount <= params.MAX_SUPPLY:
            raise TxError("amount out of range")
        if not 0 <= self.fee <= params.MAX_SUPPLY:
            raise TxError("fee out of range")
        if not 0 <= self.nonce <= MAX_NONCE:
            raise TxError("nonce out of range")
        if len(self.memo) > params.MAX_MEMO_BYTES:
            raise TxError("memo too long")
        try:
            scheme = crypto.get_scheme(self.scheme_id)
        except ValueError as e:
            raise TxError(str(e)) from None
        if self.key_mode == KEY_INCLUDED:
            if len(self.pubkey) != scheme.pk_len:
                raise TxError("bad public key length")
            if crypto.address_payload(self.scheme_id, self.pubkey) != self.sender:
                raise TxError("public key does not match sender address")
        elif self.key_mode == KEY_REGISTERED:
            if self.pubkey:
                raise TxError("registered-key transaction must not carry a key")
        else:
            raise TxError("invalid key mode")
        if len(self.signature) != scheme.sig_len:
            raise TxError("bad signature length")
        if self.size > params.MAX_TX_BYTES:
            raise TxError("transaction too large")

    def verify_signature(self, scheme_id: int, pubkey: bytes) -> bool:
        if scheme_id != self.scheme_id:
            return False
        return crypto.get_scheme(scheme_id).verify(pubkey, self.sighash(), self.signature)

    def to_json(self) -> dict:
        return {
            "txid": self.txid.hex(), "wtxid": self.wtxid.hex(), "size": self.size,
            "from": crypto.encode_address(self.sender), "to": crypto.encode_address(self.recipient),
            "amount": self.amount, "fee": self.fee, "nonce": self.nonce,
            "memo": self.memo.decode("utf-8", "replace"),
            "scheme": crypto.SCHEMES[self.scheme_id].name,
            "key": "included" if self.key_mode == KEY_INCLUDED else "registered",
        }
