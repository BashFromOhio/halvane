"""Halvane wallet: BIP-39 recovery phrase, per-scheme deterministic keys, encrypted keystore.

Derivation (spec v2)
    seed64 = BIP-39 seed(mnemonic, passphrase)                       PBKDF2-HMAC-SHA512, 2048 rounds
    seed32 = HMAC-SHA3-256("Halvane key seed v2", seed64 || scheme_id || uint32_be(account))
    keys   = scheme.keygen(seed32)                                   FIPS 204 / FIPS 205 internal keygen

The same 24 words restore every scheme and account. Keystore v2 encrypts the phrase with
AES-256-GCM under a scrypt key (N=2^17, r=8, p=1) and authenticates the address and scheme.
"""
import base64
import hashlib
import hmac
import json
import os
from decimal import Decimal, InvalidOperation

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from mnemonic import Mnemonic

from . import crypto, params
from .tx import KEY_INCLUDED, KEY_REGISTERED, Transaction

_BIP39 = Mnemonic("english")
SCRYPT_N = 2 ** 17


class WalletError(Exception):
    pass


def parse_amount(text) -> int:
    """'12.5' HLVN -> vanes, exactly (no floating point)."""
    try:
        value = Decimal(str(text)) * params.COIN
    except InvalidOperation:
        raise WalletError(f"invalid amount {text!r}") from None
    if value != value.to_integral_value() or value <= 0:
        raise WalletError("amount must be positive with at most 8 decimal places")
    return int(value)


def format_amount(vanes: int) -> str:
    return f"{Decimal(vanes) / params.COIN:.8f}"


class Wallet:
    def __init__(self, mnemonic: str, passphrase: str = "", scheme_id: int = crypto.DEFAULT_SCHEME, account: int = 0):
        if not _BIP39.check(mnemonic):
            raise WalletError("invalid recovery phrase (checksum failed)")
        self.mnemonic, self.passphrase, self.account = mnemonic, passphrase, account
        self.scheme = crypto.get_scheme(scheme_id)
        seed64 = Mnemonic.to_seed(mnemonic, passphrase)
        seed32 = hmac.new(b"Halvane key seed v2", seed64 + bytes([scheme_id]) + account.to_bytes(4, "big"),
                          hashlib.sha3_256).digest()
        self.public_key, self.secret_key = self.scheme.keygen(seed32)
        self.address_payload = crypto.address_payload(scheme_id, self.public_key)

    @property
    def address(self) -> str:
        return crypto.encode_address(self.address_payload)

    @staticmethod
    def create(passphrase: str = "", scheme_id: int = crypto.DEFAULT_SCHEME) -> "Wallet":
        return Wallet(_BIP39.generate(strength=256), passphrase, scheme_id)

    # ---- encrypted keystore
    def save(self, path: str, password: str, scrypt_n: int = SCRYPT_N):
        if len(password) < 8:
            raise WalletError("password must be at least 8 characters")
        salt, nonce = os.urandom(16), os.urandom(12)
        key = Scrypt(salt=salt, length=32, n=scrypt_n, r=8, p=1).derive(password.encode())
        aad = f"{self.address}|{self.scheme.id}|{self.account}".encode()
        secret = json.dumps({"mnemonic": self.mnemonic, "passphrase": self.passphrase}).encode()
        b64 = lambda b: base64.b64encode(b).decode()
        data = {"version": 2, "network": params.NETWORK, "address": self.address,
                "scheme": self.scheme.name, "scheme_id": self.scheme.id, "account": self.account,
                "kdf": {"name": "scrypt", "n": scrypt_n, "r": 8, "p": 1, "salt": b64(salt)},
                "cipher": {"name": "aes-256-gcm", "nonce": b64(nonce),
                           "ciphertext": b64(AESGCM(key).encrypt(nonce, secret, aad))}}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)

    @staticmethod
    def load(path: str, password: str) -> "Wallet":
        with open(path) as f:
            d = json.load(f)
        if d.get("version") != 2:
            raise WalletError("unsupported keystore version")
        k, c, b = d["kdf"], d["cipher"], base64.b64decode
        key = Scrypt(salt=b(k["salt"]), length=32, n=k["n"], r=k["r"], p=k["p"]).derive(password.encode())
        aad = f"{d['address']}|{d['scheme_id']}|{d['account']}".encode()
        try:
            secret = json.loads(AESGCM(key).decrypt(b(c["nonce"]), b(c["ciphertext"]), aad))
        except Exception:
            raise WalletError("wrong password or corrupted keystore") from None
        w = Wallet(secret["mnemonic"], secret["passphrase"], d["scheme_id"], d["account"])
        if w.address != d["address"]:
            raise WalletError("keystore address mismatch")
        return w

    # ---- transactions
    def build_tx(self, recipient: bytes, amount: int, nonce: int, fee: int = None, memo: bytes = b"",
                 include_key: bool = True) -> Transaction:
        """Signed transaction. With fee=None the fee is the minimum relay fee for its size."""
        tx = Transaction(self.address_payload, recipient, amount, 0, nonce, memo,
                         KEY_INCLUDED if include_key else KEY_REGISTERED, self.scheme.id,
                         self.public_key if include_key else b"", bytes(self.scheme.sig_len))
        if fee is None:
            for _ in range(3):              # the fee's own varint length can change the size
                tx.fee = params.MIN_FEE_RATE * tx.size
                tx._cache.clear()
        else:
            tx.fee = fee
            tx._cache.clear()
        return tx.sign(self.secret_key)
