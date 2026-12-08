import os

import pytest
from dilithium_py.ml_dsa import ML_DSA_44 as REF44

from halvane import crypto, difficulty, params
from halvane.block import Block, merkle_root
from halvane.encoding import DecodeError, Reader, varint
from halvane.tx import KEY_REGISTERED, Transaction, TxError
from helpers import wallet


# ---------------------------------------------------------------- encoding
@pytest.mark.parametrize("n", [0, 1, 127, 128, 300, 2**32, 2**64 - 1])
def test_varint_roundtrip(n):
    r = Reader(varint(n))
    assert r.varint() == n
    r.done()


@pytest.mark.parametrize("raw", [b"\x80\x00", b"\x81\x00", b"\xff" * 10 + b"\x01", b"\x80"])
def test_varint_rejects_noncanonical(raw):
    with pytest.raises(DecodeError):
        Reader(raw).varint()


def test_trailing_bytes_rejected():
    tx = wallet(0).build_tx(wallet(1).address_payload, 1000, 0)
    with pytest.raises(DecodeError):
        Transaction.decode(tx.encode() + b"\x00")


# ---------------------------------------------------------------- signatures and addresses
def test_backends_interoperate():
    """The Rust backend and the FIPS 204 reference implementation agree in both directions."""
    pk, sk = REF44.key_derive(os.urandom(32))
    s = crypto.get_scheme(crypto.ML_DSA_44)
    msg = os.urandom(32)
    assert REF44.verify(pk, msg, s.sign(sk, msg), ctx=crypto.SIG_CONTEXT)
    assert s.verify(pk, msg, REF44.sign(sk, msg, ctx=crypto.SIG_CONTEXT))
    assert not s.verify(pk, msg, REF44.sign(sk, msg))          # wrong context string


@pytest.mark.parametrize("sid", [crypto.ML_DSA_44, crypto.ML_DSA_65, crypto.ML_DSA_87, crypto.SLH_DSA_SHAKE_128S])
def test_every_scheme_signs_from_derived_keys(sid):
    w = wallet(7, sid)
    tx = w.build_tx(wallet(1).address_payload, 5000, 0)
    tx.check_form()
    assert tx.verify_signature(sid, w.public_key)
    assert w.address.startswith(params.HRP + "1")


def test_reserved_schemes_are_inactive():
    with pytest.raises(ValueError):
        crypto.get_scheme(crypto.FN_DSA_512)


def test_address_checksum_and_canonical_form():
    addr = wallet(0).address
    assert crypto.decode_address(addr) == wallet(0).address_payload
    typo = addr[:-1] + ("q" if addr[-1] != "q" else "p")
    for bad in (typo, addr.upper(), "hlv1" + addr[5:]):
        assert not crypto.is_valid_address(bad)


def test_keys_depend_on_scheme_and_account():
    assert wallet(0, 1).address != wallet(1, 1).address != wallet(0, 2).address


# ---------------------------------------------------------------- transactions
def test_tx_roundtrip_and_sizes():
    a, b = wallet(0), wallet(1)
    first = a.build_tx(b.address_payload, 10**8, 0)
    later = a.build_tx(b.address_payload, 10**8, 1, include_key=False)
    assert Transaction.decode(first.encode()).encode() == first.encode()
    assert Transaction.decode(later.encode()).encode() == later.encode()
    assert first.size - later.size == 1312
    assert later.size < 2_600 and first.size < 3_900
    assert later.key_mode == KEY_REGISTERED and later.verify_signature(1, a.public_key)


def test_txid_is_not_malleable():
    tx = wallet(0).build_tx(wallet(1).address_payload, 1000, 0)
    txid, wtxid = tx.txid, tx.wtxid
    tx.signature = bytes(len(tx.signature))
    tx._cache.clear()
    assert tx.txid == txid and tx.wtxid != wtxid


def test_signature_binds_chain_id(monkeypatch):
    tx = wallet(0).build_tx(wallet(1).address_payload, 1000, 0)
    assert tx.verify_signature(1, wallet(0).public_key)
    monkeypatch.setattr(crypto, "CHAIN_ID_PREFIX", varint(7) + b"othernet")
    assert not tx.verify_signature(1, wallet(0).public_key)


def test_tampered_tx_fails():
    tx = wallet(0).build_tx(wallet(1).address_payload, 1000, 0)
    tx.amount = 999_999
    tx._cache.clear()
    assert not tx.verify_signature(1, wallet(0).public_key)


@pytest.mark.parametrize("field,value", [("amount", 0), ("memo", b"x" * 81), ("signature", b"\x00" * 10),
                                         ("pubkey", bytes(1312)), ("recipient", b"\x02" + bytes(32))])
def test_check_form_rejects(field, value):
    tx = wallet(0).build_tx(wallet(1).address_payload, 1000, 0)
    setattr(tx, field, value)
    tx._cache.clear()
    with pytest.raises(TxError):
        tx.check_form()


# ---------------------------------------------------------------- Merkle and blocks
def test_merkle_binds_count_and_order():
    a, b, c = (bytes([i]) * 32 for i in (1, 2, 3))
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])
    assert merkle_root([a, b]) != merkle_root([b, a])
    assert merkle_root([]) != merkle_root([bytes(32)])


def test_block_decode_rejects_oversize():
    with pytest.raises(DecodeError):
        Block.decode(b"\x01" * (params.MAX_BLOCK_BYTES + 1))


# ---------------------------------------------------------------- difficulty
def test_bits_roundtrip():
    for t in (1 << 200, (1 << 238) + 12345 << 10, params.POW_LIMIT >> 1):
        assert abs(difficulty.bits_to_target(difficulty.target_to_bits(t)) - t) <= t >> 20


def test_asert_schedule(monkeypatch):
    monkeypatch.setattr(difficulty, "ANCHOR_TARGET", 1 << 200)
    g, ideal, half = params.GENESIS_TIME_MS, params.TARGET_BLOCK_MS, params.ASERT_HALFLIFE_MS
    on_time = lambda daa: g + (daa - 1) * ideal          # selected parent's timestamp when on schedule
    assert difficulty.asert_target(on_time(1000), 1000) == 1 << 200
    assert difficulty.asert_target(on_time(1000) + half, 1000) == 1 << 201      # one half-life behind: 2x easier
    assert difficulty.asert_target(on_time(1000) - half, 1000) == 1 << 199      # one half-life ahead: 2x harder
    assert difficulty.asert_target(on_time(1000) + half // 2, 1000) > 1 << 200
    assert difficulty.asert_target(on_time(1000) + 10**12, 1000) == params.POW_LIMIT


def test_subsidy_schedule_respects_cap():
    from halvane.dag import subsidy
    total = sum(subsidy(i * params.HALVING_INTERVAL) * params.HALVING_INTERVAL for i in range(70))
    assert total <= params.MAX_SUPPLY
    assert total > params.MAX_SUPPLY - 25 * params.COIN          # integer halvings fall just short, like Bitcoin
    assert subsidy(params.HALVING_INTERVAL) == params.INITIAL_SUBSIDY // 2
