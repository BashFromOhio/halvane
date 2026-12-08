"""End-to-end: real HTTP nodes relaying blocks and transactions, syncing, and replaying storage."""
import json
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from halvane.block import Block
from halvane.node import FAUCET_AMOUNT, Node, make_handler
from helpers import wallet

ALICE, BOB = wallet(0), wallet(1)


def start(tmp_path, name, **kw):
    node = Node(str(tmp_path / f"{name}.dat"), **kw)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(node))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return node, server, f"http://127.0.0.1:{server.server_address[1]}"


def get(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.load(r)


def post(url, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.load(e)


def wait_for(cond, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def two_nodes(tmp_path):
    a, sa, ua = start(tmp_path, "a", faucet_wallet=ALICE)
    b, sb, ub = start(tmp_path, "b")
    yield (a, ua), (b, ub)
    sa.shutdown()
    sb.shutdown()


def test_relay_sync_faucet_and_transfer(two_nodes):
    (a, ua), (b, ub) = two_nodes
    assert post(ua + "/mine", {"address": ALICE.address, "n": 14})["mined"]     # ~1.16 HLVN for the faucet
    post(ub + "/peers", {"url": ua})                            # b syncs a's history
    assert wait_for(lambda: len(b.dag.blocks) == 15)
    post(ua + "/peers", {"url": ub})
    claim = post(ua + "/faucet", {"address": BOB.address})
    assert "txid" in claim
    assert post(ua + "/faucet", {"address": BOB.address})["error"] == "already claimed"
    assert wait_for(lambda: len(b.mempool) == 1)               # transaction relayed
    post(ub + "/mine", {"address": BOB.address})                # b mines it; block relays back
    assert wait_for(lambda: a.dag.balance(BOB.address_payload) >= FAUCET_AMOUNT)
    info = get(ua + f"/address/{BOB.address}")
    assert info["balance"] >= FAUCET_AMOUNT
    status = get(ua + "/tx/" + claim["txid"])
    assert status["status"] == "accepted"
    send = BOB.build_tx(ALICE.address_payload, 10**8, 0)
    assert "txid" in post(ub + "/tx", {"raw": send.encode().hex()})
    assert wait_for(lambda: send.txid in a.mempool)
    assert get(ua + "/info")["blocks"] == len(a.dag.blocks)
    assert get(ua + "/dag?limit=10") and "<svg" in urllib.request.urlopen(ua + "/").read().decode()


def test_orphan_resolution(two_nodes):
    (a, ua), (b, ub) = two_nodes
    post(ua + "/mine", {"address": ALICE.address, "n": 3})
    post(ub + "/peers", {"url": ua})
    assert wait_for(lambda: len(b.dag.blocks) == 4)
    blocks = a.mine_blocks(ALICE.address_payload, 2)            # a has no peers, so b never hears of these
    status = post(ub + "/block", {"raw": blocks[-1].encode().hex()})["status"]
    assert status == "orphan"                                   # b fetches the missing parent from a
    assert wait_for(lambda: blocks[-1].hash in b.dag.blocks and not b.orphans)


def test_bad_inputs_are_rejected(two_nodes):
    (a, ua), _ = two_nodes
    assert "error" in post(ua + "/tx", {"raw": "00"})
    assert "error" in post(ua + "/block", {"raw": "ff" * 10})
    assert "error" in get_safe(ua + "/address/thlv1notanaddress")


def get_safe(url):
    try:
        return get(url)
    except urllib.error.HTTPError as e:
        return json.load(e)


def test_storage_replay(tmp_path):
    a, sa, ua = start(tmp_path, "solo")
    post(ua + "/mine", {"address": ALICE.address, "n": 4})
    tx = ALICE.build_tx(BOB.address_payload, 12345, 0)
    post(ua + "/tx", {"raw": tx.encode().hex()})
    post(ua + "/mine", {"address": ALICE.address})
    sa.shutdown()
    replay = Node(str(tmp_path / "solo.dat"))
    assert replay.dag.balance(BOB.address_payload) == 12345
    assert replay.dag.state.balances == a.dag.state.balances
    raw = open(tmp_path / "solo.dat").read().split()
    assert all(Block.decode(bytes.fromhex(x)) for x in raw)
