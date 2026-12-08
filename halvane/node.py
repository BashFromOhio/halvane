"""Halvane full node: HTTP API, block and transaction relay, orphan resolution, sync, mining,
testnet faucet and a block explorer. Blocks are stored in an append-only file in arrival order
(always topological) and replayed through full validation at startup."""
import json
import logging
import os
import random
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, crypto, params
from .block import Block, mine
from .dag import BlockError, Dag, MissingParents
from .difficulty import bits_to_target, block_work
from .encoding import DecodeError
from .mempool import Mempool, MempoolError
from .tx import Transaction
from .wallet import format_amount

log = logging.getLogger("halvane.node")
EXPLORER = os.path.join(os.path.dirname(__file__), "explorer.html")
FAUCET_AMOUNT = params.COIN          # 1 HLVN per claim


def now_ms() -> int:
    return int(time.time() * 1000)


class Node:
    def __init__(self, data_path="halvane-blocks.dat", peers=(), faucet_wallet=None):
        self.lock = threading.RLock()
        self.dag = Dag()
        self.mempool = Mempool(self.dag)
        self.peers = set(peers)
        self.orphans = {}
        self.data_path = data_path
        self.faucet_wallet = faucet_wallet
        self.faucet_claims = set()
        self.mining = False
        self._load()

    # ------------------------------------------------------------ storage
    def _load(self):
        if not self.data_path or not os.path.exists(self.data_path):
            return
        with open(self.data_path) as f:
            for line in f:
                if line.strip():
                    self.dag.add_block(Block.decode(bytes.fromhex(line.strip())), now_ms())

    def _persist(self, block: Block):
        if self.data_path:
            with open(self.data_path, "a") as f:
                f.write(block.encode().hex() + "\n")

    # ------------------------------------------------------------ networking
    def _get(self, peer: str, path: str, timeout=10):
        with urllib.request.urlopen(peer.rstrip("/") + path, timeout=timeout) as r:
            return json.load(r)

    def _post(self, peer: str, path: str, payload: dict):
        try:
            req = urllib.request.Request(peer.rstrip("/") + path, data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()
        except Exception as e:
            log.debug("relay to %s failed: %s", peer, e)

    def broadcast(self, path: str, payload: dict, exclude=None):
        for peer in list(self.peers - {exclude}):
            threading.Thread(target=self._post, args=(peer, path, payload), daemon=True).start()

    # ------------------------------------------------------------ blocks
    def submit_block(self, block: Block, source=None) -> str:
        with self.lock:
            if block.hash in self.dag.blocks:
                return "known"
            try:
                self.dag.add_block(block, now_ms())
            except MissingParents as e:
                if len(self.orphans) < params.ORPHAN_POOL_MAX:
                    self.orphans[block.hash] = block
                threading.Thread(target=self._fetch, args=(e.missing, source), daemon=True).start()
                return "orphan"
            self._persist(block)
            self._connect_orphans()
        self.broadcast("/block", {"raw": block.encode().hex()}, exclude=source)
        return "accepted"

    def _connect_orphans(self):
        progress = True
        while progress:
            progress = False
            for h, blk in list(self.orphans.items()):
                if all(p in self.dag.blocks for p in blk.header.parents):
                    del self.orphans[h]
                    try:
                        self.dag.add_block(blk, now_ms())
                        self._persist(blk)
                        progress = True
                    except (BlockError, MissingParents) as e:
                        log.info("dropping orphan %s: %s", h.hex()[:16], e)

    def _fetch(self, hashes, source):
        for h in hashes:
            for peer in [source] + sorted(self.peers - {source}) if source else sorted(self.peers):
                try:
                    raw = self._get(peer, f"/block/{h.hex()}/raw")["raw"]
                    self.submit_block(Block.decode(bytes.fromhex(raw)), source=peer)
                    break
                except Exception as e:
                    log.debug("fetch %s from %s failed: %s", h.hex()[:16], peer, e)

    def sync_from(self, peer: str) -> int:
        """Download a peer's blocks in its (topological) arrival order."""
        added, start = 0, 0
        while True:
            page = self._get(peer, f"/sync?from={start}&limit=500", timeout=30)
            for raw in page["blocks"]:
                if self.submit_block(Block.decode(bytes.fromhex(raw)), source=peer) == "accepted":
                    added += 1
            start = page["next"]
            if start >= page["total"] or not page["blocks"]:
                return added

    def add_peer(self, url: str):
        self.peers.add(url.rstrip("/"))
        threading.Thread(target=self._safe_sync, args=(url.rstrip("/"),), daemon=True).start()

    def _safe_sync(self, peer):
        try:
            self.sync_from(peer)
        except Exception as e:
            log.info("sync from %s failed: %s", peer, e)

    # ------------------------------------------------------------ transactions
    def submit_tx(self, tx: Transaction, source=None) -> bytes:
        with self.lock:
            new = tx.txid not in self.mempool
            txid = self.mempool.add(tx)
        if new:
            self.broadcast("/tx", {"raw": tx.encode().hex()}, exclude=source)
        return txid

    def faucet(self, address: str, ip: str) -> bytes:
        if not self.faucet_wallet:
            raise MempoolError("this node does not run a faucet")
        payload = crypto.decode_address(address)
        with self.lock:
            if payload in self.faucet_claims or ip in self.faucet_claims:
                raise MempoolError("already claimed")
            w = self.faucet_wallet
            pending = self.mempool.by_sender.get(w.address_payload, {})
            nonce = self.dag.next_nonce(w.address_payload) + len(pending)
            include = w.address_payload not in self.dag.state.keys and not pending
            txid = self.submit_tx(w.build_tx(payload, FAUCET_AMOUNT, nonce, memo=b"testnet faucet",
                                             include_key=include))
            self.faucet_claims.update({payload, ip})
            return txid

    # ------------------------------------------------------------ mining
    def mine_blocks(self, miner: bytes, n: int = 1):
        out = []
        for _ in range(n):
            with self.lock:
                blk = self.dag.prepare_block(miner, self.mempool.select(), now_ms())
            mine(blk.header, start_nonce=random.getrandbits(48))
            self.submit_block(blk)
            out.append(blk)
        return out

    def mine_forever(self, miner: bytes, batch: int = 50_000):
        self.mining = True
        while self.mining:
            with self.lock:
                blk = self.dag.prepare_block(miner, self.mempool.select(), now_ms())
            if mine(blk.header, max_iters=batch, start_nonce=random.getrandbits(48)):
                status = self.submit_block(blk)
                log.info("mined %s (daa %d, %d txs): %s", blk.hash.hex()[:16],
                         self.dag.daa.get(blk.hash, -1), len(blk.txs), status)

    # ------------------------------------------------------------ views
    def info(self) -> dict:
        with self.lock:
            d = self.dag
            sp = d.virtual_gd.selected_parent
            bits = d.blocks[sp].header.bits
            return {
                "version": __version__, "network": params.NETWORK, "chain_id": params.CHAIN_ID.decode(),
                "blocks": len(d.blocks), "tips": len(d.tips), "virtual_parents": len(d.virtual_parents),
                "blue_score": d.virtual_gd.blue_score, "daa_score": d.virtual_daa_score,
                "selected_tip": sp.hex(), "bits": bits, "hashes_per_block": block_work(bits),
                "target_log2": round(bits_to_target(bits).bit_length() - 1, 2),
                "supply_hlvn": format_amount(d.supply), "mempool": len(self.mempool),
                "orphans": len(self.orphans), "peers": sorted(self.peers),
                "ghostdag_k": params.GHOSTDAG_K, "target_block_ms": params.TARGET_BLOCK_MS,
                "default_scheme": crypto.SCHEMES[crypto.DEFAULT_SCHEME].name,
                "schemes": [s.name for s in crypto.SCHEMES.values() if s.active],
            }

    def address_info(self, address: str) -> dict:
        payload = crypto.decode_address(address)
        with self.lock:
            st = self.dag.state
            pending = len(self.mempool.by_sender.get(payload, {}))
            key = st.keys.get(payload)
            return {"address": address, "balance": st.balances.get(payload, 0),
                    "balance_hlvn": format_amount(st.balances.get(payload, 0)),
                    "nonce": st.nonces.get(payload, 0), "next_nonce": st.nonces.get(payload, 0) + pending,
                    "pending": pending, "registered": key is not None,
                    "scheme": crypto.SCHEMES[key[0]].name if key else None}

    def dag_view(self, limit=60) -> list:
        with self.lock:
            recent = self.dag.order[-limit:]
            window = set(recent)
            out = []
            for h in recent:
                info = self.dag.block_info(h)
                out.append({"hash": info["hash"], "daa": info["daa_score"], "blue_score": info["blue_score"],
                            "color": info["color"], "chain": info["chain"], "txs": info["tx_count"],
                            "parents": [p for p in info["parents"] if bytes.fromhex(p) in window]})
            return out


def make_handler(node: Node):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, obj, ctype="application/json"):
            body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length", 0))
            if n > 2 * params.MAX_BLOCK_BYTES + 4096:
                raise ValueError("request too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def _query(self):
            if "?" not in self.path:
                return {}
            return dict(kv.split("=", 1) for kv in self.path.split("?", 1)[1].split("&") if "=" in kv)

        def do_GET(self):
            path = self.path.split("?")[0].strip("/")
            parts, q = path.split("/"), self._query()
            try:
                if path in ("", "explorer"):
                    with open(EXPLORER, "rb") as f:
                        return self._send(200, f.read(), "text/html; charset=utf-8")
                if path == "info":
                    return self._send(200, node.info())
                if path == "blocks":
                    limit = min(int(q.get("limit", 25)), 200)
                    with node.lock:
                        return self._send(200, [node.dag.block_info(h) for h in reversed(node.dag.order[-limit:])])
                if path == "dag":
                    return self._send(200, node.dag_view(min(int(q.get("limit", 60)), 300)))
                if path == "sync":
                    start, limit = int(q.get("from", 0)), min(int(q.get("limit", 500)), 1000)
                    with node.lock:
                        order = node.dag.order
                        hashes = [h for h in order[max(start, 1):start + limit] if h != node.dag.genesis]
                        return self._send(200, {"blocks": [node.dag.blocks[h].encode().hex() for h in hashes],
                                                "next": min(max(start, 1) + limit, len(order)),
                                                "total": len(order)})
                if parts[0] == "block" and len(parts) in (2, 3):
                    h = bytes.fromhex(parts[1])
                    with node.lock:
                        if h not in node.dag.blocks:
                            return self._send(404, {"error": "unknown block"})
                        blk = node.dag.blocks[h]
                        if len(parts) == 3 and parts[2] == "raw":
                            return self._send(200, {"raw": blk.encode().hex()})
                        info = node.dag.block_info(h)
                        info["transactions"] = [dict(t.to_json(), accepted=t.txid in node.dag.state.accepted)
                                                for t in blk.txs]
                        return self._send(200, info)
                if parts[0] == "address" and len(parts) == 2:
                    return self._send(200, node.address_info(parts[1]))
                if parts[0] == "tx" and len(parts) == 2:
                    txid = bytes.fromhex(parts[1])
                    with node.lock:
                        by = node.dag.state.accepted.get(txid)
                        status = ("accepted" if by is not None else
                                  "mempool" if txid in node.mempool else "unknown")
                        return self._send(200, {"txid": parts[1], "status": status,
                                                "accepted_by": None if by is None else
                                                ("virtual" if by == b"virtual" else by.hex())})
                if path == "mempool":
                    with node.lock:
                        return self._send(200, [t.to_json() for t in list(node.mempool.txs.values())[:200]])
                self._send(404, {"error": "not found"})
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})

        def do_POST(self):
            path = self.path.split("?")[0].strip("/")
            try:
                body = self._body()
                source = body.get("source")
                if path == "tx":
                    tx = Transaction.decode(bytes.fromhex(body["raw"]))
                    return self._send(200, {"txid": node.submit_tx(tx, source).hex()})
                if path == "block":
                    status = node.submit_block(Block.decode(bytes.fromhex(body["raw"])), source)
                    return self._send(200, {"status": status})
                if path == "mine":
                    if self.client_address[0] not in ("127.0.0.1", "::1"):
                        return self._send(403, {"error": "mining endpoint is local-only"})
                    blocks = node.mine_blocks(crypto.decode_address(body["address"]), int(body.get("n", 1)))
                    return self._send(200, {"mined": [b.hash.hex() for b in blocks]})
                if path == "peers":
                    node.add_peer(body["url"])
                    return self._send(200, {"peers": sorted(node.peers)})
                if path == "faucet":
                    return self._send(200, {"txid": node.faucet(body["address"], self.client_address[0]).hex()})
                self._send(404, {"error": "not found"})
            except (BlockError, MempoolError, DecodeError, ValueError, KeyError, TypeError) as e:
                self._send(400, {"error": str(e)})

    return Handler


def serve(port=8545, host="127.0.0.1", data_path="halvane-blocks.dat", peers=(), miner=None, faucet_wallet=None,
          ready=None):
    node = Node(data_path, peers, faucet_wallet)
    server = ThreadingHTTPServer((host, port), make_handler(node))
    for peer in list(node.peers):
        node.add_peer(peer)
    if miner:
        threading.Thread(target=node.mine_forever, args=(miner,), daemon=True).start()
    print(f"Halvane {__version__} node on http://{host}:{server.server_address[1]}  "
          f"network={params.NETWORK}  blocks={len(node.dag.blocks)}")
    if ready is not None:
        ready(node, server)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        node.mining = False
    return node
