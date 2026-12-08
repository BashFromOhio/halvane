"""Command line: halvane <command> ..."""
import argparse
import getpass
import json
import logging
import os
import sys
import urllib.error
import urllib.request

from . import crypto
from .wallet import Wallet, WalletError, format_amount, parse_amount


def _get(url):
    with urllib.request.urlopen(url, timeout=15) as r:
        return json.load(r)


def _post(url, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.load(e)


def _password(confirm=False, env="HALVANE_PASSWORD"):
    if os.environ.get(env):
        return os.environ[env]
    pw = getpass.getpass("Wallet password: ")
    if confirm and getpass.getpass("Repeat password: ") != pw:
        sys.exit("Passwords do not match.")
    return pw


def _load(path, env="HALVANE_PASSWORD"):
    try:
        return Wallet.load(path, _password(env=env))
    except (WalletError, FileNotFoundError) as e:
        sys.exit(f"Could not open wallet: {e}")


def _scheme_id(name):
    try:
        return crypto.scheme_by_name(name).id
    except ValueError as e:
        sys.exit(str(e))


def main(argv=None):
    p = argparse.ArgumentParser(prog="halvane", description="Halvane (HLVN) post-quantum blockDAG testnet")
    p.add_argument("--node", default="http://127.0.0.1:8545", help="node API URL")
    sub = p.add_subparsers(dest="cmd", required=True)
    schemes = [s.name for s in crypto.SCHEMES.values() if s.active]

    s = sub.add_parser("new-wallet", help="create a wallet with a 24-word recovery phrase")
    s.add_argument("--out", default="wallet.json")
    s.add_argument("--scheme", default=crypto.SCHEMES[crypto.DEFAULT_SCHEME].name, choices=schemes)
    s = sub.add_parser("restore-wallet", help="restore a wallet from its recovery phrase")
    s.add_argument("--out", default="wallet.json")
    s.add_argument("--scheme", default=crypto.SCHEMES[crypto.DEFAULT_SCHEME].name, choices=schemes)
    s = sub.add_parser("address")
    s.add_argument("--wallet", default="wallet.json")
    s = sub.add_parser("balance")
    s.add_argument("address", nargs="?")
    s.add_argument("--wallet", default="wallet.json")
    s = sub.add_parser("send", help="send HLVN")
    s.add_argument("to")
    s.add_argument("amount", help="amount in HLVN, e.g. 2.5")
    s.add_argument("--fee", type=int, help="fee in vanes (default: minimum for the size)")
    s.add_argument("--memo", default="")
    s.add_argument("--wallet", default="wallet.json")
    s = sub.add_parser("faucet", help="claim free testnet coins")
    s.add_argument("address", nargs="?")
    s.add_argument("--wallet", default="wallet.json")
    s = sub.add_parser("mine", help="ask a local node to mine blocks")
    s.add_argument("--to", required=True, help="address that receives the rewards")
    s.add_argument("-n", type=int, default=1)
    sub.add_parser("info")
    sub.add_parser("schemes", help="list supported signature schemes")
    sub.add_parser("bench", help="measure signature speed and transaction sizes")
    s = sub.add_parser("node", help="run a full node")
    s.add_argument("--port", type=int, default=8545)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--data", default="halvane-blocks.dat")
    s.add_argument("--peer", action="append", default=[])
    s.add_argument("--mine-to", help="address to mine to in the background")
    s.add_argument("--faucet-wallet", help="keystore funding a testnet faucet (password in HALVANE_FAUCET_PASSWORD)")
    s.add_argument("-v", "--verbose", action="store_true")

    a = p.parse_args(argv)
    if a.cmd in ("new-wallet", "restore-wallet"):
        if os.path.exists(a.out):
            sys.exit(f"{a.out} already exists; refusing to overwrite it.")
        sid = _scheme_id(a.scheme)
        if a.cmd == "new-wallet":
            w = Wallet.create(scheme_id=sid)
        else:
            phrase = os.environ.get("HALVANE_MNEMONIC") or getpass.getpass("Recovery phrase (24 words): ")
            try:
                w = Wallet(" ".join(phrase.split()), scheme_id=sid)
            except WalletError as e:
                sys.exit(str(e))
        w.save(a.out, _password(confirm=True))
        if a.cmd == "new-wallet":
            print("Write down these 24 words, in order, and keep them offline.")
            print("They are the only way to recover your coins.\n")
            for i, word in enumerate(w.mnemonic.split(), 1):
                print(f"{i:>2}. {word}")
            print()
        print(f"Saved encrypted wallet to {a.out}\nScheme:  {w.scheme.name}\nAddress: {w.address}")
    elif a.cmd == "address":
        print(_load(a.wallet).address)
    elif a.cmd == "balance":
        addr = a.address or _load(a.wallet).address
        print(f"{_get(f'{a.node}/address/{addr}')['balance_hlvn']} HLVN")
    elif a.cmd == "send":
        w = _load(a.wallet)
        try:
            to, amount = crypto.decode_address(a.to), parse_amount(a.amount)
        except (ValueError, WalletError) as e:
            sys.exit(str(e))
        acct = _get(f"{a.node}/address/{w.address}")
        tx = w.build_tx(to, amount, acct["next_nonce"], a.fee, a.memo.encode(),
                        include_key=not acct["registered"] and acct["pending"] == 0)
        print(f"Sending {format_amount(amount)} HLVN (fee {tx.fee} vanes, {tx.size} bytes)")
        print(_post(f"{a.node}/tx", {"raw": tx.encode().hex()}))
    elif a.cmd == "faucet":
        print(_post(f"{a.node}/faucet", {"address": a.address or _load(a.wallet).address}))
    elif a.cmd == "mine":
        print(json.dumps(_post(f"{a.node}/mine", {"address": a.to, "n": a.n}), indent=2))
    elif a.cmd == "info":
        print(json.dumps(_get(f"{a.node}/info"), indent=2))
    elif a.cmd == "schemes":
        for s in crypto.SCHEMES.values():
            status = "default" if s.id == crypto.DEFAULT_SCHEME else ("active" if s.active else "reserved")
            print(f"0x{s.id:02x}  {s.name:20} {s.family:8} NIST cat {s.nist_category}  "
                  f"key {s.pk_len:>5} B  sig {s.sig_len:>5} B  {status}")
    elif a.cmd == "bench":
        from . import bench
        bench.run()
    elif a.cmd == "node":
        from . import node as node_mod
        logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING, format="%(asctime)s %(message)s")
        fw = _load(a.faucet_wallet, env="HALVANE_FAUCET_PASSWORD") if a.faucet_wallet else None
        miner = crypto.decode_address(a.mine_to) if a.mine_to else None
        node_mod.serve(a.port, a.host, a.data, a.peer, miner, fw)


if __name__ == "__main__":
    main()
