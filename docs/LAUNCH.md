# Halvane Fair-Launch Plan

Halvane copies how the most durable proof-of-work coins launched, not how hype tokens do it.

- **Bitcoin** published its whitepaper to a cryptography mailing list for expert criticism. It released working, open-source code a few months later, and an early faucet gave away coins so anyone could try it.
- **Kaspa** launched in November 2021 with no premine, no presale and no coin allocations. It wrote up its launch plan in public, and anyone can verify that its genesis block was empty.

## Commitments (permanent)

1. No premine, presale, ICO, airdrop to insiders, developer fee or founder allocation. Every coin is mined.
2. All code is MIT-licensed and public before launch.
3. The mainnet date and genesis parameters are announced at least 30 days in advance.
4. The genesis block will commit to a **future Bitcoin block hash** chosen before the announcement. That proves nobody could have mined Halvane before that moment.
5. No price promises, no paid promotion without disclosure, and no exchange listing deals that involve insider coins.

## Phases

| Phase | Gate to move on |
|---|---|
| 1. Expert review | Whitepaper and spec posted to cryptography and PQC communities, and serious feedback addressed |
| 2. Public testnet | Community nodes and miners, faucet live, bug bounty open, 3+ months without consensus bugs |
| 3. Hardening | Audited ML-DSA library, P2P gossip protocol, contextual validation, finality window; FN-DSA activation once FIPS 206 is final |
| 4. Audit and legal | Independent security audit published, and securities counsel review |
| 5. Mainnet announcement | Date, genesis rules and binaries published 30+ days ahead |
| 6. Fair-launch genesis | Mining opens to everyone at the same moment |

## Funding development without a premine

A fair launch leaves no treasury. Kaspa covered development through community fundraising instead. Halvane will do the same: voluntary donations to a public, multi-signature address with published spending reports, plus grants. Nothing is taken from block rewards.

## Running a public testnet node

Any always-on machine works: a small VPS, a home server, or a container host.

```bash
docker build -t halvane .
docker run -d --name halvane -p 8545:8545 -v halvane-data:/data \
  -e MINE_TO=thlv1... halvane
```

Then open port 8545 and share `http://YOUR-IP:8545` so others can join with
`halvane node --peer http://YOUR-IP:8545`. The explorer is served at the same address.
