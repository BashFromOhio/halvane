# Security Policy

Halvane is experimental software and has not been audited. Don't use it to hold anything of value.

## Reporting a vulnerability

**Please don't open a public issue for security bugs.** Use GitHub's private vulnerability reporting ("Report a vulnerability" under the Security tab), or email **[SECURITY CONTACT EMAIL]**.

Include:
- the affected version or commit
- steps to reproduce, or a proof of concept
- the impact you expect, such as theft, inflation, a chain split or denial of service

We aim to acknowledge reports within 72 hours and to agree on a disclosure date with you, normally within 90 days.

## In scope

- Consensus bugs: inflation, double spends, invalid blocks accepted, chain splits
- Signature or address handling, including malleability, forgery and checksum bypass
- Wallet key derivation and keystore encryption
- Remote crashes or resource exhaustion in the node

## Supported versions

Only the latest release on the `main` branch gets fixes during testnet.
