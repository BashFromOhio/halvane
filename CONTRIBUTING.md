# Contributing to Halvane

Thanks for helping. Halvane is community software with no company behind it, so every review, test and node matters.

## Ways to help

- **Run a testnet node** and report anything odd.
- **Review the cryptography and consensus code.** Read `docs/SPEC.md` first.
- **Pick up an issue** labelled `good first issue` or `help wanted`.
- **Write docs** or translate them.

## Development

```bash
git clone [REPO URL] && cd halvane
pip install -e ".[dev]"
pytest -q
ruff check .
```

## Pull requests

1. Open an issue first for anything bigger than a small fix.
2. Keep each PR to one change, and include tests.
3. CI (tests and lint) must pass.
4. Consensus changes need a written rationale in the PR and at least two reviewer approvals.
5. Sign off your commits (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).

## Conduct

This project follows the [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/). Report problems to **[CONDUCT CONTACT EMAIL]**.

## What we won't accept

- Premines, developer fees, hidden allocations or any change that gives insiders coins
- Promotional content about price
