# validpay (Python SDK) — agent context

Python SDK for the ValidPay document-sealing API (`api.validpay.com`). MIT licensed. Public repository. Installed with `pip install validpay`.

## Commands
```
python -m pytest        # test suite
python -m build         # package
```

## API shape — the one thing to know
🔴 `create_intent()` still defaults to the **legacy** creation path. For 3-of-3 **End-Cell** issuance — which the API now requires for new seals — call **`create_end_cell_intent()`**. This is the most common integration mistake with this SDK; examples and documentation must use the End-Cell call.

## Versions
`main` and PyPI are both at **1.6.0**. The default-path change above is expected in 1.7.0; until it ships, do not describe `create_intent()` as End-Cell.

## Notes for agents working in this repo

- Keep this file to **build, test and API facts**. This repository is public: no roadmaps, no pricing, no unreleased plans, no internal strategy.
- Wording in the README and docs must stay accurate: the seal is **tamper-evident** (any alteration is detectable), protected by a **3-of-3 key split** — never "tamper-proof", "split key", or "zero-knowledge".
- Releases are cut by the maintainer. Do not publish a package version as part of an ordinary change.
