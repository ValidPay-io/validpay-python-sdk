# validpay (Python SDK) — agent context

Python SDK for the ValidPay document-sealing API (`api.validpay.com`). MIT licensed. Public repository. Installed with `pip install validpay`.

## Commands
```
python -m pytest        # test suite
python -m build         # package
```

## API shape: the one thing to know
`create_intent()` seals with **End-Cell** (3-of-3) and returns `qr_mac`, the one-time anti-fake code. The verify URL must carry it (`?m=`): use `result.verify_url()` or `embed_qr(..., qr_mac=...)`. Verifiers pass it as `verify_intent(..., qr_mac=...)`; `parse_verify_url()` reads it from a scanned URL.

## Versions
PyPI is at **1.6.0** (whose defaults the API refuses). `main` carries **1.7.0**, prepared and not published: publishing is the maintainer's decision.

## Notes for agents working in this repo

- Keep this file to **build, test and API facts**. This repository is public: no roadmaps, no pricing, no unreleased plans, no internal strategy.
- Wording in the README and docs must stay accurate: the seal is **tamper-evident** (any alteration is detectable), protected by a **3-of-3 key split** — never "tamper-proof", "split key", or "zero-knowledge".
- Releases are cut by the maintainer. Do not publish a package version as part of an ordinary change.
