# Contributing

Useful contributions:

- A rule tied to a specific passage of a CERT, FBI, CISA, FinCEN or other public primary source,
  with the quote, the URL and a test.
- Log adapters (Kong, Envoy, AWS API Gateway, NGINX JSON) that produce the JSONL in docs/format.md,
  with a synthetic fixture.
- Statement readers for common formats (CAMT.053, BAI2, MT940) that produce the CSV in
  docs/format.md.

Code changes:

- `ruff check .`, `ruff format --check .`, `python scripts/check.py`, `mypy` and `pytest -q` must pass.
- Standard library only at runtime. No network calls.
- Every code goes in `src/payoutwatch/codes.py` and `docs/codes.md`; a test enforces it.
- `scan` and `Watch.observe` must agree; a property test enforces it. Prune any new sliding window.
- Synthetic data only. Never commit a real log line, account, credential or case.
