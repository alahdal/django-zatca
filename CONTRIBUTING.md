# Contributing

Thanks for thinking about contributing. ZATCA work is detail-heavy — small changes can silently break compliance — so the process below is a bit more careful than usual.

## Setup

```bash
git clone https://github.com/Aalahdal/django-zatca
cd django-zatca
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Ground rules

- **No silent canonicalization changes.** Anything that touches `hashing.py`, `signing.py`, or `xml_builder.py` must come with a test that pins the bytes (golden fixture). Reviewers will compare against a known-good ZATCA-accepted invoice.
- **Sandbox runs welcome.** If you've reproduced an issue against ZATCA's sandbox or simulation gateway, paste the full response body in the PR. Don't redact request IDs — they're useful for ZATCA support tickets.
- **No new dependencies without a discussion.** Open an issue first.
- **Conventional commits.** `feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`. Breaking changes use `feat!:` and explain the migration in the PR body.

## Test layout

- `tests/unit/` — pure-Python tests, no Django ORM.
- `tests/integration/` — Django ORM tests against a sqlite test DB.
- `tests/sandbox/` — opt-in tests that hit the real ZATCA sandbox (skipped without env vars).

## What we want

- More edge cases in `xml_builder.py` (multi-rate VAT, foreign currency, exempt lines).
- Better error mapping in `client.py` (ZATCA returns rich validation payloads — surface them).
- Documentation for the common rejection codes (`invoice_hash_invalid`, `INVOICE_SIGNATURE_VALUE_QRCODE_INVALID`, etc.).

## What we don't want (yet)

- Async support. Coming in 0.2.
- A web UI for onboarding. Out of scope for this package.
- ERP integrations. Build them on top.
