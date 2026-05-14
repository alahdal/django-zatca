# Changelog

All notable changes to this project will be documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-05-14
### Added
- Initial release.
- ZATCA Phase 2 onboarding state machine (CSR, /compliance, sample set, /production/csids).
- XAdES-B-B invoice signing (UBL 2.1).
- Live reporting (simplified, B2C) and clearance (standard, B2B).
- Production CSID renewal.
- Phase 1 (5-tag) and Phase 2 (9-tag) TLV QR builders.
- Swappable tenant model via `settings.ZATCA_TENANT_MODEL`.
- Fernet-sealed at-rest storage for private keys and CSID secrets.
