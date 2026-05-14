"""
ZATCA service layer.

Pure modules (no Django ORM dependency):
    csr            - EC secp256k1 keypair + CSR with ZATCA-mandated extensions.
    hashing        - Canonicalize + SHA-256 -> Base64 for invoice + PIH chain.
    xml_builder    - UBL 2.1 simplified-invoice XML.
    signing        - XAdES-B-B signature with SignedProperties block.
    qr_phase1      - 5-tag TLV QR (Phase 1, B2C-or-B2B QR strip).
    qr_phase2      - 9-tag TLV QR (Phase 2, extends Phase 1).

Django-aware modules:
    keystore       - Fernet seal / unseal using settings.ZATCA_FERNET_KEY.
    client         - HTTP wrapper for ZATCA Fatoora endpoints.
    onboarding     - CSR -> /compliance -> sample set -> /production/csids.
    reporting      - report_simplified / clear_standard entry points.
"""
