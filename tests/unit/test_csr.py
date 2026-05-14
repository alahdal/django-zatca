"""Smoke tests for CSR generation."""
from __future__ import annotations

from cryptography import x509
from cryptography.x509.oid import NameOID

from django_zatca.services.csr import (
    CsrSubject,
    OID_BUSINESS_CATEGORY,
    OID_CERTIFICATE_TEMPLATE_NAME,
    OID_REGISTERED_ADDRESS,
    OID_SURNAME,
    OID_TITLE,
    OID_USER_ID,
    generate_keypair_and_csr,
)


def _subject() -> CsrSubject:
    return CsrSubject(
        common_name="Test Clinic",
        organization_name="Test Clinic LLC",
        organizational_unit="Main Branch",
        vat_number="300123456789003",
        registered_address="Riyadh",
        industry="Healthcare",
        invoice_type_flags="1100",
        egs_serial_number="UNIT-TEST",
    )


def test_csr_uses_secp256k1_and_sha256():
    private_key_pem, csr_pem = generate_keypair_and_csr(_subject(), otp="", environment="sandbox")
    csr = x509.load_pem_x509_csr(csr_pem)
    assert csr.signature_hash_algorithm.name == "sha256"
    # secp256k1 curve: pyca's OID for it is on the public key.
    pubkey = csr.public_key()
    assert pubkey.curve.name == "secp256k1"
    assert b"BEGIN PRIVATE KEY" in private_key_pem


def test_csr_emits_two_extensions_in_order():
    _, csr_pem = generate_keypair_and_csr(_subject(), otp="", environment="sandbox")
    csr = x509.load_pem_x509_csr(csr_pem)
    oids = [ext.oid for ext in csr.extensions]
    assert oids == [OID_CERTIFICATE_TEMPLATE_NAME, x509.SubjectAlternativeName.oid]


def test_csr_san_carries_required_rdns():
    _, csr_pem = generate_keypair_and_csr(_subject(), otp="", environment="sandbox")
    csr = x509.load_pem_x509_csr(csr_pem)
    san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    dir_name = next(gn for gn in san_ext.value if isinstance(gn, x509.DirectoryName))
    names = {attr.oid: attr.value for attr in dir_name.value}
    assert names[OID_USER_ID] == "300123456789003"
    assert names[OID_TITLE] == "1100"
    assert names[OID_REGISTERED_ADDRESS] == "Riyadh"
    assert names[OID_BUSINESS_CATEGORY] == "Healthcare"
    # SN: pipe-delimited serial, UTF-8 type (the implementation normalizes).
    assert names[OID_SURNAME].startswith("1-")


def test_csr_template_name_switches_by_environment():
    """certificateTemplateName carries an env-specific PrintableString."""
    for env, expected in (
        ("sandbox", b"TSTZATCA-Code-Signing"),
        ("simulation", b"PREZATCA-Code-Signing"),
        ("production", b"ZATCA-Code-Signing"),
    ):
        _, csr_pem = generate_keypair_and_csr(_subject(), otp="", environment=env)
        csr = x509.load_pem_x509_csr(csr_pem)
        ext = csr.extensions.get_extension_for_oid(OID_CERTIFICATE_TEMPLATE_NAME)
        assert expected in ext.value.value
