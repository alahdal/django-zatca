"""
CSR generation for ZATCA Phase 2 onboarding.

Pure-Python implementation built with ``cryptography``. Mirrors the structure
that ZATCA's validator accepts — verified against the Simulation gateway
using the taxpayer's known-working ``csr.conf``.

The shape that passes ZATCA validation (everything else is rejected):

* **Key**  — secp256k1, ECDSA-with-SHA256.
* **Subject DN**, in this exact order::

      CN / OU / O / C / L / ST

* **Extensions** — exactly two, in this order::

      certificateTemplateName (OID 1.3.6.1.4.1.311.20.2)
          ASN.1 PrintableString, value depends on target gateway:
              sandbox    -> TSTZATCA-Code-Signing
              simulation -> PREZATCA-Code-Signing
              production -> ZATCA-Code-Signing
      subjectAltName
          DirectoryName with RDNs in this order:
              SN                (2.5.4.4)   — "1-<solution>|2-<model>|3-<serial>"
              UID               (0.9.2342.19200300.100.1.1) — 15-digit VAT
              title             (2.5.4.12)  — 4-char TSCZ flags, e.g. "1100"
              registeredAddress (2.5.4.26)
              businessCategory  (2.5.4.15)

Two traps worth naming:

1. **Do NOT add basicConstraints or keyUsage.** ZATCA's validator rejects
   a CSR that carries them. (The reference ``csr.conf`` defines a
   ``[v3_req]`` section with both, but a duplicate ``req_extensions = req_ext``
   line in ``[req]`` makes OpenSSL skip it entirely — the CSR ends up with
   only the two extensions above.)
2. **The OTP is NOT in the CSR.** It travels only in the ``OTP`` HTTP
   header on ``/compliance``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


SECP256K1 = ec.SECP256K1()

# UTF8String tag — required on the SAN's ``SN`` RDN because the pipe-delimited
# EGS serial ("1-…|2-…|3-…") contains characters PrintableString rejects.
_TYPE_UTF8 = x509.name._ASN1Type.UTF8String

DEFAULT_INVOICE_TYPE_FLAGS = "1100"  # Standard + Simplified

# Gateway → PrintableString value in the certificateTemplateName extension.
_TEMPLATE_NAMES = {
    "sandbox": "TSTZATCA-Code-Signing",
    "simulation": "PREZATCA-Code-Signing",
    "production": "ZATCA-Code-Signing",
}

# Microsoft's certificateTemplateName extension OID. ZATCA reuses it with
# a fixed PrintableString value (chosen per environment, above).
OID_CERTIFICATE_TEMPLATE_NAME = x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2")

# SAN RDN OIDs — these exact identifiers are what ZATCA's parser looks up.
OID_SURNAME = x509.ObjectIdentifier("2.5.4.4")
OID_USER_ID = x509.ObjectIdentifier("0.9.2342.19200300.100.1.1")
OID_TITLE = x509.ObjectIdentifier("2.5.4.12")
OID_REGISTERED_ADDRESS = x509.ObjectIdentifier("2.5.4.26")
OID_BUSINESS_CATEGORY = x509.ObjectIdentifier("2.5.4.15")


@dataclass(frozen=True)
class CsrSubject:
    common_name: str
    organization_name: str
    organizational_unit: str
    country: str = "SA"
    locality: str = "Riyadh"
    state: str = "Riyadh"
    vat_number: str = ""
    cr_number: str = ""
    registered_address: str = ""
    industry: str = "IT"
    invoice_type_flags: str = DEFAULT_INVOICE_TYPE_FLAGS
    egs_serial_number: str = ""


def _template_name_for(environment: str) -> str:
    return _TEMPLATE_NAMES.get(environment, _TEMPLATE_NAMES["production"])


def _normalize_egs_serial(subject: CsrSubject) -> str:
    raw = (subject.egs_serial_number or "").strip()
    if raw.startswith("1-") and "|2-" in raw and "|3-" in raw:
        return raw
    fallback_id = raw or subject.common_name or "egs"
    return f"1-flows|2-care|3-{fallback_id}"


def _printable_string_der(value: str) -> bytes:
    """DER-encode ``value`` as an ASN.1 PrintableString (tag 0x13).

    Short-form length only — all valid template names fit in <127 bytes.
    """
    payload = value.encode("ascii")
    if len(payload) > 0x7F:
        raise ValueError("PrintableString too long for short-form DER length.")
    return bytes([0x13, len(payload)]) + payload


def generate_keypair_and_csr(
    subject: CsrSubject,
    otp: str,
    environment: str = "production",
) -> Tuple[bytes, bytes]:
    """Return ``(private_key_pem, csr_pem)``.

    ``environment`` picks the PrintableString inside the
    ``certificateTemplateName`` extension (sandbox/simulation/production).

    The OTP is accepted for API compatibility only; it's sent as an HTTP
    header, never encoded in the CSR.
    """
    del otp

    key = ec.generate_private_key(SECP256K1)
    egs_serial = _normalize_egs_serial(subject)
    template_value = _template_name_for(environment)

    # Subject DN — CN / OU / O / C / L / ST, in that order. ZATCA's parser
    # reads attributes positionally in some places, so order matters.
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, subject.common_name),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, subject.organizational_unit),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, subject.organization_name),
        x509.NameAttribute(NameOID.COUNTRY_NAME, subject.country or "SA"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, subject.locality or "Riyadh"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, subject.state or "Riyadh"),
    ])

    # SAN DirectoryName — five RDNs in the exact order ZATCA expects.
    # ``SN`` is UTF8String because the pipe-delimited serial contains
    # characters PrintableString rejects.
    san_dir_name = x509.Name([
        x509.NameAttribute(OID_SURNAME, egs_serial, _type=_TYPE_UTF8),
        x509.NameAttribute(OID_USER_ID, subject.vat_number or "0"),
        x509.NameAttribute(OID_TITLE, subject.invoice_type_flags or DEFAULT_INVOICE_TYPE_FLAGS),
        x509.NameAttribute(OID_REGISTERED_ADDRESS, subject.registered_address or "N/A"),
        x509.NameAttribute(OID_BUSINESS_CATEGORY, subject.industry or "IT"),
    ])

    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(name)
        # certificateTemplateName first, SAN second — matches the reference.
        .add_extension(
            x509.UnrecognizedExtension(
                OID_CERTIFICATE_TEMPLATE_NAME,
                _printable_string_der(template_value),
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DirectoryName(san_dir_name)]),
            critical=False,
        )
    )

    csr = builder.sign(private_key=key, algorithm=hashes.SHA256())

    private_key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM)
    return private_key_pem, csr_pem


def public_key_raw_bytes(private_key_pem: bytes) -> bytes:
    """Return the uncompressed EC public key point (65 bytes, 0x04 || X || Y).

    Used as TLV tag 8 of the Phase-2 QR.
    """
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
