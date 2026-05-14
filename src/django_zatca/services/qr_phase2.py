"""
Phase-2 TLV QR: the five Phase-1 tags plus four cryptographic tags.

Tag layout (ZATCA v2.x). The encoding of each cryptographic tag was found
empirically by comparing against ZATCA's QR validator error codes — the
spec (§ 4.1) says tags 6-9 are raw binary, but the live validator treats
tags 6 and 7 as Base64 strings and tags 8/9 as raw DER:

    1 — seller name                      (UTF-8 string)
    2 — VAT registration number          (UTF-8 string)
    3 — timestamp (ISO-8601)             (UTF-8 string)
    4 — total with VAT                   (UTF-8 string)
    5 — VAT total                        (UTF-8 string)
    6 — invoice hash                     (UTF-8 of ``base64(raw sha256)`` —
                                          W3C format, same string as the
                                          ``invoiceHash`` submitted in the
                                          API body)
    7 — ECDSA signature value            (UTF-8 of ``base64(DER signature)``
                                          — matches ``ds:SignatureValue``)
    8 — EC public key                    (raw DER SubjectPublicKeyInfo
                                          bytes, ~88 bytes)
    9 — signature of the public-key      (raw CA signature bytes from the
        certificate (simplified-only)     signing cert, ~70 bytes)
"""
from __future__ import annotations

import base64


def _tlv_bytes(tag: int, value: bytes) -> bytes:
    """Raw TLV encoder — accepts arbitrary bytes (tags 7/8/9 are binary).

    Tag is one byte; length is BER-style (single byte for <=127, two bytes
    with 0x81 marker otherwise). ZATCA signatures can exceed 127 bytes so
    BER length is required for tags 7 and 9.
    """
    if len(value) <= 127:
        length = bytes([len(value)])
    elif len(value) <= 255:
        length = bytes([0x81, len(value)])
    else:
        raise ValueError(f"TLV value for tag {tag} exceeds 255 bytes.")
    return bytes([tag]) + length + value


def build(
    *,
    seller_name: str,
    vat_number: str,
    timestamp_iso: str,
    total_with_vat: str,
    vat_total: str,
    invoice_hash_b64: str,
    signature_b64: str,
    public_key_bytes: bytes,
    cert_signature_bytes: bytes,
) -> str:
    """Return the Base64-encoded 9-tag TLV payload.

    * ``invoice_hash_b64`` — ``base64(raw sha256)`` string (W3C format).
    * ``signature_b64`` — ``base64(DER signature)`` string.
    * ``public_key_bytes`` — raw DER ``SubjectPublicKeyInfo`` bytes.
    * ``cert_signature_bytes`` — raw bytes of the CA's signature on the
      compliance cert (``cert.signature``).
    """
    tags = [
        (1, seller_name.encode("utf-8")),
        (2, vat_number.encode("utf-8")),
        (3, timestamp_iso.encode("utf-8")),
        (4, total_with_vat.encode("utf-8")),
        (5, vat_total.encode("utf-8")),
        (6, invoice_hash_b64.encode("utf-8")),
        (7, signature_b64.encode("utf-8")),
        (8, public_key_bytes),
        (9, cert_signature_bytes),
    ]
    payload = b"".join(_tlv_bytes(tag, value) for tag, value in tags)
    return base64.b64encode(payload).decode("ascii")
