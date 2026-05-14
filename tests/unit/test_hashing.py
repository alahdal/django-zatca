"""Unit tests for ZATCA canonicalization + hashing helpers."""
from __future__ import annotations

import base64
import hashlib

from lxml import etree

from django_zatca.services.hashing import (
    GENESIS_PIH,
    NAMESPACES,
    c14n,
    invoice_hash_base64,
    invoice_hash_raw,
    remove_phase2_blocks,
    zatca_digest_b64,
)


def test_zatca_digest_b64_is_base64_of_hex_sha256():
    """ZATCA's DigestValue convention is base64(hex(sha256(data)))."""
    data = b"hello"
    expected = base64.b64encode(hashlib.sha256(data).hexdigest().encode("ascii")).decode("ascii")
    assert zatca_digest_b64(data) == expected


def test_genesis_pih_matches_zatca_documented_value():
    """The PIH for the first invoice is base64(hex(sha256('0')))."""
    assert GENESIS_PIH == zatca_digest_b64(b"0")
    # Sanity: 88 chars for base64 of 64-char hex.
    assert len(GENESIS_PIH) == 88


def _minimal_invoice() -> etree._Element:
    root = etree.Element(
        "Invoice",
        nsmap={
            None: "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2",
            "cac": NAMESPACES["cac"],
            "cbc": NAMESPACES["cbc"],
            "ext": NAMESPACES["ext"],
        },
    )
    # UBLExtensions block — must be stripped before hashing.
    etree.SubElement(root, f"{{{NAMESPACES['ext']}}}UBLExtensions")
    etree.SubElement(root, f"{{{NAMESPACES['cbc']}}}ID").text = "INV-1"
    # cac:Signature — must be stripped before hashing.
    etree.SubElement(root, f"{{{NAMESPACES['cac']}}}Signature")
    # QR AdditionalDocumentReference — must be stripped before hashing.
    adr = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}AdditionalDocumentReference")
    etree.SubElement(adr, f"{{{NAMESPACES['cbc']}}}ID").text = "QR"
    # ICV AdditionalDocumentReference — must remain.
    adr2 = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}AdditionalDocumentReference")
    etree.SubElement(adr2, f"{{{NAMESPACES['cbc']}}}ID").text = "ICV"
    return root


def test_remove_phase2_blocks_strips_three_required_elements():
    stripped = remove_phase2_blocks(_minimal_invoice())
    serialized = etree.tostring(stripped)
    assert b"UBLExtensions" not in serialized
    # cac:Signature should be gone; ICV AdditionalDocumentReference should remain.
    assert b"<cac:Signature" not in serialized
    assert b'<cbc:ID>QR</cbc:ID>' not in serialized
    assert b'<cbc:ID>ICV</cbc:ID>' in serialized


def test_invoice_hash_raw_returns_32_bytes():
    raw = invoice_hash_raw(_minimal_invoice())
    assert isinstance(raw, bytes)
    assert len(raw) == 32   # SHA-256 digest size


def test_invoice_hash_base64_matches_zatca_convention():
    root = _minimal_invoice()
    canonical = c14n(remove_phase2_blocks(root))
    expected = zatca_digest_b64(canonical)
    assert invoice_hash_base64(root) == expected
