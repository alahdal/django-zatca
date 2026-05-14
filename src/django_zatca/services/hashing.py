"""
Canonicalization + SHA-256 helpers for ZATCA.

The "invoice hash" is the base64 SHA-256 of the canonicalized XML **after
removing** the UBLExtensions, Signature, and QR AdditionalDocumentReference
elements. Order of operations matters — see xml_builder for the canonical
shape and signing for how the hash is woven back in.
"""
from __future__ import annotations

import base64
import hashlib
from io import BytesIO

from lxml import etree


NAMESPACES = {
    "cbc": "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2",
    "cac": "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2",
    "ext": "urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2",
    "sig": "urn:oasis:names:specification:ubl:schema:xsd:CommonSignatureComponents-2",
    "sac": "urn:oasis:names:specification:ubl:schema:xsd:SignatureAggregateComponents-2",
    "sbc": "urn:oasis:names:specification:ubl:schema:xsd:SignatureBasicComponents-2",
    "ds":  "http://www.w3.org/2000/09/xmldsig#",
    "xades": "http://uri.etsi.org/01903/v1.3.2#",
}


def c14n(element: etree._Element) -> bytes:
    """Inclusive C14N (C14N 1.0/1.1) — ZATCA's required form per the security
    reference (section 2.3.3 transform: ``http://www.w3.org/2006/12/xml-c14n11``).

    ``exclusive=False`` selects inclusive c14n 1.0. Byte-equivalent to c14n 1.1
    for invoice XML since we do not use ``xml:base`` / ``xml:id`` attributes.
    """
    buf = BytesIO()
    tree = etree.ElementTree(element)
    tree.write_c14n(buf, exclusive=False, with_comments=False)
    return buf.getvalue()


def remove_phase2_blocks(root: etree._Element) -> etree._Element:
    """Return a deep copy of ``root`` with the three elements the ZATCA
    security reference requires stripped before hashing:

        not(//ancestor-or-self::ext:UBLExtensions)
        not(//ancestor-or-self::cac:Signature)
        not(//ancestor-or-self::cac:AdditionalDocumentReference[cbc:ID='QR'])

    The result is what gets hashed. Exposed so tests can assert the pre-hash
    shape.
    """
    # deepcopy via from_string is safer than copy.deepcopy for lxml when
    # namespaces are involved — it preserves prefix bindings exactly.
    doc = etree.fromstring(etree.tostring(root))

    for el in doc.findall("ext:UBLExtensions", NAMESPACES):
        el.getparent().remove(el)

    # cac:Signature (UBL signature metadata inside the invoice body) — NOT
    # ds:Signature (which lives inside UBLExtensions and is stripped with it).
    for el in doc.findall("cac:Signature", NAMESPACES):
        el.getparent().remove(el)

    # Drop the QR AdditionalDocumentReference by matching cbc:ID == "QR".
    for adr in doc.findall("cac:AdditionalDocumentReference", NAMESPACES):
        ident = adr.find("cbc:ID", NAMESPACES)
        if ident is not None and (ident.text or "").strip() == "QR":
            adr.getparent().remove(adr)

    return doc


def zatca_digest_b64(data: bytes) -> str:
    """Return ZATCA's ds:DigestValue convention: ``base64(hex(sha256(data)))``.

    This *differs* from the W3C XMLDSig standard, which uses
    ``base64(sha256(data))`` directly. A ZATCA-signed invoice's DigestValue
    decodes to a 64-char hex string, not raw 32 bytes — you can verify this
    against any published sample. Used for the invoice hash, the
    SignedProperties digest, and the CertDigest inside SignedProperties.
    """
    return base64.b64encode(
        hashlib.sha256(data).hexdigest().encode("ascii")
    ).decode("ascii")


def invoice_hash_raw(root: etree._Element) -> bytes:
    """Return the raw 32-byte SHA-256 digest of the canonicalized invoice.

    Required for QR tag 6, which must be the 32 raw bytes per the security
    reference (section 4.1 Tag 6).
    """
    stripped = remove_phase2_blocks(root)
    canonical = c14n(stripped)
    return hashlib.sha256(canonical).digest()


def invoice_hash_base64(root: etree._Element) -> str:
    """Return the ZATCA-format invoice hash for ds:DigestValue / PIH chain."""
    stripped = remove_phase2_blocks(root)
    canonical = c14n(stripped)
    return zatca_digest_b64(canonical)


GENESIS_PIH = zatca_digest_b64(b"0")
"""Placeholder PIH for the very first invoice in a chain — ZATCA-specified.

Equals ``base64(hex(sha256("0")))`` =
``"NWZlY2ViNjZmZmM4NmYzOGQ5NTI3ODZjNmQ2OTZjNzljMmRiYzIzOWRkNGU5MWI0NjcyOWQ3M2EyN2ZiNTdlOQ=="``,
the value ZATCA documents in section 3 of the security reference.
"""
