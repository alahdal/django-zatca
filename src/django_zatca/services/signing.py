"""
XAdES-B-B envelope for ZATCA Phase 2.

Given a pre-signed UBL tree + a PEM-encoded EC private key + the matching
PEM-encoded certificate, this module:

1. Computes the invoice hash (SHA-256 over the canonicalized tree minus
   UBLExtensions/Signature/QR) — see :mod:`hashing`.
2. Builds the ``xades:SignedProperties`` block (signing-time + cert digest).
3. Canonicalizes SignedProperties, hashes it.
4. Builds the ``ds:SignedInfo`` block with references to both the invoice
   payload and SignedProperties, using the hashes above.
5. Canonicalizes SignedInfo and signs with ECDSA(secp256k1, SHA-256).
6. Writes the complete ``<ext:UBLExtensions>`` block into the tree.

The result is the invoice hash (for QR tag 6), the raw signature bytes (for
QR tag 7), the uncompressed EC public key (for tag 8), the cert-signature
bytes (for tag 9), and the fully signed XML as a UTF-8 byte string.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from lxml import etree

import re

from . import qr_phase2
from .hashing import (
    NAMESPACES,
    c14n,
    invoice_hash_base64,
    invoice_hash_raw,
    zatca_digest_b64,
)


# ---------------------------------------------------------------------------
# Byte-exact templates for the elements whose hashes ZATCA cross-checks.
#
# We hash these strings directly and substitute them back into the serialized
# invoice after lxml serialization. This removes all canonicalization risk:
# whatever bytes we hashed are literally the bytes ZATCA sees. lxml's own
# serialization of these elements (with slightly different whitespace or ns
# declaration placement) is replaced out of the final payload.
# ---------------------------------------------------------------------------

_SIGNED_PROPS_TEMPLATE = (
    '<xades:SignedProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"'
    ' Id="xadesSignedProperties">'
    '<xades:SignedSignatureProperties>'
    '<xades:SigningTime>{signing_time}</xades:SigningTime>'
    '<xades:SigningCertificate>'
    '<xades:Cert>'
    '<xades:CertDigest>'
    '<ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'
    ' Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>'
    '<ds:DigestValue xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
    '{cert_digest}</ds:DigestValue>'
    '</xades:CertDigest>'
    '<xades:IssuerSerial>'
    '<ds:X509IssuerName xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
    '{issuer}</ds:X509IssuerName>'
    '<ds:X509SerialNumber xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
    '{serial}</ds:X509SerialNumber>'
    '</xades:IssuerSerial>'
    '</xades:Cert>'
    '</xades:SigningCertificate>'
    '</xades:SignedSignatureProperties>'
    '</xades:SignedProperties>'
)

# SignedInfo: every empty element uses explicit end tags (``<x></x>``) because
# C14N 1.x normalizes self-closing tags that way. Our bytes must already be in
# canonical form so ZATCA's re-canonicalization for signature verification
# doesn't reshape the element and invalidate the digest over SignedInfo.
_SIGNED_INFO_TEMPLATE = (
    '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
    '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11">'
    '</ds:CanonicalizationMethod>'
    '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256">'
    '</ds:SignatureMethod>'
    '<ds:Reference Id="invoiceSignedData" URI="">'
    '<ds:Transforms>'
    '<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">'
    '<ds:XPath>not(//ancestor-or-self::ext:UBLExtensions)</ds:XPath>'
    '</ds:Transform>'
    '<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">'
    '<ds:XPath>not(//ancestor-or-self::cac:Signature)</ds:XPath>'
    '</ds:Transform>'
    '<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">'
    "<ds:XPath>not(//ancestor-or-self::cac:AdditionalDocumentReference[cbc:ID='QR'])</ds:XPath>"
    '</ds:Transform>'
    '<ds:Transform Algorithm="http://www.w3.org/2006/12/xml-c14n11">'
    '</ds:Transform>'
    '</ds:Transforms>'
    '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256">'
    '</ds:DigestMethod>'
    '<ds:DigestValue>{invoice_hash}</ds:DigestValue>'
    '</ds:Reference>'
    '<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties"'
    ' URI="#xadesSignedProperties">'
    '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256">'
    '</ds:DigestMethod>'
    '<ds:DigestValue>{signed_props_digest}</ds:DigestValue>'
    '</ds:Reference>'
    '</ds:SignedInfo>'
)


@dataclass(frozen=True)
class SigningResult:
    # ZATCA format: base64(hex(sha256(canonical))). Used for ds:DigestValue in
    # the signed XML and for PIH chain storage on Invoice rows. ~88 chars.
    invoice_hash_b64: str
    # W3C format: base64(raw sha256(canonical)). Used for the ``invoiceHash``
    # field in ZATCA's POST body on /compliance/invoices and
    # /invoices/reporting/single. ~44 chars.
    invoice_hash_raw_b64: str
    signature_bytes: bytes
    public_key_bytes: bytes
    cert_signature_bytes: bytes
    signed_xml: bytes
    qr_b64: str  # the QR TLV payload already injected into signed_xml


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _cert_der(cert_pem: bytes) -> bytes:
    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.public_bytes(serialization.Encoding.DER)


def _ecdsa_sign(private_key_pem: bytes, payload: bytes) -> bytes:
    """Return the DER-encoded ECDSA signature.

    ZATCA's validator expects DER (``0x30 … 0x02 r 0x02 s``) in both the
    ``ds:SignatureValue`` element and QR tag 7 — diverging from the W3C
    XMLDSig-more spec which prescribes raw ``r||s``. Matching ZATCA here is
    load-bearing; using raw ``r||s`` surfaces as
    ``INVOICE_SIGNATURE_VALUE_QRCODE_INVALID``.
    """
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    return key.sign(payload, ec.ECDSA(hashes.SHA256()))


def _public_key_spki_der(private_key_pem: bytes) -> bytes:
    """Return the DER-encoded SubjectPublicKeyInfo of the public key.

    QR tag 8 must carry the *DER SPKI* of the signing public key, not the
    raw uncompressed EC point. ZATCA compares against the cert's
    ``cert.public_key().public_bytes(DER, SubjectPublicKeyInfo)``.
    """
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _cert_signature(cert_pem: bytes) -> bytes:
    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.signature


def extract_vat_from_cert(cert_pem: bytes) -> str:
    """Pull the 15-digit VAT number out of the cert's SAN DirectoryName UID.

    ZATCA's validator refuses any invoice whose seller VAT differs from the
    UID embedded in the authenticating cert, so the onboarding sample must
    reuse this exact value. Returns ``""`` if the cert has no UID RDN.
    """
    cert = x509.load_pem_x509_certificate(cert_pem)
    uid_oid = x509.ObjectIdentifier("0.9.2342.19200300.100.1.1")
    for ext in cert.extensions:
        if isinstance(ext.value, x509.SubjectAlternativeName):
            for gn in ext.value:
                if isinstance(gn, x509.DirectoryName):
                    for attr in gn.value.get_attributes_for_oid(uid_oid):
                        return attr.value
    return ""


def _xpath_text(root: etree._Element, path: str) -> str:
    """Return the text of the first element matching ``path`` (empty if none)."""
    el = root.find(path, NAMESPACES)
    return (el.text or "").strip() if el is not None else ""


def _inject_qr(root: etree._Element, qr_b64: str) -> None:
    """Write ``qr_b64`` into the QR AdditionalDocumentReference placeholder."""
    for adr in root.findall("cac:AdditionalDocumentReference", NAMESPACES):
        ident = adr.find("cbc:ID", NAMESPACES)
        if ident is not None and (ident.text or "").strip() == "QR":
            bin_obj = adr.find("cac:Attachment/cbc:EmbeddedDocumentBinaryObject", NAMESPACES)
            if bin_obj is not None:
                bin_obj.text = qr_b64
            return


def sign_invoice(
    root: etree._Element,
    *,
    private_key_pem: bytes,
    cert_pem: bytes,
    signing_time: datetime | None = None,
) -> SigningResult:
    """Sign ``root`` in place — the returned XML is ready to POST to ZATCA.

    ``signing_time`` defaults to Asia/Riyadh now if not provided (ZATCA expects
    local time for SignedProperties). Tests pin this for golden fixtures.
    """
    if signing_time is None:
        signing_time = datetime.now()
    timestamp_iso = signing_time.strftime("%Y-%m-%dT%H:%M:%S")

    # ------------------------------------------------------------------
    # 1. Invoice hash (pre-signing). This is tag 6 of the QR AND one of the
    #    two ds:Reference digests in SignedInfo. ZATCA's DigestValue format
    #    is ``base64(hex(sha256))`` rather than W3C-standard ``base64(sha256)``;
    #    QR tag 6 carries the *raw* 32-byte digest per the security spec.
    # ------------------------------------------------------------------
    invoice_hash = invoice_hash_base64(root)
    invoice_hash_bytes = invoice_hash_raw(root)

    # ------------------------------------------------------------------
    # 2. SignedProperties — built as an exact-byte template string. Every
    #    ds:DigestValue (invoice, SignedProperties, CertDigest) follows the
    #    same ZATCA convention above. The CertDigest input is the Base64
    #    text content of the cert (the string that goes between the PEM
    #    markers), not the raw DER.
    # ------------------------------------------------------------------
    cert_der = _cert_der(cert_pem)
    cert_b64 = base64.b64encode(cert_der).decode("ascii")
    cert_digest = zatca_digest_b64(cert_b64.encode("ascii"))
    cert_parsed = x509.load_pem_x509_certificate(cert_pem)
    cert_issuer = cert_parsed.issuer.rfc4514_string()
    cert_serial = str(cert_parsed.serial_number)

    signed_props_bytes = _SIGNED_PROPS_TEMPLATE.format(
        signing_time=timestamp_iso,
        cert_digest=cert_digest,
        issuer=cert_issuer,
        serial=cert_serial,
    ).encode("utf-8")
    signed_props_digest = zatca_digest_b64(signed_props_bytes)

    # ------------------------------------------------------------------
    # 3. SignedInfo — also a byte-exact template. We sign these exact bytes;
    #    ZATCA's validator will extract the SignedInfo element from the final
    #    XML and verify the signature against its canonicalized form, so we
    #    substitute our template bytes back into the payload after lxml
    #    serialization.
    # ------------------------------------------------------------------
    signed_info_bytes = _SIGNED_INFO_TEMPLATE.format(
        invoice_hash=invoice_hash,
        signed_props_digest=signed_props_digest,
    ).encode("utf-8")
    signature_der = _ecdsa_sign(private_key_pem, signed_info_bytes)

    # ------------------------------------------------------------------
    # 3b. Build the Phase-2 QR (9-tag TLV) and inject it into the QR
    #     AdditionalDocumentReference. The QR block is stripped before the
    #     invoice hash is computed, so writing it here does not affect the
    #     hash we already captured in step 1.
    # ------------------------------------------------------------------
    public_key_bytes = _public_key_spki_der(private_key_pem)
    cert_sig_bytes = _cert_signature(cert_pem)
    qr_b64 = qr_phase2.build(
        seller_name=_xpath_text(root, "cac:AccountingSupplierParty/cac:Party/cac:PartyLegalEntity/cbc:RegistrationName"),
        vat_number=_xpath_text(root, "cac:AccountingSupplierParty/cac:Party/cac:PartyTaxScheme/cbc:CompanyID"),
        timestamp_iso=timestamp_iso,
        total_with_vat=_xpath_text(root, "cac:LegalMonetaryTotal/cbc:TaxInclusiveAmount"),
        vat_total=_xpath_text(root, "cac:TaxTotal/cbc:TaxAmount"),
        # Tag 6 (invoice hash) — W3C string format, same as the body's
        # ``invoiceHash``, which ZATCA already accepts.
        invoice_hash_b64=base64.b64encode(invoice_hash_bytes).decode("ascii"),
        # Tag 7 (signature) — Base64 string of DER, matches ds:SignatureValue.
        signature_b64=base64.b64encode(signature_der).decode("ascii"),
        # Tags 8, 9 — raw binary DER bytes (ZATCA validator compares these
        # against the public-key and CA-signature bytes extracted from the
        # cert, not against Base64 strings).
        public_key_bytes=public_key_bytes,
        cert_signature_bytes=cert_sig_bytes,
    )
    _inject_qr(root, qr_b64)

    # ------------------------------------------------------------------
    # 4. Assemble the <ds:Signature> + <ext:UBLExtensions> blocks into the
    #    root tree. Placeholder elements are inserted for SignedInfo and
    #    SignedProperties; after lxml serialization we substitute the exact
    #    template bytes we hashed/signed over.
    # ------------------------------------------------------------------
    ext_container = root.find(f"{{{NAMESPACES['ext']}}}UBLExtensions")
    if ext_container is None:  # paranoid fallback
        ext_container = etree.SubElement(root, f"{{{NAMESPACES['ext']}}}UBLExtensions")
        root.insert(0, ext_container)

    # Clear any placeholder content.
    for child in list(ext_container):
        ext_container.remove(child)

    extension = etree.SubElement(ext_container, f"{{{NAMESPACES['ext']}}}UBLExtension")
    etree.SubElement(extension, f"{{{NAMESPACES['ext']}}}ExtensionURI").text = (
        "urn:oasis:names:specification:ubl:dsig:enveloped:xades"
    )
    content = etree.SubElement(extension, f"{{{NAMESPACES['ext']}}}ExtensionContent")
    sig_info_wrap = etree.SubElement(content, f"{{{NAMESPACES['sig']}}}UBLDocumentSignatures",
                                      nsmap={
                                          "sig": NAMESPACES["sig"],
                                          "sac": NAMESPACES["sac"],
                                          "sbc": NAMESPACES["sbc"],
                                      })
    sig_info = etree.SubElement(sig_info_wrap, f"{{{NAMESPACES['sac']}}}SignatureInformation")
    etree.SubElement(sig_info, f"{{{NAMESPACES['cbc']}}}ID").text = "urn:oasis:names:specification:ubl:signature:1"
    etree.SubElement(sig_info, f"{{{NAMESPACES['sbc']}}}ReferencedSignatureID").text = (
        "urn:oasis:names:specification:ubl:signature:Invoice"
    )

    signature_el = etree.SubElement(
        sig_info, f"{{{NAMESPACES['ds']}}}Signature",
        attrib={"Id": "signature"},
        nsmap={"ds": NAMESPACES["ds"]},
    )
    # Placeholder SignedInfo — swapped for the exact template bytes below.
    signature_el.append(etree.fromstring(signed_info_bytes))
    sv = etree.SubElement(signature_el, f"{{{NAMESPACES['ds']}}}SignatureValue")
    sv.text = base64.b64encode(signature_der).decode("ascii")
    key_info = etree.SubElement(signature_el, f"{{{NAMESPACES['ds']}}}KeyInfo")
    x509data = etree.SubElement(key_info, f"{{{NAMESPACES['ds']}}}X509Data")
    etree.SubElement(x509data, f"{{{NAMESPACES['ds']}}}X509Certificate").text = cert_b64
    obj = etree.SubElement(signature_el, f"{{{NAMESPACES['ds']}}}Object")
    qp = etree.SubElement(obj, f"{{{NAMESPACES['xades']}}}QualifyingProperties",
                           attrib={"Target": "#signature"})
    # Placeholder SignedProperties — same swap happens after serialization.
    qp.append(etree.fromstring(signed_props_bytes))

    signed_xml = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=False)

    # ------------------------------------------------------------------
    # 5. Substitute the lxml-serialized SignedInfo / SignedProperties with
    #    the exact template bytes we hashed. ZATCA will re-canonicalize
    #    these elements when verifying digests; the templates are already in
    #    canonical form (attributes in c14n order, namespaces declared at
    #    point of use, no inter-element whitespace) so their canonicalization
    #    is a no-op.
    # ------------------------------------------------------------------
    signed_xml = _replace_element(signed_xml, b"SignedInfo", signed_info_bytes)
    signed_xml = _replace_element(signed_xml, b"SignedProperties", signed_props_bytes)

    return SigningResult(
        invoice_hash_b64=invoice_hash,
        invoice_hash_raw_b64=base64.b64encode(invoice_hash_bytes).decode("ascii"),
        signature_bytes=signature_der,
        public_key_bytes=public_key_bytes,
        cert_signature_bytes=cert_sig_bytes,
        signed_xml=signed_xml,
        qr_b64=qr_b64,
    )


def _replace_element(xml: bytes, local_name: bytes, replacement: bytes) -> bytes:
    """Replace the first ``<prefix:local_name …>…</prefix:local_name>`` span
    in ``xml`` with ``replacement``.

    The prefix is captured via backreference so this works regardless of
    which prefix lxml chose (``xades``, ``ns0``, etc.) during serialization.
    Used to splice byte-exact template bytes for SignedInfo / SignedProperties
    into the payload so ZATCA's re-canonicalization sees exactly the bytes
    we hashed and signed.
    """
    pattern = re.compile(
        rb"<([A-Za-z][\w-]*):" + re.escape(local_name) + rb"[\s>].*?</\1:"
        + re.escape(local_name) + rb">",
        re.DOTALL,
    )
    return pattern.sub(lambda _m: replacement, xml, count=1)
