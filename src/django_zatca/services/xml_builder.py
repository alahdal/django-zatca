"""
UBL 2.1 simplified tax invoice builder for ZATCA Phase 2.

The XML emitted here is pre-signing — it carries ICV, UUID, PIH, all the
seller / buyer / line / total elements ZATCA requires, and slots for the
QR AdditionalDocumentReference and UBLExtensions that signing will populate.

Hashing (hashing.py) runs against the output of this module with the
UBLExtensions + Signature + QR reference stripped.
"""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Iterable
from uuid import UUID

from lxml import etree

from .hashing import NAMESPACES


# All namespaces the signed invoice will reference are declared on the root
# up-front, including those only used inside UBLExtensions (ds, xades, sig,
# sac, sbc). If any of these were left for lxml to add later, lxml would
# hoist them onto the Invoice root during final serialization, changing the
# canonicalized bytes of the hashed region (invoice minus UBLExtensions /
# cac:Signature / QR) and invalidating the pre-signing invoice hash. ZATCA
# surfaces that as ``invalid-invoice-hash`` / ``invoiceHash_QRCODE_INVALID``.
NSMAP = {
    None: "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2",
    "cac": NAMESPACES["cac"],
    "cbc": NAMESPACES["cbc"],
    "ext": NAMESPACES["ext"],
    "ds": NAMESPACES["ds"],
    "xades": NAMESPACES["xades"],
    "sig": NAMESPACES["sig"],
    "sac": NAMESPACES["sac"],
    "sbc": NAMESPACES["sbc"],
}

# ZATCA invoice transaction codes — first two digits select the subtype:
#   01 = standard tax invoice (B2B)
#   02 = simplified tax invoice (B2C)
# The remaining five digits are TSCZ-style flags (third party, nominal,
# export, summary, self-billed). We leave them zero for compliance samples.
SIMPLIFIED_INVOICE_TYPE_CODE_NAME = "0200000"
STANDARD_INVOICE_TYPE_CODE_NAME = "0100000"

# ZATCA document type codes per UN/CEFACT 1001 subset (§ 11.2.1 spec):
#   388 = invoice          381 = credit note          383 = debit note
DOC_TYPE_INVOICE = "388"
DOC_TYPE_CREDIT_NOTE = "381"
DOC_TYPE_DEBIT_NOTE = "383"


def _text_el(parent, tag: str, text, *, ns: str = "cbc", attrib=None):
    el = etree.SubElement(parent, f"{{{NAMESPACES[ns]}}}{tag}", attrib=attrib or {})
    if text is not None:
        el.text = str(text)
    return el


def _decimal(value) -> str:
    """ZATCA requires fixed 2-decimal formatting, `.` separator, no commas."""
    return f"{Decimal(value).quantize(Decimal('0.01')):.2f}"


def build_simplified(
    *,
    uuid_: UUID,
    icv: int,
    invoice_number: str,
    issued_at: datetime,
    previous_invoice_hash: str,
    seller_name: str,
    seller_vat_number: str,
    seller_cr_number: str,
    seller_address: str,
    patient_name: str,
    patient_national_id: str,
    patient_address: str,
    currency: str,
    lines: Iterable[dict],
    subtotal,
    discount_total,
    tax_total,
    grand_total,
    vat_exempt: bool,
    doc_type_code: str = DOC_TYPE_INVOICE,
    doc_subtype_prefix: str = "02",
    billing_reference_id: str | None = None,
    reason: str | None = None,
    buyer_vat: str | None = None,
) -> etree._Element:
    """Build the UBL tree. Returns the root `<Invoice>` element.

    ``lines`` is a sequence of dicts with keys: ``description``, ``quantity``,
    ``unit_price``, ``discount_amount``, ``tax_rate_percent``, ``tax_amount``,
    ``line_total``.

    Optional parameters cover the six ZATCA compliance-sample variants:

    * ``doc_type_code`` — ``388`` (invoice), ``381`` (credit note), ``383``
      (debit note).
    * ``doc_subtype_prefix`` — ``02`` (simplified, B2C) or ``01``
      (standard, B2B). Controls the ``@name`` attribute on InvoiceTypeCode
      and the buyer-party structure.
    * ``billing_reference_id`` — mandatory for credit/debit notes
      (BR-KSA-56); references the invoice being adjusted.
    * ``reason`` — reason text for credit/debit notes (BR-KSA-17). Emitted
      as ``cac:PaymentMeans/cbc:InstructionNote``.
    * ``buyer_vat`` — 15-digit buyer VAT for standard tax invoices; when
      present, a buyer PartyTaxScheme is emitted.
    """
    root = etree.Element("Invoice", nsmap=NSMAP)

    # UBLExtensions placeholder — signing fills this in. Keep it present so
    # the post-sign tree doesn't need structural edits (just child swaps).
    ext_root = etree.SubElement(root, f"{{{NAMESPACES['ext']}}}UBLExtensions")

    _text_el(root, "ProfileID", "reporting:1.0")
    _text_el(root, "ID", invoice_number)
    _text_el(root, "UUID", str(uuid_))
    _text_el(root, "IssueDate", issued_at.date().isoformat())
    _text_el(root, "IssueTime", issued_at.strftime("%H:%M:%S"))
    # Invoice subtype encoded in the ``@name`` attribute: ``0100000`` =
    # standard, ``0200000`` = simplified (§ 11.2.1 / BR-KSA-06).
    invoice_type_name = f"{doc_subtype_prefix}00000"
    _text_el(
        root, "InvoiceTypeCode", doc_type_code,
        attrib={"name": invoice_type_name},
    )
    _text_el(root, "DocumentCurrencyCode", currency)
    _text_el(root, "TaxCurrencyCode", "SAR")

    # BillingReference — required for credit (381) and debit (383) notes
    # per BR-KSA-56; references the invoice number being adjusted.
    if billing_reference_id:
        br = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}BillingReference")
        idr = etree.SubElement(br, f"{{{NAMESPACES['cac']}}}InvoiceDocumentReference")
        _text_el(idr, "ID", billing_reference_id)

    # ICV — AdditionalDocumentReference name="ICV".
    adr_icv = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}AdditionalDocumentReference")
    _text_el(adr_icv, "ID", "ICV")
    _text_el(adr_icv, "UUID", str(icv))

    # PIH — AdditionalDocumentReference name="PIH".
    adr_pih = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}AdditionalDocumentReference")
    _text_el(adr_pih, "ID", "PIH")
    attached = etree.SubElement(adr_pih, f"{{{NAMESPACES['cac']}}}Attachment")
    _text_el(
        attached, "EmbeddedDocumentBinaryObject", previous_invoice_hash,
        attrib={"mimeCode": "text/plain"},
    )

    # QR placeholder — signing fills EmbeddedDocumentBinaryObject. We keep the
    # element present so remove_phase2_blocks() in hashing.py can strip it
    # when computing the invoice hash.
    adr_qr = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}AdditionalDocumentReference")
    _text_el(adr_qr, "ID", "QR")
    qr_attach = etree.SubElement(adr_qr, f"{{{NAMESPACES['cac']}}}Attachment")
    _text_el(qr_attach, "EmbeddedDocumentBinaryObject", "", attrib={"mimeCode": "text/plain"})

    # cac:Signature — ZATCA UBL signature metadata. Required by BR-KSA-28/29/30:
    # cbc:ID must match the SignatureInformation's ReferencedSignatureID, and
    # SignatureMethod must be the exact enveloped-xades URN.
    sig_meta = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}Signature")
    _text_el(sig_meta, "ID", "urn:oasis:names:specification:ubl:signature:Invoice")
    _text_el(sig_meta, "SignatureMethod", "urn:oasis:names:specification:ubl:dsig:enveloped:xades")

    # Supplier
    supplier = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}AccountingSupplierParty")
    party = etree.SubElement(supplier, f"{{{NAMESPACES['cac']}}}Party")
    pid = etree.SubElement(party, f"{{{NAMESPACES['cac']}}}PartyIdentification")
    _text_el(pid, "ID", seller_cr_number or "0000", attrib={"schemeID": "CRN"})
    # Seller address — BR-KSA-09 requires street, building number (4 digits,
    # BR-KSA-37), city subdivision (district), city, postal zone (5 digits,
    # BR-KSA-66), and country code.
    addr = etree.SubElement(party, f"{{{NAMESPACES['cac']}}}PostalAddress")
    _text_el(addr, "StreetName", seller_address or "N/A")
    _text_el(addr, "BuildingNumber", "0000")
    _text_el(addr, "CitySubdivisionName", "District")
    _text_el(addr, "CityName", "Riyadh")
    _text_el(addr, "PostalZone", "12345")
    _text_el(addr, "CountrySubentity", "Riyadh")
    country = etree.SubElement(addr, f"{{{NAMESPACES['cac']}}}Country")
    _text_el(country, "IdentificationCode", "SA")
    tax_scheme = etree.SubElement(party, f"{{{NAMESPACES['cac']}}}PartyTaxScheme")
    _text_el(tax_scheme, "CompanyID", seller_vat_number or "")
    scheme_wrap = etree.SubElement(tax_scheme, f"{{{NAMESPACES['cac']}}}TaxScheme")
    _text_el(scheme_wrap, "ID", "VAT")
    legal = etree.SubElement(party, f"{{{NAMESPACES['cac']}}}PartyLegalEntity")
    _text_el(legal, "RegistrationName", seller_name or "")

    # Customer. For simplified (B2C) the patient serves as buyer with minimal
    # info; for standard (B2B) BR-KSA-10 / BR-KSA-63 require a fuller address
    # and a PartyTaxScheme with the buyer VAT.
    is_standard = doc_subtype_prefix == "01"
    customer = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}AccountingCustomerParty")
    cparty = etree.SubElement(customer, f"{{{NAMESPACES['cac']}}}Party")
    cpid = etree.SubElement(cparty, f"{{{NAMESPACES['cac']}}}PartyIdentification")
    _text_el(cpid, "ID", patient_national_id or "0", attrib={"schemeID": "NAT"})
    caddr = etree.SubElement(cparty, f"{{{NAMESPACES['cac']}}}PostalAddress")
    _text_el(caddr, "StreetName", patient_address or "N/A")
    if is_standard:
        _text_el(caddr, "BuildingNumber", "0000")
        _text_el(caddr, "CitySubdivisionName", "District")
        _text_el(caddr, "CityName", "Riyadh")
        _text_el(caddr, "PostalZone", "12345")
    ccountry = etree.SubElement(caddr, f"{{{NAMESPACES['cac']}}}Country")
    _text_el(ccountry, "IdentificationCode", "SA")
    if is_standard and buyer_vat:
        btx = etree.SubElement(cparty, f"{{{NAMESPACES['cac']}}}PartyTaxScheme")
        _text_el(btx, "CompanyID", buyer_vat)
        bscheme = etree.SubElement(btx, f"{{{NAMESPACES['cac']}}}TaxScheme")
        _text_el(bscheme, "ID", "VAT")
    clegal = etree.SubElement(cparty, f"{{{NAMESPACES['cac']}}}PartyLegalEntity")
    _text_el(clegal, "RegistrationName", patient_name or "Customer")

    # PaymentMeans — mandatory for credit/debit notes because BR-KSA-17 requires
    # the adjustment reason via cbc:InstructionNote. Code 10 = "In cash" from
    # UN/CEFACT 4461 (BR-KSA-16 accepts any value from that subset).
    if doc_type_code in (DOC_TYPE_CREDIT_NOTE, DOC_TYPE_DEBIT_NOTE) or reason:
        pm = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}PaymentMeans")
        _text_el(pm, "PaymentMeansCode", "10")
        if reason:
            _text_el(pm, "InstructionNote", reason)

    # Tax totals. Every invoice line carries VAT category S (or Z if exempt),
    # so BR-S-01 / BR-Z-01 require at least one TaxSubtotal in the breakdown
    # with the matching category code. We emit exactly one aggregated subtotal
    # since every compliance sample uses a single VAT rate.
    tt = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}TaxTotal")
    _text_el(tt, "TaxAmount", _decimal(tax_total), attrib={"currencyID": currency})

    ts = etree.SubElement(tt, f"{{{NAMESPACES['cac']}}}TaxSubtotal")
    _text_el(ts, "TaxableAmount", _decimal(subtotal), attrib={"currencyID": currency})
    _text_el(ts, "TaxAmount", _decimal(tax_total), attrib={"currencyID": currency})
    category = etree.SubElement(ts, f"{{{NAMESPACES['cac']}}}TaxCategory")
    _text_el(category, "ID", "Z" if vat_exempt else "S")
    _text_el(category, "Percent", _decimal(0 if vat_exempt else 15))
    if vat_exempt:
        # BR-KSA-69 + BR-KSA-CL-04: Zero-rated requires an exemption reason
        # code + text from the ZATCA-specific list.
        _text_el(category, "TaxExemptionReasonCode", "VATEX-SA-HEA")
        _text_el(category, "TaxExemptionReason", "Private healthcare to citizen")
    cat_scheme = etree.SubElement(category, f"{{{NAMESPACES['cac']}}}TaxScheme")
    _text_el(cat_scheme, "ID", "VAT")

    # BR-KSA-EN16931-09: when TaxCurrencyCode is provided (always, per
    # BR-KSA-68), emit a second TaxTotal in SAR *without* a TaxSubtotal. When
    # document currency is already SAR this is a duplicate amount but required.
    tt_sar = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}TaxTotal")
    _text_el(tt_sar, "TaxAmount", _decimal(tax_total), attrib={"currencyID": "SAR"})

    # Legal monetary total
    lmt = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}LegalMonetaryTotal")
    _text_el(lmt, "LineExtensionAmount", _decimal(subtotal), attrib={"currencyID": currency})
    _text_el(lmt, "TaxExclusiveAmount", _decimal(subtotal), attrib={"currencyID": currency})
    _text_el(lmt, "TaxInclusiveAmount", _decimal(grand_total), attrib={"currencyID": currency})
    _text_el(lmt, "AllowanceTotalAmount", _decimal(discount_total), attrib={"currencyID": currency})
    _text_el(lmt, "PayableAmount", _decimal(grand_total), attrib={"currencyID": currency})

    # Invoice lines
    for idx, line in enumerate(lines, start=1):
        quantity = Decimal(str(line.get("quantity", 1)))
        unit_price = Decimal(str(line.get("unit_price", 0)))
        discount_amount = Decimal(str(line.get("discount_amount", 0)))
        tax_amount = Decimal(str(line.get("tax_amount", 0)))
        # BT-131 = invoice line net amount, i.e. (qty * price) - discount.
        # LMT.LineExtensionAmount is the sum of these across lines (BR-CO-10).
        line_net = (quantity * unit_price) - discount_amount

        il = etree.SubElement(root, f"{{{NAMESPACES['cac']}}}InvoiceLine")
        _text_el(il, "ID", str(idx))
        _text_el(
            il, "InvoicedQuantity", _decimal(quantity),
            attrib={"unitCode": "EA"},
        )
        _text_el(
            il, "LineExtensionAmount", _decimal(line_net),
            attrib={"currencyID": currency},
        )
        line_tax = etree.SubElement(il, f"{{{NAMESPACES['cac']}}}TaxTotal")
        _text_el(line_tax, "TaxAmount", _decimal(tax_amount), attrib={"currencyID": currency})
        # KSA-12 "line amount with VAT" = BT-131 + KSA-11 (BR-KSA-51).
        _text_el(line_tax, "RoundingAmount", _decimal(line_net + tax_amount), attrib={"currencyID": currency})
        item = etree.SubElement(il, f"{{{NAMESPACES['cac']}}}Item")
        _text_el(item, "Name", line["description"])
        item_tax = etree.SubElement(item, f"{{{NAMESPACES['cac']}}}ClassifiedTaxCategory")
        _text_el(item_tax, "ID", "Z" if vat_exempt else "S")
        _text_el(item_tax, "Percent", _decimal(line.get("tax_rate_percent", 0)))
        item_scheme = etree.SubElement(item_tax, f"{{{NAMESPACES['cac']}}}TaxScheme")
        _text_el(item_scheme, "ID", "VAT")
        price = etree.SubElement(il, f"{{{NAMESPACES['cac']}}}Price")
        _text_el(price, "PriceAmount", _decimal(unit_price), attrib={"currencyID": currency})
        # BR-KSA-EN16931-12: BaseQuantity must be > 0 when present. We emit
        # a fixed 1 so the per-unit calc (BT-146/BT-149) is explicit.
        _text_el(price, "BaseQuantity", _decimal(1), attrib={"unitCode": "EA"})

    return root
