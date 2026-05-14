"""
DTOs that cross the boundary between host application and ZATCA package.

The package never imports the host's ``Invoice`` / ``Customer`` / ``Tenant``
models. Hosts populate these dataclasses from their own rows and hand them in
to :func:`django_zatca.api.report_simplified` / ``clear_standard`` / ``sign``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from typing import Optional
from uuid import UUID


@dataclass(frozen=True)
class InvoiceLine:
    description: str
    quantity: Decimal
    unit_price: Decimal
    discount_amount: Decimal
    tax_rate_percent: Decimal
    tax_amount: Decimal
    line_total: Decimal


@dataclass(frozen=True)
class SellerProfile:
    name: str
    vat_number: str          # 15-digit ZATCA VAT registration number
    cr_number: str           # commercial registration
    address: str


@dataclass(frozen=True)
class BuyerProfile:
    name: str
    national_id: str         # buyer ID (NAT scheme for B2C, VAT for B2B)
    address: str
    vat_number: Optional[str] = None   # required for standard invoices (B2B)


@dataclass(frozen=True)
class InvoiceData:
    """Everything the package needs to build, sign, and submit one invoice.

    The package writes back to a :class:`ReportingResult` — never to the
    host's invoice row. The host is responsible for persisting the result.
    """
    tenant_id: int
    host_invoice_id: str               # host's PK rendered as string
    uuid: UUID                         # ZATCA invoice UUID
    icv: int                           # monotonic counter — see InvoiceCounter
    invoice_number: str
    issued_at: datetime
    previous_invoice_hash: str         # PIH chain element
    seller: SellerProfile
    buyer: BuyerProfile
    currency: str                      # "SAR"
    lines: list[InvoiceLine] = field(default_factory=list)
    subtotal: Decimal = Decimal("0")
    discount_total: Decimal = Decimal("0")
    tax_total: Decimal = Decimal("0")
    grand_total: Decimal = Decimal("0")
    vat_exempt: bool = False

    # ZATCA subtype + document type
    subtype: str = "02"                # "01" standard, "02" simplified
    doc_type_code: str = "388"         # 388 invoice, 381 credit note, 383 debit note

    # Credit / debit note references
    billing_reference_id: Optional[str] = None
    reason: Optional[str] = None


@dataclass(frozen=True)
class SigningResult:
    """Output of :func:`django_zatca.api.sign`."""
    invoice_hash_b64: str              # ZATCA format: base64(hex(sha256))
    invoice_hash_raw_b64: str          # W3C format: base64(raw sha256)
    signed_xml: bytes                  # UTF-8 bytes of the full signed UBL
    qr_b64: str                        # Phase 2 TLV QR (Base64)


@dataclass(frozen=True)
class ReportingResult:
    """Output of :func:`django_zatca.api.report_simplified` /
    :func:`django_zatca.api.clear_standard`.

    The host writes this back to its own invoice row. Common pattern::

        result = report_simplified(cert, data)
        invoice.zatca_status = result.status
        invoice.zatca_signed_xml = result.signed_xml
        invoice.zatca_qr_b64 = result.qr_b64
        invoice.zatca_last_error = "; ".join(result.errors)
        invoice.save()
    """
    status: str                        # one of ZatcaReportingStatus.*
    invoice_hash_b64: str
    invoice_hash_raw_b64: str
    signed_xml: bytes
    qr_b64: str
    cleared_xml: Optional[bytes] = None        # populated on clearance path
    submission_id: Optional[int] = None        # FK to ZatcaSubmission
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    raw_response: dict = field(default_factory=dict)
    http_status: int = 0
