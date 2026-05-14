"""
Public API surface.

This module re-exports the small set of functions and types that downstream
projects should depend on. The internal layout of ``django_zatca.services.*``
is free to change as long as these names continue to work.

    from django_zatca.api import (
        # Orchestration
        onboard_tenant, renew_tenant,
        report_simplified, clear_standard, sign,
        next_icv,
        # Pure helpers
        build_phase1_qr, build_phase2_qr, build_ubl, sign_invoice,
        # Types
        InvoiceData, InvoiceLine, SellerProfile, BuyerProfile,
        SigningResult, ReportingResult,
        # Enums
        ZatcaEnvironment, ZatcaOnboardingStatus, ZatcaReportingStatus,
        ZatcaInvoiceSubtype, ZatcaSubmissionPurpose,
    )
"""
from __future__ import annotations

from datetime import datetime

from django.db import transaction

from .dto import (
    BuyerProfile,
    InvoiceData,
    InvoiceLine,
    ReportingResult,
    SellerProfile,
    SigningResult,
)
from .models import (
    InvoiceCounter,
    ZatcaCertificate,
    ZatcaEnvironment,
    ZatcaInvoiceSubtype,
    ZatcaOnboardingStatus,
    ZatcaReportingStatus,
    ZatcaSubmission,
    ZatcaSubmissionPurpose,
)
from .services import qr_phase1 as _qr_phase1
from .services import qr_phase2 as _qr_phase2
from .services.onboarding import onboard_tenant, renew_tenant
from .services.reporting import clear_standard, report_simplified, sign
from .services.signing import sign_invoice
from .services.xml_builder import build_simplified as build_ubl


# QR helpers ----------------------------------------------------------------

build_phase1_qr = _qr_phase1.build_tlv_qr_base64
"""Phase 1 (5-tag) TLV QR. Signature: ``(seller_name, vat_number, timestamp,
total_with_vat, vat_total) -> base64 string``."""

build_phase2_qr = _qr_phase2.build
"""Phase 2 (9-tag) TLV QR. Used internally by :func:`sign` — exposed for
custom flows that need just the QR without invoking ZATCA."""


# Counter helper ------------------------------------------------------------

@transaction.atomic
def next_icv(tenant_id, year: int | None = None) -> int:
    """Atomically increment and return the next ICV for ``(tenant, year)``.

    ZATCA requires a monotonic gap-free counter per tenant per year. Call
    this inside the transaction that issues the invoice so the counter
    rolls back if the invoice cannot be persisted.
    """
    if year is None:
        year = datetime.now().year
    counter, _ = (
        InvoiceCounter.objects.select_for_update()
        .get_or_create(tenant_id=tenant_id, year=year)
    )
    counter.last_number += 1
    counter.save(update_fields=["last_number", "updated_at"])
    return counter.last_number


__all__ = [
    # Orchestration
    "onboard_tenant", "renew_tenant",
    "report_simplified", "clear_standard", "sign",
    "next_icv",
    # Pure helpers
    "build_phase1_qr", "build_phase2_qr", "build_ubl", "sign_invoice",
    # DTOs
    "InvoiceData", "InvoiceLine", "SellerProfile", "BuyerProfile",
    "SigningResult", "ReportingResult",
    # Models
    "ZatcaCertificate", "ZatcaSubmission", "InvoiceCounter",
    # Enums
    "ZatcaEnvironment", "ZatcaOnboardingStatus", "ZatcaReportingStatus",
    "ZatcaInvoiceSubtype", "ZatcaSubmissionPurpose",
]
