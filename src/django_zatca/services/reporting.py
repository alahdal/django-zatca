"""
Live reporting + clearance.

Entry points:
    sign(cert, data)               - Build UBL + sign, no HTTP call.
    report_simplified(cert, data)  - Sign + POST /invoices/reporting/single.
    clear_standard(cert, data)     - Sign + POST /invoices/clearance/single.

All return a :class:`ReportingResult`. The host application is responsible
for persisting the result onto its own invoice row and for scheduling any
retry (the package never enqueues background tasks).
"""
from __future__ import annotations

import base64
import logging
from datetime import datetime

from ..dto import InvoiceData, ReportingResult, SigningResult
from ..models import (
    ZatcaCertificate,
    ZatcaReportingStatus,
    ZatcaSubmission,
    ZatcaSubmissionPurpose,
)
from . import client
from .keystore import unseal
from .signing import sign_invoice
from .xml_builder import build_simplified


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public service functions
# ---------------------------------------------------------------------------

def sign(cert: ZatcaCertificate, data: InvoiceData) -> SigningResult:
    """Build UBL and sign — no HTTP call.

    Useful for pre-issuance flows that need the signed bytes (e.g. embedding
    the QR in a PDF before clearance). Raises if the cert is not production-
    active.
    """
    if not cert.is_production_active:
        raise RuntimeError("ZATCA certificate is not in production-active state.")

    from .onboarding import _pem_wrap   # avoid circular import at module load

    private_key_pem = unseal(cert.private_key_pem_encrypted)
    cert_pem = _pem_wrap(cert.production_csid_cert)

    root = build_simplified(**_invoice_data_to_kwargs(data))
    signed = sign_invoice(
        root,
        private_key_pem=private_key_pem,
        cert_pem=cert_pem,
        signing_time=data.issued_at,
    )
    return SigningResult(
        invoice_hash_b64=signed.invoice_hash_b64,
        invoice_hash_raw_b64=signed.invoice_hash_raw_b64,
        signed_xml=signed.signed_xml,
        qr_b64=signed.qr_b64,
    )


def report_simplified(cert: ZatcaCertificate, data: InvoiceData) -> ReportingResult:
    """Sign and report a simplified invoice (B2C).

    Returns a :class:`ReportingResult` describing the outcome. Transient
    failures (network errors, 5xx) return ``status=FAILED`` — the host
    should schedule a retry on the back-off ladder of its choice.
    """
    if not cert.is_production_active:
        return _failed_precondition(
            "ZATCA certificate is not in production-active state.",
            data,
        )

    signed = sign(cert, data)
    production_secret = unseal(cert.production_csid_secret_encrypted).decode("ascii")

    invoice_hash_for_body = signed.invoice_hash_raw_b64

    resp = client.report_simplified_invoice(
        cert.environment,
        production_token=cert.production_csid_cert,
        production_secret=production_secret,
        signed_xml=signed.signed_xml,
        invoice_hash_b64=invoice_hash_for_body,
        uuid=str(data.uuid),
    )

    submission = ZatcaSubmission.objects.create(
        tenant_id=cert.tenant_id,
        host_invoice_id=data.host_invoice_id,
        purpose=ZatcaSubmissionPurpose.REPORTING,
        response_status=resp.status or None,
        response_body=resp.body or {},
        error_message=resp.error or "",
    )

    body = resp.body or {}
    reporting_status = body.get("reportingStatus", "").upper() if isinstance(body, dict) else ""

    accepted = resp.status in (200, 202)
    already_reported = (
        resp.status == 409
        and reporting_status == "REPORTED_SUCCESSFULLY_EARLIER"
    )

    warnings = _messages(body, "warningMessages")
    errors = _messages(body, "errorMessages")

    base_kwargs = dict(
        signed=signed, http_status=resp.status, submission_id=submission.id,
        warnings=warnings, errors=errors, raw_response=body,
    )

    if accepted and reporting_status == "REPORTED":
        return _result(ZatcaReportingStatus.REPORTED, **base_kwargs)
    if already_reported:
        return _result(ZatcaReportingStatus.REPORTED, **base_kwargs)
    if accepted and reporting_status in ("REPORTED_WITH_WARNINGS", "NOT_REPORTED"):
        return _result(ZatcaReportingStatus.WARNINGS, **base_kwargs)
    if resp.status in (400, 422):
        return _result(ZatcaReportingStatus.REJECTED, **base_kwargs)

    # network error / 5xx / timeout -> transient failure; host decides retry.
    fail_msg = resp.error or f"HTTP {resp.status}"
    return _result(
        ZatcaReportingStatus.FAILED,
        **{**base_kwargs, "errors": errors or [fail_msg]},
    )


def clear_standard(cert: ZatcaCertificate, data: InvoiceData) -> ReportingResult:
    """Sign and clear a standard invoice (B2B).

    The cleared XML returned by ZATCA is included in the result as
    ``result.cleared_xml`` — this is the document the host should deliver
    to the buyer.
    """
    if not cert.is_production_active:
        return _failed_precondition(
            "ZATCA certificate is not in production-active state.",
            data,
        )

    signed = sign(cert, data)
    production_secret = unseal(cert.production_csid_secret_encrypted).decode("ascii")

    invoice_hash_for_body = signed.invoice_hash_raw_b64

    resp = client.clear_standard_invoice(
        cert.environment,
        production_token=cert.production_csid_cert,
        production_secret=production_secret,
        signed_xml=signed.signed_xml,
        invoice_hash_b64=invoice_hash_for_body,
        uuid=str(data.uuid),
    )

    submission = ZatcaSubmission.objects.create(
        tenant_id=cert.tenant_id,
        host_invoice_id=data.host_invoice_id,
        purpose=ZatcaSubmissionPurpose.CLEARANCE,
        response_status=resp.status or None,
        response_body=resp.body or {},
        error_message=resp.error or "",
    )

    body = resp.body or {}
    clearance_status_str = (
        body.get("clearanceStatus", "").upper() if isinstance(body, dict) else ""
    )
    cleared_xml_b64 = body.get("clearedInvoice") if isinstance(body, dict) else None
    cleared_xml = base64.b64decode(cleared_xml_b64) if cleared_xml_b64 else None

    accepted = resp.status in (200, 202)
    already_cleared = (
        resp.status == 409
        and clearance_status_str in ("CLEARED", "CLEARED_SUCCESSFULLY_EARLIER")
    )

    warnings = _messages(body, "warningMessages")
    errors = _messages(body, "errorMessages")

    base_kwargs = dict(
        signed=signed, http_status=resp.status, submission_id=submission.id,
        warnings=warnings, errors=errors, raw_response=body, cleared_xml=cleared_xml,
    )

    if (accepted and clearance_status_str == "CLEARED") or already_cleared:
        return _result(ZatcaReportingStatus.CLEARED, **base_kwargs)
    if accepted and clearance_status_str in ("CLEARED_WITH_WARNINGS", "NOT_CLEARED"):
        return _result(ZatcaReportingStatus.CLEARED_WITH_WARNINGS, **base_kwargs)
    if resp.status in (400, 422):
        return _result(ZatcaReportingStatus.CLEARANCE_REJECTED, **base_kwargs)

    fail_msg = resp.error or f"HTTP {resp.status}"
    return _result(
        ZatcaReportingStatus.FAILED,
        **{**base_kwargs, "errors": errors or [fail_msg]},
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _invoice_data_to_kwargs(data: InvoiceData) -> dict:
    return {
        "uuid_": data.uuid,
        "icv": data.icv,
        "invoice_number": data.invoice_number,
        "issued_at": data.issued_at,
        "previous_invoice_hash": data.previous_invoice_hash,
        "seller_name": data.seller.name,
        "seller_vat_number": data.seller.vat_number,
        "seller_cr_number": data.seller.cr_number,
        "seller_address": data.seller.address,
        "patient_name": data.buyer.name,
        "patient_national_id": data.buyer.national_id,
        "patient_address": data.buyer.address,
        "currency": data.currency,
        "doc_type_code": data.doc_type_code,
        "doc_subtype_prefix": data.subtype,
        "billing_reference_id": data.billing_reference_id,
        "reason": data.reason,
        "buyer_vat": data.buyer.vat_number,
        "lines": [
            {
                "description": line.description,
                "quantity": line.quantity,
                "unit_price": line.unit_price,
                "discount_amount": line.discount_amount,
                "tax_rate_percent": line.tax_rate_percent,
                "tax_amount": line.tax_amount,
                "line_total": line.line_total,
            }
            for line in data.lines
        ],
        "subtotal": data.subtotal,
        "discount_total": data.discount_total,
        "tax_total": data.tax_total,
        "grand_total": data.grand_total,
        "vat_exempt": data.vat_exempt,
    }


def _messages(body: dict, key: str) -> list[str]:
    """Pull the ``warningMessages`` / ``errorMessages`` strings out of a
    ZATCA response body. ZATCA nests them under ``validationResults``.
    """
    if not isinstance(body, dict):
        return []
    bag = (body.get("validationResults") or {}).get(key) or []
    return [str(m.get("message", m)) for m in bag]


def _failed_precondition(message: str, data: InvoiceData) -> ReportingResult:
    """Return a :class:`ReportingResult` for the case where we can't even
    attempt the call (cert missing, not production-active, etc).
    """
    return ReportingResult(
        status=ZatcaReportingStatus.FAILED,
        invoice_hash_b64="",
        invoice_hash_raw_b64="",
        signed_xml=b"",
        qr_b64="",
        errors=[message],
    )


def _result(
    status: str,
    *,
    signed: SigningResult,
    http_status: int,
    submission_id: int,
    warnings: list[str],
    errors: list[str],
    raw_response: dict,
    cleared_xml: bytes | None = None,
) -> ReportingResult:
    return ReportingResult(
        status=status,
        invoice_hash_b64=signed.invoice_hash_b64,
        invoice_hash_raw_b64=signed.invoice_hash_raw_b64,
        signed_xml=signed.signed_xml,
        qr_b64=signed.qr_b64,
        cleared_xml=cleared_xml,
        submission_id=submission_id,
        warnings=warnings,
        errors=errors,
        raw_response=raw_response,
        http_status=http_status,
    )
