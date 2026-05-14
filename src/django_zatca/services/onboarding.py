"""
ZATCA Phase-2 onboarding orchestration.

Drives the full machine:

    CSR generation -> /compliance -> 6 sample invoices -> /production/csids

Every HTTP round-trip writes a ``ZatcaSubmission`` row so the UI can surface
progress and the dev can debug rejections without replaying calls.

``onboard_tenant(cert_id, otp, subject_fields)`` is the entry point. It's
idempotent — re-running picks up from the last successful step using
``ZatcaCertificate.onboarding_status``.
"""
from __future__ import annotations

import base64
import logging
from dataclasses import dataclass
from datetime import datetime, timezone as _tz
from decimal import Decimal
from uuid import uuid4

from cryptography import x509
from django.utils import timezone

from ..conf import app_settings
from ..models import (
    ZatcaCertificate,
    ZatcaOnboardingStatus,
    ZatcaSubmission,
    ZatcaSubmissionPurpose,
)
from . import client
from .csr import CsrSubject, generate_keypair_and_csr
from .hashing import GENESIS_PIH
from .keystore import seal, unseal
from .signing import extract_vat_from_cert, sign_invoice
from .xml_builder import (
    DOC_TYPE_CREDIT_NOTE,
    DOC_TYPE_DEBIT_NOTE,
    DOC_TYPE_INVOICE,
    build_simplified,
)


logger = logging.getLogger(__name__)


@dataclass
class SampleInvoiceResult:
    ok: bool
    response_status: int
    error: str = ""


def _record_submission(
    tenant_id,
    purpose: str,
    response,
    request_payload: dict | None = None,
) -> None:
    try:
        ZatcaSubmission.objects.create(
            tenant_id=tenant_id,
            purpose=purpose,
            request_payload=request_payload or {},
            response_status=response.status or None,
            response_body=response.body or {},
            error_message=response.error or "",
        )
    except Exception:  # noqa: BLE001
        # Never let telemetry break onboarding.
        logger.exception("Failed to persist ZatcaSubmission for tenant %s", tenant_id)


def onboard_tenant(cert_id, otp: str, subject_fields: dict) -> None:
    """Full onboarding task. Idempotent — re-running picks up from the last
    successful step using ``ZatcaCertificate.onboarding_status``.
    """
    cert = ZatcaCertificate.objects.get(id=cert_id)
    tenant_id = cert.tenant_id

    try:
        # ---- Step 1: CSR ------------------------------------------------
        if cert.onboarding_status == ZatcaOnboardingStatus.NOT_STARTED:
            subject = CsrSubject(**subject_fields)
            private_key_pem, csr_pem = generate_keypair_and_csr(
                subject, otp, environment=cert.environment,
            )
            cert.private_key_pem_encrypted = seal(private_key_pem)
            cert.csr_pem = csr_pem.decode("ascii")
            cert.onboarding_status = ZatcaOnboardingStatus.CSR_GENERATED
            cert.last_error = ""
            cert.save(update_fields=[
                "private_key_pem_encrypted", "csr_pem",
                "onboarding_status", "last_error", "updated_at",
            ])

        # ---- Step 2: /compliance ---------------------------------------
        if cert.onboarding_status == ZatcaOnboardingStatus.CSR_GENERATED:
            resp = client.request_compliance_csid(
                cert.environment,
                csr_pem=cert.csr_pem.encode("ascii"),
                otp=otp,
            )
            _record_submission(
                tenant_id, ZatcaSubmissionPurpose.ONBOARDING_COMPLIANCE, resp,
                request_payload={"csr_pem_preview": cert.csr_pem[:400]},
            )
            if resp.status != 200 or "binarySecurityToken" not in resp.body:
                logger.error(
                    "ZATCA /compliance rejected CSR (%s). "
                    "Inspect ZatcaCertificate(id=%s).csr_pem with openssl. "
                    "Response: %s",
                    resp.status, cert.id,
                    (resp.error or resp.raw_text[:1000]),
                )
                raise RuntimeError(
                    f"Compliance CSID request failed ({resp.status}): "
                    f"{resp.error or resp.raw_text[:500]}"
                )
            cert.compliance_csid_cert = resp.body["binarySecurityToken"]
            cert.compliance_csid_secret_encrypted = seal(resp.body["secret"])
            cert.compliance_request_id = str(resp.body.get("requestID", ""))
            cert.onboarding_status = ZatcaOnboardingStatus.COMPLIANCE_ACTIVE
            cert.save(update_fields=[
                "compliance_csid_cert", "compliance_csid_secret_encrypted",
                "compliance_request_id", "onboarding_status", "updated_at",
            ])

        # ---- Step 3: 6 sample invoices ---------------------------------
        if cert.onboarding_status == ZatcaOnboardingStatus.COMPLIANCE_ACTIVE:
            failures = _submit_sample_set(cert)
            if failures:
                raise RuntimeError(
                    "Compliance sample set rejected: " + "; ".join(failures)
                )
            cert.onboarding_status = ZatcaOnboardingStatus.SAMPLE_SET_SUBMITTED
            cert.save(update_fields=["onboarding_status", "updated_at"])

        # ---- Step 4: /production/csids ---------------------------------
        if cert.onboarding_status == ZatcaOnboardingStatus.SAMPLE_SET_SUBMITTED:
            compliance_secret = unseal(cert.compliance_csid_secret_encrypted).decode("ascii")
            resp = client.request_production_csid(
                cert.environment,
                compliance_token=cert.compliance_csid_cert,
                compliance_secret=compliance_secret,
                compliance_request_id=cert.compliance_request_id,
            )
            _record_submission(
                tenant_id, ZatcaSubmissionPurpose.ONBOARDING_PRODUCTION, resp,
            )
            if resp.status != 200 or "binarySecurityToken" not in resp.body:
                raise RuntimeError(
                    f"Production CSID request failed ({resp.status}): "
                    f"{resp.error or resp.raw_text[:500]}"
                )
            cert.production_csid_cert = resp.body["binarySecurityToken"]
            cert.production_csid_secret_encrypted = seal(resp.body["secret"])
            cert.production_csid_request_id = str(resp.body.get("requestID", ""))
            cert.cert_expires_at = _parse_cert_not_after(resp.body["binarySecurityToken"])
            cert.onboarding_status = ZatcaOnboardingStatus.PRODUCTION_ACTIVE
            cert.last_error = ""
            cert.save(update_fields=[
                "production_csid_cert", "production_csid_secret_encrypted",
                "production_csid_request_id", "cert_expires_at",
                "onboarding_status", "last_error", "updated_at",
            ])
    except Exception as exc:  # noqa: BLE001
        logger.exception("ZATCA onboarding failed for tenant %s", tenant_id)
        cert.onboarding_status = ZatcaOnboardingStatus.ERROR
        cert.last_error = str(exc)[:2000]
        cert.save(update_fields=["onboarding_status", "last_error", "updated_at"])


def _submit_sample_set(cert: ZatcaCertificate) -> list[str]:
    """Submit the six compliance samples ZATCA requires before
    ``/production/csids`` will issue a production CSID when the EGS is
    registered for both standard and simplified (invoice_type_flags 1100).

    ZATCA scopes the compliance check by (subtype x document type); all six
    must complete:

        01 + 388 -> standard-compliant
        01 + 381 -> standard-credit-note-compliant
        01 + 383 -> standard-debit-note-compliant
        02 + 388 -> simplified-compliant
        02 + 381 -> simplified-credit-note-compliant
        02 + 383 -> simplified-debit-note-compliant

    A submission returning ``406 Submitted before`` is treated as success —
    that's ZATCA's idempotent response when a category is already complete
    (so re-running after a partial failure is safe).
    """
    failures: list[str] = []
    compliance_secret = unseal(cert.compliance_csid_secret_encrypted).decode("ascii")
    private_key_pem = unseal(cert.private_key_pem_encrypted)
    cert_pem = _pem_wrap(cert.compliance_csid_cert)
    # ZATCA refuses samples whose seller VAT differs from the cert UID, so
    # pull it straight off the compliance cert rather than hardcoding.
    cert_vat = extract_vat_from_cert(cert_pem) or "300000000000003"

    # Order matters: emit the base invoice (388) for each subtype first so
    # the credit/debit notes can reference it via BillingReference.
    samples = [
        {"doc_type": DOC_TYPE_INVOICE, "subtype": "02", "ref": None,
         "reason": None, "label": "simplified invoice"},
        {"doc_type": DOC_TYPE_CREDIT_NOTE, "subtype": "02", "ref": "COMPLIANCE-001",
         "reason": "Compliance sample credit note", "label": "simplified credit note"},
        {"doc_type": DOC_TYPE_DEBIT_NOTE, "subtype": "02", "ref": "COMPLIANCE-001",
         "reason": "Compliance sample debit note", "label": "simplified debit note"},
        {"doc_type": DOC_TYPE_INVOICE, "subtype": "01", "ref": None,
         "reason": None, "label": "standard invoice"},
        {"doc_type": DOC_TYPE_CREDIT_NOTE, "subtype": "01", "ref": "COMPLIANCE-004",
         "reason": "Compliance sample credit note", "label": "standard credit note"},
        {"doc_type": DOC_TYPE_DEBIT_NOTE, "subtype": "01", "ref": "COMPLIANCE-004",
         "reason": "Compliance sample debit note", "label": "standard debit note"},
    ]

    for idx, s in enumerate(samples, start=1):
        sample_uuid = uuid4()
        root = _fabricate_sample_invoice(
            cert, uuid_=sample_uuid, icv=idx, seller_vat=cert_vat,
            doc_type_code=s["doc_type"], doc_subtype_prefix=s["subtype"],
            billing_reference_id=s["ref"], reason=s["reason"],
        )
        signed = sign_invoice(
            root, private_key_pem=private_key_pem, cert_pem=cert_pem,
            signing_time=datetime.now(),
        )
        resp = client.submit_compliance_invoice(
            cert.environment,
            compliance_token=cert.compliance_csid_cert,
            compliance_secret=compliance_secret,
            signed_xml=signed.signed_xml,
            invoice_hash_b64=signed.invoice_hash_raw_b64,
            uuid=str(sample_uuid),
        )
        _record_submission(
            cert.tenant_id,
            ZatcaSubmissionPurpose.COMPLIANCE_CHECK,
            resp,
            request_payload={"sample_idx": idx, "label": s["label"]},
        )
        if not _is_compliance_success(resp):
            failures.append(
                f"{s['label']} (#{idx}) -> {resp.status}: "
                f"{resp.error or resp.raw_text[:4000]}"
            )
    return failures


def _is_compliance_success(resp) -> bool:
    """True when /compliance/invoices accepted the sample, including the
    idempotent ``Submitted before`` case when the category is already done.
    """
    if resp.status in (200, 202):
        return True
    body = resp.body or {}
    for msg in body.get("validationResults", {}).get("errorMessages", []):
        if msg.get("code") == "Submitted before":
            return True
    return False


def _fabricate_sample_invoice(
    cert: ZatcaCertificate, *, uuid_, icv: int, seller_vat: str = "300000000000003",
    doc_type_code: str = "388",
    doc_subtype_prefix: str = "02",
    billing_reference_id: str | None = None,
    reason: str | None = None,
):
    # Minimal fabricated invoice. ZATCA sandbox accepts synthetic values.
    # Buyer VAT format: BR-KSA-44 requires 15 digits starting and ending in 3.
    buyer_vat = "300000000000003" if doc_subtype_prefix == "01" else None
    seller_name = getattr(cert.tenant, app_settings.TENANT_NAME_ATTR, "Test Clinic") or "Test Clinic"
    return build_simplified(
        uuid_=uuid_,
        icv=icv,
        invoice_number=f"COMPLIANCE-{icv:03d}",
        issued_at=datetime.now(),
        previous_invoice_hash=GENESIS_PIH,
        seller_name=seller_name,
        seller_vat_number=seller_vat,
        seller_cr_number="1010010000",
        seller_address="Riyadh, SA",
        patient_name="Compliance Customer",
        patient_national_id="1000000000",
        patient_address="Riyadh",
        currency="SAR",
        doc_type_code=doc_type_code,
        doc_subtype_prefix=doc_subtype_prefix,
        billing_reference_id=billing_reference_id,
        reason=reason,
        buyer_vat=buyer_vat,
        lines=[{
            "description": "Compliance sample service",
            "quantity": 1,
            "unit_price": Decimal("100.00"),
            "discount_amount": Decimal("0.00"),
            "tax_rate_percent": Decimal("15.00"),
            "tax_amount": Decimal("15.00"),
            "line_total": Decimal("115.00"),
        }],
        subtotal=Decimal("100.00"),
        discount_total=Decimal("0.00"),
        tax_total=Decimal("15.00"),
        grand_total=Decimal("115.00"),
        vat_exempt=False,
    )


def _pem_wrap(binary_security_token: str) -> bytes:
    """Reconstruct a PEM-formatted cert from the Base64 BST ZATCA returns.

    ZATCA's ``binarySecurityToken`` is base64-of-base64-of-DER — i.e. the
    token decodes (once) to an ASCII string that is itself the Base64
    body between the PEM ``BEGIN CERTIFICATE`` / ``END CERTIFICATE`` lines.
    Also tolerates already-PEM input and Base64(PEM) for safety.
    """
    token = binary_security_token.strip()
    if "BEGIN CERTIFICATE" in token:
        return token.encode("ascii")

    body = token
    try:
        decoded = base64.b64decode(token, validate=False)
        if b"BEGIN CERTIFICATE" in decoded:
            return decoded
        as_ascii = decoded.decode("ascii", errors="strict")
        if as_ascii.lstrip().startswith("MII"):
            body = as_ascii.strip()
    except Exception:  # noqa: BLE001
        pass

    wrapped = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----\n".encode("ascii")


def _parse_cert_not_after(binary_security_token: str):
    """Return the ``NotAfter`` timestamp from a ZATCA binarySecurityToken,
    or ``None`` if parsing fails.
    """
    try:
        pem = _pem_wrap(binary_security_token)
        cert = x509.load_pem_x509_certificate(pem)
    except Exception:  # noqa: BLE001
        logger.exception("Unable to parse production cert for expiry")
        return None
    dt = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_tz.utc)
    return dt


def renew_tenant(cert_id) -> None:
    """Renew a production CSID before it expires.

    PATCH ``/production/csids`` with a freshly generated CSR (new EC key,
    same subject identity) authenticated by the *current* production cert.
    On success, rotate the stored private key + production cert + secret
    atomically; on failure, the current cert stays in place and keeps
    working until expiry.

    ZATCA's renewal path does NOT require a new OTP or a re-run of the
    /compliance + sample-set dance — those are onboarding-only.
    """
    cert = ZatcaCertificate.objects.get(id=cert_id)
    tenant_id = cert.tenant_id

    if cert.onboarding_status != ZatcaOnboardingStatus.PRODUCTION_ACTIVE:
        raise RuntimeError(
            "Certificate is not in PRODUCTION_ACTIVE state; renewal requires "
            "an active production CSID. Run the full onboarding flow first."
        )
    if not cert.production_csid_cert:
        raise RuntimeError("No production cert on file; cannot renew.")

    # 1. Build a new CSR using the identity embedded in the current cert.
    current_cert_pem = _pem_wrap(cert.production_csid_cert)
    subject = _csr_subject_from_cert(current_cert_pem)
    new_private_key_pem, new_csr_pem = generate_keypair_and_csr(
        subject, otp="", environment=cert.environment,
    )

    # 2. PATCH /production/csids authenticated with the *current* cert.
    production_secret = unseal(cert.production_csid_secret_encrypted).decode("ascii")
    resp = client.renew_production_csid(
        cert.environment,
        production_token=cert.production_csid_cert,
        production_secret=production_secret,
        csr_pem=new_csr_pem,
    )
    _record_submission(
        tenant_id, ZatcaSubmissionPurpose.ONBOARDING_PRODUCTION, resp,
        request_payload={"renewal": True},
    )
    if resp.status != 200 or "binarySecurityToken" not in resp.body:
        raise RuntimeError(
            f"Production CSID renewal failed ({resp.status}): "
            f"{resp.error or resp.raw_text[:500]}"
        )

    # 3. Rotate in place.
    cert.private_key_pem_encrypted = seal(new_private_key_pem)
    cert.csr_pem = new_csr_pem.decode("ascii")
    cert.production_csid_cert = resp.body["binarySecurityToken"]
    cert.production_csid_secret_encrypted = seal(resp.body["secret"])
    cert.production_csid_request_id = str(resp.body.get("requestID", ""))
    cert.cert_expires_at = _parse_cert_not_after(resp.body["binarySecurityToken"])
    cert.last_error = ""
    cert.save(update_fields=[
        "private_key_pem_encrypted", "csr_pem",
        "production_csid_cert", "production_csid_secret_encrypted",
        "production_csid_request_id", "cert_expires_at",
        "last_error", "updated_at",
    ])


def _csr_subject_from_cert(cert_pem: bytes) -> CsrSubject:
    """Reconstruct a ``CsrSubject`` from the DN + SAN of an existing cert.

    Pulls the values ZATCA pinned during the initial onboarding CSR so the
    renewal CSR matches byte-for-byte in identity: CN/OU/O/C/L/ST from the
    DN and SN/UID/title/registeredAddress/businessCategory from the SAN's
    DirectoryName.
    """
    from cryptography.x509 import ObjectIdentifier
    from cryptography.x509.oid import NameOID

    cert = x509.load_pem_x509_certificate(cert_pem)

    def dn_attr(oid, default=""):
        matches = cert.subject.get_attributes_for_oid(oid)
        return matches[0].value if matches else default

    san_uid = ""
    san_serial = ""
    san_title = ""
    san_address = ""
    san_industry = ""
    for ext in cert.extensions:
        if not isinstance(ext.value, x509.SubjectAlternativeName):
            continue
        for gn in ext.value:
            if not isinstance(gn, x509.DirectoryName):
                continue
            oid_map = {
                "0.9.2342.19200300.100.1.1": "uid",
                "2.5.4.4": "sn",
                "2.5.4.12": "title",
                "2.5.4.26": "reg_addr",
                "2.5.4.15": "biz_cat",
            }
            for oid_str, slot in oid_map.items():
                vals = gn.value.get_attributes_for_oid(ObjectIdentifier(oid_str))
                if not vals:
                    continue
                if slot == "uid":
                    san_uid = vals[0].value
                elif slot == "sn":
                    san_serial = vals[0].value
                elif slot == "title":
                    san_title = vals[0].value
                elif slot == "reg_addr":
                    san_address = vals[0].value
                elif slot == "biz_cat":
                    san_industry = vals[0].value

    return CsrSubject(
        common_name=dn_attr(NameOID.COMMON_NAME),
        organization_name=dn_attr(NameOID.ORGANIZATION_NAME),
        organizational_unit=dn_attr(NameOID.ORGANIZATIONAL_UNIT_NAME, "Main"),
        country=dn_attr(NameOID.COUNTRY_NAME, "SA"),
        locality=dn_attr(NameOID.LOCALITY_NAME, "Riyadh"),
        state=dn_attr(NameOID.STATE_OR_PROVINCE_NAME, "Riyadh"),
        vat_number=san_uid,
        registered_address=san_address,
        industry=san_industry or "Healthcare",
        invoice_type_flags=san_title or "1100",
        egs_serial_number=san_serial,
    )
