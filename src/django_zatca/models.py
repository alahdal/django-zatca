"""
ZATCA persistent state.

Two tables this package owns:

    ZatcaCertificate
        Per-tenant cryptographic material — CSR, private key (Fernet-sealed),
        compliance CSID, production CSID, environment, onboarding status.

    ZatcaSubmission
        Append-only log of every HTTP round-trip we make to ZATCA. Keyed by
        tenant + purpose + (optionally) host invoice ID. Used for retry
        visibility and post-mortem debugging.

The tenant FK is **swappable** via ``settings.ZATCA_TENANT_MODEL``, mirroring
Django's ``AUTH_USER_MODEL`` pattern. Set it to any concrete model in your
project that owns ZATCA registrations.
"""
from __future__ import annotations

from django.conf import settings
from django.db import models


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class ZatcaEnvironment(models.TextChoices):
    SANDBOX = "sandbox", "Sandbox"
    SIMULATION = "simulation", "Simulation"
    PRODUCTION = "production", "Production"


class ZatcaOnboardingStatus(models.TextChoices):
    NOT_STARTED = "not_started", "Not started"
    CSR_GENERATED = "csr_generated", "CSR generated"
    COMPLIANCE_ACTIVE = "compliance_active", "Compliance CSID obtained"
    SAMPLE_SET_SUBMITTED = "sample_set_submitted", "Sample set submitted"
    PRODUCTION_ACTIVE = "production_active", "Production CSID active"
    ERROR = "error", "Error"


class ZatcaReportingStatus(models.TextChoices):
    NOT_APPLICABLE = "not_applicable", "Not applicable"
    PENDING = "pending", "Pending"
    # Simplified-invoice path (B2C, /invoices/reporting/single)
    REPORTED = "reported", "Reported"
    WARNINGS = "warnings", "Reported with warnings"
    REJECTED = "rejected", "Rejected"
    # Standard-invoice path (B2B, /invoices/clearance/single)
    CLEARED = "cleared", "Cleared"
    CLEARED_WITH_WARNINGS = "cleared_with_warnings", "Cleared with warnings"
    CLEARANCE_REJECTED = "clearance_rejected", "Clearance rejected"
    # Common
    FAILED = "failed", "Failed (transient)"


class ZatcaInvoiceSubtype(models.TextChoices):
    """ZATCA invoice subtype encoded in cbc:InvoiceTypeCode/@name.

    Standard (B2B, 0100000) MUST be cleared pre-issuance via the clearance
    API; simplified (B2C, 0200000) is reported within 24h of issuance via
    the reporting API.
    """
    SIMPLIFIED = "simplified", "Simplified (B2C)"
    STANDARD = "standard", "Standard (B2B)"


class ZatcaSubmissionPurpose(models.TextChoices):
    COMPLIANCE_CHECK = "compliance_check", "Compliance check"
    REPORTING = "reporting", "Reporting"
    CLEARANCE = "clearance", "Clearance"
    ONBOARDING_COMPLIANCE = "onboarding_compliance", "Onboarding /compliance"
    ONBOARDING_PRODUCTION = "onboarding_production", "Onboarding /production/csids"


# ---------------------------------------------------------------------------
# Mixins
# ---------------------------------------------------------------------------

class _Timestamped(models.Model):
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

def _tenant_model() -> str:
    """Return the configured tenant model label, or a sane placeholder.

    The placeholder lets ``manage.py makemigrations`` run on a project that
    forgot to set ``ZATCA_TENANT_MODEL``; the system check in ``checks.py``
    will fail loudly at startup so the misconfiguration is caught early.
    """
    return getattr(settings, "ZATCA_TENANT_MODEL", None) or settings.AUTH_USER_MODEL


class ZatcaCertificate(_Timestamped):
    """
    ZATCA Phase 2 cryptographic material, stored per tenant.

    Owns the EC private key (Fernet-sealed), the generated CSR, and both
    CSID pairs obtained from ZATCA (compliance + production). The onboarding
    flow populates these fields step-by-step; ``onboarding_status`` tracks
    progress and is how the host application decides whether live invoice
    reporting runs.
    """

    tenant = models.OneToOneField(
        _tenant_model(),
        on_delete=models.CASCADE,
        related_name="zatca_certificate",
    )

    # Crypto material
    private_key_pem_encrypted = models.BinaryField(
        null=True, blank=True,
        help_text="Fernet-sealed EC private key PEM generated during CSR onboarding.",
    )
    csr_pem = models.TextField(
        blank=True,
        help_text="The CSR emitted during onboarding (kept for retry / debug).",
    )

    # Compliance CSID (from ZATCA /compliance) — short-lived, used only to
    # submit the 6-invoice sample set during onboarding.
    compliance_csid_cert = models.TextField(blank=True)
    compliance_csid_secret_encrypted = models.BinaryField(null=True, blank=True)
    compliance_request_id = models.CharField(max_length=128, blank=True)

    # Production CSID (from ZATCA /production/csids) — what actually signs
    # live invoices. Renewable via `/production/csids PATCH` before expiry.
    production_csid_cert = models.TextField(blank=True)
    production_csid_secret_encrypted = models.BinaryField(null=True, blank=True)
    production_csid_request_id = models.CharField(max_length=128, blank=True)
    cert_expires_at = models.DateTimeField(null=True, blank=True)

    environment = models.CharField(
        max_length=16,
        choices=ZatcaEnvironment.choices,
        default=ZatcaEnvironment.SANDBOX,
    )
    onboarding_status = models.CharField(
        max_length=32,
        choices=ZatcaOnboardingStatus.choices,
        default=ZatcaOnboardingStatus.NOT_STARTED,
    )
    last_error = models.TextField(
        blank=True,
        help_text="Most recent onboarding or renewal error, for UI display.",
    )

    class Meta:
        db_table = "django_zatca_certificate"
        verbose_name = "ZATCA Certificate"
        verbose_name_plural = "ZATCA Certificates"

    def __str__(self):
        return f"ZATCA cert for tenant {self.tenant_id} ({self.environment})"

    @property
    def is_production_active(self) -> bool:
        return (
            self.onboarding_status == ZatcaOnboardingStatus.PRODUCTION_ACTIVE
            and bool(self.production_csid_cert)
        )


class ZatcaSubmission(_Timestamped):
    """Append-only HTTP round-trip log for every ZATCA call.

    Invoice ID is a string (not a FK) because the package does not own the
    host's ``Invoice`` model. Onboarding calls leave it empty.
    """

    tenant = models.ForeignKey(
        _tenant_model(),
        on_delete=models.CASCADE,
        related_name="zatca_submissions",
    )
    host_invoice_id = models.CharField(
        max_length=64, blank=True, db_index=True,
        help_text="String form of the host invoice's PK. Empty for onboarding calls.",
    )
    purpose = models.CharField(
        max_length=32,
        choices=ZatcaSubmissionPurpose.choices,
        db_index=True,
    )
    request_payload = models.JSONField(default=dict, blank=True)
    response_status = models.PositiveSmallIntegerField(null=True, blank=True, db_index=True)
    response_body = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True)

    class Meta:
        db_table = "django_zatca_submission"
        ordering = ["-created_at"]
        verbose_name = "ZATCA Submission"
        verbose_name_plural = "ZATCA Submissions"

    def __str__(self):
        return f"{self.purpose} -> {self.response_status or 'error'}"


class InvoiceCounter(_Timestamped):
    """Monotonic gap-free counter per (tenant, year).

    ZATCA requires no gaps in the ICV sequence. Use ``next_icv(tenant_id)``
    from ``django_zatca.api`` to atomically increment.
    """

    tenant = models.ForeignKey(
        _tenant_model(),
        on_delete=models.CASCADE,
        related_name="zatca_invoice_counters",
    )
    year = models.PositiveIntegerField()
    last_number = models.PositiveIntegerField(default=0)

    class Meta:
        db_table = "django_zatca_invoicecounter"
        unique_together = [("tenant", "year")]
        verbose_name = "Invoice Counter"
        verbose_name_plural = "Invoice Counters"
