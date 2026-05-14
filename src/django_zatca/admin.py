from __future__ import annotations

from django.contrib import admin

from .models import InvoiceCounter, ZatcaCertificate, ZatcaSubmission


@admin.register(ZatcaCertificate)
class ZatcaCertificateAdmin(admin.ModelAdmin):
    list_display = (
        "id", "tenant", "environment", "onboarding_status",
        "cert_expires_at", "updated_at",
    )
    list_filter = ("environment", "onboarding_status")
    readonly_fields = (
        "csr_pem", "compliance_csid_cert", "production_csid_cert",
        "compliance_request_id", "production_csid_request_id",
        "cert_expires_at", "created_at", "updated_at", "last_error",
    )
    search_fields = ("tenant__id", "compliance_request_id", "production_csid_request_id")


@admin.register(ZatcaSubmission)
class ZatcaSubmissionAdmin(admin.ModelAdmin):
    list_display = (
        "id", "tenant", "purpose", "host_invoice_id",
        "response_status", "created_at",
    )
    list_filter = ("purpose", "response_status")
    readonly_fields = tuple(
        f.name for f in ZatcaSubmission._meta.fields  # type: ignore[attr-defined]
    )
    search_fields = ("host_invoice_id",)


@admin.register(InvoiceCounter)
class InvoiceCounterAdmin(admin.ModelAdmin):
    list_display = ("tenant", "year", "last_number", "updated_at")
    list_filter = ("year",)
