from __future__ import annotations

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


def _zatca_tenant_model() -> str:
    return getattr(settings, "ZATCA_TENANT_MODEL", None) or settings.AUTH_USER_MODEL


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        migrations.swappable_dependency(_zatca_tenant_model()),
    ]

    operations = [
        migrations.CreateModel(
            name="ZatcaCertificate",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("private_key_pem_encrypted", models.BinaryField(blank=True, null=True, help_text="Fernet-sealed EC private key PEM generated during CSR onboarding.")),
                ("csr_pem", models.TextField(blank=True, help_text="The CSR emitted during onboarding (kept for retry / debug).")),
                ("compliance_csid_cert", models.TextField(blank=True)),
                ("compliance_csid_secret_encrypted", models.BinaryField(blank=True, null=True)),
                ("compliance_request_id", models.CharField(blank=True, max_length=128)),
                ("production_csid_cert", models.TextField(blank=True)),
                ("production_csid_secret_encrypted", models.BinaryField(blank=True, null=True)),
                ("production_csid_request_id", models.CharField(blank=True, max_length=128)),
                ("cert_expires_at", models.DateTimeField(blank=True, null=True)),
                ("environment", models.CharField(choices=[("sandbox", "Sandbox"), ("simulation", "Simulation"), ("production", "Production")], default="sandbox", max_length=16)),
                ("onboarding_status", models.CharField(choices=[("not_started", "Not started"), ("csr_generated", "CSR generated"), ("compliance_active", "Compliance CSID obtained"), ("sample_set_submitted", "Sample set submitted"), ("production_active", "Production CSID active"), ("error", "Error")], default="not_started", max_length=32)),
                ("last_error", models.TextField(blank=True, help_text="Most recent onboarding or renewal error, for UI display.")),
                ("tenant", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="zatca_certificate", to=_zatca_tenant_model())),
            ],
            options={
                "db_table": "django_zatca_certificate",
                "verbose_name": "ZATCA Certificate",
                "verbose_name_plural": "ZATCA Certificates",
            },
        ),
        migrations.CreateModel(
            name="ZatcaSubmission",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("host_invoice_id", models.CharField(blank=True, db_index=True, max_length=64, help_text="String form of the host invoice's PK. Empty for onboarding calls.")),
                ("purpose", models.CharField(choices=[("compliance_check", "Compliance check"), ("reporting", "Reporting"), ("clearance", "Clearance"), ("onboarding_compliance", "Onboarding /compliance"), ("onboarding_production", "Onboarding /production/csids")], db_index=True, max_length=32)),
                ("request_payload", models.JSONField(blank=True, default=dict)),
                ("response_status", models.PositiveSmallIntegerField(blank=True, db_index=True, null=True)),
                ("response_body", models.JSONField(blank=True, default=dict)),
                ("error_message", models.TextField(blank=True)),
                ("tenant", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="zatca_submissions", to=_zatca_tenant_model())),
            ],
            options={
                "db_table": "django_zatca_submission",
                "ordering": ["-created_at"],
                "verbose_name": "ZATCA Submission",
                "verbose_name_plural": "ZATCA Submissions",
            },
        ),
        migrations.CreateModel(
            name="InvoiceCounter",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("year", models.PositiveIntegerField()),
                ("last_number", models.PositiveIntegerField(default=0)),
                ("tenant", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="zatca_invoice_counters", to=_zatca_tenant_model())),
            ],
            options={
                "db_table": "django_zatca_invoicecounter",
                "verbose_name": "Invoice Counter",
                "verbose_name_plural": "Invoice Counters",
                "unique_together": {("tenant", "year")},
            },
        ),
    ]
