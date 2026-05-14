"""Smoke tests against the Django ORM for django-zatca models."""
from __future__ import annotations

import pytest

from django_zatca.api import next_icv
from django_zatca.models import (
    InvoiceCounter,
    ZatcaCertificate,
    ZatcaEnvironment,
    ZatcaOnboardingStatus,
    ZatcaSubmission,
    ZatcaSubmissionPurpose,
)


@pytest.mark.django_db
def test_can_create_certificate_for_tenant(fake_tenant):
    cert = ZatcaCertificate.objects.create(
        tenant=fake_tenant,
        environment=ZatcaEnvironment.SANDBOX,
    )
    assert cert.onboarding_status == ZatcaOnboardingStatus.NOT_STARTED
    assert not cert.is_production_active


@pytest.mark.django_db
def test_can_log_submission(fake_tenant):
    submission = ZatcaSubmission.objects.create(
        tenant=fake_tenant,
        purpose=ZatcaSubmissionPurpose.REPORTING,
        host_invoice_id="abc-123",
        response_status=200,
        response_body={"reportingStatus": "REPORTED"},
    )
    assert ZatcaSubmission.objects.filter(host_invoice_id="abc-123").exists()
    assert submission.response_status == 200


@pytest.mark.django_db
def test_next_icv_increments_atomically(fake_tenant):
    assert next_icv(fake_tenant.id, year=2026) == 1
    assert next_icv(fake_tenant.id, year=2026) == 2
    assert next_icv(fake_tenant.id, year=2026) == 3
    # Different year starts at 1.
    assert next_icv(fake_tenant.id, year=2027) == 1
    counter = InvoiceCounter.objects.get(tenant=fake_tenant, year=2026)
    assert counter.last_number == 3
