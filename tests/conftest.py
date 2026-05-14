"""Shared pytest fixtures for the django-zatca test suite."""
from __future__ import annotations

import pytest


@pytest.fixture
def fake_tenant(db):
    from tests.test_app.models import FakeTenant
    return FakeTenant.objects.create(name="Test Clinic")
