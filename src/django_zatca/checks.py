"""
Django system checks for ``django_zatca``.

These run at startup (``manage.py check``) and surface common
misconfigurations early — before they can corrupt onboarding or reporting.
"""
from __future__ import annotations

from django.apps import apps
from django.conf import settings
from django.core.checks import Error, Warning as DjangoWarning, register

from .conf import app_settings


@register()
def check_tenant_model_setting(app_configs, **kwargs):
    """``ZATCA_TENANT_MODEL`` must point at an installed model."""
    errors = []
    label = getattr(settings, "ZATCA_TENANT_MODEL", None)
    if not label:
        errors.append(Error(
            "ZATCA_TENANT_MODEL is not set.",
            hint='Set ZATCA_TENANT_MODEL = "yourapp.YourTenantModel" in settings.',
            id="django_zatca.E001",
        ))
        return errors
    try:
        apps.get_model(label, require_ready=False)
    except (LookupError, ValueError) as exc:
        errors.append(Error(
            f"ZATCA_TENANT_MODEL refers to model {label!r} which is not installed.",
            hint=str(exc),
            id="django_zatca.E002",
        ))
    return errors


@register()
def check_fernet_key(app_configs, **kwargs):
    """``ZATCA_FERNET_KEY`` is required for onboarding + reporting flows.

    Emitted as a Warning rather than an Error so a project can install
    the app and run migrations before plugging in the key.
    """
    if not app_settings.FERNET_KEY:
        return [DjangoWarning(
            "ZATCA_FERNET_KEY is not configured.",
            hint=(
                "Generate one with `python -c 'from cryptography.fernet "
                "import Fernet; print(Fernet.generate_key().decode())'` and "
                "set ZATCA_FERNET_KEY in your settings before running "
                "onboarding or reporting."
            ),
            id="django_zatca.W001",
        )]
    return []
