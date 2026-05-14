"""
Settings shim.

Every setting this package reads lives here. Other modules import
``app_settings`` from this file rather than touching ``django.conf.settings``
directly, so defaults stay in one place and overrides are easy to test.
"""
from __future__ import annotations

from typing import Any

from django.conf import settings


_DEFAULT_ENVIRONMENT_URLS = {
    "sandbox":    "https://gw-fatoora.zatca.gov.sa/e-invoicing/developer-portal",
    "simulation": "https://gw-fatoora.zatca.gov.sa/e-invoicing/simulation",
    "production": "https://gw-fatoora.zatca.gov.sa/e-invoicing/core",
}


class _AppSettings:
    """Read-through view onto ``django.conf.settings`` with ZATCA defaults."""

    def _get(self, name: str, default: Any) -> Any:
        return getattr(settings, name, default)

    @property
    def FERNET_KEY(self) -> str:
        return self._get("ZATCA_FERNET_KEY", "") or ""

    @property
    def ENVIRONMENT_URLS(self) -> dict[str, str]:
        return self._get("ZATCA_ENVIRONMENT_URLS", _DEFAULT_ENVIRONMENT_URLS)

    @property
    def REQUEST_TIMEOUT_SECONDS(self) -> int:
        return int(self._get("ZATCA_REQUEST_TIMEOUT_SECONDS", 30))

    @property
    def TENANT_MODEL(self) -> str | None:
        return self._get("ZATCA_TENANT_MODEL", None)

    @property
    def TENANT_NAME_ATTR(self) -> str:
        return self._get("ZATCA_TENANT_NAME_ATTR", "name")

    @property
    def ADMIN_NOTIFY_EMAILS(self) -> list[str]:
        return list(self._get("ZATCA_ADMIN_NOTIFY_EMAILS", []) or [])

    @property
    def CERT_WARNING_DAYS(self) -> int:
        return int(self._get("ZATCA_CERT_WARNING_DAYS", 30))


app_settings = _AppSettings()
