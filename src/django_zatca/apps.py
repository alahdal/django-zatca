from __future__ import annotations

from django.apps import AppConfig


class DjangoZatcaConfig(AppConfig):
    name = "django_zatca"
    verbose_name = "ZATCA e-invoicing"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        # Register Django system checks.
        from . import checks  # noqa: F401
