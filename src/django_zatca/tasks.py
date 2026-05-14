"""
Reusable Django tasks for ``django_zatca``.

These functions are plain Python callables — call them from Celery,
Django-Q, RQ, or a cron job; the package does not pick a queue backend
for you.
"""
from __future__ import annotations

import logging

from django.core.mail import send_mail
from django.utils import timezone

from .conf import app_settings
from .models import ZatcaCertificate

logger = logging.getLogger(__name__)


def warn_expiring_zatca_certificates(warn_days: int | None = None) -> int:
    """Email the platform admins about ZATCA certificates close to expiry.

    Returns the number of certificates flagged. Returns 0 if no recipients
    are configured (silent no-op for projects that haven't opted in yet).
    """
    if warn_days is None:
        warn_days = app_settings.CERT_WARNING_DAYS

    recipients = app_settings.ADMIN_NOTIFY_EMAILS
    if not recipients:
        return 0

    threshold = timezone.now() + timezone.timedelta(days=warn_days)
    qs = ZatcaCertificate.objects.filter(
        cert_expires_at__isnull=False,
        cert_expires_at__lte=threshold,
    )

    flagged = 0
    for cert in qs:
        try:
            days_left = (cert.cert_expires_at - timezone.now()).days
            send_mail(
                subject=f"[ZATCA] Cert for tenant {cert.tenant_id} expires in {days_left} days",
                message=(
                    f"ZATCA production CSID for tenant {cert.tenant_id} "
                    f"(environment={cert.environment}) expires at "
                    f"{cert.cert_expires_at.isoformat()}.\n\n"
                    f"Renew via `django_zatca.api.renew_tenant({cert.id})`."
                ),
                from_email=None,
                recipient_list=recipients,
                fail_silently=False,
            )
            flagged += 1
        except Exception:  # noqa: BLE001
            logger.exception(
                "warn_expiring_zatca_certificates: failed for %s", cert.pk
            )
    logger.info(
        "warn_expiring_zatca_certificates: flagged %d cert(s) within %d days",
        flagged, warn_days,
    )
    return flagged
