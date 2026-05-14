"""Minimal Django settings for running the django-zatca test suite."""
from __future__ import annotations

from cryptography.fernet import Fernet


SECRET_KEY = "test-secret-not-for-production"  # noqa: S105
DEBUG = False
USE_TZ = True
TIME_ZONE = "Asia/Riyadh"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "tests.test_app",
    "django_zatca",
]

MIDDLEWARE: list[str] = []
ROOT_URLCONF = "tests.urls"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# django-zatca settings
ZATCA_TENANT_MODEL = "test_app.FakeTenant"
ZATCA_FERNET_KEY = Fernet.generate_key().decode()
ZATCA_ADMIN_NOTIFY_EMAILS: list[str] = []
ZATCA_ENVIRONMENT_URLS = {
    "sandbox": "https://example.invalid/sandbox",
    "simulation": "https://example.invalid/simulation",
    "production": "https://example.invalid/production",
}
