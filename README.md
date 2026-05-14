# django-zatca

ZATCA Phase-2 e-invoicing for Django: onboarding, signing, reporting, clearance, and QR — batteries included.

> **Status:** alpha. Until 1.0, the public API may change. Pin an exact version in production.

## What it does

- Generates ZATCA-compliant CSRs (secp256k1, exact DN + SAN shape).
- Walks the full onboarding state machine: `/compliance` → 6 compliance samples (standard + simplified × invoice/credit/debit) → `/production/csids`.
- Builds UBL 2.1 simplified tax invoices.
- Signs invoices with XAdES-B-B (byte-exact templates — no canonicalization surprises).
- Generates Phase 1 (5-tag) and Phase 2 (9-tag) TLV QR codes.
- Reports simplified invoices (B2C, post-issue) and clears standard invoices (B2B, pre-issue).
- Stores private keys + CSID secrets Fernet-sealed at rest.
- Renews production CSIDs before expiry.

## Install

```bash
pip install django-zatca
```

Generate a Fernet key once and keep it in your secret store:

```python
from cryptography.fernet import Fernet
print(Fernet.generate_key().decode())
```

## Configure

```python
# settings.py
INSTALLED_APPS = [
    # ...
    "django_zatca",
]

ZATCA_TENANT_MODEL = "myapp.Company"       # the model that owns the VAT registration
ZATCA_FERNET_KEY = env("ZATCA_FERNET_KEY")
ZATCA_ADMIN_NOTIFY_EMAILS = ["billing@example.com"]

# Optional — defaults shown
ZATCA_ENVIRONMENT_URLS = {
    "sandbox":    "https://gw-fatoora.zatca.gov.sa/e-invoicing/developer-portal",
    "simulation": "https://gw-fatoora.zatca.gov.sa/e-invoicing/simulation",
    "production": "https://gw-fatoora.zatca.gov.sa/e-invoicing/core",
}
ZATCA_REQUEST_TIMEOUT_SECONDS = 30
ZATCA_CERT_WARNING_DAYS = 30
ZATCA_TENANT_NAME_ATTR = "name"            # attribute used as the seller name
```

```bash
python manage.py migrate django_zatca
```

> "Tenant" in this package just means **the entity that holds the ZATCA VAT registration**. Single-tenant apps wire it up with one row; multi-tenant apps with one row per customer. See the two recipes below.

### Single-tenant setup (one company)

Most apps fall here — one company, one VAT registration, one ZATCA cert. You need exactly one model and one row.

```python
# myapp/models.py
from django.db import models

class Company(models.Model):
    name = models.CharField(max_length=255)
    vat_number = models.CharField(max_length=15)
    # ...whatever else you want
```

```python
# settings.py
ZATCA_TENANT_MODEL = "myapp.Company"
```

```python
# one-time setup in a data migration or `manage.py shell`
from myapp.models import Company
from django_zatca.models import ZatcaCertificate

company = Company.objects.create(name="My Clinic", vat_number="300000000000003")
cert = ZatcaCertificate.objects.create(tenant=company, environment="sandbox")
```

Anywhere you need the cert, just fetch it:

```python
from django_zatca.models import ZatcaCertificate

cert = ZatcaCertificate.objects.get()      # there's only one
```

That's it. No multi-tenant plumbing required.

### Multi-tenant setup (SaaS, many customers)

If you serve many businesses from one Django process, point `ZATCA_TENANT_MODEL` at whatever owns the per-customer VAT registration (`Clinic`, `Tenant`, `Organization`, `Workspace`, etc.) and create one `ZatcaCertificate` per row:

```python
ZATCA_TENANT_MODEL = "clinics.Clinic"

cert = ZatcaCertificate.objects.create(tenant=clinic, environment="sandbox")
# ...later, when issuing an invoice for that clinic:
cert = clinic.zatca_certificate
```

Each cert keeps its own onboarding state, CSIDs, and submission log.

## 30-second tour

```python
from django_zatca.api import (
    onboard_tenant, report_simplified, clear_standard,
    build_phase1_qr, InvoiceData, InvoiceLine,
)
from django_zatca.models import ZatcaCertificate

# 1. Create a cert row tied to your tenant.
cert = ZatcaCertificate.objects.create(tenant=my_clinic, environment="sandbox")

# 2. Onboard. Idempotent — resumes from the last successful step.
onboard_tenant(cert.id, otp="123456", subject_fields={
    "common_name": "My Clinic",
    "organization_name": "My Clinic LLC",
    "organizational_unit": "Main Branch",
    "vat_number": "300000000000003",
    "cr_number": "1010010000",
    "registered_address": "Riyadh",
    "industry": "Healthcare",
    "invoice_type_flags": "1100",
})

# 3. Report a simplified invoice.
data = InvoiceData(
    tenant_id=my_clinic.id,
    host_invoice_id=str(my_invoice.id),
    uuid=my_invoice.zatca_uuid,
    icv=my_invoice.icv,
    invoice_number=my_invoice.number,
    issued_at=my_invoice.issued_at,
    previous_invoice_hash=last_hash_or_genesis(),
    seller=...,                # SellerProfile
    buyer=...,                 # BuyerProfile
    currency="SAR",
    subtype="02",              # "02" simplified, "01" standard
    doc_type_code="388",
    lines=[InvoiceLine(...)],
    subtotal=..., discount_total=..., tax_total=..., grand_total=...,
)
result = report_simplified(cert, data)
# result.status   -> "reported" / "warnings" / "rejected" / "failed"
# result.signed_xml, result.invoice_hash_b64, result.qr_b64
```

The package never touches your `Invoice` model. You map your row into an `InvoiceData` DTO, call ZATCA, and write the result back yourself.

## Tenant model — what the FK actually requires

`ZatcaCertificate.tenant` is a swappable FK pointing at `settings.ZATCA_TENANT_MODEL` (Django's `AUTH_USER_MODEL` pattern). The target model only needs:

- a primary key (any type),
- a `name` attribute (or whichever `ZATCA_TENANT_NAME_ATTR` you set) used as the seller name in compliance samples.

Anything else — VAT number, CR number, address — comes from the `SellerProfile` you build per-invoice, not the tenant model. So your `Company` / `Clinic` / `Organization` model can stay as small or as rich as it already is.

## What's covered

- [x] CSR (secp256k1, ZATCA-shape DN + SAN)
- [x] `/compliance` (compliance CSID)
- [x] All 6 compliance samples (standard + simplified × invoice/credit/debit)
- [x] `/production/csids` (production CSID)
- [x] `/production/csids` renewal (PATCH)
- [x] `/invoices/reporting/single` (simplified, B2C)
- [x] `/invoices/clearance/single` (standard, B2B)
- [x] Phase 1 QR (5 TLV tags)
- [x] Phase 2 QR (9 TLV tags)
- [x] Submission audit log

## Roadmap

- 0.2 — async client option (`httpx`); FastAPI integration example.
- 0.3 — broader UBL coverage (foreign-currency, multi-rate VAT, exemption codes).
- 0.4 — pure-Python core split (`zatca`) so non-Django consumers can reuse the crypto.
- 1.0 — frozen public API after a tenant has run end-to-end production reporting.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Security

Found a vulnerability? Please email the maintainer privately rather than opening a public issue. See [SECURITY.md](SECURITY.md).
