"""
Thin HTTP client for ZATCA Fatoora endpoints.

Operations:
    POST /compliance                  - Compliance CSID (OTP + CSR)
    POST /compliance/invoices         - sample-invoice submission
    POST /production/csids            - Production CSID
    PATCH /production/csids           - Renew production CSID
    POST /invoices/reporting/single   - Simplified-invoice reporting
    POST /invoices/clearance/single   - Standard-invoice clearance
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass

import requests

from ..conf import app_settings


@dataclass(frozen=True)
class ZatcaResponse:
    status: int
    body: dict
    raw_text: str
    error: str = ""


def _base_url(environment: str) -> str:
    urls = app_settings.ENVIRONMENT_URLS
    return urls.get(environment) or urls["sandbox"]


def _auth_header(binary_security_token: str, secret: str) -> str:
    """ZATCA uses Basic auth with BST:secret — base64 of the concatenation."""
    raw = f"{binary_security_token}:{secret}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _headers(
    *,
    auth: str | None = None,
    clearance_status: str | None = None,
    otp: str | None = None,
) -> dict:
    h = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Accept-Version": "V2",
        "Accept-Language": "en",
    }
    if auth:
        h["Authorization"] = auth
    if clearance_status is not None:
        h["Clearance-Status"] = clearance_status
    if otp:
        h["OTP"] = otp
    return h


def _post(url: str, *, json_body: dict, headers: dict) -> ZatcaResponse:
    return _send("POST", url, json_body=json_body, headers=headers)


def _patch(url: str, *, json_body: dict, headers: dict) -> ZatcaResponse:
    return _send("PATCH", url, json_body=json_body, headers=headers)


def _send(method: str, url: str, *, json_body: dict, headers: dict) -> ZatcaResponse:
    timeout = app_settings.REQUEST_TIMEOUT_SECONDS
    try:
        resp = requests.request(
            method, url, json=json_body, headers=headers, timeout=timeout,
        )
    except requests.RequestException as exc:
        return ZatcaResponse(status=0, body={}, raw_text="", error=str(exc))
    try:
        body = resp.json() if resp.content else {}
    except json.JSONDecodeError:
        body = {"_raw": resp.text}
    return ZatcaResponse(status=resp.status_code, body=body, raw_text=resp.text)


# ---------------------------------------------------------------------------
# Onboarding calls
# ---------------------------------------------------------------------------

def request_compliance_csid(environment: str, *, csr_pem: bytes, otp: str) -> ZatcaResponse:
    url = f"{_base_url(environment)}/compliance"
    payload = {"csr": base64.b64encode(csr_pem).decode("ascii")}
    return _post(url, json_body=payload, headers=_headers(otp=otp))


def submit_compliance_invoice(
    environment: str,
    *,
    compliance_token: str,
    compliance_secret: str,
    signed_xml: bytes,
    invoice_hash_b64: str,
    uuid: str,
) -> ZatcaResponse:
    url = f"{_base_url(environment)}/compliance/invoices"
    payload = {
        "invoiceHash": invoice_hash_b64,
        "uuid": uuid,
        "invoice": base64.b64encode(signed_xml).decode("ascii"),
    }
    return _post(
        url, json_body=payload,
        headers=_headers(auth=_auth_header(compliance_token, compliance_secret)),
    )


def request_production_csid(
    environment: str,
    *,
    compliance_token: str,
    compliance_secret: str,
    compliance_request_id: str,
) -> ZatcaResponse:
    url = f"{_base_url(environment)}/production/csids"
    payload = {"compliance_request_id": compliance_request_id}
    return _post(
        url, json_body=payload,
        headers=_headers(auth=_auth_header(compliance_token, compliance_secret)),
    )


def renew_production_csid(
    environment: str,
    *,
    production_token: str,
    production_secret: str,
    csr_pem: bytes,
) -> ZatcaResponse:
    """Renew a production CSID using the current cert as Basic-auth credentials.

    ZATCA's renewal path is a PATCH on ``/production/csids`` with a freshly
    generated CSR in the body. No OTP needed — the existing production cert
    authenticates the request. Returns a new cert + new secret.
    """
    url = f"{_base_url(environment)}/production/csids"
    payload = {"csr": base64.b64encode(csr_pem).decode("ascii")}
    return _patch(
        url, json_body=payload,
        headers=_headers(auth=_auth_header(production_token, production_secret)),
    )


# ---------------------------------------------------------------------------
# Live reporting (simplified invoices)
# ---------------------------------------------------------------------------

def report_simplified_invoice(
    environment: str,
    *,
    production_token: str,
    production_secret: str,
    signed_xml: bytes,
    invoice_hash_b64: str,
    uuid: str,
) -> ZatcaResponse:
    url = f"{_base_url(environment)}/invoices/reporting/single"
    payload = {
        "invoiceHash": invoice_hash_b64,
        "uuid": uuid,
        "invoice": base64.b64encode(signed_xml).decode("ascii"),
    }
    return _post(
        url, json_body=payload,
        headers=_headers(
            auth=_auth_header(production_token, production_secret),
            clearance_status="0",
        ),
    )


# ---------------------------------------------------------------------------
# Live clearance (standard invoices, B2B)
# ---------------------------------------------------------------------------

def clear_standard_invoice(
    environment: str,
    *,
    production_token: str,
    production_secret: str,
    signed_xml: bytes,
    invoice_hash_b64: str,
    uuid: str,
) -> ZatcaResponse:
    """Submit a standard (B2B) invoice for clearance.

    Endpoint: POST /invoices/clearance/single. Header ``Clearance-Status: 1``
    requests a synchronous clearance — ZATCA returns the cleared XML in the
    response body, which then becomes the legally-deliverable invoice.
    """
    url = f"{_base_url(environment)}/invoices/clearance/single"
    payload = {
        "invoiceHash": invoice_hash_b64,
        "uuid": uuid,
        "invoice": base64.b64encode(signed_xml).decode("ascii"),
    }
    return _post(
        url, json_body=payload,
        headers=_headers(
            auth=_auth_header(production_token, production_secret),
            clearance_status="1",
        ),
    )
