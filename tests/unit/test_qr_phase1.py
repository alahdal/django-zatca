"""Unit tests for the ZATCA Phase-1 QR encoder."""
from __future__ import annotations

import base64
from datetime import datetime, timezone as dt_timezone
from decimal import Decimal

from django_zatca.services.qr_phase1 import build_tlv_qr_base64


def _decode_tlv(payload_b64: str) -> dict[int, str]:
    """Decode a base64 TLV payload into {tag: value} for assertions."""
    raw = base64.b64decode(payload_b64)
    out: dict[int, str] = {}
    i = 0
    while i < len(raw):
        tag = raw[i]
        length = raw[i + 1]
        value = raw[i + 2: i + 2 + length].decode("utf-8")
        out[tag] = value
        i += 2 + length
    return out


def test_tlv_encodes_all_five_required_tags():
    ts = datetime(2026, 4, 23, 10, 0, 0, tzinfo=dt_timezone.utc)
    payload = build_tlv_qr_base64(
        seller_name="Test Clinic",
        vat_number="300123456789003",
        timestamp=ts,
        total_with_vat=Decimal("287.50"),
        vat_total=Decimal("37.50"),
    )
    decoded = _decode_tlv(payload)
    assert decoded[1] == "Test Clinic"
    assert decoded[2] == "300123456789003"
    assert decoded[3] == "2026-04-23T10:00:00Z"
    assert decoded[4] == "287.50"
    assert decoded[5] == "37.50"


def test_arabic_seller_name_roundtrips():
    ts = datetime(2026, 4, 23, 10, 0, 0, tzinfo=dt_timezone.utc)
    payload = build_tlv_qr_base64(
        seller_name="عيادة التأهيل",
        vat_number="300123456789003",
        timestamp=ts,
        total_with_vat=Decimal("100.00"),
        vat_total=Decimal("13.04"),
    )
    decoded = _decode_tlv(payload)
    assert decoded[1] == "عيادة التأهيل"
    assert decoded[2] == "300123456789003"


def test_money_formatting_pads_to_two_decimals():
    ts = datetime(2026, 4, 23, 10, 0, 0, tzinfo=dt_timezone.utc)
    payload = build_tlv_qr_base64(
        seller_name="X",
        vat_number="",
        timestamp=ts,
        total_with_vat=Decimal("100"),
        vat_total=Decimal("0"),
    )
    decoded = _decode_tlv(payload)
    assert decoded[4] == "100.00"
    assert decoded[5] == "0.00"
