"""
ZATCA Phase-1 QR code (TLV-encoded, base64).

The QR contains five required TLV fields per the ZATCA spec v2.5.0:

    1: Seller name                  (UTF-8)
    2: VAT registration number      (15 digits, UTF-8)
    3: Timestamp                    (ISO-8601 Zulu, UTF-8)
    4: Invoice total with VAT       (2 dp decimal, UTF-8)
    5: VAT total                    (2 dp decimal, UTF-8)

Each field is encoded as ``Tag (1 byte) | Length (1 byte) | Value (bytes)``.
The concatenated bytes are then base64-encoded; the resulting string is
embedded in the invoice PDF as a QR code image.

Callers pass domain primitives (strings / datetime / Decimal) — this module
is the single place that handles the byte-level encoding.
"""
from __future__ import annotations

import base64
from datetime import datetime
from decimal import Decimal


def _tlv(tag: int, value: str) -> bytes:
    """Encode a single TLV field as ``Tag | Length | Value``.

    Tag and length are each a single byte. Length is the byte-length of the
    UTF-8 encoding of the value, capped at 255 (the ZATCA fields never exceed
    this in practice).
    """
    encoded = value.encode("utf-8")
    if len(encoded) > 255:
        raise ValueError(f"TLV value for tag {tag} exceeds 255 bytes ({len(encoded)} bytes).")
    return bytes([tag, len(encoded)]) + encoded


def _format_money(amount) -> str:
    """Normalise monetary values to ``'0.00'`` form."""
    return f"{Decimal(amount).quantize(Decimal('0.01')):.2f}"


def _format_timestamp(ts) -> str:
    """Normalise timestamps to ISO-8601 Zulu with second precision."""
    if isinstance(ts, str):
        return ts
    if not isinstance(ts, datetime):
        raise TypeError(f"Unsupported timestamp type: {type(ts).__name__}")
    # Convert aware datetimes to UTC and drop the offset in favour of 'Z'.
    if ts.tzinfo is not None:
        ts = ts.astimezone(tz=None).replace(tzinfo=None) if ts.utcoffset() is None else ts.astimezone(tz=__import__("datetime").timezone.utc).replace(tzinfo=None)
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_tlv_qr_base64(
    *,
    seller_name: str,
    vat_number: str,
    timestamp,
    total_with_vat,
    vat_total,
) -> str:
    """
    Build the ZATCA Phase-1 QR payload and return it as a base64 string.

    Missing fields are represented by empty strings — the ZATCA spec requires
    all five tags to be present even when the value is blank.
    """
    payload = b"".join([
        _tlv(1, seller_name or ""),
        _tlv(2, vat_number or ""),
        _tlv(3, _format_timestamp(timestamp)),
        _tlv(4, _format_money(total_with_vat or 0)),
        _tlv(5, _format_money(vat_total or 0)),
    ])
    return base64.b64encode(payload).decode("ascii")


def render_qr_png(b64_payload: str) -> bytes:
    """Rasterise the TLV QR payload to a PNG byte string for embedding in PDFs."""
    import io
    import qrcode

    img = qrcode.make(b64_payload)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def render_qr_data_uri(b64_payload: str) -> str:
    """Convenience wrapper — returns a ``data:image/png;base64,...`` URI for HTML."""
    png = render_qr_png(b64_payload)
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")
