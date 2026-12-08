"""The QR renderer must stay entirely local."""

from __future__ import annotations

import socket

import pytest

from app.services.totp import generate_secret, provisioning_uri, render_qr_png_base64

pytestmark = pytest.mark.unit


def test_qr_png_is_rendered_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block every socket entry point and still produce a PNG."""

    def blocked(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access attempted while rendering a QR code")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)

    uri = provisioning_uri(
        generate_secret(), "acme", "member.one", "会员空间平台"
    )
    png_base64 = render_qr_png_base64(uri)

    assert png_base64.startswith("iVBORw0KGgo")
    assert len(png_base64) > 100
