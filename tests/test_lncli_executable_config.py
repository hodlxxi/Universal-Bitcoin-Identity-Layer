"""Regression coverage for configurable lncli executable selection."""

import pytest

from app.payments import ln


@pytest.mark.parametrize(
    ("configured", "expected"),
    [
        (None, "lncli"),
        ("", "lncli"),
        ("   ", "lncli"),
        ("/usr/local/bin/lncli", "/usr/local/bin/lncli"),
    ],
)
def test_lncli_binary_configuration(monkeypatch, configured, expected):
    if configured is None:
        monkeypatch.delenv("LND_LNCLI_BIN", raising=False)
    else:
        monkeypatch.setenv("LND_LNCLI_BIN", configured)
    monkeypatch.setenv("LND_RPCSERVER", "127.0.0.1:10009")
    monkeypatch.setenv("LND_TLSCERTPATH", "/test/tls.cert")
    monkeypatch.setenv("LND_MACAROONPATH", "/test/invoice.macaroon")
    monkeypatch.setenv("LND_NETWORK", "mainnet")

    assert ln._lncli_base_cmd() == [
        expected,
        "--rpcserver=127.0.0.1:10009",
        "--tlscertpath=/test/tls.cert",
        "--macaroonpath=/test/invoice.macaroon",
        "--network=mainnet",
    ]
