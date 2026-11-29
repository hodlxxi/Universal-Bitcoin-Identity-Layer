import http.client
import os
import socket
import tempfile
import threading
from dataclasses import replace
from pathlib import Path

import pytest
from coincurve import PrivateKey

from app.iac_internet_preview import synthetic_accounts
from app.iac_preview import (
    INTERNET_ORIGIN,
    INTERNET_RELAY_PORTS,
    PreviewSettings,
    create_preview_app,
    internet_turn_url,
    make_internet_preview_server,
)
from app.services.action_authorization import IdentityClass
from app.services.invite_call_v0 import SyntheticAccounts, Unavailable, _validate_signal
from tests.unit.test_invite_call_v0 import ICE, ORIGIN

TURN = "turn:11.77.0.1:13478?transport=udp"
SETTINGS = PreviewSettings(INTERNET_ORIGIN, TURN, "a" * 64, internet=True, relay_ipv4="11.77.0.1")
PROXY = {"iac.verified_unix_proxy": True}


@pytest.mark.parametrize(
    "override",
    [
        {"internet": False},
        {"internet": 1},
        {"origin": ORIGIN},
        {"origin": INTERNET_ORIGIN + ":443"},
        {"origin": INTERNET_ORIGIN + "/"},
        {"turn_url": None},
        {"turn_url": "turn:call.hodlxxi.com:13478?transport=udp"},
        {"turn_url": internet_turn_url("11.77.0.2")},
        {"turn_url": TURN.replace("13478", "3478")},
        {"turn_url": TURN.replace("udp", "tcp")},
        {"turn_secret": ""},
        {"turn_secret": "x" * 64},
        {"relay_ipv4": None},
        {"relay_ipv4": "127.0.0.1"},
        {"relay_ipv4": "10.0.0.1"},
        {"relay_ipv4": "100.64.0.2"},
        {"relay_ipv4": "192.0.2.1"},
        {"relay_ipv4": "224.0.0.1"},
        {"relay_ipv4": "::1"},
        {"relay_ipv4": "0.0.0.0"},
    ],
)
def test_internet_requires_exact_configuration(override):
    with pytest.raises(ValueError):
        replace(SETTINGS, **override).validate()


def test_profiles_require_explicit_activation_and_no_live_authority(monkeypatch):
    SETTINGS.validate()
    with pytest.raises(ValueError):
        PreviewSettings(ORIGIN, relay_ipv4="11.77.0.1").validate()
    accounts = SyntheticAccounts([], {})
    with pytest.raises(ValueError):
        create_preview_app(settings=SETTINGS, accounts=accounts)
    monkeypatch.setenv("FLASK_ENV", "production")
    with pytest.raises(ValueError):
        create_preview_app(enabled=True, settings=SETTINGS, accounts=accounts)


@pytest.mark.parametrize(
    ("headers", "env"),
    [
        ({}, {}),
        ({"Host": "wrong.test"}, PROXY),
        ({"Host": "call.hodlxxi.com:443"}, PROXY),
        ({"Origin": "null"}, PROXY),
        ({"Origin": ORIGIN}, PROXY),
        ({"Forwarded": "proto=https"}, PROXY),
        ({"X-Forwarded-Proto": "https"}, PROXY),
        ({"X-Forwarded-Host": "call.hodlxxi.com"}, PROXY),
        ({"X-Forwarded-Unrecognized": "value"}, PROXY),
        ({"X-Real-IP": "127.0.0.1"}, PROXY),
        ({"Iac.Verified-Unix-Proxy": "True"}, {}),
        ({}, {**PROXY, "wsgi.multiprocess": True}),
        ({}, {**PROXY, "wsgi.multithread": True}),
        ({}, {**PROXY, "wsgi.url_scheme": "http"}),
    ],
)
def test_internet_denies_untrusted_boundary(headers, env):
    app = create_preview_app(enabled=True, settings=SETTINGS, accounts=SyntheticAccounts([], {}))
    response = app.test_client().get("/iac/bootstrap", base_url=INTERNET_ORIGIN, headers=headers, environ_overrides=env)
    assert response.status_code == 403
    assert not response.headers.getlist("Set-Cookie")
    assert app.extensions["iac_store"].preauth == {}


def test_internet_bootstrap_cookies_and_post_checks():
    app = create_preview_app(enabled=True, settings=SETTINGS, accounts=SyntheticAccounts([], {}))
    client = app.test_client()
    result = client.get("/iac/bootstrap", base_url=INTERNET_ORIGIN, environ_overrides=PROXY)
    assert result.status_code == 200
    assert "Domain=" not in result.headers["Set-Cookie"]
    assert all(x in result.headers["Set-Cookie"] for x in ("__Host-iac_", "Secure", "HttpOnly", "SameSite=Strict"))
    for path, body in (("turn", {"room": "x"}), ("signal/poll", {"room": "x", "ack": 0})):
        response = client.post(
            "/iac/call/" + path,
            base_url=INTERNET_ORIGIN,
            json=body,
            environ_overrides=PROXY,
            headers={"Origin": INTERNET_ORIGIN, "X-IAC-CSRF": result.json["csrf"]},
        )
        assert response.status_code == 403
        assert response.json == {"error": "unavailable"}
    public = PrivateKey().public_key_xonly.format().hex()
    for headers in ({}, {"Origin": ORIGIN}, {"Origin": INTERNET_ORIGIN, "X-IAC-CSRF": "bad"}):
        assert (
            client.post(
                "/iac/auth/challenge",
                base_url=INTERNET_ORIGIN,
                json={"pubkey": public},
                headers=headers,
                environ_overrides=PROXY,
            ).status_code
            == 403
        )


def test_internet_page_pins_only_its_validated_endpoint():
    accounts = SyntheticAccounts([], {})
    beta = create_preview_app(enabled=True, settings=SETTINGS, accounts=accounts)
    page = beta.test_client().get("/invite", base_url=INTERNET_ORIGIN, environ_overrides=PROXY)
    assert page.status_code == 200
    assert f'data-turn-endpoint="{TURN}"' in page.text
    loopback = create_preview_app(enabled=True, settings=PreviewSettings(ORIGIN), accounts=accounts)
    assert "data-turn-endpoint" not in loopback.test_client().get("/", base_url=ORIGIN).text


@pytest.mark.parametrize(
    ("ip", "port", "protocol", "kind"),
    [
        ("11.77.0.2", 20000, "udp", "relay"),
        ("11.77.0.1", 19999, "udp", "relay"),
        ("11.77.0.1", 20016, "udp", "relay"),
        ("11.77.0.1", 20000, "tcp", "relay"),
        ("11.77.0.1", 20000, "udp", "host"),
        ("11.77.0.1", 20000, "udp", "srflx"),
    ],
)
def test_internet_signaling_rejects_candidates_outside_exact_relay(ip, port, protocol, kind):
    with pytest.raises(Unavailable):
        _validate_signal(
            "ice",
            {**ICE, "candidate": f"candidate:1 1 {protocol} 1 {ip} {port} typ {kind}"},
            SETTINGS.relay_ipv4,
            INTERNET_RELAY_PORTS,
        )


def test_internet_accepts_both_allocation_port_bounds():
    for port in INTERNET_RELAY_PORTS:
        _validate_signal(
            "ice",
            {**ICE, "candidate": f"candidate:1 1 udp 1 11.77.0.1 {port} typ relay"},
            SETTINGS.relay_ipv4,
            INTERNET_RELAY_PORTS,
        )


def test_synthetic_fixture_only_grants_full_to_alice():
    alice, bob = (PrivateKey().public_key_xonly.format().hex() for _ in range(2))
    accounts = synthetic_accounts({"alice": alice, "bob": bob})
    app = create_preview_app(enabled=True, settings=SETTINGS, accounts=accounts)
    resolver = app.extensions["iac_store"].entitlement
    assert resolver(alice).identity_class is IdentityClass.FULL
    assert resolver(bob).identity_class is IdentityClass.LIMITED
    with pytest.raises(ValueError):
        synthetic_accounts({"alice": alice, "bob": alice})
    with pytest.raises(ValueError):
        synthetic_accounts({"alice": alice, "bob": bob, "other": alice})


def test_unix_socket_refuses_kernel_peer_uid_mismatch():
    with tempfile.TemporaryDirectory(prefix="iac-peer-") as directory:
        path = Path(directory) / "preview.sock"
        path.parent.chmod(0o750)
        with make_internet_preview_server(
            enabled=True,
            settings=SETTINGS,
            accounts=SyntheticAccounts([], {}),
            socket_path=path,
            proxy_uid=os.geteuid() + 1,
        ) as server:
            worker = threading.Thread(target=server.handle_request, daemon=True)
            worker.start()
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                    peer.settimeout(3)
                    peer.connect(str(path))
                    peer.sendall(b"GET / HTTP/1.1\r\nHost: call.hodlxxi.com\r\nConnection: close\r\n\r\n")
                    response = http.client.HTTPResponse(peer)
                    response.begin()
                    assert response.status == 403
                    response.read()
            finally:
                worker.join(timeout=4)
            assert not worker.is_alive()
