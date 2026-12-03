"""Factory-owned legacy browser logout uses an explicit, same-origin POST."""

import re
import time
from unittest.mock import patch

import pytest
from werkzeug.datastructures import MultiDict

from app.services.oauth_session_lifecycle import EXTENSION

ORIGIN = "https://identity.example"
SUBJECT = "02" + "a" * 64


@pytest.fixture
def browser(app, client):
    assert EXTENSION not in app.extensions
    app.config["APP_CONFIG"]["JWT_ISSUER"] = ORIGIN
    with client.session_transaction(base_url=ORIGIN) as cookie:
        cookie.update(logged_in_pubkey=SUBJECT, login_method="legacy", access_level="limited")
    return client


def subject(client):
    with client.session_transaction(base_url=ORIGIN) as cookie:
        return cookie.get("logged_in_pubkey")


def confirmation(client):
    response = client.get("/logout", base_url=ORIGIN)
    assert response.status_code == 200
    assert b'<form method="post" action="/logout">' in response.data
    return re.search(rb'name="csrf_token" value="([0-9a-f]{64})"', response.data)[1].decode()


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_confirmation_preserves_authentication_and_headers(browser, method):
    with patch("app.blueprints.auth.audit_logger.log_event") as audit:
        response = browser.open("/logout", method=method, base_url=ORIGIN)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers.getlist("Referrer-Policy") == ["same-origin"]
    assert response.headers["Content-Security-Policy"] == (
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    if method == "HEAD":
        assert not response.data
        assert "Set-Cookie" not in response.headers
    assert subject(browser) == SUBJECT
    audit.assert_not_called()


@pytest.mark.parametrize("origin", [None, "null", "https://other.invalid", ORIGIN + "/", ORIGIN + ", " + ORIGIN])
def test_untrusted_origin_cannot_use_confirmation(browser, origin):
    token = confirmation(browser)
    headers = {"X-Forwarded-Host": "other.invalid", "X-Forwarded-Proto": "https"}
    if origin is not None:
        headers["Origin"] = origin
    # Keep the actual authenticated cookie attached while forging only the forwarded fields.
    response = browser.post("/logout", base_url=ORIGIN, headers=headers, data={"csrf_token": token})
    assert response.status_code == 403
    assert subject(browser) == SUBJECT


@pytest.mark.parametrize("problem", ["missing", "unknown", "bad", "duplicate", "extra", "query", "json"])
def test_invalid_form_preserves_session(browser, problem):
    token = confirmation(browser)
    path = "/logout"
    data = {"csrf_token": token}
    kwargs = {}
    if problem == "missing":
        data = {"other": token}
    elif problem == "unknown":
        data = {"csrf_token": "0" * 64}
    elif problem == "bad":
        data = {"csrf_token": "malformed"}
    elif problem == "duplicate":
        data = MultiDict([("csrf_token", token), ("csrf_token", token)])
    elif problem == "extra":
        data["other"] = "value"
    elif problem == "query":
        path += "?extra=1"
    else:
        kwargs["json"] = data
        data = None
    response = browser.post(path, base_url=ORIGIN, headers={"Origin": ORIGIN}, data=data, **kwargs)
    assert response.status_code == 403
    assert subject(browser) == SUBJECT


def test_post_clears_only_posting_session_and_retry_is_denied(app, browser):
    token = confirmation(browser)
    with app.test_client() as other_browser:
        with other_browser.session_transaction(base_url=ORIGIN) as cookie:
            cookie["logged_in_pubkey"] = SUBJECT
        with patch("app.blueprints.auth.audit_logger.log_event") as audit:
            headers = {"Origin": ORIGIN}
            response = browser.post("/logout", base_url=ORIGIN, headers=headers, data={"csrf_token": token})
            assert response.status_code == 302 and response.location == "/login"
            assert (
                browser.post("/logout", base_url=ORIGIN, headers=headers, data={"csrf_token": token}).status_code == 403
            )
            audit.assert_called_once_with("auth.logout", ip="127.0.0.1")
        assert subject(browser) is None
        assert subject(other_browser) == SUBJECT


def test_old_confirmation_cannot_log_out_reauthenticated_same_subject(browser, mock_rpc):
    token = confirmation(browser)
    mock_rpc.verifymessage.return_value = True
    with browser.session_transaction(base_url=ORIGIN) as cookie:
        cookie["challenge"] = "new-synthetic-proof"
        cookie["challenge_timestamp"] = time.time()
    response = browser.post(
        "/verify_signature",
        base_url=ORIGIN,
        json={"pubkey": SUBJECT, "signature": "synthetic", "challenge": "new-synthetic-proof"},
    )
    assert response.status_code == 200 and response.json["verified"] is True
    assert confirmation(browser) != token
    assert (
        browser.post("/logout", base_url=ORIGIN, headers={"Origin": ORIGIN}, data={"csrf_token": token}).status_code
        == 403
    )
    assert subject(browser) == SUBJECT


def test_anonymous_logout_is_safe(client):
    for method in ("GET", "HEAD"):
        response = client.open("/logout", method=method, base_url=ORIGIN)
        assert response.status_code == 302 and response.location == "/login"
        assert response.headers["Cache-Control"] == "no-store"
        assert "Set-Cookie" not in response.headers
    assert client.post("/logout", base_url=ORIGIN, headers={"Origin": ORIGIN}).status_code == 403
    assert subject(client) is None


def test_bad_trusted_issuer_does_not_fall_back_to_forwarded_origin(browser, app):
    token = confirmation(browser)
    app.config["APP_CONFIG"]["JWT_ISSUER"] = "https://[malformed"
    response = browser.post(
        "/logout",
        base_url=ORIGIN,
        headers={"Origin": ORIGIN, "X-Forwarded-Host": "identity.example", "X-Forwarded-Proto": "https"},
        data={"csrf_token": token},
    )
    assert response.status_code == 403
    assert subject(browser) == SUBJECT
