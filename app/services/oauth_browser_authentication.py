"""Dormant verified-browser admission and explicit, generation-scoped logout."""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import datetime, timedelta, timezone
from secrets import token_hex
from urllib.parse import urlsplit

from flask import Response, current_app, g, jsonify, make_response, redirect, render_template_string, request, session

from app.auth_api_core import canonical_xonly_pubkey
from app.security import apply_logout_confirmation_headers
from app.services.canonical_oauth_browser_subject import persist_verified_browser_subject
from app.services.oauth_session_lifecycle import OAuthSessionUnavailable, configured_lifecycle

BROWSER_GENERATION_KEY = "oauth_browser_generation_v1"
LEGACY_LOGOUT_NONCE_KEY = "legacy_browser_logout_nonce_v1"


def lifecycle_enabled() -> bool:
    return configured_lifecycle(current_app) is not None


def browser_reference() -> str:
    """Read only authenticated Flask session state; no request-parameter fallback."""
    value = session.get(BROWSER_GENERATION_KEY)
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise OAuthSessionUnavailable()
    return value


def complete_verified_browser_login(
    verified_pubkey: str, *, challenge: str, created_at: datetime, expires_at: datetime
) -> None:
    """Call immediately after successful signature verification of this challenge.

    This is not a subject-only login helper. Actual verification branches supply
    the server-issued challenge and its original validity, never request times.
    """
    lifecycle = configured_lifecycle(current_app)
    if lifecycle is None:
        return
    canonical = persist_verified_browser_subject(verified_pubkey)
    previous = browser_reference() if BROWSER_GENERATION_KEY in session else None
    reference = lifecycle.complete_verified_login(
        subject=canonical,
        challenge=challenge,
        challenge_created=created_at,
        challenge_expires=expires_at,
        previous_generation=previous,
    )
    # The database transaction has committed before the cookie can refer to it.
    session[BROWSER_GENERATION_KEY] = reference
    g.oauth_verified_browser_subject = canonical
    session.pop("challenge", None)
    session.pop("challenge_timestamp", None)


def complete_verified_legacy_browser_login(verified_pubkey: str) -> None:
    """The Legacy verifier has just matched the signed-cookie challenge."""
    if not lifecycle_enabled():
        return
    timestamp = session.get("challenge_timestamp")
    challenge = session.get("challenge")
    if type(timestamp) not in (int, float) or type(challenge) is not str:
        raise OAuthSessionUnavailable()
    created = datetime.fromtimestamp(timestamp, timezone.utc)
    complete_verified_browser_login(
        verified_pubkey,
        challenge=challenge,
        created_at=created,
        expires_at=created + timedelta(seconds=600),
    )


def require_verified_browser_completion(pubkey: str) -> None:
    """Compatibility membership helpers cannot establish browser authority."""
    lifecycle = configured_lifecycle(current_app)
    if lifecycle is None:
        return
    subject = canonical_xonly_pubkey(pubkey)
    if getattr(g, "oauth_verified_browser_subject", None) != subject:
        raise OAuthSessionUnavailable()
    if lifecycle.browser_subject(browser_reference()) != subject:
        raise OAuthSessionUnavailable()


def _csrf(reference: str, *, domain: bytes = b"HODLXXI_BROWSER_LOGOUT_CSRF_V1") -> str:
    secret = current_app.secret_key
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, bytes) or not secret:
        raise OAuthSessionUnavailable()
    return hmac.new(secret, domain + b"\0" + reference.encode("utf-8"), hashlib.sha256).hexdigest()


def _logout_confirmation(token: str) -> Response:
    response = make_response(
        render_template_string(
            "<!doctype html><title>Log out</title><h1>Log out of UBID?</h1>"
            '<form method="post" action="/logout">'
            '<input type="hidden" name="csrf_token" value="{{ csrf }}">'
            '<button type="submit">Log out</button></form>',
            csrf=token,
        )
    )
    response.headers["Cache-Control"] = "no-store"
    g.oauth_logout_confirmation = response
    apply_logout_confirmation_headers(response)
    return response


def _submitted_logout_csrf(origin: str | None) -> str | None:
    # Only a configured Origin is authoritative. Host, forwarded headers,
    # Referer and SameSite do not confer origin authority.
    if (
        origin is None
        or request.headers.get("Origin") != origin
        or request.query_string
        or request.mimetype != "application/x-www-form-urlencoded"
        or request.content_length is None
        or request.content_length > 1024
    ):
        return None
    if len(request.get_data(cache=True)) > 1024 or set(request.form) != {"csrf_token"}:
        return None
    values = request.form.getlist("csrf_token")
    return values[0] if len(values) == 1 and re.fullmatch(r"[0-9a-f]{64}", values[0]) else None


def _anonymous_logout_confirmation() -> Response:
    response = redirect("/login")
    response.headers["Cache-Control"] = "no-store"
    return response


def _legacy_logout_origin() -> str | None:
    issuer = current_app.config.get("APP_CONFIG", {}).get("JWT_ISSUER")
    if not isinstance(issuer, str) or re.search(r"[\s\\]", issuer):
        return None
    try:
        url = urlsplit(issuer)
        port = url.port
    except ValueError:
        return None
    if (
        not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or not re.fullmatch(r"(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::[0-9]+)?", url.netloc)
    ):
        return None
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}):
        return None
    # Browsers omit default ports from the serialized Origin.
    if (url.scheme, port) in {("https", 443), ("http", 80)}:
        return url.scheme + "://" + url.netloc.rsplit(":", 1)[0]
    return url.scheme + "://" + url.netloc


def legacy_browser_logout() -> Response | tuple[Response, int] | None:
    """Authorize clearing only the currently signed legacy browser session."""
    subject = session.get("logged_in_pubkey")
    if not isinstance(subject, str) or not subject:
        if request.method in {"GET", "HEAD"}:
            return _anonymous_logout_confirmation()
        return jsonify(error="logout_denied"), 403

    nonce = session.get(LEGACY_LOGOUT_NONCE_KEY)
    if not isinstance(nonce, str) or not re.fullmatch("[0-9a-f]{64}", nonce):
        nonce = None

    try:
        if request.method == "HEAD":
            return _logout_confirmation("")
        if request.method == "GET":
            if nonce is None:
                nonce = token_hex(32)
            proof = _csrf(nonce + subject, domain=b"HODLXXI_LEGACY_BROWSER_LOGOUT_CSRF_V1")
            if session.get(LEGACY_LOGOUT_NONCE_KEY) != nonce:
                session[LEGACY_LOGOUT_NONCE_KEY] = nonce
            return _logout_confirmation(proof)
        if request.method != "POST":
            return jsonify(error="method_not_allowed"), 405
        proof = _submitted_logout_csrf(_legacy_logout_origin())
        if (
            nonce is None
            or proof is None
            or not hmac.compare_digest(proof, _csrf(nonce + subject, domain=b"HODLXXI_LEGACY_BROWSER_LOGOUT_CSRF_V1"))
        ):
            return jsonify(error="logout_denied"), 403
        return None
    except OAuthSessionUnavailable:
        return jsonify(error="authentication_unavailable"), 503


def protected_browser_logout() -> Response | tuple[Response, int] | None:
    """Return a non-mutating response, or None only after explicit POST commits."""
    lifecycle = configured_lifecycle(current_app)
    if lifecycle is None:
        return None
    try:
        if BROWSER_GENERATION_KEY not in session:
            if request.method in {"GET", "HEAD"}:
                return _anonymous_logout_confirmation()
            return jsonify(error="logout_denied"), 403
        reference = browser_reference()
        if request.method in {"GET", "HEAD"}:
            return _logout_confirmation(_csrf(reference))
        if request.method != "POST":
            return jsonify(error="method_not_allowed"), 405
        proof = _submitted_logout_csrf(lifecycle.browser_origin)
        if proof is None or not hmac.compare_digest(proof, _csrf(reference)):
            return jsonify(error="logout_denied"), 403
        lifecycle.invalidate_browser(reference)
        return None
    except OAuthSessionUnavailable:
        return jsonify(error="authentication_unavailable"), 503
