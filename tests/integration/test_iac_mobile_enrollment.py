import hashlib
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier

import pytest
from coincurve import PrivateKey

from app.iac_preview import INTERNET_ORIGIN, PREAUTH, SESSION, PreviewSettings, create_preview_app, internet_turn_url
from app.services.invite_call_v0 import GRACE, SyntheticAccounts, Unavailable
from tests.integration.test_invite_call_preview import Clock, Peer, signer
from tests.unit.test_invite_call_v0 import ORIGIN, evidence

HOST = "call.hodlxxi.com"
IP = "11.77.0.1"
SETTINGS = PreviewSettings(INTERNET_ORIGIN, internet_turn_url(IP), "a" * 64, internet=True, relay_ipv4=IP)
ROOT = Path(__file__).resolve().parents[2]


def pubkey(key):
    return key.public_key_xonly.format().hex()


class MobileScene:
    def __init__(self, *, enabled=True):
        self.clock = Clock()
        self.alice, self.registered = PrivateKey(), PrivateKey()
        subject = pubkey(self.alice)
        self.accounts = SyntheticAccounts(
            [subject, pubkey(self.registered)], {subject: evidence(subject, self.clock.now)}
        )
        self.app = create_preview_app(
            enabled=True,
            settings=replace(SETTINGS, mobile_enrollment=enabled),
            accounts=self.accounts,
            clock=lambda: self.clock.now,
            elapsed=lambda: self.clock.elapsed,
        )
        self.store = self.app.extensions["iac_store"]

    def peer(self):
        client = self.app.test_client()
        client.environ_base["iac.verified_unix_proxy"] = True
        return Peer(client, self.clock, INTERNET_ORIGIN)

    def invitation(self):
        host = self.peer()
        host.login(self.alice)
        return host, self.issue(host)

    @staticmethod
    def issue(host):
        return host.post("invite/issue").json["link"].rsplit("#", 1)[-1]

    def prepare(self, token):
        peer = self.peer()
        peer.boot()
        peer.post("invite/prepare", {"token": token})
        return peer


def enrollment(peer, subject, *, expected=200):
    return peer.post("auth/enroll/challenge", {"pubkey": subject}, expected=expected).json


def enroll(scene, token):
    guest = scene.prepare(token)
    key = PrivateKey()
    guest.complete(signer(key, enrollment(guest, pubkey(key))))
    return guest


def test_profile_and_vendored_asset_require_explicit_activation():
    with pytest.raises(ValueError):
        PreviewSettings(ORIGIN, mobile_enrollment=True).validate()
    for enabled in (False, True):
        scene = MobileScene(enabled=enabled)
        browser = scene.peer()
        browser.boot()
        expected = 200 if enabled else 404
        enrollment(browser, pubkey(PrivateKey()), expected=403 if enabled else 404)
        page = browser.client.get("/invite", base_url=INTERNET_ORIGIN)
        assert (b'id="mobile-login"' in page.data) is enabled
        for asset in ("local_signer.mjs", "vendor/noble-secp256k1-3.2.0.mjs"):
            result = browser.client.get(f"/iac/assets/{asset}", base_url=INTERNET_ORIGIN)
            assert result.status_code == expected
            if enabled:
                assert "javascript" in result.mimetype
                assert result.headers["Cache-Control"] == "no-store"
        assert (
            browser.client.get("/iac/assets/vendor/noble-secp256k1-LICENSE", base_url=INTERNET_ORIGIN).status_code
            == 404
        )


def test_valid_proof_claims_once_and_cookie_alone_cannot_resume(caplog):
    scene = MobileScene()
    host, token = scene.invitation()
    guest = scene.prepare(token)
    initial_csrf = guest.csrf
    preauth = guest.client.get_cookie(PREAUTH, domain=HOST).value
    secret = PrivateKey()
    challenge = enrollment(guest, pubkey(secret))
    proof = signer(secret, challenge)
    assert host.post("attempt/status").json == {"state": "ISSUED", "host": True}
    result = guest.complete(proof)
    assert result.json == {"authenticated": True, "csrf": guest.csrf, "temporary": True}
    assert guest.csrf != initial_csrf and guest.client.get_cookie(PREAUTH, domain=HOST) is None
    assert pubkey(secret) not in scene.accounts.subjects
    temporary = [session for session in scene.store.sessions.values() if session.temporary]
    assert len(temporary) == 1
    with pytest.raises(Unavailable):
        scene.store._full(temporary[0])
    attempt = guest.post("attempt/status").json
    assert attempt["state"] == "PENDING_CONSENT" and "room" not in attempt
    assert guest.post("invite/claim").json == attempt
    guest.post("invite/issue", expected=403)
    guest.post("call/turn", {"room": "x" * 43}, expected=403)
    host.post("attempt/consent", {"attempt": attempt["attempt"], "accept": True})
    assert "room" not in guest.post("attempt/status").json
    room = guest.post("attempt/consent", {"attempt": attempt["attempt"], "accept": True}).json["room"]
    assert guest.post("call/turn", {"room": room}).json["urls"] == [SETTINGS.turn_url]

    duplicate = scene.peer()
    cookie = guest.client.get_cookie(SESSION, domain=HOST)
    duplicate.client.set_cookie(SESSION, cookie.value, domain=HOST, secure=True)
    boot = duplicate.client.get("/iac/bootstrap", base_url=INTERNET_ORIGIN)
    assert boot.json == {"authenticated": False, "temporary_locked": True}
    assert not boot.headers.getlist("Set-Cookie")
    duplicate.post("attempt/status", expected=403)
    duplicate.post("call/turn", {"room": room}, expected=403)
    duplicate.post("auth/enroll/challenge", {"pubkey": pubkey(PrivateKey())}, expected=403)
    duplicate.client.delete_cookie(SESSION, domain=HOST)
    duplicate.client.set_cookie(PREAUTH, preauth, domain=HOST, secure=True)
    duplicate.csrf = initial_csrf
    duplicate.post("auth/verify", {"event": proof}, expected=403)
    assert len(scene.store.sessions) == 2
    assert all(value not in caplog.text for value in (secret.to_hex(), proof["sig"], guest.csrf, token, cookie.value))


@pytest.mark.parametrize(
    "failure",
    ["key", "origin", "challenge", "preauth", "replaced", "expired-invite", "revoked", "lost-full", "staging"],
)
def test_denials_do_not_create_a_session_or_partial_claim(failure, monkeypatch):
    scene = MobileScene()
    host, token = scene.invitation()
    guest = scene.prepare(token)
    key = PrivateKey()
    challenge = enrollment(guest, pubkey(key))
    proof = signer(key, challenge)
    if failure == "key":
        proof = signer(PrivateKey(), challenge)
    if failure == "origin":
        proof = signer(key, {**challenge, "url": "https://wrong.example/iac/auth/verify"})
        wrong_origin = guest.client.post(
            "/iac/auth/verify",
            base_url=INTERNET_ORIGIN,
            headers={"X-IAC-CSRF": guest.csrf, "Origin": "https://wrong.example"},
            json={"event": signer(key, challenge)},
        )
        assert wrong_origin.status_code == 403
    if failure == "challenge":
        scene.clock.advance(121)
    if failure == "preauth":
        guest = scene.prepare(token)
        enrollment(guest, pubkey(key))
    if failure == "replaced":
        guest.post("invite/prepare", {"token": "x" * 43}, expected=403)
    if failure == "expired-invite":
        scene.clock.advance(900)
    if failure == "revoked":
        host.post("attempt/cancel", {"attempt": None})
    if failure == "lost-full":
        scene.accounts.evidence.clear()
    if failure == "staging":

        def fail(*args):
            raise Unavailable()

        monkeypatch.setattr(scene.store, "_record_claim", fail)
    guest.post("auth/verify", {"event": proof}, expected=403)
    guest.post("auth/verify", {"event": signer(key, challenge)}, expected=403)
    assert guest.client.get_cookie(SESSION, domain=HOST) is None
    assert not any(session.temporary for session in scene.store.sessions.values())
    assert all(record.receiver is None and record.room is None for record in scene.store.invites.values())


def test_preconfigured_subjects_and_issuer_without_full_cannot_enroll():
    scene = MobileScene()
    _, token = scene.invitation()
    guest = scene.prepare(token)
    for key in (scene.alice, scene.registered):
        enrollment(guest, pubkey(key), expected=403)
    scene.accounts.evidence.clear()
    enrollment(guest, pubkey(PrivateKey()), expected=403)
    assert not any(session.temporary for session in scene.store.sessions.values())


@pytest.mark.parametrize("external", [False, True])
def test_competing_claims_publish_exactly_one_receiver(external):
    scene = MobileScene()
    _, token = scene.invitation()
    first, second = scene.prepare(token), scene.prepare(token)
    keys = PrivateKey(), PrivateKey()
    first_proof = signer(keys[0], enrollment(first, pubkey(keys[0])))
    if external:
        second.complete(signer(scene.registered, second.challenge(scene.registered)))
        second_path, second_data = "invite/claim", {}
    else:
        second_path = "auth/verify"
        second_data = {"event": signer(keys[1], enrollment(second, pubkey(keys[1])))}
    gate = Barrier(2, timeout=3)

    def submit(args):
        peer, path, payload = args
        gate.wait()
        return peer.post(path, payload, expected=None, step=False).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(
            pool.map(submit, ((first, "auth/verify", {"event": first_proof}), (second, second_path, second_data)))
        ) == [200, 403]
    invite = next(iter(scene.store.invites.values()))
    assert invite.state == "PENDING_CONSENT" and invite.token_state == "CLAIMED" and invite.room is None
    assert sum(session.temporary for session in scene.store.sessions.values()) <= 1
    assert invite.receiver in scene.store.sessions


@pytest.mark.parametrize("terminal", ["cancel", "decline", "deadline", "hangup", "heartbeat"])
def test_terminal_guest_releases_slot_without_reusing_invitation(terminal):
    scene = MobileScene()
    host, token = scene.invitation()
    guest = enroll(scene, token)
    attempt = guest.post("attempt/status").json["attempt"]
    if terminal == "cancel":
        host.post("attempt/cancel", {"attempt": attempt})
    elif terminal == "decline":
        guest.post("attempt/consent", {"attempt": attempt, "accept": False})
    elif terminal == "deadline":
        scene.clock.advance(300)
    else:
        host.post("attempt/consent", {"attempt": attempt, "accept": True})
        room = guest.post("attempt/consent", {"attempt": attempt, "accept": True}).json["room"]
        if terminal == "hangup":
            guest.post("call/hangup", {"room": room, "failed": False})
        else:
            scene.clock.advance(GRACE)
    guest.post("attempt/status", expected=403)
    replay = scene.peer()
    replay.boot()
    replay.post("invite/prepare", {"token": token}, expected=403)
    assert not any(session.temporary for session in scene.store.sessions.values())
    assert enroll(scene, scene.issue(host)).post("attempt/status").json["state"] == "PENDING_CONSENT"


def test_verified_browser_module_interoperates_with_python(caplog):
    scene = MobileScene()
    _, token = scene.invitation()
    guest = scene.prepare(token)
    vendor = ROOT / "app/static/iac/vendor"
    manifest = json.loads((vendor / "noble-secp256k1-3.2.0.integrity.json").read_bytes())
    for name, checksum in manifest["filesSha256"].items():
        assert hashlib.sha256((vendor / name).read_bytes()).hexdigest() == checksum
    with subprocess.Popen(
        ["node", str(ROOT / "tests/fixtures/iac_local_signer.mjs"), "sign"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as js:
        subject = js.stdout.readline().strip()
        assert len(subject) == 64
        challenge = enrollment(guest, subject)
        output, error = js.communicate(json.dumps(challenge), timeout=6)
        assert js.returncode == 0 and not error
        proof = json.loads(output)
    assert guest.complete(proof).json["temporary"] is True
    assert guest.post("attempt/status").json["state"] == "PENDING_CONSENT"
    assert proof["sig"] not in caplog.text


def test_published_bip340_vectors_and_missing_crypto():
    subprocess.run(
        ["node", str(ROOT / "tests/fixtures/iac_local_signer.mjs"), "vectors"],
        check=True,
        timeout=12,
    )
