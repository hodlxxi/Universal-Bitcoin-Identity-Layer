"""Opt-in, fail-closed browser gate for the disposable IAC-01 Actions VM."""

import hashlib
import http.client
import inspect
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from coincurve import PrivateKey, PublicKeyXOnly
from websockets.sync.client import connect
from werkzeug.serving import make_server

import app.iac_preview as preview
from app.services.invite_call_v0 import SyntheticAccounts
from tests.integration.test_invite_call_preview import signer
from tests.unit.test_invite_call_v0 import ORIGIN, RELAY, evidence

ROOT = Path(__file__).resolve().parents[2]
HOST = urlsplit(ORIGIN).hostname
PORT = urlsplit(ORIGIN).port
HARNESS = ROOT / "tests/fixtures/iac_browser_acceptance.js"
CHROME = "/usr/bin/google-chrome"


class GateFailure(RuntimeError):
    """A fixed, safe-to-print acceptance failure."""


def require(condition, description):
    if not condition:
        raise GateFailure(description)


def wait_for(description, check, *, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.16)
    raise GateFailure(description)


def run_tool(*args):
    result = subprocess.run(args, capture_output=True, check=False, timeout=20)
    require(result.returncode == 0, "Disposable tool failed: " + Path(args[0]).name)
    return result.stdout


def certificates(scratch):
    ca, ca_key, csr = (scratch / name for name in ("ca.pem", "ca.key", "leaf.csr"))
    leaf, leaf_key, extensions = (scratch / name for name in ("leaf.pem", "leaf.key", "leaf.ext"))
    run_tool(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-noenc",
        "-days",
        "1",
        "-subj",
        "/CN=Disposable IAC acceptance CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        ca_key,
        "-out",
        ca,
    )
    run_tool(
        "openssl",
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-noenc",
        "-subj",
        f"/CN={HOST}",
        "-keyout",
        leaf_key,
        "-out",
        csr,
    )
    extensions.write_text(
        f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOST}\n",
        encoding="utf-8",
    )
    run_tool(
        "openssl",
        "x509",
        "-req",
        "-in",
        csr,
        "-CA",
        ca,
        "-CAkey",
        ca_key,
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        extensions,
        "-out",
        leaf,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(leaf, leaf_key)
    return ca, context


@contextmanager
def process(args, **options):
    child = subprocess.Popen(args, stdout=subprocess.DEVNULL, **options)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


@contextmanager
def turn_server(scratch, secret):
    config = scratch / "turn.conf"
    config.write_text(
        "\n".join(
            (
                "listening-ip=127.0.0.1",
                "relay-ip=127.0.0.1",
                "listening-port=13478",
                "min-port=49160",
                "max-port=49175",
                "allow-loopback-peers",
                "no-cli",
                "no-tls",
                "no-dtls",
                "no-tcp",
                "no-tcp-relay",
                "no-multicast-peers",
                "use-auth-secret",
                f"static-auth-secret={secret}",
                "realm=iac-turn.test",
                f"userdb={scratch / 'turn.sqlite'}",
                f"pidfile={scratch / 'turn.pid'}",
                "total-quota=16",
                "user-quota=8",
                "log-file=/dev/null",
                "no-stdout-log",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    with process(["turnserver", "-c", config], stderr=subprocess.DEVNULL) as child:
        wait_for("Loopback TURN did not bind UDP 13478", turn_is_listening, timeout=10)
        require(child.poll() is None, "Loopback TURN exited during startup")
        print("Loopback coturn UDP listener reached; short-lived REST credentials required.", flush=True)
        yield child


def turn_is_listening():
    entries = Path("/proc/net/udp").read_text(encoding="ascii").splitlines()[1:]
    return any(row.split()[1] == "0100007F:34A6" for row in entries)


@contextmanager
def runtime(accounts, tls, settings, clock):
    app = preview.create_preview_app(enabled=True, settings=settings, accounts=accounts, clock=clock)
    require(app.import_name == preview.__name__, "Wrong preview factory runtime")
    with make_server("127.0.0.1", PORT, app, ssl_context=tls, request_handler=preview.QuietPreviewRequests) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
            worker.join(timeout=5)


def client_tls(ca=None):
    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def inspect_tls(ca):
    for context, hostname in (
        (client_tls(), HOST),
        (client_tls(ca), "iac-wrong-host.test"),
    ):
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=4) as connection:
                with context.wrap_socket(connection, server_hostname=hostname):
                    raise GateFailure("TLS accepted an untrusted certificate or wrong hostname")
        except ssl.SSLCertVerificationError:
            pass
    with socket.create_connection(("127.0.0.1", PORT), timeout=4) as connection:
        context = client_tls(ca)
        with context.wrap_socket(connection, server_hostname=HOST) as channel:
            channel.sendall(
                f"GET /iac/assets/client.js HTTP/1.1\r\nHost: {HOST}:{PORT}\r\nConnection: close\r\n\r\n".encode()
            )
            response = http.client.HTTPResponse(channel)
            response.begin()
            body = response.read()
            require(response.status == 200, "Runtime JavaScript was unavailable over verified HTTPS")
            require(
                hashlib.sha256(body).digest() == hashlib.sha256((preview.ASSETS / "client.js").read_bytes()).digest(),
                "Served JavaScript differs from the pinned application source",
            )
            require(
                response.getheader("Content-Security-Policy") == preview.CSP
                and response.getheader("Permissions-Policy") == "camera=(self), microphone=(self)",
                "Preview security headers differ from the isolated policy",
            )
    print("HTTPS hostname and scratch CA verified; untrusted CA and wrong hostname rejected.", flush=True)


class Browser:
    def __init__(self, stack, scratch, ca, label, key):
        self.label = label
        self.key = key
        self.subject = key.public_key_xonly.format().hex()
        home = scratch / label
        home.mkdir(mode=0o700)
        profile = home / "chrome"
        for relative in (".pki/nssdb", ".local/share/pki/nssdb"):
            database = home / relative
            database.mkdir(mode=0o700, parents=True)
            run_tool("certutil", "-N", "--empty-password", "-d", f"sql:{database}")
            run_tool("certutil", "-A", "-d", f"sql:{database}", "-n", "IAC scratch CA", "-t", "C,,", "-i", ca)
        child = stack.enter_context(
            process(
                [
                    CHROME,
                    "--headless=new",
                    f"--user-data-dir={profile}",
                    "--remote-debugging-port=0",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-background-networking",
                    "--no-proxy-server",
                    "--use-fake-device-for-media-stream",
                    # The isolated VM exposes only lo. ICE and the app still accept relay candidates only.
                    "--allow-loopback-in-peer-connection",
                    f"--host-resolver-rules=MAP {HOST} 127.0.0.1",
                    "about:blank",
                ],
                env={
                    **os.environ,
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": str(home / ".config"),
                    "XDG_DATA_HOME": str(home / ".local/share"),
                    "XDG_CACHE_HOME": str(home / ".cache"),
                },
                stderr=subprocess.PIPE,
            )
        )
        sandbox_error = threading.Event()

        def discard_chrome_stderr():
            with child.stderr:
                for line in child.stderr:
                    if any(
                        marker in line.lower()
                        for marker in (b"no usable sandbox", b"new namespace", b"apparmor", b"setuid_sandbox")
                    ):
                        sandbox_error.set()

        stderr_worker = threading.Thread(target=discard_chrome_stderr, daemon=True)
        stderr_worker.start()
        port_file = profile / "DevToolsActivePort"

        def debugger_port():
            if child.poll() is not None:
                stderr_worker.join(timeout=1)
                if sandbox_error.is_set():
                    raise GateFailure("Chrome could not start its supported sandbox on the hosted runner")
                raise GateFailure("Chrome exited before its loopback debugger initialized")
            if port_file.exists():
                lines = port_file.read_text(encoding="ascii").splitlines()
                if lines and lines[0].isdigit():
                    return int(lines[0])
            return None

        port = wait_for("Chrome did not initialize its loopback debugger", debugger_port)
        targets = self.debug_json(port, "/json/list")
        target = next(item for item in targets if item["type"] == "page")
        uri = target["webSocketDebuggerUrl"]
        require(
            urlsplit(uri).hostname == "127.0.0.1" and urlsplit(uri).port == port,
            "Chrome debugger is not loopback-only",
        )
        self.socket = stack.enter_context(connect(uri, max_size=2**20))
        self.request_id = 0
        self.cdp("Page.enable")
        self.cdp("Network.enable")
        self.navigate("chrome://sandbox/")
        labels = ("PID namespaces", "Network namespaces", "Seccomp-BPF sandbox")
        sandbox_cells = """Object.fromEntries([...document.querySelectorAll("tr")]
          .filter(row => row.cells.length === 2)
          .map(row => [...row.cells].map(cell => cell.textContent.trim())))"""
        sandbox = wait_for(
            "Chrome sandbox diagnostics did not render the required status rows",
            lambda: self.sandbox_status(sandbox_cells, labels),
        )
        print(f"{label} Chrome sandbox report: {json.dumps(sandbox)}", flush=True)
        require(all(value == "Yes" for value in sandbox.values()), "Chrome sandbox inactive on the hosted runner")
        version = self.debug_json(port, "/json/version")["Browser"]
        require(re.fullmatch(r"(?:Headless)?Chrome/\d+(?:\.\d+){3}", version), "Unexpected browser distribution")
        print(f"{label}: {version}; PID and network namespaces and Seccomp-BPF all active.", flush=True)
        source = HARNESS.read_text(encoding="utf-8")
        self.cdp(
            "Page.addScriptToEvaluateOnNewDocument",
            source=f"{source}\ninstallIacBrowserHarness(" f"{json.dumps(ORIGIN)}, {json.dumps(self.subject)});",
        )

    def sandbox_status(self, expression, labels):
        rows = self.js(expression)
        if rows and all(name in rows for name in labels):
            return {name: rows[name] if rows[name] in {"Yes", "No"} else "Unknown" for name in labels}
        return None

    @staticmethod
    def debug_json(port, path):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            require(response.status == 200, "Chrome loopback debugger request failed")
            return json.loads(response.read())
        finally:
            connection.close()

    def cdp(self, method, **params):
        self.request_id += 1
        self.socket.send(json.dumps({"id": self.request_id, "method": method, "params": params}))
        while True:
            result = json.loads(self.socket.recv(timeout=12))
            if result.get("id") == self.request_id:
                require("error" not in result, "Chrome command failed: " + method)
                return result["result"]

    def js(self, expression):
        result = self.cdp("Runtime.evaluate", expression=expression, awaitPromise=True, returnByValue=True)
        require("exceptionDetails" not in result, "Browser observation raised an exception")
        return result["result"].get("value")

    def navigate(self, target):
        result = self.cdp("Page.navigate", url=target)
        require(not result.get("errorText"), "Chrome navigation failed with the required TLS policy")
        self.cdp("Runtime.enable")

    def visit(self, target=ORIGIN + "/"):
        self.navigate(target)
        wait_for(
            "Isolated preview HTML did not render",
            lambda: self.js("document.readyState === 'complete' && Boolean(document.querySelector('#status'))"),
        )
        require(
            self.js("isSecureContext && location.origin") == ORIGIN, "Chrome preview origin is not a secure context"
        )

    def permission(self, audio, video):
        for name, setting in (("microphone", audio), ("camera", video)):
            self.cdp("Browser.setPermission", permission={"name": name}, setting=setting, origin=ORIGIN)

    def status(self):
        return self.js("document.querySelector('#status')?.textContent")

    def sees(self, selector):
        return self.js(f"Boolean(document.querySelector({json.dumps(selector)})?.getClientRects().length)")

    def click(self, ident):
        button = f"document.querySelector({json.dumps('#' + ident)})"
        wait_for(
            "UI action unavailable: " + ident,
            lambda: self.js(f"Boolean({button}?.getClientRects().length && !{button}.disabled)"),
        )
        rect = self.js(f"""(() => {{
          const element = {button};
          element.scrollIntoView({{block: "center"}});
          const r = element.getBoundingClientRect();
          return [r.x + r.width / 2, r.y + r.height / 2];
        }})()""")
        x, y = rect
        for event in ("mousePressed", "mouseReleased"):
            self.cdp("Input.dispatchMouseEvent", type=event, x=x, y=y, button="left", clickCount=1)

    def sign(self):
        self.click("login")
        unsigned = wait_for(
            "UI did not request an external test signature", lambda: self.js("iacBrowserTest.pendingProof()")
        )
        require(
            unsigned["pubkey"] == self.subject
            and unsigned["kind"] == 22242
            and unsigned["content"] == ""
            and unsigned["tags"][0] == ["u", ORIGIN + "/iac/auth/verify"]
            and unsigned["tags"][1][0] == "challenge",
            "UI requested an unexpected signing profile",
        )
        event = signer(
            self.key,
            {
                "created_at": unsigned["created_at"],
                "url": unsigned["tags"][0][1],
                "challenge": unsigned["tags"][1][1],
            },
        )
        require(
            PublicKeyXOnly(bytes.fromhex(self.subject)).verify(bytes.fromhex(event["sig"]), bytes.fromhex(event["id"])),
            "External synthetic BIP340 proof did not verify",
        )
        self.js(f"iacBrowserTest.completeProof({json.dumps(event)})")
        wait_for("Real signature did not establish a UI session", lambda: self.sees("#logout"))
        self.check_cookie()
        return event

    def check_cookie(self):
        cookies = self.cdp("Network.getCookies", urls=[ORIGIN])["cookies"]
        require(len(cookies) == 1, "Browser retained an unexpected authentication cookie")
        cookie = cookies[0]
        require(
            cookie["name"] == preview.SESSION
            and cookie["domain"] == HOST
            and cookie["path"] == "/"
            and cookie["secure"]
            and cookie["httpOnly"]
            and cookie.get("sameSite") == "Strict"
            and not self.js("document.cookie"),
            "Authenticated cookie did not have the required host-only attributes",
        )
        self.privacy(cookie["value"])

    def api(self, path, data=None, csrf=None):
        require(re.fullmatch(r"[a-z/]+", path), "Unexpected test API path")
        return self.js("""(async (path, data, csrf) => {
              if (csrf === null) csrf = (await (await fetch("/iac/bootstrap")).json()).csrf;
              const response = await fetch("/iac/"+path, {
                method: "POST", headers: {"Content-Type":"application/json","X-IAC-CSRF":csrf},
                body: JSON.stringify(data)
              });
              return [response.status, await response.json()];
            })(""" + ",".join(map(json.dumps, (path, data or {}, csrf))) + ")")

    def csrf(self):
        return self.js("(async () => (await (await fetch('/iac/bootstrap')).json()).csrf)()")

    def state(self):
        return self.js("iacBrowserTest.state()")

    def privacy(self, *forbidden):
        self.js(f"iacBrowserTest.protect({json.dumps(forbidden)})")

    def clean(self):
        state = self.state()
        require(not state["violations"] and state["stored"] == 0, "Browser privacy boundary failed")
        urls = self.js("performance.getEntriesByType('resource').map(entry => entry.name)")
        require(
            all(
                urlsplit(url).netloc == urlsplit(ORIGIN).netloc
                and urlsplit(url).scheme == "https"
                and not urlsplit(url).query
                and not urlsplit(url).fragment
                for url in urls
            ),
            "Resource requests escaped the secret-free isolated preview origin",
        )


def denied(result):
    require(result == [403, {"error": "unavailable"}], "Expected a uniform authorization denial")


def signout(browser):
    browser.click("logout")
    wait_for(
        "Logout did not return to the signed-out UI",
        lambda: not browser.sees("#logout")
        and (browser.sees("#login") or browser.status() == "Open an invitation to continue."),
    )


def room_from_ui(alice, bob, *, same_document=False):
    alice.click("issue")
    link = wait_for(
        "Invitation was not issued by the Full host", lambda: alice.js("document.querySelector('#link').value")
    )
    require(re.fullmatch(re.escape(ORIGIN) + r"/invite#[A-Za-z0-9_-]{43}", link), "Unexpected invitation format")
    prepared = 0
    if same_document:
        require(bob.js("location.pathname") == "/invite", "Reopening requires a prior invitation document")
        require(not bob.sees("#logout"), "Reopening requires explicit logout")
        bob.js("window.iacReopenMarker = true")
        prepared = prepared_count(bob)
    elif bob.js("location.pathname") == "/invite":
        # Independent media cases use fresh instrumentation.
        bob.visit()
    bob.visit(link)
    wait_for(
        "Invitation was not cleared and prepared",
        lambda: not bob.js("location.hash || location.search") and prepared_count(bob) == prepared + 1,
    )
    token = link.split("#", 1)[1]
    bob.privacy(alice.subject, token)
    bob.sign()
    require(not bob.state()["violations"], "Invite fragment was still present at request time")
    denied(bob.api("invite/issue"))
    bob.click("claim")
    comparison = wait_for(
        "Host did not receive pending consent", lambda: alice.js("document.querySelector('#comparison').textContent")
    )
    require(
        re.fullmatch(r"\d{6}", comparison)
        and comparison == bob.js("document.querySelector('#comparison').textContent"),
        "Participants did not receive the same comparison code",
    )
    status, attempt = bob.api("attempt/status")
    require(status == 200 and not attempt.get("room"), "A room existed before mutual consent")
    alice.click("accept")
    wait_for("Host consent did not register", lambda: alice.status() == "Waiting for the other person.")
    require(not bob.api("attempt/status")[1].get("room"), "One approval authorized a room")
    bob.click("accept")
    for browser in (alice, bob):
        wait_for("Mutual consent did not authorize media UI", lambda: browser.sees("#audio"))
    status, view = bob.api("attempt/status")
    require(status == 200 and view["state"] == "AUTHORIZED", "Mutual consent did not authorize exactly one call")
    if same_document:
        require(bob.js("window.iacReopenMarker === true"), "Invitation reopened in a replacement document")
        print("Signed-out guest reopened, signed, claimed and authorized an invite on the same document.", flush=True)
    return link, view["room"]


def prepared_count(browser):
    return sum(row == {"path": "/iac/invite/prepare", "status": 200} for row in browser.state()["requests"])


def active_guest_reopening(bob, room):
    prepared = prepared_count(bob)
    bob.js("window.iacActiveInviteMarker = true")
    bob.visit(f"{ORIGIN}/invite#{secrets.token_urlsafe(32)}")
    wait_for(
        "An authenticated guest was not prompted to log out and reopen the invitation",
        lambda: bob.status() == "Log out and reopen the invitation to use a fresh identity.",
    )
    require(
        bob.js("window.iacActiveInviteMarker === true && !location.hash")
        and bob.sees("#logout")
        and bob.sees("#hangup")
        and prepared_count(bob) == prepared
        and bob.api("attempt/status")[1].get("room") == room,
        "Opening another invitation replaced an active room or prepared a new invitation",
    )
    print("Signed-in guest declined a new fragment and retained the authorized room.", flush=True)


def closed(browser, *, expected_peer):
    state = browser.state()
    return (
        bool(state["peers"]) == expected_peer
        and all(peer["state"] == "closed" for peer in state["peers"])
        and bool(state["tracks"])
        and all(track["state"] == "ended" for track in state["tracks"])
    )


def media_cancel(alice, bob, action, *, same_document=False):
    room_from_ui(alice, bob, same_document=same_document)
    bob.js("iacBrowserTest.hold()")
    bob.click("video")
    wait_for("Browser did not hold a real pending media result", lambda: bob.state()["pendingMedia"])
    bob.click(action)
    bob.js("iacBrowserTest.release()")
    wait_for("Late media was not stopped without creating a peer", lambda: closed(bob, expected_peer=False))
    require(bob.state()["ready"] == 0, "Cancelled media emitted ready signaling")
    wait_for("Host did not observe remote termination", lambda: alice.status() == "Call ended.")
    if action == "hangup":
        signout(bob)
    print(
        f"Late browser media after {action}: tracks ended, zero peer connections and zero ready requests.", flush=True
    )


def observe_media(alice, bob):
    both = (alice, bob)

    def read_stats():
        reports = [browser.js("iacBrowserTest.stats()") for browser in both]
        return reports if all(reports) and all(min(report["rtp"].values()) > 0 for report in reports) else None

    try:
        first = wait_for("No bidirectional audio/video RTP over the authorized relay", read_stats, timeout=38)
    except GateFailure:
        for browser in both:
            state = browser.state()
            signaling = [request for request in state["requests"] if request["path"].startswith("/iac/call/")]
            print(json.dumps({"browser": browser.label, "peers": state["peers"], "signaling": signaling}), flush=True)
        raise
    second = wait_for("RTP counters did not increase for all streams", lambda: increased(first, read_stats()))
    for browser, report in zip(both, second):
        state = browser.state()
        peers = [peer for peer in state["peers"] if peer["state"] == "connected"]
        require(len(peers) == 1, "Unexpected number of connected peer connections")
        peer = peers[0]
        require(
            report["local"] == report["remote"] == "relay"
            and peer["relayOnly"]
            and peer["candidates"]
            and set(peer["candidates"]) == {"relay"},
            "ICE did not use an exclusively relay candidate path",
        )
        require(
            {track["kind"] for track in peer["remote"] if track["state"] == "live"} == {"audio", "video"}
            and browser.js("document.querySelector('#remote').srcObject?.getTracks().length") == 2,
            "Both remote audio and video tracks were not received and attached",
        )
        print(json.dumps({"browser": browser.label, "liveRemoteTracks": ["audio", "video"], **report}), flush=True)


def increased(before, after):
    return (
        after
        if after
        and all(
            all(current["rtp"][key] > value for key, value in previous["rtp"].items())
            for previous, current in zip(before, after)
        )
        else None
    )


def setup_browser_tests(alice, bob, third):
    alice.visit()
    alice.privacy(bob.subject, third.subject)
    proof = alice.sign()
    third.visit()
    third.privacy(alice.subject, bob.subject)
    anon_csrf = third.csrf()
    denied(third.api("auth/verify", {"event": proof}, anon_csrf))
    denied(alice.api("auth/verify", {"event": proof}))
    require(alice.sees("#issue") and third.sees("#login"), "Sign-in or cross-profile proof denial was not visible")
    alice.permission("granted", "granted")
    bob.permission("granted", "granted")
    print("External synthetic BIP340 proof accepted; replay and cross-preauth proof denied.", flush=True)


def permission_cases(alice, bob):
    room_from_ui(alice, bob)
    bob.permission("denied", "denied")
    bob.click("audio")
    wait_for(
        "Microphone permission denial did not surface",
        lambda: bob.status() == "Microphone access is required to start audio.",
    )
    require(
        bob.state()["acquisitions"] == [{"video": False, "result": "NotAllowedError"}]
        and not bob.state()["peers"]
        and bob.state()["ready"] == 0,
        "Denied microphone unexpectedly started a call",
    )
    bob.permission("granted", "denied")
    bob.click("video")
    wait_for("Denied camera did not fall back to audio-only", lambda: bob.sees("#mute"))
    state = bob.state()
    require(
        state["acquisitions"][1:]
        == [{"video": True, "result": "NotAllowedError"}, {"video": False, "result": "granted"}]
        and [track["kind"] for track in state["tracks"]] == ["audio"],
        "Camera permission fallback did not preserve audio-only media",
    )
    bob.click("hangup")
    wait_for("Permission test tracks did not stop", lambda: closed(bob, expected_peer=True))
    wait_for("Permission test room did not end", lambda: alice.status() == "Call ended.")
    signout(bob)
    bob.permission("granted", "granted")
    print("Native media permissions: microphone denial failed closed; camera denial fell back to audio.", flush=True)


def third_participant(third, alice, bob, link, room):
    third.visit(link)
    token = link.split("#", 1)[1]
    third.privacy(alice.subject, bob.subject, token)
    wait_for("Third browser did not see consumed link denial", lambda: third.status() == "Invitation unavailable.")
    denied(third.api("invite/prepare", {"token": token}))
    require(not third.sees("#claim") and not third.sees("#login"), "Consumed invite still has a claim path")
    third.clean()
    third.visit()
    third.privacy(alice.subject, bob.subject, token)
    third.sign()
    for path, payload in (
        ("invite/claim", {}),
        ("call/turn", {"room": room}),
        ("call/signal/poll", {"room": room, "ack": 0}),
        ("call/status", {"room": room, "phase": "ready"}),
    ):
        denied(third.api(path, payload))
    third.clean()
    print("Independent third browser denied replay, claim, TURN, signaling and room heartbeat.", flush=True)


def controls(alice):
    for button, kind in (("mute", "audio"), ("camera", "video")):
        for expected in (False, True):
            alice.click(button)
            require(
                any(track["kind"] == kind and track["enabled"] is expected for track in alice.state()["tracks"]),
                "Browser track did not follow its media control",
            )


def peer_denials(alice, bob):
    _, room = room_from_ui(alice, bob)
    alice.click("audio")
    bob.click("audio")
    wait_for("Reload case did not start real negotiation", lambda: alice.api("attempt/status")[1].get("negotiating"))
    alice.cdp("Page.reload")
    wait_for(
        "Reload did not fail closed during negotiation",
        lambda: alice.status() == "This call cannot be recovered after reload. Start with a new invitation.",
    )
    wait_for("Reload did not stop the remote call", lambda: closed(bob, expected_peer=True))
    denied(bob.api("call/turn", {"room": room}))
    signout(bob)
    print("Reload during real negotiation ended the grant and stopped the remote tracks.", flush=True)

    room_from_ui(alice, bob)
    bob.js("iacBrowserTest.denyPoll()")
    alice.click("audio")
    bob.click("audio")
    wait_for("Signaling denial did not stop local media", lambda: closed(bob, expected_peer=True))
    wait_for("Signaling denial did not stop remote media", lambda: closed(alice, expected_peer=True))
    signout(bob)
    print("Terminal mailbox denial closed both real browser peer connections.", flush=True)


def stale_session(alice, bob, clock):
    _, room = room_from_ui(alice, bob)
    bob.click("audio")
    wait_for("Stale-session case did not start local media", lambda: bob.sees("#mute"))
    old_csrf = bob.csrf()
    clock[0] += 1801
    wait_for("An expired browser session did not stop local media", lambda: closed(bob, expected_peer=True))
    denied(bob.api("call/turn", {"room": room}, old_csrf))
    print("Expired session stopped local tracks and could not use its old room or CSRF value.", flush=True)


def unavailable_turn(alice, bob):
    alice.visit()
    alice.sign()
    room_from_ui(alice, bob)
    bob.click("video")
    wait_for(
        "Unavailable TURN did not fail closed in the UI", lambda: bob.status() == "The authorized relay is unavailable."
    )
    state = bob.state()
    require(
        not state["acquisitions"]
        and not state["peers"]
        and state["ready"] == 0
        and {"path": "/iac/call/turn", "status": 403} in state["requests"],
        "Unavailable TURN attempted media or signaling fallback",
    )
    print("Missing TURN configuration denied credentials before media or peer creation.", flush=True)


def validate_checkout(scratch, sha):
    require(os.geteuid() != 0, "Browser gate must run under an unprivileged user")
    require({name for _, name in socket.if_nameindex()} == {"lo"}, "Network namespace is not loopback-only")
    for family in ("-4", "-6"):
        routes = json.loads(run_tool("ip", "-j", family, "route", "show", "table", "all"))
        require(all(route.get("dev") == "lo" for route in routes), "Network namespace has a non-loopback route")
    require(re.fullmatch(r"[0-9a-f]{40}", sha), "Invalid requested commit")
    require(
        run_tool("git", "-C", ROOT, "rev-parse", "HEAD").decode().strip() == sha, "Runtime SHA differs from PR head"
    )
    require(not run_tool("git", "-C", ROOT, "status", "--porcelain"), "Candidate worktree contains extra changes")
    source = Path(inspect.getfile(preview)).resolve()
    require(source == ROOT / "app/iac_preview.py", "Preview factory loaded from outside the pinned worktree")
    for filename in (
        "app/iac_preview.py",
        "app/services/invite_call_v0.py",
        "app/templates/iac_preview.html",
        "app/static/iac/client.js",
        "app/static/iac/styles.css",
    ):
        require(
            run_tool("git", "-C", ROOT, "show", f"{sha}:{filename}") == (ROOT / filename).read_bytes(),
            "Loaded preview fixture does not match verified commit",
        )
    require(
        scratch.is_dir() and not any(scratch.iterdir()) and scratch.stat().st_mode & 0o077 == 0,
        "Scratch home is not empty and private",
    )
    print(
        f"Application runtime SHA {sha}; verified source bytes; loopback-only namespace; unprivileged UID.", flush=True
    )


def main(scratch, sha):
    os.umask(0o077)
    validate_checkout(scratch, sha)
    ca, tls = certificates(scratch)
    keys = tuple(PrivateKey() for _ in range(3))
    subjects = [key.public_key_xonly.format().hex() for key in keys]

    def accounts():
        return SyntheticAccounts(subjects, {subjects[0]: evidence(subjects[0], time.time() - 1)})

    with ExitStack() as stack:
        alice, bob, third = (
            Browser(stack, scratch, ca, label, key) for label, key in zip(("Alice", "Bob", "Third"), keys)
        )
        with runtime(accounts(), tls, preview.PreviewSettings(ORIGIN), time.time):
            inspect_tls(ca)
            unavailable_turn(alice, bob)
        clock = [0]
        secret = secrets.token_hex(32)
        with (
            turn_server(scratch, secret),
            runtime(accounts(), tls, preview.PreviewSettings(ORIGIN, RELAY, secret), lambda: time.time() + clock[0]),
        ):
            setup_browser_tests(alice, bob, third)
            media_cancel(alice, bob, "hangup")
            media_cancel(alice, bob, "logout", same_document=True)
            permission_cases(alice, bob)
            link, room = room_from_ui(alice, bob)
            third_participant(third, alice, bob, link, room)
            alice.click("video")
            bob.click("video")
            observe_media(alice, bob)
            active_guest_reopening(bob, room)
            controls(alice)
            alice.clean()
            bob.clean()
            alice.click("hangup")
            for browser in (alice, bob):
                wait_for(
                    "Hangup left browser tracks or peer connection active", lambda: closed(browser, expected_peer=True)
                )
            denied(bob.api("call/turn", {"room": room}))
            signout(bob)
            print("Hangup closed both peer connections, ended local tracks and revoked TURN access.", flush=True)
            peer_denials(alice, bob)
            stale_session(alice, bob, clock)
    print("IAC-01 automated synthetic browser acceptance completed. Human conversation: NOT RUN.", flush=True)


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]), sys.argv[2])
    except GateFailure as error:
        sys.exit(f"IAC-01 browser gate failed: {error}")
    except Exception as error:
        # Browser/CDP errors can contain request data. Report only the exception class.
        sys.exit(f"IAC-01 browser gate aborted: {type(error).__name__}")
