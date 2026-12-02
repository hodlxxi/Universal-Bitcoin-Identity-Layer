(() => {
  "use strict";

  let csrf;
  let signedIn = false;
  let view = {};
  let call;
  let generation = 0;
  let ready = false;
  let signing = false;
  let verifying = false;
  let localAttempt;
  let temporaryGuest = false;
  let temporaryClosed = false;
  let invitation = "";
  let inviteVersion = 0;
  let preparing = false;
  let inviteUncertain = false;
  let acquisition;
  let blockedRoom;
  let locked = false;
  let pendingTeardown;
  let notice = "";
  const openInvite = location.pathname === "/invite" ? "Open an invitation to continue." : "";
  const logoutRequired = "Log out and reopen the invitation to use a fresh identity.";
  const inviteUnavailable = "Invitation unavailable.";
  const reloadRequired = "Invitation unavailable. Reload the preview and reopen the invitation.";
  let inviteNotice = openInvite;
  const $ = id => document.getElementById(id);
  const live = new Set(["AUTHORIZED", "CONNECTING", "CONNECTED"]);
  const temporaryEnded = "Temporary identity unavailable in this page. Ask for a new invitation.";

  class Denied extends Error {
    constructor(status) {
      super();
      this.status = status;
    }
  }

  async function rpc(path, data) {
    captureInvitation();
    const request = {cache: "no-store", credentials: "same-origin", redirect: "error"};
    if (data !== undefined) Object.assign(request, {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-IAC-CSRF": csrf},
      body: JSON.stringify(data),
      signal: AbortSignal.timeout(8000),
    });
    const response = await fetch("/iac/" + path, request);
    if (!response.ok) throw new Denied(response.status);
    return response.json();
  }

  function refuseInvitation() {
    invitation = "";
    inviteNotice = logoutRequired;
  }

  function blockUncertainInvitation() {
    // The server may have committed a request whose result never reached us.
    inviteUncertain = true;
    invitation = "";
    inviteNotice = reloadRequired;
  }

  function captureInvitation() {
    const hash = location.hash;
    if (!hash) return;
    history.replaceState(null, "", location.pathname);
    if (location.pathname !== "/invite") return;

    inviteVersion++;
    invitation = "";
    if (signedIn) refuseInvitation();
    else if (inviteUncertain) inviteNotice = reloadRequired;
    else if (/^#[A-Za-z0-9_-]{43}$/.test(hash)) {
      invitation = hash.slice(1);
      inviteNotice = "Preparing invitation…";
    } else inviteNotice = inviteUnavailable;

    render();
    void prepareInvitation();
  }

  async function prepareInvitation() {
    if (!invitation || !csrf || preparing || verifying || signedIn) return;
    const token = invitation;
    const version = inviteVersion;
    invitation = "";
    preparing = true;
    try {
      const result = await rpc("invite/prepare", {token});
      captureInvitation();
      if (result.prepared !== true) throw new Error("Unknown preparation result");
      if (version === inviteVersion) inviteNotice = "";
    } catch (error) {
      if (!(error instanceof Denied) || error.status >= 500) blockUncertainInvitation();
      else if (version === inviteVersion) inviteNotice = inviteUnavailable;
    } finally {
      // A later prepare must finish after the current one settles on the server.
      preparing = false;
      render();
      void prepareInvitation();
    }
  }

  captureInvitation();
  addEventListener("hashchange", captureInvitation);

  function render() {
    if (!ready) return;
    const state = temporaryClosed ? undefined : view.state;
    $("login").hidden = signedIn || Boolean(inviteNotice);
    $("login").disabled = signing || !csrf;
    if ($("mobile-login") && $("mobile-warning")) {
      $("mobile-login").hidden = $("mobile-warning").hidden = !canEnroll();
      $("mobile-login").disabled = signing;
    }
    $("issue").hidden = !signedIn || Boolean(inviteNotice) || (state !== "IDLE" && (
      !view.host || !["ENDED", "DECLINED", "CANCELLED", "EXPIRED", "FAILED"].includes(state)
    ));
    $("claim").hidden = !signedIn || Boolean(inviteNotice) || state !== "READY_TO_CLAIM";
    $("logout").hidden = !signedIn;
    $("invite-link").hidden = state !== "ISSUED" || !$("link").value;
    if (state !== "ISSUED") $("link").value = "";
    $("consent").hidden = state !== "PENDING_CONSENT";
    $("comparison").textContent = state === "PENDING_CONSENT" ? view.comparison : "";
    $("accept").textContent = view.host ? "Code matches — confirm" : "Accept";
    $("accept").disabled = Boolean(view.approved);
    $("cancel").hidden = !["ISSUED", "PENDING_CONSENT"].includes(state);
    $("media").hidden = !live.has(state);
    $("audio").hidden = $("video").hidden = Boolean(call);
    $("audio").disabled = $("video").disabled = Boolean(acquisition) || view.room === blockedRoom;
    $("mute").hidden = !call?.media.getAudioTracks().length;
    $("camera").hidden = !call?.media.getVideoTracks().length;
    $("status").textContent = inviteNotice || notice || ({
      IDLE: "Create a one-time invite.",
      READY_TO_CLAIM: "Claim the one-time invitation.",
      ISSUED: "Waiting for the recipient.",
      PENDING_CONSENT: view.approved ? "Waiting for the other person." : "Both people must confirm.",
      AUTHORIZED: "Both accepted. Choose whether to enable your microphone and camera.",
      CONNECTING: "Connecting through the relay.",
      CONNECTED: "Checking the selected relay path.",
      DECLINED: "Invitation declined.",
      CANCELLED: "Invitation cancelled.",
      ENDED: "Call ended.",
      EXPIRED: "Invitation expired.",
      FAILED: "Call unavailable. Start with a new invitation.",
    })[state] || "Sign in with a dedicated synthetic test signer.";
  }

  function stopMedia() {
    const prior = call;
    blockedRoom = acquisition?.room || prior?.room || view.room || blockedRoom;
    acquisition = undefined;
    call = undefined;
    if (prior) {
      prior.media.getTracks().forEach(track => track.stop());
      prior.pc.close();
    }
    $("local").srcObject = null;
    $("remote").srcObject = null;
    $("mute").textContent = "Mute microphone";
    $("camera").textContent = "Turn camera off";
  }

  async function failCall(message) {
    const room = view.room;
    stopMedia();
    notice = message;
    view = {state: "FAILED"};
    render();
    if (room) {
      try { await rpc("call/hangup", {room, failed: true}); } catch { /* the grant may already have ended */ }
    }
  }

  async function start() {
    const result = await rpc("bootstrap");
    if (result.temporary_locked || temporaryClosed) {
      closeTemporary();
      return;
    }
    signedIn = result.authenticated;
    csrf = result.csrf;
    captureInvitation();
    if (signedIn) {
      if (inviteVersion) refuseInvitation();
      else inviteNotice = "";
    } else await prepareInvitation();
    if (signedIn) {
      view = await rpc("attempt/status", {});
      if (live.has(view.state) && view.negotiating) {
        await failCall("This call cannot be recovered after reload. Start with a new invitation.");
      }
      schedule();
    }
    render();
  }

  function canEnroll() {
    return document.body?.dataset.mobileEnrollment === "true" && location.pathname === "/invite" &&
      inviteVersion > 0 && !temporaryClosed && !signedIn && !inviteNotice && Boolean(csrf);
  }

  function closeTemporary() {
    stopMedia();
    localAttempt?.signer?.dispose();
    temporaryClosed = true;
    temporaryGuest = false;
    inviteUncertain = true;
    invitation = "";
    signedIn = false;
    csrf = undefined;
    view = {};
    generation++;
    inviteNotice = temporaryEnded;
    render();
  }

  function revokeTemporary(token) {
    void fetch("/iac/auth/logout", {
      method: "POST", cache: "no-store", credentials: "same-origin", redirect: "error", keepalive: true,
      headers: {"Content-Type": "application/json", "X-IAC-CSRF": token}, body: "{}",
    }).catch(() => {});
  }

  async function login(temporary = false) {
    captureInvitation();
    if (signing || signedIn || inviteNotice || !csrf || (temporary && !canEnroll())) return;
    const attempt = temporary ? {} : null;
    if (attempt) localAttempt = attempt;
    const version = inviteVersion;
    const current = () => {
      // Promise continuations can run before a queued hashchange event.
      captureInvitation();
      return version === inviteVersion && !inviteNotice && (!temporary || !temporaryClosed);
    };
    signing = true;
    render();
    try {
      const signer = temporary ? null : window.nostr;
      if (!temporary && !signer) {
        notice = "An external NIP-07 test signer is required for this preview.";
        return;
      }
      let pubkey;
      if (temporary) {
        const {createLocalSigner} = await import("./local_signer.mjs");
        if (!current()) return;
        attempt.signer = createLocalSigner();
        pubkey = attempt.signer.pubkey;
      } else pubkey = await signer.getPublicKey();
      if (!current()) return;
      const issued = await rpc(temporary ? "auth/enroll/challenge" : "auth/challenge", {pubkey});
      if (!current()) return;
      if (issued.url !== location.origin + "/iac/auth/verify" ||
          !/^HODLXXI:IAC:LOGIN:V0:[0-9a-f]{64}$/.test(issued.challenge)) throw new Denied();
      const tags = [["u", issued.url], ["challenge", issued.challenge]];
      const unsigned = {pubkey, created_at: issued.created_at, kind: 22242, tags, content: ""};
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(
        JSON.stringify([0, pubkey, unsigned.created_at, 22242, tags, ""])
      ));
      if (!current()) return;
      const id = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
      const proof = temporary
        ? {id, ...unsigned, sig: await attempt.signer.signId(new Uint8Array(digest))}
        : await signer.signEvent(unsigned);
      if (!current()) return;
      if (proof?.id !== id || proof.pubkey !== pubkey || proof.created_at !== issued.created_at ||
          proof.kind !== 22242 || proof.content !== "" || JSON.stringify(proof.tags) !== JSON.stringify(tags) ||
          !/^[0-9a-f]{128}$/.test(proof.sig)) throw new Denied();
      verifying = true;
      const result = await rpc("auth/verify", {event: {
        id, pubkey, created_at: issued.created_at, kind: 22242, tags, content: "", sig: proof.sig,
      }});
      verifying = false;
      if (temporary && !current()) {
        if (result.temporary && result.csrf) revokeTemporary(result.csrf);
        closeTemporary();
        return;
      }
      if (temporary && (result.temporary !== true || result.authenticated !== true)) throw new Denied();
      temporaryGuest = temporary;
      signedIn = result.authenticated;
      csrf = result.csrf;
      captureInvitation();
      // A submitted proof can only finish under its original binding.
      if (signedIn && version !== inviteVersion) refuseInvitation();
      notice = "";
      const status = await rpc("attempt/status", {});
      if (temporary && temporaryClosed) return;
      view = status;
      schedule();
    } catch (error) {
      if (verifying && (!(error instanceof Denied) || error.status >= 500)) blockUncertainInvitation();
      else if (current()) notice = temporary ? "Unable to create a temporary identity." : "Unable to verify the test signer.";
    } finally {
      attempt?.signer?.dispose();
      if (localAttempt === attempt) localAttempt = undefined;
      verifying = false;
      signing = false;
      render();
      void prepareInvitation();
    }
  }

  function messageId() {
    return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
      .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  }

  function peerConfig(relay) {
    if (!Array.isArray(relay?.urls) || relay.urls.length !== 1) throw new Denied();
    const url = relay.urls[0];
    const allowed = location.origin === "https://call.hodlxxi.com"
      ? typeof url === "string" && url === document.body.dataset.turnEndpoint
      : /^turn:127(?:\.[0-9]{1,3}){3}:[0-9]+\?transport=udp$/.test(url);
    if (!allowed) throw new Denied();
    return {
      iceTransportPolicy: "relay",
      iceServers: [{urls: relay.urls, username: relay.username, credential: relay.credential}],
    };
  }

  async function send(connection, kind, payload) {
    const request = {room: connection.room, message: messageId(), kind, payload};
    try { await rpc("call/signal/send", request); }
    catch (error) {
      if (error instanceof Denied || call !== connection) throw error;
      await rpc("call/signal/send", request);
    }
  }

  async function sendDescription(connection, kind) {
    const pc = connection.pc;
    const description = kind === "offer" ? await pc.createOffer() : await pc.createAnswer();
    await pc.setLocalDescription(description);
    await send(connection, kind, {sdp: description.sdp});
    connection.localSent = true;
    for (const candidate of connection.earlyLocal.splice(0)) queueCandidate(connection, candidate);
  }

  function queueCandidate(connection, candidate) {
    if (connection.pending >= 32) {
      void failCall("Local signaling limit reached. Start with a new invitation.");
      return;
    }
    connection.pending++;
    connection.outbound = connection.outbound.then(async () => {
      if (call === connection) await send(connection, "ice", candidate);
    }).catch(() => {
      if (call === connection) void failCall("Unable to send relay signaling.");
    }).finally(() => { connection.pending--; });
  }

  async function startMedia(video) {
    const room = view.room;
    if (call || acquisition || !signedIn || !room || room === blockedRoom || !live.has(view.state)) return;
    const attempt = {room, session: generation, csrf};
    acquisition = attempt;
    const ownsAcquisition = () => acquisition === attempt && signedIn && generation === attempt.session &&
      csrf === attempt.csrf && view.room === room && room !== blockedRoom && live.has(view.state);
    render();
    let media;
    try {
      const relay = await rpc("call/turn", {room});
      if (!ownsAcquisition()) return;
      const config = peerConfig(relay);
      let audioOnlyFallback = false;
      try { media = await navigator.mediaDevices.getUserMedia({audio: true, video}); }
      catch (error) {
        if (!ownsAcquisition()) return;
        if (!video) throw error;
        media = await navigator.mediaDevices.getUserMedia({audio: true, video: false});
        audioOnlyFallback = true;
      }
      if (!ownsAcquisition()) {
        media.getTracks().forEach(track => track.stop());
        return;
      }
      if (!media.getAudioTracks().length) throw new Denied();
      if (audioOnlyFallback) notice = "Camera unavailable. Continuing with audio.";
      const pc = new RTCPeerConnection(config);
      const connection = {
        pc, media, room, ack: 0, localSent: false, earlyLocal: [], earlyRemote: [],
        pending: 0, outbound: Promise.resolve(), connected: false, expires: relay.expires_at, disconnectedAt: null,
      };
      call = connection;
      $("local").srcObject = media;
      media.getTracks().forEach(track => pc.addTrack(track, media));
      pc.ontrack = event => {
        if (call === connection) $("remote").srcObject = event.streams[0] || new MediaStream([event.track]);
      };
      pc.onicecandidate = event => {
        if (call !== connection || !event.candidate || event.candidate.type !== "relay") return;
        const candidate = {
          candidate: event.candidate.candidate.replace(/ raddr \S+ rport \d+/g, ""),
          sdpMid: event.candidate.sdpMid,
          sdpMLineIndex: event.candidate.sdpMLineIndex,
        };
        if (connection.localSent) queueCandidate(connection, candidate);
        else if (connection.earlyLocal.length < 32) connection.earlyLocal.push(candidate);
        else void failCall("Local relay candidate limit reached.");
      };
      await rpc("call/status", {room, phase: "ready"});
      if (!ownsAcquisition()) return;
    } catch (error) {
      if (!ownsAcquisition()) return;
      if (call && call.media === media) {
        await failCall("Unable to start audio or relay signaling.");
      } else {
        media?.getTracks().forEach(track => track.stop());
        notice = error instanceof Denied ? "The authorized relay is unavailable." : "Microphone access is required to start audio.";
      }
    } finally {
      if (acquisition === attempt) {
        acquisition = undefined;
        render();
      }
    }
  }

  async function receive(connection, message) {
    const {pc} = connection;
    if (message.kind === "ice") {
      if (pc.remoteDescription) await pc.addIceCandidate(message.payload);
      else if (connection.earlyRemote.length < 128) connection.earlyRemote.push(message.payload);
      else throw new Denied();
    } else {
      await pc.setRemoteDescription({type: message.kind, sdp: message.payload.sdp});
      for (const candidate of connection.earlyRemote.splice(0)) await pc.addIceCandidate(candidate);
      if (message.kind === "offer") await sendDescription(connection, "answer");
    }
    connection.ack = message.seq;
  }

  async function checkRelay(connection) {
    const report = await connection.pc.getStats();
    const transport = [...report.values()].find(item => item.type === "transport" && item.selectedCandidatePairId);
    if (!transport) return false;
    const pair = report.get(transport.selectedCandidatePairId);
    if (!pair) return false;
    if (report.get(pair.localCandidateId)?.candidateType !== "relay" ||
        report.get(pair.remoteCandidateId)?.candidateType !== "relay") throw new Denied();
    return true;
  }

  async function tick() {
    const session = generation;
    const statusView = await rpc("attempt/status", {});
    if (!signedIn || generation !== session) return;
    view = statusView;
    const mediaRoom = acquisition?.room || call?.room;
    if (mediaRoom && (mediaRoom !== view.room || !live.has(view.state))) {
      stopMedia();
      notice = "";
    }
    if (!live.has(view.state) || view.room === blockedRoom) {
      render();
      return;
    }
    const status = await rpc("call/status", {room: view.room, phase: "heartbeat"});
    const connection = call;
    if (connection) {
      if (view.host && status.ready && !connection.localSent) await sendDescription(connection, "offer");
      const batch = await rpc("call/signal/poll", {room: view.room, ack: connection.ack});
      for (const message of batch.messages) {
        if (message.seq !== connection.ack + 1) throw new Denied();
        await receive(connection, message);
      }
      if (Date.now() / 1000 >= connection.expires) {
        const relay = await rpc("call/turn", {room: view.room});
        connection.pc.setConfiguration(peerConfig(relay));
        connection.expires = relay.expires_at;
      }
      const rtc = connection.pc.connectionState;
      if (rtc === "failed") throw new Denied();
      if (rtc === "disconnected") {
        connection.disconnectedAt ??= performance.now();
        if (performance.now() - connection.disconnectedAt >= 60000) throw new Denied();
      } else connection.disconnectedAt = null;
      if (rtc === "connected" && await checkRelay(connection) && !connection.connected) {
        await rpc("call/status", {room: view.room, phase: "connected"});
        connection.connected = true;
        notice = "Media connected through the relay.";
      }
    }
    render();
  }

  function schedule() {
    const mine = ++generation;
    let lastSuccess = performance.now();
    const loop = async () => {
      if (!signedIn || generation !== mine) return;
      if (!locked) {
        locked = true;
        try {
          await tick();
          lastSuccess = performance.now();
        } catch (error) {
          if (temporaryGuest && error instanceof Denied && error.status === 403) {
            closeTemporary();
          } else if ((call || acquisition) && (error instanceof Denied || performance.now() - lastSuccess >= 60000)) {
            await failCall("The relay or signaling grant ended. Start with a new invitation.");
          }
        } finally { unlock(); }
      }
      if (signedIn && generation === mine) setTimeout(loop, 1400);
    };
    setTimeout(loop, 1400);
  }

  function unlock() {
    locked = false;
    const next = pendingTeardown;
    pendingTeardown = undefined;
    if (next) void next();
  }

  function action(fn, {endsMedia = false} = {}) {
    return () => {
      const room = view.room;
      const session = generation;
      const run = async () => {
        if (endsMedia && session !== generation) return;
        locked = true;
        notice = "";
        try { await fn(room); }
        catch { notice = "This action is unavailable."; }
        finally { render(); unlock(); }
      };
      if (endsMedia) {
        stopMedia();
        render();
        if (locked) {
          pendingTeardown = run;
          return;
        }
      }
      if (locked) return;
      return run();
    };
  }

  document.addEventListener("DOMContentLoaded", () => {
    ready = true;
    $("login").onclick = () => login();
    if ($("mobile-login")) $("mobile-login").onclick = () => login(true);
    $("issue").onclick = action(async () => {
      const result = await rpc("invite/issue", {});
      view = {state: "ISSUED"};
      $("link").value = result.link;
    });
    $("copy").onclick = action(async () => { await navigator.clipboard.writeText($("link").value); });
    $("claim").onclick = action(async () => {
      captureInvitation();
      if (!inviteNotice) view = await rpc("invite/claim", {});
    });
    $("accept").onclick = action(async () => {
      view = await rpc("attempt/consent", {attempt: view.attempt, accept: true});
    });
    $("decline").onclick = action(async () => {
      view = await rpc("attempt/consent", {attempt: view.attempt, accept: false});
    });
    $("cancel").onclick = action(async () => {
      view = await rpc("attempt/cancel", {attempt: view.attempt ?? null});
    });
    $("audio").onclick = () => { void startMedia(false); };
    $("video").onclick = () => { void startMedia(true); };
    $("hangup").onclick = action(async room => {
      view = await rpc("call/hangup", {room, failed: false});
    }, {endsMedia: true});
    $("logout").onclick = action(async () => {
      await rpc("auth/logout", {});
      if (temporaryGuest) {
        closeTemporary();
        return;
      }
      signedIn = false;
      view = {};
      csrf = undefined;
      inviteNotice = openInvite;
      generation++;
      await start();
    }, {endsMedia: true});
    $("mute").onclick = () => {
      const track = call?.media.getAudioTracks()[0];
      if (track) track.enabled = !track.enabled;
      $("mute").textContent = track?.enabled ? "Mute microphone" : "Unmute microphone";
    };
    $("camera").onclick = () => {
      const track = call?.media.getVideoTracks()[0];
      if (track) track.enabled = !track.enabled;
      $("camera").textContent = track?.enabled ? "Turn camera off" : "Turn camera on";
    };
    addEventListener("pagehide", () => {
      if (temporaryGuest || localAttempt) {
        const token = temporaryGuest ? csrf : undefined;
        closeTemporary();
        if (token) revokeTemporary(token);
      } else stopMedia();
    });
    start().catch(() => { notice = "Preview unavailable."; render(); });
  }, {once: true});
})();
