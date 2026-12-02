/* CDP-only synthetic signer bridge and instrumentation. Never served by IAC. */
function installIacBrowserHarness(origin, publicKey) {
  if (location.origin !== origin) return;

  const pcs = [];
  const streams = [];
  const acquisitions = [];
  const requests = [];
  const forbidden = [];
  const violations = [];
  let proof;
  let resolveProof;
  let holdMedia = false;
  let release;
  let denyPoll = false;
  let stoppedOnPagehide = false;
  let localProof;
  let dropExitLogout = false;

  if (publicKey !== null) Object.defineProperty(window, "nostr", {value: Object.freeze({
    getPublicKey: async () => publicKey,
    signEvent: event => {
      if (proof) throw new Error("Unexpected concurrent proof");
      proof = event;
      return new Promise(resolve => { resolveProof = resolve; });
    },
  })});

  window.RTCPeerConnection = class extends RTCPeerConnection {
    constructor(config) {
      super(config);
      const entry = {pc: this, received: [], candidates: [], errors: new Set(),
        relayOnly: config.iceTransportPolicy === "relay"};
      pcs.push(entry);
      this.addEventListener("track", event => entry.received.push(event.track));
      this.addEventListener("icecandidate", event => {
        if (event.candidate) entry.candidates.push(event.candidate.type);
      });
      this.addEventListener("icecandidateerror", event => {
        const cause = /dns|resolve|lookup/i.test(event.errorText) ? "resolution" : "other";
        entry.errors.add(event.errorCode + ":" + cause);
      });
    }
  };

  const getUserMedia = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  navigator.mediaDevices.getUserMedia = async constraints => {
    const acquisition = {video: Boolean(constraints.video), result: "pending"};
    acquisitions.push(acquisition);
    try {
      const stream = await getUserMedia(constraints);
      streams.push(stream);
      acquisition.result = "granted";
      if (holdMedia) await new Promise(resolve => { release = resolve; });
      return stream;
    } catch (error) {
      acquisition.result = error.name;
      throw error;
    }
  };

  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (url, options) => {
    const destination = new URL(url, location.href);
    if (destination.origin !== origin || destination.hash || location.hash) violations.push("request boundary");
    const path = destination.pathname;
    const request = {path, method: options?.method || "GET"};
    requests.push(request);
    if (dropExitLogout && path === "/iac/auth/logout" && options?.keepalive) throw new TypeError("Exit not delivered");
    if (publicKey === null && path === "/iac/auth/verify") {
      const payload = JSON.parse(options.body);
      const event = payload.event;
      if (Object.keys(payload).join() !== "event" ||
          Object.keys(event).sort().join() !== "content,created_at,id,kind,pubkey,sig,tags") {
        violations.push("unexpected verification data");
      }
      localProof = event;
    }
    if (publicKey === null && path === "/iac/auth/enroll/challenge" &&
        Object.keys(JSON.parse(options.body)).join() !== "pubkey") violations.push("unexpected enrollment data");
    if (path === "/iac/call/status") request.phase = JSON.parse(options.body).phase;
    if (denyPoll && path === "/iac/call/signal/poll") return new Response(null, {status: 403});
    const response = await nativeFetch(url, options);
    request.status = response.status;
    if (response.headers.get("cache-control") !== "no-store" ||
        response.headers.get("referrer-policy") !== "no-referrer") violations.push("response headers");
    const body = await response.clone().text();
    if (forbidden.some(value => body.includes(value))) violations.push("private response");
    if (path === "/iac/invite/prepare" && (!options?.body || destination.search)) violations.push("invite transport");
    return response;
  };

  // Observe after synchronous application teardown handlers have run.
  document.addEventListener("DOMContentLoaded", () => {
    addEventListener("pagehide", () => queueMicrotask(() => {
      stoppedOnPagehide = streams.every(stream => stream.getTracks().every(track => track.readyState === "ended")) &&
        pcs.every(entry => entry.pc.connectionState === "closed");
    }));
  }, {once: true});

  window.iacBrowserTest = {
    pendingProof: () => proof,
    completeProof: signed => { resolveProof(signed); proof = null; resolveProof = null; },
    protect: values => forbidden.push(...values),
    hold: () => { holdMedia = true; },
    release: () => { holdMedia = false; release(); release = null; },
    denyPoll: () => { denyPoll = true; },
    localProof: () => localProof,
    dropExitLogout: () => { dropExitLogout = true; },
    state: () => ({
      acquisitions,
      pendingMedia: Boolean(release),
      peers: pcs.map(({pc, received, candidates, relayOnly, errors}) => ({
        state: pc.connectionState, gathering: pc.iceGatheringState, candidates, relayOnly, errors: [...errors],
        remote: received.map(track => ({kind: track.kind, state: track.readyState})),
      })),
      tracks: streams.flatMap(stream => stream.getTracks().map(track => ({
        kind: track.kind, state: track.readyState, enabled: track.enabled,
      }))),
      ready: requests.filter(request => request.phase === "ready").length,
      requests: requests.map(({path, status}) => ({path, status})),
      violations,
      stoppedOnPagehide,
      stored: sessionStorage.length + localStorage.length,
    }),
    stats: async (relayAddress = null) => {
      const pc = pcs.at(-1)?.pc;
      if (pc?.connectionState !== "connected") return null;
      const report = await pc.getStats();
      const transport = [...report.values()].find(entry => entry.type === "transport" && entry.selectedCandidatePairId);
      const pair = report.get(transport?.selectedCandidatePairId);
      if (!pair) return null;
      const local = report.get(pair.localCandidateId);
      const remote = report.get(pair.remoteCandidateId);
      const count = (direction, media) => [...report.values()].filter(
        item => item.type === direction + "-rtp" && item.kind === media
      ).reduce((sum, item) => sum + (item[direction === "inbound" ? "packetsReceived" : "packetsSent"] || 0), 0);
      return {
        local: local?.candidateType,
        remote: remote?.candidateType,
        exactRelayEndpoint: relayAddress === null ? null : [local, remote].every(candidate =>
          candidate?.address === relayAddress && candidate.protocol === "udp" &&
          candidate.port >= 20000 && candidate.port <= 20015
        ),
        rtp: {
          audioIn: count("inbound", "audio"), audioOut: count("outbound", "audio"),
          videoIn: count("inbound", "video"), videoOut: count("outbound", "video"),
        },
      };
    },
  };
}
