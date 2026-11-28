const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const source = fs.readFileSync(require.resolve("../../app/static/iac/client.js"), "utf8");
const test = process.argv[2];
const origin = "https://iac-preview.test:18443";
const active = {state: "AUTHORIZED", room: "old-room"};
const relay = {urls: ["turn:127.0.0.1:13478?transport=udp"], expires_at: 9e12};
const reply = (data, ok = true) => ({ok, json: async () => data});
const drain = async () => {
  await new Promise(setImmediate);
};

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return {promise, resolve, reject};
}

function fixtureStream() {
  let stopped = 0;
  const track = {stop: () => { stopped++; }};
  return {
    getTracks: () => [track], getAudioTracks: () => [track], getVideoTracks: () => [],
    get stopped() { return stopped; },
  };
}

async function boot() {
  const elements = new Map();
  const listeners = new Map();
  const timers = [];
  const permissions = [];
  const requests = [];
  const connections = [];
  let status = active;
  let authenticated = true;
  const overrides = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, {value: "", srcObject: null});
    return elements.get(id);
  };
  class TestConnection {
    constructor() {
      this.closed = false;
      connections.push(this);
    }
    addTrack() {}
    close() { this.closed = true; }
  }
  vm.runInNewContext(source, {
    location: {pathname: "/", hash: "", origin},
    history: {replaceState() {}},
    document: {getElementById: element, addEventListener: (name, fn) => listeners.set(name, fn)},
    addEventListener: (name, fn) => listeners.set(name, fn),
    navigator: {mediaDevices: {getUserMedia: options => {
      const request = deferred();
      permissions.push({options, ...request});
      return request.promise;
    }}},
    RTCPeerConnection: TestConnection,
    AbortSignal,
    performance,
    setTimeout: fn => timers.push(fn),
    fetch: async (path, options) => {
      const endpoint = path.slice("/iac/".length);
      const data = options.body ? JSON.parse(options.body) : undefined;
      requests.push([endpoint, data]);
      const answer = overrides.get(endpoint);
      if (answer) return answer(data);
      if (endpoint === "bootstrap") return reply({authenticated, csrf: "synthetic"});
      if (endpoint === "attempt/status") return reply(status);
      if (endpoint === "call/turn") return reply(relay);
      if (endpoint === "call/status") return reply({ready: false});
      if (endpoint === "call/signal/poll") return reply({messages: []});
      if (endpoint === "call/hangup") return reply({state: "ENDED"});
      assert.fail("Unexpected endpoint " + endpoint);
    },
  });
  listeners.get("DOMContentLoaded")();
  await drain();
  assert.equal(element("media").hidden, false);
  return {
    element, listeners, permissions, requests, connections, overrides,
    click: id => element(id).onclick(),
    tick: () => timers.shift()(),
    setStatus: next => { status = next; },
    signedOut: () => { authenticated = false; },
    count: (endpoint, phase) => requests.filter(([name, data]) =>
      name === endpoint && (!phase || data.phase === phase)).length,
  };
}

async function assertObsolete(state, stream) {
  await drain();
  assert.equal(stream.stopped, 1, "obsolete tracks must stop");
  assert.equal(state.connections.length, 0, "obsolete media must not create a peer connection");
  assert.equal(state.count("call/status", "ready"), 0, "obsolete media must not signal ready");
  assert.equal(state.element("local").srcObject, null);
}

async function endWhilePermissionPending(state, action, ok) {
  state.click("audio");
  await drain();
  assert.equal(state.permissions.length, 1);
  const request = deferred();
  const endpoint = action === "hangup" ? "call/hangup" : "auth/logout";
  state.overrides.set(endpoint, () => request.promise);
  const ending = state.click(action);
  // Permission resolves after teardown starts, before the server replies.
  const stream = fixtureStream();
  state.permissions[0].resolve(stream);
  if (action === "logout" && ok) state.signedOut();
  request.resolve(reply({state: "ENDED"}, ok));
  await ending;
  await assertObsolete(state, stream);
  if (!ok) {
    state.click("audio");
    await drain();
    assert.equal(state.permissions.length, 1, "a failed teardown must keep the old room closed locally");
  }
}

async function main() {
  const state = await boot();
  if (test.startsWith("hangup-") || test.startsWith("logout-")) {
    const [action, result] = test.split("-");
    await endWhilePermissionPending(state, action, result === "success");
  } else if (test === "turn-cancelled") {
    const turn = deferred();
    state.overrides.set("call/turn", () => turn.promise);
    state.click("audio");
    state.listeners.get("pagehide")();
    turn.resolve(reply(relay));
    await drain();
    assert.equal(state.permissions.length, 0, "cancelled TURN lookup must not request media");
  } else if (test === "no-fallback-after-cancel" || test === "fallback-cancelled") {
    state.click("video");
    await drain();
    assert.equal(state.permissions[0].options.video, true);
    if (test === "no-fallback-after-cancel") state.listeners.get("pagehide")();
    state.permissions[0].reject(Error("mock camera denial"));
    await drain();
    if (test === "no-fallback-after-cancel") {
      assert.equal(state.permissions.length, 1, "cancelled camera request must not fall back to audio");
    } else {
      assert.equal(state.permissions.length, 2, "active camera denial should still fall back to audio");
      assert.equal(state.permissions[1].options.video, false);
      state.listeners.get("pagehide")();
      const stream = fixtureStream();
      state.permissions[1].resolve(stream);
      await assertObsolete(state, stream);
    }
  } else if (["remote-end", "session-loss", "signaling-denial"].includes(test)) {
    state.click("audio");
    await drain();
    if (test === "remote-end") state.setStatus({state: "ENDED"});
    else state.overrides.set(test === "session-loss" ? "attempt/status" : "call/status", () => reply({}, false));
    await state.tick();
    const stream = fixtureStream();
    state.permissions[0].resolve(stream);
    await assertObsolete(state, stream);
    if (test === "remote-end") assert.equal(state.element("status").textContent, "Call ended.");
  } else if (test === "audio-success" || test === "audio-fallback-success") {
    const fallback = test === "audio-fallback-success";
    state.click(fallback ? "video" : "audio");
    await drain();
    if (fallback) {
      state.permissions[0].reject(Error("mock camera denial"));
      await drain();
      assert.equal(state.permissions.length, 2);
      assert.equal(state.permissions[1].options.video, false);
    }
    const stream = fixtureStream();
    state.permissions.at(-1).resolve(stream);
    await drain();
    assert.equal(state.element("local").srcObject, stream);
    assert.equal(state.count("call/status", "ready"), 1);
    assert.equal(state.connections[0].closed, false);
    assert.equal(stream.stopped, 0);
  } else if (test === "busy-hangup") {
    state.click("audio");
    await drain();
    const heartbeat = deferred();
    state.overrides.set("call/status", data => data.phase === "heartbeat" ? heartbeat.promise : reply({}));
    const polling = state.tick();
    await drain();
    assert.equal(state.count("call/status", "heartbeat"), 1);
    state.click("hangup");
    const stream = fixtureStream();
    state.permissions[0].resolve(stream);
    await assertObsolete(state, stream);
    heartbeat.resolve(reply({ready: false}));
    await polling;
    await drain();
    assert.equal(state.count("call/hangup"), 1, "hangup must run after the existing request finishes");
  } else if (test === "stale-ready-rejection") {
    const stale = deferred();
    state.overrides.set("call/status", data =>
      data.room === active.room && data.phase === "ready" ? stale.promise : reply({ready: false}));
    state.click("audio");
    await drain();
    const old = fixtureStream();
    state.permissions[0].resolve(old);
    await drain();
    assert.equal(state.count("call/status", "ready"), 1);
    state.listeners.get("pagehide")();
    assert.equal(old.stopped, 1);
    state.setStatus({state: "AUTHORIZED", room: "new-room"});
    await state.tick();
    state.click("audio");
    await drain();
    assert.equal(state.permissions.length, 2, "obsolete acquisition must release its slot on teardown");
    stale.resolve(reply({}, false));
    await drain();
    assert.equal(state.element("audio").disabled, true, "stale cleanup must leave the newer acquisition pending");
    const stream = fixtureStream();
    state.permissions[1].resolve(stream);
    await drain();
    assert.equal(state.element("local").srcObject, stream);
    assert.equal(state.connections[0].closed, true);
    assert.equal(state.connections[1].closed, false);
    assert.equal(state.count("call/hangup"), 0, "a stale failure must not end a newer room");
  } else {
    assert.fail("Unknown test");
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
