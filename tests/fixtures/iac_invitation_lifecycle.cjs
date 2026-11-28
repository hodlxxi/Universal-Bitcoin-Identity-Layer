const assert = require("node:assert/strict");
const {createHash, webcrypto} = require("node:crypto");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync(require.resolve("../../app/static/iac/client.js"), "utf8");
const origin = "https://iac-preview.test:18443";
const first = "a".repeat(43);
const next = "b".repeat(43);
const latest = "c".repeat(43);
const unavailable = "Invitation unavailable.";
const logoutRequired = "Log out and reopen the invitation to use a fresh identity.";
const settle = () => new Promise(setImmediate);

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return {promise, resolve, reject};
}

function boot({initial, authenticated = false, pathname = "/invite"} = {}) {
  const elements = new Map();
  const listeners = new Map();
  const requests = [];
  const hashesAtRequest = [];
  const prepares = new Map();
  const location = {origin, pathname, hash: initial ? "#" + initial : ""};
  let prepared;
  let bound;
  let state = authenticated ? "AUTHORIZED" : "IDLE";
  let proof = event => ({
    ...event,
    sig: "a".repeat(128),
    id: createHash("sha256").update(JSON.stringify(
      [0, event.pubkey, event.created_at, event.kind, event.tags, event.content]
    )).digest("hex"),
  });
  const reply = (data, status = 200) => ({ok: status === 200, status, json: async () => data});
  const element = id => {
    if (!elements.has(id)) elements.set(id, {disabled: false, hidden: true});
    return elements.get(id);
  };
  vm.runInNewContext(source, {
    location,
    history: {replaceState: (_state, _title, path) => {
      assert.equal(path, pathname);
      location.hash = "";
    }},
    document: {getElementById: element, addEventListener: (name, fn) => listeners.set(name, fn)},
    addEventListener: (name, fn) => listeners.set(name, fn),
    window: {nostr: {
      getPublicKey: async () => "a".repeat(64),
      signEvent: async event => proof(event),
    }},
    crypto: webcrypto,
    TextEncoder,
    AbortSignal,
    performance,
    setTimeout() {},
    fetch: async (url, options) => {
      const endpoint = url.slice("/iac/".length);
      hashesAtRequest.push(location.hash);
      const data = options.body ? JSON.parse(options.body) : undefined;
      requests.push([endpoint, data]);
      if (data) assert.equal(options.headers["X-IAC-CSRF"], "synthetic-csrf");
      if (endpoint === "bootstrap") return reply({authenticated, csrf: "synthetic-csrf"});
      if (endpoint === "invite/prepare") {
        // A rejected prepare leaves the previous binding in the preauth context.
        if (prepares.has(data.token) && !await prepares.get(data.token)) return reply({}, 403);
        prepared = data.token;
        return reply({prepared: true});
      }
      if (endpoint === "auth/challenge") return reply({
        url: origin + "/iac/auth/verify", challenge: "HODLXXI:IAC:LOGIN:V0:" + "d".repeat(64), created_at: 1,
      });
      if (endpoint === "auth/verify") {
        const pending = session.verify;
        if (pending) await pending;
        authenticated = true;
        bound = prepared;
        state = bound ? "READY_TO_CLAIM" : "IDLE";
        return reply({authenticated, csrf: "synthetic-csrf"});
      }
      if (endpoint === "attempt/status") return reply({state, room: state === "AUTHORIZED" ? "room" : undefined});
      if (endpoint === "auth/logout") {
        authenticated = false;
        prepared = undefined;
        return reply({});
      }
      if (endpoint === "invite/claim") return reply({state: "PENDING_CONSENT"});
      assert.fail("Unexpected endpoint: " + endpoint);
    },
  });
  const session = {
    element, requests, hashesAtRequest, prepares, location,
    open: token => { location.hash = "#" + token; listeners.get("hashchange")?.(); },
    click: id => element(id).onclick(),
    count: name => requests.filter(([endpoint]) => endpoint === name).length,
    onSign: fn => {
      const sign = proof;
      proof = async event => { await fn(); return sign(event); };
    },
    get bound() { return bound; },
  };
  listeners.get("DOMContentLoaded")();
  return session;
}

test("initial invitation is stripped before boot and remains bound through sign and claim", async () => {
  const ui = boot({initial: first});
  await settle();
  await ui.click("login");
  await ui.click("claim");
  assert.equal(ui.bound, first);
  assert.equal(ui.count("invite/claim"), 1);
  assert.ok(ui.hashesAtRequest.every(hash => !hash));
});

test("a signed-out browser can reopen, sign and claim in the same document", async () => {
  const ui = boot();
  await settle();
  ui.open(next);
  assert.equal(ui.location.hash, "");
  await settle();
  await ui.click("login");
  await ui.click("claim");
  assert.equal(ui.bound, next);
  assert.equal(ui.count("invite/claim"), 1);
});

test("a signed-in opening keeps the room and requires logout and a fresh opening", async () => {
  const ui = boot({authenticated: true});
  await settle();
  ui.open(first);
  assert.equal(ui.location.hash, "");
  assert.equal(ui.element("status").textContent, logoutRequired);
  assert.equal(ui.element("media").hidden, false);
  assert.equal(ui.count("invite/prepare"), 0);
  await ui.click("logout");
  assert.equal(ui.count("invite/prepare"), 0);
  ui.open(next);
  await settle();
  await ui.click("login");
  assert.equal(ui.bound, next);
});

test("prepare serializes rapid openings and keeps only the latest queued invite", async () => {
  const ui = boot();
  await settle();
  const pending = deferred();
  ui.prepares.set(first, pending.promise);
  ui.open(first);
  ui.open(next);
  ui.open(latest);
  await ui.click("login");
  assert.equal(ui.count("auth/challenge"), 0);
  assert.deepEqual(ui.requests.filter(([name]) => name === "invite/prepare").map(([, data]) => data.token), [first]);
  pending.resolve(true);
  await settle();
  await ui.click("login");
  assert.equal(ui.bound, latest);
  assert.deepEqual(ui.requests.filter(([name]) => name === "invite/prepare").map(([, data]) => data.token),
    [first, latest]);
  assert.ok(ui.hashesAtRequest.every(hash => !hash));
});

test("changing invitation during signing discards the stale proof", async () => {
  const ui = boot({initial: first});
  await settle();
  const requested = deferred();
  const proof = deferred();
  ui.onSign(() => { requested.resolve(); return proof.promise; });
  const signing = ui.click("login");
  await requested.promise;
  // Resolve the signer before the browser gets to dispatch hashchange.
  ui.location.hash = "#" + next;
  proof.resolve();
  await signing;
  await settle();
  assert.equal(ui.count("auth/verify"), 0);
  assert.equal(ui.location.hash, "");
  await ui.click("login");
  assert.equal(ui.bound, next);
});

test("a submitted verification keeps its original binding and blocks stale claiming", async () => {
  const ui = boot({initial: first});
  await settle();
  const pending = deferred();
  const submitted = deferred();
  ui.verify = {then: (yes, no) => { submitted.resolve(); return pending.promise.then(yes, no); }};
  const signing = ui.click("login");
  await submitted.promise;
  ui.open(next);
  assert.equal(ui.count("invite/prepare"), 1);
  pending.resolve();
  await signing;
  assert.equal(ui.element("status").textContent, logoutRequired);
  assert.equal(ui.element("claim").hidden, true);
  await ui.click("claim");
  assert.equal(ui.count("invite/claim"), 0);
  assert.equal(ui.bound, first);
});

for (const kind of ["malformed", "expired", "revoked", "consumed"]) {
  test(kind + " opening blocks reuse of an earlier prepare", async () => {
    const ui = boot({initial: first});
    await settle();
    ui.prepares.set(next, false);
    ui.open(kind === "malformed" ? "not-an-invitation" : next);
    assert.equal(ui.location.hash, "");
    await settle();
    await ui.click("login");
    assert.equal(ui.element("status").textContent, unavailable);
    assert.equal(ui.count("auth/challenge"), 0);
    assert.equal(ui.count("invite/prepare"), kind === "malformed" ? 1 : 2);
    ui.open(latest);
    await settle();
    await ui.click("login");
    assert.equal(ui.bound, latest);
  });
}

test("an indeterminate prepare blocks further requests from that document", async () => {
  const ui = boot();
  await settle();
  const pending = deferred();
  ui.prepares.set(first, pending.promise);
  ui.open(first);
  ui.open(next);
  pending.reject(Error("synthetic transport failure"));
  await settle();
  ui.open(latest);
  await ui.click("login");
  assert.equal(ui.count("invite/prepare"), 1);
  assert.equal(ui.count("auth/challenge"), 0);
  assert.match(ui.element("status").textContent, /Reload the preview/);
});
