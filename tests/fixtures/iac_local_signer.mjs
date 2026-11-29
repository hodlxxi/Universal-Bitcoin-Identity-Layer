import assert from "node:assert/strict";
import {createHash, webcrypto} from "node:crypto";
import {readFile} from "node:fs/promises";
import {createInterface} from "node:readline";
import {createLocalSigner} from "../../app/static/iac/local_signer.mjs";
import {schnorr} from "../../app/static/iac/vendor/noble-secp256k1-3.2.0.mjs";

Object.defineProperty(globalThis, "crypto", {value: webcrypto, configurable: true});
Object.defineProperty(globalThis, "isSecureContext", {value: true, configurable: true});

if (process.argv[2] === "sign") {
  const signer = createLocalSigner();
  console.log(signer.pubkey);
  const input = createInterface({input: process.stdin});
  for await (const line of input) {
    const {url, challenge, created_at} = JSON.parse(line);
    const tags = [["u", url], ["challenge", challenge]];
    const event = {pubkey: signer.pubkey, created_at, kind: 22242, tags, content: ""};
    const bytes = new TextEncoder().encode(JSON.stringify([0, signer.pubkey, created_at, 22242, tags, ""]));
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const sig = await signer.signId(digest);
    await assert.rejects(signer.signId(digest), /unavailable/);
    console.log(JSON.stringify({...event, id: Buffer.from(digest).toString("hex"), sig}));
    break;
  }
} else {
  // Bitcoin BIPs 200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb, bip-0340/test-vectors.csv (CC0).
  const csv = await readFile(new URL("./bip340-vectors.csv", import.meta.url), "utf8");
  const upstreamBytes = csv.replace(/\r?\n/g, "\r\n");
  assert.equal(createHash("sha256").update(upstreamBytes).digest("hex"), "34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d");
  const rows = csv.trim().split(/\r?\n/).slice(1);
  assert.equal(rows.length, 19);
  const bytes = text => Uint8Array.from(Buffer.from(text, "hex"));
  for (const row of rows) {
    const [index, secret, pubkey, aux, msg, sig, valid] = row.split(",", 7);
    assert.equal(await schnorr.verifyAsync(bytes(sig), bytes(msg), bytes(pubkey)), valid === "TRUE", index);
    if (secret) assert.deepEqual(await schnorr.signAsync(bytes(msg), bytes(secret), bytes(aux)), bytes(sig), index);
  }
  const disposed = createLocalSigner();
  disposed.dispose();
  await assert.rejects(disposed.signId(new Uint8Array(32)), /unavailable/);
  Object.defineProperty(globalThis, "crypto", {value: undefined});
  assert.throws(createLocalSigner, /cryptography unavailable/);
}
