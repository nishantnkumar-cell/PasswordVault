// The page script and bridge together, in a pretend page (the bridge in a
// sandbox of its own, as in Firefox): what reaches the
// background script, what the website gets back, and when the browser's own
// passkeys are used instead.

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

import { passkeyOrigin, passkeyReply } from "../lib/policy.js";

const source = (name) => readFileSync(new URL(`../lib/${name}`, import.meta.url), "utf8");
const text = (...bytes) => Buffer.from(bytes).toString("base64url");

function page({ answer, policy } = {}) {
  const origin = "https://site.example";
  const listeners = [];
  const sent = [];
  const browserCalls = [];
  class PublicKeyCredential {}
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => false;
  const window = {
    PublicKeyCredential,
    AuthenticatorAttestationResponse: class {},
    AuthenticatorAssertionResponse: class {},
    navigator: {
      credentials: {
        create: async (o) => (browserCalls.push(["create", o]), "browser"),
        get: async (o) => (browserCalls.push(["get", o]), "browser"),
      },
    },
    location: { origin },
    document: { featurePolicy: policy },
    crypto: webcrypto,
    btoa,
    atob,
    DOMException,
    ArrayBuffer,
    Uint8Array,
    addEventListener: (_, f) => listeners.push(f),
    postMessage: (data, to) => {
      assert.equal(to, origin);
      queueMicrotask(() => listeners.forEach((f) => f({ source: window.self, origin, data: structuredClone(data) })));
    },
  };
  const context = vm.createContext(window);
  window.self = vm.runInContext("globalThis", context);
  window.self.top = window.self;
  window.self.window = window.self;
  // The bridge runs as Firefox runs content scripts: in a sandbox of its own,
  // whose global is not the page's window.
  const sandbox = vm.createContext({
    window: window.self,
    location: window.location,
    document: window.document,
    browser: { runtime: { sendMessage: async (m) => (sent.push(structuredClone(m)), answer(m)) } },
  });
  vm.runInContext(source("passkey-bridge.js"), sandbox);
  vm.runInContext(source("passkey-page.js"), context);
  return { window, sent, browserCalls, credentials: window.navigator.credentials };
}

const creation = () => ({
  publicKey: {
    challenge: new Uint8Array([251, 255]),
    rp: { id: "site.example", name: "Site" },
    user: { id: new Uint8Array([9, 1, 2, 3]).subarray(1), name: "alex", displayName: "Alex" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    excludeCredentials: [{ type: "public-key", id: new Uint8Array([4]).buffer }],
    authenticatorSelection: { userVerification: "required" },
    extensions: { credProps: true },
  },
});

const made = {
  ok: true,
  credentialId: text(1, 2),
  clientDataJSON: text(3),
  authenticatorData: text(4),
  attestationObject: text(5),
  publicKey: text(6),
  algorithm: -7,
};

test("a new passkey reaches the website in the browser's shape", async () => {
  const p = page({ answer: () => made });
  const c = await p.credentials.create(creation());
  assert.deepEqual(p.sent, [
    {
      type: "passkeyCreate",
      options: {
        rpId: "site.example",
        challenge: "-_8",
        userId: text(1, 2, 3),
        userName: "alex",
        userDisplayName: "Alex",
        algorithms: [-7],
        exclude: [text(4)],
        verification: "required",
      },
    },
  ]);
  assert.ok(c instanceof p.window.PublicKeyCredential);
  assert.ok(c.response instanceof p.window.AuthenticatorAttestationResponse);
  assert.equal(c.id, made.credentialId);
  assert.deepEqual([...new Uint8Array(c.rawId)], [1, 2]);
  assert.deepEqual([...new Uint8Array(c.response.getPublicKey())], [6]);
  assert.equal(c.response.getPublicKeyAlgorithm(), -7);
  assert.equal(c.getClientExtensionResults().credProps.rk, true);
  assert.equal(c.toJSON().response.attestationObject, made.attestationObject);
  assert.equal(await p.window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), true);
  assert.equal(p.browserCalls.length, 0);
});

test("a sign-in carries the signature and user handle", async () => {
  const signed = { ...made, signature: text(7), userHandle: text(8) };
  const p = page({ answer: () => signed });
  const c = await p.credentials.get({ publicKey: { challenge: new Uint8Array([1]), rpId: "site.example" } });
  assert.equal(p.sent[0].type, "passkeyGet");
  assert.deepEqual(p.sent[0].options.allow, []);
  assert.deepEqual([...new Uint8Array(c.response.signature)], [7]);
  assert.deepEqual([...new Uint8Array(c.response.userHandle)], [8]);
});

test("what the vault does not handle goes to the browser", async () => {
  const fallback = page({ answer: () => ({ fallback: true }) });
  assert.equal(await fallback.credentials.create(creation()), "browser");
  assert.equal(fallback.sent.length, 1);

  const never = page({ answer: () => assert.fail("not for the vault") });
  const get = { publicKey: { challenge: new Uint8Array(1) } };
  assert.equal(await never.credentials.get({ ...get, mediation: "conditional" }), "browser");
  assert.equal(await never.credentials.get({ password: true }), "browser");
  const key = creation();
  key.publicKey.authenticatorSelection.authenticatorAttachment = "cross-platform";
  assert.equal(await never.credentials.create(key), "browser");
  assert.equal(await never.credentials.create({ publicKey: {} }), "browser");

  const forbidden = page({
    answer: () => assert.fail("the page forbids passkeys"),
    policy: { features: () => ["publickey-credentials-get"], allowsFeature: () => false },
  });
  assert.equal(await forbidden.credentials.get(get), "browser");
});

test("a refusal and an abort reach the website as errors", async () => {
  const p = page({ answer: () => ({ error: { name: "NotAllowedError", message: "declined" } }) });
  await assert.rejects(p.credentials.create(creation()), { name: "NotAllowedError" });
  assert.equal(p.browserCalls.length, 0);
  const stop = new AbortController();
  const waiting = page({ answer: () => new Promise(() => {}) });
  const pending = waiting.credentials.create({ ...creation(), signal: stop.signal });
  stop.abort();
  await assert.rejects(pending, { name: "AbortError" });
});

test("the background script takes the origin only from the browser", () => {
  const sender = { id: "me", tab: {}, frameId: 0, url: "https://site.example/sign-in" };
  assert.equal(passkeyOrigin(sender, "me"), "https://site.example");
  assert.equal(passkeyOrigin({ ...sender, url: "http://localhost:8765/" }, "me"), "http://localhost:8765");
  for (const other of [
    { id: "someone else" },
    { tab: undefined },
    { frameId: 3 },
    { url: "http://site.example/" },
    { url: "http://localhost.evil.example/" },
    { url: "file:///page.html" },
  ]) {
    assert.equal(passkeyOrigin({ ...sender, ...other }, "me"), null, JSON.stringify(other));
  }
});

test("vault answers become browser behaviour", () => {
  assert.equal(passkeyReply(made), made);
  assert.equal(passkeyReply({ ok: false, refused: "declined" }).error.name, "NotAllowedError");
  assert.equal(passkeyReply({ ok: false, refused: "alreadySaved" }).error.name, "InvalidStateError");
  for (const r of [
    { ok: false, refused: "noPasskey" },
    { ok: false, refused: "elsewhere" },
    { ok: false, refused: "unsupported" },
    { ok: false, error: "the vault is locked" },
    { ok: false, error: "cannot reach the vault host (x)" },
    {
      ok: false,
      error: "passkeys are off until a security key, Touch ID or Windows Hello is set up for the vault",
    },
  ]) {
    assert.deepEqual(passkeyReply(r), { fallback: true }, JSON.stringify(r));
  }
  assert.equal(passkeyReply({ ok: false, error: "wrong password" }).error.name, "NotAllowedError");
});
