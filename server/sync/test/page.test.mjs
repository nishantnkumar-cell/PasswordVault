// Runs the built page WASM under Node against the shared vector
// (crates/vault-send/testdata/vector.txt) and checks the Worker's pinned
// hashes against the embedded assets. `npm run test:page`.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

const src = readFileSync(new URL("../src/index.js", import.meta.url), "utf8");
const grab = (name) => JSON.parse(src.match(new RegExp(`^const ${name} = (.*);$`, "m"))[1]);
const vec = Object.fromEntries(
  readFileSync(new URL("../../../crates/vault-send/testdata/vector.txt", import.meta.url), "utf8")
    .split(/\r?\n/)
    .filter((l) => l && !l.startsWith("#"))
    .map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]),
);
// The text between <tag> and </tag>: exact strings, no regular expression.
const between = (html, tag) => {
  const a = html.indexOf(`<${tag}>`) + tag.length + 2;
  const b = html.lastIndexOf(`</${tag}>`);
  assert.ok(a > tag.length + 1 && b > a);
  return html.slice(a, b);
};
const x = (n) => createHash("sha256").update(`vault/send-vector/${n}`).digest();
const unb64 = (s) => Buffer.from(s, "base64url");

const wasmBytes = Buffer.from(grab("SEND_WASM_B64"), "base64");
const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const ex = instance.exports;
const put = (b) => {
  const p = ex.vs_alloc(b.length);
  new Uint8Array(ex.memory.buffer).set(b, p);
  return p;
};
const derive = (pass) => {
  const pb = Buffer.from(pass ?? "");
  return ex.vs_derive(put(x("key")), put(x("id").subarray(0, 16)), pass === null ? 0 : 1, put(pb), pb.length, put(x("salt").subarray(0, 16)), 65536, 3, 1);
};
const phrase = x("pass").toString("hex").slice(0, 20);

test("the embedded page and wasm match the pinned hashes", () => {
  const page = grab("SEND_PAGE");
  const csp = grab("SEND_CSP");
  const script = between(page, "script");
  const style = between(page, "style");
  const h = (alg, d) => createHash(alg).update(d).digest("base64");
  assert.ok(csp.includes(`script-src 'sha256-${h("sha256", script)}' 'wasm-unsafe-eval'`));
  assert.ok(csp.includes(`style-src 'sha256-${h("sha256", style)}'`));
  assert.ok(script.includes(`"${grab("SEND_WASM_SRI")}"`) && grab("SEND_WASM_SRI") === `sha384-${h("sha384", wasmBytes)}`);
  assert.ok(script.includes(grab("SEND_WASM_PATH")));
  assert.equal(grab("SEND_WASM_PATH"), `/s/_/app-${createHash("sha256").update(wasmBytes).digest("hex").slice(0, 16)}.wasm`);
  assert.doesNotMatch(page, /<script[^>]*src=|<link|<img|https?:\/\//);
});

test("the page script touches no storage API and removes the fragment first", () => {
  const script = between(grab("SEND_PAGE"), "script");
  assert.doesNotMatch(script, /localStorage|sessionStorage|indexedDB|caches\b|document\.cookie|innerHTML|eval\(/);
  assert.ok(script.indexOf("history.replaceState") < script.indexOf("fetch("));
});

test("wasm opens the shared vector (same as Rust)", () => {
  assert.equal(derive(phrase), 0);
  const tok = ex.vs_alloc(32);
  assert.equal(ex.vs_open_token(tok), 0);
  assert.equal(Buffer.from(ex.memory.buffer, tok, 32).toString("hex"), vec.open_token);
  assert.equal(createHash("sha256").update(Buffer.from(ex.memory.buffer, tok, 32)).digest("hex"), vec.open_hash);
  const blob = unb64(vec.blob);
  assert.equal(ex.vs_open(put(blob), blob.length, put(x("id").subarray(0, 16))), 0);
  const out = Buffer.from(ex.memory.buffer, ex.vs_result_ptr(), ex.vs_result_len());
  assert.equal(out[0], 0);
  assert.equal(out.subarray(5 + 10).toString(), "send vector plaintext");
  ex.vs_clear();
  assert.equal(ex.vs_result_len(), 0);
});

test("wasm refuses a wrong passphrase and out-of-bounds cost", () => {
  const blob = unb64(vec.blob);
  assert.equal(derive(phrase + "x"), 0);
  assert.equal(ex.vs_open(put(blob), blob.length, put(x("id").subarray(0, 16))), 5);
  const pb = Buffer.from(phrase);
  assert.equal(ex.vs_derive(put(x("key")), put(x("id").subarray(0, 16)), 1, put(pb), pb.length, put(x("salt").subarray(0, 16)), 1024, 3, 1), 3);
  ex.vs_clear();
});
