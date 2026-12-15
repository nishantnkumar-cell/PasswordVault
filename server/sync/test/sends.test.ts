import { env, exports } from "cloudflare:workers";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";

// The server's limits (src/index.js), which it may not export.
const MAX_BLOB = 1024 * 1024 + 4096;
const MAX_SENDS = 50;

const ORIGIN = "https://sync.example.com";
const ADMIN_KEY = "test-admin-key";

const b64 = (b: Uint8Array) =>
  btoa(Array.from({ length: Math.ceil(b.length / 8192) }, (_, i) => String.fromCharCode(...b.subarray(i * 8192, (i + 1) * 8192))).join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const rand = (n: number) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65536) crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65536)));
  return out;
};
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256hex = async (b: Uint8Array) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", b)));

function mailboxId() {
  return hex(rand(16));
}

async function call(path: string, init: RequestInit & { token?: string } = {}) {
  const headers = new Headers(init.headers);
  if (init.token) headers.set("authorization", `Bearer ${init.token}`);
  return exports.default.fetch(new Request(ORIGIN + path, { ...init, headers }));
}

async function newMailbox() {
  const id = mailboxId();
  const token = b64(rand(32));
  const r = await call(`/v1/m/${id}`, { method: "POST", token, headers: { "x-admin-key": ADMIN_KEY } });
  expect(r.status).toBe(201);
  return { id, token };
}

/** A payload with a well-formed header (what the server checks) and random contents. */
function blob(opts: { locked?: boolean; size?: number } = {}) {
  const b = rand(opts.size ?? 1200);
  b.set([0x56, 0x53, 0x45, 0x4e, 0x44, 0, 0, 1], 0);
  b.fill(0, 9, 12);
  if (opts.locked) {
    b[8] = 1;
    new DataView(b.buffer).setUint32(28, 65_536, true);
    new DataView(b.buffer).setUint32(32, 3, true);
    new DataView(b.buffer).setUint32(36, 1, true);
  } else {
    b.fill(0, 8, 40);
  }
  return b;
}

type Made = { mb: { id: string; token: string }; sendId: string; proof: Uint8Array; blob: Uint8Array };

async function body(sendId: string, proof: Uint8Array, data: Uint8Array, over: Record<string, unknown> = {}) {
  return JSON.stringify({
    send_id: sendId,
    expires: Math.floor(Date.now() / 1000) + 24 * 3600,
    views: 1,
    open_hash: await sha256hex(proof),
    blob: b64(data),
    ...over,
  });
}

async function make(
  over: Record<string, unknown> = {},
  opts: { mb?: { id: string; token: string }; locked?: boolean; size?: number } = {},
): Promise<Made> {
  const mb = opts.mb ?? (await newMailbox());
  const sendId = b64(rand(16));
  const proof = rand(32);
  const data = blob(opts);
  const r = await call(`/v1/m/${mb.id}/sends`, { method: "POST", token: mb.token, body: await body(sendId, proof, data, over) });
  expect(r.status, await r.clone().text()).toBe(201);
  return { mb, sendId, proof, blob: data };
}

const open = (sendId: string, proof: Uint8Array) =>
  call(`/s/${sendId}/open`, { method: "POST", body: JSON.stringify({ proof: b64(proof) }) });
const info = async (sendId: string) => (await call(`/s/${sendId}/info`)).json() as Promise<any>;
const SEND = (env as unknown as { SEND: DurableObjectNamespace }).SEND;
const stub = (sendId: string) => SEND.get(SEND.idFromName(sendId));
const sql = <T>(sendId: string, f: (sql: SqlStorage) => T) => runInDurableObject(stub(sendId), (_o, st) => f(st.storage.sql));
const count = (sendId: string, q: string) => sql(sendId, (s) => s.exec(q).one().n);

describe("secure send", () => {
  it("creates a send, shows info without using a view and opens with the right proof", async () => {
    const s = await make({ views: 2 }, { locked: true });
    const i = await info(s.sendId);
    expect(i).toMatchObject({ exists: true, opened: false, viewsLeft: 2, passphrase: true });
    expect(i.argon).toMatchObject({ m_kib: 65_536, t: 3, p: 1 });
    expect(i.argon.salt).toBe(b64(s.blob.subarray(12, 28)));

    const r = await open(s.sendId, s.proof);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(s.blob);
    expect(r.headers.get("x-views-left")).toBe("1");
    expect((await info(s.sendId)).viewsLeft).toBe(1);
  });

  it("GET never consumes a view: page, info and repeated GETs leave the count alone", async () => {
    const s = await make({ views: 1 });
    for (let n = 0; n < 5; n++) {
      expect((await call(`/s/${s.sendId}`)).status).toBe(200);
      expect((await call(`/s/${s.sendId}/info`)).status).toBe(200);
      expect((await call(`/s/${s.sendId}`, { method: "HEAD" })).status).toBeLessThan(500);
    }
    expect((await info(s.sendId)).viewsLeft).toBe(1);
    // GET on the open route is not a route at all.
    expect((await call(`/s/${s.sendId}/open`)).status).toBe(404);
    expect((await info(s.sendId)).viewsLeft).toBe(1);
    expect((await open(s.sendId, s.proof)).status).toBe(200);
  });

  it("serves the same page bytes for every id, with the security headers", async () => {
    const s = await make();
    const a = await call(`/s/${s.sendId}`);
    const b = await call(`/s/${b64(rand(16))}`);
    expect(await a.text()).toBe(await b.text());
    for (const r of [a, b, await call(`/s/${s.sendId}/info`)]) {
      const csp = r.headers.get("content-security-policy")!;
      expect(csp).toMatch(
        /^default-src 'none'; script-src 'sha256-[A-Za-z0-9+/=]+' 'wasm-unsafe-eval'; style-src 'sha256-[A-Za-z0-9+/=]+'; connect-src 'self'; img-src 'none'; font-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'$/,
      );
      expect(r.headers.get("referrer-policy")).toBe("no-referrer");
      expect(r.headers.get("cache-control")).toBe("no-store");
      expect(r.headers.get("x-content-type-options")).toBe("nosniff");
      expect(r.headers.get("cross-origin-opener-policy")).toBe("same-origin");
      expect(r.headers.get("cross-origin-resource-policy")).toBe("same-origin");
      expect(r.headers.get("permissions-policy")).toContain("camera=()");
      expect(r.headers.get("x-robots-tag")).toBe("noindex, nofollow");
      expect(r.headers.get("strict-transport-security")).toContain("max-age=31536000");
    }
  });

  it("the page's hashes match the CSP and the wasm is served under its hashed name", async () => {
    const res = await call(`/s/${b64(rand(16))}`);
    const csp = res.headers.get("content-security-policy")!;
    const page = await res.text();
    const h = async (alg: string, s: string | Uint8Array) =>
      btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest(alg, typeof s === "string" ? new TextEncoder().encode(s) : s))));
    const between = (tag: string) => page.slice(page.indexOf(`<${tag}>`) + tag.length + 2, page.lastIndexOf(`</${tag}>`));
    const script = between("script");
    const style = between("style");
    expect(csp).toContain(`script-src 'sha256-${await h("SHA-256", script)}'`);
    expect(csp).toContain(`style-src 'sha256-${await h("SHA-256", style)}'`);
    const url = script.match(/"(\/s\/_\/app-[0-9a-f]{16}\.wasm)"/)![1];
    const sri = script.match(/"(sha384-[A-Za-z0-9+/=]+)"/)![1];
    const w = await call(url);
    expect(w.status).toBe(200);
    expect(w.headers.get("content-type")).toBe("application/wasm");
    expect(`sha384-${await h("SHA-384", new Uint8Array(await w.arrayBuffer()))}`).toBe(sri);
    expect((await call("/s/_/app-0000000000000000.wasm")).status).toBe(404);
  });

  it("a wrong proof never uses a view, never deletes, and counts as a failure", async () => {
    const s = await make({ views: 1 });
    const r = await open(s.sendId, rand(32));
    expect(r.status).toBe(403);
    expect((await r.json()) as any).toMatchObject({ error: "wrong proof", fails: 1 });
    expect(await info(s.sendId)).toMatchObject({ exists: true, viewsLeft: 1 });
    // The right proof still works afterwards (below 5 failures there is no wait).
    expect((await open(s.sendId, s.proof)).status).toBe(200);
  });

  it("wrong proofs are rate-limited at 5, 20 and 100 and still never delete", async () => {
    const s = await make({ views: 3 });
    const fail = async () => (await open(s.sendId, rand(32))).status;
    for (let n = 1; n <= 5; n++) expect(await fail()).toBe(403);
    // Five wrong: now one try a minute, and that includes the right proof.
    expect(await fail()).toBe(429);
    const locked = await open(s.sendId, s.proof);
    expect(locked.status).toBe(429);
    const j = (await locked.json()) as any;
    expect(j.nextTry * 1000 - Date.now()).toBeGreaterThan(50_000);
    expect((await info(s.sendId)).nextTry).toBe(j.nextTry);

    const age = (ms: number) => sql(s.sendId, (q) => q.exec("UPDATE meta SET v = ? WHERE k = 'last_try'", String(Date.now() - ms)));
    const setFails = (n: number) => sql(s.sendId, (q) => q.exec("UPDATE meta SET v = ? WHERE k = 'fails'", String(n)));
    await age(61_000);
    expect(await fail()).toBe(403); // a minute later one more try is allowed
    expect(await fail()).toBe(429);

    // 20 failures: an hour.
    await setFails(20);
    await age(10 * 60_000);
    expect(await fail()).toBe(429);
    await age(61 * 60_000);
    expect(await fail()).toBe(403);
    // 100 failures: a day.
    await setFails(100);
    await age(23 * 3600_000);
    expect(await fail()).toBe(429);
    await age(25 * 3600_000);
    expect(await fail()).toBe(403);

    // Through all of it the send was never deleted, and the right proof works once the wait is over.
    expect(await info(s.sendId)).toMatchObject({ exists: true, viewsLeft: 3 });
    await age(25 * 3600_000);
    expect((await open(s.sendId, s.proof)).status).toBe(200);
    // A right proof clears the failure count.
    expect(await sql(s.sendId, (q) => q.exec("SELECT v FROM meta WHERE k = 'fails'").one().v)).toBe("0");
  });

  it("the last view deletes the payload before the answer, and replays are refused", async () => {
    const s = await make({ views: 2 });
    expect((await open(s.sendId, s.proof)).status).toBe(200);
    expect((await open(s.sendId, s.proof)).status).toBe(200);
    // The answer has been given: nothing of the payload or the proof check is left.
    expect(await count(s.sendId, "SELECT count(*) AS n FROM blob")).toBe(0);
    expect(await count(s.sendId, "SELECT count(*) AS n FROM meta WHERE k IN ('open_hash','argon')")).toBe(0);
    expect(await info(s.sendId)).toMatchObject({ exists: true, opened: true });
    // Replay of the very same proof: gone.
    expect((await open(s.sendId, s.proof)).status).toBe(410);
    // Creating over the tombstone is refused too.
    const r = await call(`/v1/m/${s.mb.id}/sends`, { method: "POST", token: s.mb.token, body: await body(s.sendId, s.proof, blob()) });
    expect(r.status).toBe(409);
  });

  it("two simultaneous opens of the last view: exactly one gets the payload", async () => {
    const s = await make({ views: 1 });
    const rs = await Promise.all([open(s.sendId, s.proof), open(s.sendId, s.proof), open(s.sendId, s.proof)]);
    expect(rs.map((r) => r.status).sort()).toEqual([200, 410, 410]);
  });

  it("creating again with the same id never overwrites the first send", async () => {
    const s = await make();
    const r = await call(`/v1/m/${s.mb.id}/sends`, { method: "POST", token: s.mb.token, body: await body(s.sendId, rand(32), blob(), { views: 9 }) });
    expect(r.status).toBe(409);
    expect(await info(s.sendId)).toMatchObject({ viewsLeft: 1 });
    expect((await open(s.sendId, s.proof)).status).toBe(200);
  });

  it("expiry: an expired send is gone, and the alarm wipes everything", async () => {
    const s = await make();
    await sql(s.sendId, (q) => q.exec("UPDATE meta SET v = ? WHERE k = 'expires'", String(Date.now() - 1000)));
    expect(await info(s.sendId)).toEqual({ exists: false });
    expect((await open(s.sendId, s.proof)).status).toBe(404);

    const t = await make({ views: 1 });
    expect((await open(t.sendId, t.proof)).status).toBe(200); // tombstone
    expect(await runDurableObjectAlarm(stub(t.sendId))).toBe(true);
    expect(await count(t.sendId, "SELECT count(*) AS n FROM meta")).toBe(0);
    expect(await info(t.sendId)).toEqual({ exists: false });
  });

  it("limits: expiry window, views, 1 MiB payload, shape of the payload", async () => {
    const mb = await newMailbox();
    const now = Math.floor(Date.now() / 1000);
    const post = async (over: Record<string, unknown>, data = blob()) =>
      (await call(`/v1/m/${mb.id}/sends`, { method: "POST", token: mb.token, body: await body(b64(rand(16)), rand(32), data, over) })).status;
    expect(await post({ expires: now + 600 })).toBe(400); // under an hour
    expect(await post({ expires: now + 8 * 24 * 3600 })).toBe(400); // over 7 days
    expect(await post({ expires: now + 3600 })).toBe(201);
    expect(await post({ expires: now + 7 * 24 * 3600 })).toBe(201);
    expect(await post({ views: 0 })).toBe(400);
    expect(await post({ views: 11 })).toBe(400);
    expect(await post({ views: 10 })).toBe(201);
    expect(await post({ open_hash: "zz" })).toBe(400);
    expect(await post({ send_id: "short" })).toBe(400);
    expect(await post({}, blob({ size: MAX_BLOB }))).toBe(201); // exactly the limit, two storage chunks
    expect(await post({}, blob({ size: MAX_BLOB + 1 }))).toBe(400);
    expect(await post({}, blob({ size: 3 * 1024 * 1024 }))).toBe(413);
    const wrongMagic = blob();
    wrongMagic[0] ^= 1;
    expect(await post({}, wrongMagic)).toBe(400);
    const badCost = blob({ locked: true });
    new DataView(badCost.buffer).setUint32(28, 1024, true);
    expect(await post({}, badCost)).toBe(400);
    expect(await post({}, blob({ size: 50 }))).toBe(400);
  });

  it("a full-size payload comes back byte for byte", async () => {
    const s = await make({}, { size: MAX_BLOB });
    const r = await open(s.sendId, s.proof);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(s.blob);
  });

  it("at most 50 live sends per mailbox; deleting or finishing one frees a place", async () => {
    const mb = await newMailbox();
    const made: Made[] = [];
    for (let n = 0; n < MAX_SENDS; n++) made.push(await make({}, { mb }));
    const extra = async () =>
      (await call(`/v1/m/${mb.id}/sends`, { method: "POST", token: mb.token, body: await body(b64(rand(16)), rand(32), blob()) })).status;
    expect(await extra()).toBe(429);
    expect((await call(`/v1/m/${mb.id}/sends/${made[0].sendId}`, { method: "DELETE", token: mb.token })).status).toBe(204);
    expect(await extra()).toBe(201);
    // A send whose views are used up frees its place too.
    expect(await extra()).toBe(429);
    expect((await open(made[1].sendId, made[1].proof)).status).toBe(200);
    expect(await extra()).toBe(201);
    expect(await extra()).toBe(429);
  });

  it("the sender lists sends (with failure counts) and deletes them; others cannot", async () => {
    const s = await make({ views: 3 });
    await open(s.sendId, rand(32));
    await open(s.sendId, rand(32));
    const list = await call(`/v1/m/${s.mb.id}/sends`, { token: s.mb.token });
    expect(list.status).toBe(200);
    expect((await list.json()) as any[]).toEqual([expect.objectContaining({ id: s.sendId, viewsLeft: 3, fails: 2, opened: false })]);

    const other = await newMailbox();
    expect((await call(`/v1/m/${other.id}/sends/${s.sendId}`, { method: "DELETE", token: other.token })).status).toBe(404);
    expect((await call(`/v1/m/${s.mb.id}/sends/${s.sendId}`, { method: "DELETE", token: other.token })).status).toBe(404);
    expect(await info(s.sendId)).toMatchObject({ exists: true });

    expect((await call(`/v1/m/${s.mb.id}/sends/${s.sendId}`, { method: "DELETE", token: s.mb.token })).status).toBe(204);
    expect(await info(s.sendId)).toEqual({ exists: false });
    expect(await (await call(`/v1/m/${s.mb.id}/sends`, { token: s.mb.token })).json()).toEqual([]);
    expect((await open(s.sendId, s.proof)).status).toBe(404);
  });

  it("only a device of the mailbox can create; the internal routes are not reachable", async () => {
    const mb = await newMailbox();
    const sendId = b64(rand(16));
    const proof = rand(32);
    const data = await body(sendId, proof, blob());
    expect((await call(`/v1/m/${mb.id}/sends`, { method: "POST", body: data })).status).toBe(404);
    expect((await call(`/v1/m/${mb.id}/sends`, { method: "POST", token: b64(rand(32)), body: data })).status).toBe(404);
    expect(await info(sendId)).toEqual({ exists: false });
    for (const [method, path] of [["GET", "status"], ["POST", "create"], ["POST", "delete"], ["GET", "x"]]) {
      expect((await call(`/s/${sendId}/${path}`, { method })).status, path).toBe(404);
    }
    expect((await call(`/s/${sendId}/open`, { method: "POST", body: "{" })).status).toBe(400);
    expect((await call(`/s/${sendId}/open`, { method: "POST", body: JSON.stringify({ proof: "AA" }) })).status).toBe(400);
    expect((await call(`/s/not-an-id`)).status).toBe(404);
    // Nothing was created by any of that.
    expect(await (await call(`/v1/m/${mb.id}/sends`, { token: mb.token })).json()).toEqual([]);
  });

  it("deleting the mailbox deletes its sends", async () => {
    const s = await make();
    expect((await call(`/v1/m/${s.mb.id}`, { method: "DELETE", token: s.mb.token })).status).toBe(204);
    expect(await info(s.sendId)).toEqual({ exists: false });
  });
});
