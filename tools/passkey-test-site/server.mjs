// A pretend website for trying passkeys (README.md). Accounts live in memory
// and disappear when it stops. For testing only: it has no passwords, no
// real sessions and listens on this computer alone.
//
//   node server.mjs [--port 8765] [--origin https://name.example]
//
// --origin is the address the browser shows, when something in front of this
// server adds HTTPS. Without it, it is http://localhost:PORT.

import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

import { b64, verifyAssertion, verifyRegistration } from "./verify.mjs";

const PAGES = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
  "/style.css": ["style.css", "text/css; charset=utf-8"],
};
const ALGORITHMS = [-7, -8, -257];
const LIMIT = 200; // Accounts and pending requests kept.
const CHALLENGE_MS = 5 * 60 * 1000;

export function createSite({ origin }) {
  const rpId = new URL(origin).hostname;
  const accounts = new Map(); // name -> { handle, passkeys: [] }
  const pending = new Map(); // request id -> what was asked

  const remember = (value) => {
    for (const [id, p] of pending) if (Date.now() - p.at > CHALLENGE_MS || pending.size >= LIMIT) pending.delete(id);
    const id = b64(randomBytes(12));
    pending.set(id, { ...value, at: Date.now() });
    return id;
  };
  // Each challenge answers once.
  const take = (id, kind) => {
    const p = pending.get(id);
    pending.delete(id);
    if (!p || p.kind !== kind || Date.now() - p.at > CHALLENGE_MS) throw new Error("that request expired; start again");
    return p;
  };
  const cleanName = (name) => {
    const n = String(name ?? "").trim();
    if (!n || n.length > 64) throw new Error("type a username of up to 64 characters");
    return n;
  };
  const pick = (value, allowed, fallback) => (allowed.includes(value) ? value : fallback);
  const descriptors = (account) => account.passkeys.map((p) => ({ type: "public-key", id: p.id, transports: p.transports }));

  const routes = {
    "/register/options": (body) => {
      const name = cleanName(body.username);
      if (!accounts.has(name) && accounts.size >= LIMIT) throw new Error("too many test accounts; restart the server");
      const account = accounts.get(name) ?? { handle: b64(randomBytes(32)), passkeys: [] };
      accounts.set(name, account);
      const challenge = b64(randomBytes(32));
      const verification = pick(body.userVerification, ["required", "preferred", "discouraged"], "preferred");
      const request = remember({ kind: "create", name, challenge, verification });
      return {
        request,
        publicKey: {
          challenge,
          rp: { id: rpId, name: "Passkey test site" },
          user: { id: account.handle, name, displayName: name },
          pubKeyCredParams: ALGORITHMS.map((alg) => ({ type: "public-key", alg })),
          timeout: CHALLENGE_MS,
          attestation: "none",
          authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: verification },
          excludeCredentials: body.exclude === false ? [] : descriptors(account),
        },
      };
    },
    "/register/verify": (body) => {
      const p = take(body.request, "create");
      const account = accounts.get(p.name);
      const result = verifyRegistration(body.credential ?? {}, {
        challenge: p.challenge,
        origin,
        rpId,
        requireVerification: p.verification === "required",
        algorithms: ALGORITHMS,
      });
      if (result.ok) {
        const transports = Array.isArray(body.credential.transports) ? body.credential.transports.slice(0, 8).map(String) : [];
        account.passkeys.push({ ...result.credential, userHandle: account.handle, transports, created: new Date().toISOString() });
      }
      return { ok: result.ok, checks: result.checks, username: p.name };
    },
    "/login/options": (body) => {
      const name = String(body.username ?? "").trim();
      const account = name ? accounts.get(name) : undefined;
      if (name && !account?.passkeys.length) throw new Error(`no passkey is registered here for ${name}`);
      const challenge = b64(randomBytes(32));
      const verification = pick(body.userVerification, ["required", "preferred", "discouraged"], "preferred");
      const request = remember({ kind: "get", name, challenge, verification });
      return {
        request,
        publicKey: {
          challenge,
          rpId,
          timeout: CHALLENGE_MS,
          userVerification: verification,
          allowCredentials: account ? descriptors(account) : [],
        },
      };
    },
    "/login/verify": (body) => {
      const p = take(body.request, "get");
      const id = body.credential?.id;
      let owner, stored;
      for (const [name, account] of accounts) {
        const found = account.passkeys.find((k) => k.id === id);
        if (found && (!p.name || p.name === name)) [owner, stored] = [name, found];
      }
      const result = verifyAssertion(
        body.credential ?? {},
        { challenge: p.challenge, origin, rpId, requireVerification: p.verification === "required", usernameless: !p.name },
        stored,
      );
      if (result.ok) stored.signCount = result.signCount;
      return { ok: result.ok, checks: result.checks, username: result.ok ? owner : undefined };
    },
    "/accounts": () => ({
      origin,
      accounts: [...accounts]
        .filter(([, a]) => a.passkeys.length)
        .map(([name, a]) => ({ name, passkeys: a.passkeys.map((p) => ({ id: p.id, alg: p.alg, created: p.created })) })),
    }),
    "/reset": () => {
      accounts.clear();
      pending.clear();
      return { ok: true };
    },
  };

  return createServer(async (req, res) => {
    const send = (status, type, body) => {
      res.writeHead(status, {
        "content-type": type,
        "cache-control": "no-store",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        "x-content-type-options": "nosniff",
      });
      res.end(body);
    };
    const json = (status, value) => send(status, "application/json", JSON.stringify(value));
    try {
      const path = new URL(req.url, origin).pathname;
      if (req.method === "GET" && PAGES[path]) {
        const [file, type] = PAGES[path];
        return send(200, type, await readFile(new URL(`public/${file}`, import.meta.url)));
      }
      if (req.method !== "POST" || !Object.hasOwn(routes, path)) return json(404, { error: "not found" });
      // Requests from other sites' pages are refused.
      if (req.headers.origin !== origin) return json(403, { error: `open the site at ${origin}` });
      let text = "";
      for await (const chunk of req) {
        text += chunk;
        if (text.length > 64 * 1024) return json(413, { error: "too large" });
      }
      return json(200, routes[path](text ? JSON.parse(text) : {}));
    } catch (e) {
      return json(400, { error: e.message });
    }
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const arg = (name) => {
    const i = process.argv.indexOf(name);
    return i > 0 ? process.argv[i + 1] : undefined;
  };
  const port = Number(arg("--port") ?? 8765);
  const origin = new URL(arg("--origin") ?? `http://localhost:${port}`).origin;
  createSite({ origin }).listen(port, "127.0.0.1", () => {
    console.log(`Passkey test site: open ${origin}  (Ctrl+C to stop)`);
  });
}
