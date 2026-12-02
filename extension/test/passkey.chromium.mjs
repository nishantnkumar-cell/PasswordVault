// Chromium (so Chrome and Edge) check of the passkey wiring: with passkeys
// turned on, a page's navigator.credentials.create reaches the native host.
// The host here is a stand-in that logs what it got and says vaultd is not
// running, so the request then goes back to the browser.
// Needs playwright-core and its Chromium:
//   PLAYWRIGHT_CORE=/path/to/playwright-core node test/passkey.chromium.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_CORE || "playwright-core");
const source = fileURLToPath(new URL("..", import.meta.url));
const work = mkdtempSync(join(tmpdir(), "sv-chromium-"));

// The extension, with access to websites given up front: Chromium shows its
// own dialog for optional access, which a test cannot answer.
const ext = join(work, "ext");
cpSync(source, ext, { recursive: true, filter: (p) => !p.includes("node_modules") && !p.includes("/test") });
const manifest = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
manifest.host_permissions = manifest.optional_host_permissions;
delete manifest.optional_host_permissions;
writeFileSync(join(ext, "manifest.json"), JSON.stringify(manifest));

// An unpacked extension's ID comes from its path.
const id = [...createHash("sha256").update(ext).digest("hex").slice(0, 32)]
  .map((c) => String.fromCharCode(97 + parseInt(c, 16)))
  .join("");

// The stand-in native host.
const log = join(work, "host.log");
const hostScript = join(work, "host.mjs");
writeFileSync(
  hostScript,
  `#!/usr/bin/env node
import { appendFileSync } from "node:fs";
const chunks = [];
process.stdin.on("data", (d) => {
  chunks.push(d);
  const b = Buffer.concat(chunks);
  if (b.length < 4) return;
  const n = b.readUInt32LE(0);
  if (b.length < 4 + n) return;
  appendFileSync(${JSON.stringify(log)}, b.subarray(4, 4 + n).toString() + "\\n");
  const out = Buffer.from(JSON.stringify({ ok: false, error: "vaultd is not running" }));
  const head = Buffer.alloc(4);
  head.writeUInt32LE(out.length);
  process.stdout.write(Buffer.concat([head, out]), () => process.exit(0));
});
`,
);
chmodSync(hostScript, 0o755);
const hostsDir = join(homedir(), ".config", "chromium", "NativeMessagingHosts");
mkdirSync(hostsDir, { recursive: true });
const hostManifest = join(hostsDir, "dev.passwordvault.host.json");
const before = existsSync(hostManifest) ? readFileSync(hostManifest) : null;
writeFileSync(
  hostManifest,
  JSON.stringify({ name: "dev.passwordvault.host", description: "test", path: hostScript, type: "stdio", allowed_origins: [`chrome-extension://${id}/`] }),
);

// Chromium also reads hosts from the profile it runs with.
const profileHosts = join(work, "profile", "NativeMessagingHosts");
mkdirSync(profileHosts, { recursive: true });
writeFileSync(join(profileHosts, "dev.passwordvault.host.json"), readFileSync(hostManifest));

const page = `<!doctype html><title>Shop</title><script>
window.tryCreate = () => Promise.race([
  navigator.credentials.create({ publicKey: { rp: { name: "Shop" }, user: { id: new Uint8Array(8), name: "alex@example.com", displayName: "Alex Example" }, challenge: new Uint8Array(32), pubKeyCredParams: [{ type: "public-key", alg: -7 }] } }).then(() => "made", (e) => e.name),
  new Promise((r) => setTimeout(() => r("browser prompt"), 3000)),
]);
</script>`;
const server = createServer((req, res) => res.end(page));
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const url = `http://localhost:${server.address().port}/`;

const ctx = await chromium.launchPersistentContext(join(work, "profile"), {
  // Full Chromium in its new headless mode: the headless shell has no extensions.
  channel: "chromium",
  headless: true,
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
});
try {
  let [worker] = ctx.serviceWorkers();
  worker ??= await ctx.waitForEvent("serviceworker");
  assert.ok(worker.url().startsWith(`chrome-extension://${id}/`), `extension ID ${worker.url()}`);

  // Turn passkeys on, as the Settings switch does.
  const settings = await ctx.newPage();
  await settings.goto(`chrome-extension://${id}/popup.html`);
  await settings.evaluate(() => chrome.storage.local.set({ features: { suggestions: false, save: false, passkeys: true }, migrated: true }));
  await settings.waitForTimeout(1000);

  const tab = await ctx.newPage();
  await tab.goto(url);
  const hooked = await tab.evaluate(() => String(navigator.credentials.create).includes("forBrowser"));
  assert.ok(hooked, "the passkey page script runs in the page");
  const answer = await tab.evaluate(() => window.tryCreate());
  const asked = existsSync(log) ? readFileSync(log, "utf8") : "";
  assert.match(asked, /"type":"passkeyCreate"/, "the request reached the native host");
  assert.match(asked, new RegExp(`"origin":"${url.slice(0, -1)}"`), "with the page's origin from the browser");
  console.log(`passkey request reached the host from ${url}; then left to the browser (${answer})`);
} finally {
  await ctx.close();
  server.close();
  if (before) writeFileSync(hostManifest, before);
  else rmSync(hostManifest, { force: true });
  rmSync(work, { recursive: true, force: true });
}
