// Chromium check that a page can learn nothing from Secret Vault's phishing
// warnings. The stand-in native host says the page is a lookalike of
// paypal.com and that any typed password is the one saved for paypal.com.
// The warnings must appear on the toolbar button (and in the popup and a
// notification), while the page's DOM never changes; and a page script's
// own focus and input events (isTrusted false) must trigger nothing at all.
// Needs playwright-core and its Chromium:
//   PLAYWRIGHT_CORE=/path/to/playwright-core node test/phishing.chromium.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_CORE || "playwright-core");
const source = fileURLToPath(new URL("..", import.meta.url));
const work = mkdtempSync(join(tmpdir(), "sv-phishing-"));

// The extension, with access to websites given up front (as in
// passkey.chromium.mjs: a test cannot answer Chromium's own dialog).
const ext = join(work, "ext");
cpSync(source, ext, { recursive: true, filter: (p) => !p.includes("node_modules") && !p.includes("/test") });
const manifest = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
manifest.host_permissions = manifest.optional_host_permissions;
delete manifest.optional_host_permissions;
writeFileSync(join(ext, "manifest.json"), JSON.stringify(manifest));
const id = [...createHash("sha256").update(ext).digest("hex").slice(0, 32)]
  .map((c) => String.fromCharCode(97 + parseInt(c, 16)))
  .join("");

// The stand-in native host: logs each message type, answers as a vault
// that holds a login for paypal.com (and one for this page, so that
// suggestions would show if a focus reached it).
const log = join(work, "host.log");
const hostScript = join(work, "host.mjs");
writeFileSync(
  hostScript,
  `#!/usr/bin/env node
import { appendFileSync } from "node:fs";
const answers = {
  status: { ok: true, paired: true, initialized: true, unlocked: true },
  check: { ok: true, warning: { kind: "lookalike", saved: "paypal.com", why: "confusable", alsoSaved: false } },
  reuse: { ok: true, site: "paypal.com" },
  find: { ok: true, items: [{ id: "00112233445566778899aabbccddeeff", kind: "login", title: "Here", subtitle: "me" }] },
};
const chunks = [];
process.stdin.on("data", (d) => {
  chunks.push(d);
  const b = Buffer.concat(chunks);
  if (b.length < 4) return;
  const n = b.readUInt32LE(0);
  if (b.length < 4 + n) return;
  const msg = JSON.parse(b.subarray(4, 4 + n).toString());
  appendFileSync(${JSON.stringify(log)}, msg.type + "\\n");
  const out = Buffer.from(JSON.stringify(answers[msg.type] ?? { ok: false, error: "vaultd is not running" }));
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
const profileHosts = join(work, "profile", "NativeMessagingHosts");
mkdirSync(profileHosts, { recursive: true });
writeFileSync(join(profileHosts, "dev.passwordvault.host.json"), readFileSync(hostManifest));

// The page records every change to its DOM after it has loaded.
const page = `<!doctype html><title>Sign in</title>
<script>
window.changes = [];
// Once the page itself is built: every later change is someone else's.
addEventListener("DOMContentLoaded", () =>
  new MutationObserver((list) => {
    for (const m of list) window.changes.push(m.type + " " + (m.target.nodeName || ""));
  }).observe(document, { subtree: true, childList: true, attributes: true, characterData: true }),
);
</script>
<form><input name="user" autocomplete="username"><input id="pw" type="password" name="pw"></form>`;
const server = createServer((req, res) => res.end(page));
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const url = `http://localhost:${server.address().port}/signin`;
const asked = () => (existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : []);

const ctx = await chromium.launchPersistentContext(join(work, "profile"), {
  channel: "chromium",
  headless: true,
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
});
try {
  let [worker] = ctx.serviceWorkers();
  worker ??= await ctx.waitForEvent("serviceworker");
  assert.ok(worker.url().startsWith(`chrome-extension://${id}/`), `extension ID ${worker.url()}`);
  const settings = await ctx.newPage();
  await settings.goto(`chrome-extension://${id}/popup.html`);
  const setFeatures = async (features) => {
    await settings.evaluate((f) => chrome.storage.local.set({ features: f, migrated: true }), features);
    await settings.waitForTimeout(1000);
  };
  const badge = () =>
    worker.evaluate(async (u) => {
      const [t] = await chrome.tabs.query({ url: u });
      return t ? chrome.action.getBadgeText({ tabId: t.id }) : null;
    }, url);
  const changes = (tab) => tab.evaluate(() => ({ changes: window.changes, frames: document.querySelectorAll("iframe").length }));

  // 1. Suggestions and warnings on. A page script's own focus and input
  //    events (isTrusted false) reach nothing: no suggestions, no checks.
  await setFeatures({ suggestions: true, save: false, passkeys: false, warnings: true });
  const tab = await ctx.newPage();
  await tab.goto(url);
  await tab.waitForTimeout(1500);
  const quiet = asked().length;
  await tab.evaluate(() => {
    const pw = document.getElementById("pw");
    pw.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    pw.value = "set-by-the-page";
    pw.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: "e" }));
  });
  await tab.waitForTimeout(2500);
  assert.deepEqual(asked().slice(quiet), [], "a page script's events reached the vault host");
  assert.deepEqual(await changes(tab), { changes: [], frames: 0 });

  // 2. Warnings only (the default). The page is a lookalike: the toolbar
  //    button shows it as soon as the page loads; the page sees nothing.
  await setFeatures({ suggestions: false, save: false, passkeys: false, warnings: true });
  await tab.goto(url);
  await tab.waitForFunction(() => document.readyState === "complete");
  for (let i = 0; i < 50 && (await badge()) !== "!"; i++) await tab.waitForTimeout(200);
  assert.equal(await badge(), "!", "the lookalike warning is on the toolbar button");
  assert.ok(asked().includes("check"));

  // 3. The user types a password saved for paypal.com: checked, warned
  //    about outside the page, and the page's DOM still never changed.
  await tab.click("#pw");
  await tab.keyboard.type("typed-by-the-user", { delay: 20 });
  for (let i = 0; i < 50 && !asked().includes("reuse"); i++) await tab.waitForTimeout(200);
  assert.ok(asked().includes("reuse"), "the typed password was checked");
  await tab.waitForTimeout(1000);
  assert.deepEqual(await changes(tab), { changes: [], frames: 0 }, "the page saw a change");
  assert.equal(await badge(), "!");
  console.log("both warnings fired; the page's DOM never changed and its own events triggered nothing");
} finally {
  await ctx.close();
  server.close();
  if (before) writeFileSync(hostManifest, before);
  else rmSync(hostManifest, { force: true });
  rmSync(work, { recursive: true, force: true });
}
