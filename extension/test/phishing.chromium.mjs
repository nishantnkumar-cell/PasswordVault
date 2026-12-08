// Chromium check that a page cannot read Secret Vault's phishing warnings.
// The stand-in native host says the page is a lookalike of paypal.com and
// that any typed password is the one saved for paypal.com. The warning
// appears in the extension's own frame; the page sees an iframe but cannot
// read a word of it, and a value the page sets itself is never checked.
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
// that holds a login for paypal.com.
const log = join(work, "host.log");
const hostScript = join(work, "host.mjs");
writeFileSync(
  hostScript,
  `#!/usr/bin/env node
import { appendFileSync } from "node:fs";
const answers = {
  status: { ok: true, paired: true, initialized: true, unlocked: true },
  check: { ok: true, warning: { kind: "lookalike", saved: "paypal.com", why: "confusable" } },
  reuse: { ok: true, site: "paypal.com" },
  find: { ok: true, items: [] },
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

const page = `<!doctype html><title>Sign in</title>
<form><input name="user" autocomplete="username"><input id="pw" type="password" name="pw"></form>
<script>
// Everything this page could find out about the warning.
window.snoop = () => {
  const frames = [...document.querySelectorAll("iframe")];
  return frames.map((f) => {
    let doc = "unreadable";
    try { doc = f.contentDocument ? f.contentDocument.body.innerText : "unreadable"; } catch { doc = "unreadable"; }
    let win = "unreadable";
    try { win = String(f.contentWindow.document.body.innerText); } catch { win = "unreadable"; }
    return { doc, win, src: f.src, text: document.documentElement.innerText, html: document.documentElement.outerHTML };
  });
};
</script>`;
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

  // Only the phishing warnings on (their default), as a fresh install with
  // access given.
  const settings = await ctx.newPage();
  await settings.goto(`chrome-extension://${id}/popup.html`);
  await settings.evaluate(() =>
    chrome.storage.local.set({ features: { suggestions: false, save: false, passkeys: false, warnings: true }, migrated: true }),
  );
  await settings.waitForTimeout(1000);

  const tab = await ctx.newPage();
  await tab.goto(url);

  const checkUnreadable = async (what) => {
    const seen = await tab.evaluate(() => window.snoop());
    assert.equal(seen.length, 1, `${what}: one frame`);
    for (const s of seen) {
      assert.equal(s.doc, "unreadable", `${what}: the frame's document`);
      assert.equal(s.win, "unreadable", `${what}: the frame's window`);
      assert.ok(!s.text.includes("paypal") && !s.html.includes("paypal"), `${what}: the page's own text`);
      assert.ok(!s.src.includes("paypal"), `${what}: the frame's address`);
    }
  };
  const warnFrame = async () => {
    await tab.waitForSelector("iframe", { timeout: 10000 });
    const f = tab.frames().find((x) => x.url().endsWith("/warn.html"));
    assert.ok(f, "the warning is the extension's warn.html");
    await f.waitForFunction(() => document.getElementById("body").textContent.length > 0);
    return f;
  };

  // The page is a lookalike: the warning appears when a login field gets the focus.
  await tab.click("#pw");
  const lookalike = await warnFrame();
  assert.match(await lookalike.textContent("#title"), /This is not paypal\.com/);
  await checkUnreadable("lookalike warning");
  await lookalike.click("#close");
  await tab.waitForFunction(() => !document.querySelector("iframe"));

  // A value the page sets itself, even with an input event, is never checked.
  await tab.evaluate(() => {
    const pw = document.getElementById("pw");
    pw.value = "set-by-the-page";
    pw.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: "e" }));
  });
  await tab.waitForTimeout(2000);
  assert.ok(!asked().includes("reuse"), "the page's own value reached the vault");

  // The user types a password saved for paypal.com: the warning names it,
  // in the frame only.
  await tab.fill("#pw", "");
  await tab.focus("#pw");
  await tab.keyboard.type("typed-by-the-user", { delay: 20 });
  const reuse = await warnFrame();
  assert.match(await reuse.textContent("#body"), /This is your password for paypal\.com\. Is this really paypal\.com\?/);
  assert.ok(asked().includes("reuse"), "the typed password was checked");
  await checkUnreadable("reuse warning");
  console.log("the page saw both warnings' frames but could read neither");
} finally {
  await ctx.close();
  server.close();
  if (before) writeFileSync(hostManifest, before);
  else rmSync(hostManifest, { force: true });
  rmSync(work, { recursive: true, force: true });
}
