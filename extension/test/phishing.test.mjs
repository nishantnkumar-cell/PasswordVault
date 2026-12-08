// Phishing warnings: the pure decisions in lib/policy.js, when the page
// helper checks a typed password (lib/reuse-guard.js), and the background
// script itself with a stand-in browser and vault host: the page helper is
// told only to open the warning, never which site, and only the extension's
// own warn.html gets the words.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

import { featureSettings, pageOf, pageWarningText, reuseLimiter, reuseWarningText } from "../lib/policy.js";

test("phishing warnings are on by default, the rest off", () => {
  assert.deepEqual(featureSettings(undefined), { suggestions: false, save: false, passkeys: false, warnings: true });
  assert.equal(featureSettings({ warnings: false }).warnings, false);
  assert.equal(featureSettings({ save: true }).warnings, true);
});

test("the page is described from the browser's URL", () => {
  assert.deepEqual(pageOf("https://paypal.com.evil.example/www.paypal.com/x?y=1#z"), {
    origin: "https://paypal.com.evil.example",
    path: "/www.paypal.com/x",
  });
  assert.equal(pageOf("chrome://settings"), null);
});

test("warnings name the real site", () => {
  const w = pageWarningText({ kind: "lookalike", saved: "paypal.com", why: "confusable" });
  assert.equal(w.title, "This is not paypal.com");
  assert.match(w.body, /looks like paypal\.com/);
  assert.match(w.body, /will not fill/);
  for (const kind of ["mixedScript", "ipAddress", "notHttps"]) assert.ok(pageWarningText({ kind }).title, kind);
  assert.equal(pageWarningText(null), null);
  assert.equal(pageWarningText({ kind: "unknown" }), null);
  assert.match(reuseWarningText("paypal.com").body, /^This is your password for paypal\.com\. Is this really paypal\.com\?/);
});

test("reuse checks are limited per tab", () => {
  const allow = reuseLimiter({ max: 3, windowMs: 60_000, gapMs: 1000 });
  assert.ok(allow(1, 0));
  assert.ok(!allow(1, 500), "too soon");
  assert.ok(allow(2, 500), "another tab");
  assert.ok(allow(1, 1500));
  assert.ok(allow(1, 3000));
  assert.ok(!allow(1, 5000), "too many in the window");
  assert.ok(allow(1, 61_000), "the window moved on");
});

// --- lib/reuse-guard.js in a sandbox, with a clock we move by hand --------

function guard(options = {}) {
  const ctx = vm.createContext({});
  vm.runInContext(readFileSync(new URL("../lib/reuse-guard.js", import.meta.url), "utf8"), ctx);
  let t = 0;
  let timers = [];
  const sent = [];
  const onInput = ctx.__secretVaultReuse.makeReuseGuard({
    send: (s) => sent.push(s),
    now: () => t,
    setTimer: (f, ms) => {
      const timer = { f, at: t + ms };
      timers.push(timer);
      return timer;
    },
    clearTimer: (timer) => (timers = timers.filter((x) => x !== timer)),
    ...options,
  });
  const advance = (ms) => {
    t += ms;
    for (;;) {
      const due = timers.filter((x) => x.at <= t).sort((a, b) => a.at - b.at)[0];
      if (!due) break;
      timers = timers.filter((x) => x !== due);
      due.f();
    }
  };
  const user = (field, value, inputType = "insertText") => {
    field.value = value;
    onInput({ isTrusted: true, inputType }, field);
  };
  return { onInput, sent, advance, user };
}

test("only the user's own typing is checked, once they stop", () => {
  const g = guard();
  const field = { value: "" };
  // A page script's event (not trusted) is ignored.
  field.value = "pageguess1";
  g.onInput({ isTrusted: false, inputType: "insertText" }, field);
  g.advance(5000);
  assert.deepEqual(g.sent, []);
  // Typing: one check after the user stops.
  for (const v of ["h", "hu", "hun", "hunt", "hunte", "hunter", "hunter2"]) {
    g.user(field, v);
    g.advance(100);
  }
  assert.deepEqual(g.sent, []);
  g.advance(800);
  assert.deepEqual(g.sent, ["hunter2"]);
  // Pasting counts too.
  g.advance(5000);
  g.user(field, "pasted-secret", "insertFromPaste");
  g.advance(800);
  assert.deepEqual(g.sent.at(-1), "pasted-secret");
});

test("a value the page changed after the user typed is not checked", () => {
  const g = guard();
  const field = { value: "" };
  g.user(field, "typed-by-user");
  field.value = "set-by-the-page";
  g.advance(1000);
  assert.deepEqual(g.sent, []);
});

test("short values, too many checks and checks too close together", () => {
  const g = guard({ maxPerPage: 2, minGapMs: 3000 });
  const field = { value: "" };
  g.user(field, "short");
  g.advance(1000);
  assert.deepEqual(g.sent, [], "under six characters");
  g.user(field, "first-value");
  g.advance(800);
  g.user(field, "second-value");
  g.advance(800);
  assert.deepEqual(g.sent, ["first-value"], "waits out the gap");
  g.advance(3000);
  assert.deepEqual(g.sent, ["first-value", "second-value"]);
  g.user(field, "third-value");
  g.advance(10_000);
  assert.equal(g.sent.length, 2, "at most two per page");
});

// --- The background script, with a stand-in browser and host -------------

async function background({ check, reused }) {
  const listeners = [];
  const asked = [];
  const sentToTabs = [];
  const store = { features: { suggestions: false, save: false, passkeys: false, warnings: true }, migrated: true };
  const event = () => ({ addListener: () => {} });
  globalThis.chrome = {
    runtime: {
      id: "ext",
      getURL: (p) => `chrome-extension://ext/${p}`,
      onMessage: { addListener: (f) => listeners.push(f) },
      onInstalled: event(),
      onStartup: event(),
      sendNativeMessage: async (_, msg) => {
        asked.push(msg);
        if (msg.type === "status") return { ok: true, unlocked: true };
        if (msg.type === "check") return { ok: true, warning: check };
        if (msg.type === "reuse") return { ok: true, site: reused };
        if (msg.type === "find") return { ok: true, items: [] };
        return { ok: false, error: "unexpected" };
      },
    },
    permissions: { onAdded: event(), onRemoved: event(), contains: async () => true },
    storage: { onChanged: event(), local: { get: async () => store, set: async () => {} } },
    tabs: { onRemoved: event(), sendMessage: async (...a) => sentToTabs.push(a) },
    commands: { onCommand: event() },
  };
  await import(`../background.js?${Math.random()}`);
  const send = (msg, sender) =>
    new Promise((resolve) => {
      let answered = false;
      for (const f of listeners) {
        if (f(msg, sender, (r) => ((answered = true), resolve(r)))) return;
      }
      if (!answered) resolve(undefined);
    });
  return { send, asked, sentToTabs };
}

const tab = { id: 7, url: "https://paypa1.com/signin" };
const helper = { id: "ext", tab, frameId: 0, url: tab.url };
const panel = { id: "ext", tab, frameId: 3, url: "chrome-extension://ext/warn.html" };

test("the page helper learns only that there is a warning, never the site", async () => {
  const bg = await background({ check: { kind: "lookalike", saved: "paypal.com", why: "confusable" }, reused: "paypal.com" });
  const focus = await bg.send({ type: "focus" }, helper);
  assert.deepEqual(focus, { ok: true, show: false, warn: true });
  assert.deepEqual(
    bg.asked.find((m) => m.type === "check"),
    { type: "check", origin: "https://paypa1.com", path: "/signin" },
    "the page is described from the browser's tab data",
  );
  const details = await bg.send({ type: "details" }, panel);
  assert.equal(details.title, "This is not paypal.com");
  assert.equal(details.site, "paypal.com");

  const typed = "q".repeat(14);
  const answer = await bg.send({ type: "typed", secret: typed }, helper);
  assert.deepEqual(answer, { ok: true, warn: true });
  assert.ok(!JSON.stringify(answer).includes("paypal"), "the helper's answer names no site");
  assert.deepEqual(bg.asked.at(-1), { type: "reuse", origin: "https://paypa1.com", secret: typed });
  const reuse = await bg.send({ type: "details" }, panel);
  assert.match(reuse.body, /^This is your password for paypal\.com\. Is this really paypal\.com\?/);
  assert.equal(reuse.site, null);

  // A page cannot ask for the details as if it were the panel.
  const fromPage = await bg.send({ type: "details" }, { id: "ext", tab, frameId: 0, url: tab.url });
  assert.equal(fromPage, undefined);
  // Nor ask again at once: the background's own limit.
  assert.deepEqual(await bg.send({ type: "typed", secret: typed }, helper), { ok: true, warn: false });
});

test("no warning, no frame", async () => {
  const bg = await background({ check: null, reused: null });
  const other = { ...helper, tab: { id: 9, url: "https://example.net/" }, url: "https://example.net/" };
  assert.deepEqual(await bg.send({ type: "focus" }, other), { ok: true, show: false });
  assert.deepEqual(await bg.send({ type: "typed", secret: "q".repeat(14) }, other), { ok: true, warn: false });
});
