// Phishing warnings: the pure decisions in lib/policy.js, when the page
// helper checks a typed password (lib/reuse-guard.js), and the background
// script itself with a stand-in browser and vault host. Warnings go only to
// the toolbar badge, the popup and a notification; the page helper's answer
// never depends on what vaultd said, and nothing is put into the page.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

import { featureSettings, pageWarningText, reuseLimiter, reuseWarningText } from "../lib/policy.js";

test("phishing warnings are on by default, the rest off", () => {
  assert.deepEqual(featureSettings(undefined), { suggestions: false, save: false, passkeys: false, warnings: true });
  assert.equal(featureSettings({ warnings: false }).warnings, false);
  assert.equal(featureSettings({ save: true }).warnings, true);
});

test("warnings name the real site", () => {
  const w = pageWarningText({ kind: "lookalike", saved: "paypal.com", why: "confusable", alsoSaved: false });
  assert.equal(w.title, "This is not paypal.com");
  assert.match(w.body, /looks like paypal\.com/);
  assert.match(w.body, /will not fill/);
  const pair = pageWarningText({ kind: "lookalike", saved: "paypal.com", why: "confusable", alsoSaved: true });
  assert.match(pair.body, /logins for this site and for paypal\.com/);
  for (const kind of ["mixedScript", "ipAddress", "notHttps"]) assert.ok(pageWarningText({ kind }).title, kind);
  assert.equal(pageWarningText(null), null);
  assert.equal(pageWarningText({ kind: "unknown" }), null);
  assert.match(reuseWarningText("paypal.com").body, /^This is your password for paypal\.com\. Is this really paypal\.com\?/);
});

test("reuse checks are limited per origin, with an overall cap", () => {
  const allow = reuseLimiter({ max: 2, overall: 4, windowMs: 60_000, gapMs: 1000 });
  const evil = "https://evil.example";
  assert.ok(allow(evil, 0));
  assert.ok(!allow(evil, 500), "too soon");
  assert.ok(allow("https://a.example", 500), "another origin is not held up");
  assert.ok(allow(evil, 1500));
  assert.ok(!allow(evil, 3000), "that origin is used up");
  assert.ok(allow("https://b.example", 3000));
  assert.ok(!allow("https://c.example", 3000), "four in all");
  assert.ok(allow(evil, 61_000), "the window moved on");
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
  // A field that counts how often its value is read.
  const field = () => {
    let value = "";
    const f = { reads: 0 };
    Object.defineProperty(f, "value", {
      get: () => (f.reads++, value),
      set: (v) => (value = v),
    });
    return f;
  };
  const user = (f, value, inputType = "insertText") => {
    f.value = value;
    onInput({ isTrusted: true, inputType }, f);
  };
  return { onInput, sent, advance, user, field };
}

test("only the user's own typing is checked, once they stop", () => {
  const g = guard();
  const f = g.field();
  // A page script's event (not trusted) is ignored.
  f.value = "pageguess1";
  g.onInput({ isTrusted: false, inputType: "insertText" }, f);
  g.advance(5000);
  assert.deepEqual(g.sent, []);
  assert.equal(f.reads, 0, "not even read");
  // Typing: one check after the user stops.
  for (const v of ["h", "hu", "hun", "hunt", "hunte", "hunter", "hunter2"]) {
    g.user(f, v);
    g.advance(100);
  }
  assert.deepEqual(g.sent, []);
  g.advance(800);
  assert.deepEqual(g.sent, ["hunter2"]);
  // Pasting counts too.
  g.advance(5000);
  g.user(f, "pasted-secret", "insertFromPaste");
  g.advance(800);
  assert.deepEqual(g.sent.at(-1), "pasted-secret");
});

// This proves only that the field is read once, in the handler: a page's
// own capture listener that runs first can still change the value before
// that read. What keeps the check from being a guessing tool is that the
// page can observe nothing that depends on its answer (tests below).
test("the value is read once, in the trusted event's handler, not later", () => {
  const g = guard();
  const f = g.field();
  g.user(f, "typed-by-user");
  const reads = f.reads;
  f.value = "changed-later";
  g.advance(1000);
  assert.deepEqual(g.sent, ["typed-by-user"], "the value read in the handler");
  assert.equal(f.reads, reads, "no read after the event");
});

test("short values, too many checks and checks too close together", () => {
  const g = guard({ maxPerPage: 2, minGapMs: 3000 });
  const f = g.field();
  g.user(f, "short");
  g.advance(1000);
  assert.deepEqual(g.sent, [], "under six characters");
  g.user(f, "first-value");
  g.advance(800);
  g.user(f, "second-value");
  g.advance(800);
  assert.deepEqual(g.sent, ["first-value"], "waits out the gap");
  g.advance(3000);
  assert.deepEqual(g.sent, ["first-value", "second-value"]);
  g.user(f, "third-value");
  g.advance(10_000);
  assert.equal(g.sent.length, 2, "at most two per page");
});

// --- The background script, with a stand-in browser and host -------------

async function background({ check, reused, access = true, notify = true }) {
  const listeners = [];
  const committed = [];
  const asked = [];
  const intoPages = [];
  const badges = [];
  const notes = [];
  const store = { features: { suggestions: false, save: false, passkeys: false, warnings: true }, migrated: true };
  const event = () => ({ addListener: () => {} });
  const tabs = new Map();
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
    permissions: { onAdded: event(), onRemoved: event(), contains: async (q) => (q.permissions ? notify : access) },
    storage: { onChanged: event(), local: { get: async () => store, set: async () => {} } },
    tabs: {
      onRemoved: event(),
      get: async (id) => tabs.get(id),
      query: async () => [...tabs.values()].slice(0, 1),
      sendMessage: async (...a) => intoPages.push(["message", a]),
    },
    scripting: { executeScript: async (...a) => (intoPages.push(["script", a]), []) },
    webNavigation: { onCommitted: { addListener: (f) => committed.push(f) } },
    action: {
      setBadgeText: async (b) => badges.push(b),
      setBadgeBackgroundColor: async () => {},
    },
    notifications: { create: async (id, n) => notes.push(n) },
    commands: { onCommand: event() },
  };
  await import(`../background.js?${Math.random()}`);
  const send = (msg, sender) =>
    new Promise((resolve) => {
      for (const f of listeners) {
        if (f(msg, sender, resolve)) return;
      }
      resolve(undefined);
    });
  const navigate = async (tab) => {
    tabs.set(tab.id, tab);
    for (const f of committed) await f({ tabId: tab.id, frameId: 0, url: tab.url });
  };
  const settle = () => new Promise((r) => setTimeout(r, 20));
  return { send, navigate, settle, asked, intoPages, badges, notes };
}

const tab = { id: 7, url: "https://paypa1.com/signin" };
const helper = { id: "ext", tab, frameId: 0, url: tab.url };
const popup = { id: "ext", url: "chrome-extension://ext/popup.html" };

test("a flagged page gets the badge, a notification and the popup banner, and nothing in the page", async () => {
  const bg = await background({
    check: { kind: "lookalike", saved: "paypal.com", why: "confusable", alsoSaved: false },
    reused: "paypal.com",
  });
  await bg.navigate(tab);
  assert.deepEqual(
    bg.asked.find((m) => m.type === "check"),
    { type: "check", origin: "https://paypa1.com" },
    "the page is described by its origin from the browser's own data",
  );
  assert.deepEqual(bg.badges.at(-1), { tabId: 7, text: "!" });
  assert.equal(bg.notes.length, 1);
  assert.match(bg.notes[0].title, /This is not paypal\.com/);
  // The same page again: no second notification.
  await bg.navigate(tab);
  assert.equal(bg.notes.length, 1);

  const list = await bg.send({ type: "list" }, popup);
  assert.equal(list.warning.title, "This is not paypal.com");
  assert.equal(list.reuse, null);

  // The user types a password saved for paypal.com: the helper's answer is
  // the same as for any other password.
  const answer = await bg.send({ type: "typed", secret: "q".repeat(14) }, helper);
  assert.deepEqual(answer, { ok: true });
  await bg.settle();
  assert.deepEqual(bg.asked.at(-1), { type: "reuse", origin: "https://paypa1.com", secret: "q".repeat(14) });
  assert.equal(bg.notes.length, 2);
  assert.match(bg.notes[1].message, /This is your password for paypal\.com\. Is this really paypal\.com\?/);
  const after = await bg.send({ type: "list" }, popup);
  assert.match(after.reuse.body, /^This is your password for paypal\.com/);

  // Focus on a login field asks nothing of vaultd about phishing.
  const before = bg.asked.length;
  assert.deepEqual(await bg.send({ type: "focus" }, helper), { ok: true, show: false });
  assert.equal(bg.asked.length, before);
  // And the background script never wrote into the page.
  assert.deepEqual(bg.intoPages, []);
});

test("the helper's answer to a typed password is the same whatever vaultd says", async () => {
  const quiet = await background({ check: null, reused: null });
  const other = { id: 9, url: "https://example.net/" };
  await quiet.navigate(other);
  const sender = { id: "ext", tab: other, frameId: 0, url: other.url };
  assert.deepEqual(await quiet.send({ type: "typed", secret: "q".repeat(14) }, sender), { ok: true });
  await quiet.settle();
  assert.equal(quiet.notes.length, 0);
  assert.deepEqual(quiet.badges.at(-1), { tabId: 9, text: "" });
  // Over the limit: still the same answer, and vaultd is not asked.
  const asked = quiet.asked.length;
  assert.deepEqual(await quiet.send({ type: "typed", secret: "q".repeat(14) }, sender), { ok: true });
  await quiet.settle();
  assert.equal(quiet.asked.length, asked);
});

const lookalike = { kind: "lookalike", saved: "paypal.com", why: "confusable", alsoSaved: false };

test("without access to websites nothing is sent to vaultd or notified", async () => {
  const bg = await background({ check: lookalike, reused: "paypal.com", access: false });
  await bg.navigate(tab);
  assert.deepEqual(bg.asked, []);
  assert.equal(bg.notes.length, 0);
  assert.ok(!bg.badges.some((b) => b.text === "!"));
});

test("without the notifications permission the badge still warns", async () => {
  const bg = await background({ check: lookalike, reused: null, notify: false });
  await bg.navigate(tab);
  assert.deepEqual(bg.badges.at(-1), { tabId: 7, text: "!" });
  assert.equal(bg.notes.length, 0);
});

test("one tab cannot use up the page checks of the others", async () => {
  const bg = await background({ check: null, reused: null });
  for (let i = 0; i < 30; i++) await bg.navigate({ id: 3, url: `https://s${i}.redirect.example/` });
  const checks = () => bg.asked.filter((m) => m.type === "check").length;
  assert.equal(checks(), 20, "at most 20 a minute for one tab");
  await bg.navigate({ id: 4, url: "https://other.example/" });
  assert.equal(checks(), 21, "another tab is still checked");
});
