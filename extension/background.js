// Background script: the only part of the extension that talks to the vault.
// It takes the page origin from the browser's own tab and frame data, never
// from page content, and fills only on a user gesture (the popup or the
// keyboard command), in the top frame and same-origin frames. Cards and
// addresses are filled only into the top frame of https pages, and a card
// only after the user confirms in vaultd's own window.

import {
  ACCESS_FEATURES,
  FEATURES,
  PASSKEY_REQUESTS,
  featureSettings,
  pageWarningText,
  reuseLimiter,
  reuseWarningText,
  PASSKEY_SITES,
  fromExtensionPage,
  fromPageHelper,
  sameLogin,
  crossOriginFrames,
  fillableFrames,
  framesWithOrigin,
  fromPopup,
  originOf,
  passkeyOrigin,
  passkeyReply,
} from "./lib/policy.js";
import { fillInPage, fillNewPassword } from "./lib/fill.js";

const HOST = "dev.passwordvault.host";
const api = globalThis.browser ?? globalThis.chrome;

async function host(msg) {
  try {
    return await api.runtime.sendNativeMessage(HOST, msg);
  } catch (e) {
    return { ok: false, error: `cannot reach the vault host (${e.message}); see docs/browser.md` };
  }
}

async function activeTab() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  const origin = tab && originOf(tab.url);
  if (!origin) throw new Error("this page cannot be filled");
  return { tab, origin };
}

async function inject(tabId, frameIds, expectedOrigin, item) {
  if (!frameIds.length) return 0;
  const results = await api.scripting.executeScript({
    target: { tabId, frameIds },
    func: fillInPage,
    args: [expectedOrigin, item.username, item.password],
  });
  return results.reduce((n, r) => n + (r.result || 0), 0);
}

// The item is always released for the tab's own origin; the frame origin
// only decides where it is typed, after the user confirmed that origin.
async function fill(id, frameOrigin) {
  const { tab, origin } = await activeTab();
  const item = await host({ type: "fill", id, origin });
  if (!item.ok) return item;
  const frames = await api.webNavigation.getAllFrames({ tabId: tab.id });
  if (frameOrigin) {
    try {
      const filled = await inject(tab.id, framesWithOrigin(frames, frameOrigin), frameOrigin, item);
      return filled ? { ok: true, filled } : { ok: false, error: `no visible login form in the frame from ${frameOrigin}` };
    } finally {
      await api.permissions.remove({ origins: [`${frameOrigin}/*`] }).catch(() => {});
    }
  }
  const filled = await inject(tab.id, fillableFrames(frames, origin), origin, item);
  if (filled) return { ok: true, filled };
  const others = crossOriginFrames(frames, origin);
  if (others.length) return { ok: false, crossOrigin: others, error: "no visible login form on this page itself" };
  return { ok: false, error: "no visible login form on this page" };
}

// The card and address helpers, in the extension's isolated world of the
// tab's top frame (repeat injections are harmless).
async function inPage(tabId, func, args = []) {
  await api.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["lib/form-inject.js"] });
  const [r] = await api.scripting.executeScript({ target: { tabId, frameIds: [0] }, func, args });
  return r?.result;
}

// Cards and identities to offer, if this https page has fields for them.
async function forms() {
  const { tab, origin } = await activeTab();
  if (!origin.startsWith("https:")) return { ok: true, items: [], card: false, identity: false };
  let found = { card: false, identity: false };
  try {
    found = (await inPage(tab.id, () => globalThis.__secretVault.detect())) ?? found;
  } catch {
    // A page the extension may not script.
  }
  if (!found.card && !found.identity) return { ok: true, items: [], ...found };
  const r = await host({ type: "forms", origin });
  if (!r.ok) return r;
  const items = r.items.filter((i) => (i.kind === "card" && found.card) || (i.kind === "identity" && found.identity));
  return { ok: true, items, ...found };
}

async function fillForm(kind, id) {
  const { tab, origin } = await activeTab();
  if (!origin.startsWith("https:")) return { ok: false, error: "cards and addresses are filled only on https pages" };
  const r = await host({ type: kind === "card" ? "fillCard" : "fillIdentity", id, origin });
  if (!r.ok) return r;
  const filled = await inPage(tab.id, (o, k, d) => globalThis.__secretVault.fillForm(o, k, d), [origin, kind, r.card ?? r.identity]);
  return filled ? { ok: true, filled } : { ok: false, error: `no ${kind === "card" ? "card" : "address"} fields to fill on this page` };
}

async function handle(msg) {
  switch (msg.type) {
    case "status":
      return host({ type: "status" });
    case "pair":
      return host({ type: "pair" });
    case "unlock":
      return host({ type: "unlock", password: msg.password });
    case "lock":
      return host({ type: "lock" });
    case "quickUnlock":
      return host({ type: "quickUnlock" });
    case "openApp":
      return host({ type: "openApp" });
    case "site": {
      // The page the popup is about, for its header, even when it cannot be filled.
      const [tab] = await api.tabs.query({ active: true, currentWindow: true });
      return { ok: true, origin: originOf(tab?.url) };
    }
    case "copy": {
      // A login's username or password for the clipboard: only for this site.
      const { origin } = await activeTab();
      const r = await host({ type: "fill", id: msg.id, origin });
      if (!r.ok) return r;
      return { ok: true, value: msg.field === "password" ? r.password : r.username };
    }
    case "fillNew": {
      // A generated password into this page's new-password fields.
      const { tab, origin } = await activeTab();
      if (typeof msg.password !== "string" || !msg.password) return { ok: false, error: "nothing to fill" };
      const results = await api.scripting.executeScript({
        target: { tabId: tab.id, frameIds: [0] },
        func: fillNewPassword,
        args: [origin, msg.password],
      });
      const filled = results.reduce((n, r) => n + (r.result || 0), 0);
      return filled ? { ok: true, filled } : { ok: false, error: "no password field to fill on this page" };
    }
    case "list": {
      // With what vaultd thinks of the page: a lookalike of a saved site,
      // an IP address or plain http gets a warning and no fill; and a
      // password typed here that is saved for another site.
      const { tab, origin } = await activeTab();
      const [found, warning] = await Promise.all([host({ type: "find", origin }), pageWarning(tab.url)]);
      const known = alerts.get(tab.id);
      const reuse = known?.origin === origin ? (known.reuse ?? null) : null;
      return { ...found, origin, warning: pageWarningText(warning), reuse };
    }
    case "search":
      return host({ type: "search", query: String(msg.query ?? "") });
    case "fillAny":
      return fillAny(msg.id);
    case "settings":
      return { ok: true, ...(await settings()) };
    case "setFeature":
      return setFeature(msg.feature, msg.on === true);
    case "fill":
      return fill(msg.id);
    case "fillFrame":
      return fill(msg.id, msg.frameOrigin);
    case "totp": {
      const { origin } = await activeTab();
      return host({ type: "totp", id: msg.id, origin });
    }
    case "forms":
      return forms();
    case "fillCard":
      return fillForm("card", msg.id);
    case "fillIdentity":
      return fillForm("identity", msg.id);
    case "generate":
      return host({
        type: "generate",
        length: Number.isInteger(msg.length) ? msg.length : 24,
        words: Number.isInteger(msg.words) ? msg.words : 3,
        style: ["random", "words", "apple"].includes(msg.style) ? msg.style : "random",
      });
    default:
      return { ok: false, error: "unknown request" };
  }
}

api.runtime.onMessage.addListener((msg, sender, respond) => {
  if (fromPopup(sender, api.runtime.id, api.runtime.getURL("popup.html"))) {
    handle(msg).then(respond, (e) => respond({ ok: false, error: e.message }));
    return true;
  }
  // The suggestion list and the save panel: this extension's own pages,
  // shown in a frame of the tab, which the page cannot read.
  for (const [page, handler] of [
    ["suggest.html", fromSuggest],
    ["save.html", fromSavePanel],
  ]) {
    if (fromExtensionPage(sender, api.runtime.id, api.runtime.getURL(page))) {
      handler(msg, sender.tab).then(respond, (e) => respond({ ok: false, error: e.message }));
      return true;
    }
  }
  // The page helper (lib/page-helper.js) reports focus on a login field and
  // logins about to be sent; it never receives a secret.
  const helperOrigin = fromPageHelper(sender, api.runtime.id);
  if (helperOrigin && ["focus", "submitted", "typed"].includes(msg?.type)) {
    fromHelper(msg, sender.tab, helperOrigin).then(respond, (e) => respond({ ok: false, error: e.message }));
    return true;
  }
  // The only thing a page's content script may ask for is a passkey, and
  // vaultd asks the user before answering.
  const origin = passkeyOrigin(sender, api.runtime.id);
  if (!origin || !PASSKEY_REQUESTS.includes(msg?.type)) return false;
  host({ type: msg.type, origin, options: msg.options }).then(
    (r) => respond(passkeyReply(r)),
    () => respond({ fallback: true }),
  );
  return true;
});

// Fill a login from a search of the whole vault: straight away when it is
// this site's, otherwise only after the user agrees in vaultd's window.
async function fillAny(id) {
  const direct = await fill(id);
  if (direct.ok || !/not bound to that site/.test(direct.error ?? "")) return direct;
  const { tab, origin } = await activeTab();
  const item = await host({ type: "fillElsewhere", id, origin });
  if (!item.ok) return item;
  const filled = await inject(tab.id, [0], origin, item);
  return filled ? { ok: true, filled } : { ok: false, error: "no visible login form on this page" };
}

// Settings: what the user turned on (all off to start with, except the
// phishing warnings). Each needs access to websites; that access is asked
// for when one is turned on and given back when the last is turned off.
// The warnings ride on that access and do not hold on to it.
async function settings() {
  const stored = await api.storage.local.get(["features", "migrated"]);
  const features = featureSettings(stored.features);
  const access = await api.permissions.contains({ origins: PASSKEY_SITES });
  if (!stored.migrated) {
    // Before these settings, granting access was what turned passkeys on.
    features.passkeys = access;
    await api.storage.local.set({ features, migrated: true });
  }
  return { features, access };
}

async function setFeature(feature, on) {
  if (!FEATURES.includes(feature)) return { ok: false, error: "unknown setting" };
  const { features } = await settings();
  features[feature] = on;
  await api.storage.local.set({ features });
  if (!ACCESS_FEATURES.some((f) => features[f])) await api.permissions.remove({ origins: PASSKEY_SITES }).catch(() => {});
  await syncScripts();
  return { ok: true, features };
}

// Scripts in pages, registered only for what is on and only while the
// browser gives access to websites.
const SCRIPTS = {
  passkeys: [
    { id: "passkey-bridge", js: ["lib/passkey-bridge.js"] },
    { id: "passkey-page", js: ["lib/passkey-page.js"], world: "MAIN" },
  ],
  helper: [{ id: "page-helper", js: ["lib/reuse-guard.js", "lib/page-helper.js"], runAt: "document_idle" }],
};

async function matchScripts() {
  const { features, access } = await settings();
  const want = [];
  if (access && features.passkeys) want.push(...SCRIPTS.passkeys);
  if (access && (features.suggestions || features.save || features.warnings)) want.push(...SCRIPTS.helper);
  const ids = [...SCRIPTS.passkeys, ...SCRIPTS.helper].map((s) => s.id);
  const have = await api.scripting.getRegisteredContentScripts({ ids });
  if (have.length) await api.scripting.unregisterContentScripts({ ids: have.map((s) => s.id) });
  // Registered afresh, so an updated extension runs its new scripts.
  if (want.length) {
    await api.scripting.registerContentScripts(
      want.map((s) => ({ runAt: "document_start", allFrames: false, matches: PASSKEY_SITES, ...s })),
    );
  }
}

let matching = Promise.resolve();
const syncScripts = () => {
  matching = matching.then(matchScripts).catch((e) => console.warn("page scripts:", e.message));
  return matching;
};
api.permissions.onAdded.addListener(syncScripts);
api.permissions.onRemoved.addListener(syncScripts);
api.runtime.onInstalled.addListener(syncScripts);
api.runtime.onStartup.addListener(syncScripts);
api.storage.onChanged.addListener((changes, area) => area === "local" && "features" in changes && syncScripts());

// --- Suggestions under login fields and offers to save -------------------
//
// The page helper only says "a login field has the focus" or "this form is
// being sent"; the lists and questions are this extension's own pages in a
// frame, so the page never sees them, and fills go through `inject` like the
// popup's.

const dismissed = async (key, origin) => ((await api.storage.local.get(key))[key] ?? []).includes(origin);
async function remember(key, origin) {
  const list = (await api.storage.local.get(key))[key] ?? [];
  if (!list.includes(origin)) await api.storage.local.set({ [key]: [...list, origin] });
}

// Logins waiting for the user's answer, per tab: kept two minutes at most.
const pending = new Map();
const SAVE_WAIT_MS = 120_000;

async function fromHelper(msg, tab, origin) {
  const { features } = await settings();
  if (msg.type === "typed") return typedPassword(msg, tab, origin, features);
  if (msg.type === "focus") {
    if (!features.suggestions || (await dismissed("noSuggestions", origin))) return { ok: true, show: false };
    const status = await host({ type: "status" });
    if (!status.ok || !status.unlocked) return { ok: true, show: false };
    const found = await host({ type: "find", origin });
    return { ok: true, show: found.ok && found.items.some((i) => i.kind !== "passkey") };
  }
  // "submitted": a username and password about to leave the page.
  if (!features.save || (await dismissed("neverSave", origin))) return { ok: true, show: false };
  if (typeof msg.secret !== "string" || !msg.secret) return { ok: true, show: false };
  const entry = {
    origin,
    username: String(msg.username ?? "").slice(0, 200),
    secret: msg.secret,
    title: String(msg.title ?? "").slice(0, 100),
    update: false,
    at: Date.now(),
  };
  // Recorded at once: the page usually loads the next one straight away, and
  // its helper asks for the offer while the checks below still run.
  entry.ready = offerNeeded(entry);
  pending.set(tab.id, entry);
  setTimeout(() => {
    if (pending.get(tab.id) === entry) pending.delete(tab.id);
  }, SAVE_WAIT_MS);
  return { ok: true, show: await entry.ready };
}

// Whether to offer: the vault is open and does not hold this login as it is.
async function offerNeeded(entry) {
  const status = await host({ type: "status" });
  if (!status.ok || !status.unlocked) return false;
  const found = await host({ type: "find", origin: entry.origin });
  for (const item of found.ok ? found.items : []) {
    if (item.kind === "passkey" || item.subtitle !== entry.username) continue;
    const saved = await host({ type: "fill", id: item.id, origin: entry.origin });
    if (saved.ok && sameLogin(saved, entry.username, entry.secret)) return false;
    entry.update = true;
  }
  return true;
}

// After a sign-in page sends its form the tab usually loads a new page: the
// helper there asks whether a save offer is waiting for it.
api.tabs.onRemoved.addListener((tabId) => {
  pending.delete(tabId);
  alerts.delete(tabId);
});

// --- Phishing warnings ---------------------------------------------------
//
// vaultd decides (lookalikes of saved sites, IP addresses, plain http, and
// passwords saved for another site). The warning is shown only where the
// page cannot see it: a red "!" on the toolbar button for that tab, the
// popup, and a browser notification. Nothing in the page changes, and the
// page helper gets the same answer whatever vaultd said, so no page can
// learn anything about the vault from a warning.

/** Page checks one tab may ask for per minute. */
const TAB_CHECKS = 20;

// The warnings of each tab, until it loads another page.
const alerts = new Map();
const reuseAllowed = reuseLimiter();
// Page checks per tab: one tab redirecting through many sites cannot use up
// vaultd's overall limit (120 a minute) and silence the warnings of others.
const tabChecksAllowed = reuseLimiter({ max: TAB_CHECKS, overall: Infinity, windowMs: 60_000, gapMs: 0 });

/** What vaultd says about a page, or null. */
async function pageWarning(url) {
  const origin = originOf(url);
  if (!origin) return null;
  const r = await host({ type: "check", origin });
  return r.ok ? r.warning : null;
}

async function raise(tabId, origin, kind, text) {
  const known = alerts.get(tabId);
  const entry = known?.origin === origin ? known : { origin };
  const already = entry[kind]?.body === text.body;
  entry[kind] = text;
  alerts.set(tabId, entry);
  // The browser clears a tab's badge when it loads a page: set it each time.
  await api.action?.setBadgeBackgroundColor?.({ tabId, color: "#c62828" }).catch(() => {});
  await api.action?.setBadgeText?.({ tabId, text: "!" }).catch(() => {});
  // One notification per warning while the tab stays on this site, and
  // only if the user gave the optional permission (the popup offers it).
  if (already || !api.notifications) return;
  const allowed = await api.permissions.contains({ permissions: ["notifications"] }).catch(() => false);
  if (!allowed) return;
  await api.notifications
    .create(`secret-vault-${tabId}-${kind}`, {
      type: "basic",
      iconUrl: api.runtime.getURL("icons/icon-128.png"),
      title: `Secret Vault: ${text.title}`,
      message: `${new URL(origin).host}: ${text.body}`,
      priority: 2,
    })
    .catch(() => {});
}

// A new page in a tab: its warnings go, and vaultd looks at the new one.
api.webNavigation?.onCommitted.addListener(async ({ tabId, frameId, url }) => {
  if (frameId !== 0) return;
  const origin = originOf(url);
  if (alerts.get(tabId)?.origin !== origin) {
    alerts.delete(tabId);
    await api.action?.setBadgeText?.({ tabId, text: "" }).catch(() => {});
  }
  if (!origin) return;
  // Only while the user has given access to websites: without it, the
  // plugin sends vaultd nothing about the pages visited.
  const { features, access } = await settings();
  if (!features.warnings || !access) return;
  if (!tabChecksAllowed(tabId)) return;
  const text = pageWarningText(await pageWarning(url));
  if (text) await raise(tabId, origin, "page", text);
});

// A password the user typed into a page (lib/reuse-guard.js decides when).
// The helper's answer never depends on the result.
function typedPassword(msg, tab, origin, features) {
  const ok = { ok: true };
  if (!features.warnings || typeof msg.secret !== "string" || !msg.secret || msg.secret.length > 1000) return ok;
  if (!reuseAllowed(origin)) return ok;
  const secret = msg.secret;
  (async () => {
    const r = await host({ type: "reuse", origin, secret });
    if (!r.ok || !r.site) return;
    // Still the same page?
    const now = await api.tabs.get(tab.id).catch(() => null);
    if (originOf(now?.url) === origin) await raise(tab.id, origin, "reuse", reuseWarningText(r.site));
  })().catch(() => {});
  return ok;
}

async function fromSuggest(msg, tab) {
  const origin = originOf(tab?.url);
  if (!origin) return { ok: false, error: "no page" };
  if (msg.type === "items") {
    const found = await host({ type: "find", origin });
    if (!found.ok) return found;
    return { ok: true, origin, items: found.items.filter((i) => i.kind !== "passkey") };
  }
  if (msg.type === "fill") {
    const item = await host({ type: "fill", id: msg.id, origin });
    if (!item.ok) return item;
    const filled = await inject(tab.id, [0], origin, item);
    await api.tabs.sendMessage(tab.id, { type: "closePanel" }, { frameId: 0 }).catch(() => {});
    return filled ? { ok: true } : { ok: false, error: "no visible login form" };
  }
  if (msg.type === "notHere") {
    await remember("noSuggestions", origin);
    await api.tabs.sendMessage(tab.id, { type: "closePanel" }, { frameId: 0 }).catch(() => {});
    return { ok: true };
  }
  if (msg.type === "close") {
    await api.tabs.sendMessage(tab.id, { type: "closePanel" }, { frameId: 0 }).catch(() => {});
    return { ok: true };
  }
  return { ok: false, error: "unknown request" };
}

async function fromSavePanel(msg, tab) {
  const p = pending.get(tab?.id);
  const close = () => api.tabs.sendMessage(tab.id, { type: "closePanel" }, { frameId: 0 }).catch(() => {});
  if (!p || originOf(tab.url) !== p.origin || !(await p.ready)) {
    await close();
    return { ok: false, error: "nothing to save" };
  }
  if (msg.type === "details") {
    // The password stays here; the panel shows dots and can ask to reveal it.
    return { ok: true, origin: p.origin, title: p.title || new URL(p.origin).host, username: p.username, update: p.update, length: p.secret.length };
  }
  if (msg.type === "reveal") return { ok: true, secret: p.secret };
  if (msg.type === "save") {
    const r = await host({
      type: "save",
      origin: p.origin,
      title: String(msg.title ?? p.title).slice(0, 100),
      username: String(msg.username ?? p.username).slice(0, 200),
      secret: p.secret,
    });
    if (r.ok) {
      pending.delete(tab.id);
      await close();
    }
    return r;
  }
  if (msg.type === "never") await remember("neverSave", p.origin);
  pending.delete(tab.id);
  await close();
  return { ok: true };
}

// The helper in a newly loaded page asks whether to show a waiting offer.
api.runtime.onMessage.addListener((msg, sender, respond) => {
  const origin = fromPageHelper(sender, api.runtime.id);
  if (!origin || msg?.type !== "pendingSave") return false;
  const p = pending.get(sender.tab.id);
  if (!p || p.origin !== origin || Date.now() - p.at >= SAVE_WAIT_MS) {
    respond({ show: false });
    return false;
  }
  p.ready.then(
    (show) => respond({ show }),
    () => respond({ show: false }),
  );
  return true;
});

// Keyboard command: fill when exactly one login matches this site.
api.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  try {
    const { origin } = await activeTab();
    const found = await host({ type: "find", origin });
    if (found.ok && found.items.length === 1) await fill(found.items[0].id);
  } catch {
    // Nothing to fill on this page.
  }
});
