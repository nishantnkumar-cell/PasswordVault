import { PASSKEY_SITES } from "./lib/policy.js";

const api = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);
const ask = (msg) => api.runtime.sendMessage(msg);
const say = (text) => ($("message").textContent = text || "");

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  Object.assign(e, props);
  e.append(...children);
  return e;
}

const SVG = "http://www.w3.org/2000/svg";
function icon(paths) {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  for (const [tag, attrs] of paths) {
    const p = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) p.setAttribute(k, v);
    svg.append(p);
  }
  return svg;
}
const KEY = [["circle", { cx: 8, cy: 9, r: 4 }], ["path", { d: "M11 12l8 8M16 17l2-2" }]];
const CARD = [["rect", { x: 3, y: 6, width: 18, height: 12, rx: 2 }], ["path", { d: "M3 10h18" }]];
const PERSON = [["circle", { cx: 12, cy: 8, r: 4 }], ["path", { d: "M4 20c1-4 4-6 8-6s7 2 8 6" }]];

// The same words as the desktop app and the phones (vault-ipc not_quantum_safe).
const NOT_QUANTUM_SAFE = "Not quantum-safe: websites' passkey standard (WebAuthn) has no post-quantum algorithm yet.";

function who(item) {
  return el("div", { className: "who" }, el("b", { textContent: item.title }), el("span", { textContent: item.subtitle }));
}

function badge(item) {
  const b = el("div", { className: "badge" });
  b.setAttribute("aria-hidden", "true");
  if (item.kind === "passkey") {
    b.classList.add("key");
    b.append(icon(KEY));
  } else if (item.kind === "card") {
    b.classList.add("card");
    b.append(icon(CARD));
  } else if (item.kind === "identity") {
    b.classList.add("key");
    b.append(icon(PERSON));
  } else {
    b.textContent = (item.title.trim()[0] || "?").toUpperCase();
  }
  return b;
}

// Copied secrets are cleared after 30 seconds while this popup stays open; a
// browser gives a closed popup no way to do it.
let clearTimer;
async function copy(text, what) {
  await navigator.clipboard.writeText(text);
  clearTimeout(clearTimer);
  clearTimer = setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30_000);
  say(`${what} copied. It is cleared in 30 seconds if this stays open.`);
}

// The one-time code, shown and counted down while the popup is open.
function codeRow(item) {
  const out = el("output", { textContent: "······" });
  const ring = icon([
    ["circle", { cx: 12, cy: 12, r: 9, style: "stroke: var(--line)", "stroke-width": 3 }],
    ["circle", { cx: 12, cy: 12, r: 9, style: "stroke: var(--accent)", "stroke-width": 3, transform: "rotate(-90 12 12)" }],
  ]);
  ring.setAttribute("role", "img");
  const arc = ring.lastChild;
  let code = "";
  let until = 0;
  const draw = () => {
    const left = Math.max(0, Math.round((until - Date.now()) / 1000));
    const full = 2 * Math.PI * 9;
    arc.setAttribute("stroke-dasharray", `${(full * left) / 30} ${full}`);
    ring.setAttribute("aria-label", `${left} seconds left`);
    if (left === 0) load();
  };
  const load = async () => {
    const r = await ask({ type: "totp", id: item.id });
    if (!r.ok) return (out.textContent = "—");
    code = r.code;
    until = Date.now() + r.remaining * 1000;
    out.textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
    draw();
  };
  const timer = setInterval(draw, 1000);
  addEventListener("unload", () => clearInterval(timer));
  load();
  const button = el("button", { className: "small", textContent: "Copy code" });
  button.onclick = () => code && copy(code, "Code");
  return el("div", { className: "code" }, ring, out, button);
}

function loginRow(item) {
  const fill = el("button", { className: "fill", textContent: "Fill" });
  fill.onclick = async () => {
    const r = await ask({ type: "fill", id: item.id });
    if (r.ok) return window.close();
    if (r.crossOrigin) return offerFrames(item, r.crossOrigin);
    say(r.error);
  };
  const copyField = (field, label) => {
    const b = el("button", { className: "small", textContent: `Copy ${label}` });
    b.onclick = async () => {
      const r = await ask({ type: "copy", id: item.id, field });
      if (!r.ok) return say(r.error);
      if (!r.value) return say(`This login has no ${label}.`);
      copy(r.value, label[0].toUpperCase() + label.slice(1));
    };
    return b;
  };
  const box = el("section", { className: "item" }, el("div", { className: "top" }, badge(item), who(item), fill));
  if (item.hasTotp) box.append(codeRow(item));
  box.append(el("div", { className: "copies" }, copyField("username", "username"), copyField("password", "password")));
  return box;
}

// A card or address row. A card is released only after the user confirms in
// vaultd's window, which may close this popup; the fill still completes.
function formRow(item) {
  const fill = el("button", { className: "fill quiet", textContent: "Fill" });
  fill.onclick = async () => {
    const card = item.kind === "card";
    if (card) say("Confirm in the Secret Vault window.");
    const r = await ask({ type: card ? "fillCard" : "fillIdentity", id: item.id });
    if (r.ok) return window.close();
    say(r.error);
  };
  const sub = { ...item, subtitle: item.kind === "card" ? `${item.subtitle} · asks first` : item.subtitle };
  return el("section", { className: "item" }, el("div", { className: "top" }, badge(item), who(sub), fill));
}

// The form may sit in a frame from another site (a bank's login widget, or an
// attacker's iframe). Say which site, and fill there only if the user agrees.
function offerFrames(item, origins) {
  const box = $("frames");
  box.replaceChildren(
    el("p", {
      textContent: `The login form may be in a frame from another site. Only fill it if you trust that site with your ${item.title} login.`,
    }),
  );
  for (const origin of origins) {
    const b = el("button", { className: "secondary", textContent: `Fill in ${origin}` });
    b.onclick = async () => {
      // Requesting the permission here is what lets the browser show its own prompt.
      if (!(await api.permissions.request({ origins: [`${origin}/*`] }))) return say("Not filled.");
      const r = await ask({ type: "fillFrame", id: item.id, frameOrigin: origin });
      if (r.ok) window.close();
      else say(r.error);
    };
    box.append(b);
  }
  box.hidden = false;
}

const hostOf = (origin) => {
  try {
    return new URL(origin).host;
  } catch {
    return "";
  }
};

async function showSite() {
  const [r, f] = await Promise.all([ask({ type: "list" }), ask({ type: "forms" })]);
  const logins = $("logins");
  logins.replaceChildren();
  $("forms").replaceChildren();
  if (!r.ok) {
    $("site-state").textContent = "Unlocked";
    logins.append(el("p", { className: "empty", textContent: r.error }));
    return;
  }
  $("site-state").textContent = r.origin?.startsWith("https:") ? "Unlocked · secure connection" : "Unlocked";
  // vaultd flagged this page: a lookalike of a saved site, an IP address or plain http.
  // And a password typed here that is saved for another site.
  const shown = [r.warning, r.reuse].filter(Boolean);
  $("warning").hidden = !shown.length;
  $("warning").replaceChildren(...shown.flatMap((w) => [el("b", { textContent: w.title }), el("span", { textContent: w.body })]));
  if (shown.length) offerNotifications($("warning"));
  const passkeys = r.items.filter((i) => i.kind === "passkey");
  const others = r.items.filter((i) => i.kind !== "passkey");
  logins.append(...others.map(loginRow));
  for (const p of passkeys) {
    logins.append(
      el(
        "section",
        { className: "item" },
        el("div", { className: "top" }, badge(p), who({ ...p, title: "Passkey" }), el("span", { className: "muted", textContent: "Use the site's sign-in button" })),
        el("span", { className: "muted small-print", textContent: NOT_QUANTUM_SAFE }),
      ),
    );
  }
  if (!r.items.length) logins.append(el("p", { className: "empty", textContent: "No saved login for this site." }));
  const cards = f.ok ? f.items : [];
  if (cards.length) $("forms").append(el("h2", { textContent: "Fill a card or address" }), ...cards.map(formRow));
}

async function refresh() {
  say("");
  const [s, site] = await Promise.all([ask({ type: "status" }), ask({ type: "site" })]);
  const host = hostOf(site?.origin) || "this page";
  for (const id of ["setup", "locked", "open"]) $(id).hidden = true;
  if (!s.ok || !s.initialized || !s.paired) {
    $("setup").hidden = false;
    $("pair").hidden = !s.ok || !s.initialized;
    $("setup-text").textContent = !s.ok
      ? s.error
      : !s.initialized
        ? "No vault yet. Open the Secret Vault app to create one."
        : "Connect this browser to your vault. A Secret Vault window asks you to allow it.";
    return;
  }
  passkeySetting(s);
  if (!s.unlocked) {
    $("locked").hidden = false;
    $("locked-site").textContent = site?.origin ? `Unlock to fill your login for ${host}.` : "Unlock to fill your logins.";
    $("quick").hidden = $("or").hidden = !s.quickUnlock;
    $("quick").textContent = `Unlock with ${s.quickUnlockName}`;
    if (!s.quickUnlock) $("password").focus();
    return;
  }
  $("open").hidden = false;
  $("site").textContent = host;
  await showSite();
}

// Notifications are an optional permission, asked for only from a click.
const requestNotifications = () => api.permissions.request({ permissions: ["notifications"] }).catch(() => false);
async function offerNotifications(box) {
  if (await api.permissions.contains({ permissions: ["notifications"] }).catch(() => true)) return;
  const b = el("button", { className: "small", textContent: "Also notify me" });
  b.onclick = async () => {
    if (await requestNotifications()) b.remove();
  };
  box.append(b);
}

// The settings switches. Each needs access to websites, which the browser
// asks for when one is turned on; passkeys also need a security key, Touch ID
// or Windows Hello set up for the vault (vaultd says whether one is).
async function showSettings(status) {
  const r = await ask({ type: "settings" });
  if (!r.ok) return;
  const ready = status?.passkeysReady === true;
  // Phishing warnings start on and use the access the others were given.
  const warnings = $("warnings");
  warnings.setAttribute("aria-checked", String(r.features.warnings));
  warnings.onclick = async () => {
    // Turning warnings on (a click) is when the browser may ask about
    // notifications; without them the badge and this popup still warn.
    if (!r.features.warnings) await requestNotifications();
    const done = await ask({ type: "setFeature", feature: "warnings", on: !r.features.warnings });
    if (!done.ok) return say(done.error);
    say("Reload any open page to apply this there.");
    showSettings(status);
  };
  $("warnings-text").textContent = r.access
    ? "Warn on lookalike sites and when you type a password saved for another site."
    : "Works once one of the settings above gives access to websites.";
  for (const feature of ["suggestions", "save", "passkeys"]) {
    const on = r.features[feature] && r.access;
    const sw = $(feature);
    sw.setAttribute("aria-checked", String(on));
    // Without a security key, Touch ID or Windows Hello it can only be turned off.
    sw.disabled = feature === "passkeys" && !ready && !on;
    sw.onclick = async () => {
      // Asked straight from the click, or the browser refuses to ask.
      if (!on && !r.access && !(await api.permissions.request({ origins: PASSKEY_SITES }))) {
        return say("Not turned on: the browser's access to websites was not given.");
      }
      const done = await ask({ type: "setFeature", feature, on: !on });
      if (!done.ok) return say(done.error);
      say("Reload any open page to apply this there.");
      showSettings(status);
    };
  }
  $("passkeys-text").textContent = ready
    ? "Create and use passkeys kept in your vault."
    : "Set up a security key (or Touch ID or Windows Hello) in the Secret Vault app first.";
}
const passkeySetting = showSettings;

// Search the whole vault: titles and usernames only. A login from another
// site is filled only after vaultd's own window.
let searchTimer;
$("search").oninput = () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(search, 250);
};
async function search() {
  const q = $("search").value.trim();
  $("results").hidden = !q;
  $("here").hidden = Boolean(q);
  if (!q) return;
  const r = await ask({ type: "search", query: q });
  const found = $("found");
  found.replaceChildren();
  if (!r.ok) return found.append(el("p", { className: "empty", textContent: r.error }));
  if (!r.items.length) return found.append(el("p", { className: "empty", textContent: "Nothing found." }));
  for (const item of r.items) {
    const fill = el("button", { className: "fill quiet", textContent: "Fill" });
    fill.onclick = async () => {
      say("If this login is for another site, confirm in the Secret Vault window.");
      const res = await ask({ type: "fillAny", id: item.id });
      if (res.ok) return window.close();
      say(res.error);
    };
    found.append(el("section", { className: "item" }, el("div", { className: "top" }, badge(item), who(item), fill)));
  }
}

// Generator: the style, its size, and a fresh password on every change.
const STYLES = {
  random: { min: 12, max: 64, value: 24, label: (n) => `Length: ${n} characters`, hint: "Letters, digits and symbols. Best when you never type it." },
  words: { min: 3, max: 10, value: 3, label: (n) => `Number of words: ${n}`, hint: "Easy to remember and to type." },
  apple: { hint: "Easy to type on a phone keyboard." },
};
let style = "random";
let generated = "";
const strength = () => {
  const n = Number($("size").value);
  if (style === "apple") return "Strong";
  if (style === "words") return n >= 5 ? "Very strong" : n === 4 ? "Strong" : "Good";
  return n >= 20 ? "Very strong" : n >= 16 ? "Strong" : "Good";
};
async function generate() {
  const n = Number($("size").value);
  const r = await ask({ type: "generate", style, length: n, words: n });
  if (!r.ok) return say(r.error);
  generated = r.password;
  $("sample").textContent = generated;
  $("strength").textContent = strength();
}
function pickStyle(next) {
  style = next;
  const s = STYLES[style];
  for (const b of document.querySelectorAll("[data-style]")) b.setAttribute("aria-pressed", String(b.dataset.style === style));
  $("size-box").hidden = !s.min;
  if (s.min) Object.assign($("size"), { min: s.min, max: s.max, value: s.value });
  $("size-label").textContent = s.min ? s.label(s.value) : "";
  $("hint").textContent = s.hint;
  generate();
}
for (const b of document.querySelectorAll("[data-style]")) b.onclick = () => pickStyle(b.dataset.style);
$("size").oninput = () => ($("size-label").textContent = STYLES[style].label(Number($("size").value)));
$("size").onchange = generate;
$("another").onclick = generate;
$("copy-new").onclick = () => generated && copy(generated, "Password");
$("fill-new").onclick = async () => {
  const r = await ask({ type: "fillNew", password: generated });
  if (!r.ok) return say(r.error);
  say("Filled. Save it in the vault when the site has accepted it.");
};

function showTab(name) {
  for (const b of document.querySelectorAll("nav button")) {
    if (b.dataset.tab === name) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  for (const t of ["site", "generator", "settings"]) $(`tab-${t}`).hidden = t !== name;
  say("");
  if (name === "generator" && !generated) pickStyle(style);
}
for (const b of document.querySelectorAll("nav button")) b.onclick = () => showTab(b.dataset.tab);

$("unlock").onsubmit = async (e) => {
  e.preventDefault();
  const password = $("password").value;
  $("password").value = "";
  const r = await ask({ type: "unlock", password });
  if (!r.ok) return say(r.error);
  refresh();
};
$("quick").onclick = async () => {
  say("Confirm it's you in the window that opened.");
  const r = await ask({ type: "quickUnlock" });
  if (!r.ok) return say(r.error);
  refresh();
};
$("pair").onclick = async () => {
  $("pair").disabled = true;
  say("Approve the request in the window Secret Vault opened.");
  const r = await ask({ type: "pair" });
  $("pair").disabled = false;
  if (!r.ok) return say(r.error);
  refresh();
};
$("lock").onclick = async () => {
  await ask({ type: "lock" });
  refresh();
};
$("app").onclick = async () => {
  const r = await ask({ type: "openApp" });
  if (!r.ok) return say(r.error);
  window.close();
};

refresh();
