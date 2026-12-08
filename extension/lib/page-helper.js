// Runs in each https page's top frame, in the extension's isolated world,
// only while the user has turned on suggestions, save offers or phishing
// warnings. It tells the background script when a login field gets the
// focus, when a login form is sent and when the user typed a password, and
// shows the extension's own pages (suggest.html, save.html, warn.html) in a
// frame. It never receives a saved secret: fills come from the background
// script, as with the popup.

(() => {
  if (window.__secretVaultHelper) return;
  window.__secretVaultHelper = true;
  const api = globalThis.browser ?? globalThis.chrome;
  const send = (msg) => api.runtime.sendMessage(msg).catch(() => null);

  const visible = (el) => {
    const r = el.getBoundingClientRect();
    return r.width > 1 && r.height > 1 && getComputedStyle(el).visibility !== "hidden";
  };
  const passwords = (scope) => [...scope.querySelectorAll("input[type=password]")].filter(visible);
  const isText = (el) =>
    el instanceof HTMLInputElement && ["text", "email", "tel", ""].includes(el.getAttribute("type") ?? "");
  // A login field: a password field, or a text field in a form with one, or
  // one marked as a username.
  const loginField = (el) => {
    if (!(el instanceof HTMLInputElement)) return false;
    if (el.type === "password") return true;
    if (!isText(el)) return false;
    if ((el.getAttribute("autocomplete") || "").includes("username")) return true;
    return passwords(el.form || document).length > 0;
  };

  // --- The frame for the extension's own pages ---------------------------
  let panel = null;
  function closePanel() {
    panel?.remove();
    panel = null;
  }
  function openPanel(page, place) {
    closePanel();
    const f = document.createElement("iframe");
    f.src = api.runtime.getURL(page);
    f.title = "Secret Vault";
    f.setAttribute("allow", "clipboard-write");
    const s = f.style;
    s.setProperty("position", "fixed", "important");
    s.setProperty("z-index", "2147483647", "important");
    s.setProperty("border", "0", "important");
    s.setProperty("border-radius", "12px", "important");
    s.setProperty("box-shadow", "0 10px 30px rgba(21,23,28,0.25)", "important");
    s.setProperty("background", "transparent", "important");
    s.setProperty("color-scheme", "normal", "important");
    for (const [k, v] of Object.entries(place)) s.setProperty(k, v, "important");
    document.documentElement.append(f);
    panel = f;
  }
  api.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "closePanel") closePanel();
  });
  addEventListener("keydown", (e) => e.key === "Escape" && closePanel(), true);

  // --- Suggestions under a login field -----------------------------------
  // Or, on a page vaultd flagged (a lookalike of a saved site, an IP
  // address, plain http), the warning (warn.html) in their place.
  let shownFor = null;
  const under = (el, height) => {
    const box = el.getBoundingClientRect();
    const width = Math.max(280, Math.min(380, box.width));
    return {
      left: `${Math.max(8, Math.min(box.left, innerWidth - width - 8))}px`,
      top: `${Math.min(box.bottom + 6, innerHeight - height - 10)}px`,
      width: `${width}px`,
      height: `${height}px`,
    };
  };
  addEventListener(
    "focusin",
    async (e) => {
      const el = e.target;
      if (!loginField(el) || el === shownFor) return;
      const r = await send({ type: "focus" });
      if (!(r?.show || r?.warn) || document.activeElement !== el) return;
      shownFor = el;
      if (r.warn) openPanel("warn.html", under(el, 210));
      else openPanel("suggest.html", under(el, 190));
    },
    true,
  );

  // --- Warning about a password saved for another site --------------------
  // Only the user's own typing or pasting is checked (lib/reuse-guard.js);
  // the warning is the extension's frame, and nothing here says which site.
  const reuseGuard = globalThis.__secretVaultReuse?.makeReuseGuard({
    send: async (secret) => {
      const field = document.activeElement;
      const r = await send({ type: "typed", secret });
      if (r?.warn && field instanceof HTMLInputElement) openPanel("warn.html", under(field, 210));
    },
  });
  addEventListener(
    "input",
    (e) => {
      const el = e.target;
      if (reuseGuard && el instanceof HTMLInputElement && el.type === "password") reuseGuard(e, el);
    },
    true,
  );
  addEventListener(
    "mousedown",
    (e) => {
      if (panel && e.target !== panel && e.target !== shownFor) {
        closePanel();
        shownFor = null;
      }
    },
    true,
  );

  // --- Offers to save a login ---------------------------------------------
  // The new password of a form: a field marked new-password, or the last of
  // two or three password fields (new, then its confirmation), or the only one.
  function captured(form) {
    const pw = passwords(form);
    if (!pw.length || !pw.some((p) => p.value)) return null;
    const marked = pw.filter((p) => (p.getAttribute("autocomplete") || "").includes("new-password") && p.value);
    let secret;
    if (marked.length) secret = marked[0].value;
    else if (pw.length >= 3) secret = pw[1].value; // current, new, confirm
    else if (pw.length === 2) secret = pw[1].value || pw[0].value; // new and confirm, or current and new
    else secret = pw[0].value;
    if (!secret) return null;
    const first = pw[0];
    const users = [...(form.querySelectorAll ? form.querySelectorAll("input") : [])].filter(
      (el) => isText(el) && visible(el) && el.value && el.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING,
    );
    const marker = [...(form.querySelectorAll ? form.querySelectorAll("input") : [])].find(
      (el) => (el.getAttribute("autocomplete") || "").includes("username") && el.value,
    );
    return { username: (marker ?? users.at(-1))?.value ?? "", secret };
  }
  let lastSent = 0;
  async function sending(form) {
    if (Date.now() - lastSent < 1000) return;
    const login = captured(form);
    if (!login) return;
    lastSent = Date.now();
    const r = await send({ type: "submitted", username: login.username, secret: login.secret, title: document.title });
    // A page that does not load a new one after sending (one-page apps):
    // offer here, after a moment.
    if (r?.show) setTimeout(() => showSave(), 1500);
  }
  addEventListener("submit", (e) => e.target instanceof HTMLFormElement && sending(e.target), true);
  addEventListener(
    "click",
    (e) => {
      const b = e.target instanceof Element && e.target.closest("button, input[type=submit], [role=button]");
      if (!b) return;
      const scope = b.closest("form") || document;
      if (passwords(scope).length) sending(scope);
    },
    true,
  );
  addEventListener(
    "keydown",
    (e) => {
      if (e.key !== "Enter" || !(e.target instanceof HTMLInputElement)) return;
      const scope = e.target.form || document;
      if (passwords(scope).length) sending(scope);
    },
    true,
  );

  let saveShown = false;
  async function showSave() {
    if (saveShown) return;
    const r = await send({ type: "pendingSave" });
    if (!r?.show) return;
    saveShown = true;
    openPanel("save.html", { right: "16px", top: "16px", width: "340px", height: "440px" });
  }
  // A page loaded after a login form was sent.
  showSave();
})();
