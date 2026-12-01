// Runs in the extension's isolated world of a page, only after the user
// turned passkeys on: it passes passkey requests from passkey-page.js to the
// background script and the answers back. The background script takes the
// page's address from the browser, not from here or from the page.

(() => {
  const CHANNEL = "secret-vault-passkey";
  const FEATURES = {
    passkeyCreate: "publickey-credentials-create",
    passkeyGet: "publickey-credentials-get",
  };
  const api = globalThis.browser ?? globalThis.chrome;

  // A page that forbids passkeys keeps them forbidden: the browser's own
  // implementation refuses them there. Not every browser can say.
  const allowed = (feature) => {
    const policy = document.featurePolicy;
    return !policy?.features().includes(feature) || policy.allowsFeature(feature);
  };

  window.addEventListener("message", async (event) => {
    const m = event.data;
    // Only this frame's own page, and only the top frame. `window`, not
    // `globalThis`: in a Firefox content script the global is a sandbox, so
    // `event.source` (the page's window) never equals it.
    if (event.source !== window || event.origin !== location.origin || window !== window.top) return;
    if (m?.channel !== CHANNEL || m.direction !== "ask" || !Object.hasOwn(FEATURES, m.type)) return;
    let reply = { fallback: true };
    if (allowed(FEATURES[m.type])) {
      try {
        reply = await api.runtime.sendMessage({ type: m.type, options: m.options });
      } catch {
        // The extension was reloaded or removed: leave it to the browser.
      }
    }
    window.postMessage({ channel: CHANNEL, direction: "reply", id: m.id, reply }, location.origin);
  });
})();
