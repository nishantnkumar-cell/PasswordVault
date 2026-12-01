// Pure decisions for the background script, kept free of browser APIs so
// they can be tested with `node --test`.

/** The page origin, from a URL the browser reported. Only http(s) pages are fillable. */
export function originOf(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  return u.origin;
}

/**
 * Frames to fill: the top frame, plus child frames whose own URL has the same
 * origin as the top frame. Cross-origin frames are never filled, and neither
 * are about:blank or srcdoc frames, whose origin the URL does not show.
 */
export function fillableFrames(frames, topOrigin) {
  return frames
    .filter((f) => f.frameId === 0 || originOf(f.url) === topOrigin)
    .map((f) => f.frameId);
}

/** Only messages from this extension's own popup are accepted. */
export function fromPopup(sender, runtimeId, popupUrl) {
  return sender.id === runtimeId && typeof sender.url === "string" && sender.url.startsWith(popupUrl) && !sender.tab;
}

/**
 * Origins of https child frames that are not the top frame's origin. These
 * are never filled without the user confirming that frame's origin.
 */
export function crossOriginFrames(frames, topOrigin) {
  const out = new Set();
  for (const f of frames) {
    const o = originOf(f.url);
    if (f.frameId !== 0 && o && o !== topOrigin && o.startsWith("https:")) out.add(o);
  }
  return [...out];
}

/** Frame IDs whose own URL has exactly `origin`. */
export function framesWithOrigin(frames, origin) {
  return frames.filter((f) => f.frameId !== 0 && originOf(f.url) === origin).map((f) => f.frameId);
}

/** The settings the user turns on: all need access to websites. */
export const FEATURES = ["suggestions", "save", "passkeys"];

/**
 * A message from one of this extension's pages shown in a frame of a tab
 * (the suggestion list or the save panel), not from the page around it.
 */
export function fromExtensionPage(sender, runtimeId, pageUrl) {
  return sender.id === runtimeId && typeof sender.url === "string" && sender.url.startsWith(pageUrl) && Boolean(sender.tab);
}

/**
 * The page origin of a message from the page helper content script, taken
 * from the browser's sender data: the top frame of an https (or localhost)
 * page. Null for anything else.
 */
export function fromPageHelper(sender, runtimeId) {
  return passkeyOrigin(sender, runtimeId);
}

/** Whether a saved login (as the host returned it) already holds these. */
export function sameLogin(saved, username, secret) {
  return saved.username === username && saved.password === secret;
}

/** The website access passkeys and the page helper need; the user grants it or not. */
export const PASSKEY_SITES = ["https://*/*", "http://localhost/*"];

export const PASSKEY_REQUESTS = ["passkeyCreate", "passkeyGet"];

/**
 * The page origin of a passkey request, taken from the browser's sender data,
 * or null if the message is not from the top frame of an https (or
 * localhost) page running this extension's content script.
 */
export function passkeyOrigin(sender, runtimeId) {
  if (sender.id !== runtimeId || !sender.tab || sender.frameId !== 0) return null;
  const origin = originOf(sender.url);
  if (!origin) return null;
  const { protocol, hostname } = new URL(origin);
  return protocol === "https:" || hostname === "localhost" ? origin : null;
}

/** What the page is told, from what the vault host answered. */
export function passkeyReply(r) {
  if (r?.ok) return r;
  const error = (name, message) => ({ error: { name, message } });
  if (r?.refused === "declined") return error("NotAllowedError", "The request was declined in Secret Vault.");
  if (r?.refused === "alreadySaved") return error("InvalidStateError", "Secret Vault already has this passkey.");
  if (r?.refused) return { fallback: true };
  // The vault cannot help now (locked, not running, not connected): the
  // browser's own passkeys and security keys still work.
  // Passkeys not set up (no security key, Touch ID or Windows Hello) also
  // leave the page to the browser.
  if (/locked|not paired|cannot reach|not running|lost connection|no vault|is set up/.test(r?.error ?? "")) {
    return { fallback: true };
  }
  return error("NotAllowedError", r?.error || "Secret Vault could not complete the request.");
}
