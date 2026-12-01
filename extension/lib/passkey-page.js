// Runs in the web page's own world, only after the user turned passkeys on.
// It stands in front of navigator.credentials and passes passkey requests to
// passkey-bridge.js. Nothing here is trusted: the page can see and change all
// of it. The website is decided by the browser and vaultd, and vaultd asks
// the user in its own window before it makes or uses a passkey. Whatever the
// vault does not handle goes to the browser's own implementation.

(() => {
  const credentials = globalThis.navigator?.credentials;
  const Credential = globalThis.PublicKeyCredential;
  if (!credentials || !Credential || globalThis.__secretVaultPasskeys) return;
  globalThis.__secretVaultPasskeys = true;

  const CHANNEL = "secret-vault-passkey";
  const own = {
    create: credentials.create.bind(credentials),
    get: credentials.get.bind(credentials),
  };
  const waiting = new Map();

  const bytes = (source) =>
    ArrayBuffer.isView(source)
      ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      : new Uint8Array(source);
  const toText = (source) =>
    btoa(String.fromCharCode(...bytes(source))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  const toBuffer = (text) =>
    Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0)).buffer;
  const ids = (list) => Array.from(list ?? [], (d) => toText(d.id));

  globalThis.addEventListener("message", (event) => {
    const m = event.data;
    if (event.source !== globalThis || m?.channel !== CHANNEL || m.direction !== "reply") return;
    const done = waiting.get(m.id);
    waiting.delete(m.id);
    done?.(m.reply);
  });

  function ask(type, options, signal) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) return reject(signal.reason);
      const id = toText(crypto.getRandomValues(new Uint8Array(16)));
      waiting.set(id, resolve);
      signal?.addEventListener("abort", () => {
        waiting.delete(id);
        reject(signal.reason);
      });
      globalThis.postMessage({ channel: CHANNEL, direction: "ask", id, type, options }, globalThis.location.origin);
    });
  }

  // Requests the vault leaves to the browser without asking anyone.
  const forBrowser = (options) =>
    !options?.publicKey ||
    options.mediation === "conditional" ||
    options.publicKey.authenticatorSelection?.authenticatorAttachment === "cross-platform" ||
    options.publicKey.hints?.[0] === "security-key" ||
    options.publicKey.extensions?.largeBlob?.support === "required";

  const fixed = (values) =>
    Object.fromEntries(Object.entries(values).map(([k, value]) => [k, { value, enumerable: true }]));

  function credential(kind, reply, extensions) {
    const id = reply.credentialId;
    const create = kind === "create";
    const Response = create ? globalThis.AuthenticatorAttestationResponse : globalThis.AuthenticatorAssertionResponse;
    const common = { clientDataJSON: reply.clientDataJSON, authenticatorData: reply.authenticatorData };
    const json = create
      ? {
          ...common,
          attestationObject: reply.attestationObject,
          publicKey: reply.publicKey,
          publicKeyAlgorithm: reply.algorithm,
          transports: ["internal", "hybrid"],
        }
      : { ...common, signature: reply.signature, userHandle: reply.userHandle };
    const fields = create
      ? {
          clientDataJSON: toBuffer(reply.clientDataJSON),
          attestationObject: toBuffer(reply.attestationObject),
          getAuthenticatorData: () => toBuffer(reply.authenticatorData),
          getPublicKey: () => toBuffer(reply.publicKey),
          getPublicKeyAlgorithm: () => reply.algorithm,
          getTransports: () => [...json.transports],
        }
      : {
          clientDataJSON: toBuffer(reply.clientDataJSON),
          authenticatorData: toBuffer(reply.authenticatorData),
          signature: toBuffer(reply.signature),
          userHandle: toBuffer(reply.userHandle),
        };
    const response = Object.create(Response.prototype, fixed(fields));
    return Object.create(
      Credential.prototype,
      fixed({
        id,
        rawId: toBuffer(id),
        type: "public-key",
        authenticatorAttachment: "platform",
        response,
        getClientExtensionResults: () => ({ ...extensions }),
        toJSON: () => ({
          id,
          rawId: id,
          type: "public-key",
          authenticatorAttachment: "platform",
          clientExtensionResults: { ...extensions },
          response: { ...json },
        }),
      }),
    );
  }

  async function handle(kind, options, type, request, extensions = {}) {
    const reply = await ask(type, request, options.signal);
    if (reply?.error) throw new DOMException(reply.error.message, reply.error.name);
    if (!reply?.ok) return own[kind](options);
    return credential(kind, reply, extensions);
  }

  credentials.create = async function create(options) {
    if (forBrowser(options)) return own.create(options);
    const k = options.publicKey;
    let request;
    try {
      request = {
        rpId: k.rp?.id,
        challenge: toText(k.challenge),
        userId: toText(k.user.id),
        userName: String(k.user.name ?? ""),
        userDisplayName: String(k.user.displayName ?? ""),
        algorithms: Array.from(k.pubKeyCredParams ?? [], (p) => p.alg),
        exclude: ids(k.excludeCredentials),
        verification: k.authenticatorSelection?.userVerification,
      };
    } catch {
      // Malformed: let the browser say what is wrong with it.
      return own.create(options);
    }
    const extensions = k.extensions?.credProps ? { credProps: { rk: true } } : {};
    return handle("create", options, "passkeyCreate", request, extensions);
  };

  credentials.get = async function get(options) {
    if (forBrowser(options)) return own.get(options);
    const k = options.publicKey;
    let request;
    try {
      request = {
        rpId: k.rpId,
        challenge: toText(k.challenge),
        allow: ids(k.allowCredentials),
        verification: k.userVerification,
      };
    } catch {
      return own.get(options);
    }
    return handle("get", options, "passkeyGet", request);
  };

  // Sites hide their passkey button where this says no, as Firefox on Linux
  // does; the vault can verify the user in its window.
  Credential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
})();
