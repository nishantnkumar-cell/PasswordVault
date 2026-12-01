// The page of the passkey test site. It converts the binary parts by hand, so
// that it also works with a provider whose results have no toJSON().

const $ = (id) => document.getElementById(id);

const toB64 = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const fromB64 = (text) =>
  Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
const descriptor = (d) => ({ ...d, id: fromB64(d.id) });

async function post(path, body = {}) {
  const res = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? `server said ${res.status}`);
  return data;
}

function show(verdict, ok, checks = []) {
  $("verdict").textContent = verdict;
  $("verdict").className = ok === undefined ? "" : ok ? "pass" : "fail";
  $("checks").replaceChildren(
    ...checks.map((c) => {
      const li = document.createElement("li");
      const mark = c.ok === null ? "Info" : c.ok ? "Pass" : "FAIL";
      li.className = c.ok === null ? "info" : c.ok ? "pass" : "fail";
      li.textContent = `${mark}: ${c.name}${c.detail ? ` (${c.detail})` : ""}`;
      return li;
    }),
  );
}

async function refresh() {
  const { accounts } = await post("accounts");
  const rows = accounts.map((a) => {
    const li = document.createElement("li");
    const n = a.passkeys.length;
    li.textContent = `${a.name}: ${n} passkey${n === 1 ? "" : "s"}`;
    return li;
  });
  if (!rows.length) {
    const li = document.createElement("li");
    li.textContent = "None yet.";
    rows.push(li);
  }
  $("accounts").replaceChildren(...rows);
}

// The browser's own error names say what went wrong.
const explain = (e) =>
  ({
    NotAllowedError: "Cancelled, timed out, or not allowed.",
    InvalidStateError: "This account already has a passkey in that place.",
    SecurityError: "The browser refused this address for passkeys.",
    NotSupportedError: "No passkey could be made with the algorithms asked for.",
  })[e.name] ?? e.message;

async function run(action) {
  for (const b of document.querySelectorAll("button")) b.disabled = true;
  show("Waiting for your passkey…");
  try {
    await action();
  } catch (e) {
    show(`${e.name && e.name !== "Error" ? `${e.name}: ` : ""}${explain(e)}`, false);
  }
  for (const b of document.querySelectorAll("button")) b.disabled = false;
  await refresh();
}

$("register").onsubmit = (event) => {
  event.preventDefault();
  run(async () => {
    const o = await post("register/options", {
      username: $("newName").value,
      userVerification: $("verification").value,
      exclude: $("exclude").checked,
    });
    const k = o.publicKey;
    const c = await navigator.credentials.create({
      publicKey: {
        ...k,
        challenge: fromB64(k.challenge),
        user: { ...k.user, id: fromB64(k.user.id) },
        excludeCredentials: k.excludeCredentials.map(descriptor),
      },
    });
    const r = c.response;
    const publicKey = r.getPublicKey?.();
    const authData = r.getAuthenticatorData?.();
    const result = await post("register/verify", {
      request: o.request,
      credential: {
        id: toB64(c.rawId),
        clientDataJSON: toB64(r.clientDataJSON),
        attestationObject: toB64(r.attestationObject),
        publicKey: publicKey ? toB64(publicKey) : undefined,
        authenticatorData: authData ? toB64(authData) : undefined,
        transports: r.getTransports?.() ?? [],
      },
    });
    show(result.ok ? `Passkey created for ${result.username}.` : "The new passkey failed a check.", result.ok, result.checks);
  });
};

$("login").onsubmit = (event) => {
  event.preventDefault();
  run(async () => {
    const o = await post("login/options", { username: $("name").value, userVerification: $("verification").value });
    const k = o.publicKey;
    const c = await navigator.credentials.get({
      publicKey: { ...k, challenge: fromB64(k.challenge), allowCredentials: k.allowCredentials.map(descriptor) },
    });
    const r = c.response;
    const result = await post("login/verify", {
      request: o.request,
      credential: {
        id: toB64(c.rawId),
        clientDataJSON: toB64(r.clientDataJSON),
        authenticatorData: toB64(r.authenticatorData),
        signature: toB64(r.signature),
        userHandle: r.userHandle?.byteLength ? toB64(r.userHandle) : undefined,
      },
    });
    show(result.ok ? `Signed in as ${result.username}.` : "Sign-in failed a check.", result.ok, result.checks);
  });
};

$("reset").onclick = () =>
  run(async () => {
    await post("reset");
    show("Test accounts forgotten.");
  });

if (!window.PublicKeyCredential) $("unsupported").hidden = false;
refresh();
