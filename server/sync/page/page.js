(() => {
  "use strict";
  // The key is in the fragment: read it, then take it out of the address bar
  // and history at once (design 4.2 step 2).
  const frag = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);

  const WASM_URL = "__WASM_URL__";
  const WASM_SRI = "__WASM_SRI__";
  const $ = (id) => document.getElementById(id);
  const say = (t) => { $("status").textContent = t; };
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: false });
  const b64 = (s) => {
    if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  };
  const unb64 = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const when = (s) => new Date(s * 1000).toLocaleString();

  const idm = location.pathname.match(/^\/s\/([A-Za-z0-9_-]{22})$/);
  const fm = frag.match(/^1\.([A-Za-z0-9_-]{43})(\.p)?$/);
  let linkKey = null;
  let sendId = null;
  let info = null;
  let ex = null;
  let secret = null; // { kind, name, body }

  const put = (bytes) => {
    const p = ex.vs_alloc(bytes.length);
    new Uint8Array(ex.memory.buffer).set(bytes, p);
    return p;
  };
  const drop = (p, n) => ex.vs_free(p, n);

  async function loadWasm() {
    if (ex) return;
    if (typeof WebAssembly !== "object") throw new Error("This browser cannot run WebAssembly. Ask the sender to send the secret another way.");
    const r = await fetch(WASM_URL, { integrity: WASM_SRI, cache: "no-store" });
    if (!r.ok) throw new Error("Could not load the page's code.");
    const { instance } = await WebAssembly.instantiate(await r.arrayBuffer(), {});
    ex = instance.exports;
  }

  const ERR = {
    1: "The link or the secret is damaged.",
    3: "The sender's settings are not safe to run here.",
    4: "A passphrase is needed.",
    5: "Wrong passphrase, or the link is wrong.",
    6: "The secret is damaged.",
    7: "This device could not do the key stretching (not enough memory).",
  };

  async function reveal() {
    $("reveal").disabled = true;
    say("Working... this takes a few seconds on a phone.");
    await new Promise((r) => setTimeout(r, 40));
    const idBytes = b64(sendId);
    const keyBytes = b64(linkKey);
    let pass = null;
    try {
      await loadWasm();
      const needsPass = info.passphrase;
      pass = enc.encode(needsPass ? $("pp").value : "");
      if (needsPass && pass.length === 0) throw new Error(ERR[4]);
      const salt = needsPass ? b64(info.argon.salt) : new Uint8Array(16);
      const a = put(keyBytes), i = put(idBytes), s = put(salt), p = put(pass);
      const rc = ex.vs_derive(a, i, needsPass ? 1 : 0, p, pass.length, s, needsPass ? info.argon.m_kib : 0, needsPass ? info.argon.t : 0, needsPass ? info.argon.p : 0);
      drop(a, 32); drop(s, 16); drop(p, pass.length);
      pass.fill(0);
      $("pp").value = "";
      if (rc !== 0) { drop(i, 16); throw new Error(ERR[rc] || "Could not open the secret."); }
      const t = ex.vs_alloc(32);
      ex.vs_open_token(t);
      const proof = unb64(new Uint8Array(ex.memory.buffer.slice(t, t + 32)));
      drop(t, 32);

      const res = await fetch(`/s/${sendId}/open`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ proof }) });
      if (res.status === 403 || res.status === 429) {
        const j = await res.json();
        drop(i, 16);
        ex.vs_clear();
        const wait = j.nextTry ? ` You can try again at ${when(j.nextTry)}.` : "";
        say((res.status === 403 ? "Wrong passphrase. " : "Too many tries. ") + "The secret was not used up." + wait);
        $("reveal").disabled = false;
        return;
      }
      if (res.status === 404 || res.status === 410) {
        drop(i, 16);
        ex.vs_clear();
        say("This secret is gone: it was opened already, or it expired.");
        return;
      }
      if (!res.ok) throw new Error("The server refused.");
      const blob = new Uint8Array(await res.arrayBuffer());
      const b = put(blob);
      const orc = ex.vs_open(b, blob.length, i);
      drop(b, blob.length); drop(i, 16);
      if (orc !== 0) throw new Error(ERR[orc] || "Could not open the secret.");
      const out = new Uint8Array(ex.memory.buffer.slice(ex.vs_result_ptr(), ex.vs_result_ptr() + ex.vs_result_len()));
      ex.vs_clear();
      const nl = out[1] | (out[2] << 8), ml = out[3] | (out[4] << 8);
      secret = { file: out[0] === 1, name: dec.decode(out.subarray(5, 5 + nl)), body: out.subarray(5 + nl + ml) };
      show();
    } catch (e) {
      if (ex) ex.vs_clear();
      say(e && e.message ? e.message : "Could not open the secret.");
      $("reveal").disabled = false;
    }
  }

  function show() {
    $("ask").hidden = true;
    $("shown").hidden = false;
    say("Here it is.");
    if (secret.file) {
      $("text").textContent = `File: ${secret.name} (${secret.body.length} bytes)`;
      $("download").hidden = false;
    } else {
      $("text").textContent = dec.decode(secret.body);
      $("copy").hidden = false;
    }
  }

  function hide() {
    if (secret) secret.body.fill(0);
    secret = null;
    $("text").textContent = "";
    $("shown").hidden = true;
    say("Hidden. Ask the sender again if you need it.");
  }

  $("reveal").addEventListener("click", reveal);
  $("hide").addEventListener("click", hide);
  $("copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("text").textContent); say("Copied."); } catch { say("Copy failed: select the text and copy it."); }
  });
  $("download").addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([secret.body], { type: "application/octet-stream" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = secret.name || "secret";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  (async () => {
    if (!idm) { say("This is not a Secret Vault link."); return; }
    sendId = idm[1];
    if (!fm) { say("This link is incomplete. Ask the sender to send it again without a link scanner."); return; }
    linkKey = fm[1];
    try {
      const r = await fetch(`/s/${sendId}/info`, { cache: "no-store" });
      info = await r.json();
    } catch { say("Could not reach the server."); return; }
    if (!info.exists) { say("This secret is gone: it expired, was opened already, or was deleted."); return; }
    if (info.opened) { say("This secret was already opened."); return; }
    say(`Someone sent you a secret with Secret Vault. It can be opened ${info.viewsLeft} time${info.viewsLeft === 1 ? "" : "s"}, until ${when(info.expires)}.`);
    if (info.passphrase) { $("pp").hidden = false; $("pp-label").hidden = false; }
    $("ask").hidden = false;
  })();
})();
