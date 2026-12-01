// Offer to save a login a page just sent, or to change a saved password
// (vaultd then asks in its own window too).
const api = globalThis.browser ?? globalThis.chrome;
const ask = (msg) => api.runtime.sendMessage(msg);
const $ = (id) => document.getElementById(id);

async function load() {
  const r = await ask({ type: "details" });
  if (!r?.ok) return;
  const host = new URL(r.origin).host;
  $("name").value = r.title;
  $("user").value = r.username;
  $("secret").value = "•".repeat(Math.min(r.length, 24));
  if (r.update) {
    $("heading").textContent = "Update the saved password?";
    $("intro").textContent = `You changed the password for ${r.username || "this login"} on ${host}.`;
    $("go").textContent = "Update password";
    $("name-box").hidden = true;
    $("user").readOnly = true;
  } else {
    $("intro").textContent = `You just signed in or signed up on ${host}.`;
  }
}

let shown = false;
$("show").onclick = async () => {
  if (shown) {
    load();
    $("show").textContent = "Show";
    shown = false;
    return;
  }
  const r = await ask({ type: "reveal" });
  if (!r?.ok) return;
  $("secret").type = "text";
  $("secret").value = r.secret;
  $("show").textContent = "Hide";
  shown = true;
};
$("save").onsubmit = async (e) => {
  e.preventDefault();
  $("go").disabled = true;
  $("message").textContent = $("go").textContent === "Update password" ? "Confirm in the Secret Vault window." : "";
  const r = await ask({ type: "save", title: $("name").value, username: $("user").value });
  $("go").disabled = false;
  if (!r?.ok) $("message").textContent = r?.error || "Not saved.";
};
$("later").onclick = () => ask({ type: "later" });
$("never").onclick = () => ask({ type: "never" });
addEventListener("keydown", (e) => e.key === "Escape" && ask({ type: "later" }));
load();
