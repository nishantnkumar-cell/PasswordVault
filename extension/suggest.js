// The list shown under a login field: this site's logins, titles and
// usernames only. Choosing one asks the background script to fill it.
const api = globalThis.browser ?? globalThis.chrome;
const ask = (msg) => api.runtime.sendMessage(msg);

async function load() {
  const r = await ask({ type: "items" });
  const box = document.getElementById("items");
  if (!r?.ok || !r.items.length) return ask({ type: "close" });
  document.getElementById("where").textContent = `Secret Vault · ${new URL(r.origin).host}`;
  for (const item of r.items) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "pick";
    b.setAttribute("role", "listitem");
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.setAttribute("aria-hidden", "true");
    badge.textContent = (item.title.trim()[0] || "?").toUpperCase();
    const who = document.createElement("span");
    who.className = "who";
    const t = document.createElement("b");
    t.textContent = item.title;
    const u = document.createElement("span");
    u.textContent = item.subtitle;
    who.append(t, u);
    const go = document.createElement("span");
    go.className = "go";
    go.textContent = "Fill";
    b.append(badge, who, go);
    b.onclick = () => ask({ type: "fill", id: item.id });
    box.append(b);
  }
}

document.getElementById("not-here").onclick = () => ask({ type: "notHere" });
addEventListener("keydown", (e) => e.key === "Escape" && ask({ type: "close" }));
load();
