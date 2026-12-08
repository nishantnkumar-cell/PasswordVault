// The phishing warning shown in a page: this extension's own page in a
// frame, so the page around it cannot read what it says. The background
// script keeps the warning for the tab; the page helper only opens the frame.
const api = globalThis.browser ?? globalThis.chrome;
const ask = (msg) => api.runtime.sendMessage(msg);

async function load() {
  const r = await ask({ type: "details" });
  if (!r?.ok) return ask({ type: "close" });
  document.getElementById("title").textContent = r.title;
  document.getElementById("body").textContent = r.body;
  if (r.site) {
    const go = document.getElementById("go");
    go.textContent = `Go to ${r.site}`;
    go.hidden = false;
    go.onclick = () => ask({ type: "go" });
  }
  document.getElementById("close").focus();
}

document.getElementById("close").onclick = () => ask({ type: "close" });
addEventListener("keydown", (e) => e.key === "Escape" && ask({ type: "close" }));
load();
