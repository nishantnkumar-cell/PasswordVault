// Builds the recipient page's assets into src/index.js (docs/design/secure-send.md 4.3):
//   node build/send-assets.mjs <vault_send_wasm.wasm>          write the block
//   node build/send-assets.mjs <vault_send_wasm.wasm> --check  fail if index.js differs
// The inline script and style are pinned by their SHA-256 in the CSP; the WASM
// is fetched with Subresource Integrity (SHA-384) and its name carries a hash.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const [wasmPath, flag] = process.argv.slice(2);
if (!wasmPath) throw new Error("usage: send-assets.mjs <wasm> [--check]");

const wasm = readFileSync(wasmPath);
const sha = (alg, data) => createHash(alg).update(data).digest("base64");
const wasmSri = `sha384-${sha("sha384", wasm)}`;
const wasmName = `/s/_/app-${createHash("sha256").update(wasm).digest("hex").slice(0, 16)}.wasm`;

const read = (f) => readFileSync(join(root, "page", f), "utf8").replace(/\n$/, "");
const style = read("page.css");
const script = read("page.js").replace("__WASM_URL__", wasmName).replace("__WASM_SRI__", wasmSri);
const html = read("page.html").replace("__STYLE__", () => style).replace("__SCRIPT__", () => script) + "\n";

const csp = [
  "default-src 'none'",
  `script-src 'sha256-${sha("sha256", script)}' 'wasm-unsafe-eval'`,
  `style-src 'sha256-${sha("sha256", style)}'`,
  "connect-src 'self'",
  "img-src 'none'",
  "font-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "require-trusted-types-for 'script'",
].join("; ");

const BEGIN = "// ---- BEGIN GENERATED SEND ASSETS (server/sync/build/send-assets.mjs; do not edit) ----\n";
const END = "// ---- END GENERATED SEND ASSETS ----\n";
const block =
  BEGIN +
  `const SEND_PAGE = ${JSON.stringify(html)};\n` +
  `const SEND_CSP = ${JSON.stringify(csp)};\n` +
  `const SEND_WASM_PATH = ${JSON.stringify(wasmName)};\n` +
  `const SEND_WASM_SRI = ${JSON.stringify(wasmSri)};\n` +
  `const SEND_WASM_B64 = ${JSON.stringify(wasm.toString("base64"))};\n` +
  END;

const file = join(root, "src", "index.js");
const src = readFileSync(file, "utf8");
const a = src.indexOf(BEGIN);
const b = src.indexOf(END);
if (a < 0 || b < a) throw new Error("markers missing in src/index.js");
const next = src.slice(0, a) + block + src.slice(b + END.length);
if (flag === "--check") {
  if (next !== src) {
    console.error("src/index.js does not match page/ and the given wasm: run build/send-assets.mjs");
    process.exit(1);
  }
} else {
  writeFileSync(file, next);
}
console.log(`script sha256-${sha("sha256", script)}\nstyle sha256-${sha("sha256", style)}\nwasm ${wasmSri} ${wasmName}`);
