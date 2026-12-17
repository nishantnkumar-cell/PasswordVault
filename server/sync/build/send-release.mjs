// Writes the recipient page and its WebAssembly, exactly as the Worker in
// src/index.js serves them, so a release can list their hashes
// (docs/design/secure-send.md 4.3 and plan item 5):
//   node build/send-release.mjs <out-dir> <version>
// Run after contrib/send/build-wasm.sh --check, which shows that what is
// embedded is what the source builds. Fails if the page does not pin the WASM
// and the script it carries.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const [out, version] = process.argv.slice(2);
if (!out || !version) throw new Error("usage: send-release.mjs <out-dir> <version>");

const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "src", "index.js"), "utf8");
const constant = (name) => {
  const m = src.match(new RegExp(`^const ${name} = (".*");$`, "m"));
  if (!m) throw new Error(`no ${name} in src/index.js`);
  return JSON.parse(m[1]);
};
const page = constant("SEND_PAGE");
const wasm = Buffer.from(constant("SEND_WASM_B64"), "base64");
const sha = (alg, data, enc = "base64") => createHash(alg).update(data).digest(enc);

const sri = `sha384-${sha("sha384", wasm)}`;
const script = page.match(/<script>([\s\S]*)<\/script>/)?.[1];
if (sri !== constant("SEND_WASM_SRI") || !page.includes(sri) || !page.includes(constant("SEND_WASM_PATH"))) {
  throw new Error("the page does not pin the embedded WebAssembly");
}
if (script === undefined || !constant("SEND_CSP").includes(`'sha256-${sha("sha256", script)}'`)) {
  throw new Error("the Content-Security-Policy does not pin the page's script");
}

for (const [name, data] of [
  [`secret-vault-send-${version}.html`, page],
  [`secret-vault-send-${version}.wasm`, wasm],
]) {
  writeFileSync(join(out, name), data);
  console.log(`${sha("sha256", data, "hex")}  ${name}`);
}
