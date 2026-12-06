// Packs dist/web as a Chrome / Edge / Brave extension (Manifest V3) in dist/extension.
// Run scripts/build-app.mjs first. The toolbar button opens the wallet in a tab.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync, copyFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const web = join(root, "dist/web");
const out = join(root, "dist/extension");
const version = JSON.parse(readFileSync(join(root, "desktop/src-tauri/tauri.conf.json"), "utf8")).version || "0.2.0";
rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "icons"), { recursive: true });
cpSync(web, out, { recursive: true });
for (const [size, file] of [[32, "32x32.png"], [64, "64x64.png"], [128, "128x128.png"]])
  copyFileSync(join(root, "desktop/src-tauri/icons", file), join(out, "icons", `${size}.png`));
writeFileSync(join(out, "background.js"),
  `chrome.action.onClicked.addListener(() => chrome.tabs.create({ url: chrome.runtime.getURL("index.html") }));
`);
writeFileSync(join(out, "manifest.json"), JSON.stringify({
  manifest_version: 3,
  name: "Ki Wallet",
  short_name: "Ki Wallet",
  description: "Hold, send and receive Ki on Kindelia. Light mode: nothing to download, keys stay in your browser.",
  version,
  icons: { 32: "icons/32.png", 64: "icons/64.png", 128: "icons/128.png" },
  action: { default_title: "Ki Wallet", default_icon: { 32: "icons/32.png", 64: "icons/64.png" } },
  background: { service_worker: "background.js" },
  permissions: ["storage"],
  content_security_policy: {
    extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
  },
}, null, 2) + "\n");
console.log(`built ${out} (version ${version})`);
