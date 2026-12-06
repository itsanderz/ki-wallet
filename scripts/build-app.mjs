// Builds the shared app into dist/web: bundle, WebAssembly and page.
// Needs pkg/web (wasm-pack --target web). Usage: node scripts/build-app.mjs [--gateway URL]
import { build } from "esbuild";
import { mkdirSync, copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "dist/web");
const i = process.argv.indexOf("--gateway");
const gateway = i > 0 ? process.argv[i + 1] : process.env.KI_GATEWAY || "https://kindeliascan.com/wallet/api";
mkdirSync(out, { recursive: true });
await build({
  entryPoints: [join(root, "app/src/main.js")],
  bundle: true, format: "esm", target: "es2022", minify: true, sourcemap: false,
  outfile: join(out, "app.js"),
  banner: { js: `globalThis.KI_DEFAULT_GATEWAY = ${JSON.stringify(gateway)};` },
  legalComments: "none",
});
copyFileSync(join(root, "pkg/web/ki_wasm_bg.wasm"), join(out, "ki_wasm_bg.wasm"));
// Move the page's inline scripts into files so the page runs with no
// 'unsafe-inline' scripts (required by browser extensions, safer everywhere).
let page = readFileSync(join(root, "app/index.html"), "utf8");
let n = 0;
page = page.replace(/<script>([\s\S]*?)<\/script>/g, (_, code) => {
  const name = `page-${++n}.js`;
  writeFileSync(join(out, name), code.trim() + "\n");
  return `<script src="./${name}"></script>`;
});
page = page.replace("script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'", "script-src 'self' 'wasm-unsafe-eval'");
if (/\son(click|change|submit|input|load)=/.test(page)) throw new Error("inline event handler left in app/index.html");
writeFileSync(join(out, "index.html"), page);
console.log(`built ${out} (default server ${gateway})`);
