// Builds the shared app into dist/web: bundle, WebAssembly and page.
// Needs pkg/web (wasm-pack --target web). Usage: node scripts/build-app.mjs [--gateway URL]
import { build } from "esbuild";
import { mkdirSync, copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "dist/web");
const i = process.argv.indexOf("--gateway");
const gateway = i > 0 ? process.argv[i + 1] : process.env.KI_GATEWAY || "https://kindeliascan.com/api";
mkdirSync(out, { recursive: true });
await build({
  entryPoints: [join(root, "app/src/main.js")],
  bundle: true, format: "esm", target: "es2022", minify: true, sourcemap: false,
  outfile: join(out, "app.js"),
  banner: { js: `globalThis.KI_DEFAULT_GATEWAY = ${JSON.stringify(gateway)};` },
  legalComments: "none",
});
copyFileSync(join(root, "pkg/web/ki_wasm_bg.wasm"), join(out, "ki_wasm_bg.wasm"));
copyFileSync(join(root, "app/index.html"), join(out, "index.html"));
console.log(`built ${out} (default server ${gateway})`);
