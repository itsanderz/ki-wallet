// Ki Wallet app entry: loads the Rust core (WebAssembly), creates the
// wallet engine, and gives the page the small API its screens call
// (window.kiApi, window.kiState, window.kiQr). The same bundle runs as the
// web wallet, inside the desktop app and inside the browser extension.

import init, * as ki from "../../pkg/web/ki_wasm.js";
import { Wallet, localStorageStorage, chromeStorage, WalletError } from "./engine/wallet.js";

export const VERSION = "0.2.0";

const inExtension = typeof chrome !== "undefined" && !!chrome?.storage?.local && !!chrome?.runtime?.id;
const inTauri = typeof window !== "undefined" && !!window.__TAURI_INTERNALS__;
const host = inExtension ? "extension" : inTauri ? "desktop" : "web";

let wallet = null;

async function start() {
  await init({ module_or_path: new URL("./ki_wasm_bg.wasm", import.meta.url) });
  wallet = new Wallet({
    ki,
    storage: inExtension ? chromeStorage() : localStorageStorage(),
    gateway: globalThis.KI_DEFAULT_GATEWAY,
  });
  // ?gateway=https://... sets the server once (handy for testing).
  const g = new URLSearchParams(location.search).get("gateway");
  if (g) await wallet.saveSettings({ gateway: g });
  // Cross-tab: when another tab locks, removes or changes the wallet, follow.
  if (!inExtension) {
    addEventListener("storage", (e) => { if (e.key === "kiwallet:vault" && !e.newValue) wallet.lock(); });
  }
}

window.kiReady = start();

window.kiQr = (text) => "data:image/svg+xml;charset=utf-8," + encodeURIComponent(ki.qrSvg(text));

window.kiState = async () => {
  const has = await wallet.hasWallet();
  const st = await wallet.settings();
  const v = has ? await wallet.refresh() : { unlocked: false, online: true, network: {}, activity: [], pending: [], mining: {} };
  return {
    ...v,
    version: VERSION,
    host,
    has_wallet: has,
    unlocked: wallet.unlocked,
    node: { mode: "light", note: null, log: [], kindelia: null },
    settings: { ...st, node: st.gateway, mine: false, threads: 1 },
    cpus: navigator.hardwareConcurrency || 1,
    data: host === "web" ? "this browser" : host === "extension" ? "this extension" : "this computer",
    now: Date.now() / 1000,
  };
};

const readFile = (f) => new Promise((ok, bad) => {
  const r = new FileReader();
  r.onload = () => ok(String(r.result));
  r.onerror = () => bad(new Error(`Can't read ${f.name}.`));
  r.readAsText(f);
});

function fail(e) {
  const out = new Error(e?.message || String(e));
  if (e instanceof WalletError) { out.kind = e.kind; out.wait = e.wait; }
  throw out;
}

window.kiApi = async (path, b) => {
  try {
    switch (path) {
      case "ping": wallet.touch(); return { ok: true };
      case "new-phrase": return { words: wallet.newPhrase() };
      case "create": await wallet.create(b.password, b.checks); return { ok: true };
      case "restore": await wallet.restore(b.phrase, b.password); return { ok: true };
      case "import": {
        // b.key: hex text, or b.files: File[] (wallet.key and its .sent files)
        let key = (b.key || "").trim();
        const sent = {};
        for (const f of b.files || []) {
          const m = /\.(\d+)\.(\d+)\.sent$/.exec(f.name);
          if (m) sent[`${m[1]}:${m[2]}`] = await readFile(f);
          else if (!key) key = (await readFile(f)).trim().split("\n")[0];
        }
        if (!key) throw new Error("Choose your wallet.key file, or paste its 64 hex digits.");
        await wallet.importKey(key, b.password, sent);
        return { ok: true, copied: Object.keys(sent) };
      }
      case "unlock": await wallet.unlock(b.password); return { ok: true };
      case "lock": wallet.lock(); return { ok: true };
      case "send": return await wallet.send({ to: b.to, amount: b.amount, fee: b.fee, confirmRestored: !!b.confirm_restored });
      case "reveal": return await wallet.reveal(b.password);
      case "password": await wallet.changePassword(b.old, b.new); return { ok: true };
      case "remove": await wallet.remove(b.password); return { ok: true };
      case "settings": {
        const patch = {};
        for (const k of ["fee", "autolock"]) if (k in b) patch[k] = Math.max(0, Math.floor(+b[k]));
        if ("gateway" in b) patch.gateway = b.gateway;
        await wallet.saveSettings(patch);
        return { ok: true };
      }
      case "contacts": {
        const list = (b.contacts || []).map((c) => ({ name: String(c.name || "").trim().slice(0, 60), addr: String(c.addr || "").trim().toLowerCase() }));
        if (list.some((c) => !c.name || !ki.isAddress(c.addr))) throw new Error("A contact needs a name and a 64-digit address.");
        await wallet.saveSettings({ contacts: list });
        return { ok: true };
      }
      case "export-records": return await wallet.exportRecords();
      default: throw new Error("No such action.");
    }
  } catch (e) { fail(e); }
};
