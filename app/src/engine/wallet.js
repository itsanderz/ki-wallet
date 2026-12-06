// The wallet engine shared by the web wallet, the desktop app and the
// extension: storage, lock/unlock, balances, and sending with the one-time
// key guards. Keys, signing and the guards' logic are the Rust core
// (ki-wasm); the seed stays inside WebAssembly memory. The UI only calls
// this.

import { NodeClient } from "./node.js";

export const DEFAULT_GATEWAY = "https://kindeliascan.com/wallet/api";
const RESTORE_QUIET = 600;  // seconds without a stray Tx before a restored send

// ------------------------------------------------------------------ storage
// async get(key) -> value | undefined; async set(key, value); async remove(key)

export const memoryStorage = () => {
  const m = new Map();
  return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, structuredClone(v)),
           remove: async (k) => void m.delete(k) };
};

export const localStorageStorage = (prefix = "kiwallet:") => ({
  get: async (k) => { const v = localStorage.getItem(prefix + k); return v == null ? undefined : JSON.parse(v); },
  set: async (k, v) => localStorage.setItem(prefix + k, JSON.stringify(v)),
  remove: async (k) => localStorage.removeItem(prefix + k),
});

export const chromeStorage = () => ({
  get: async (k) => (await chrome.storage.local.get(k))[k],
  set: async (k, v) => chrome.storage.local.set({ [k]: v }),
  remove: async (k) => chrome.storage.local.remove(k),
});

// One signature at a time, across tabs and windows where the browser can
// do that (Web Locks), else within this page.
let chain = Promise.resolve();
function exclusive(fn) {
  if (globalThis.navigator?.locks?.request) return navigator.locks.request("kiwallet-sign", fn);
  const run = chain.then(fn, fn);
  chain = run.catch(() => {});
  return run;
}

export class WalletError extends Error {
  constructor(msg, kind, extra = {}) { super(msg); this.kind = kind; Object.assign(this, extra); }
}

const DEFAULT_SETTINGS = { gateway: DEFAULT_GATEWAY, fee: 1000, autolock: 15, contacts: [] };

export class Wallet {
  // ki: the ki-wasm module, already initialised.
  constructor({ ki, storage, fetch, gateway } = {}) {
    if (!ki) throw new Error("Wallet needs the ki-wasm module");
    this.K = ki;
    this.storage = storage || memoryStorage();
    this.fetchImpl = fetch;
    this.defaultGateway = gateway || DEFAULT_GATEWAY;
    this.keyring = null;
    this.active = 0;
    this.quiet = {};
    this.scanCache = {};
    this.state = { info: null, entry: null, pool: [], history: null, online: false, error: null };
  }

  // ------------------------------------------------------------ settings
  async settings() { return { ...DEFAULT_SETTINGS, gateway: this.defaultGateway, ...(await this.storage.get("settings")) }; }
  async saveSettings(patch) {
    const s = { ...(await this.settings()), ...patch };
    if (patch.gateway !== undefined) {
      const g = String(patch.gateway).trim().replace(/\/+$/, "");
      if (!/^https?:\/\/[^\s/]+/.test(g)) throw new WalletError("Enter a node address starting with https:// or http://.");
      s.gateway = g; this.node = null; this.scanCache = {};
    }
    await this.storage.set("settings", s);
    return s;
  }
  async client() {
    if (!this.node) this.node = new NodeClient((await this.settings()).gateway, { fetch: this.fetchImpl });
    return this.node;
  }

  // ------------------------------------------------------------ vault
  async hasWallet() { return !!(await this.storage.get("vault")); }
  get unlocked() { return this.keyring !== null; }
  touch() { if (this.keyring) this.active = Date.now(); }

  async checkAutolock() {
    const mins = (await this.settings()).autolock;
    if (this.keyring && mins && Date.now() - this.active > mins * 60000) this.lock();
  }

  wrap(fn) {
    try { return fn(); } catch (e) { throw new WalletError(e.message || String(e)); }
  }
  async install(keyring, password, record = null) {
    if (await this.hasWallet()) { keyring.free(); throw new WalletError("A wallet already exists here. Remove it first in Settings."); }
    if (typeof password !== "string" || password.length < 8) throw new WalletError("Use a password of at least 8 characters.");
    await this.storage.set("vault", keyring.seal(password, Math.floor(Date.now() / 1000)));
    if (record) await this.storage.set("records", record);
    this.lock();
    this.keyring = keyring; this.active = Date.now();
  }
  newPhrase() { this.pending?.free(); this.pending = this.K.Keyring.generate(); return this.pending.phrase(); }
  async create(password, checks) {
    if (!this.pending) throw new WalletError("Start again: no new phrase is waiting.");
    const words = this.pending.phrase();
    if (Object.keys(checks || {}).length < 3) throw new WalletError("Confirm three words of the phrase.");
    for (const [i, w] of Object.entries(checks)) {
      if (words[+i] !== String(w).trim().toLowerCase()) throw new WalletError(`Word ${+i + 1} doesn't match.`);
    }
    if (typeof password !== "string" || password.length < 8) throw new WalletError("Use a password of at least 8 characters.");
    const k = this.pending; this.pending = null;
    await this.install(k, password);
  }
  async restore(phrase, password) { await this.install(this.wrap(() => this.K.Keyring.fromPhrase(phrase)), password); }
  // A wallet.key's hex, and optionally its .sent files: {"START:LEVEL": text}.
  async importKey(keyText, password, sentFiles = {}) {
    const k = this.wrap(() => this.K.Keyring.fromPhrase(String(keyText).trim()));
    const records = {};
    for (const [net, text] of Object.entries(sentFiles)) records[net] = this.K.parseSentFile(text);
    await this.install(k, password, records);
  }
  async openVault(password, msg = "Wrong password.") {
    const vault = await this.storage.get("vault");
    if (!vault) throw new WalletError("No wallet here.");
    try { return this.K.Keyring.unseal(vault, password); }
    catch (e) { throw new WalletError(/Wrong password/.test(e.message) ? msg : e.message); }
  }
  async unlock(password) {
    const k = await this.openVault(password);
    this.lock();
    this.keyring = k; this.active = Date.now();
  }
  lock() { if (this.keyring) { this.keyring.free(); this.keyring = null; } }
  async reveal(password) {
    const k = await this.openVault(password);
    try { return { words: k.phrase(), hex: k.keyHex() }; } finally { k.free(); }
  }
  async changePassword(old, next) {
    if (typeof next !== "string" || next.length < 8) throw new WalletError("Use a password of at least 8 characters.");
    const k = await this.openVault(old, "The current password is wrong.");
    try { await this.storage.set("vault", k.seal(next, Math.floor(Date.now() / 1000))); } finally { k.free(); }
  }
  // Keeps the records of used keys, so restoring later stays safe.
  async remove(password) {
    const vault = await this.storage.get("vault");
    if (!vault || !this.K.checkPassword(vault, password)) throw new WalletError("Wrong password.");
    await this.storage.set(`vault.removed-${Date.now()}`, vault);
    await this.storage.remove("vault");
    this.lock();
  }
  // The used-keys record of every network, as .sent file texts, to back up.
  async exportRecords() {
    const all = (await this.storage.get("records")) || {};
    return Object.fromEntries(Object.entries(all).map(([n, r]) => [n, this.K.formatSentFile(r)]));
  }

  // ------------------------------------------------------------ addresses
  async addressFor(net) {
    const all = (await this.storage.get("addresses")) || {};
    if (all[net]) return all[net];
    if (!this.keyring) return null;
    const [s, l] = net.split(":").map(Number);
    all[net] = this.keyring.address(s, l);
    await this.storage.set("addresses", all);
    return all[net];
  }
  async record(net) { return ((await this.storage.get("records")) || {})[net] || []; }
  async saveRecord(net, rec) {
    const all = (await this.storage.get("records")) || {};
    all[net] = rec;
    await this.storage.set("records", all);
  }

  // ------------------------------------------------------------ refresh
  async refresh() {
    await this.checkAutolock();
    const node = await this.client();
    try {
      const info = await node.info();
      const net = `${info.start}:${info.level}`;
      const addr = await this.addressFor(net);
      let entry = null, pool = [], history = null;
      if (addr) {
        [entry, pool] = await Promise.all([node.entry(addr), node.pool()]);
        history = await node.history(addr, this.scanCache[net] ||= {});
        const strays = this.K.strayTxs(pool, addr, await this.record(net));
        if (strays.length || !this.quiet[net]) this.quiet[net] = Date.now();
      }
      Object.assign(this.state, { info, net, address: addr, entry, pool, history, online: true, error: null });
    } catch (e) {
      Object.assign(this.state, { online: false, error: e.message });
    }
    return this.view();
  }

  view() {
    const { info, entry, pool, history, address: addr } = this.state;
    const pending = (pool || []).flatMap((t) => {
      const p = this.K.readPayment(t.body);
      if (!addr || !(t.from === addr || p?.to === addr)) return [];
      const out = t.from === addr;
      return [{ kind: out ? "sent" : "received", amount: p ? Number(p.amount) : 0, fees: out ? t.fees : 0,
                peer: out ? p?.to : t.from, hash: t.hash }];
    });
    const acts = [];
    for (const t of history?.txs || []) {
      if (t.from === addr && t.to === addr) continue;
      const out = t.from === addr;
      acts.push({ kind: out ? "sent" : "received", amount: t.amount, fees: out ? t.fees : 0,
                  peer: out ? t.to : t.from, hash: t.hash, height: t.height, time: t.time, failed: !!t.why });
    }
    for (const d of history?.mined?.days || []) acts.push({ kind: "mined", ...d });
    acts.sort((a, b) => b.time - a.time || b.height - a.height);
    const level = info?.level;
    return {
      unlocked: this.unlocked, online: this.state.online, error: this.state.error,
      address: addr, balance: entry?.coin || 0, funded: entry?.kind === "account",
      pending, activity: acts.slice(0, 200), mining: history?.mined || {},
      network: { id: this.state.net, level, height: info?.best?.height, reward: info?.best?.reward,
                 difficulty: info?.best?.difficulty, peers: info?.peers, pool: info?.pool,
                 is_test: level != null && level < this.K.mainLevel(), node_mining: info?.mining,
                 node_mines_to: info?.mine },
      gateway: this.node?.base, light: this.node?.hasHistory !== false,
    };
  }

  // ------------------------------------------------------------ send
  async send({ to, amount, fee, confirmRestored = false }) {
    const K = this.K;
    if (!this.keyring) throw new WalletError("The wallet is locked.", "locked");
    to = String(to || "").trim().toLowerCase();
    if (!K.isAddress(to)) throw new WalletError("An address is 64 hex digits (0-9, a-f).");
    const units = BigInt(this.wrap(() => K.parseKi(String(amount))));
    if (units === 0n) throw new WalletError("Enter an amount above 0.");
    const fees = BigInt(fee ?? (await this.settings()).fee);
    if (fees < 0n || fees > 1000n * 1000000n) throw new WalletError("That fee is out of range.");
    const keyring = this.keyring;
    const node = await this.client();
    return exclusive(async () => {
      const info = await node.info();
      const { start, level } = info, net = `${start}:${level}`;
      const me = keyring.address(start, level);
      if (to === me) throw new WalletError("That is this wallet's own address.");
      const [entry, dest, pool] = await Promise.all([node.entry(me), node.entry(to), node.pool()]);
      if (entry.kind !== "account") throw new WalletError("This wallet has no coins on this network yet.");
      if (BigInt(entry.coin) < units + fees) {
        throw new WalletError(`Not enough Ki: you have ${K.formatKi(String(entry.coin))}, this needs ${K.formatKi(String(units + fees))} with the fee.`);
      }
      const record = await this.record(net);   // read inside the lock
      if (K.strayTxs(pool, me, record).length) {
        throw new WalletError("A payment from this address, signed somewhere else, is still waiting for a block. " +
          "Wait until it is confirmed, then try again. Use one recovery phrase on one device at a time.", "stray");
      }
      if (!keyring.knowsKey(start, level, record, entry.key)) {
        const left = Math.ceil(RESTORE_QUIET - (Date.now() - (this.quiet[net] || Date.now())) / 1000);
        if (!confirmRestored || left > 0) {
          throw new WalletError("This wallet has sent payments before that it has no record of (it was restored). " +
            "If one of those is still waiting on another device or node, signing now could expose your key. " +
            "Make sure no payment from this wallet is pending anywhere else.", "confirm_restored", { wait: Math.max(0, left) });
        }
      }
      const tx = this.wrap(() => keyring.pay({ start, level, chainKey: entry.key, record, to,
        units: String(units), fees: String(fees), toKind: dest.kind }));
      for (const old of tx.resend) await node.postTx(old).catch(() => {});
      // Keep it before it leaves: a key signs once, so what was signed must
      // be remembered even if the network call fails.
      await this.saveRecord(net, [...record, { nth: tx.nth, hex: tx.hex }]);
      const r = await node.postTx(tx.hex);
      if (!r.ok) throw new WalletError(`Not sent: ${r.why || "the node refused it"}. It stays signed and will be offered again with your next payment.`, "refused");
      return { hash: r.hash || tx.hash, note: r.why };
    });
  }
}
