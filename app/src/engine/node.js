// Talks to a Kindelia node: a Ki Gateway (light mode: CORS, /history), or
// a node's raw HTTP API (full mode, desktop only, where CORS does not
// apply). Pass `fetch` to use another implementation (Tauri's HTTP plugin).

export class NodeClient {
  constructor(base, { fetch: f } = {}) {
    this.base = String(base).replace(/\/+$/, "");
    this.fetch = f || globalThis.fetch.bind(globalThis);
    this.hasHistory = null;  // learned on first use
  }

  async get(path) {
    let r;
    try {
      r = await this.fetch(this.base + path, { method: "GET", cache: "no-store" });
    } catch (e) {
      throw new NodeError(`Can't reach ${this.base}.`, 0);
    }
    if (!r.ok) {
      let why = `The node answered ${r.status}.`;
      try { why = (await r.json()).why || why; } catch {}
      throw new NodeError(why, r.status);
    }
    return r.json();
  }

  info() { return this.get("/info"); }
  entry(addr) { return this.get(`/entry/${addr}`); }

  async pool() {
    const out = [];
    for (let from = 0; ; from += 32) {
      const page = await this.get(`/pool?from=${from}`);
      out.push(...page);
      if (page.length < 32) return out;
    }
  }

  async postTx(hex) {
    let r;
    try {
      r = await this.fetch(this.base + "/tx", { method: "POST", body: hex,
        headers: { "Content-Type": "text/plain" } });
    } catch {
      throw new NodeError(`Can't reach ${this.base}.`, 0);
    }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new NodeError(j.why || `The node answered ${r.status}.`, r.status);
    return { ok: j.ok === 1 || j.ok === true, hash: j.hash, why: j.why || "" };
  }

  // An address's payments and mining. From a gateway's /history; from a
  // raw node, by scanning blocks into `cache` (an object the caller keeps).
  async history(addr, cache) {
    if (this.hasHistory !== false) {
      try {
        const h = await this.get(`/history/${addr}`);
        this.hasHistory = true;
        return h;
      } catch (e) {
        if (e.status !== 404) throw e;
        this.hasHistory = false;
      }
    }
    return scanHistory(this, addr, cache);
  }
}

export class NodeError extends Error {
  constructor(msg, status) { super(msg); this.status = status; }
}

// --------------------------------------------------- scan (raw node only)

const PAY = /\+\+-\(\((\d+), (\d+), (\d+), (\d+)\), (\d+),/;
const toAddr = (nums) => nums.map((n) => {
  let x = BigInt(n), s = "";
  for (let i = 0; i < 8; i++) { s += Number(x & 255n).toString(16).padStart(2, "0"); x >>= 8n; }
  return s;
}).join("");

async function scanHistory(node, addr, c) {
  if (c.addr !== addr) Object.assign(c, { addr, tip: -1, recent: {}, txs: [], mined: [] });
  const info = await node.info();
  const best = info.best;
  if (best) {
    const seen = {}, newTxs = [], newMined = [];
    let h = best.height, common = -1;
    outer: while (h >= 0) {
      const page = await node.get(`/blocks?from=${h}`);
      if (!page.length) break;
      for (const b of page) {
        if (c.recent[b.height] === b.hash) { common = b.height; break outer; }
        const lows = Object.keys(c.recent).map(Number);
        if (c.tip >= 0 && lows.length && b.height < Math.min(...lows)) {
          Object.assign(c, { tip: -1, recent: {}, txs: [], mined: [] });
          return scanHistory(node, addr, c);
        }
        seen[b.height] = b.hash;
        let fees = 0;
        if (b.count) {
          const full = await node.get(`/block/${b.height}`);
          full.txns.forEach((t) => {
            fees += t.fees || 0;
            const m = PAY.exec(t.body || "");
            const to = m ? toAddr(m.slice(1, 5)) : null;
            if (t.from === addr || to === addr) {
              newTxs.push({ hash: t.hash, height: b.height, time: b.time, from: t.from, to,
                            amount: m ? Number(m[5]) : 0, fees: t.fees, why: t.why ?? null });
            }
          });
        }
        if (b.mine === addr) newMined.push([b.height, b.time, (b.reward || 0) + fees]);
      }
      h = page[page.length - 1].height - 1;
    }
    if (Object.keys(seen).length) {
      c.txs = c.txs.filter((t) => t.height <= common).concat(newTxs.sort((a, b) => a.height - b.height));
      c.mined = c.mined.filter((m) => m[0] <= common).concat(newMined.sort((a, b) => a[0] - b[0]));
      const recent = {};
      for (const [k, v] of Object.entries(c.recent)) if (+k <= common) recent[k] = v;
      Object.assign(recent, seen);
      c.recent = Object.fromEntries(Object.keys(recent).map(Number).sort((a, b) => a - b).slice(-512).map((k) => [k, recent[k]]));
      c.tip = best.height;
    }
  }
  const now = Date.now() / 1000;
  const days = {};
  for (const [hgt, t, amt] of c.mined) {
    const d = new Date(t * 1000).toISOString().slice(0, 10);
    const x = days[d] ||= { day: d, blocks: 0, amount: 0, time: t, height: hgt };
    x.blocks++; x.amount += amt; x.time = Math.max(x.time, t); x.height = Math.max(x.height, hgt);
  }
  const sum = (f) => c.mined.filter(f).reduce((a, m) => a + m[2], 0);
  return {
    address: addr,
    txs: [...c.txs].reverse().slice(0, 500),
    mined: { blocks: c.mined.length, earned: sum(() => true), last: c.mined.at(-1)?.[1] ?? null,
             blocks_1h: c.mined.filter((m) => m[1] >= now - 3600).length,
             earned_1h: sum((m) => m[1] >= now - 3600), earned_24h: sum((m) => m[1] >= now - 86400),
             days: Object.values(days).sort((a, b) => (a.day < b.day ? 1 : -1)) },
    indexed_to: c.tip,
  };
}
