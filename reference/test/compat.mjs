// Checks ki-core against the real kindelia client. Needs KINDELIA=path.
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os"; import { join } from "node:path";
import * as K from "../core/ki-core.js";
const BIN = process.env.KINDELIA, dir = mkdtempSync(join(tmpdir(), "kc-"));
const HTTP = "18420", node = `127.0.0.1:${HTTP}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const get = async (p) => (await fetch(`http://${node}${p}`)).json();
const cli = (...a) => execFileSync(BIN, [...a, "--node", node], { cwd: dir }).toString().trim();
let ok = 0, bad = 0;
const check = (name, c) => { c ? ok++ : bad++; console.log((c ? "ok   " : "FAIL ") + name); };

const seed = K.newSeed(); writeFileSync(join(dir, "w.key"), K.hex(seed) + "\n");
const net = `${Math.floor(Date.now() / 1000)}:21`; const [start, level] = net.split(":").map(Number);
let n = spawn(BIN, ["node", "--dir", join(dir, "c"), "--net", net, "--http", HTTP, "--port", "42900"], { stdio: "ignore" });
await sleep(800);
const addr = cli("key", "w.key");
check("address matches kindelia key", addr === K.addressOf(seed, start, level));
n.kill(); await sleep(300);
n = spawn(BIN, ["node", "--dir", join(dir, "c"), "--net", net, "--http", HTTP, "--port", "42900", "--mine", addr, "--threads", "2"], { stdio: "ignore" });
for (;;) { await sleep(500); const e = await get(`/entry/${addr}`).catch(() => ({})); if (e.coin > 50_000_000) break; }
const dest = K.addressOf(K.newSeed(), start, level);
const sentFile = () => K.parseSentFile(readFileSync(join(dir, `w.key.${start}.${level}.sent`), "utf8"));
// 1: to a new account, first key
const e1 = await get(`/entry/${addr}`);
const js1 = K.makePayment({ seed, start, level, chainKey: e1.key, record: [], to: dest, units: K.parseKi("2.5"), toKind: "none" });
console.log(cli("send", dest, "2.5", "--wallet", "w.key"));
const r1 = sentFile();
check("payment 1: same signed bytes as the client", r1[0].hex === js1.hex && r1[0].nth === js1.nth);
for (;;) { await sleep(500); const d = await get(`/entry/${dest}`); if (d.kind === "account") break; }
// 2: to an existing account, key rotated, custom fee
const e2 = await get(`/entry/${addr}`);
const js2 = K.makePayment({ seed, start, level, chainKey: e2.key, record: r1, to: dest, units: K.parseKi("0.000001"), fees: 1234n, toKind: "account" });
console.log(cli("send", dest, "0.000001", "--wallet", "w.key", "--fee", "1234"));
const r2 = sentFile();
check("payment 2: same signed bytes after rotation", r2[1].hex === js2.hex && r2[1].nth === js2.nth);
check("planSend resends nothing once mined", js2.resend.length === 0);
// 3: JS-signed payment accepted by the node, then the client continues after it
for (;;) { await sleep(500); if ((await get(`/entry/${addr}`)).key === K.txFields(r2[1].hex).next) break; }
const e3 = await get(`/entry/${addr}`);
const js3 = K.makePayment({ seed, start, level, chainKey: e3.key, record: r2, to: dest, units: 7n * K.UNITS, toKind: "account" });
const post = await (await fetch(`http://${node}/tx`, { method: "POST", body: js3.hex })).json();
check("node accepts a JS-signed payment", post.ok === 1 && post.hash === js3.hash);
writeFileSync(join(dir, `w.key.${start}.${level}.sent`), K.formatSentFile([...r2, { nth: js3.nth, hex: js3.hex }]));
for (;;) { await sleep(500); if ((await get(`/entry/${dest}`)).coin === 2_500_001 + 7_000_000) break; }
check("JS payment landed", true);
console.log(cli("send", dest, "1", "--wallet", "w.key"));
const r4 = sentFile();
check("client continues after JS payment with the next key", r4[3].nth === js3.nth + 1);
check("restore guard: knows its own key", K.knowsKey(seed, start, level, r4, (await get(`/entry/${addr}`)).key));
check("restore guard: empty record does not know a moved key", !K.knowsKey(seed, start, level, [], (await get(`/entry/${addr}`)).key));
n.kill();
console.log(`${ok} passed, ${bad} failed`); process.exit(bad ? 1 : 0);
