// Wallet engine through a Ki Gateway: GATEWAY=url SEED=hex
import { createRequire } from "node:module"; const ki = createRequire(import.meta.url)("../../pkg/node/ki_wasm.js");
import { Wallet, memoryStorage } from "../src/engine/wallet.js";
const G = process.env.GATEWAY, SEED = process.env.SEED;
let bad = 0; const check = (n, c) => { if (!c) bad++; console.log((c ? "ok   " : "FAIL ") + n); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const a = new Wallet({ ki, storage: memoryStorage(), gateway: G });
await a.importKey(SEED, "password1");
let v = await a.refresh();
check("online through gateway, light mode", v.online && v.light);
console.log("balance", ki.formatKi(String(v.balance)), "mined", v.mining.blocks);
const b = new Wallet({ ki, storage: memoryStorage(), gateway: G });
const words = b.newPhrase();
await b.create("password2", { 0: words[0], 1: words[1], 2: words[2] });
const vb = await b.refresh(); const dest = vb.address;
let t = performance.now();
const r1 = await a.send({ to: dest, amount: "3.25" });
console.log("send ms", Math.round(performance.now() - t), r1);
v = await a.refresh(); check("pending shows", v.pending.length === 1);
for (let i = 0; i < 40; i++) { await sleep(500); if ((await b.refresh()).balance === 3_250_000) break; }
check("recipient received 3.25 Ki", (await b.refresh()).balance === 3_250_000);
for (let i = 0; i < 20; i++) { await sleep(500); v = await a.refresh(); if (v.activity.some((x) => x.kind === "sent")) break; }
check("sender history shows the payment", v.activity.some((x) => x.kind === "sent" && x.amount === 3_250_000));
const vb2 = await b.refresh();
check("recipient history shows it", vb2.activity.some((x) => x.kind === "received" && x.peer === v.address));
// two quick sends in a row: second must rotate correctly while first pending
await a.send({ to: dest, amount: "1" }); await a.send({ to: dest, amount: "2" });
for (let i = 0; i < 40; i++) { await sleep(500); if ((await b.refresh()).balance === 6_250_000) break; }
check("two back-to-back sends both land", (await b.refresh()).balance === 6_250_000);
// restore guard: a second device restored from the same key
const c = new Wallet({ ki, storage: memoryStorage(), gateway: G });
await c.restore(SEED, "password3"); await c.refresh();
try { await c.send({ to: dest, amount: "1" }); check("restored wallet asks first", false); }
catch (e) { check("restored wallet asks first", e.kind === "confirm_restored" && e.wait > 0); }
// insufficient funds, bad address, locked
try { await b.send({ to: v.address, amount: "100" }); check("insufficient", false); } catch (e) { check("insufficient funds refused", /Not enough/.test(e.message)); }
try { await a.send({ to: "zz", amount: "1" }); check("bad addr", false); } catch (e) { check("bad address refused", /64 hex/.test(e.message)); }
a.lock(); try { await a.send({ to: dest, amount: "1" }); check("locked", false); } catch (e) { check("locked wallet refuses", e.kind === "locked"); }
await a.unlock("password1"); check("unlock again", a.unlocked);
const rec = await a.exportRecords(); check("records export as .sent text", Object.values(rec)[0].split("\n").filter(Boolean).length === 3);
console.log(bad ? `${bad} failed` : "all passed"); process.exit(bad);
