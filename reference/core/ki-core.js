// Ki Wallet core: keys, recovery phrase, vault, and signed payments for
// Kindelia, in plain JavaScript (browser, desktop webview or Node 18+).
//
// Everything here matches the reference C client (github.com/kindelia/
// kindelia, clang/kindelia.c, tx.c, sign.c): the same wallet.key gives the
// same addresses, and the same payment gives the same signed bytes. The
// tests in test/ check this against the real `kindelia` program.
//
// Nothing here talks to the network: a Node object (see node.js) does.

import { sha3_256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { WORDS } from "./words.js";

export const UNITS = 1_000_000n;     // units per Ki
export const TX_BYTES = 1128;        // a Tx with an empty body
export const SIGN_SUM = 4080;        // what a signed digest's bytes sum to
export const SIZE_USER = 10;         // cells a payment to a new account adds
export const CALL_CELLS = 64;        // cells a call may add (client default)
export const DEFAULT_WORK = 4194304n;
export const DEFAULT_FEE = 1000n;
export const TEST_LEVEL = 21;
export const MAIN_LEVEL = 32;
const BLOCK_SIZE = 1n << 20n;        // checked by the node; a sanity bound here

// ------------------------------------------------------------------ bytes

const enc = new TextEncoder();
export const sha3 = (b) => sha3_256(b);

export function hex(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

export function unhex(s) {
  if (!/^([0-9a-f]{2})*$/i.test(s)) throw new Error("not hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(2 * i, 2), 16);
  return out;
}

export function concat(...parts) {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function le64(n) {
  n = BigInt(n);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) { out[i] = Number(n & 255n); n >>= 8n; }
  return out;
}

function readLe64(b, at) {
  let n = 0n;
  for (let i = 7; i >= 0; i--) n = (n << 8n) | BigInt(b[at + i]);
  return n;
}

export const isAddress = (s) => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);

// -------------------------------------------------------------- amounts

// "12" or "0.5" Ki to units (BigInt). Throws on anything else.
export function parseKi(text) {
  const s = String(text).trim().replace(/,/g, "");
  if (!/^\d{1,10}(\.\d{1,6})?$/.test(s)) throw new Error("Enter an amount like 12 or 0.5 (up to 6 decimals).");
  const [w, f = ""] = s.split(".");
  return BigInt(w) * UNITS + BigInt((f + "000000").slice(0, 6));
}

export function formatKi(units) {
  units = BigInt(units);
  const neg = units < 0n; if (neg) units = -units;
  let s = `${units / UNITS}.${(units % UNITS).toString().padStart(6, "0")}`;
  s = s.replace(/0+$/, "").replace(/\.$/, "");
  return (neg ? "-" : "") + s;
}

// ------------------------------------------------------------------ keys
//
// wallet.key: 32 random bytes. Its n-th secret on a network is
// SHA3(seed | start | level | n); a secret's key is SHA3 of its 32
// Winternitz chain tops (each chain hashed 255 times); the address is the
// key of secret 0. A secret signs once.

export function newSeed() {
  const s = new Uint8Array(32);
  crypto.getRandomValues(s);
  return s;
}

export function nthSecret(seed, start, level, n) {
  return sha3(concat(seed, le64(start), le64(level), le64(n)));
}

function chainPart(secret, i) {
  const b = new Uint8Array(33);
  b.set(secret); b[32] = i;
  return sha3(b);
}

export function signKey(secret) {
  const tops = new Uint8Array(1024);
  for (let i = 0; i < 32; i++) {
    let x = chainPart(secret, i);
    for (let k = 0; k < 255; k++) x = sha3(x);
    tops.set(x, 32 * i);
  }
  return sha3(tops);
}

export const keyHex = (seed, start, level, n) => hex(signKey(nthSecret(seed, start, level, n)));
export const addressOf = (seed, start, level) => keyHex(seed, start, level, 0);

function signMake(secret, digest) {
  const s = new Uint8Array(1024);
  for (let i = 0; i < 32; i++) {
    let x = chainPart(secret, i);
    for (let k = 0; k < digest[i]; k++) x = sha3(x);
    s.set(x, 32 * i);
  }
  return s;
}

// ------------------------------------------------------- recovery phrase
//
// The 32-byte wallet.key as 24 words of the BIP-39 English list (256 bits
// and an 8-bit SHA-256 checksum): an encoding of the file the C client
// uses, not a BIP-39 seed derivation. Same as Ki Wallet (Python).

export function phraseOf(seed) {
  let n = 0n;
  for (const b of seed) n = (n << 8n) | BigInt(b);
  n = (n << 8n) | BigInt(sha256(seed)[0]);
  const out = [];
  for (let i = 0; i < 24; i++) out.push(WORDS[Number((n >> BigInt(11 * (23 - i))) & 2047n)]);
  return out;
}

export function seedOf(text) {
  text = String(text).trim().toLowerCase();
  if (/^[0-9a-f]{64}$/.test(text)) return unhex(text);
  const words = text.replace(/,/g, " ").split(/\s+/).filter(Boolean);
  if (words.length !== 24) throw new Error(`A recovery phrase has 24 words; this has ${words.length}.`);
  let n = 0n;
  words.forEach((w, i) => {
    const k = WORDS.indexOf(w);
    if (k < 0) throw new Error(`Word ${i + 1}, "${w}", is not a recovery word. Check the spelling.`);
    n = (n << 11n) | BigInt(k);
  });
  const seed = new Uint8Array(32);
  let e = n >> 8n;
  for (let i = 31; i >= 0; i--) { seed[i] = Number(e & 255n); e >>= 8n; }
  if (sha256(seed)[0] !== Number(n & 255n)) throw new Error("These words don't check out: one is wrong or two are swapped.");
  return seed;
}

export { WORDS };

// ------------------------------------------------------------------ vault
//
// scrypt(password) -> 32-byte encryption key | 32-byte MAC key; the seed is
// XORed with HMAC-SHA256(enc, "kiwallet-enc" | nonce) and authenticated by
// HMAC-SHA256(mac, "kiwallet-v1" | salt | nonce | ct). The same JSON as the
// Python Ki Wallet's vault.json, so a vault moves between them.

export const KDF = { n: 2 ** 15, r: 8, p: 1 };

async function kdf(password, salt, n, r, p) {
  return scryptAsync(enc.encode(password), salt, { N: n, r, p, dkLen: 64, maxmem: 2 ** 28 });
}

export async function seal(seed, password, kdfParams = KDF) {
  const salt = new Uint8Array(16), nonce = new Uint8Array(16);
  crypto.getRandomValues(salt); crypto.getRandomValues(nonce);
  const key = await kdf(password, salt, kdfParams.n, kdfParams.r, kdfParams.p);
  const stream = hmac(sha256, key.slice(0, 32), concat(enc.encode("kiwallet-enc"), nonce));
  const ct = seed.map((b, i) => b ^ stream[i]);
  const mac = hmac(sha256, key.slice(32), concat(enc.encode("kiwallet-v1"), salt, nonce, ct));
  return { version: 1, kdf: { ...kdfParams, salt: hex(salt) }, nonce: hex(nonce), ct: hex(ct),
           mac: hex(mac), created: Math.floor(Date.now() / 1000) };
}

export class BadPassword extends Error { constructor() { super("Wrong password."); } }

export async function unseal(vault, password) {
  const salt = unhex(vault.kdf.salt), nonce = unhex(vault.nonce), ct = unhex(vault.ct);
  const key = await kdf(password, salt, vault.kdf.n, vault.kdf.r, vault.kdf.p);
  const mac = hmac(sha256, key.slice(32), concat(enc.encode("kiwallet-v1"), salt, nonce, ct));
  const want = unhex(vault.mac);
  let diff = mac.length ^ want.length;
  for (let i = 0; i < mac.length; i++) diff |= mac[i] ^ want[i];
  if (diff) throw new BadPassword();
  const stream = hmac(sha256, key.slice(0, 32), concat(enc.encode("kiwallet-enc"), nonce));
  return ct.map((b, i) => b ^ stream[i]);
}

// ------------------------------------------------------------------ bodies
//
// A payment is a call with no data. The body is the client's one-action
// program: BODY_HEAD | action | BODY_TAIL.

const BODY_HEAD =
  "S = ⊤ | ⊤;\n" +
  "main : S & @0 & U64 & U64 & @1 → (S & @1) | (@2 & S) = λ! λ{\n" +
  "  -: λ$ λ-x. +(";
const BODY_TAIL =
  ", +$);\n" +
  "  +: λ$ λ-x. -(-$, -$);\n" +
  "};\n";

export function addrNumbers(addr) {
  const b = unhex(addr);
  return [0, 1, 2, 3].map((i) => readLe64(b, 8 * i));
}

export function addrFromNumbers(nums) {
  return hex(concat(...nums.map((n) => le64(n))));
}

// The body that pays `units` to `to`, with optional call data (numbers, or
// 64-hex addresses which become four numbers).
export function payBody(to, units, data = []) {
  if (!isAddress(to)) throw new Error("An address is 64 hex digits (0-9, a-f).");
  const [a, b, c, d] = addrNumbers(to);
  let list = "", close = "";
  for (const w of data) {
    const nums = isAddress(String(w)) ? addrNumbers(String(w)) : [BigInt(w)];
    for (const n of nums) { list += `+(${n}, `; close += ")"; }
  }
  const actn = `++-((${a}, ${b}, ${c}, ${d}), ${BigInt(units)}, ${list}-$${close})`;
  return BODY_HEAD + actn + BODY_TAIL;
}

const PAY = /\+\+-\(\((\d+), (\d+), (\d+), (\d+)\), (\d+),/;

// What a Tx's body pays, if it is a payment or call: {to, amount}.
export function readPayment(body) {
  const m = PAY.exec(body || "");
  if (!m) return null;
  return { to: addrFromNumbers(m.slice(1, 5).map(BigInt)), amount: BigInt(m[5]) };
}

// The cells a payment may add, by the kind of entry at its address (from
// GET /entry/ADDR): none to an account, a new account's to nothing, a
// call's to a contract. Same as the client's wallet_room.
export function cellsFor(kind) {
  return kind === "account" ? 0 : kind === "none" ? SIZE_USER : CALL_CELLS;
}

// ---------------------------------------------------------------------- Tx
//
// bytes  = from 32 | next 32 | fees 8 | work 8 | size 8 | salt 8
//        | body length 8 | body | sign 1024
// digest = SHA3(start 8 | level 8 | bytes before sign); salt is counted up
// from 0 until the digest's bytes sum to 4080. name = SHA3(bytes).

export function signTx({ secret, next, from, body, fees = DEFAULT_FEE, work = DEFAULT_WORK,
                         cells = 0, size = 0, start, level }) {
  const bodyBytes = typeof body === "string" ? enc.encode(body) : body;
  const need = BigInt(TX_BYTES + bodyBytes.length);
  size = BigInt(size) || need + 16n * BigInt(cells);
  if (size < need || size > BLOCK_SIZE) throw new Error("No block can hold this transaction.");
  const headOf = (salt) => concat(unhex(from), unhex(next), le64(fees), le64(work), le64(size),
                                  le64(salt), le64(bodyBytes.length), bodyBytes);
  const pre = concat(le64(start), le64(level));
  let salt = 0n, head, digest;
  for (;;) {
    head = headOf(salt);
    digest = sha3(concat(pre, head));
    let sum = 0;
    for (const x of digest) sum += x;
    if (sum === SIGN_SUM) break;
    salt++;
  }
  const bytes = concat(head, signMake(secret, digest));
  return { hex: hex(bytes), hash: hex(sha3(bytes)), salt };
}

// The fields of a Tx in hex: from, next.
export function txFields(txHex) {
  return { from: txHex.slice(0, 64), next: txHex.slice(64, 128) };
}
export const txHash = (txHex) => hex(sha3(unhex(txHex)));

// ---------------------------------------------------------------- signing
//
// A secret signs once, and no block is final, so the wallet keeps for ever,
// per network, every Tx it signed with the number of its secret (the C
// client's FILE.START.LEVEL.sent): `record` is that list, [{nth, hex}],
// oldest first. planSend finds the secret to sign with exactly as the
// client's wallet_send does: after the last kept one, or the one whose key
// the account holds on the chain, searched from there down, then up.

export function findKeyNth(seed, start, level, chainKey, from, limit = 1 << 20) {
  let seen = from;
  while (keyHex(seed, start, level, seen) !== chainKey) {
    seen = seen > from ? seen + 1 : seen ? seen - 1 : from + 1;
    if (seen >= limit) throw new Error("The account's key is none of this wallet's first keys.");
  }
  return seen;
}

// Returns {nth, resend}: the secret to sign with, and kept Txs to give the
// node again (signed with a key the chain has not yet seen used).
export function planSend(seed, start, level, chainKey, record) {
  const last = record.length ? record[record.length - 1].nth : -1;
  const nth = last + 1;
  const seen = findKeyNth(seed, start, level, chainKey, nth);
  return { nth: Math.max(seen, nth), seen, resend: record.filter((r) => r.nth >= seen).map((r) => r.hex) };
}

// Signs a payment. The caller must store {nth, hex} in its record BEFORE
// broadcasting it: the C client does the same ("nothing was sent" if the
// record cannot be written).
export function makePayment({ seed, start, level, chainKey, record, to, units, fees = DEFAULT_FEE,
                              toKind = "none", data = [] }) {
  const from = addressOf(seed, start, level);
  const plan = planSend(seed, start, level, chainKey, record);
  const tx = signTx({
    secret: nthSecret(seed, start, level, plan.nth),
    next: keyHex(seed, start, level, plan.nth + 1),
    from, body: payBody(to, units, data), fees: BigInt(fees),
    cells: data.length ? CALL_CELLS : cellsFor(toKind), start, level,
  });
  return { ...tx, nth: plan.nth, resend: plan.resend, from };
}

// The keys whose history this wallet knows: each `next` its Txs set, and
// the keys its last few were signed with. If the chain's key is outside
// this set (and is not the address), a Tx this wallet has no record of
// moved it: SPEC.md section 7, "a wallet restored from its seed must not
// sign while an old Tx may still land".
export function knowsKey(seed, start, level, record, chainKey) {
  if (chainKey === addressOf(seed, start, level)) return true;
  for (const r of record) if (txFields(r.hex).next === chainKey) return true;
  for (const r of record.slice(-3)) if (keyHex(seed, start, level, r.nth) === chainKey) return true;
  return false;
}

// Pool Txs from this address that this wallet did not sign: while one
// waits, signing could use its key a second time.
export function strayTxs(pool, address, record) {
  const ours = new Set(record.map((r) => txHash(r.hex)));
  return pool.filter((t) => t.from === address && !ours.has(t.hash));
}

// Parses a C client .sent file ("NTH HEX" lines) into a record.
export function parseSentFile(text) {
  const out = [];
  for (const line of String(text).split("\n")) {
    const m = /^(\d+) ([0-9a-f]+)$/.exec(line.trim());
    if (m) out.push({ nth: Number(m[1]), hex: m[2] });
  }
  return out;
}
export const formatSentFile = (record) => record.map((r) => `${r.nth} ${r.hex}\n`).join("");
