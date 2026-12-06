//! Ki Wallet core for Kindelia.
//!
//! Keys, the 24-word recovery phrase, the password vault, and signed
//! payments. Everything matches the reference C client
//! (github.com/kindelia/kindelia: clang/kindelia.c, tx.c, sign.c): the same
//! `wallet.key` gives the same addresses and the same payment gives the same
//! signed bytes. `tests/compat.rs` checks this against the real `kindelia`
//! program.
//!
//! Nothing here touches the network or the disk; callers (the desktop app,
//! the WebAssembly build, the gateway) do.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};

pub type Hash = [u8; 32];
pub type Seed = [u8; 32];

pub const UNITS: u64 = 1_000_000; // units per Ki
pub const TX_BYTES: u64 = 1128; // a Tx with an empty body
pub const SIGN_SUM: u32 = 4080; // what a signed digest's bytes sum to
pub const SIZE_USER: u64 = 10; // cells a payment to a new account adds
pub const CALL_CELLS: u64 = 64; // cells a call may add (client default)
pub const DEFAULT_WORK: u64 = 4_194_304;
pub const DEFAULT_FEE: u64 = 1000;
pub const TEST_LEVEL: u32 = 21;
pub const MAIN_LEVEL: u32 = 32;
const BLOCK_SIZE: u64 = 1 << 20; // a sanity bound; the node checks the real one
const KEY_SEARCH: u64 = 1 << 20; // the client's limit on the key search

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Error {
    #[error("{0}")]
    Input(String),
    #[error("Wrong password.")]
    BadPassword,
    #[error("The wallet file is damaged.")]
    BadVault,
    #[error("The account's key is none of this wallet's first keys.")]
    KeyNotFound,
    #[error("No block can hold this transaction.")]
    TooBig,
}

fn input<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::Input(msg.into()))
}

// ------------------------------------------------------------------ bytes

pub fn sha3(data: &[u8]) -> Hash {
    Sha3_256::digest(data).into()
}

pub fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, Error> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return input("not hex");
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect())
}

pub fn is_address(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_hash(s: &str) -> Result<Hash, Error> {
    if !is_address(s) {
        return input("An address is 64 hex digits (0-9, a-f).");
    }
    let v = from_hex(s)?;
    let mut h = [0u8; 32];
    h.copy_from_slice(&v);
    Ok(h)
}

// -------------------------------------------------------------- amounts

/// "12" or "0.5" Ki to units.
pub fn parse_ki(text: &str) -> Result<u64, Error> {
    let s: String = text.trim().chars().filter(|c| *c != ',').collect();
    let (w, f) = s.split_once('.').unwrap_or((&s, ""));
    let ok = !w.is_empty()
        && w.len() <= 10
        && w.bytes().all(|c| c.is_ascii_digit())
        && f.len() <= 6
        && f.bytes().all(|c| c.is_ascii_digit())
        && !(s.contains('.') && f.is_empty());
    if !ok {
        return input("Enter an amount like 12 or 0.5 (up to 6 decimals).");
    }
    let frac = format!("{f:0<6}");
    Ok(w.parse::<u64>().unwrap() * UNITS + frac.parse::<u64>().unwrap())
}

pub fn format_ki(units: u64) -> String {
    let s = format!("{}.{:06}", units / UNITS, units % UNITS);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

// ------------------------------------------------------------------ keys
//
// wallet.key: 32 random bytes. Its n-th secret on a network is
// SHA3(seed | start | level | n), little-endian; a secret's key is SHA3 of
// its 32 Winternitz chain tops (each hashed 255 times); the address is the
// key of secret 0. A secret signs once.

pub fn new_seed() -> Seed {
    let mut s = [0u8; 32];
    getrandom::getrandom(&mut s).expect("no system randomness");
    s
}

pub fn nth_secret(seed: &Seed, start: u64, level: u32, n: u64) -> Hash {
    let mut b = Vec::with_capacity(56);
    b.extend_from_slice(seed);
    b.extend_from_slice(&start.to_le_bytes());
    b.extend_from_slice(&(level as u64).to_le_bytes());
    b.extend_from_slice(&n.to_le_bytes());
    sha3(&b)
}

fn chain_part(secret: &Hash, i: u8) -> Hash {
    let mut b = [0u8; 33];
    b[..32].copy_from_slice(secret);
    b[32] = i;
    sha3(&b)
}

fn chain(mut x: Hash, n: u32) -> Hash {
    for _ in 0..n {
        x = sha3(&x);
    }
    x
}

pub fn sign_key(secret: &Hash) -> Hash {
    let mut tops = [0u8; 1024];
    for i in 0..32u8 {
        let top = chain(chain_part(secret, i), 255);
        tops[32 * i as usize..32 * i as usize + 32].copy_from_slice(&top);
    }
    sha3(&tops)
}

pub fn key_hex(seed: &Seed, start: u64, level: u32, n: u64) -> String {
    to_hex(&sign_key(&nth_secret(seed, start, level, n)))
}

pub fn address_of(seed: &Seed, start: u64, level: u32) -> String {
    key_hex(seed, start, level, 0)
}

fn sign_make(secret: &Hash, digest: &Hash) -> [u8; 1024] {
    let mut s = [0u8; 1024];
    for i in 0..32usize {
        let link = chain(chain_part(secret, i as u8), digest[i] as u32);
        s[32 * i..32 * i + 32].copy_from_slice(&link);
    }
    s
}

// ------------------------------------------------------- recovery phrase
//
// The 32-byte wallet.key as 24 words of the BIP-39 English list (256 bits
// and an 8-bit SHA-256 checksum). An encoding of the file the C client
// uses, not a BIP-39 seed derivation: the same words always give the same
// wallet.key.

const WORDLIST: &str = include_str!("english.txt");

pub fn words() -> Vec<&'static str> {
    WORDLIST.split_whitespace().collect()
}

pub fn phrase_of(seed: &Seed) -> Vec<&'static str> {
    let w = words();
    let check = Sha256::digest(seed)[0];
    let mut bits = Vec::with_capacity(264);
    for b in seed.iter().chain(std::iter::once(&check)) {
        for k in (0..8).rev() {
            bits.push((b >> k) & 1);
        }
    }
    bits.chunks(11)
        .map(|c| w[c.iter().fold(0usize, |a, b| a << 1 | *b as usize)])
        .collect()
}

/// 24 words, or the 64 hex digits of a wallet.key.
pub fn seed_of(text: &str) -> Result<Seed, Error> {
    let t = text.trim().to_lowercase();
    if is_address(&t) {
        return parse_hash(&t);
    }
    let given: Vec<&str> = t
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .collect();
    if given.len() != 24 {
        return input(format!("A recovery phrase has 24 words; this has {}.", given.len()));
    }
    let w = words();
    let mut bits = Vec::with_capacity(264);
    for (i, g) in given.iter().enumerate() {
        let Some(k) = w.iter().position(|x| x == g) else {
            return input(format!(
                "Word {}, \"{}\", is not a recovery word. Check the spelling.",
                i + 1,
                g
            ));
        };
        for b in (0..11).rev() {
            bits.push(((k >> b) & 1) as u8);
        }
    }
    let bytes: Vec<u8> = bits.chunks(8).map(|c| c.iter().fold(0u8, |a, b| a << 1 | b)).collect();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes[..32]);
    if Sha256::digest(seed)[0] != bytes[32] {
        return input("These words don't check out: one is wrong or two are swapped.");
    }
    Ok(seed)
}

// ------------------------------------------------------------------ vault
//
// scrypt(password) -> 32-byte encryption key | 32-byte MAC key. The seed is
// XORed with HMAC-SHA256(enc, "kiwallet-enc" | nonce) and authenticated by
// HMAC-SHA256(mac, "kiwallet-v1" | salt | nonce | ct). The same JSON as
// the Python and JavaScript Ki Wallets, so a vault moves between them.

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Kdf {
    pub n: u64,
    pub r: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Vault {
    pub version: u32,
    pub kdf: Kdf,
    pub nonce: String,
    pub ct: String,
    pub mac: String,
    #[serde(default)]
    pub created: u64,
}

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn derive(password: &str, salt: &[u8], n: u64, r: u32, p: u32) -> Result<[u8; 64], Error> {
    if !n.is_power_of_two() || n < 2 || n > 1 << 22 {
        return Err(Error::BadVault);
    }
    let params = scrypt::Params::new(n.trailing_zeros() as u8, r, p, 64).map_err(|_| Error::BadVault)?;
    let mut out = [0u8; 64];
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut out).map_err(|_| Error::BadVault)?;
    Ok(out)
}

pub fn seal(seed: &Seed, password: &str, now: u64) -> Vault {
    seal_with(seed, password, now, 1 << 15)
}

pub fn seal_with(seed: &Seed, password: &str, now: u64, n: u64) -> Vault {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut salt).expect("no system randomness");
    getrandom::getrandom(&mut nonce).expect("no system randomness");
    let key = derive(password, &salt, n, 8, 1).expect("scrypt");
    let stream = hmac(&key[..32], &[b"kiwallet-enc", &nonce]);
    let ct: Vec<u8> = seed.iter().zip(stream).map(|(a, b)| a ^ b).collect();
    let mac = hmac(&key[32..], &[b"kiwallet-v1", &salt, &nonce, &ct]);
    Vault {
        version: 1,
        kdf: Kdf { n, r: 8, p: 1, salt: to_hex(&salt) },
        nonce: to_hex(&nonce),
        ct: to_hex(&ct),
        mac: to_hex(&mac),
        created: now,
    }
}

pub fn unseal(v: &Vault, password: &str) -> Result<Seed, Error> {
    let bad = |_| Error::BadVault;
    let salt = from_hex(&v.kdf.salt).map_err(bad)?;
    let nonce = from_hex(&v.nonce).map_err(bad)?;
    let ct = from_hex(&v.ct).map_err(bad)?;
    let want = from_hex(&v.mac).map_err(bad)?;
    if ct.len() != 32 || want.len() != 32 {
        return Err(Error::BadVault);
    }
    let key = derive(password, &salt, v.kdf.n, v.kdf.r, v.kdf.p)?;
    let mut m = HmacSha256::new_from_slice(&key[32..]).unwrap();
    m.update(b"kiwallet-v1");
    m.update(&salt);
    m.update(&nonce);
    m.update(&ct);
    m.verify_slice(&want).map_err(|_| Error::BadPassword)?; // constant time
    let stream = hmac(&key[..32], &[b"kiwallet-enc", &nonce]);
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = ct[i] ^ stream[i];
    }
    Ok(seed)
}

// ------------------------------------------------------------------ bodies
//
// A payment is a call with no data, in the client's one-action body:
// BODY_HEAD | action | BODY_TAIL.

const BODY_HEAD: &str = "S = ⊤ | ⊤;\n\
main : S & @0 & U64 & U64 & @1 → (S & @1) | (@2 & S) = λ! λ{\n  -: λ$ λ-x. +(";
const BODY_TAIL: &str = ", +$);\n  +: λ$ λ-x. -(-$, -$);\n};\n";

pub fn addr_numbers(h: &Hash) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u64::from_le_bytes(h[8 * i..8 * i + 8].try_into().unwrap());
    }
    out
}

pub fn addr_from_numbers(n: &[u64; 4]) -> String {
    let mut b = Vec::with_capacity(32);
    for x in n {
        b.extend_from_slice(&x.to_le_bytes());
    }
    to_hex(&b)
}

/// Call data: a number, or a 64-hex address (which is four numbers).
#[derive(Clone, Debug)]
pub enum Word {
    Number(u64),
    Address(Hash),
}

pub fn pay_body(to: &str, units: u64, data: &[Word]) -> Result<String, Error> {
    let [a, b, c, d] = addr_numbers(&parse_hash(to)?);
    let (mut list, mut close) = (String::new(), String::new());
    for w in data {
        let nums: Vec<u64> = match w {
            Word::Number(n) => vec![*n],
            Word::Address(h) => addr_numbers(h).to_vec(),
        };
        for n in nums {
            list += &format!("+({n}, ");
            close.push(')');
        }
    }
    Ok(format!("{BODY_HEAD}++-(({a}, {b}, {c}, {d}), {units}, {list}-${close}){BODY_TAIL}"))
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Payment {
    pub to: String,
    pub amount: u64,
}

/// What a Tx's body pays, if it is a payment or call.
pub fn read_payment(body: &str) -> Option<Payment> {
    let i = body.find("++-((")?;
    let rest = &body[i + 5..];
    let close = rest.find(')')?;
    let nums: Vec<u64> = rest[..close]
        .split(", ")
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    if nums.len() != 4 {
        return None;
    }
    let after = rest[close..].strip_prefix("), ")?;
    let amount = after.split(',').next()?.parse().ok()?;
    Some(Payment { to: addr_from_numbers(&[nums[0], nums[1], nums[2], nums[3]]), amount })
}

/// The cells a payment may add, by the kind of entry at its address (GET
/// /entry/ADDR): the client's wallet_room.
pub fn cells_for(kind: &str) -> u64 {
    match kind {
        "account" => 0,
        "none" => SIZE_USER,
        _ => CALL_CELLS,
    }
}

// ---------------------------------------------------------------------- Tx
//
// bytes  = from 32 | next 32 | fees 8 | work 8 | size 8 | salt 8
//        | body length 8 | body | sign 1024
// digest = SHA3(start 8 | level 8 | bytes before sign); salt counts up from
// 0 until the digest's bytes sum to 4080. name = SHA3(bytes).

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SignedTx {
    pub hex: String,
    pub hash: String,
    pub salt: u64,
}

pub struct TxParams<'a> {
    pub secret: Hash,
    pub next: Hash,
    pub from: Hash,
    pub body: &'a [u8],
    pub fees: u64,
    pub work: u64,
    pub cells: u64,
    pub size: u64, // 0: its bytes and 16 per cell
    pub start: u64,
    pub level: u32,
}

pub fn sign_tx(p: &TxParams) -> Result<SignedTx, Error> {
    let need = TX_BYTES + p.body.len() as u64;
    let size = if p.size != 0 { p.size } else { need + 16 * p.cells };
    if size < need || size > BLOCK_SIZE {
        return Err(Error::TooBig);
    }
    let mut head = Vec::with_capacity(16 + 112 + p.body.len());
    head.extend_from_slice(&p.start.to_le_bytes());
    head.extend_from_slice(&(p.level as u64).to_le_bytes());
    head.extend_from_slice(&p.from);
    head.extend_from_slice(&p.next);
    head.extend_from_slice(&p.fees.to_le_bytes());
    head.extend_from_slice(&p.work.to_le_bytes());
    head.extend_from_slice(&size.to_le_bytes());
    let salt_at = head.len();
    head.extend_from_slice(&0u64.to_le_bytes());
    head.extend_from_slice(&(p.body.len() as u64).to_le_bytes());
    head.extend_from_slice(p.body);
    let mut salt = 0u64;
    let digest = loop {
        head[salt_at..salt_at + 8].copy_from_slice(&salt.to_le_bytes());
        let d = sha3(&head);
        if d.iter().map(|x| *x as u32).sum::<u32>() == SIGN_SUM {
            break d;
        }
        salt += 1;
    };
    let mut bytes = head[16..].to_vec();
    bytes.extend_from_slice(&sign_make(&p.secret, &digest));
    Ok(SignedTx { hex: to_hex(&bytes), hash: to_hex(&sha3(&bytes)), salt })
}

pub fn tx_hash(tx_hex: &str) -> Result<String, Error> {
    Ok(to_hex(&sha3(&from_hex(tx_hex)?)))
}

/// The `next` key a signed Tx sets (bytes 32..64).
pub fn tx_next(tx_hex: &str) -> Option<&str> {
    tx_hex.get(64..128)
}

// ---------------------------------------------------------------- signing
//
// A secret signs once and no block is final, so the wallet keeps for ever,
// per network, every Tx it signed with the number of its secret (the C
// client's FILE.START.LEVEL.sent). A record is that list, oldest first.
// plan_send finds the secret to sign with exactly as the client does: after
// the last kept one, or the one whose key the account holds, searched from
// there down, then up.

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Kept {
    pub nth: u64,
    pub hex: String,
}

pub fn find_key_nth(seed: &Seed, start: u64, level: u32, chain_key: &str, from: u64) -> Result<u64, Error> {
    let mut seen = from;
    while key_hex(seed, start, level, seen) != chain_key {
        seen = if seen > from {
            seen + 1
        } else if seen > 0 {
            seen - 1
        } else {
            from + 1
        };
        if seen >= KEY_SEARCH {
            return Err(Error::KeyNotFound);
        }
    }
    Ok(seen)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Plan {
    pub nth: u64,
    pub seen: u64,
    pub resend: Vec<String>,
}

pub fn plan_send(seed: &Seed, start: u64, level: u32, chain_key: &str, record: &[Kept]) -> Result<Plan, Error> {
    let nth = record.last().map(|k| k.nth + 1).unwrap_or(0);
    let seen = find_key_nth(seed, start, level, chain_key, nth)?;
    Ok(Plan {
        nth: seen.max(nth),
        seen,
        resend: record.iter().filter(|k| k.nth >= seen).map(|k| k.hex.clone()).collect(),
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PaymentTx {
    pub hex: String,
    pub hash: String,
    pub salt: u64,
    pub nth: u64,
    pub from: String,
    pub resend: Vec<String>,
}

pub struct PayParams<'a> {
    pub seed: &'a Seed,
    pub start: u64,
    pub level: u32,
    pub chain_key: &'a str,
    pub record: &'a [Kept],
    pub to: &'a str,
    pub units: u64,
    pub fees: u64,
    pub to_kind: &'a str,
    pub data: &'a [Word],
}

/// Signs a payment. The caller must store {nth, hex} in its record BEFORE
/// broadcasting it, as the client does.
pub fn make_payment(p: &PayParams) -> Result<PaymentTx, Error> {
    let (seed, start, level) = (p.seed, p.start, p.level);
    let from = sign_key(&nth_secret(seed, start, level, 0));
    let plan = plan_send(seed, start, level, p.chain_key, p.record)?;
    let body = pay_body(p.to, p.units, p.data)?;
    let tx = sign_tx(&TxParams {
        secret: nth_secret(seed, start, level, plan.nth),
        next: sign_key(&nth_secret(seed, start, level, plan.nth + 1)),
        from,
        body: body.as_bytes(),
        fees: p.fees,
        work: DEFAULT_WORK,
        cells: if p.data.is_empty() { cells_for(p.to_kind) } else { CALL_CELLS },
        size: 0,
        start,
        level,
    })?;
    Ok(PaymentTx {
        hex: tx.hex,
        hash: tx.hash,
        salt: tx.salt,
        nth: plan.nth,
        from: to_hex(&from),
        resend: plan.resend,
    })
}

/// Whether this wallet knows how the account's key got where it is: it is
/// the address, a `next` one of its Txs set, or one its last Txs signed
/// with. If not, a Tx it has no record of moved the key: SPEC.md section 7,
/// "a wallet restored from its seed must not sign while an old Tx may still
/// land".
pub fn knows_key(seed: &Seed, start: u64, level: u32, record: &[Kept], chain_key: &str) -> bool {
    if chain_key == address_of(seed, start, level) {
        return true;
    }
    if record.iter().any(|k| tx_next(&k.hex) == Some(chain_key)) {
        return true;
    }
    let tail = &record[record.len().saturating_sub(3)..];
    tail.iter().any(|k| key_hex(seed, start, level, k.nth) == chain_key)
}

/// Pool Txs (from, hash) from this address that this wallet did not sign:
/// while one waits, signing could use its key a second time.
pub fn stray_txs<'a>(pool: &'a [(String, String)], address: &str, record: &[Kept]) -> Vec<&'a str> {
    let ours: Vec<String> = record.iter().filter_map(|k| tx_hash(&k.hex).ok()).collect();
    pool.iter()
        .filter(|(from, hash)| from == address && !ours.contains(hash))
        .map(|(_, h)| h.as_str())
        .collect()
}

/// A C client .sent file ("NTH HEX" lines).
pub fn parse_sent_file(text: &str) -> Vec<Kept> {
    text.lines()
        .filter_map(|l| {
            let (n, h) = l.trim().split_once(' ')?;
            let nth = n.parse().ok()?;
            (!h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit())).then(|| Kept { nth, hex: h.to_string() })
        })
        .collect()
}

pub fn format_sent_file(record: &[Kept]) -> String {
    record.iter().map(|k| format!("{} {}\n", k.nth, k.hex)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts() {
        assert_eq!(parse_ki("12").unwrap(), 12_000_000);
        assert_eq!(parse_ki("0.5").unwrap(), 500_000);
        assert_eq!(parse_ki("1,000.000001").unwrap(), 1_000_000_001);
        assert!(parse_ki("1.").is_err());
        assert!(parse_ki("1.1234567").is_err());
        assert!(parse_ki("x").is_err());
        assert_eq!(format_ki(2_500_000), "2.5");
        assert_eq!(format_ki(3_000_000), "3");
    }

    #[test]
    fn phrase_round_trip() {
        let s = new_seed();
        let p = phrase_of(&s).join(" ");
        assert_eq!(seed_of(&p).unwrap(), s);
        assert_eq!(seed_of(&to_hex(&s)).unwrap(), s);
        assert!(seed_of("abandon").is_err());
    }

    #[test]
    fn vault_round_trip() {
        let s = new_seed();
        let v = seal_with(&s, "password1", 0, 1 << 10);
        assert_eq!(unseal(&v, "password1").unwrap(), s);
        assert_eq!(unseal(&v, "nope"), Err(Error::BadPassword));
    }

    #[test]
    fn payments_parse_back() {
        let to = "e6e11a7b9319230c0d75c14533513d7e8153eead88a50b677f3dd1f72ab26287";
        let body = pay_body(to, 1_500_000, &[]).unwrap();
        assert_eq!(read_payment(&body), Some(Payment { to: to.into(), amount: 1_500_000 }));
    }
}
