//! Ki Wallet core for JavaScript hosts (web wallet, extension, desktop
//! webview). The seed lives inside WebAssembly memory in a `Keyring` and is
//! wiped when the keyring is freed; JavaScript only sees addresses, phrases
//! when asked, and signed transactions.

use ki_core as core;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

fn err(e: core::Error) -> JsError {
    JsError::new(&e.to_string())
}

fn to_js<T: Serialize>(v: &T) -> Result<JsValue, JsError> {
    v.serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| JsError::new(&e.to_string()))
}

fn from_js<T: for<'a> Deserialize<'a>>(v: JsValue) -> Result<T, JsError> {
    serde_wasm_bindgen::from_value(v).map_err(|e| JsError::new(&e.to_string()))
}

fn units(s: &str) -> Result<u64, JsError> {
    s.parse().map_err(|_| JsError::new("bad amount"))
}

#[wasm_bindgen]
pub struct Keyring {
    seed: core::Seed,
}

impl Drop for Keyring {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PayArgs {
    start: u64,
    level: u32,
    chain_key: String,
    record: Vec<core::Kept>,
    to: String,
    units: String,
    fees: String,
    to_kind: String,
}

#[wasm_bindgen]
impl Keyring {
    /// A new random wallet.
    #[wasm_bindgen(js_name = generate)]
    pub fn generate() -> Keyring {
        Keyring { seed: core::new_seed() }
    }

    /// From 24 words, or a wallet.key's 64 hex digits.
    #[wasm_bindgen(js_name = fromPhrase)]
    pub fn from_phrase(text: &str) -> Result<Keyring, JsError> {
        Ok(Keyring { seed: core::seed_of(text).map_err(err)? })
    }

    /// Opens a vault (the JSON object Ki Wallets store).
    pub fn unseal(vault: JsValue, password: &str) -> Result<Keyring, JsError> {
        let v: core::Vault = from_js(vault)?;
        Ok(Keyring { seed: core::unseal(&v, password).map_err(err)? })
    }

    pub fn seal(&self, password: &str, now: f64) -> Result<JsValue, JsError> {
        to_js(&core::seal(&self.seed, password, now as u64))
    }

    pub fn phrase(&self) -> Vec<String> {
        core::phrase_of(&self.seed).into_iter().map(String::from).collect()
    }

    /// The raw wallet.key hex, for the command-line client.
    #[wasm_bindgen(js_name = keyHex)]
    pub fn key_hex(&self) -> String {
        core::to_hex(&self.seed)
    }

    pub fn address(&self, start: f64, level: u32) -> String {
        core::address_of(&self.seed, start as u64, level)
    }

    /// Signs a payment: {start, level, chainKey, record, to, units, fees,
    /// toKind} -> {hex, hash, salt, nth, from, resend}.
    pub fn pay(&self, args: JsValue) -> Result<JsValue, JsError> {
        let a: PayArgs = from_js(args)?;
        let tx = core::make_payment(&core::PayParams {
            seed: &self.seed,
            start: a.start,
            level: a.level,
            chain_key: &a.chain_key,
            record: &a.record,
            to: &a.to,
            units: units(&a.units)?,
            fees: units(&a.fees)?,
            to_kind: &a.to_kind,
            data: &[],
        })
        .map_err(err)?;
        to_js(&tx)
    }

    #[wasm_bindgen(js_name = knowsKey)]
    pub fn knows_key(&self, start: f64, level: u32, record: JsValue, chain_key: &str) -> Result<bool, JsError> {
        let r: Vec<core::Kept> = from_js(record)?;
        Ok(core::knows_key(&self.seed, start as u64, level, &r, chain_key))
    }
}

/// Opens a vault only to check the password.
#[wasm_bindgen(js_name = checkPassword)]
pub fn check_password(vault: JsValue, password: &str) -> Result<bool, JsError> {
    let v: core::Vault = from_js(vault)?;
    match core::unseal(&v, password) {
        Ok(mut s) => {
            s.zeroize();
            Ok(true)
        }
        Err(core::Error::BadPassword) => Ok(false),
        Err(e) => Err(err(e)),
    }
}

#[derive(Deserialize)]
struct PoolTx {
    from: String,
    hash: String,
}

/// Hashes of pool Txs from `address` that `record` did not sign.
#[wasm_bindgen(js_name = strayTxs)]
pub fn stray_txs(pool: JsValue, address: &str, record: JsValue) -> Result<Vec<String>, JsError> {
    let p: Vec<PoolTx> = from_js(pool)?;
    let r: Vec<core::Kept> = from_js(record)?;
    let pairs: Vec<(String, String)> = p.into_iter().map(|t| (t.from, t.hash)).collect();
    Ok(core::stray_txs(&pairs, address, &r).into_iter().map(String::from).collect())
}

/// {to, amount} if a Tx body is a payment, else null.
#[wasm_bindgen(js_name = readPayment)]
pub fn read_payment(body: &str) -> Result<JsValue, JsError> {
    to_js(&core::read_payment(body))
}

/// "12.5" Ki -> "12500000" units (throws a readable message).
#[wasm_bindgen(js_name = parseKi)]
pub fn parse_ki(text: &str) -> Result<String, JsError> {
    core::parse_ki(text).map(|u| u.to_string()).map_err(err)
}

#[wasm_bindgen(js_name = formatKi)]
pub fn format_ki(units: &str) -> Result<String, JsError> {
    Ok(core::format_ki(self::units(units)?))
}

#[wasm_bindgen(js_name = isAddress)]
pub fn is_address(s: &str) -> bool {
    core::is_address(s)
}

#[wasm_bindgen(js_name = txHash)]
pub fn tx_hash(hex: &str) -> Result<String, JsError> {
    core::tx_hash(hex).map_err(err)
}

#[wasm_bindgen(js_name = parseSentFile)]
pub fn parse_sent_file(text: &str) -> Result<JsValue, JsError> {
    to_js(&core::parse_sent_file(text))
}

#[wasm_bindgen(js_name = formatSentFile)]
pub fn format_sent_file(record: JsValue) -> Result<String, JsError> {
    let r: Vec<core::Kept> = from_js(record)?;
    Ok(core::format_sent_file(&r))
}

#[wasm_bindgen(js_name = mainLevel)]
pub fn main_level() -> u32 {
    core::MAIN_LEVEL
}

/// A QR code of `text` (an address) as an SVG document.
#[wasm_bindgen(js_name = qrSvg)]
pub fn qr_svg(text: &str) -> Result<String, JsError> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(220, 220)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build())
}
