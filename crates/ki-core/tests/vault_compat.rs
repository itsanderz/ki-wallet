//! The vault JSON is shared with the Python Ki Wallet: each opens the other's.
use ki_core::*;
use std::process::Command;

fn python(code: &str) -> Option<String> {
    let full = format!("import sys,json;sys.path.insert(0,'{}');import kiwallet as k;k.load_words();{code}",
                       std::env::var("KIWALLET_PY").ok()?);
    let o = Command::new("python3").args(["-c", &full]).output().ok()?;
    Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

#[test]
fn shares_vaults_and_phrases_with_python() {
    if std::env::var("KIWALLET_PY").is_err() { eprintln!("KIWALLET_PY not set: skipping"); return; }
    let seed = new_seed();
    let ours = serde_json::to_string(&seal(&seed, "correct horse", 0)).unwrap();
    assert_eq!(python(&format!("print(k.unseal(json.loads('{ours}'),'correct horse').hex())")).unwrap(), to_hex(&seed));
    let theirs = python(&format!("print(json.dumps(k.seal(bytes.fromhex('{}'),'pw123456')))", to_hex(&seed))).unwrap();
    let v: Vault = serde_json::from_str(&theirs).unwrap();
    assert_eq!(unseal(&v, "pw123456").unwrap(), seed);
    assert_eq!(python(&format!("print(' '.join(k.phrase_of(bytes.fromhex('{}'))))", to_hex(&seed))).unwrap(), phrase_of(&seed).join(" "));
}
