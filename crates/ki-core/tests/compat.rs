//! Checks ki-core against the real `kindelia` client on a private test
//! network: same addresses, same signed bytes, and the node accepts what
//! ki-core signs. Set KINDELIA=/path/to/kindelia to run; skipped otherwise.

use ki_core::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const HTTP: u16 = 18421;

fn http(method: &str, path: &str, body: &str) -> String {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", HTTP)) else { return String::new() };
    write!(s, "{method} {path} HTTP/1.1\r\nHost: n\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default()
}

fn json(path: &str) -> serde_json::Value {
    serde_json::from_str(&http("GET", path, "")).unwrap_or(serde_json::Value::Null)
}

struct Node(Child);
impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(120), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[test]
fn matches_reference_client() {
    let Ok(bin) = std::env::var("KINDELIA") else {
        eprintln!("KINDELIA not set: skipping");
        return;
    };
    let dir = std::env::temp_dir().join(format!("kicore-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let seed = new_seed();
    std::fs::write(dir.join("w.key"), format!("{}\n", to_hex(&seed))).unwrap();
    let start = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let level = TEST_LEVEL;
    let net = format!("{start}:{level}");
    let node_at = format!("127.0.0.1:{HTTP}");
    let spawn = |mine: Option<&str>| {
        let mut c = Command::new(&bin);
        c.args(["node", "--dir", dir.join("c").to_str().unwrap(), "--net", &net, "--http", &HTTP.to_string(), "--port", "42901"]);
        if let Some(a) = mine {
            c.args(["--mine", a, "--threads", "2"]);
        }
        Node(c.stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap())
    };
    let cli = |args: &[&str]| {
        let o = Command::new(&bin).args(args).args(["--node", &node_at]).current_dir(&dir).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };

    let n = spawn(None);
    std::thread::sleep(Duration::from_millis(800));
    let addr = cli(&["key", "w.key"]);
    assert_eq!(addr, address_of(&seed, start, level), "address");
    drop(n);
    std::thread::sleep(Duration::from_millis(300));
    let _n = spawn(Some(&addr));
    wait_for("coins", || json(&format!("/entry/{addr}"))["coin"].as_u64().unwrap_or(0) > 50 * UNITS);

    let dest = address_of(&new_seed(), start, level);
    let sent = || parse_sent_file(&std::fs::read_to_string(dir.join(format!("w.key.{start}.{level}.sent"))).unwrap());

    // 1. To a new account, with the first key.
    let key1 = json(&format!("/entry/{addr}"))["key"].as_str().unwrap().to_string();
    let ours1 = make_payment(&PayParams { seed: &seed, start, level, chain_key: &key1, record: &[], to: &dest,
        units: parse_ki("2.5").unwrap(), fees: DEFAULT_FEE, to_kind: "none", data: &[] }).unwrap();
    cli(&["send", &dest, "2.5", "--wallet", "w.key"]);
    let r1 = sent();
    assert_eq!((r1[0].nth, &r1[0].hex), (ours1.nth, &ours1.hex), "payment 1 bytes");
    wait_for("payment 1", || json(&format!("/entry/{dest}"))["kind"] == "account");

    // 2. To an existing account, after rotation, with a custom fee.
    let key2 = json(&format!("/entry/{addr}"))["key"].as_str().unwrap().to_string();
    let ours2 = make_payment(&PayParams { seed: &seed, start, level, chain_key: &key2, record: &r1, to: &dest,
        units: 1, fees: 1234, to_kind: "account", data: &[] }).unwrap();
    cli(&["send", &dest, "0.000001", "--wallet", "w.key", "--fee", "1234"]);
    let r2 = sent();
    assert_eq!((r2[1].nth, &r2[1].hex), (ours2.nth, &ours2.hex), "payment 2 bytes");
    assert!(knows_key(&seed, start, level, &r2, &key2));

    // 3. The node accepts a payment ki-core signs, and the client goes on after it.
    let next2 = tx_next(&r2[1].hex).unwrap().to_string();
    wait_for("payment 2", || json(&format!("/entry/{addr}"))["key"] == next2.as_str());
    let ours3 = make_payment(&PayParams { seed: &seed, start, level, chain_key: &next2, record: &r2, to: &dest,
        units: 7 * UNITS, fees: DEFAULT_FEE, to_kind: "account", data: &[] }).unwrap();
    let said: serde_json::Value = serde_json::from_str(&http("POST", "/tx", &ours3.hex)).unwrap();
    assert_eq!(said["ok"], 1, "node refused: {said}");
    assert_eq!(said["hash"].as_str().unwrap(), ours3.hash);
    let mut r3 = r2.clone();
    r3.push(Kept { nth: ours3.nth, hex: ours3.hex.clone() });
    std::fs::write(dir.join(format!("w.key.{start}.{level}.sent")), format_sent_file(&r3)).unwrap();
    wait_for("payment 3", || json(&format!("/entry/{dest}"))["coin"].as_u64() == Some(2_500_001 + 7 * UNITS));
    cli(&["send", &dest, "1", "--wallet", "w.key"]);
    assert_eq!(sent()[3].nth, ours3.nth + 1, "client continues after ki-core");

    // The restore guard: an empty record does not know a moved key.
    let key4 = json(&format!("/entry/{addr}"))["key"].as_str().unwrap().to_string();
    assert!(!knows_key(&seed, start, level, &[], &key4));
    let _ = std::fs::remove_dir_all(&dir);
}
