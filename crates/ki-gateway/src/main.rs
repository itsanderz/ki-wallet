//! Ki Gateway: the light-wallet API in front of a Kindelia node.
//!
//!     ki-gateway [--node 127.0.0.1:8420] [--listen 127.0.0.1:8430]
//!                [--db ki-gateway.sqlite] [--rate 20]
//!
//! Kindelia has no light clients: a wallet either runs a full node or asks
//! one. This is that "one". It adds what browser, desktop and extension
//! wallets need and the node does not have:
//!
//! * CORS, so wallets in a browser can call it.
//! * `GET /history/ADDR`: an address's payments and mining, from an index of
//!   the best chain kept in SQLite (the node can only list blocks).
//! * Per-IP rate limits.
//!
//! Everything else is the node's own API, passed through: `GET /info`,
//! `/entry/ADDR`, `/pool`, `/tx/HASH`, `/txs`, `/blocks`, `/block/H` and
//! `POST /tx`.
//!
//! Wallets sign on the user's device. The gateway never sees a key, so it
//! cannot spend anyone's coins; it can only misreport or withhold, and users
//! who don't want to trust it run their own node and gateway.

use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tower_http::cors::{Any, CorsLayer};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser, Clone)]
#[command(version, about = "Light-wallet API for Kindelia")]
struct Args {
    /// The Kindelia node's HTTP address.
    #[arg(long, default_value = "127.0.0.1:8420")]
    node: String,
    /// Where to listen (keep it on loopback behind nginx for HTTPS).
    #[arg(long, default_value = "127.0.0.1:8430")]
    listen: SocketAddr,
    /// The SQLite index.
    #[arg(long, default_value = "ki-gateway.sqlite")]
    db: String,
    /// GET requests per second per IP (POST /tx: 2 per second).
    #[arg(long, default_value_t = 20.0)]
    rate: f64,
}

#[derive(Default, Clone)]
struct Status {
    net: Option<String>,
    tip: Option<u64>,
    error: Option<String>,
}

struct App {
    args: Args,
    http: reqwest::Client,
    read: Mutex<Connection>,
    status: Mutex<Status>,
    buckets: Mutex<HashMap<(IpAddr, bool), (f64, Instant)>>,
}

type Shared = Arc<App>;
type Res<T> = Result<T, String>;

fn e2s<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// ------------------------------------------------------------------ node

async fn node_get(app: &App, path: &str) -> Res<(StatusCode, Bytes)> {
    let r = app.http.get(format!("http://{}{}", app.args.node, path)).send().await.map_err(e2s)?;
    let code = StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    Ok((code, r.bytes().await.map_err(e2s)?))
}

async fn node_json(app: &App, path: &str) -> Res<Value> {
    let (code, body) = node_get(app, path).await?;
    if !code.is_success() {
        return Err(format!("node answered {code} for {path}"));
    }
    serde_json::from_slice(&body).map_err(e2s)
}

// ----------------------------------------------------------------- index

fn open_db(path: &str) -> rusqlite::Result<Connection> {
    let c = Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(30))?;
    c.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
         CREATE TABLE IF NOT EXISTS blocks (
           height INTEGER PRIMARY KEY, hash TEXT NOT NULL, time INTEGER,
           mine TEXT, reward INTEGER, fees INTEGER, count INTEGER);
         CREATE INDEX IF NOT EXISTS blocks_mine ON blocks(mine, height);
         CREATE TABLE IF NOT EXISTS txs (
           hash TEXT, height INTEGER, idx INTEGER, sender TEXT, recipient TEXT,
           amount INTEGER, fees INTEGER, why TEXT, PRIMARY KEY (height, idx));
         CREATE INDEX IF NOT EXISTS txs_sender ON txs(sender, height);
         CREATE INDEX IF NOT EXISTS txs_recipient ON txs(recipient, height);
         CREATE INDEX IF NOT EXISTS txs_hash ON txs(hash);",
    )?;
    Ok(c)
}

fn u(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or(0)
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

struct BlockRow {
    height: u64,
    hash: String,
    time: u64,
    mine: String,
    reward: u64,
    fees: u64,
    count: u64,
}

struct TxRow {
    hash: String,
    height: u64,
    idx: u64,
    sender: String,
    recipient: Option<String>,
    amount: u64,
    fees: u64,
    why: Option<String>,
}

async fn index_once(app: &App, db: &Mutex<Connection>) -> Res<()> {
    let info = node_json(app, "/info").await?;
    let net = format!("{}:{}", u(&info, "start"), u(&info, "level"));
    {
        let c = db.lock().unwrap();
        let have: Option<String> = c
            .query_row("SELECT v FROM meta WHERE k='net'", [], |r| r.get(0))
            .optional()
            .map_err(e2s)?;
        if have.as_deref() != Some(net.as_str()) {
            c.execute_batch("DELETE FROM blocks; DELETE FROM txs;").map_err(e2s)?;
            c.execute("INSERT OR REPLACE INTO meta VALUES ('net', ?1)", [&net]).map_err(e2s)?;
        }
    }
    app.status.lock().unwrap().net = Some(net);
    let Some(best) = info.get("best").filter(|b| !b.is_null()) else {
        return Ok(());
    };
    let top = u(best, "height");

    // 1. Where our copy and the node's best chain agree, walking back over a reorg.
    let last: Option<u64> = db
        .lock()
        .unwrap()
        .query_row("SELECT MAX(height) FROM blocks", [], |r| r.get(0))
        .map_err(e2s)?;
    let mut common: i64 = -1;
    if let Some(last) = last {
        let mut h = last.min(top) as i64;
        while h >= 0 {
            let page = node_json(app, &format!("/blocks?from={h}")).await?;
            let page = page.as_array().cloned().unwrap_or_default();
            if page.is_empty() {
                break;
            }
            let lo = u(page.last().unwrap(), "height");
            let ours: HashMap<u64, String> = {
                let c = db.lock().unwrap();
                let mut st = c
                    .prepare("SELECT height, hash FROM blocks WHERE height BETWEEN ?1 AND ?2")
                    .map_err(e2s)?;
                let rows = st.query_map(params![lo, h], |r| Ok((r.get(0)?, r.get(1)?))).map_err(e2s)?;
                rows.filter_map(Result::ok).collect()
            };
            if let Some(b) = page.iter().find(|b| ours.get(&u(b, "height")) == Some(&s(b, "hash"))) {
                common = u(b, "height") as i64;
                break;
            }
            h = lo as i64 - 1;
        }
        if common < last as i64 {
            let c = db.lock().unwrap();
            c.execute("DELETE FROM blocks WHERE height > ?1", [common]).map_err(e2s)?;
            c.execute("DELETE FROM txs WHERE height > ?1", [common]).map_err(e2s)?;
        }
    }

    // 2. Index forward from there, a page of 32 at a time.
    let mut h = (common + 1) as u64;
    while h <= top {
        let page = node_json(app, &format!("/blocks?from={}", (h + 31).min(top))).await?;
        let mut page: Vec<Value> = page
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|b| u(b, "height") >= h)
            .collect();
        page.sort_by_key(|b| u(b, "height"));
        if page.is_empty() {
            break;
        }
        let (mut blocks, mut txs) = (Vec::new(), Vec::new());
        for b in &page {
            let height = u(b, "height");
            let mut fees = 0;
            if u(b, "count") > 0 {
                let full = node_json(app, &format!("/block/{height}")).await?;
                if s(&full, "hash") != s(b, "hash") {
                    return Ok(()); // the chain moved under us: next round
                }
                let list = full["txns"].as_array().cloned().unwrap_or_default();
                for (i, t) in list.iter().enumerate() {
                    fees += u(t, "fees");
                    let pay = ki_core::read_payment(t["body"].as_str().unwrap_or(""));
                    txs.push(TxRow {
                        hash: s(t, "hash"),
                        height,
                        idx: i as u64,
                        sender: s(t, "from"),
                        recipient: pay.as_ref().map(|p| p.to.clone()),
                        amount: pay.map(|p| p.amount).unwrap_or(0),
                        fees: u(t, "fees"),
                        why: t["why"].as_str().map(String::from),
                    });
                }
            }
            blocks.push(BlockRow {
                height,
                hash: s(b, "hash"),
                time: u(b, "time"),
                mine: s(b, "mine"),
                reward: u(b, "reward"),
                fees,
                count: u(b, "count"),
            });
        }
        {
            let mut c = db.lock().unwrap();
            let t = c.transaction().map_err(e2s)?;
            t.execute("DELETE FROM txs WHERE height >= ?1", [blocks[0].height]).map_err(e2s)?;
            for b in &blocks {
                t.execute(
                    "INSERT OR REPLACE INTO blocks VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![b.height, b.hash, b.time, b.mine, b.reward, b.fees, b.count],
                )
                .map_err(e2s)?;
            }
            for x in &txs {
                t.execute(
                    "INSERT OR REPLACE INTO txs VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![x.hash, x.height, x.idx, x.sender, x.recipient, x.amount, x.fees, x.why],
                )
                .map_err(e2s)?;
            }
            t.commit().map_err(e2s)?;
        }
        h = blocks.last().unwrap().height + 1;
        app.status.lock().unwrap().tip = Some(h - 1);
    }
    Ok(())
}

async fn index_loop(app: Shared) {
    let db = Mutex::new(open_db(&app.args.db).expect("cannot open the index"));
    loop {
        let r = index_once(&app, &db).await;
        app.status.lock().unwrap().error = r.err();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn history(c: &Connection, addr: &str, limit: u64, before: u64, tip: Option<u64>) -> rusqlite::Result<Value> {
    let mut st = c.prepare(
        "SELECT t.hash, t.height, b.time, t.sender, t.recipient, t.amount, t.fees, t.why
         FROM txs t JOIN blocks b ON b.height = t.height
         WHERE (t.sender = ?1 OR t.recipient = ?1) AND t.height < ?2
         ORDER BY t.height DESC, t.idx DESC LIMIT ?3",
    )?;
    let txs: Vec<Value> = st
        .query_map(params![addr, before, limit], |r| {
            Ok(json!({
                "hash": r.get::<_, String>(0)?, "height": r.get::<_, u64>(1)?,
                "time": r.get::<_, u64>(2)?, "from": r.get::<_, String>(3)?,
                "to": r.get::<_, Option<String>>(4)?, "amount": r.get::<_, u64>(5)?,
                "fees": r.get::<_, u64>(6)?, "why": r.get::<_, Option<String>>(7)?,
            }))
        })?
        .collect::<Result<_, _>>()?;
    let t = now();
    let (blocks, earned, last): (u64, u64, Option<u64>) = c.query_row(
        "SELECT COUNT(*), COALESCE(SUM(reward+fees),0), MAX(time) FROM blocks WHERE mine=?1",
        [addr],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let (b1, e1): (u64, u64) = c.query_row(
        "SELECT COUNT(*), COALESCE(SUM(reward+fees),0) FROM blocks WHERE mine=?1 AND time>=?2",
        params![addr, t.saturating_sub(3600)],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let e24: u64 = c.query_row(
        "SELECT COALESCE(SUM(reward+fees),0) FROM blocks WHERE mine=?1 AND time>=?2",
        params![addr, t.saturating_sub(86400)],
        |r| r.get(0),
    )?;
    let mut st = c.prepare(
        "SELECT date(time, 'unixepoch') d, COUNT(*), SUM(reward+fees), MAX(time), MAX(height)
         FROM blocks WHERE mine=?1 GROUP BY d ORDER BY d DESC LIMIT 60",
    )?;
    let days: Vec<Value> = st
        .query_map([addr], |r| {
            Ok(json!({
                "day": r.get::<_, String>(0)?, "blocks": r.get::<_, u64>(1)?,
                "amount": r.get::<_, u64>(2)?, "time": r.get::<_, u64>(3)?,
                "height": r.get::<_, u64>(4)?,
            }))
        })?
        .collect::<Result<_, _>>()?;
    Ok(json!({
        "address": addr,
        "txs": txs,
        "mined": {"blocks": blocks, "earned": earned, "last": last, "blocks_1h": b1,
                  "earned_1h": e1, "earned_24h": e24, "days": days},
        "indexed_to": tip,
    }))
}

// ------------------------------------------------------------------- http

fn why(code: StatusCode, text: &str) -> Response {
    (code, Json(json!({ "why": text }))).into_response()
}

fn client_ip(peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    if peer.ip().is_loopback() {
        if let Some(ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()) {
            return ip;
        }
    }
    peer.ip()
}

async fn rate_limit(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let post = req.method() == Method::POST;
    let ip = client_ip(peer, req.headers());
    let (rate, burst) = if post { (2.0, 10.0) } else { (app.args.rate, app.args.rate * 3.0) };
    let ok = {
        let mut b = app.buckets.lock().unwrap();
        if b.len() > 100_000 {
            b.clear();
        }
        let t = Instant::now();
        let (tokens, last) = b.get(&(ip, post)).copied().unwrap_or((burst, t));
        let tokens = (tokens + t.duration_since(last).as_secs_f64() * rate).min(burst);
        b.insert((ip, post), (if tokens >= 1.0 { tokens - 1.0 } else { tokens }, t));
        tokens >= 1.0
    };
    if !ok {
        return why(StatusCode::TOO_MANY_REQUESTS, "Too many requests. Slow down.");
    }
    next.run(req).await
}

fn json_response(code: StatusCode, body: Bytes, cache: u32) -> Response {
    let mut r = (code, body).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    let cc = if cache > 0 && code.is_success() { format!("public, max-age={cache}") } else { "no-store".into() };
    h.insert(header::CACHE_CONTROL, HeaderValue::from_str(&cc).unwrap());
    r
}

async fn pass(app: &App, path: &str, cache: u32) -> Response {
    match node_get(app, path).await {
        Ok((code, body)) => json_response(code, body, cache),
        Err(_) => why(StatusCode::BAD_GATEWAY, "The node does not answer."),
    }
}

fn hex64(x: &str) -> bool {
    ki_core::is_address(x)
}

#[derive(Deserialize)]
struct FromQ {
    from: Option<u64>,
}

#[derive(Deserialize)]
struct HistoryQ {
    limit: Option<u64>,
    before: Option<u64>,
}

async fn health(State(app): State<Shared>) -> Response {
    let st = app.status.lock().unwrap().clone();
    Json(json!({"service": "ki-gateway", "version": VERSION, "net": st.net,
                "indexed_to": st.tip, "error": st.error}))
    .into_response()
}

async fn info(State(app): State<Shared>) -> Response {
    pass(&app, "/info", 0).await
}

async fn txs(State(app): State<Shared>) -> Response {
    pass(&app, "/txs", 0).await
}

async fn entry(State(app): State<Shared>, Path(a): Path<String>) -> Response {
    if !hex64(&a) {
        return why(StatusCode::BAD_REQUEST, "An address is 64 hex digits.");
    }
    pass(&app, &format!("/entry/{a}"), 0).await
}

async fn tx(State(app): State<Shared>, Path(h): Path<String>) -> Response {
    if !hex64(&h) {
        return why(StatusCode::BAD_REQUEST, "A hash is 64 hex digits.");
    }
    pass(&app, &format!("/tx/{h}"), 0).await
}

async fn pool(State(app): State<Shared>, Query(q): Query<FromQ>) -> Response {
    pass(&app, &format!("/pool?from={}", q.from.unwrap_or(0)), 0).await
}

async fn blocks(State(app): State<Shared>, Query(q): Query<FromQ>) -> Response {
    match q.from {
        Some(f) => pass(&app, &format!("/blocks?from={f}"), 0).await,
        None => pass(&app, "/blocks", 0).await,
    }
}

async fn block(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    let num = !id.is_empty() && id.len() <= 12 && id.bytes().all(|c| c.is_ascii_digit());
    if !num && !hex64(&id) {
        return why(StatusCode::BAD_REQUEST, "A block is a height or a hash.");
    }
    pass(&app, &format!("/block/{id}"), if num { 3600 } else { 0 }).await
}

async fn hist(State(app): State<Shared>, Path(a): Path<String>, Query(q): Query<HistoryQ>) -> Response {
    if !hex64(&a) {
        return why(StatusCode::BAD_REQUEST, "An address is 64 hex digits.");
    }
    let tip = app.status.lock().unwrap().tip;
    let app2 = app.clone();
    let r = tokio::task::spawn_blocking(move || {
        let c = app2.read.lock().unwrap();
        history(&c, &a, q.limit.unwrap_or(100).clamp(1, 500), q.before.unwrap_or(i64::MAX as u64), tip)
    })
    .await;
    match r {
        Ok(Ok(v)) => Json(v).into_response(),
        _ => why(StatusCode::INTERNAL_SERVER_ERROR, "The index is busy. Try again."),
    }
}

async fn post_tx(State(app): State<Shared>, body: Bytes) -> Response {
    let text = String::from_utf8_lossy(&body).trim().to_string();
    let hex = text.len() % 2 == 0 && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    if text.is_empty() || text.len() > 1 << 17 || !hex {
        return why(StatusCode::BAD_REQUEST, "A transaction is lowercase hex, at most 64 KiB.");
    }
    match app.http.post(format!("http://{}/tx", app.args.node)).body(text).send().await {
        Ok(r) => {
            let code = StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            json_response(code, r.bytes().await.unwrap_or_default(), 0)
        }
        Err(_) => why(StatusCode::BAD_GATEWAY, "The node does not answer."),
    }
}

async fn not_found() -> Response {
    why(StatusCode::NOT_FOUND, "Not found.")
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let read = open_db(&args.db).expect("cannot open the index");
    let app = Arc::new(App {
        http: reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap(),
        read: Mutex::new(read),
        status: Mutex::new(Status::default()),
        buckets: Mutex::new(HashMap::new()),
        args: args.clone(),
    });
    tokio::spawn(index_loop(app.clone()));
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE])
        .max_age(Duration::from_secs(86400));
    let router = Router::new()
        .route("/", get(health))
        .route("/health", get(health))
        .route("/info", get(info))
        .route("/txs", get(txs))
        .route("/entry/{addr}", get(entry))
        .route("/tx/{hash}", get(tx))
        .route("/tx", post(post_tx))
        .route("/pool", get(pool))
        .route("/blocks", get(blocks))
        .route("/block/{id}", get(block))
        .route("/history/{addr}", get(hist))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(app.clone(), rate_limit))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(1 << 17))
        .layer(cors)
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(args.listen).await.expect("cannot listen");
    println!("Ki Gateway {VERSION} on http://{} (node {}, db {})", args.listen, args.node, args.db);
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .unwrap();
}
