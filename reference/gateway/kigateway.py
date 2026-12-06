#!/usr/bin/env python3
"""Ki Gateway: the light-wallet API in front of a Kindelia node.

    python3 kigateway.py [--node 127.0.0.1:8420] [--host 127.0.0.1]
                         [--port 8430] [--db kigateway.sqlite]

Kindelia has no light clients: a wallet either runs a full node or asks
one. This gateway is that "one". It adds what a browser or app wallet
needs and the node does not have:

  * CORS, so web, desktop and extension wallets can call it.
  * GET /history/ADDR: an address's payments and mining, from an index of
    the best chain kept in SQLite (the node can only list blocks).
  * Per-IP rate limits.

Everything else is the node's own API, passed through: GET /info,
/entry/ADDR, /pool, /tx/HASH, /txs, /blocks, /block/H and POST /tx.

Wallets sign on the user's device. The gateway never sees a key, so it
cannot spend anyone's coins; it can only misreport or withhold, and users
who don't want to trust it can run their own node and gateway.

Python standard library only (3.8+). Run behind nginx for HTTPS.
"""

import argparse
import json
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "0.1.0"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
PAY = re.compile(r"\+\+-\(\((\d+), (\d+), (\d+), (\d+)\), (\d+),")
ARGS = None
DB_LOCK = threading.Lock()
STATUS = {"tip": None, "net": None, "error": None}


# ------------------------------------------------------------------ node

def node(path, body=None, timeout=10):
    req = urllib.request.Request(f"http://{ARGS.node}{path}",
                                 data=body.encode() if body is not None else None,
                                 method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def node_json(path):
    return json.loads(node(path).decode())


def addr_from_numbers(nums):
    return b"".join(int(n).to_bytes(8, "little") for n in nums).hex()


# ----------------------------------------------------------------- index

def db():
    con = sqlite3.connect(ARGS.db, timeout=30, check_same_thread=False)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def db_init(con):
    con.executescript("""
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
    CREATE INDEX IF NOT EXISTS txs_hash ON txs(hash);
    """)


def index_once(con):
    info = node_json("/info")
    net = f"{info['start']}:{info['level']}"
    row = con.execute("SELECT v FROM meta WHERE k='net'").fetchone()
    if not row or row[0] != net:  # a new network: start over
        with DB_LOCK:
            con.executescript("DELETE FROM blocks; DELETE FROM txs;")
            con.execute("INSERT OR REPLACE INTO meta VALUES ('net', ?)", (net,))
            con.commit()
    STATUS["net"] = net
    best = info.get("best")
    if not best:
        return
    top = best["height"]
    # 1. Find where our copy and the node's best chain agree, walking back
    #    over a reorg if there was one.
    row = con.execute("SELECT height, hash FROM blocks ORDER BY height DESC "
                      "LIMIT 1").fetchone()
    common = -1
    if row:
        h = min(row[0], top)
        while h >= 0:
            page = node_json(f"/blocks?from={h}")
            mine = dict(con.execute(
                "SELECT height, hash FROM blocks WHERE height BETWEEN ? AND ?",
                (page[-1]["height"], page[0]["height"])).fetchall())
            hit = next((b["height"] for b in page
                        if mine.get(b["height"]) == b["hash"]), None)
            if hit is not None:
                common = hit
                break
            h = page[-1]["height"] - 1
    if common < (row[0] if row else -1):
        with DB_LOCK:
            con.execute("DELETE FROM blocks WHERE height > ?", (common,))
            con.execute("DELETE FROM txs WHERE height > ?", (common,))
            con.commit()
    # 2. Index forward from there, a page of 32 at a time.
    h = common + 1
    while h <= top:
        page = node_json(f"/blocks?from={min(h + 31, top)}")
        page = sorted((b for b in page if b["height"] >= h),
                      key=lambda b: b["height"])
        if not page:
            break
        rows_b, rows_t = [], []
        for b in page:
            fees = 0
            if b.get("count"):
                full = node_json(f"/block/{b['height']}")
                if full.get("hash") != b["hash"]:
                    return  # the chain moved under us: next round
                for i, t in enumerate(full.get("txns", [])):
                    fees += t.get("fees", 0)
                    m = PAY.search(t.get("body", ""))
                    rows_t.append((t["hash"], b["height"], i, t["from"],
                                   addr_from_numbers(m.groups()[:4]) if m
                                   else None, int(m.group(5)) if m else 0,
                                   t.get("fees", 0), t.get("why")))
            rows_b.append((b["height"], b["hash"], b["time"], b["mine"],
                           b.get("reward", 0), fees, b.get("count", 0)))
        with DB_LOCK:
            con.execute("DELETE FROM txs WHERE height >= ?", (page[0]["height"],))
            con.executemany("INSERT OR REPLACE INTO blocks VALUES "
                            "(?,?,?,?,?,?,?)", rows_b)
            con.executemany("INSERT OR REPLACE INTO txs VALUES "
                            "(?,?,?,?,?,?,?,?)", rows_t)
            con.commit()
        h = page[-1]["height"] + 1
        STATUS["tip"] = page[-1]["height"]
    STATUS["tip"] = top if h > top else STATUS["tip"]


def index_loop():
    con = db()
    db_init(con)
    while True:
        try:
            index_once(con)
            STATUS["error"] = None
        except Exception as e:
            STATUS["error"] = str(e)
        time.sleep(1)


def history(con, addr, limit, before):
    before = before if before is not None else 1 << 62
    txs = con.execute("""
        SELECT t.hash, t.height, b.time, t.sender, t.recipient, t.amount,
               t.fees, t.why FROM txs t JOIN blocks b ON b.height = t.height
        WHERE (t.sender = ? OR t.recipient = ?) AND t.height < ?
        ORDER BY t.height DESC, t.idx DESC LIMIT ?""",
                      (addr, addr, before, limit)).fetchall()
    now = int(time.time())
    total = con.execute("SELECT COUNT(*), COALESCE(SUM(reward+fees),0), "
                        "MAX(time) FROM blocks WHERE mine=?",
                        (addr,)).fetchone()
    hour = con.execute("SELECT COUNT(*), COALESCE(SUM(reward+fees),0) FROM "
                       "blocks WHERE mine=? AND time>=?",
                       (addr, now - 3600)).fetchone()
    day = con.execute("SELECT COALESCE(SUM(reward+fees),0) FROM blocks "
                      "WHERE mine=? AND time>=?", (addr, now - 86400)).fetchone()
    days = con.execute("""
        SELECT date(time, 'unixepoch') d, COUNT(*), SUM(reward+fees),
               MAX(time), MAX(height) FROM blocks WHERE mine=?
        GROUP BY d ORDER BY d DESC LIMIT 60""", (addr,)).fetchall()
    return {
        "address": addr,
        "txs": [{"hash": r[0], "height": r[1], "time": r[2], "from": r[3],
                 "to": r[4], "amount": r[5], "fees": r[6], "why": r[7]}
                for r in txs],
        "mined": {"blocks": total[0], "earned": total[1], "last": total[2],
                  "blocks_1h": hour[0], "earned_1h": hour[1],
                  "earned_24h": day[0],
                  "days": [{"day": r[0], "blocks": r[1], "amount": r[2],
                            "time": r[3], "height": r[4]} for r in days]},
        "indexed_to": STATUS["tip"],
    }


# ------------------------------------------------------------- rate limit

BUCKETS = {}
BUCKET_LOCK = threading.Lock()


def allow(ip, kind):
    rate, burst = (2.0, 10) if kind == "post" else (ARGS.rate, ARGS.rate * 3)
    now = time.monotonic()
    with BUCKET_LOCK:
        if len(BUCKETS) > 100000:
            BUCKETS.clear()
        tokens, last = BUCKETS.get((ip, kind), (burst, now))
        tokens = min(burst, tokens + (now - last) * rate)
        if tokens < 1:
            BUCKETS[(ip, kind)] = (tokens, now)
            return False
        BUCKETS[(ip, kind)] = (tokens - 1, now)
        return True


# ------------------------------------------------------------------- http

PASS = [
    re.compile(r"^/info$"),
    re.compile(r"^/entry/[0-9a-f]{64}$"),
    re.compile(r"^/tx/[0-9a-f]{64}$"),
    re.compile(r"^/txs$"),
    re.compile(r"^/pool(\?from=\d{1,9})?$"),
    re.compile(r"^/blocks(\?from=\d{1,12})?$"),
    re.compile(r"^/block/([0-9]{1,12}|[0-9a-f]{64})$"),
]
LOCAL = threading.local()


class Handler(BaseHTTPRequestHandler):
    server_version = "KiGateway/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        if ARGS.verbose:
            super().log_message(fmt, *a)

    def ip(self):
        ip = self.client_address[0]
        if ip in ("127.0.0.1", "::1") and self.headers.get("X-Real-IP"):
            return self.headers["X-Real-IP"]
        return ip

    def reply(self, code, body, kind="application/json", cache=0):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Cache-Control", f"public, max-age={cache}" if cache
                         else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def why(self, code, text):
        self.reply(code, json.dumps({"why": text}))

    def do_OPTIONS(self):
        self.reply(204, b"")

    def con(self):
        if not hasattr(LOCAL, "con"):
            LOCAL.con = db()
        return LOCAL.con

    def do_GET(self):
        if not allow(self.ip(), "get"):
            return self.why(429, "Too many requests. Slow down.")
        url = urlparse(self.path)
        path = url.path.rstrip("/") or "/"
        try:
            if path in ("/", "/health"):
                return self.reply(200, json.dumps({
                    "service": "ki-gateway", "version": VERSION,
                    "net": STATUS["net"], "indexed_to": STATUS["tip"],
                    "error": STATUS["error"]}))
            m = re.match(r"^/history/([0-9a-f]{64})$", path)
            if m:
                q = parse_qs(url.query)
                limit = max(1, min(int((q.get("limit") or ["100"])[0]), 500))
                before = q.get("before")
                before = int(before[0]) if before else None
                return self.reply(200, json.dumps(
                    history(self.con(), m.group(1), limit, before)))
            full = path + (("?" + url.query) if url.query else "")
            if any(p.match(full) for p in PASS):
                cache = 3600 if re.match(r"^/block/\d", full) else 0
                return self.reply(200, node(full), cache=cache)
            self.why(404, "Not found.")
        except urllib.error.HTTPError as e:
            self.why(e.code, "The node said no.")
        except (urllib.error.URLError, OSError):
            self.why(502, "The node does not answer.")
        except ValueError:
            self.why(400, "Bad request.")

    def do_POST(self):
        if not allow(self.ip(), "post"):
            return self.why(429, "Too many transactions from you. Wait a moment.")
        if urlparse(self.path).path != "/tx":
            return self.why(404, "Not found.")
        size = int(self.headers.get("Content-Length") or 0)
        if size <= 0 or size > 1 << 17:
            return self.why(413, "A transaction is hex, at most 64 KiB.")
        body = self.rfile.read(size).decode(errors="replace").strip()
        if not re.fullmatch(r"(?:[0-9a-f]{2})+", body):
            return self.why(400, "A transaction is lowercase hex.")
        try:
            self.reply(200, node("/tx", body))
        except (urllib.error.URLError, OSError):
            self.why(502, "The node does not answer.")


def main():
    global ARGS
    p = argparse.ArgumentParser(description="Ki Gateway for light wallets")
    p.add_argument("--node", default="127.0.0.1:8420")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8430)
    p.add_argument("--db", default="kigateway.sqlite")
    p.add_argument("--rate", type=float, default=20.0,
                   help="GET requests per second per IP")
    p.add_argument("--verbose", action="store_true")
    ARGS = p.parse_args()
    con = db()
    db_init(con)
    con.close()
    threading.Thread(target=index_loop, daemon=True).start()
    srv = ThreadingHTTPServer((ARGS.host, ARGS.port), Handler)
    srv.daemon_threads = True
    print(f"Ki Gateway {VERSION} on http://{ARGS.host}:{ARGS.port}/ "
          f"(node {ARGS.node}, db {ARGS.db})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
