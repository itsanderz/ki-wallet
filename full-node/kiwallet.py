#!/usr/bin/env python3
"""Ki Wallet: a plug-and-play wallet for Kindelia (Ki).

    python3 kiwallet.py [--port 8422] [--data ~/.kindelia-wallet]
                        [--kindelia PATH] [--no-browser]

Then open http://127.0.0.1:8422/ (it opens by itself unless --no-browser).

What it does
  * Creates a wallet with a 24-word recovery phrase, or restores one from the
    phrase, or imports an existing `wallet.key` from the command-line client.
  * Keeps the secret encrypted with your password (scrypt + HMAC-SHA256);
    it is only ever written to disk in clear for the second it takes the
    official `kindelia` binary to sign a payment, then deleted.
  * Shows your balance, payments in and out, pending payments and what you
    mined; sends Ki; shows a QR code to receive.
  * Runs its own Kindelia node (and mines, if you switch it on), or uses a
    node that is already running.

Signing is done by the official client (`kindelia send`), so the Winternitz
one-time key rotation is the reference implementation's. On top of that the
wallet allows one payment at a time and refuses to sign while a payment from
this address that it did not sign is still waiting in the pool: that is the
one case where the client could sign twice with one key (the same phrase used
on two devices at once).

Python standard library only. Python 3.8+.
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import qrcodegen  # noqa: E402  (vendored, MIT, Project Nayuki)

VERSION = "0.1.0"
UNITS = 1_000_000                      # units per Ki
TEST_LEVEL = 21                        # a test network's first difficulty
MAIN_LEVEL = 32                        # the real network's
WORDLIST_SHA256 = ("2f5eed53a4727b4bf8880d8f3f199efc"
                   "90e58503646d9ff8eff3a2ed3b24dbda")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
AMOUNT = re.compile(r"^\d{1,10}(\.\d{1,6})?$")
PAY = re.compile(r"\+\+-\(\((\d+), (\d+), (\d+), (\d+)\), (\d+),")

ARGS = None
DATA = None
TOKEN = secrets.token_urlsafe(24)      # every /api call must carry it
LOCK = threading.RLock()               # guards STATE, SETTINGS, the vault
SEND_LOCK = threading.Lock()           # one signature at a time, always
NODE_LOCK = threading.Lock()


# ---------------------------------------------------------------- helpers

def sha3(b):
    return hashlib.sha3_256(b).digest()


def le64(n):
    return n.to_bytes(8, "little")


def ki(units):
    units = int(units or 0)
    sign = "-" if units < 0 else ""
    units = abs(units)
    text = f"{units // UNITS}.{units % UNITS:06d}".rstrip("0").rstrip(".")
    return sign + text


def units_of(amount):
    whole, _, frac = amount.partition(".")
    return int(whole) * UNITS + int((frac + "000000")[:6])


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def is_wsl():
    try:
        with open("/proc/version") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


# -------------------------------------------------- keys (as the C client)
#
# wallet.key holds 32 random bytes. Its n-th secret on a network is
# SHA3(seed ++ start ++ level ++ n), little-endian u64s; a secret's key is
# SHA3 of the 32 tops of its Winternitz chains; the address is the key of
# secret 0. Checked against `kindelia key`.

def nth_secret(seed, start, level, n):
    return sha3(seed + le64(start) + le64(level) + le64(n))


def sign_key(secret):
    tops = bytearray()
    for i in range(32):
        x = sha3(secret + bytes([i]))
        for _ in range(255):
            x = sha3(x)
        tops += x
    return sha3(bytes(tops))


def address_of(seed, start, level):
    return sign_key(nth_secret(seed, start, level, 0)).hex()


def addr_from_numbers(nums):
    return b"".join(int(n).to_bytes(8, "little") for n in nums).hex()


# ------------------------------------------------------- recovery phrase
#
# The 32-byte wallet.key written as 24 words of the BIP-39 English list
# (256 bits + an 8-bit SHA-256 checksum). This is an encoding of the very
# file the command-line client uses, not a BIP-39 seed derivation, so the
# same words always give the same wallet.key.

WORDS = []


def load_words():
    path = os.path.join(HERE, "bip39-english.txt")
    with open(path, "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != WORDLIST_SHA256:
        sys.exit("bip39-english.txt is damaged: reinstall the wallet")
    WORDS[:] = raw.decode().split()


def phrase_of(seed):
    n = int.from_bytes(seed, "big") << 8 | hashlib.sha256(seed).digest()[0]
    return [WORDS[(n >> (11 * (23 - i))) & 2047] for i in range(24)]


def seed_of(text):
    """24 words, or the 64 hex digits of a wallet.key, to the 32 bytes."""
    text = text.strip().lower()
    if HEX64.match(text):
        return bytes.fromhex(text)
    words = text.replace(",", " ").split()
    if len(words) != 24:
        raise ValueError(f"A recovery phrase has 24 words; this has {len(words)}.")
    index = {w: i for i, w in enumerate(WORDS)}
    n = 0
    for i, w in enumerate(words):
        if w not in index:
            raise ValueError(f"Word {i + 1}, \"{w}\", is not a recovery word. "
                             "Check the spelling.")
        n = n << 11 | index[w]
    seed = (n >> 8).to_bytes(32, "big")
    if hashlib.sha256(seed).digest()[0] != n & 255:
        raise ValueError("These words don't check out: one is wrong or two "
                         "are swapped.")
    return seed


# ---------------------------------------------------------------- vault
#
# scrypt(password) gives an encryption key and a MAC key. The seed is XORed
# with HMAC-SHA256(enc, nonce) and authenticated with HMAC-SHA256(mac, ...).

KDF = {"n": 2 ** 15, "r": 8, "p": 1}


class BadPassword(Exception):
    pass


def kdf(password, salt, n, r, p):
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p,
                          maxmem=128 * 1024 * 1024, dklen=64)


def seal(seed, password):
    salt, nonce = os.urandom(16), os.urandom(16)
    key = kdf(password, salt, **KDF)
    stream = hmac.new(key[:32], b"kiwallet-enc" + nonce, "sha256").digest()
    ct = bytes(a ^ b for a, b in zip(seed, stream))
    mac = hmac.new(key[32:], b"kiwallet-v1" + salt + nonce + ct,
                   "sha256").digest()
    return {"version": 1, "kdf": dict(KDF, salt=salt.hex()),
            "nonce": nonce.hex(), "ct": ct.hex(), "mac": mac.hex(),
            "created": int(time.time())}


def unseal(vault, password):
    k = vault["kdf"]
    salt, nonce = bytes.fromhex(k["salt"]), bytes.fromhex(vault["nonce"])
    ct = bytes.fromhex(vault["ct"])
    key = kdf(password, salt, k["n"], k["r"], k["p"])
    mac = hmac.new(key[32:], b"kiwallet-v1" + salt + nonce + ct,
                   "sha256").digest()
    if not hmac.compare_digest(mac, bytes.fromhex(vault["mac"])):
        raise BadPassword()
    stream = hmac.new(key[:32], b"kiwallet-enc" + nonce, "sha256").digest()
    return bytes(a ^ b for a, b in zip(ct, stream))


def vault_path():
    return os.path.join(DATA, "vault.json")


def key_path():
    # The C client keeps its signatures in KEY.START.LEVEL.sent beside this
    # path, so it never changes; the file itself only exists while signing.
    return os.path.join(DATA, "wallet.key")


def sent_path(start, level):
    return f"{key_path()}.{start}.{level}.sent"


# ------------------------------------------------------------- settings

DEFAULTS = {
    "node_mode": "auto",       # auto | managed | external
    "node": "127.0.0.1:8420",  # the node's HTTP host:port
    "p2p_port": 42000,
    "net": None,               # "START:LEVEL" for the managed node
    "peers": [],
    "open": False,
    "mine": False,
    "threads": 1,
    "fee": 1000,               # units
    "autolock": 15,            # minutes, 0 = never
    "contacts": [],
    "kindelia": None,
}
SETTINGS = {}


def load_settings():
    SETTINGS.clear()
    SETTINGS.update(DEFAULTS)
    SETTINGS.update(read_json(os.path.join(DATA, "settings.json"), {}))


def save_settings():
    write_json(os.path.join(DATA, "settings.json"), SETTINGS)


def addresses():
    return read_json(os.path.join(DATA, "addresses.json"), {})


def remember_address(net, addr):
    a = addresses()
    if a.get(net) != addr:
        a[net] = addr
        write_json(os.path.join(DATA, "addresses.json"), a)


def kindelia_bin():
    for c in (ARGS.kindelia, SETTINGS.get("kindelia"),
              os.path.join(DATA, "bin", "kindelia"),
              os.path.join(HERE, "bin", "kindelia"),
              shutil.which("kindelia"),
              os.path.expanduser("~/kindelia/kindelia")):
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


# ---------------------------------------------------------------- state

SESSION = {"seed": None, "active": 0.0}   # the unlocked seed, in memory only
PENDING = {"seed": None}                  # a new phrase being written down
STATE = {
    "online": False, "error": None, "info": None, "entry": None,
    "pool": [], "synced": 0, "node_note": None,
}
QUIET = {}                                # net -> no stray Tx in pool since
RESTORE_QUIET = int(os.environ.get("KIWALLET_RESTORE_QUIET", 600))  # s
NODE = {"proc": None, "log": None, "mode": None, "args": None}


def node_get(path, timeout=5):
    url = f"http://{SETTINGS['node']}{path}"
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode())


def current_net():
    info = STATE["info"]
    return f"{info['start']}:{info['level']}" if info else None


def my_address():
    net = current_net()
    if not net:
        return None
    addr = addresses().get(net)
    seed = SESSION["seed"]
    if seed and not addr:
        start, level = map(int, net.split(":"))
        addr = address_of(seed, start, level)
        remember_address(net, addr)
    return addr


# ----------------------------------------------------------------- node

def node_answers():
    try:
        node_get("/info", timeout=2)
        return True
    except Exception:
        return False


def chain_dir(net):
    return os.path.join(DATA, "chains", net.replace(":", "_"))


def managed_net():
    if not SETTINGS.get("net"):
        SETTINGS["net"] = f"{int(time.time())}:{TEST_LEVEL}"
        save_settings()
    return SETTINGS["net"]


def mine_target():
    """The address the managed node mines to, or None."""
    if not SETTINGS.get("mine"):
        return None
    net = managed_net()
    addr = addresses().get(net)
    if not addr and SESSION["seed"]:
        start, level = map(int, net.split(":"))
        addr = address_of(SESSION["seed"], start, level)
        remember_address(net, addr)
    return addr


def node_command():
    exe = kindelia_bin()
    if not exe:
        raise RuntimeError("The kindelia program was not found. Run install.sh, "
                           "or set its path in Settings > Advanced.")
    net = managed_net()
    host, _, http = SETTINGS["node"].rpartition(":")
    cmd = [exe, "node", "--dir", chain_dir(net), "--net", net,
           "--http", http, "--port", str(SETTINGS["p2p_port"])]
    for p in SETTINGS.get("peers") or []:
        cmd += ["--peer", p]
    if SETTINGS.get("open"):
        cmd.append("--open")
    target = mine_target()
    if target:
        threads = max(1, min(int(SETTINGS.get("threads") or 1),
                             os.cpu_count() or 1))
        cmd += ["--mine", target, "--threads", str(threads)]
    return cmd


def node_stop():
    proc = NODE["proc"]
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    NODE["proc"] = None
    if NODE["log"]:
        NODE["log"].close()
        NODE["log"] = None


def node_start():
    os.makedirs(chain_dir(managed_net()), exist_ok=True)
    cmd = node_command()
    log = open(os.path.join(DATA, "node.log"), "ab")
    NODE["proc"] = subprocess.Popen(cmd, stdout=log, stderr=log,
                                    stdin=subprocess.DEVNULL,
                                    start_new_session=True)
    NODE["log"], NODE["args"] = log, cmd


def node_ensure(restart=False):
    """Makes the node match the settings: run ours, or use one that runs."""
    with NODE_LOCK:
        mode = SETTINGS["node_mode"]
        ours = NODE["proc"] is not None and NODE["proc"].poll() is None
        if restart and ours:
            node_stop()
            ours = False
            time.sleep(0.5)
        if mode == "external" or (mode == "auto" and not ours
                                  and node_answers()):
            if ours:
                node_stop()
            NODE["mode"] = "external"
            STATE["node_note"] = None
            return
        NODE["mode"] = "managed"
        try:
            if ours and NODE["args"] != node_command():
                node_stop()
                ours = False
                time.sleep(0.5)
            if not ours:
                node_start()
            STATE["node_note"] = None
        except Exception as e:
            STATE["node_note"] = str(e)


def node_log_tail(lines=12):
    try:
        with open(os.path.join(DATA, "node.log"), "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 4000))
            return f.read().decode(errors="replace").splitlines()[-lines:]
    except OSError:
        return []


# ---------------------------------------------------------------- chain
#
# Scans the best chain for blocks our addresses mined and payments to and
# from them, keeping a small cache per network that follows reorgs.

def cache_path(net):
    return os.path.join(DATA, f"cache-{net.replace(':', '_')}.json")


CACHE = {}


def cache_load(net, addrs):
    data = read_json(cache_path(net), {})
    if data.get("net") != net or sorted(data.get("addrs", [])) != sorted(addrs):
        data = {"net": net, "addrs": sorted(addrs), "tip": -1, "recent": {},
                "mined": [], "old": {}, "txs": []}
    data.setdefault("old", {})
    return data


def parse_tx(t, height, when):
    m = PAY.search(t.get("body", ""))
    to = addr_from_numbers(m.groups()[:4]) if m else None
    return {"hash": t["hash"], "from": t["from"], "to": to,
            "amount": int(m.group(5)) if m else 0, "fees": t.get("fees", 0),
            "why": t.get("why"), "height": height, "time": when}


def sync_chain(info, addrs):
    net = f"{info['start']}:{info['level']}"
    c = CACHE.get(net)
    if not c or sorted(c["addrs"]) != sorted(addrs):
        c = CACHE[net] = cache_load(net, addrs)
    best = info.get("best")
    if not best:
        return c
    mine = set(addrs)
    new_mined, new_txs, seen = [], [], {}
    h, common = best["height"], -1
    while h >= 0:
        page = node_get(f"/blocks?from={h}")
        if not page:
            break
        for b in page:
            k = str(b["height"])
            if c["recent"].get(k) == b["hash"]:
                common = b["height"]
                break
            if c["tip"] >= 0 and b["height"] < int(min(c["recent"] or {"0": 0},
                                                       key=int)):
                # Reorg deeper than we remember: scan again from scratch.
                c.update(tip=-1, recent={}, mined=[], old={}, txs=[])
                return sync_chain(info, addrs)
            seen[k] = b["hash"]
            fees, txs = 0, []
            if b.get("count"):
                full = node_get(f"/block/{b['height']}")
                for t in full.get("txns", []):
                    fees += t.get("fees", 0)
                    p = parse_tx(t, b["height"], b["time"])
                    if p["from"] in mine or p["to"] in mine:
                        txs.append(p)
            if b["mine"] in mine:
                new_mined.append([b["height"], b["time"], b["mine"],
                                  b.get("reward", 0) + fees])
            new_txs += txs
        else:
            h = page[-1]["height"] - 1
            continue
        break
    if not seen:
        return c
    c["mined"] = [m for m in c["mined"] if m[0] <= common] + sorted(new_mined)
    c["txs"] = [t for t in c["txs"] if t["height"] <= common] + \
        sorted(new_txs, key=lambda t: t["height"])
    recent = {k: v for k, v in c["recent"].items() if int(k) <= common}
    recent.update(seen)
    keep = sorted(recent, key=int)[-512:]
    c["recent"] = {k: recent[k] for k in keep}
    c["tip"] = best["height"]
    # Blocks mined over 25 hours ago are folded into one row per day, so the
    # cache stays small at a block a second; reorgs never reach that deep.
    cutoff = time.time() - 25 * 3600
    if c["mined"] and c["mined"][0][1] < cutoff:
        for h, when, who, amount in c["mined"]:
            if when >= cutoff:
                break
            day = time.strftime("%Y-%m-%d", time.localtime(when))
            d = c["old"].setdefault(who, {}).setdefault(day, [0, 0, 0, 0])
            d[0] += 1
            d[1] += amount
            d[2], d[3] = max(d[2], when), max(d[3], h)
        c["mined"] = [m for m in c["mined"] if m[1] >= cutoff]
    if time.time() - SAVED.get(net, 0) > 30:
        save_cache(net)
    return c


SAVED = {}


def save_cache(net):
    c = CACHE.get(net)
    if not c:
        return
    tmp = cache_path(net) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(c, f, separators=(",", ":"))
    os.replace(tmp, cache_path(net))
    SAVED[net] = time.time()


def sync_pool():
    out, start = [], 0
    while True:
        page = node_get(f"/pool?from={start}")
        out += page
        if len(page) < 32:
            return out
        start += len(page)


def sync_once():
    info = node_get("/info")
    with LOCK:
        STATE["info"] = info
    addr = my_address()
    net = f"{info['start']}:{info['level']}"
    addrs = [addr] if addr else []
    entry = node_get(f"/entry/{addr}") if addr else None
    pool = sync_pool() if addr else []
    if addr:  # how long the pool has shown no stray Tx from us
        now = time.time()
        QUIET.setdefault(net, now)
        if stray_txs(pool, addr, info["start"], info["level"]):
            QUIET[net] = now
    sync_chain(info, addrs)
    with LOCK:
        STATE.update(entry=entry, pool=pool, online=True, error=None,
                     synced=time.time())


def sync_loop():
    while True:
        try:
            sync_once()
        except Exception as e:
            with LOCK:
                STATE["online"], STATE["error"] = False, str(e)
        # Autolock.
        with LOCK:
            mins = SETTINGS.get("autolock") or 0
            if SESSION["seed"] and mins and \
                    time.time() - SESSION["active"] > mins * 60:
                SESSION["seed"] = None
        # Keep the managed node alive.
        if NODE["mode"] == "managed" and NODE["proc"] is not None \
                and NODE["proc"].poll() is not None:
            NODE["proc"] = None
            if SETTINGS["node_mode"] == "auto" and node_answers():
                NODE["mode"] = "external"
                STATE["node_note"] = ("This wallet's node was stopped and "
                                      "another Kindelia node is running on "
                                      f"{SETTINGS['node']}, so the wallet uses "
                                      "that one now (a script such as mine.sh "
                                      "with `pkill kindelia` does this).")
            else:
                STATE["node_note"] = ("This wallet's node stopped. Another "
                                      "program may have stopped it (for "
                                      "example `pkill kindelia`). Restart it "
                                      "below, or see its log in Settings.")
        time.sleep(3)


# ------------------------------------------------------------- wallet ops

def require_unlocked():
    if not SESSION["seed"]:
        raise ApiError(401, "The wallet is locked.")


class ApiError(Exception):
    def __init__(self, code, why, kind=None, **extra):
        super().__init__(why)
        self.code, self.why, self.kind, self.extra = code, why, kind, extra


def check_password(pw):
    if not isinstance(pw, str) or len(pw) < 8:
        raise ApiError(400, "Use a password of at least 8 characters.")


def install_seed(seed, password):
    if os.path.exists(vault_path()):
        raise ApiError(409, "A wallet already exists here. Remove it first in "
                            "Settings.")
    write_json(vault_path(), seal(seed, password))
    with LOCK:
        SESSION["seed"], SESSION["active"] = seed, time.time()
    # Addresses of the networks we know, so the wallet works while locked.
    for net in set(addresses()) | ({current_net()} - {None}):
        start, level = map(int, net.split(":"))
        remember_address(net, address_of(seed, start, level))


def sent_hashes(start, level):
    """The hashes of every Tx this wallet ever signed on this network."""
    out = set()
    try:
        with open(sent_path(start, level)) as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    try:
                        out.add(sha3(bytes.fromhex(parts[1])).hex())
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


def known_keys(seed, start, level):
    """Keys this wallet knows the history of: each `next` its Txs set, and
    the keys its last few Txs were signed with."""
    out, nths = set(), []
    try:
        with open(sent_path(start, level)) as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2 and len(parts[1]) >= 128:
                    out.add(parts[1][64:128])  # bytes = from 32 | next 32 | ..
                    nths.append(int(parts[0]))
    except (OSError, ValueError):
        pass
    for n in sorted(set(nths))[-3:]:
        out.add(sign_key(nth_secret(seed, start, level, n)).hex())
    return out


def stray_txs(pool, me, start, level):
    ours = sent_hashes(start, level)
    return [t for t in pool if t["from"] == me and t["hash"] not in ours]


def do_send(to, amount, fee, confirm_restored=False):
    require_unlocked()
    to = (to or "").strip().lower()
    if not HEX64.match(to):
        raise ApiError(400, "An address is 64 hex digits (0-9, a-f).")
    amount = (amount or "").strip()
    if not AMOUNT.match(amount) or units_of(amount) == 0:
        raise ApiError(400, "Enter an amount like 12 or 0.5 (up to 6 decimals).")
    fee = int(fee if fee is not None else SETTINGS["fee"])
    if fee < 0 or fee > 1000 * UNITS:
        raise ApiError(400, "That fee is out of range.")
    exe = kindelia_bin()
    if not exe:
        raise ApiError(500, "The kindelia program was not found.")
    if not SEND_LOCK.acquire(timeout=1):
        raise ApiError(409, "Another payment is being signed. Try again in a "
                            "moment.")
    try:
        with LOCK:
            seed = SESSION["seed"]
        if not seed:
            raise ApiError(401, "The wallet locked itself. Unlock it and try "
                                "again.")
        info = node_get("/info")
        start, level = info["start"], info["level"]
        me = address_of(seed, start, level)
        remember_address(f"{start}:{level}", me)
        if to == me:
            raise ApiError(400, "That is this wallet's own address.")
        entry = node_get(f"/entry/{me}")
        if entry.get("kind") != "account":
            raise ApiError(400, "This wallet has no coins on this network yet.")
        need = units_of(amount) + fee
        if entry.get("coin", 0) < need:
            raise ApiError(400, f"Not enough Ki: you have {ki(entry['coin'])}, "
                                f"this needs {ki(need)} with the fee.")
        # The one way a one-time key could sign twice: a payment from this
        # address that this wallet did not sign is still waiting.
        stray = stray_txs(sync_pool(), me, start, level)
        if stray:
            raise ApiError(409, "A payment from this address, signed somewhere "
                                "else (another device, or the command line), "
                                "is still waiting for a block. Wait until it "
                                "is confirmed, then try again. Use one "
                                "recovery phrase on one device at a time.")
        # SPEC.md section 7: "a wallet restored from its seed must not sign
        # while an old Tx may still land". If the account's key on the chain
        # was last moved by a Tx this wallet has no record of (a restored
        # phrase, an older backup), a Tx signed elsewhere may still be out
        # there. Ask the person to confirm, after RESTORE_QUIET seconds in
        # which no such Tx was seen in the pool.
        key = entry.get("key")
        if key != me and key not in known_keys(seed, start, level):
            net = f"{start}:{level}"
            left = int(RESTORE_QUIET - (time.time() - QUIET.get(net, time.time())))
            if not confirm_restored or left > 0:
                raise ApiError(409, "This wallet has sent payments before that "
                               "it has no record of (it was restored, or "
                               "imported without its .sent file). If one of "
                               "those is still waiting on another device or "
                               "node, signing now could expose your key. "
                               "Make sure no payment from this wallet is "
                               "pending anywhere else.",
                               "confirm_restored", wait=max(0, left))
        kp = key_path()
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(seed.hex() + "\n")
            r = subprocess.run(
                [exe, "send", to, amount, "--wallet", kp,
                 "--node", SETTINGS["node"], "--fee", str(fee)],
                capture_output=True, text=True, timeout=120)
        finally:
            try:
                with open(kp, "r+") as f:
                    f.write("0" * 64)
            except OSError:
                pass
            try:
                os.remove(kp)
            except OSError:
                pass
        out = (r.stdout + r.stderr).strip()
        m = re.search(r"sent ([0-9a-f]{64}) \((.*)\)", out)
        if r.returncode == 0 and m:
            return {"ok": True, "hash": m.group(1), "note": m.group(2)}
        why = out.replace("kindelia: ", "").replace("not sent: ", "")
        raise ApiError(400, f"Not sent: {why or 'the node refused it'}")
    finally:
        SEND_LOCK.release()


def do_import(path, password):
    path = os.path.expanduser((path or "").strip())
    try:
        with open(path) as f:
            text = f.readline().strip().lower()
    except OSError as e:
        raise ApiError(400, f"Cannot read {path}: {e.strerror}")
    if not HEX64.match(text):
        raise ApiError(400, f"{path} is not a Kindelia wallet.key.")
    seed = bytes.fromhex(text)
    folder, base = os.path.split(path)
    copied = []
    for name in sorted(os.listdir(folder or ".")):
        m = re.match(re.escape(base) + r"\.(\d+)\.(\d+)\.sent$", name)
        if not m:
            continue
        dest = sent_path(m.group(1), m.group(2))
        src = os.path.join(folder, name)
        if os.path.exists(dest):
            with open(src, "rb") as a, open(dest, "rb") as b:
                if a.read() != b.read():
                    raise ApiError(409, f"{dest} already exists and differs "
                                        f"from {src}. Not importing.")
            continue
        shutil.copy2(src, dest)
        os.chmod(dest, 0o600)
        copied.append(name)
    install_seed(seed, password)
    return {"ok": True, "copied": copied}


# ----------------------------------------------------------------- views

def activity(addr, net):
    c = CACHE.get(net) if net else None
    if not c or not addr:
        return [], {}
    items = []
    for t in c["txs"]:
        if t["from"] == addr and t["to"] == addr:
            continue
        out = t["from"] == addr
        items.append({"kind": "sent" if out else "received",
                      "amount": t["amount"], "fees": t["fees"] if out else 0,
                      "peer": t["to"] if out else t["from"],
                      "hash": t["hash"], "height": t["height"],
                      "time": t["time"], "failed": bool(t.get("why"))})
    days = {}
    for h, when, who, amount in c["mined"]:
        if who != addr:
            continue
        day = time.strftime("%Y-%m-%d", time.localtime(when))
        d = days.setdefault(day, {"kind": "mined", "blocks": 0, "amount": 0,
                                  "time": when, "height": h, "day": day})
        d["blocks"] += 1
        d["amount"] += amount
        d["time"], d["height"] = max(d["time"], when), max(d["height"], h)
    for day, (blocks, amount, when, h) in c.get("old", {}).get(addr, {}).items():
        d = days.setdefault(day, {"kind": "mined", "blocks": 0, "amount": 0,
                                  "time": when, "height": h, "day": day})
        d["blocks"] += blocks
        d["amount"] += amount
        d["time"], d["height"] = max(d["time"], when), max(d["height"], h)
    items += days.values()
    items.sort(key=lambda i: (i["time"], i["height"]), reverse=True)
    now = time.time()
    mined = [m for m in c["mined"] if m[2] == addr]
    old = list(c.get("old", {}).get(addr, {}).values())
    stats = {
        "blocks": len(mined) + sum(o[0] for o in old),
        "earned": sum(m[3] for m in mined) + sum(o[1] for o in old),
        "blocks_1h": sum(1 for m in mined if m[1] >= now - 3600),
        "earned_1h": sum(m[3] for m in mined if m[1] >= now - 3600),
        "earned_24h": sum(m[3] for m in mined if m[1] >= now - 86400),
        "last": mined[-1][1] if mined else
        (max(o[2] for o in old) if old else None),
    }
    return items[:200], stats


def state_view():
    with LOCK:
        info = STATE["info"] or {}
        net = current_net()
        addr = addresses().get(net) if net else None
        if not addr and SESSION["seed"] and net:
            addr = my_address()
        entry = STATE["entry"] if STATE["entry"] and addr and \
            STATE["entry"].get("addr") == addr else None
        pool = STATE["pool"]
        acts, stats = activity(addr, net)
        pending = []
        for t in pool:
            p = parse_tx(t, -1, None)
            if addr and (p["from"] == addr or p["to"] == addr):
                out = p["from"] == addr
                pending.append({"kind": "sent" if out else "received",
                                "amount": p["amount"],
                                "fees": p["fees"] if out else 0,
                                "peer": p["to"] if out else p["from"],
                                "hash": p["hash"]})
        best = info.get("best") or {}
        level = info.get("level")
        proc = NODE["proc"]
        s = {k: SETTINGS[k] for k in ("node_mode", "node", "p2p_port", "net",
                                      "peers", "open", "mine", "threads", "fee",
                                      "autolock", "contacts", "kindelia")}
        return {
            "version": VERSION,
            "has_wallet": os.path.exists(vault_path()),
            "unlocked": SESSION["seed"] is not None,
            "address": addr,
            "balance": (entry or {}).get("coin", 0),
            "funded": (entry or {}).get("kind") == "account",
            "pending": pending,
            "activity": acts,
            "mining": stats,
            "online": STATE["online"], "error": STATE["error"],
            "synced": STATE["synced"],
            "network": {
                "id": net, "start": info.get("start"), "level": level,
                "height": best.get("height"), "time": best.get("time"),
                "reward": best.get("reward"), "difficulty": best.get("difficulty"),
                "peers": info.get("peers"), "pool": info.get("pool"),
                "is_test": level is not None and level < MAIN_LEVEL,
                "node_mining": info.get("mining"),
                "node_mines_to": info.get("mine"),
            },
            "node": {
                "mode": NODE["mode"],
                "running": proc is not None and proc.poll() is None,
                "note": STATE["node_note"],
                "log": node_log_tail(),
                "kindelia": kindelia_bin(),
            },
            "settings": s,
            "cpus": os.cpu_count() or 1,
            "data": DATA,
            "now": time.time(),
        }


def qr_svg(text):
    qr = qrcodegen.QrCode.encode_text(text, qrcodegen.QrCode.Ecc.MEDIUM)
    n, border = qr.get_size(), 3
    parts = [f"M{x + border},{y + border}h1v1h-1z"
             for y in range(n) for x in range(n) if qr.get_module(x, y)]
    size = n + 2 * border
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} '
            f'{size}" shape-rendering="crispEdges"><rect width="100%" '
            f'height="100%" fill="#fff"/><path d="{"".join(parts)}" '
            f'fill="#000"/></svg>')


# ------------------------------------------------------------------ http

def api(path, body):
    """POST /api/<path>: returns a JSON-able dict or raises ApiError."""
    if path == "ping":
        with LOCK:
            if SESSION["seed"]:
                SESSION["active"] = time.time()
        return {"ok": True}
    if path == "new-phrase":
        if os.path.exists(vault_path()):
            raise ApiError(409, "A wallet already exists.")
        PENDING["seed"] = os.urandom(32)
        return {"words": phrase_of(PENDING["seed"])}
    if path == "create":
        check_password(body.get("password"))
        seed = PENDING["seed"]
        if not seed:
            raise ApiError(400, "Start again: no new phrase is waiting.")
        words = phrase_of(seed)
        for i, w in (body.get("checks") or {}).items():
            if words[int(i)] != str(w).strip().lower():
                raise ApiError(400, f"Word {int(i) + 1} doesn't match. Check "
                                    "what you wrote down.")
        if len(body.get("checks") or {}) < 3:
            raise ApiError(400, "Confirm three words of the phrase.")
        install_seed(seed, body["password"])
        PENDING["seed"] = None
        return {"ok": True}
    if path == "restore":
        check_password(body.get("password"))
        try:
            seed = seed_of(body.get("phrase") or "")
        except ValueError as e:
            raise ApiError(400, str(e))
        install_seed(seed, body["password"])
        return {"ok": True}
    if path == "import":
        check_password(body.get("password"))
        return do_import(body.get("path"), body["password"])
    if path == "unlock":
        try:
            seed = unseal(read_json(vault_path(), None) or {}, body.get("password") or "")
        except BadPassword:
            time.sleep(1)
            raise ApiError(403, "Wrong password.")
        except (KeyError, ValueError, TypeError):
            raise ApiError(500, "The wallet file is damaged.")
        with LOCK:
            SESSION["seed"], SESSION["active"] = seed, time.time()
        my_address()
        if SETTINGS.get("mine"):
            threading.Thread(target=node_ensure, daemon=True).start()
        return {"ok": True}
    if path == "lock":
        with LOCK:
            SESSION["seed"] = None
        return {"ok": True}
    if path == "send":
        return do_send(body.get("to"), body.get("amount"), body.get("fee"),
                       bool(body.get("confirm_restored")))
    if path == "reveal":
        try:
            seed = unseal(read_json(vault_path(), None), body.get("password") or "")
        except BadPassword:
            time.sleep(1)
            raise ApiError(403, "Wrong password.")
        return {"words": phrase_of(seed), "hex": seed.hex()}
    if path == "password":
        check_password(body.get("new"))
        try:
            seed = unseal(read_json(vault_path(), None), body.get("old") or "")
        except BadPassword:
            time.sleep(1)
            raise ApiError(403, "The current password is wrong.")
        write_json(vault_path(), seal(seed, body["new"]))
        return {"ok": True}
    if path == "remove":
        try:
            unseal(read_json(vault_path(), None), body.get("password") or "")
        except BadPassword:
            time.sleep(1)
            raise ApiError(403, "Wrong password.")
        # Keep the old vault and every .sent file: restoring the same phrase
        # later must still know which one-time keys were used.
        os.replace(vault_path(), f"{vault_path()}.removed-{int(time.time())}")
        with LOCK:
            SESSION["seed"] = None
            SETTINGS["mine"] = False
            save_settings()
        threading.Thread(target=node_ensure, daemon=True).start()
        return {"ok": True}
    if path == "settings":
        restart = False
        with LOCK:
            for k, v in body.items():
                if k not in DEFAULTS or k == "contacts":
                    continue
                if k == "threads":
                    v = max(1, min(int(v), os.cpu_count() or 1))
                elif k in ("fee", "autolock", "p2p_port"):
                    v = max(0, int(v))
                elif k in ("mine", "open"):
                    v = bool(v)
                elif k == "node_mode" and v not in ("auto", "managed",
                                                    "external"):
                    raise ApiError(400, "Unknown node mode.")
                elif k == "node" and not re.match(r"^[\w.-]+:\d{1,5}$", str(v)):
                    raise ApiError(400, "The node is host:port, like "
                                        "127.0.0.1:8420.")
                elif k == "net":
                    v = (v or "").strip() or None
                    if v and not re.match(r"^\d+:\d+$", v):
                        raise ApiError(400, "A network is START:LEVEL, like "
                                            "1796458528:32.")
                elif k == "peers":
                    v = [p.strip() for p in (v if isinstance(v, list)
                         else str(v).replace(",", " ").split()) if p.strip()]
                elif k == "kindelia":
                    v = os.path.expanduser(v.strip()) if v else None
                if k == "mine" and v and not SESSION["seed"] and \
                        not addresses().get(managed_net()):
                    raise ApiError(401, "Unlock the wallet once to start "
                                        "mining.")
                if SETTINGS.get(k) != v:
                    SETTINGS[k] = v
                    restart = restart or k in ("node_mode", "node", "p2p_port",
                                               "net", "peers", "open", "mine",
                                               "threads", "kindelia")
            save_settings()
        if restart:
            threading.Thread(target=node_ensure, args=(True,),
                             daemon=True).start()
        return {"ok": True}
    if path == "contacts":
        out = []
        for c in body.get("contacts") or []:
            name = str(c.get("name", "")).strip()[:60]
            addr = str(c.get("addr", "")).strip().lower()
            if not name or not HEX64.match(addr):
                raise ApiError(400, "A contact needs a name and a 64-digit "
                                    "address.")
            out.append({"name": name, "addr": addr})
        with LOCK:
            SETTINGS["contacts"] = out
            save_settings()
        return {"ok": True}
    if path == "node-restart":
        threading.Thread(target=node_ensure, args=(True,), daemon=True).start()
        return {"ok": True}
    raise ApiError(404, "No such action.")


class Handler(BaseHTTPRequestHandler):
    server_version = "KiWallet"

    def log_message(self, *a):
        pass

    def send(self, code, body, kind):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def local_host(self):
        # Refuse other host names: stops DNS-rebinding pages.
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        return host in ("127.0.0.1", "localhost", "[::1]")

    def authed(self):
        return self.local_host() and hmac.compare_digest(
            self.headers.get("X-Wallet-Token") or "", TOKEN)

    def do_GET(self):
        if not self.local_host():
            return self.send(403, "forbidden", "text/plain")
        url = urlparse(self.path)
        if url.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "wallet.html")) as f:
                page = f.read().replace("__TOKEN__", TOKEN)
            self.send(200, page, "text/html")
        elif url.path == "/api/state":
            if not self.authed():
                return self.send(403, '{"why":"forbidden"}', "application/json")
            self.send(200, json.dumps(state_view()), "application/json")
        elif url.path == "/api/qr":
            text = (parse_qs(url.query).get("text") or [""])[0][:200]
            self.send(200, qr_svg(text), "image/svg+xml")
        else:
            self.send(404, '{"why":"not found"}', "application/json")

    def do_POST(self):
        url = urlparse(self.path)
        if not self.authed() or not url.path.startswith("/api/"):
            return self.send(403, '{"why":"forbidden"}', "application/json")
        try:
            size = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(min(size, 65536)) or b"{}")
            out = api(url.path[5:], body if isinstance(body, dict) else {})
            self.send(200, json.dumps(out), "application/json")
        except ApiError as e:
            self.send(e.code, json.dumps(dict(e.extra, why=e.why, kind=e.kind)),
                      "application/json")
        except urllib.error.URLError as e:
            self.send(503, json.dumps({"why": f"The node does not answer "
                                              f"({e.reason})."}),
                      "application/json")
        except Exception as e:  # keep the server up, say what happened
            self.send(500, json.dumps({"why": f"{type(e).__name__}: {e}"}),
                      "application/json")


def open_browser(url):
    if is_wsl():
        for cmd in (["cmd.exe", "/c", "start", "", url],
                    ["powershell.exe", "-NoProfile", "Start-Process", url]):
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, cwd="/")
                return
            except OSError:
                continue
    webbrowser.open(url)


def main():
    global ARGS, DATA
    p = argparse.ArgumentParser(description="Ki Wallet for Kindelia")
    p.add_argument("--port", type=int, default=8422, help="wallet page port")
    p.add_argument("--data", default=os.environ.get(
        "KIWALLET_DATA", "~/.kindelia-wallet"), help="wallet data folder")
    p.add_argument("--kindelia", default=None, help="path of the kindelia "
                   "program")
    p.add_argument("--no-browser", action="store_true",
                   help="do not open the browser")
    ARGS = p.parse_args()
    DATA = os.path.expanduser(ARGS.data)
    os.makedirs(os.path.join(DATA, "chains"), mode=0o700, exist_ok=True)
    os.chmod(DATA, 0o700)
    load_words()
    load_settings()
    stale = key_path()
    if os.path.exists(stale):  # left by a crash mid-signature
        os.remove(stale)
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler)
    except OSError:
        sys.exit(f"Port {ARGS.port} is busy: is Ki Wallet already open? "
                 f"Try http://127.0.0.1:{ARGS.port}/ or --port.")
    node_ensure()
    threading.Thread(target=sync_loop, daemon=True).start()

    def quit_(*_):
        node_stop()
        for net in list(CACHE):
            try:
                save_cache(net)
            except Exception:
                pass
        os._exit(0)
    signal.signal(signal.SIGTERM, quit_)
    signal.signal(signal.SIGINT, quit_)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, quit_)
    url = f"http://127.0.0.1:{ARGS.port}/"
    print(f"Ki Wallet {VERSION} on {url}  (data in {DATA}; Ctrl+C to quit)",
          flush=True)
    if not ARGS.no_browser:
        open_browser(url)
    srv.serve_forever()


if __name__ == "__main__":
    main()
