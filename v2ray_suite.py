#!/usr/bin/env python3
"""
v2ray_suite.py - bulk-test v2ray/xray configs for ping, packet loss and speed,
with a local web GUI. Everything lives in this one file.

Start the GUI (opens http://127.0.0.1:8765 in your browser):
    python v2ray_suite.py            (options: --port N, --no-browser)

Command-line mode (all the options below work exactly as before, just add --cli):
    python v2ray_suite.py --cli configs.txt --blackout

Telegram channels: put @channel_name (or tg:name, https://t.me/name) in the sources. Channels are read
through their public web preview (t.me/s/name), newest posts first (--tg-posts N, default 100).

Extra files written to the output folder:
    sub_stats.json   per-subscription success history (feeds the GUI's Subscriptions tab)
    live.jsonl       every working config as it is found (feeds the GUI's live Working tab)

Supports vmess://, vless://, trojan:// and ss:// links (tcp, ws, grpc, httpupgrade,
xhttp, h2, kcp; tls and reality). Every config is tested through a real Xray core,
so the numbers reflect what you'd actually get when connected.

Setup (once):
    pip install "requests[socks]"
    (Xray is downloaded automatically from GitHub on first run, or pass --xray PATH)

Command-line usage:
    python v2ray_suite.py --cli configs.txt
    python v2ray_suite.py --cli https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt
    python v2ray_suite.py --cli subs.txt more.txt --sort speed,loss,ping --top 30
    python v2ray_suite.py --cli configs.txt --no-speed          # ping + loss only (fast)

Sources can be files, subscription URLs, single links, or '-' for stdin. Files may
contain plain links, a base64 subscription blob, or a list of subscription URLs
(one per line, '#' lines are ignored) - each listed URL is downloaded and counted
as its own subscription in the per-subscription summary:
    python v2ray_suite.py --cli sub_links.txt

Output (in ./results by default):
    results.html   sortable table, click any column header; copy selected links
    results.csv    all results
    working.txt    working links, best first, with stats added to their names

Two-step workflow (downloading often needs a VPN, testing must be done WITHOUT one):
    1) VPN on :  python v2ray_suite.py --cli sub_links.txt --fetch-only
                 downloads the subscriptions, saves every config to results/configs.txt
                 (grouped by subscription) and downloads Xray if it is missing
    2) VPN off:  python v2ray_suite.py --cli results/configs.txt --blackout
                 (or just  python v2ray_suite.py --cli --blackout  - it picks up results/configs.txt)
    A normal run also saves results/configs.txt as soon as the configs are downloaded.

Remembering results between runs (results/history.json, on unless --no-history):
    every config that ever worked is remembered with first/last success time and how many
    runs in a row it has failed since. --known-first (always on in blackout mode) tests the
    configs that worked before FIRST - the likeliest to work again. results.csv/html show
    each config's history, the previous working.txt is archived in results/history/ instead
    of being overwritten, and every fetch also keeps a dated copy in results/snapshots/.

Blackout / unstable-network mode (--blackout):
    python v2ray_suite.py --cli sub_links.txt --blackout
    Gentle on the connection (few parallel tests, long timeouts, retries), tests the
    configs in small rounds, prints and saves every working config THE MOMENT it is
    found (results/working.txt), keeps results.html/csv fresh while running, caches
    downloaded subscriptions for later, skips the speed test and retries failures at
    the end. Add --stop-after 10 to stop once 10 working configs were found.
    Every blackout setting can be changed with its own --bo-* option (--bo-timeout 20,
    --bo-probes 4, --bo-slice 60, --bo-no-retry, ... see --help). Precedence: --bo-X, then
    an explicitly passed normal option (e.g. --timeout 20), then the built-in blackout value.

Tip: disconnect any VPN/proxy while testing, otherwise you measure that instead.
"""
__version__ = "1.0.0"

import argparse
import atexit
import base64
import codecs
import copy
import csv
import errno
import hashlib
import html
import io
import http.server
import ipaddress
import itertools
import math
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse as up
import urllib.request as ur
import webbrowser
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

try:
    import requests
    import socks  # noqa: F401  (PySocks, needed for socks5h proxies)
except ImportError:
    sys.exit('Missing dependency. Run:  pip install "requests[socks]"')

CACHE = Path.home() / ".cache" / "v2ray-tester"
STOP = threading.Event()
NET = {"timeout": 30, "tries": 1, "cache": False}  # subscription download behaviour
STATE = {"live": None}
_write_lock = threading.Lock()
_plock = threading.Lock()
_procs = []
_procs_lock = threading.Lock()


# --------------------------------------------------------------------------- utils
def log(*a):
    with _plock:
        print(*a, file=sys.stderr, flush=True)


class Progress:
    def __init__(self, label, total):
        self.label, self.total, self.n = label, total, 0
        self.lock = threading.Lock()
        self.last = time.time()
        self.finished = threading.Event()
        threading.Thread(target=self._watch, daemon=True).start()

    def _write(self, extra=""):
        sys.stderr.write(f"\r  {self.label}: {self.n}/{self.total}{extra}".ljust(70))
        sys.stderr.flush()

    def tick(self):
        with self.lock:
            self.n += 1
            self.last = time.time()
            self._write()

    def _watch(self):
        """If nothing finishes for a while, say what we're waiting for instead of looking frozen."""
        while not self.finished.wait(5):
            with self.lock:
                idle = time.time() - self.last
                if idle >= 15 and self.n < self.total:
                    self._write(f"  - waiting on {self.total - self.n} slow ones ({idle:.0f}s), timeouts will release them")

    def done(self):
        self.finished.set()
        with self.lock:
            self._write()
            sys.stderr.write("\n")


CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean(v):
    """Strip control characters (NUL etc.): they break the csv module on older Pythons."""
    return CTRL_RE.sub("", v) if isinstance(v, str) else v


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")


@dataclass
class Node:
    link: str
    proto: str
    host: str
    port: int
    name: str
    outbound: dict
    udp: bool = False
    tcp_ms: Optional[float] = None
    ping: Optional[float] = None
    loss: Optional[float] = None
    speed: Optional[float] = None
    status: str = "pending"
    error: str = ""
    source: str = ""
    key: str = ""  # stable id used by the history file
    known: bool = False  # worked the last time it was tested
    first_ok: str = ""
    last_ok: str = ""
    fail_streak: int = 0
    seen_before: bool = False  # was in the history file when this run started

    def __post_init__(self):
        self.name = clean(self.name or "")


# ----------------------------------------------------------------------- parsing
def stream_settings(p, addr):
    net = p.get("type") or "tcp"
    net = {"h2": "http", "splithttp": "xhttp"}.get(net, net)
    sec = p.get("security") or "none"
    host_hdr = p.get("host", "")
    path = p.get("path") or "/"
    s = {"network": net, "security": sec}

    if sec == "tls":
        sni = p.get("sni") or p.get("peer") or host_hdr or addr
        t = {"serverName": sni}
        if p.get("fp"):
            t["fingerprint"] = p["fp"]
        if p.get("alpn"):
            t["alpn"] = [x for x in p["alpn"].split(",") if x]
        if str(p.get("allowInsecure", "")).lower() in ("1", "true") or str(
            p.get("insecure", "")
        ).lower() in ("1", "true"):
            t["allowInsecure"] = True
        s["tlsSettings"] = t
    elif sec == "reality":
        s["realitySettings"] = {
            "serverName": p.get("sni") or addr,
            "fingerprint": p.get("fp") or "chrome",
            "publicKey": p.get("pbk", ""),
            "shortId": p.get("sid", ""),
            "spiderX": p.get("spx", ""),
        }

    if net == "ws":
        w = {"path": path}
        if host_hdr:
            w["headers"] = {"Host": host_hdr}
        s["wsSettings"] = w
    elif net == "grpc":
        s["grpcSettings"] = {
            "serviceName": p.get("serviceName") or "",
            "multiMode": p.get("mode") == "multi",
        }
    elif net == "httpupgrade":
        h = {"path": path}
        if host_hdr:
            h["host"] = host_hdr
        s["httpupgradeSettings"] = h
    elif net == "xhttp":
        x = {"path": path, "mode": p.get("mode") or "auto"}
        if host_hdr:
            x["host"] = host_hdr
        if p.get("extra"):
            try:
                x["extra"] = json.loads(p["extra"])
            except ValueError:
                pass
        s["xhttpSettings"] = x
    elif net == "http":
        h = {"path": path}
        if host_hdr:
            h["host"] = host_hdr.split(",")
        s["httpSettings"] = h
    elif net == "kcp":
        k = {"header": {"type": p.get("headerType") or "none"}}
        if p.get("seed"):
            k["seed"] = p["seed"]
        s["kcpSettings"] = k
    elif net == "tcp" and p.get("headerType") == "http":
        s["tcpSettings"] = {
            "header": {
                "type": "http",
                "request": {
                    "path": [path],
                    "headers": {"Host": [host_hdr] if host_hdr else []},
                },
            }
        }
    return s


def parse_vmess(link):
    d = json.loads(b64d(link[8:].split("#")[0]))
    host, port = d["add"], int(d["port"])
    net = d.get("net") or "tcp"
    p = {
        "type": net,
        "security": "tls" if d.get("tls") == "tls" else "none",
        "sni": d.get("sni", ""),
        "host": d.get("host", ""),
        "path": d.get("path", ""),
        "fp": d.get("fp", ""),
        "alpn": d.get("alpn", ""),
        "allowInsecure": d.get("allowInsecure", d.get("insecure", "")),
    }
    if net == "grpc":
        p["serviceName"] = d.get("path", "")
        p["mode"] = d.get("type", "")
    else:
        p["headerType"] = d.get("type", "")
    out = {
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [
                        {
                            "id": d["id"],
                            "alterId": int(d.get("aid") or 0),
                            "security": d.get("scy") or "auto",
                        }
                    ],
                }
            ]
        },
        "streamSettings": stream_settings(p, host),
    }
    return Node(link, "vmess", host, port, d.get("ps", ""), out, net in ("kcp", "quic"))


def parse_uri(link, scheme):
    u = up.urlsplit(link)
    host, port = u.hostname, u.port
    if not host or not port:
        return None
    secret = up.unquote(u.username or "")
    p = {k: v[0] for k, v in up.parse_qs(u.query).items()}
    p.setdefault("type", "tcp")
    if scheme == "trojan":
        p.setdefault("security", "tls")
    if scheme == "vless":
        out = {
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": host,
                        "port": port,
                        "users": [
                            {
                                "id": secret,
                                "encryption": p.get("encryption", "none"),
                                "flow": p.get("flow", ""),
                            }
                        ],
                    }
                ]
            },
        }
    else:
        out = {
            "protocol": "trojan",
            "settings": {"servers": [{"address": host, "port": port, "password": secret}]},
        }
    out["streamSettings"] = stream_settings(p, host)
    return Node(
        link, scheme, host, port, up.unquote(u.fragment), out, p["type"] in ("kcp", "quic")
    )


def parse_ss(link):
    body, _, frag = link[5:].partition("#")
    body, _, query = body.partition("?")
    if "plugin=" in query:
        return None  # plugins (obfs etc.) aren't supported by xray
    body = body.rstrip("/")
    if "@" in body:
        userinfo, _, hostport = body.rpartition("@")
        cred = up.unquote(userinfo) if ":" in userinfo else b64d(userinfo)
    else:
        cred, _, hostport = b64d(body).rpartition("@")
    method, _, pw = cred.partition(":")
    host, _, port = hostport.rpartition(":")
    host, port = host.strip("[]"), int(port)
    out = {
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": host, "port": port, "method": method, "password": pw}]},
    }
    return Node(link, "ss", host, port, up.unquote(frag), out)


def parse_link(link):
    link = link.strip()
    try:
        scheme = link.split("://", 1)[0].lower()
        if scheme == "vmess":
            return parse_vmess(link)
        if scheme in ("vless", "trojan"):
            return parse_uri(link, scheme)
        if scheme == "ss":
            return parse_ss(link)
    except Exception:
        return None
    return None


LINK_RE = re.compile(r"(?<![A-Za-z0-9])(?:vmess|vless|trojan|ss)://[^\s\"'<>]+", re.I)


def extract_links(text):
    found = LINK_RE.findall(text)
    if found:
        return found
    try:
        return LINK_RE.findall(b64d("".join(text.split())))
    except Exception:
        return []


def fetch_url(src):
    """Download a subscription; in blackout mode retry, and fall back to / refresh a disk cache."""
    cache_f = CACHE / "subs" / (hashlib.sha1(src.encode()).hexdigest() + ".txt")
    last = None
    for i in range(NET["tries"]):
        if STOP.is_set():
            break
        try:
            req = ur.Request(src, headers={"User-Agent": "v2rayN/6.0"})
            with ur.urlopen(req, timeout=NET["timeout"]) as r:
                text = r.read().decode("utf-8", "replace")
            if NET["cache"]:
                try:
                    cache_f.parent.mkdir(parents=True, exist_ok=True)
                    cache_f.write_text(text, encoding="utf-8")
                except OSError:
                    pass
            return text
        except Exception as e:
            last = e
            if i + 1 < NET["tries"]:
                time.sleep(2 * (i + 1))
    if NET["cache"] and cache_f.is_file():
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(cache_f.stat().st_mtime))
        log(f"  ! {short(src)}: download failed ({last}); using the copy cached on {when}")
        return cache_f.read_text(encoding="utf-8", errors="replace")
    raise last or OSError("interrupted")


# ------------------------------------------------------------ telegram channels as sources
# A source like  @channel  /  tg:channel  /  https://t.me/channel  is read through the public
# web preview (https://t.me/s/<channel>), page by page back through older posts. No login or API key.
TG = {"posts": 100, "follow": True}
TG_BASE = "https://t.me/s/"
TG_RE = re.compile(r"^(?:tg:|@|(?:https?://)?(?:www\.)?t\.me/(?:s/)?)([A-Za-z][A-Za-z0-9_]{3,31})/?$", re.I)
TG_SKIP = ("t.me", "telegram.me", "telegram.org", "telegra.ph", "instagram.com", "twitter.com", "x.com",
           "youtube.com", "youtu.be", "wa.me", "whatsapp.com", "facebook.com", "play.google.com",
           "apps.apple.com", "tiktok.com", "linkedin.com", "google.com")
TG_SUBISH = re.compile(r"sub|config|vless|vmess|trojan|v2ray|xray|clash|proxy|\.txt|raw\.githubusercontent"
                       r"|token=|/api/v1/client", re.I)
TG_MSG_RE = re.compile(r'data-post="[^"/]+/(\d+)"')
TG_TEXT_RE = re.compile(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', re.S)
TG_POOL = None
TG_FUTS = {}
TG_LOCK = threading.Lock()


def tg_name(src):
    m = TG_RE.match(src.strip())
    return m.group(1) if m else None


def canon_src(src):
    """All spellings of a channel become 'tg:name' so the leaderboard has one row per channel."""
    n = tg_name(src)
    return "tg:" + n.lower() if n else src


def tg_get(url):
    last = None
    for i in range(NET["tries"]):
        if STOP.is_set():
            break
        try:
            req = ur.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                              "Chrome/124.0 Safari/537.36",
                "Accept-Language": "en"})
            with ur.urlopen(req, timeout=NET["timeout"]) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:
            last = e
            if i + 1 < NET["tries"]:
                time.sleep(2 * (i + 1))
    raise last or OSError("interrupted")


def parse_tg_page(page):
    """-> [(post_id, text, [hrefs])] for every post on one t.me/s/<channel> page."""
    out = []
    parts = TG_MSG_RE.split(page)  # [before, id1, post1, id2, post2, ...]
    for i in range(1, len(parts) - 1, 2):
        texts, hrefs = [], []
        for body in TG_TEXT_RE.findall(parts[i + 1]):
            hrefs += [html.unescape(h) for h in re.findall(r'href="([^"]+)"', body)]
            body = re.sub(r"<br\s*/?>|</?(?:code|pre|a|p|div|blockquote)\b[^>]*>", "\n", body, flags=re.I)
            texts.append(html.unescape(re.sub(r"<[^>]+>", "", body)))
        out.append((int(parts[i]), "\n".join(texts), hrefs))
    return out


def tg_sublike(url):
    host = (up.urlparse(url).hostname or "").lower()
    if any(host == s or host.endswith("." + s) for s in TG_SKIP):
        return False
    return bool(TG_SUBISH.search(url))


def fetch_telegram(name):
    cache_f = CACHE / "tg" / (name.lower() + ".txt")
    want = max(1, TG["posts"])
    ids, posts, err, before, pages = set(), [], None, None, 0
    while len(ids) < want and pages < 80 and not STOP.is_set():
        try:
            page = tg_get(TG_BASE + name + (f"?before={before}" if before else ""))
        except Exception as e:
            err = e
            break
        msgs = parse_tg_page(page)
        fresh = [m for m in msgs if m[0] not in ids]
        if not fresh:
            if pages == 0:
                err = OSError("no public posts (channel missing, private, or its web preview is turned off)")
            break
        for m in fresh:
            ids.add(m[0])
            posts.append(m)
        pages += 1
        before = min(m[0] for m in msgs)
        if before <= 1:
            break
        time.sleep(0.3)
    if not posts:
        if NET["cache"] and cache_f.is_file():
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(cache_f.stat().st_mtime))
            log(f"  ! tg:{name}: {err or 'no posts'}; using the copy cached on {when}")
            return cache_f.read_text(encoding="utf-8", errors="replace")
        raise err or OSError("no posts found")
    posts = sorted(posts, key=lambda m: -m[0])[:want]  # newest first
    links = extract_links("\n".join(m[1] + "\n" + "\n".join(h for h in m[2] if LINK_RE.match(h)) for m in posts))
    extra, nsubs = [], 0
    if TG["follow"]:
        cands = []
        for m in posts:
            for h in m[2]:
                if re.match(r"https?://", h, re.I) and h not in cands and tg_sublike(h):
                    cands.append(h)

        def one(u):
            try:
                return u, extract_links(fetch_url(u)), None
            except Exception as e:
                return u, [], e

        with ThreadPoolExecutor(4) as ex:
            for u, ls, e in ex.map(one, cands[:15]):
                if e is None and ls:
                    extra += ls
                    nsubs += 1
    text = "\n".join(dict.fromkeys(links + extra))
    log(f"  tg:{name}: {len(posts)} posts -> {len(links)} configs in posts"
        + (f", +{len(extra)} from {nsubs} linked subscriptions" if nsubs else ""))
    if NET["cache"] and text:
        try:
            cache_f.parent.mkdir(parents=True, exist_ok=True)
            cache_f.write_text(text, encoding="utf-8")
        except OSError:
            pass
    return text


def tg_future(name):
    """Channels are downloaded in parallel (6 at a time); asking twice for one channel reuses the first job."""
    global TG_POOL
    name = name.lower()
    with TG_LOCK:
        if TG_POOL is None:
            TG_POOL = ThreadPoolExecutor(6)
        if name not in TG_FUTS:
            TG_FUTS[name] = TG_POOL.submit(fetch_telegram, name)
        return TG_FUTS[name]


def read_source(src):
    if src == "-":
        return sys.stdin.read()
    n = tg_name(src)
    if n:
        return tg_future(n).result()
    if LINK_RE.match(src):
        return src
    if re.match(r"https?://", src, re.I):
        return fetch_url(src)
    return Path(src).read_text(encoding="utf-8", errors="replace")


URL_LINE_RE = re.compile(r"^\s*((?:https?://|tg:|@)\S+)\s*$", re.I)


SRC_MARK_RE = re.compile(r"^#\s*source:\s*(.+?)\s*$", re.I)


def split_marked(text):
    """Split a saved configs.txt into (preamble, [(source_label, body), ...]) at '# source: X' lines."""
    pre, sections, cur, label = [], [], [], None
    for line in text.splitlines():
        m = SRC_MARK_RE.match(line)
        if m:
            if label is not None:
                sections.append((label, "\n".join(cur)))
            label, cur = m.group(1), []
        elif label is None:
            pre.append(line)
        else:
            cur.append(line)
    if label is not None:
        sections.append((label, "\n".join(cur)))
    return "\n".join(pre), sections


def iter_sources(sources):
    """Yield (source, text, error) for every source to read.

    A file that has subscription URLs on their own lines is expanded: each URL is
    downloaded (in parallel) and yielded as its own source. Any plain configs in
    that same file are still yielded under the file itself.
    """
    done = set()
    for s in sources:  # start downloading all channels in parallel right away
        if tg_name(s):
            tg_future(tg_name(s))

    def fetch(u):
        try:
            return canon_src(u), read_source(u), None
        except Exception as e:
            return canon_src(u), None, e

    for src in map(canon_src, sources):
        if src in done:
            continue
        done.add(src)
        is_file = not LINK_RE.match(src) and not re.match(r"https?://", src, re.I) and not tg_name(src)
        try:
            text = read_source(src)
        except Exception as e:
            yield src, None, e
            continue
        if is_file and any(SRC_MARK_RE.match(l) for l in text.splitlines()):
            pre, sections = split_marked(text)  # a configs.txt saved by --fetch-only: keep per-subscription labels
            if LINK_RE.search(pre):
                yield src, pre, None
            for label, body in sections:
                yield label, body, None
            continue
        urls = []
        if is_file:
            urls = [m.group(1) for m in map(URL_LINE_RE.match, text.splitlines()) if m]
        if not urls:
            yield src, text, None
            continue
        rest = "\n".join(l for l in text.splitlines() if not URL_LINE_RE.match(l))
        if LINK_RE.search(rest):
            yield src, rest, None
        urls = [u for u in dict.fromkeys(urls) if u not in done]
        done.update(urls)
        log(f"  {short(src)}: {len(urls)} subscription links, downloading...")
        with ThreadPoolExecutor(min(8, len(urls)) or 1) as ex:
            yield from ex.map(fetch, urls)


def load_nodes(sources):
    """Returns (nodes, total_unsupported, per_source_stats).

    A config that appears in several subscriptions is attributed to the first one
    that contained it and counted as a duplicate for the others.
    """
    nodes, seen, bad = [], set(), 0
    stats = {}
    for src, text, err in iter_sources(sources):
        st = stats.setdefault(src, {"links": 0, "bad": 0, "dup": 0, "error": ""})
        if err is not None:
            st["error"] = str(err)[:100]
            log(f"  ! could not read {short(src)}: {err}")
            continue
        links = [clean(l) for l in extract_links(text)]
        st["links"] += len(links)
        log(f"  {short(src)}: {len(links)} links")
        for l in links:
            n = parse_link(l)
            if n is None:
                bad += 1
                st["bad"] += 1
                continue
            key = (n.proto, n.host, n.port, json.dumps(n.outbound, sort_keys=True))
            if key in seen:
                st["dup"] += 1
                continue
            seen.add(key)
            n.key = hashlib.sha1(repr(key).encode()).hexdigest()[:16]
            n.source = src
            nodes.append(n)
    return nodes, bad, stats


def write_fetched(nodes, stats, a):
    """Save every downloaded config (grouped by subscription) so testing can happen later, offline."""
    if not nodes:
        return None
    path = Path(a.out) / "configs.txt"
    if len(a.sources) == 1 and Path(a.sources[0]).is_file() and Path(a.sources[0]).resolve() == path.resolve():
        return path  # we are testing that very file: nothing new to save
    path.parent.mkdir(parents=True, exist_ok=True)
    by = {}
    for n in nodes:
        by.setdefault(n.source, []).append(n)
    lines = [
        f"# v2ray_tester fetched configs - {time.strftime('%Y-%m-%d %H:%M')}",
        f"# {len(nodes)} configs from {len(by)} sources. Test them later (no VPN needed) with:",
        f'#   python v2ray_suite.py --cli "{path}" --blackout',
        "",
    ]
    for src, ns in by.items():
        lines.append(f"# source: {clean(src).replace(chr(10), ' ')}")
        lines += [n.link for n in ns]
        lines.append("")
    atomic_write(path, "\n".join(lines))
    try:  # keep dated copies (last 10) so a bad fetch can never destroy the only good list
        snap_dir = path.parent / "snapshots"
        snap_dir.mkdir(parents=True, exist_ok=True)
        def body_of(text):  # everything after the 4 header lines
            return "\n".join(text.splitlines()[4:]).rstrip()

        newest = sorted(snap_dir.glob("configs_*.txt"))[-1:]
        if not newest or body_of(newest[0].read_text(encoding="utf-8")) != body_of("\n".join(lines)):
            atomic_write(snap_dir / f"configs_{time.strftime('%Y%m%d_%H%M%S')}.txt", "\n".join(lines))
            prune(snap_dir, "configs_*.txt", 10)
    except OSError:
        pass
    try:
        with open(path.with_name("fetch_report.csv"), "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["source", "links_found", "unsupported", "duplicates", "unique", "read_error"])
            for src, st in stats.items():
                w.writerow([clean(x) for x in (src, st["links"], st["bad"], st["dup"], len(by.get(src, [])), st["error"])])
    except OSError:
        pass
    return path


def print_fetch_report(nodes, stats):
    uniq = {}
    for n in nodes:
        uniq[n.source] = uniq.get(n.source, 0) + 1
    print("\nFetched per subscription:")
    print(f"{'found':>6} {'unsupp':>6} {'dup':>6} {'unique':>6}  source")
    for src, st in stats.items():
        note = f"  [read error: {st['error']}]" if st["error"] else ""
        print(f"{st['links']:>6} {st['bad']:>6} {st['dup']:>6} {uniq.get(src, 0):>6}  {short(src, 60)}{note}")
    print("  (a config listed in several subs is counted for the first one only)")


def atomic_write(path, text, encoding="utf-8"):
    """Write via a temp file so an interruption never leaves a half-written (or empty) file."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding=encoding)
    os.replace(tmp, path)


def prune(folder, pattern, keep):
    for old in sorted(folder.glob(pattern))[:-keep]:
        try:
            old.unlink()
        except OSError:
            pass


def archive_working(out):
    """Keep the previous working.txt (last 10) before a new run replaces it."""
    src = Path(out) / "working.txt"
    try:
        if not src.is_file() or not src.read_text(encoding="utf-8").strip():
            return
        d = Path(out) / "history"
        d.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime(src.stat().st_mtime))
        dest = d / f"working_{stamp}.txt"
        if not dest.exists():
            shutil.copy2(src, dest)
        prune(d, "working_*.txt", 10)
    except OSError:
        pass


class History:
    """Remembers every config that ever worked: first/last success and the failure streak since."""

    DROP_AFTER = 20  # forget a config after this many failed runs in a row

    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()
        self.run = time.strftime("%Y%m%d%H%M%S")
        self.data = {}
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8")).get("configs", {})
        except Exception:
            pass

    def annotate(self, nodes):
        """Copy remembered info onto the nodes (before this run changes anything). Returns #known."""
        known = 0
        for n in nodes:
            e = self.data.get(n.key)
            if e and e.get("last_ok"):
                n.first_ok, n.last_ok = e.get("first_ok", ""), e["last_ok"]
                n.fail_streak = int(e.get("fail_streak", 0))
                n.seen_before = True
                n.known = n.fail_streak == 0
                known += n.known
        return known

    def update(self, nodes, a):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with self.lock:
            for n in nodes:
                if not n.key or n.status in ("pending", "error"):
                    continue
                e = self.data.get(n.key)
                if passes(n, a):
                    if e is None:
                        e = self.data[n.key] = {"first_ok": now, "ok_runs": 0, "fail_streak": 0}
                    e.update(last_ok=now, host=n.host, name=n.name[:60], source=n.source[:120], fail_streak=0)
                    if e.get("ok_run") != self.run:
                        e["ok_runs"] = e.get("ok_runs", 0) + 1
                        e["ok_run"] = self.run
                    n.first_ok, n.last_ok, n.fail_streak = e["first_ok"], now, 0
                elif e is not None and e.get("fail_run") != self.run and e.get("ok_run") != self.run:
                    e["fail_streak"] = e.get("fail_streak", 0) + 1
                    e["fail_run"] = self.run
                    e["last_error"] = (n.error or n.status)[:40]
                    n.fail_streak = e["fail_streak"]
                elif e is not None:
                    n.fail_streak = e.get("fail_streak", 0)
            for k in [k for k, e in self.data.items() if e.get("fail_streak", 0) >= self.DROP_AFTER]:
                del self.data[k]
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write(self.path, json.dumps({"version": 1, "configs": self.data}, indent=0))
            except OSError:
                pass


def split_known(nodes):
    """(configs that worked before - most recent / least failing first, everything else)."""
    def had(n):
        return bool(n.last_ok) and n.fail_streak < 5
    head = sorted((n for n in nodes if had(n)), key=lambda n: n.last_ok, reverse=True)
    head.sort(key=lambda n: n.fail_streak)
    return head, [n for n in nodes if not had(n)]


def short(src, width=70):
    return src if len(src) <= width else src[: width - 3] + "..."


# -------------------------------------------------------------------------- xray
def asset_name():
    s, m = platform.system(), platform.machine().lower()
    arm = m in ("arm64", "aarch64")
    if s == "Windows":
        return "Xray-windows-arm64-v8a.zip" if arm else "Xray-windows-64.zip"
    if s == "Darwin":
        return "Xray-macos-arm64-v8a.zip" if arm else "Xray-macos-64.zip"
    if s == "Linux":
        return "Xray-linux-arm64-v8a.zip" if arm else "Xray-linux-64.zip"
    sys.exit(f"Unsupported platform {s}/{m}; install xray and pass --xray PATH")


def ensure_xray(user_path):
    exe = "xray.exe" if os.name == "nt" else "xray"
    if user_path:
        if not Path(user_path).is_file():
            sys.exit(f"--xray path not found: {user_path}")
        return user_path
    for c in (shutil.which("xray"), str(Path(__file__).resolve().with_name(exe)), str(CACHE / exe)):
        if c and Path(c).is_file():
            return c
    url = f"https://github.com/XTLS/Xray-core/releases/latest/download/{asset_name()}"
    log(f"  Xray not found, downloading {url}")
    try:
        with ur.urlopen(url, timeout=120) as r:
            data = r.read()
    except Exception as e:
        sys.exit(
            f"Download failed ({e}).\nDownload Xray-core manually from "
            "https://github.com/XTLS/Xray-core/releases and pass --xray PATH"
        )
    CACHE.mkdir(parents=True, exist_ok=True)
    import io

    with zipfile.ZipFile(io.BytesIO(data)) as z:
        z.extractall(CACHE)
    p = CACHE / exe
    p.chmod(0o755)
    return str(p)


class XrayError(Exception):
    pass


def free_ports(n):
    held, ports = [], []
    for _ in range(n):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        held.append(s)
    for s in held:
        s.close()
    return ports


def stop_xray(h):
    proc, _, cfg, logp = h
    try:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    except Exception:
        pass
    with _procs_lock:
        if proc in _procs:
            _procs.remove(proc)
    for f in (cfg, logp):
        try:
            os.remove(f)
        except OSError:
            pass


@atexit.register
def _kill_all():
    for p in list(_procs):
        try:
            p.kill()
        except Exception:
            pass


def start_xray(xray, nodes):
    """Start one Xray process exposing a local SOCKS port per node."""
    ports = free_ports(len(nodes))
    cfg = {
        "log": {"loglevel": "error"},
        "inbounds": [],
        "outbounds": [],
        "routing": {"domainStrategy": "AsIs", "rules": []},
    }
    for i, (n, port) in enumerate(zip(nodes, ports)):
        cfg["inbounds"].append(
            {
                "tag": f"in{i}",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        )
        ob = dict(n.outbound)
        ob["tag"] = f"out{i}"
        cfg["outbounds"].append(ob)
        cfg["routing"]["rules"].append(
            {"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"}
        )
    fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="v2t_")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    lfd, log_path = tempfile.mkstemp(suffix=".log", prefix="v2t_")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    proc = subprocess.Popen(
        [xray, "run", "-c", cfg_path],
        stdout=lfd,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        creationflags=flags,
    )
    os.close(lfd)
    handle = (proc, ports, cfg_path, log_path)
    with _procs_lock:
        _procs.append(proc)

    def tail():
        try:
            return Path(log_path).read_text(errors="replace").strip()[-300:]
        except OSError:
            return ""

    pending, deadline = set(ports), time.time() + 20
    while pending and time.time() < deadline:
        if proc.poll() is not None:
            msg = tail()
            stop_xray(handle)
            raise XrayError(msg or "xray exited")
        for p in list(pending):
            with socket.socket() as s:
                s.settimeout(0.2)
                if s.connect_ex(("127.0.0.1", p)) == 0:
                    pending.discard(p)
        if pending:
            time.sleep(0.1)
    if pending:
        stop_xray(handle)
        raise XrayError("xray did not open its ports in time")
    return handle


def run_chunk(xray, nodes, work, workers, progress):
    if STOP.is_set():
        return
    try:
        handle = start_xray(xray, nodes)
    except XrayError as e:
        if len(nodes) == 1:
            nodes[0].status = "invalid"
            nodes[0].error = str(e).splitlines()[-1][:160] if str(e) else "invalid config"
            progress.tick()
            return
        mid = len(nodes) // 2  # bisect to isolate the config(s) Xray rejects
        run_chunk(xray, nodes[:mid], work, workers, progress)
        run_chunk(xray, nodes[mid:], work, workers, progress)
        return
    except Exception as e:  # e.g. xray could not be launched at all
        for n in nodes:
            n.status, n.error = "error", str(e)[:160]
            progress.tick()
        return
    try:

        def one(pair):
            n, port = pair
            if not STOP.is_set():
                try:
                    work(n, port)
                except Exception as e:  # never let one node kill the batch
                    n.status, n.error = "error", str(e)[:160]
            progress.tick()

        with ThreadPoolExecutor(workers) as ex:
            list(ex.map(one, zip(nodes, handle[1])))
    finally:
        stop_xray(handle)


def run_phase(xray, nodes, work, chunk, parallel, workers, label):
    prog = Progress(label, len(nodes))
    chunks = [nodes[i : i + chunk] for i in range(0, len(nodes), chunk)]
    ex = ThreadPoolExecutor(parallel)
    try:
        list(ex.map(lambda c: run_chunk(xray, c, work, workers, prog), chunks))
    except KeyboardInterrupt:
        STOP.set()
        raise
    finally:
        # on Ctrl+C drop queued chunks; running ones see STOP and finish quickly
        ex.shutdown(wait=True, cancel_futures=STOP.is_set())
        prog.done()


# ------------------------------------------------------------------------ probes
def _session(port):
    s = requests.Session()
    s.trust_env = False
    s.proxies = {
        "http": f"socks5h://127.0.0.1:{port}",
        "https": f"socks5h://127.0.0.1:{port}",
    }
    return s


def classify_exc(e):
    """Short failure category for a failed probe."""
    name = type(e).__name__
    msg = str(e).lower()
    if isinstance(e, requests.exceptions.Timeout) or "timed out" in msg:
        return "timeout"
    if "proxy" in msg or "socks" in msg:
        return "proxy"  # the tunnel through the config could not be established
    if isinstance(e, requests.exceptions.SSLError):
        return "tls"
    return name[:20]


def probe_once(port, url, timeout):
    """One request through the proxy, hard-limited in wall-clock time. Returns (ms, error).

    requests' timeout only limits each socket operation, so a stalling connection through
    a dead proxy hop could otherwise hold a worker (and the whole round) for minutes.
    error is None on success, else a category: timeout / proxy / http NNN / tls / ...
    """
    box = {}

    def go():
        s = _session(port)
        t0 = time.perf_counter()
        try:
            r = s.get(url, timeout=timeout, headers={"Connection": "close"}, allow_redirects=False)
            r.close()
            if 200 <= r.status_code < 300:
                box["ms"] = (time.perf_counter() - t0) * 1000
            else:
                box["err"] = f"http {r.status_code}"
        except Exception as e:
            box["err"] = classify_exc(e)
        finally:
            s.close()

    th = threading.Thread(target=go, daemon=True)
    th.start()
    th.join(timeout * 1.5 + 2)
    if "ms" in box:
        return box["ms"], None
    return None, box.get("err") or "timeout"  # still hanging = timeout (stray thread dies when xray stops)


class Live:
    """Prints and saves every working config the moment it is found."""

    def __init__(self, a):
        self.a, self.count, self.lock = a, 0, threading.Lock()
        self.path = Path(a.out) / "working.txt"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        archive_working(a.out)  # never lose the previous run's list
        self.path.write_text("", encoding="utf-8")  # fresh file for this run
        self.jpath = Path(a.out) / "live.jsonl"  # same results as json lines, for the web GUI
        self.jpath.write_text("", encoding="utf-8")

    def report(self, n):
        a = self.a
        if not passes(n, a):
            return
        link = safe_link(n, a)
        with self.lock:
            self.count += 1
            k = self.count
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(link + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            except OSError as e:
                log(f"  ! could not save to {self.path}: {e}")
            try:
                with open(self.jpath, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"n": k, "t": time.strftime("%H:%M:%S"), "name": n.name, "proto": n.proto,
                                        "host": n.host, "port": n.port, "ping": n.ping, "loss": n.loss,
                                        "speed": n.speed, "known": n.known, "source": n.source, "link": link},
                                       ensure_ascii=False) + "\n")
            except OSError:
                pass
            again = "  (worked last time)" if n.known else ""
            log(f"\r  + FOUND #{k}: {stat_label(n)}  {short(n.name or n.host, 40)}{again}".ljust(72))
            log(f"    {link}")
            if a.stop_after and k == a.stop_after:
                log(f"  Reached {a.stop_after} working configs - stopping.")
                STOP.set()


def interleave(nodes):
    """Round-robin across sources so every subscription gets tested early."""
    groups = {}
    for n in nodes:
        groups.setdefault(n.source, []).append(n)
    out = []
    for tup in itertools.zip_longest(*groups.values()):
        out.extend(x for x in tup if x is not None)
    return out


def make_latency_work(a):
    patient = a.patient
    urls = a.urls

    def work(n, port):
        times, fails, last_err = [], 0, ""
        cur, spare = 0, len(urls) - 1
        for i in range(a.probes):
            if STOP.is_set():
                return  # interrupted: leave the node untested instead of marking it dead
            t, err = probe_once(port, urls[cur], a.timeout)
            if t is None and spare > 0 and not times:
                # the test endpoint, not the config, might be the problem: try the next one (limited)
                spare -= 1
                cur = (cur + 1) % len(urls)
                t, err = probe_once(port, urls[cur], a.timeout)
            if t is None:
                fails += 1
                last_err = err or "failed"
            else:
                times.append(t)
            if i == 1 and not times and not patient:  # two misses in a row and nothing else: dead
                break
            time.sleep(a.probe_gap)
        if times:
            n.ping = round(statistics.median(times), 1)
            n.loss = round(100 * fails / a.probes, 1)
            n.status, n.error = "ok", ""
            if STATE["live"]:
                STATE["live"].report(n)
        else:
            n.loss, n.status, n.error = 100.0, "dead", last_err

    return work


def make_speed_work(a):
    def work(n, port):
        s = _session(port)
        t_first, first_len, got, now = None, 0, 0, 0
        try:
            with s.get(a.speed_url, stream=True, timeout=(a.timeout + 3, 6)) as r:
                for chunk in r.iter_content(65536):
                    if STOP.is_set():
                        break
                    now = time.perf_counter()
                    if t_first is None:  # ignore connection setup / first chunk
                        t_first, first_len = now, len(chunk)
                        continue
                    got += len(chunk)
                    if now - t_first >= a.speed_time:
                        break
        except Exception:
            pass
        finally:
            s.close()
        n.speed = round(got * 8 / (now - t_first) / 1e6, 2) if t_first and got and now > t_first else 0.0

    return work


# ----------------------------------------------------------------------- results
BEST = {"loss": 1, "ping": 1, "speed": -1}


def sort_nodes(nodes, spec):
    keys = [k.strip() for k in spec.split(",") if k.strip()]
    for k in keys:
        if k.lstrip("-") not in BEST:
            sys.exit(f"--sort: unknown key '{k}' (use loss, ping, speed; prefix - to reverse)")

    def key(n):
        out = [0 if n.status == "ok" else 1]
        for k in keys:
            flip = -1 if k.startswith("-") else 1
            base = k.lstrip("-")
            v = getattr(n, base)
            out += [1, 0] if v is None else [0, v * BEST[base] * flip]
        return out

    return sorted(nodes, key=key)


def stat_label(n):
    parts = []
    if n.ping is not None:
        parts.append(f"{n.ping:.0f}ms")
    if n.loss is not None:
        parts.append(f"{n.loss:.0f}% loss")
    if n.speed is not None:
        parts.append(f"{n.speed:.1f}Mbps")
    return " | ".join(parts)


def safe_link(n, a):
    """Link to export: relabeled with stats when possible, original otherwise."""
    if a.no_label or n.status != "ok":
        return n.link
    try:
        return relabeled(n)
    except Exception:
        return n.link


def relabeled(n):
    tag = f"{n.name or n.host} [{stat_label(n)}]"
    base = n.link.split("#", 1)[0]
    if n.proto == "vmess":
        d = json.loads(b64d(base[8:]))
        d["ps"] = tag
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    return base + "#" + up.quote(tag)


HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>v2ray test results</title>
<style>
:root{color-scheme:light dark;--bg:#fff;--fg:#1a1a1a;--mut:#6b6b6b;--line:#e3e3e3;--acc:#2563eb;--good:#15803d;--bad:#b91c1c;--warn:#b45309;--row:#f6f6f7}
@media (prefers-color-scheme:dark){:root{--bg:#151515;--fg:#ececec;--mut:#9a9a9a;--line:#2d2d2d;--acc:#6ea0ff;--good:#4ade80;--bad:#f87171;--warn:#fbbf24;--row:#1d1d1d}}
*{box-sizing:border-box}body{margin:0;padding:20px;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
h1{font-size:18px;margin:0 0 4px}.sub{color:var(--mut);margin-bottom:14px}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
input[type=search],input[type=number]{padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit}
input[type=number]{width:70px}
button{padding:7px 12px;border:1px solid var(--line);border-radius:8px;background:var(--row);color:var(--fg);font:inherit;cursor:pointer}
button:hover{border-color:var(--acc)}label{color:var(--mut)}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;min-width:760px}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
th{position:sticky;top:0;background:var(--row);cursor:pointer;user-select:none}
th[data-arrow]::after{content:" " attr(data-arrow);color:var(--acc)}
tbody tr:hover{background:var(--row)}td.n{font-variant-numeric:tabular-nums}
.name{max-width:280px;overflow:hidden;text-overflow:ellipsis}
.good{color:var(--good)}.warn{color:var(--warn)}.bad{color:var(--bad)}.mut{color:var(--mut)}
#msg{color:var(--good);margin-left:6px}
.srcs{margin-bottom:14px;border:1px solid var(--line);border-radius:10px;overflow:hidden}
.srcs div{display:flex;gap:14px;padding:6px 10px;border-bottom:1px solid var(--line);white-space:nowrap;overflow-x:auto}
.srcs div:last-child{border-bottom:0}.srcs .u{flex:1;min-width:200px;overflow:hidden;text-overflow:ellipsis}
.srcs .h{background:var(--row);color:var(--mut)}.srcs b{font-variant-numeric:tabular-nums;min-width:90px;display:inline-block}
</style></head><body>
<h1>v2ray test results</h1><div class="sub">__SUMMARY__</div>
__SOURCES__
<div class="bar">
<input type="search" id="q" placeholder="Filter by name, host, protocol...">
<label><input type="checkbox" id="hf" checked> hide failed</label>
<button id="cs">Copy selected</button>
<button id="ct">Copy top</button><input type="number" id="tn" value="20" min="1">
<span id="msg"></span></div>
<div class="wrap"><table><thead><tr>
<th data-col="0" data-type="num" data-best="low">#</th>
<th data-col="1" data-type="str" data-best="low">Name</th>
<th data-col="2" data-type="str" data-best="low">Proto</th>
<th data-col="3" data-type="str" data-best="low">Server</th>
<th data-col="4" data-type="num" data-best="low">Ping (ms)</th>
<th data-col="5" data-type="num" data-best="low">Loss (%)</th>
<th data-col="6" data-type="num" data-best="high">Speed (Mbps)</th>
<th data-col="7" data-type="str" data-best="low">Status</th>
<th data-col="8" data-type="str" data-best="low">Source</th>
<th data-col="9" data-type="str" data-best="low">History</th>
</tr></thead><tbody>
__ROWS__
</tbody></table></div>
<script>
const tb=document.querySelector('tbody');let sc=-1,dir=1;
function sortBy(th){const c=+th.dataset.col,num=th.dataset.type==='num';
 if(sc===c)dir=-dir;else{sc=c;dir=th.dataset.best==='high'?-1:1;}
 const rows=[...tb.rows];
 rows.sort((a,b)=>{const x=a.cells[c].dataset.v,y=b.cells[c].dataset.v;
  const ex=x===undefined||x==='',ey=y===undefined||y==='';
  if(ex&&ey)return 0;if(ex)return 1;if(ey)return -1;
  return (num?parseFloat(x)-parseFloat(y):x.localeCompare(y))*dir;});
 rows.forEach(r=>tb.appendChild(r));
 document.querySelectorAll('th').forEach(t=>t.removeAttribute('data-arrow'));
 th.dataset.arrow=dir===1?'\u25B2':'\u25BC';}
document.querySelectorAll('th').forEach(th=>th.addEventListener('click',()=>sortBy(th)));
function filt(){const q=document.getElementById('q').value.toLowerCase(),hf=document.getElementById('hf').checked;
 for(const r of tb.rows){r.hidden=(hf&&r.dataset.ok==='0')||(q&&!r.dataset.t.includes(q));}}
document.getElementById('q').addEventListener('input',filt);
document.getElementById('hf').addEventListener('change',filt);
function copy(t){const m=document.getElementById('msg');
 const done=()=>{m.textContent='Copied '+t.split('\n').filter(Boolean).length+' links';setTimeout(()=>m.textContent='',2500);};
 if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(done);return;}
 const a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();document.execCommand('copy');a.remove();done();}
document.getElementById('cs').onclick=()=>copy([...tb.rows].filter(r=>r.querySelector('input').checked).map(r=>r.dataset.link).join('\n'));
document.getElementById('ct').onclick=()=>{const n=+document.getElementById('tn').value||20;
 copy([...tb.rows].filter(r=>!r.hidden&&r.dataset.ok==='1').slice(0,n).map(r=>r.dataset.link).join('\n'));};
filt();
</script></body></html>
"""


def history_cell(n, a):
    if a.no_history:
        return '<td class="mut" data-v="9">-</td>'
    if passes(n, a):
        if n.seen_before:
            rank, txt = 0, f"still works (first ok {n.first_ok[:10]})"
        else:
            rank, txt = 2, "new"
    elif n.seen_before:
        rank, txt = 1, f"worked before (last ok {n.last_ok[:16]}), {n.fail_streak} failed run(s) since"
    else:
        rank, txt = 3, ""
    return f'<td class="{"good" if rank == 0 else "mut"}" data-v="{rank}">{html.escape(txt)}</td>'


def render_html(nodes, a, total, src_rows=()):
    rows = []
    for i, n in enumerate(nodes, 1):
        ok = n.status == "ok"
        link = safe_link(n, a)
        ping_c = "" if n.ping is None else ("good" if n.ping < 300 else "warn" if n.ping < 800 else "bad")
        loss_c = "" if n.loss is None else ("good" if n.loss == 0 else "warn" if n.loss < 40 else "bad")
        spd_c = "" if n.speed is None else ("good" if n.speed >= 5 else "warn" if n.speed >= 1 else "bad")

        def num(v, c, fmt):
            return f'<td class="n {c}" data-v="{"" if v is None else v}">{"-" if v is None else fmt.format(v)}</td>'

        status = n.status if not n.error else f"{n.status}: {n.error}"
        text = f"{n.name} {n.host} {n.proto} {n.status} {n.source}".lower()
        rows.append(
            f'<tr data-link="{html.escape(link, quote=True)}" data-ok="{int(ok)}" data-t="{html.escape(text, quote=True)}">'
            f'<td class="n mut" data-v="{i}"><input type="checkbox"> {i}</td>'
            f'<td class="name" data-v="{html.escape((n.name or n.host).lower(), quote=True)}" title="{html.escape(n.name)}">{html.escape(n.name or n.host)}</td>'
            f'<td data-v="{n.proto}">{n.proto}</td>'
            f'<td data-v="{html.escape(n.host)}">{html.escape(n.host)}:{n.port}</td>'
            + num(n.ping, ping_c, "{:.0f}")
            + num(n.loss, loss_c, "{:.0f}")
            + num(n.speed, spd_c, "{:.1f}")
            + f'<td data-v="{n.status}" class="{"good" if ok else "mut"}">{html.escape(status)}</td>'
            + f'<td class="mut" data-v="{html.escape(n.source, quote=True)}" title="{html.escape(n.source, quote=True)}">{html.escape(short(n.source, 40))}</td>'
            + history_cell(n, a) + '</tr>'
        )
    okc = sum(1 for n in nodes if n.status == "ok")
    summary = f"{okc} working out of {total} configs tested &middot; sorted by {html.escape(a.sort)} &middot; click a header to re-sort"
    srcs = ""
    if len(src_rows) > 0:
        parts = ['<div class="srcs"><div class="h"><span class="u">Subscription</span>'
                 '<b>Configs</b><b>Reachable</b><b>Responded</b><b>Passed</b></div>']
        for r in src_rows:
            parts.append(
                f'<div><span class="u" title="{html.escape(r["source"], quote=True)}">{html.escape(r["source"])}</span>'
                f'<b>{r["unique"]}</b><b>{r["reachable"]}</b><b>{r["responded"]}</b><b class="good">{r["passed"]}</b></div>'
            )
        parts.append("</div>")
        srcs = "".join(parts)
    return (HTML.replace("__ROWS__", "\n".join(rows)).replace("__SUMMARY__", summary)
            .replace("__SOURCES__", srcs))


def passes(n, a):
    return n.status == "ok" and (n.loss or 0) <= a.max_loss


def source_summary(nodes, stats, a):
    """Per-subscription counts: how many configs each source contributed at every stage."""
    rows = []
    for src, st in stats.items():
        mine = [n for n in nodes if n.source == src]
        rows.append(
            {
                "source": src,
                "links": st["links"],
                "unsupported": st["bad"],
                "duplicate": st["dup"],
                "error": st["error"],
                "unique": len(mine),
                "tested": sum(1 for n in mine if n.status != "pending"),
                "reachable": sum(1 for n in mine if n.status not in ("unreachable", "pending")),
                "responded": sum(1 for n in mine if n.status == "ok"),
                "passed": sum(1 for n in mine if passes(n, a)),
            }
        )
    return rows


def write_outputs(nodes, tested_total, a, stats, snapshot=False, summary_nodes=None):
    """snapshot=True: mid-run refresh of html/csv only (working.txt is written live)."""
    with _write_lock:
        return _write_outputs(nodes, tested_total, a, stats, snapshot, summary_nodes)


def _write_outputs(nodes, tested_total, a, stats, snapshot, summary_nodes):
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    ordered = sort_nodes(nodes, a.sort)
    src_rows = source_summary(summary_nodes or nodes, stats, a)
    good = [n for n in ordered if passes(n, a)]
    if a.top:
        good = good[: a.top]

    def write_working():
        if not STATE["live"]:
            archive_working(out)  # (live mode archived the old list when the run started)
        atomic_write(out / "working.txt", "\n".join(safe_link(n, a) for n in good) + ("\n" if good else ""))

    def write_html():
        atomic_write(out / "results.html", render_html(ordered, a, tested_total, src_rows))

    def write_results_csv():
        buf = io.StringIO(newline="")
        w = csv.writer(buf)
        w.writerow(["name", "protocol", "host", "port", "ping_ms", "loss_pct", "speed_mbps", "status", "error",
                    "source", "worked_last_time", "first_ok", "last_ok", "fails_since", "link"])
        for n in ordered:
            w.writerow([clean(x) for x in (n.name, n.proto, n.host, n.port, n.ping, n.loss, n.speed, n.status, n.error,
                                           n.source, "yes" if n.known else "", n.first_ok, n.last_ok, n.fail_streak or "", n.link)])
        atomic_write(out / "results.csv", buf.getvalue(), "utf-8-sig")

    def write_sources_csv():
        buf = io.StringIO(newline="")
        w = csv.writer(buf)
        w.writerow(["source", "links_found", "unsupported", "duplicates", "unique_tested", "reachable", "responded", "passed", "read_error"])
        for r in src_rows:
            w.writerow([clean(x) for x in (r["source"], r["links"], r["unsupported"], r["duplicate"], r["unique"],
                                           r["reachable"], r["responded"], r["passed"], r["error"])])
        atomic_write(out / "sources.csv", buf.getvalue(), "utf-8-sig")

    # most useful files first; one failing file must never stop the others
    steps = [("results.html", write_html), ("results.csv", write_results_csv), ("sources.csv", write_sources_csv)]
    if not snapshot:
        steps.insert(0, ("working.txt", write_working))
    for name, fn in steps:
        try:
            fn()
        except Exception as e:
            if not snapshot:
                log(f"  ! could not write {name}: {type(e).__name__}: {e}")
    return ordered, good, out, src_rows


class TcpFail(OSError):
    def __init__(self, kind, msg=""):
        super().__init__(msg or kind)
        self.kind = kind


def _tcp_kind(e):
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, socket.gaierror):
        return "dns"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "timeout"
    if getattr(e, "errno", None) in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
        return "no route"
    return "other"


def tcp_connect(host, port, timeout):
    """TCP connect with a hard wall-clock limit that also covers the DNS lookup.

    socket.create_connection's timeout does not apply to getaddrinfo, which can hang for
    a minute or more on a broken network - that is what froze rounds at e.g. 116/120.
    Raises TcpFail with kind = dns / timeout / refused / no route / other.
    """
    t0 = time.perf_counter()
    try:
        ipaddress.ip_address(host)
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except ValueError:
        box = {}

        def dns():
            try:
                box["ai"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as e:
                box["err"] = e

        th = threading.Thread(target=dns, daemon=True)
        th.start()
        th.join(timeout)
        if "ai" not in box:
            raise TcpFail("dns", str(box.get("err") or "DNS lookup timed out"))
        infos = box["ai"]
    except OSError as e:
        raise TcpFail(_tcp_kind(e), str(e))
    last = None
    for fam, typ, proto, _, addr in infos[:3]:
        left = timeout - (time.perf_counter() - t0)
        if left <= 0.2:
            break
        try:
            with socket.socket(fam, typ, proto) as sk:
                sk.settimeout(left)
                sk.connect(addr)
            return
        except OSError as e:
            last = e
    raise TcpFail(_tcp_kind(last) if last else "timeout", str(last or "connect timed out"))


def tcp_phase(nodes, a):
    prog = Progress("checked", len(nodes))

    def tcp(n):
        if n.udp:
            prog.tick()
            return
        ok, kind = False, "timeout"
        for attempt in range(a.tcp_tries):
            if STOP.is_set():  # interrupted: leave untested instead of marking unreachable
                prog.tick()
                return
            t = time.perf_counter()
            try:
                tcp_connect(n.host, n.port, a.tcp_timeout)
                n.tcp_ms = (time.perf_counter() - t) * 1000
                ok = True
                break
            except TcpFail as e:
                kind = e.kind
            except OSError:
                kind = "other"
            if attempt + 1 < a.tcp_tries:
                time.sleep(1)
        if not ok:
            n.status, n.error = "unreachable", f"tcp {kind}"
        prog.tick()

    try:
        with ThreadPoolExecutor(max(1, a.tcp_workers)) as ex:
            list(ex.map(tcp, nodes))
    except KeyboardInterrupt:
        STOP.set()
        raise
    finally:
        prog.done()


def start_snapshots(nodes, a, stats, interval=45, hist=None):
    """Background refresh of results.html / results.csv so a sudden shutdown loses nothing."""
    stop = threading.Event()

    def loop():
        while not stop.wait(interval):
            try:
                done = [n for n in nodes if n.status != "pending"]
                if done:
                    write_outputs(done, len(nodes), a, stats, snapshot=True, summary_nodes=nodes)
                    if hist:
                        hist.update(done, a)
            except Exception:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return stop


def record_sub_stats(src_rows, a):
    """Append this run's per-subscription results to <out>/sub_stats.json (the Subscriptions scoreboard)."""
    path = Path(a.out) / "sub_stats.json"
    try:
        subs = json.loads(path.read_text(encoding="utf-8"))["subs"]
    except Exception:
        subs = {}
    now = int(time.time())
    for r in src_rows:
        if r["error"]:
            rec = {"ts": now, "err": r["error"][:80]}
        elif r["tested"] > 0:
            rec = {"ts": now, "found": r["links"], "unique": r["unique"], "tested": r["tested"],
                   "reachable": r["reachable"], "responded": r["responded"], "passed": r["passed"]}
        else:
            continue
        rec["label"] = a.label
        rec["mode"] = "blackout" if a.blackout else "normal"
        e = subs.setdefault(r["source"], {"runs": []})
        e["runs"] = (e["runs"] + [rec])[-60:]
    if subs:
        atomic_write(path, json.dumps({"version": 1, "subs": subs}, indent=0))


# -------------------------------------------------------------------------- main
BLACKOUT = {  # built-in blackout profile; each key can be overridden with --bo-<key>
    "timeout": 15, "probes": 3, "batch": 15, "batches": 1, "workers": 6, "max_loss": 100,
    "tcp_timeout": 8, "tcp_workers": 60, "tcp_tries": 2, "slice": 120,
    "dl_timeout": 60, "dl_tries": 3, "probe_gap": 0.5, "snapshot": 45, "recheck_max": 1500,
}
BO_TYPES = {
    "timeout": float, "probes": int, "batch": int, "batches": int, "workers": int, "max_loss": float,
    "tcp_timeout": float, "tcp_workers": int, "tcp_tries": int, "slice": int,
    "dl_timeout": float, "dl_tries": int, "probe_gap": float, "snapshot": float, "recheck_max": int,
}
DEFAULT_URLS = "http://cp.cloudflare.com/generate_204,http://www.gstatic.com/generate_204"
BO_NORMAL = {"timeout", "probes", "batch", "batches", "workers", "max_loss", "tcp_timeout", "tcp_workers", "tcp_tries", "slice", "recheck_max"}  # have a normal option too
BO_HELP = {
    "timeout": "seconds per probe", "probes": "probes per config", "batch": "configs per Xray process",
    "batches": "Xray processes in parallel", "workers": "parallel probes inside one Xray",
    "max_loss": "max loss %% to count as working", "tcp_timeout": "seconds for the TCP check",
    "tcp_workers": "parallel TCP checks", "tcp_tries": "TCP attempts before dropping a config",
    "slice": "configs per test round (0 = all at once)", "dl_timeout": "subscription download timeout (s)",
    "dl_tries": "subscription download attempts", "probe_gap": "pause between probes (s)",
    "snapshot": "refresh results.html/csv every N seconds (0 = off)",
    "recheck_max": "at the end, re-check up to N configs that failed the TCP check (0 = off)",
}


def parse_args():
    ap = argparse.ArgumentParser(
        description="Bulk-test v2ray configs for ping, packet loss and speed.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument("sources", nargs="*", help="files, subscription URLs, links, or - for stdin "
                    "(none: use the saved <out>/configs.txt)")
    ap.add_argument("--sort", default="loss,speed,ping", help="priority order of: loss, ping, speed (prefix - to reverse)")
    ap.add_argument("--top", type=int, default=0, help="only write the best N to working.txt (0 = all)")
    ap.add_argument("--max-loss", type=float, default=50, help="max loss %% for speed test and working.txt")
    ap.add_argument("--out", default="results", help="output folder")
    ap.add_argument("--xray", help="path to xray binary (auto-downloaded if omitted)")
    ap.add_argument("--limit", type=int, default=0, help="only test the first N configs")
    ap.add_argument("--probes", type=int, default=5, help="requests per config for ping/loss")
    ap.add_argument("--timeout", type=float, default=5, help="seconds per probe")
    ap.add_argument("--url", default=DEFAULT_URLS, help="latency test URL(s), comma separated. If the first fails on a "
                    "config, the next one is tried (a limited number of times) before the config is judged dead")
    ap.add_argument("--no-speed", action="store_true", help="skip the speed test")
    ap.add_argument("--speed-url", default="https://speed.cloudflare.com/__down?bytes=50000000", help="download URL for speed test")
    ap.add_argument("--speed-time", type=float, default=6, help="seconds to download per config")
    ap.add_argument("--speed-top", type=int, default=100, help="speed-test only the N lowest-ping working configs")
    ap.add_argument("--speed-workers", type=int, default=3, help="parallel speed tests (more = less accurate)")
    ap.add_argument("--batch", type=int, default=40, help="configs per Xray process")
    ap.add_argument("--batches", type=int, default=2, help="Xray processes in parallel")
    ap.add_argument("--no-prefilter", action="store_true", help="skip the quick TCP reachability check")
    ap.add_argument("--no-label", action="store_true", help="don't add ping/loss/speed to link names")
    ap.add_argument("--workers", type=int, default=0, help="parallel probes inside one Xray process (0 = whole batch)")
    ap.add_argument("--tcp-timeout", type=float, default=3, help="seconds for the TCP reachability check")
    ap.add_argument("--tcp-workers", type=int, default=200, help="parallel TCP checks")
    ap.add_argument("--tcp-tries", type=int, default=1, help="TCP check attempts before a config is dropped")
    ap.add_argument("--slice", type=int, default=0, help="test in rounds of N configs (TCP check, then ping) so results appear early (0 = all at once)")
    ap.add_argument("--retry-dead", action="store_true", help="try the configs that failed once more at the end")
    ap.add_argument("--live", action="store_true", help="print and save each working config the moment it is found")
    ap.add_argument("--stop-after", type=int, default=0, help="stop once N working configs were found (0 = never)")
    ap.add_argument("--blackout", action="store_true", help="unstable-network mode: gentle, patient, saves results live (see top of file)")
    ap.add_argument("--fetch-only", action="store_true", help="only download the subscriptions and save the configs to <out>/configs.txt (use a VPN here), then stop")
    ap.add_argument("--with-speed", action="store_true", help="keep the speed test in blackout mode (off by default there)")
    ap.add_argument("--version", action="version", version=f"v2ray_suite {__version__}")
    ap.add_argument("--tg-posts", type=int, default=100, help="posts to read per Telegram channel source (@name, tg:name, t.me/name)")
    ap.add_argument("--tg-no-follow", action="store_true", help="don't download subscription links found in Telegram posts")
    ap.add_argument("--label", default="", help="free-text network label (e.g. 'Home ISP') saved with the subscription stats")
    for k, t in BO_TYPES.items():
        ap.add_argument("--bo-" + k.replace("_", "-"), dest="bo_" + k, type=t, default=None,
                        help=f"blackout mode: {BO_HELP[k]} [built-in: {BLACKOUT[k]}]")
    ap.add_argument("--recheck-max", type=int, default=0, help="at the end, re-check up to N configs that failed the TCP "
                    "check with a longer timeout, and test those that answer now (0 = off)")
    ap.add_argument("--no-history", action="store_true", help="don't remember results between runs (history.json)")
    ap.add_argument("--known-first", action="store_true", help="test configs that worked in earlier runs first")
    ap.add_argument("--bo-no-known-first", action="store_true", help="blackout mode: don't test previously-working configs first")
    ap.add_argument("--bo-no-retry", action="store_true", help="blackout mode: skip the retry pass at the end")
    ap.add_argument("--bo-no-fast-first", action="store_true", help="blackout mode: don't test the fastest-connecting configs first")
    ap.add_argument("--bo-no-interleave", action="store_true", help="blackout mode: don't mix configs from different subscriptions")
    a = ap.parse_args()
    if not a.sources:
        saved = Path(a.out) / "configs.txt"
        if not saved.is_file():
            ap.error(f"no sources given and there is no saved {saved} (run with --fetch-only first)")
        a.sources = [str(saved)]
        log(f"No source given - using {saved}")
    a.urls = [u.strip() for u in a.url.split(",") if u.strip()] or [DEFAULT_URLS.split(",")[0]]
    a.patient = a.blackout
    a.fast_first = a.interleave = False
    a.probe_gap, a.snapshot = 0.05, 45
    if a.blackout:
        for k, v in BLACKOUT.items():
            explicit = getattr(a, "bo_" + k)
            if explicit is not None:
                val = explicit
            elif k in BO_NORMAL and getattr(a, k) != ap.get_default(k):
                continue  # the user passed this normal option explicitly: keep it
            else:
                val = v
            setattr(a, k, val)
        a.live = True
        a.retry_dead = a.retry_dead or not a.bo_no_retry
        a.fast_first = not a.bo_no_fast_first
        a.interleave = not a.bo_no_interleave
        a.known_first = a.known_first or not a.bo_no_known_first
        if not a.with_speed:
            a.no_speed = True
        NET.update(timeout=a.dl_timeout, tries=max(1, a.dl_tries), cache=True)
    elif a.fetch_only:
        NET.update(timeout=60, tries=3, cache=True)
    TG.update(posts=max(1, a.tg_posts), follow=not a.tg_no_follow)
    return a


def fix_console():
    """Never crash on names with emoji / non-Latin text when the console can't show them."""
    for st in (sys.stdout, sys.stderr):
        try:
            st.reconfigure(errors="replace")
        except Exception:
            pass


def main():
    fix_console()
    if hasattr(signal, "SIGBREAK"):  # lets the GUI's Stop button interrupt cleanly on Windows
        signal.signal(signal.SIGBREAK, signal.default_int_handler)
    a = parse_args()
    sort_nodes([], a.sort)  # validate --sort early
    log("Loading configs...")
    nodes, bad, stats = load_nodes(a.sources)
    if bad:
        log(f"  skipped {bad} unsupported/unparseable links (hysteria2, tuic, ss plugins, ...)")
    if nodes:
        try:
            saved = write_fetched(nodes, stats, a)
            if saved:
                log(f"  saved {len(nodes)} fetched configs to {saved}")
        except Exception as e:
            log(f"  ! could not save fetched configs: {type(e).__name__}: {e}")
    if a.fetch_only:
        if not nodes:
            sys.exit("No usable configs found - nothing saved.")
        print_fetch_report(nodes, stats)
        try:  # fetch Xray now too (also needs the internet), so the test step needs none
            log(f"  Xray ready: {ensure_xray(a.xray)}")
        except SystemExit as e:
            log(f"  ! Xray not available yet: {e.code}")
        print(f"\nDone: {len(nodes)} configs saved to {Path(a.out) / 'configs.txt'}"
              f"\nNow turn the VPN off and test them:  python v2ray_suite.py --cli --blackout")
        return
    hist = None
    if not a.no_history:
        hist = History(Path(a.out) / "history.json")
        nk = hist.annotate(nodes)
        if nk:
            log(f"  {nk} configs worked the last time they were tested")
    if a.known_first and hist:
        head, rest = split_known(nodes)
        if head:
            log(f"  {len(head)} configs worked in earlier runs - testing them first")
        nodes = head + (interleave(rest) if a.interleave else rest)
    elif a.interleave:
        nodes = interleave(nodes)
    if a.limit:
        nodes = nodes[: a.limit]
    if not nodes:
        sys.exit("No usable configs found.")
    total = len(nodes)
    log(f"  {total} unique configs")

    xray = ensure_xray(a.xray)
    try:
        v = subprocess.run([xray, "version"], capture_output=True, text=True, timeout=15).stdout.splitlines()[0]
        log(f"  using {v}")
    except Exception as e:
        sys.exit(f"Could not run xray ({xray}): {e}")

    if a.blackout:
        log("BLACKOUT MODE: gentle + patient, results are saved the moment they are found"
            f" ({a.batches}x{a.batch} configs/xray, {a.workers} parallel probes, {a.timeout:g}s timeout,"
            f" {a.probes} probes, TCP {a.tcp_tries}x{a.tcp_timeout:g}s, rounds of {a.slice}"
            f"{', speed test off' if a.no_speed else ''})")
    snap = None
    if a.live:
        STATE["live"] = Live(a)
        log(f"  live mode: working configs are printed and appended to {Path(a.out) / 'working.txt'} as they are found")
        if a.snapshot > 0:
            snap = start_snapshots(nodes, a, stats, a.snapshot, hist)

    try:
        rounds = [nodes[i : i + a.slice] for i in range(0, len(nodes), a.slice)] if a.slice else [nodes]
        for k, part in enumerate(rounds, 1):
            if STOP.is_set():
                break
            if len(rounds) > 1:
                log(f"Round {k}/{len(rounds)}: {len(part)} configs")
            if not a.no_prefilter:
                if len(rounds) == 1:
                    log("Phase 0: TCP reachability")
                tcp_phase(part, a)
                reach = [n for n in part if n.status == "pending"]
                log(f"  {len(reach)} reachable, {len(part) - len(reach)} dropped")
            else:
                reach = list(part)
            if a.fast_first:  # quickest TCP handshakes first: likeliest to work, so results come sooner
                reach.sort(key=lambda n: (n.tcp_ms is None, n.tcp_ms or 0))
            if reach and not STOP.is_set():
                if len(rounds) == 1:
                    log("Phase 1: ping + packet loss")
                run_phase(xray, reach, make_latency_work(a), a.batch, a.batches, a.workers or a.batch, "tested")
            if len(rounds) > 1:
                log(f"  working so far: {sum(1 for n in nodes if passes(n, a))}")

        if a.retry_dead and not STOP.is_set():
            dead = [n for n in nodes if n.status == "dead"]
            if dead:
                log(f"Retry pass: {len(dead)} configs that failed, one more patient try")
                for n in dead:
                    n.status, n.loss = "pending", None
                try:
                    run_phase(xray, dead, make_latency_work(a), a.batch, a.batches, a.workers or a.batch, "retried")
                finally:
                    for n in dead:
                        if n.status == "pending":
                            n.status, n.loss = "dead", 100.0

        if a.recheck_max > 0 and not a.no_prefilter and not STOP.is_set():
            rank = {"dns": 0, "no route": 0, "other": 1, "timeout": 2, "refused": 3}
            cand = [n for n in nodes if n.status == "unreachable" and n.error.startswith("tcp ")]
            cand.sort(key=lambda n: rank.get(n.error[4:], 1))
            cand = cand[: a.recheck_max]
            if cand:
                log(f"Recheck pass: TCP-checking {len(cand)} configs that looked unreachable (longer timeout)")
                old_err = [n.error for n in cand]
                for n in cand:
                    n.status, n.error = "pending", ""
                a2 = copy.copy(a)
                a2.tcp_timeout, a2.tcp_tries = a.tcp_timeout * 1.5, max(2, a.tcp_tries)
                try:
                    tcp_phase(cand, a2)
                    back = [n for n in cand if n.status == "pending"]
                    log(f"  {len(back)} answer now")
                    if back and not STOP.is_set():
                        back.sort(key=lambda n: (n.tcp_ms is None, n.tcp_ms or 0))
                        run_phase(xray, back, make_latency_work(a), a.batch, a.batches, a.workers or a.batch, "rechecked")
                finally:
                    for n, err in zip(cand, old_err):
                        if n.status == "pending":  # interrupted before it could be tested
                            n.status, n.error = "unreachable", err

        alive = [n for n in nodes if n.status == "ok"]
        log(f"  {len(alive)} responded")

        if alive and not a.no_speed and not STOP.is_set():
            cand = sorted((n for n in alive if (n.loss or 0) <= a.max_loss), key=lambda n: n.ping)[: a.speed_top]
            log(f"Phase 2: speed test on {len(cand)} configs ({a.speed_workers} at a time, ~{a.speed_time:.0f}s each)")
            run_phase(xray, cand, make_speed_work(a), max(a.speed_workers * 3, 6), 1, a.speed_workers, "tested")
    except KeyboardInterrupt:
        STOP.set()
        log("\nInterrupted - writing partial results.")

    if snap:
        snap.set()
    if hist:
        hist.update(nodes, a)
    ordered, good, out, src_rows = write_outputs(nodes, total, a, stats)
    try:
        record_sub_stats(src_rows, a)
    except Exception as e:
        log(f"  ! could not update sub_stats.json: {type(e).__name__}: {e}")
    if hist:
        was = [n for n in nodes if n.known]
        if was:
            still = sum(1 for n in was if passes(n, a))
            untested = sum(1 for n in was if n.status == "pending")
            log(f"  History: {still} of {len(was)} configs that worked last time work again"
                f"{f' ({untested} not tested yet)' if untested else ''}")

    print(f"\nTop results (sorted by {a.sort}):")
    print(f"{'#':>3}  {'ping':>7}  {'loss':>5}  {'speed':>10}  name")
    for i, n in enumerate(good[:15], 1):
        ping = "-" if n.ping is None else f"{n.ping:.0f}ms"
        loss = "-" if n.loss is None else f"{n.loss:.0f}%"
        sp = "-" if n.speed is None else f"{n.speed:.1f} Mbps"
        print(f"{i:>3}  {ping:>7}  {loss:>5}  {sp:>10}  {(n.name or n.host)[:50]}")

    print("\nPer subscription (configs / reachable / responded / passed):")
    print(f"{'found':>6} {'unique':>6} {'reach':>6} {'resp':>6} {'PASSED':>6}  source")
    for r in src_rows:
        note = f"  [read error: {r['error']}]" if r["error"] else ""
        print(f"{r['links']:>6} {r['unique']:>6} {r['reachable']:>6} {r['responded']:>6} {r['passed']:>6}  {short(r['source'], 60)}{note}")
    print("  (a config listed in several subs is counted for the first one only)")

    print(f"\n{len(good)} working configs saved.\n  {out / 'results.html'}   <- open this, click headers to sort\n  {out / 'working.txt'}\n  {out / 'results.csv'}\n  {out / 'sources.csv'}")


# ============================================================================ web GUI
# Everything below is the local web interface (http://127.0.0.1:<port>). The settings
# schema just below is the one from the old tkinter GUI, so both expose the same options.
DEFAULTS = {
    "sources": "",
    "mode": "all",
    "sort": "loss,speed,ping",
    "top": "0",
    "max_loss": "50",
    "limit": "0",
    "out": "results",
    "xray": "",
    "probes": "5",
    "timeout": "5",
    "url": "http://cp.cloudflare.com/generate_204,http://www.gstatic.com/generate_204",
    "batch": "40",
    "batches": "2",
    "no_prefilter": False,
    "no_speed": False,
    "speed_url": "https://speed.cloudflare.com/__down?bytes=50000000",
    "speed_time": "6",
    "speed_top": "100",
    "speed_workers": "3",
    "no_label": False,
    "blackout": False,
    "live": True,
    "with_speed": False,
    "stop_after": "0",
    "no_history": False,
    "known_first": False,
    "label": "",
    "tg_posts": "100",
    "tg_no_follow": False,
    # blackout settings - keep in sync with BLACKOUT in v2ray_tester.py
    "bo_timeout": "15",
    "bo_probes": "3",
    "bo_batch": "15",
    "bo_batches": "1",
    "bo_workers": "6",
    "bo_max_loss": "100",
    "bo_tcp_timeout": "8",
    "bo_tcp_workers": "60",
    "bo_tcp_tries": "2",
    "bo_slice": "120",
    "bo_dl_timeout": "60",
    "bo_dl_tries": "3",
    "bo_probe_gap": "0.5",
    "bo_snapshot": "45",
    "bo_recheck_max": "1500",
    "bo_no_known_first": False,
    "bo_no_retry": False,
    "bo_no_fast_first": False,
    "bo_no_interleave": False,
}

BO_TITLE = "Blackout settings (used when Blackout mode is on)"
POSITIVE = {"tg_posts", "probes", "batch", "batches", "speed_workers", "timeout", "speed_time",
            "bo_timeout", "bo_probes", "bo_batch", "bo_batches", "bo_workers", "bo_tcp_timeout",
            "bo_tcp_workers", "bo_tcp_tries", "bo_dl_timeout", "bo_dl_tries"}

# (key, label, kind, tooltip, wide)
ADVANCED = {"Ping & packet loss", "Speed test", BO_TITLE}  # these groups live on the "Advanced" tab

GROUPS = [
    ("Blackout / live saving", [
        ("blackout", "Blackout mode - for unstable / shut-down networks", "check",
         "Gentle on the connection (few parallel tests, long timeouts, retries), tests in small rounds, "
         "saves and prints each working config the moment it is found, keeps results.html/csv fresh while "
         "running, caches downloaded subscriptions, skips the speed test and retries failures at the end. "
         "Values you change yourself in the other tabs still win.", False),
        ("live", "Save & print each working config instantly (live)", "check",
         "Appends every working config to working.txt as soon as it is found. Always on in blackout mode.", False),
        ("with_speed", "Keep the speed test in blackout mode", "check",
         "Blackout mode skips the speed test by default (slow, and the link may vanish).", False),
        ("stop_after", "Stop after N working", "int",
         "Stop the whole test as soon as this many working configs were found (0 = never).", False),
    ]),
    ("Telegram channels", [
        ("tg_posts", "Posts to read per channel", "int",
         "Add channels to Sources as @name, tg:name or https://t.me/name. Each channel is read through its public "
         "web preview, newest posts first, until this many posts are collected.", False),
        ("tg_no_follow", "Don't follow subscription links in posts", "check",
         "By default, subscription-looking links found in posts (not t.me / social links) are downloaded too, "
         "up to 15 per channel, and their configs are credited to the channel.", False),
    ]),
    ("Filtering & output", [
        ("sort", "Sort by", "sort", "Priority order of loss, ping, speed. Prefix a key with - to reverse it.", True),
        ("top", "Top N", "int", "Only write the best N configs to working.txt (0 = all).", False),
        ("max_loss", "Max loss %", "float", "Configs with more packet loss than this are dropped from the speed test and working.txt.", False),
        ("limit", "Test first N", "int", "Only test the first N configs (0 = all). Handy for a quick trial.", False),
        ("out", "Output folder", "dir", "Where results.html, results.csv, working.txt and sources.csv are written.", True),
        ("xray", "Xray binary", "file", "Leave empty to auto-detect / auto-download Xray.", True),
        ("label", "Network label", "str",
         "Free text saved with each run in the subscription statistics, e.g. 'Home ISP' or 'Mobile data'. "
         "The Subscriptions tab can then show the ranking for one network only.", True),
        ("known_first", "Test configs that worked in earlier runs first", "check",
         "The program remembers which configs worked (results/history.json) and tests those first - "
         "they are the likeliest to work again. Always on in blackout mode.", False),
        ("no_history", "Don't remember results between runs", "check",
         "Turns off history.json: no known-first ordering and no 'worked before' info in the results.", False),
        ("no_label", "Don't add ping/loss/speed to link names", "check", "Keep the original names in working.txt.", False),
    ]),
    ("Ping & packet loss", [
        ("probes", "Probes", "int", "Requests per config for ping/loss. More = more accurate loss figure, slower.", False),
        ("timeout", "Timeout (s)", "float", "Seconds to wait for each probe.", False),
        ("batch", "Configs / Xray", "int", "Configs per Xray process.", False),
        ("batches", "Xray parallel", "int", "How many Xray processes run in parallel.", False),
        ("url", "Latency URL(s)", "str",
         "URL fetched through each config to measure latency. Several can be given, separated by commas: "
         "if the first fails on a config, the next one is tried (a limited number of times) before the "
         "config is judged dead.", True),
        ("no_prefilter", "Skip quick TCP reachability check", "check", "Test every config in Xray, even ones whose port doesn't answer.", False),
    ]),
    ("Speed test", [
        ("speed_time", "Seconds each", "float", "How long to download per config.", False),
        ("speed_top", "Test top N", "int", "Speed-test only the N lowest-ping working configs.", False),
        ("speed_workers", "Parallel", "int", "Parallel speed tests. More = less accurate numbers.", False),
        ("speed_url", "Download URL", "str", "File downloaded to measure speed.", True),
        ("no_speed", "Skip the speed test (ping + loss only, much faster)", "check", "", False),
    ]),
    (BO_TITLE, [
        ("bo_timeout", "Probe timeout (s)", "float", "Seconds to wait for each probe. Higher = more patient with slow links.", False),
        ("bo_probes", "Probes / config", "int", "Requests per config. Any single success makes a config count as working.", False),
        ("bo_batch", "Configs / Xray", "int", "Configs handled by one Xray process. Smaller = gentler.", False),
        ("bo_batches", "Xray parallel", "int", "Xray processes running at once.", False),
        ("bo_workers", "Parallel probes", "int", "Probes running at once inside one Xray process. Lower = gentler on a weak connection.", False),
        ("bo_max_loss", "Max loss %", "float", "Configs with more packet loss than this are not counted as working. 100 = any response counts.", False),
        ("bo_tcp_timeout", "TCP timeout (s)", "float", "Time limit (DNS lookup + connect) for the quick reachability check.", False),
        ("bo_tcp_workers", "TCP parallel", "int", "Reachability checks running at once.", False),
        ("bo_tcp_tries", "TCP tries", "int", "Attempts before a config is dropped as unreachable.", False),
        ("bo_slice", "Round size", "int", "Configs per round (TCP check, then ping test). Smaller = first results sooner. 0 = all at once.", False),
        ("bo_dl_timeout", "Download timeout (s)", "float", "Time limit for downloading a subscription.", False),
        ("bo_dl_tries", "Download tries", "int", "Download attempts per subscription (a cached copy is used if all fail).", False),
        ("bo_probe_gap", "Pause between probes (s)", "float", "Wait between probes of the same config.", False),
        ("bo_snapshot", "Refresh html/csv every (s)", "float", "How often results.html / results.csv are refreshed while testing. 0 = only at the end.", False),
        ("bo_recheck_max", "Recheck unreachable (max)", "int",
         "At the very end, TCP-check up to this many configs that looked unreachable once more (longer timeout) and test "
         "those that answer now. Guards against temporary failures. 0 = off.", False),
        ("bo_no_known_first", "Don't test previously-working configs first", "check",
         "Normally configs that worked in earlier runs are tested first.", False),
        ("bo_no_retry", "Skip the retry pass at the end", "check", "Normally configs that failed get one more try after the main pass.", False),
        ("bo_no_fast_first", "Don't test fastest-connecting configs first", "check", "Normally configs with the quickest TCP handshake are tested first.", False),
        ("bo_no_interleave", "Don't mix configs from different subscriptions", "check", "Normally configs are taken from all subscriptions in turn so each gets tested early.", False),
    ]),
]

HERE = Path(__file__).resolve().parent
SETTINGS_FILE = HERE / "v2ray_suite_settings.json"
OLD_SETTINGS_FILE = HERE / "v2ray_gui_settings.json"  # settings of the old tkinter GUI are picked up once
TOKEN = secrets.token_urlsafe(24)  # per launch; blocks other websites from driving the local server
CURRENT = {"s": {}}


def web_load_settings():
    for f in (SETTINGS_FILE, OLD_SETTINGS_FILE):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def web_clean_settings(saved):
    out = {}
    for k, v in DEFAULTS.items():
        val = saved.get(k, v)
        if isinstance(v, bool):
            out[k] = val if isinstance(val, bool) else str(val).lower() in ("1", "true", "yes", "on")
        else:
            out[k] = str(val)
    if out["url"] == "http://cp.cloudflare.com/generate_204":  # older default: upgrade to the 2-URL default
        out["url"] = DEFAULTS["url"]
    if out["mode"] not in ("all", "fetch", "test"):
        out["mode"] = "all"
    return out


def web_save_settings(s):
    CURRENT["s"] = s
    try:
        atomic_write(SETTINGS_FILE, json.dumps(s, indent=2))
    except OSError:
        pass


def web_out_dir(s=None):
    s = s or CURRENT["s"]
    p = Path((s.get("out") or "").strip() or "results")
    return p if p.is_absolute() else HERE / p


def web_build_args(s):
    """Settings dict -> (tester command line, error message)."""
    out = web_out_dir(s)
    opts = []
    if s["mode"] == "test":
        saved = out / "configs.txt"
        if not saved.is_file():
            return None, f"{saved} not found. Run '1. Fetch only' first (with the VPN on)."
        srcs = [str(saved)]
    else:
        srcs = []
        for line in s["sources"].splitlines():
            line = line.strip().strip('"').strip("'")
            if line and line != "-":  # '-' means stdin, which would hang
                srcs.append(line)
        if not srcs:
            return None, "Add at least one subscription URL, file or link."
        if s["mode"] == "fetch":
            opts.append("--fetch-only")
    for _, fields in GROUPS:
        for key, label, kind, _tip, _wide in fields:
            if key.startswith("bo_") and not s["blackout"]:
                continue  # blackout settings only matter in blackout mode
            val = s[key]
            flag = "--" + key.replace("_", "-")
            if kind == "check":
                if val:
                    opts.append(flag)
                continue
            val = str(val).strip()
            if not val:
                continue
            if kind in ("int", "float"):
                try:
                    num = int(val) if kind == "int" else float(val)
                    if num < 0:
                        raise ValueError
                except ValueError:
                    return None, f"'{label}' must be a non-negative {'whole ' if kind == 'int' else ''}number."
                if key in POSITIVE and num == 0:
                    return None, f"'{label}' must be greater than 0."
            opts.append(f"{flag}={val}")  # '--x=value' so values like '-speed' are not mistaken for options
    return opts + ["--"] + srcs, None


class LogBuf:
    """Text the tester prints; a bare \\r rewinds the current line (progress counters), like a terminal."""

    MAX = 20000

    def __init__(self):
        self.lock = threading.Lock()
        self.run = 0
        self.reset()

    def reset(self):
        with self.lock:
            self.lines, self.base, self.cur, self.cr = [], 0, "", False
            self.run += 1

    def feed(self, s):
        with self.lock:
            for part in re.split(r"(\r\n|\r|\n)", s):
                if part == "\r":
                    self.cr = True
                elif part in ("\n", "\r\n"):
                    self.lines.append(self.cur)
                    self.cur, self.cr = "", False
                elif part:
                    if self.cr:
                        self.cur, self.cr = "", False
                    self.cur += part
            if len(self.lines) > self.MAX:
                drop = len(self.lines) - self.MAX
                del self.lines[:drop]
                self.base += drop

    def get(self, since, run):
        with self.lock:
            if run != self.run:
                since = 0
            start = max(since, self.base)
            return {"run": self.run, "lines": self.lines[start - self.base:], "next": self.base + len(self.lines), "cur": self.cur}


class Runner:
    """Runs this same file in --cli mode as a child process and collects its output."""

    def __init__(self):
        self.proc, self.busy, self.code = None, False, None
        self.started = self.ended = 0.0
        self.log = LogBuf()
        self.lock = threading.Lock()

    def start(self, args):
        with self.lock:
            if self.busy:
                return "A test is already running."
            py = sys.executable
            if py.lower().endswith("pythonw.exe"):
                alt = py[: -len("pythonw.exe")] + "python.exe"
                if os.path.isfile(alt):
                    py = alt
            env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
            kw = {}
            if os.name == "nt":
                kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
            self.log.reset()
            try:
                p = subprocess.Popen([py, "-u", str(Path(__file__).resolve()), "--cli"] + args,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     env=env, cwd=str(HERE), **kw)
            except Exception as e:
                return f"Could not start: {e}"
            self.proc, self.busy, self.code = p, True, None
            self.started, self.ended = time.time(), 0.0
            threading.Thread(target=self._reader, args=(p,), daemon=True).start()
        return None

    def _reader(self, p):
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            while True:
                chunk = p.stdout.read1(4096)
                if not chunk:
                    break
                self.log.feed(dec.decode(chunk))
        finally:
            code = p.wait()
            self.code, self.ended, self.busy = code, time.time(), False

    def stop(self):
        p = self.proc
        if not (self.busy and p and p.poll() is None):
            return
        try:
            if os.name == "nt":
                p.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                p.send_signal(signal.SIGINT)
        except Exception:
            p.terminate()
        t = threading.Timer(30, lambda: p.poll() is None and p.kill())  # fallback if it does not react
        t.daemon = True
        t.start()

    def kill(self):
        p = self.proc
        if p and p.poll() is None:
            try:
                p.kill()
            except Exception:
                pass

    def state(self):
        return {"running": self.busy, "started": self.started, "ended": self.ended, "code": self.code,
                "now": time.time(), "run": self.log.run}


RUNNER = Runner()
atexit.register(RUNNER.kill)


# ------------------------------------------------------------------ data for the tables
def web_read_live(out, since):
    try:
        text = (out / "live.jsonl").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    text = text[: text.rfind("\n") + 1]  # ignore a half-written last line
    lines = text.splitlines()
    rows = []
    for ln in lines[since:]:
        try:
            rows.append(json.loads(ln))
        except ValueError:
            pass
    return {"rows": rows, "next": len(lines), "reset": since > len(lines)}


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def web_read_results(out, show, limit=3000):
    try:
        text = (out / "results.csv").read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return {"rows": [], "total": 0}
    rows, total = [], 0
    for r in csv.DictReader(io.StringIO(text)):
        ok = r.get("status") == "ok"
        if (show == "ok" and not ok) or (show == "failed" and ok):
            continue
        total += 1
        if len(rows) < limit:
            rows.append({"name": r.get("name", ""), "proto": r.get("protocol", ""), "host": r.get("host", ""),
                         "port": r.get("port", ""), "ping": _num(r.get("ping_ms")), "loss": _num(r.get("loss_pct")),
                         "speed": _num(r.get("speed_mbps")), "status": r.get("status", ""), "error": r.get("error", ""),
                         "source": r.get("source", ""), "known": r.get("worked_last_time") == "yes",
                         "link": r.get("link", "")})
    return {"rows": rows, "total": total}


def wilson_lower(p_w, n_w, z=1.96):
    """Conservative success rate: a tiny sample (3 of 3) is scored well below 100%, a big one stays close to its real rate."""
    if n_w <= 0:
        return 0.0
    p = p_w / n_w
    denom = 1 + z * z / n_w
    centre = p + z * z / (2 * n_w)
    margin = z * math.sqrt(p * (1 - p) / n_w + z * z / (4 * n_w * n_w))
    return max(0.0, (centre - margin) / denom)


def web_sub_table(out, half_h, label):
    try:
        subs = json.loads((out / "sub_stats.json").read_text(encoding="utf-8")).get("subs", {})
    except Exception:
        subs = {}
    now = time.time()
    labels, rows = set(), []
    for src, e in subs.items():
        allruns = e.get("runs", [])
        labels.update(r.get("label", "") for r in allruns if r.get("label"))
        runs = [r for r in allruns if not label or r.get("label", "") == label]
        if not runs:
            continue
        good = [r for r in runs if not r.get("err")]
        p_w = n_w = 0.0
        tp = tt = 0
        for r in good:
            w = 1.0 if half_h <= 0 else 0.5 ** (max(0.0, now - r["ts"]) / 3600 / half_h)
            p_w += w * r["passed"]
            n_w += w * r["tested"]
            tp += r["passed"]
            tt += r["tested"]
        row = {"source": src, "runs": len(good), "dl_fail": len(runs) - len(good), "last_ts": runs[-1]["ts"]}
        if good:
            last = good[-1]
            row.update(
                last_tested=last["tested"], last_passed=last["passed"],
                last_pct=100 * last["passed"] / last["tested"] if last["tested"] else None,
                recent_pct=100 * p_w / n_w if n_w else None,
                overall_pct=100 * tp / tt if tt else None,
                score=100 * wilson_lower(p_w, n_w),
                best_passed=max(r["passed"] for r in good),
                last_good_ts=max((r["ts"] for r in good if r["passed"] > 0), default=None),
            )
        rows.append(row)
    return {"rows": rows, "labels": sorted(labels)}


def web_forget(out, sources):
    path = out / "sub_stats.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        for s in sources:
            data["subs"].pop(s, None)
        atomic_write(path, json.dumps(data, indent=0))
    except Exception:
        pass


def web_schema():
    return {
        "version": __version__,
        "defaults": DEFAULTS,
        "bo_title": BO_TITLE,
        "groups": [
            {"title": t, "advanced": t in ADVANCED,
             "fields": [{"key": k, "label": lb, "kind": kd, "tip": tp, "wide": w} for k, lb, kd, tp, w in fields]}
            for t, fields in GROUPS
        ],
    }


DOWNLOADS = {"working.txt", "results.csv", "sources.csv", "configs.txt", "sub_stats.json", "history.json"}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "v2ray-suite"

    def log_message(self, *a):
        pass

    # -- plumbing
    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def _host_ok(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].lower()
        return host in ("127.0.0.1", "localhost")  # also blocks DNS-rebinding

    def _authed(self, q):
        tok = self.headers.get("X-Token") or (q.get("t") or [""])[0]
        return secrets.compare_digest(tok, TOKEN)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 30_000_000:
            raise ValueError("body too large")
        return self.rfile.read(n) if n else b""

    def _dispatch(self, method):
        u = up.urlparse(self.path)
        q = up.parse_qs(u.query)
        path = u.path
        if not self._host_ok():
            return self._send(403, "forbidden", "text/plain")
        if method == "GET" and path == "/":
            return self._send(200, WEB_PAGE.replace("__TOKEN__", TOKEN), "text/html; charset=utf-8")
        if method == "GET" and path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if not self._authed(q):
            return self._json({"error": "bad token - reload the page"}, 403)
        try:
            out = web_out_dir()
            if method == "GET":
                if path == "/api/schema":
                    return self._json(web_schema())
                if path == "/api/settings":
                    return self._json(CURRENT["s"])
                if path == "/api/state":
                    return self._json(RUNNER.state())
                if path == "/api/log":
                    return self._json(RUNNER.log.get(int((q.get("since") or ["0"])[0]), int((q.get("run") or ["-1"])[0])))
                if path == "/api/live":
                    return self._json(web_read_live(out, int((q.get("since") or ["0"])[0])))
                if path == "/api/results":
                    return self._json(web_read_results(out, (q.get("show") or ["ok"])[0]))
                if path == "/api/subs":
                    return self._json(web_sub_table(out, float((q.get("half") or ["24"])[0]), (q.get("label") or [""])[0]))
                if path.startswith("/dl/") and path[4:] in DOWNLOADS:
                    f = out / path[4:]
                    if not f.is_file():
                        return self._send(404, "not found yet", "text/plain")
                    return self._send(200, f.read_bytes(), "text/plain; charset=utf-8",
                                      {"Content-Disposition": f'attachment; filename="{f.name}"'})
            else:
                if path == "/api/upload":
                    name = re.sub(r"[^\w.\-]+", "_", (q.get("name") or ["upload.txt"])[0])[:80] or "upload.txt"
                    dest = out / "uploads" / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(self._body().decode("utf-8", "replace"), encoding="utf-8")
                    return self._json({"path": str(dest)})
                data = json.loads(self._body() or b"{}")
                if path == "/api/settings":
                    web_save_settings(web_clean_settings(data))
                    return self._json({"ok": True})
                if path == "/api/start":
                    s = web_clean_settings(data)
                    args, err = web_build_args(s)
                    if err:
                        return self._json({"error": err})
                    web_save_settings(s)
                    err = RUNNER.start(args)
                    return self._json({"error": err} if err else {"ok": True})
                if path == "/api/stop":
                    RUNNER.stop()
                    return self._json({"ok": True})
                if path == "/api/subs/forget":
                    web_forget(out, [str(x) for x in data.get("sources", [])])
                    return self._json({"ok": True})
                if path == "/api/open-folder":
                    out.mkdir(parents=True, exist_ok=True)
                    open_path(out)
                    return self._json({"ok": True})
            return self._json({"error": "not found"}, 404)
        except Exception as e:
            return self._json({"error": f"{type(e).__name__}: {e}"}, 500)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def open_path(p):
    p = str(p)
    if sys.platform.startswith("win"):
        os.startfile(p)  # noqa
    elif sys.platform == "darwin":
        subprocess.Popen(["open", p])
    else:
        subprocess.Popen(["xdg-open", p])


def web_main():
    fix_console()
    ap = argparse.ArgumentParser(description="v2ray config tester with a local web GUI. "
                                 "For the command line use:  python v2ray_suite.py --cli <options>  (see --cli --help)")
    ap.add_argument("--port", type=int, default=8765, help="port of the local web GUI")
    ap.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    ap.add_argument("--version", action="version", version=f"v2ray_suite {__version__}")
    a, extra = ap.parse_known_args()
    if extra:
        sys.exit(f"Unknown option(s): {' '.join(extra)}\nTo run the tester from the command line use:  python v2ray_suite.py --cli {' '.join(extra)}")
    CURRENT["s"] = web_clean_settings(web_load_settings())
    srv = None
    for port in range(a.port, a.port + 20):
        try:
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    if srv is None:
        sys.exit(f"Could not open a local port (tried {a.port}-{a.port + 19}). Use --port.")
    srv.daemon_threads = True
    url = f"http://127.0.0.1:{port}/"
    print(f"V2Ray Tester {__version__} - GUI running at {url}\n  (close this window or press Ctrl+C to quit)")
    if not a.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        RUNNER.kill()
        srv.server_close()


WEB_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>V2Ray Tester</title>
<style>
:root{--bg:#0e1217;--panel:#151b23;--panel2:#1b232d;--line:#28313d;--text:#d6dde6;--muted:#7f8c9c;--accent:#4aa3ff;--good:#3ecf8e;--bad:#f0616d;--warn:#f5b94a;color-scheme:dark}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);font:13px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;display:flex;flex-direction:column}
header{display:flex;align-items:center;gap:10px;padding:8px 14px;background:var(--panel);border-bottom:1px solid var(--line)}
h1{font-size:14px;margin:0;font-weight:600;letter-spacing:.2px}
.sp{flex:1}
.pill{padding:2px 10px;border-radius:99px;font-size:11px;font-weight:600;background:var(--panel2);color:var(--muted);border:1px solid var(--line)}
.pill.run{color:var(--accent);border-color:var(--accent)}
.pill.ok{color:var(--good);border-color:var(--good)}
.pill.err{color:var(--warn);border-color:var(--warn)}
.ver{color:var(--muted);font-size:11px;margin-left:-4px}
a.lnk{color:var(--muted);text-decoration:none;font-size:12px}
a.lnk:hover{color:var(--accent)}
button{font:inherit;color:var(--text);background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:4px 10px;cursor:pointer}
button:hover:not(:disabled){border-color:var(--accent)}
button:disabled{opacity:.4;cursor:default}
button.pri{background:var(--accent);border-color:var(--accent);color:#06121f;font-weight:600}
button.dng{border-color:var(--bad);color:var(--bad)}
main{flex:1;min-height:0;display:grid;grid-template-columns:390px 1fr;gap:10px;padding:10px}
#left,#right{min-height:0;display:flex;flex-direction:column;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden}
.tabs{display:flex;gap:2px;padding:6px 6px 0;border-bottom:1px solid var(--line)}
.tabs button{border:0;border-bottom:2px solid transparent;border-radius:0;background:none;color:var(--muted);padding:6px 12px}
.tabs button.on{color:var(--text);border-bottom-color:var(--accent)}
.lpane{display:none;overflow:auto;padding:10px;flex:1}
.lpane.on{display:block}
.rpane{display:none;flex:1;min-height:0;flex-direction:column}
.rpane.on{display:flex}
fieldset{border:1px solid var(--line);border-radius:6px;margin:0 0 10px;padding:8px 10px}
legend{padding:0 6px;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.6px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:6px 10px}
.fld{display:flex;flex-direction:column;gap:2px;color:var(--muted);font-size:11px}
.fld.wide{grid-column:1/-1}
.chk,.rad{grid-column:1/-1;display:flex;align-items:flex-start;gap:6px;cursor:pointer}
.rad{margin:2px 0}
input[type=text],textarea,select{background:var(--bg);color:var(--text);border:1px solid var(--line);border-radius:5px;padding:4px 6px;font:inherit;width:100%}
select{width:auto}
input:focus,textarea:focus,select:focus{outline:none;border-color:var(--accent)}
textarea{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;resize:vertical;min-height:110px;white-space:pre}
.row{display:flex;gap:6px;margin-top:6px}
.cards{display:grid;grid-template-columns:1fr 1fr 2.2fr;gap:8px;padding:10px;border-bottom:1px solid var(--line)}
.card{background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:7px 10px;min-width:0}
.card b{display:block;font-size:20px;font-weight:600;line-height:1.25}
.card small{color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.6px}
.card .ph{font-size:12px;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;line-height:1.25;margin-top:3px}
.bar0{height:5px;background:var(--bg);border-radius:3px;overflow:hidden;margin-top:7px}
.bar0 i{display:block;height:100%;width:0;background:var(--accent);transition:width .3s}
#log{flex:1;min-height:0;overflow:auto;padding:8px 12px;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
#log .ok{color:var(--good)}
#log .warn{color:var(--warn)}
.bar{display:flex;gap:6px;align-items:center;padding:8px 10px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.bar input[type=text]{width:190px}
.bar input.n{width:52px}
.bar .muted,.hint{color:var(--muted);font-size:11px}
.hint{padding:6px 10px;border-bottom:1px solid var(--line)}
.tw{flex:1;min-height:0;overflow:auto}
table.tbl{border-collapse:collapse;width:100%;font-size:12px}
.tbl th{position:sticky;top:0;z-index:1;background:var(--panel2);text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);cursor:pointer;white-space:nowrap;user-select:none;color:var(--muted);font-weight:600}
.tbl th:hover{color:var(--text)}
.tbl td{padding:4px 8px;border-bottom:1px solid #1f2731;white-space:nowrap;max-width:380px;overflow:hidden;text-overflow:ellipsis}
.tbl tr:hover td{background:#1a222c}
.tbl tr.sel td{background:#163049}
.tbl .num{text-align:right;font-variant-numeric:tabular-nums}
.tbl .c{width:26px;text-align:center}
.empty{padding:26px;text-align:center;color:var(--muted)}
.pc{display:inline-flex;align-items:center;gap:6px}
.pc i{display:inline-block;width:44px;height:6px;border-radius:3px;background:#222c38;position:relative;overflow:hidden}
.pc i b{position:absolute;left:0;top:0;bottom:0}
#toast{position:fixed;right:16px;bottom:16px;background:var(--panel2);border:1px solid var(--accent);padding:8px 14px;border-radius:8px;opacity:0;pointer-events:none;transition:opacity .2s;max-width:420px}
#toast.show{opacity:1}
#toast.bad{border-color:var(--bad)}
@media (max-width:900px){main{grid-template-columns:1fr}#left{max-height:55vh}}
</style>
</head>
<body>
<header>
  <h1>V2Ray Tester</h1><span class="ver" id="ver"></span><span class="pill" id="pill">Idle</span>
  <span class="sp"></span>
  <a class="lnk" id="dl-working" href="#">working.txt</a>
  <a class="lnk" id="dl-results" href="#">results.csv</a>
  <a class="lnk" id="dl-configs" href="#">configs.txt</a>
  <button id="folder">Open folder</button>
  <button id="stop" class="dng" disabled>Stop</button>
  <button id="start" class="pri">Start</button>
</header>
<main>
  <section id="left">
    <div class="tabs" id="ltabs" data-panes=".lpane">
      <button class="on" data-pane="pane-run">Run</button>
      <button data-pane="pane-adv">Advanced</button>
    </div>
    <div class="lpane on" id="pane-run">
      <fieldset><legend>What to do</legend>
        <label class="rad"><input type="radio" name="mode" value="all" checked> Fetch + test (everything in one go)</label>
        <label class="rad" title="Downloads the subscriptions and saves every config to <output folder>/configs.txt, grouped by subscription. Also downloads Xray if it is missing. Then it stops."><input type="radio" name="mode" value="fetch"> 1. Fetch only - download subs, save configs.txt (VPN ON)</label>
        <label class="rad" title="Tests the configs saved by step 1 - no downloading. The Sources box is ignored in this mode."><input type="radio" name="mode" value="test"> 2. Test saved configs.txt (VPN OFF)</label>
      </fieldset>
      <fieldset><legend>Sources - one per line: sub URLs, @telegram_channels, single links, files</legend>
        <textarea id="sources" spellcheck="false" placeholder="https://example.com/sub.txt&#10;@some_channel"></textarea>
        <div class="row">
          <button id="upbtn" title="A file can hold configs, a base64 subscription, or a list of subscription URLs (one per line).">Add file(s)...</button>
          <button id="clearsrc">Clear</button>
          <input type="file" id="file" multiple hidden>
        </div>
      </fieldset>
    </div>
    <div class="lpane" id="pane-adv"></div>
  </section>

  <section id="right">
    <div class="cards">
      <div class="card"><small>Working found</small><b id="kWork">0</b></div>
      <div class="card"><small>Elapsed</small><b id="kTime">0:00</b></div>
      <div class="card"><small id="kStage">Progress</small><b id="kProg">-</b><div class="ph" id="kPhase">&nbsp;</div><div class="bar0"><i id="kBar"></i></div></div>
    </div>
    <div class="tabs" id="rtabs" data-panes=".rpane">
      <button class="on" data-pane="tab-log">Log</button>
      <button data-pane="tab-work">Working</button>
      <button data-pane="tab-subs">Subscriptions</button>
      <button data-pane="tab-res">All results</button>
    </div>
    <div class="rpane on" id="tab-log"><div id="log"><div id="lines"></div><div id="curline"></div></div></div>
    <div class="rpane" id="tab-work">
      <div class="bar">
        <button id="cpSel">Copy selected</button><button id="cpAll">Copy all</button>
        <input type="text" id="qWork" placeholder="Filter...">
        <span class="muted" id="wcount"></span>
      </div>
      <div class="tw" id="tw-work"></div>
    </div>
    <div class="rpane" id="tab-subs">
      <div class="bar">
        <label class="muted">Recency</label>
        <select id="half"><option value="0">Off (all runs equal)</option><option value="6">Half-life 6 h</option><option value="24" selected>Half-life 24 h</option><option value="72">Half-life 3 days</option><option value="168">Half-life 7 days</option></select>
        <label class="muted">Network</label><select id="netsel"><option value="">All networks</option></select>
        <button id="subsRefresh">Refresh</button>
      </div>
      <div class="bar">
        <button id="useSel" title="Replace the Sources box with the selected subscriptions">Use selected as sources</button>
        <button id="addSel">Add selected</button>
        <span class="muted">Top</span><input type="text" class="n" id="topN" value="5"><button id="useTop">Use best N as sources</button>
        <button id="forget" class="dng">Forget selected</button>
      </div>
      <div class="hint">Score = conservative success estimate (working / tested, recency-weighted, small samples are penalised). Click a header to sort, click rows to select.</div>
      <div class="tw" id="tw-subs"></div>
    </div>
    <div class="rpane" id="tab-res">
      <div class="bar">
        <select id="showRes"><option value="ok">Responded</option><option value="failed">Failed</option><option value="all">All</option></select>
        <input type="text" id="qRes" placeholder="Filter...">
        <button id="resReload">Reload</button>
        <span class="muted" id="rcount"></span>
      </div>
      <div class="tw" id="tw-res"></div>
    </div>
  </section>
</main>
<div id="toast"></div>
<datalist id="sortopts"><option value="loss,speed,ping"><option value="speed,loss,ping"><option value="ping,loss,speed"><option value="-speed"><option value="ping"></datalist>

<script>
const TOKEN="__TOKEN__";
const $=(s,r=document)=>r.querySelector(s), $$=(s,r=document)=>[...r.querySelectorAll(s)];
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

async function api(path,opt={}){
  const o={headers:{"X-Token":TOKEN}};
  if(opt.json!==undefined){o.method="POST";o.headers["Content-Type"]="application/json";o.body=JSON.stringify(opt.json)}
  const r=await fetch(path,o);
  return r.json();
}
let toastT;
function toast(m,bad){const t=$("#toast");t.textContent=m;t.className="show"+(bad?" bad":"");clearTimeout(toastT);toastT=setTimeout(()=>{t.className=""},4200)}
async function copy(text){
  try{await navigator.clipboard.writeText(text);return true}
  catch(e){const t=document.createElement("textarea");t.value=text;document.body.appendChild(t);t.select();let ok=false;try{ok=document.execCommand("copy")}catch(_){}t.remove();return ok}
}
const fmtN=(v,d=0)=>v==null?"-":Number(v).toFixed(d);
function ago(ts){if(!ts)return "-";const s=Math.max(0,Date.now()/1000-ts);if(s<90)return "just now";if(s<5400)return Math.round(s/60)+" min ago";if(s<172800)return Math.round(s/3600)+" h ago";return Math.round(s/86400)+" d ago"}
function dur(s){s=Math.max(0,Math.floor(s));const h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=s%60;return (h?h+":"+String(m).padStart(2,"0"):m)+":"+String(x).padStart(2,"0")}
function pct(v){if(v==null)return "-";const hue=Math.min(120,v*2.4);return '<span class="pc"><i><b style="width:'+Math.min(100,v)+'%;background:hsl('+hue+',60%,45%)"></b></i>'+v.toFixed(1)+'%</span>'}

/* ---------------------------------------------------------------- sortable table */
class Tbl{
  constructor(root,cols,o={}){
    this.root=root;this.cols=cols;this.o=o;this.rows=[];this.sel=new Set();this.filter="";this.max=o.max||3000;
    this.sort={i:o.sort==null?-1:o.sort,d:o.dir||1};this.view=[];
    root.innerHTML='<table class="tbl"><thead></thead><tbody></tbody></table><div class="empty"></div>';
    this.th=$("thead",root);this.tb=$("tbody",root);this.em=$(".empty",root);
    this.th.addEventListener("click",e=>{
      if(e.target.classList.contains("all")){
        const on=e.target.checked;this.view.forEach(r=>{const k=o.key(r);on?this.sel.add(k):this.sel.delete(k)});this.render();return}
      const h=e.target.closest("th[data-i]");if(!h)return;const i=+h.dataset.i;
      if(this.sort.i===i)this.sort.d*=-1;else this.sort={i,d:this.cols[i].first||1};
      this.render()});
    this.tb.addEventListener("click",e=>{
      const tr=e.target.closest("tr[data-n]");if(!tr)return;
      if(e.target.closest("a"))return;
      const k=o.key(this.view[+tr.dataset.n]);this.sel.has(k)?this.sel.delete(k):this.sel.add(k);this.render()});
  }
  set(rows){this.rows=rows;this.render()}
  selected(){return this.rows.filter(r=>this.sel.has(this.o.key(r)))}
  render(){
    const f=this.filter.toLowerCase();let v=this.rows;
    if(f)v=v.filter(r=>this.cols.some(c=>String(c.v(r)==null?"":c.v(r)).toLowerCase().includes(f)));
    if(this.sort.i>=0){
      const c=this.cols[this.sort.i],d=this.sort.d;
      v=[...v].sort((a,b)=>{const x=c.v(a),y=c.v(b);const nx=x==null||x==="",ny=y==null||y==="";
        if(nx||ny)return nx&&ny?0:(nx?1:-1);
        return (typeof x==="number"&&typeof y==="number"?x-y:String(x).localeCompare(String(y)))*d});
    }
    this.total=v.length;this.view=v.slice(0,this.max);
    const sel=this.o.select;
    this.th.innerHTML='<tr>'+(sel?'<th class="c"><input type="checkbox" class="all"></th>':'')+this.cols.map((c,i)=>
      '<th data-i="'+i+'" class="'+(c.cls||"")+'" title="'+esc(c.tip||"")+'">'+esc(c.h)+(this.sort.i===i?(this.sort.d>0?" \u25B2":" \u25BC"):"")+'</th>').join("")+'</tr>';
    this.tb.innerHTML=this.view.map((r,n)=>'<tr data-n="'+n+'"'+(this.sel.has(this.o.key(r))?' class="sel"':'')+'>'+
      (sel?'<td class="c"><input type="checkbox"'+(this.sel.has(this.o.key(r))?' checked':'')+'></td>':'')+
      this.cols.map(c=>'<td class="'+(c.cls||"")+'">'+(c.html?c.html(r):esc(c.f?c.f(r):c.v(r)))+'</td>').join("")+'</tr>').join("");
    this.em.textContent=this.rows.length?(this.total?"":"Nothing matches the filter."):(this.o.empty||"Nothing here yet.");
    this.em.style.display=this.view.length?"none":"block";
    if(this.o.onrender)this.o.onrender(this);
  }
}
const shortSrc=s=>{s=String(s||"");return s.length>60?s.slice(0,57)+"...":s};
const working=new Tbl($("#tw-work"),[
  {h:"#",v:r=>r.n,cls:"num"},
  {h:"Name",v:r=>r.name},
  {h:"Proto",v:r=>r.proto},
  {h:"Host:port",v:r=>r.host+":"+r.port},
  {h:"Ping ms",v:r=>r.ping,f:r=>fmtN(r.ping),cls:"num"},
  {h:"Loss %",v:r=>r.loss,f:r=>fmtN(r.loss),cls:"num"},
  {h:"Speed",v:r=>r.speed,f:r=>r.speed==null?"-":fmtN(r.speed,1),cls:"num",first:-1},
  {h:"Before",v:r=>r.known?1:0,f:r=>r.known?"\u2605":"",tip:"Worked in an earlier run too",first:-1},
  {h:"Found",v:r=>r.t},
  {h:"Source",v:r=>r.source,f:r=>shortSrc(r.source)},
],{select:true,key:r=>r.link,empty:"Working configs appear here the moment they are found (live saving must be on).",
   onrender:t=>{$("#wcount").textContent=t.total+" shown"+(t.sel.size?", "+t.sel.size+" selected":"")}});
const results=new Tbl($("#tw-res"),[
  {h:"Name",v:r=>r.name},{h:"Proto",v:r=>r.proto},{h:"Host",v:r=>r.host},{h:"Port",v:r=>+r.port||r.port,cls:"num"},
  {h:"Ping ms",v:r=>r.ping,f:r=>fmtN(r.ping),cls:"num"},{h:"Loss %",v:r=>r.loss,f:r=>fmtN(r.loss),cls:"num"},
  {h:"Speed",v:r=>r.speed,f:r=>r.speed==null?"-":fmtN(r.speed,1),cls:"num",first:-1},
  {h:"Status",v:r=>r.status},{h:"Error",v:r=>r.error},{h:"Source",v:r=>r.source,f:r=>shortSrc(r.source)},
],{key:r=>r.link,empty:"No results.csv yet - run a test first.",onrender:t=>{}});
const subs=new Tbl($("#tw-subs"),[
  {h:"Subscription",v:r=>r.source,html:r=>'<span title="'+esc(r.source)+'">'+esc(shortSrc(r.source))+'</span>'},
  {h:"Score",v:r=>r.score,html:r=>r.score==null?"-":pct(r.score),first:-1,tip:"Conservative success estimate - sort by this to pick the best subscriptions"},
  {h:"Last run",v:r=>r.last_pct,html:r=>pct(r.last_pct),first:-1,tip:"working / tested in the most recent run"},
  {h:"Recent",v:r=>r.recent_pct,html:r=>pct(r.recent_pct),first:-1,tip:"Recency-weighted success rate"},
  {h:"Overall",v:r=>r.overall_pct,html:r=>pct(r.overall_pct),first:-1,tip:"All runs pooled"},
  {h:"Passed / tested",v:r=>r.last_passed,f:r=>r.last_tested==null?"-":r.last_passed+" / "+r.last_tested,cls:"num",first:-1},
  {h:"Best",v:r=>r.best_passed,f:r=>r.best_passed==null?"-":r.best_passed,cls:"num",first:-1,tip:"Most working configs in a single run"},
  {h:"Runs",v:r=>r.runs,f:r=>r.runs==null?"-":r.runs,cls:"num",first:-1},
  {h:"DL fails",v:r=>r.dl_fail,f:r=>r.dl_fail==null?"-":r.dl_fail,cls:"num",tip:"Times the subscription could not be downloaded"},
  {h:"Last tested",v:r=>r.last_ts,f:r=>ago(r.last_ts),first:-1},
  {h:"Last had a working",v:r=>r.last_good_ts,f:r=>ago(r.last_good_ts),first:-1},
],{select:true,key:r=>r.source,sort:1,dir:-1,empty:"No statistics yet. Every finished test run adds one row per subscription."});

/* ------------------------------------------------------------------- settings form */
let SCHEMA,boBox;const fields={};
function canonSrc(s){const m=/^(?:tg:|@|(?:https?:\/\/)?(?:www\.)?t\.me\/(?:s\/)?)([A-Za-z]\w{3,31})\/?$/i.exec(s);return m?"tg:"+m[1].toLowerCase():s}
function srcLines(){return $("#sources").value.split("\n").map(s=>s.trim()).filter(Boolean)}
function addSource(s){const l=srcLines();if(!l.includes(s)){l.push(s);$("#sources").value=l.join("\n")}}
function buildForm(){
  for(const g of SCHEMA.groups){
    const fs=document.createElement("fieldset");
    fs.innerHTML="<legend>"+esc(g.title)+"</legend>";
    const grid=document.createElement("div");grid.className="grid";fs.appendChild(grid);
    for(const f of g.fields){
      const wrap=document.createElement("label");wrap.title=f.tip||"";let el=document.createElement("input");
      if(f.kind==="check"){el.type="checkbox";wrap.className="chk";wrap.append(el,document.createTextNode(f.label))}
      else{el.type="text";el.spellcheck=false;if(f.kind==="sort")el.setAttribute("list","sortopts");
        wrap.className="fld"+(f.wide?" wide":"");const sp=document.createElement("span");sp.textContent=f.label;wrap.append(sp,el)}
      el.dataset.key=f.key;fields[f.key]={el,kind:f.kind};grid.appendChild(wrap);
    }
    if(g.title===SCHEMA.bo_title){
      boBox=fs;const b=document.createElement("button");b.textContent="Reset blackout settings to defaults";b.style.marginTop="8px";
      b.onclick=()=>{for(const k in SCHEMA.defaults)if(k.startsWith("bo_"))setField(k,SCHEMA.defaults[k]);scheduleSave()};fs.appendChild(b)}
    ($(g.advanced?"#pane-adv":"#pane-run")).appendChild(fs);
  }
}
function setField(k,v){const f=fields[k];if(!f)return;f.kind==="check"?f.el.checked=!!v:f.el.value=v}
function setVals(v){
  for(const k in fields)setField(k,v[k]);
  $("#sources").value=v.sources||"";
  const r=$('input[name=mode][value="'+(v.mode||"all")+'"]');if(r)r.checked=true;updBo();
}
function getVals(){
  const v={};for(const k in fields)v[k]=fields[k].kind==="check"?fields[k].el.checked:fields[k].el.value;
  v.sources=$("#sources").value;v.mode=($("input[name=mode]:checked")||{}).value||"all";return v;
}
function updBo(){if(boBox)boBox.style.opacity=fields.blackout.el.checked?1:.45}
let saveT;function scheduleSave(){clearTimeout(saveT);saveT=setTimeout(()=>api("/api/settings",{json:getVals()}),500)}
$("#left").addEventListener("input",()=>{scheduleSave();updBo();rebuildSubs()});
$("#left").addEventListener("change",()=>{scheduleSave();updBo()});
$("#clearsrc").onclick=()=>{$("#sources").value="";scheduleSave();rebuildSubs()};
$("#upbtn").onclick=()=>$("#file").click();
$("#file").addEventListener("change",async e=>{
  for(const f of e.target.files){
    const txt=await f.text();
    const r=await fetch("/api/upload?name="+encodeURIComponent(f.name),{method:"POST",headers:{"X-Token":TOKEN},body:txt}).then(x=>x.json());
    if(r.path)addSource(r.path);else toast(r.error||"Upload failed",1);
  }
  e.target.value="";scheduleSave();rebuildSubs();
});

/* ----------------------------------------------------------------------------- tabs */
$$(".tabs").forEach(bar=>bar.addEventListener("click",e=>{
  const b=e.target.closest("button[data-pane]");if(!b)return;
  $$("button",bar).forEach(x=>x.classList.toggle("on",x===b));
  $$(bar.dataset.panes).forEach(p=>p.classList.toggle("on",p.id===b.dataset.pane));
  if(b.dataset.pane==="tab-subs")loadSubs();
  if(b.dataset.pane==="tab-res")loadResults();
  if(b.dataset.pane==="tab-work")pollLive();
}));

/* ---------------------------------------------------------------- subscriptions tab */
let subsData={rows:[],labels:[]};
async function loadSubs(){
  try{
    const r=await api("/api/subs?half="+$("#half").value+"&label="+encodeURIComponent($("#netsel").value));
    if(r.error)return;subsData=r;
    const sel=$("#netsel"),cur=sel.value;
    sel.innerHTML='<option value="">All networks</option>'+r.labels.map(l=>'<option>'+esc(l)+'</option>').join("");
    sel.value=r.labels.includes(cur)?cur:"";
    rebuildSubs();
  }catch(e){}
}
function rebuildSubs(){
  const have=new Set(subsData.rows.map(r=>r.source));
  const extra=[...new Set(srcLines().map(canonSrc))].filter(s=>(/^https?:\/\//i.test(s)||s.startsWith("tg:"))&&!have.has(s)).map(s=>({source:s}));
  subs.set([...subsData.rows,...extra]);
}
$("#subsRefresh").onclick=loadSubs;$("#half").onchange=loadSubs;$("#netsel").onchange=loadSubs;
$("#useSel").onclick=()=>{const s=subs.selected().map(r=>r.source);if(!s.length)return toast("Select some subscriptions first",1);
  $("#sources").value=s.join("\n");scheduleSave();toast("Sources set to "+s.length+" selected subscription(s)")};
$("#addSel").onclick=()=>{const s=subs.selected().map(r=>r.source);if(!s.length)return toast("Select some subscriptions first",1);
  s.forEach(addSource);scheduleSave();rebuildSubs();toast("Added "+s.length+" to Sources")};
$("#useTop").onclick=()=>{const n=Math.max(1,parseInt($("#topN").value)||5);
  const best=subsData.rows.filter(r=>r.score>0).sort((a,b)=>b.score-a.score).slice(0,n).map(r=>r.source);
  if(!best.length)return toast("No subscription with a working config yet",1);
  $("#sources").value=best.join("\n");scheduleSave();rebuildSubs();toast("Sources set to the best "+best.length)};
$("#forget").onclick=async()=>{const s=subs.selected().filter(r=>r.runs!=null||r.dl_fail!=null).map(r=>r.source);
  if(!s.length)return toast("Select subscriptions that have statistics",1);
  if(!confirm("Forget the statistics of "+s.length+" subscription(s)?"))return;
  await api("/api/subs/forget",{json:{sources:s}});s.forEach(x=>subs.sel.delete(x));loadSubs()};

/* ------------------------------------------------------------------ results / live */
async function loadResults(){
  try{
    const r=await api("/api/results?show="+$("#showRes").value);if(r.error)return;
    results.set(r.rows);$("#rcount").textContent=r.total>r.rows.length?("showing "+r.rows.length+" of "+r.total):(r.total+" rows");
  }catch(e){}
}
$("#resReload").onclick=loadResults;$("#showRes").onchange=loadResults;
$("#qRes").oninput=e=>{results.filter=e.target.value;results.render()};
$("#qWork").oninput=e=>{working.filter=e.target.value;working.render()};
let liveN=0;
async function pollLive(){
  try{
    const r=await api("/api/live?since="+liveN);if(r.error)return;
    if(r.reset){liveN=0;working.sel.clear();working.set([]);return pollLive()}
    if(r.rows.length){r.rows.forEach(x=>working.rows.push(x));working.render()}
    liveN=r.next;$("#kWork").textContent=working.rows.length;
  }catch(e){}
}
$("#cpSel").onclick=async()=>{const s=working.selected();if(!s.length)return toast("Select rows first (click them)",1);
  toast(await copy(s.map(r=>r.link).join("\n"))?"Copied "+s.length+" link(s)":"Copy failed",0)};
$("#cpAll").onclick=async()=>{const s=working.view;if(!s.length)return toast("Nothing to copy yet",1);
  toast(await copy(s.map(r=>r.link).join("\n"))?"Copied "+s.length+" link(s)":"Copy failed",0)};

/* --------------------------------------------------------------------- run control */
const P={round:null,n:0,t:0,stage:"",phase:"",done:false};
function resetProg(){Object.assign(P,{round:null,n:0,t:0,stage:"",phase:"",done:false})}
function parseLine(t){
  const s=t.trim();let m=/^Round (\d+)\/(\d+)/.exec(s);if(m)P.round=[+m[1],+m[2]];
  m=/(checked|tested|retried|rechecked):\s*(\d+)\/(\d+)/.exec(t);if(m){P.stage=m[1];P.n=+m[2];P.t=+m[3]}
  if(/^(Round|Phase|Retry pass|Recheck pass|Loading|BLACKOUT|Fetched|Interrupted)/.test(s))P.phase=s.slice(0,90);
}
function drawProg(){
  const frac=P.t?P.n/P.t:0;
  let all=P.round?((P.round[0]-1)+frac)/P.round[1]:frac;if(P.done)all=1;
  $("#kBar").style.width=Math.min(100,all*100)+"%";
  $("#kProg").textContent=P.t?(P.stage+" "+P.n+"/"+P.t):(P.done?"done":"-");
  $("#kPhase").textContent=P.phase||"\u00a0";
  $("#kStage").textContent=P.round?"Round "+P.round[0]+" of "+P.round[1]:"Progress";
}
let lastRun=-1,logNext=0,wasRunning=false;
function appendLines(arr){
  const box=$("#log"),near=box.scrollHeight-box.scrollTop-box.clientHeight<50,L=$("#lines");
  for(const t of arr){
    const d=document.createElement("div");d.textContent=t||"\u00a0";
    if(/FOUND #/.test(t))d.className="ok";else if(/^\s*!/.test(t))d.className="warn";
    L.appendChild(d);parseLine(t);
  }
  while(L.childElementCount>4000)L.removeChild(L.firstChild);
  if(near)box.scrollTop=box.scrollHeight;
}
function setStatus(s){
  const p=$("#pill");let txt="Idle",cls="pill";
  if(s.running){txt="Running";cls+=" run"}
  else if(s.code===0){txt="Finished";cls+=" ok"}
  else if(s.code!=null){txt="Ended (code "+s.code+")";cls+=" err"}
  p.textContent=txt;p.className=cls;
  $("#start").disabled=s.running;$("#stop").disabled=!s.running;
  const el=s.started?(s.running?s.now-s.started:(s.ended||s.now)-s.started):0;$("#kTime").textContent=dur(el);
}
async function tick(){
  try{
    const s=await api("/api/state");setStatus(s);
    const l=await api("/api/log?since="+logNext+"&run="+lastRun);
    if(l.run!==lastRun){lastRun=l.run;$("#lines").innerHTML="";resetProg()}
    if(l.lines.length)appendLines(l.lines);
    logNext=l.next;
    $("#curline").textContent=l.cur;parseLine(l.cur);
    if(!s.running&&s.code===0&&s.started)P.done=true;
    drawProg();
    if(s.running||wasRunning)await pollLive();
    if(wasRunning&&!s.running){
      loadSubs();if($("#tab-res").classList.contains("on"))loadResults();
      if(s.code===0)toast("Run finished");
    }
    wasRunning=s.running;
  }catch(e){$("#pill").textContent="Server not reachable";$("#pill").className="pill err"}
}
$("#start").onclick=async()=>{
  const r=await api("/api/start",{json:getVals()});
  if(r.error)return toast(r.error,1);
  liveN=0;working.sel.clear();working.set([]);$("#kWork").textContent="0";wasRunning=true;
  $$("#rtabs button")[0].click();tick();
};
$("#stop").onclick=async()=>{await api("/api/stop",{json:{}});toast("Stopping - partial results will be written...")};
$("#folder").onclick=()=>api("/api/open-folder",{json:{}});
for(const [id,f] of [["dl-working","working.txt"],["dl-results","results.csv"],["dl-configs","configs.txt"]])
  $("#"+id).href="/dl/"+f+"?t="+encodeURIComponent(TOKEN);

(async function init(){
  SCHEMA=await api("/api/schema");$("#ver").textContent="v"+SCHEMA.version;buildForm();setVals(await api("/api/settings"));
  await loadSubs();await pollLive();await tick();
  setInterval(tick,1000);
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        del sys.argv[1]
        main()
    else:
        web_main()
