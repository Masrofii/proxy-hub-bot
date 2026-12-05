#!/usr/bin/env python3
"""
PROXY HUB — scraper + verifier + Telegram bot in ONE file
=========================================================
Merge of ultimate_proxy_scraper.py + proxy_telegram_bot.py.

Modes
  python proxy_hub.py --bot                 # Telegram bot (groups / channels / private)
  python proxy_hub.py --once                # scrape once and post to CHAT_IDS (for cron / GitHub Actions)
  python proxy_hub.py                       # plain CLI scrape -> files in ./proxies_out
  python proxy_hub.py -c -i 15              # CLI continuous
  python proxy_hub.py --check-file my.txt   # re-check an existing list

Pipeline per protocol
  fetch 50+ sources  ->  CIDR country gate  ->  TCP pre-check (kills ~90% dead fast)
  -> real verification (latency, exit IP, anonymity, HTTPS)  ->  batch geo-lookup
  -> country / elite filters  ->  sorted by ping

Env vars
  BOT_TOKEN       Telegram bot token (required for --bot / --once)
  CHAT_IDS        comma separated chat ids for --once
  ALLOWED_CHATS   (optional) comma separated chat ids allowed to use the bot
  ADMIN_IDS       (optional) comma separated user ids that are always admin
  DATA_DIR        (optional) where settings / cache / output live
  PORT            (optional) if set, a tiny health server starts (Render/Koyeb/HF)

Bot commands
  /start /help  /scrape  /status  /setinterval 30  /stop
  /types http,socks5  /country all|US,TR  /elite on|off
  /workers 200  /limit 8000  /check (send a .txt with caption /check)
  /host (server specs + live CPU / RAM / disk usage)
"""

from __future__ import annotations

import argparse
import asyncio
import bisect
import html
import io
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

try:
    import requests
except ImportError:
    print("pip install requests")
    sys.exit(1)

try:
    import socks  # noqa: F401  (PySocks)
    HAS_SOCKS = True
except ImportError:
    HAS_SOCKS = False

try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

try:
    from telegram import Update
    from telegram.constants import ChatType
    from telegram.request import HTTPXRequest
    from telegram.ext import (
        Application, ApplicationHandlerStop, CommandHandler, ContextTypes,
        MessageHandler, TypeHandler, filters,
    )
    HAS_TG = True
except ImportError:
    HAS_TG = False

# ============================================================================
# CONFIG
# ============================================================================
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR))
OUT_DIR = DATA_DIR / "proxies_out"
CIDR_DIR = DATA_DIR / "cidr_cache"
SETTINGS_FILE = DATA_DIR / "bot_settings.json"
for _d in (DATA_DIR, OUT_DIR, CIDR_DIR):
    _d.mkdir(parents=True, exist_ok=True)

TOKEN = os.getenv("BOT_TOKEN", "")
ALLOWED_CHATS = {x.strip() for x in os.getenv("ALLOWED_CHATS", "").split(",") if x.strip()}
ADMIN_FILE = DATA_DIR / "admins.txt"


def _load_admin_ids() -> Set[str]:
    """ADMIN_IDS from env plus one-per-line ids in admins.txt (not in the repo)."""
    ids = {x.strip() for x in os.getenv("ADMIN_IDS", "").split(",") if x.strip()}
    try:
        ids.update(line.strip() for line in ADMIN_FILE.read_text(encoding="utf-8").splitlines()
                   if line.strip())
    except OSError:
        pass
    return ids


ADMIN_IDS = _load_admin_ids()

MAX_WORKERS = max(30, int(os.getenv("MAX_WORKERS", "480")))
MAX_CHECK_CAP = max(500, int(os.getenv("MAX_CHECK_CAP", "10000")))
TOP_SHOW = max(1, int(os.getenv("TOP_SHOW", "5")))  # fastest N shown in chat; full list in file
_dw = os.getenv("DEFAULT_WORKERS", "0").strip().lower()
DEFAULT_WORKERS = 0 if _dw in ("auto", "0") else max(30, int(_dw))
FAST_MODE = os.getenv("FAST_MODE", "0").strip().lower() in ("1", "true", "yes", "on")
AUTO_CHAT_ID = os.getenv("AUTO_CHAT_ID", "").strip()
AUTO_INTERVAL_MIN = int(os.getenv("AUTO_INTERVAL_MIN", "0") or 0)

DEFAULTS = {
    "types": ["http", "socks4", "socks5"],
    "country": "all",          # "all" or "US,TR,DE"
    "elite_only": False,
    "interval_min": 0,         # 0 = no auto schedule
    "workers": DEFAULT_WORKERS,
    "max_show": int(os.getenv("DEFAULT_MAX_SHOW", "25")),
    "max_check": min(int(os.getenv("DEFAULT_MAX_CHECK", "3000")), MAX_CHECK_CAP),
}
VALID_TYPES = ("http", "socks4", "socks5")
MIXED_SOURCES: Set[str] = set()   # scheme-qualified / multi-protocol feeds
MANUAL_COOLDOWN = 120          # seconds between manual /scrape per chat
START_TS = time.time()         # process start, for /host uptime
PLAN_DISK_MB = int(os.getenv("HOST_DISK_MB", "0") or 0)  # plan disk, 0 = host view

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

APNIC = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
EXTRA_CIDR = [
    "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/{cc}.cidr",
    "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/{cc}/ipv4-aggregated.txt",
]

# (url, kind) — httpbin first: it is the only one that echoes request headers
ECHO_ENDPOINTS = [
    "http://httpbin.org/get",
    "http://ip-api.com/json",
    "https://api.ipify.org?format=json",
    "http://ifconfig.co/json",
]
LEAK_HEADERS = {
    "x-forwarded-for", "x-real-ip", "via", "forwarded", "forwarded-for",
    "x-proxy-id", "client-ip", "x-client-ip", "proxy-connection", "x-forwarded",
}

logging.basicConfig(format="%(asctime)s [%(levelname)s] %(message)s", level=logging.INFO)
logger = logging.getLogger("proxy_hub")
logging.getLogger("httpx").setLevel(logging.WARNING)

# ============================================================================
# DATA MODEL
# ============================================================================
@dataclass
class ProxyResult:
    proxy: str
    protocol: str
    latency_ms: float = 99999.0
    country: str = ""
    exit_ip: str = ""
    anonymity: str = "unknown"
    https: bool = False
    score: float = 0.0

    def line(self, with_proto: bool = False) -> str:
        return f"{self.protocol}://{self.proxy}" if with_proto else self.proxy


# ============================================================================
# PARSING
# ============================================================================
PROXY_RE = re.compile(
    r"(?:(?P<proto>https?|socks[45])://)?"
    r"(?:(?P<user>[^:@/\s<>\"']+):(?P<pass>[^@/\s<>\"']+)@)?"
    r"(?<![\d.])(?P<host>(?:\d{1,3}\.){3}\d{1,3}):(?P<port>\d{1,5})(?!\d)",
    re.I,
)
HTML_ROW_RE = re.compile(
    r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})\s*</td>\s*<td[^>]*>\s*(\d{2,5})\s*</td>", re.I
)


def _valid_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return False


def iter_proxies(text: str) -> Iterable[Tuple[str, str]]:
    """Yield (protocol_hint, proxy) — hint is '' if the line had no scheme."""
    for m in PROXY_RE.finditer(text):
        host, port = m.group("host"), int(m.group("port"))
        if not (1 <= port <= 65535) or not _valid_host(host):
            continue
        hint = (m.group("proto") or "").lower()
        hint = "http" if hint == "https" else hint
        user, pw = m.group("user"), m.group("pass")
        yield hint, (f"{user}:{pw}@{host}:{port}" if user and pw else f"{host}:{port}")
    for host, port in HTML_ROW_RE.findall(text):
        if 1 <= int(port) <= 65535 and _valid_host(host):
            yield "", f"{host}:{port}"


def parse_proxies(text: str) -> Set[str]:
    return {p for _, p in iter_proxies(text)}


# Generic JSON records: different APIs use different field names.
_IP_KEYS = ("ip", "host", "addr", "ip_address", "ipAddress", "address", "server")
_PORT_KEYS = ("port", "Port")
_PROTO_KEYS = ("protocol", "protocols", "protos", "proxy_type")


def norm_proto(value) -> Set[str]:
    """Normalise a protocol field (string or list) to our three buckets."""
    values = value if isinstance(value, (list, tuple, set)) else [value]
    out: Set[str] = set()
    for v in values:
        s = str(v or "").strip().lower()
        if not s:
            continue
        if "socks5" in s:
            out.add("socks5")
        elif "socks4" in s:
            out.add("socks4")
        elif "http" in s:
            out.add("http")
    return out


def json_typed(obj, out: Dict[str, Set[str]]) -> None:
    """Walk any JSON tree and collect typed ip:port records."""
    if isinstance(obj, dict):
        ip = next((str(obj[k]).strip() for k in _IP_KEYS
                   if isinstance(obj.get(k), str) and _valid_host(str(obj[k]).strip())), "")
        port = 0
        for k in _PORT_KEYS:
            v = obj.get(k)
            if isinstance(v, (int, str)) and str(v).isdigit() and 1 <= int(v) <= 65535:
                port = int(v)
                break
        if ip and port:
            proxy = f"{ip}:{port}"
            protos: Set[str] = set()
            for k in _PROTO_KEYS:
                if k in obj:
                    protos |= norm_proto(obj[k])
            for pt in (protos or {""}):
                out.setdefault(pt, set()).add(proxy)
        for v in obj.values():
            if isinstance(v, (dict, list)):
                json_typed(v, out)
    elif isinstance(obj, list):
        for v in obj:
            json_typed(v, out)


def fetch_typed(session: requests.Session, url: str) -> Dict[str, Set[str]]:
    """Fetch one source and return proxies grouped by protocol ('' = unknown)."""
    typed: Dict[str, Set[str]] = {}
    try:
        r = session.get(url, timeout=12, headers={"User-Agent": UA})
        if r.status_code != 200:
            return typed
        body = r.text
        if "json" in (r.headers.get("content-type") or "").lower() or body.lstrip()[:1] in "[{":
            try:
                json_typed(r.json(), typed)
                if typed:
                    return typed
            except Exception:
                pass
        for hint, p in iter_proxies(body):
            typed.setdefault(hint, set()).add(p)
    except Exception:
        pass
    return typed


# ============================================================================
# COUNTRY CIDR GATE
# ============================================================================
_range_cache: Dict[str, Tuple[List[int], List[int]]] = {}
_cache_lock = threading.Lock()


def _merge_ranges(ranges: List[Tuple[int, int]]) -> Tuple[List[int], List[int]]:
    ranges.sort()
    starts: List[int] = []
    ends: List[int] = []
    for s, e in ranges:
        if ends and s <= ends[-1] + 1:
            ends[-1] = max(ends[-1], e)
        else:
            starts.append(s)
            ends.append(e)
    return starts, ends


def load_country_ranges(cc: str, force: bool = False) -> Tuple[List[int], List[int]]:
    """Return merged (starts, ends). Empty lists = no data (gate disabled)."""
    cc = cc.upper()
    with _cache_lock:
        if cc in _range_cache and not force:
            return _range_cache[cc]

    cache_file = CIDR_DIR / f"{cc.lower()}.txt"
    nets: Set[str] = set()
    if cache_file.exists() and not force:
        nets = {l.split()[0] for l in cache_file.read_text().splitlines()
                if l.strip() and not l.startswith("#")}

    if not nets:
        logger.info("fetching CIDR data for %s ...", cc)
        for tmpl in EXTRA_CIDR:
            try:
                r = requests.get(tmpl.format(cc=cc.lower()), timeout=25, headers={"User-Agent": UA})
                if r.status_code == 200:
                    for line in r.text.splitlines():
                        line = line.strip()
                        if line and not line.startswith("#") and "/" in line:
                            nets.add(line.split()[0])
            except Exception:
                pass
        if not nets:  # fallback: APNIC delegation file (only covers APNIC countries)
            try:
                r = requests.get(APNIC, timeout=90, headers={"User-Agent": UA})
                for line in r.text.splitlines():
                    p = line.split("|")
                    if len(p) >= 5 and p[1] == cc and p[2] == "ipv4":
                        first = ipaddress.IPv4Address(p[3])
                        last = ipaddress.IPv4Address(int(first) + int(p[4]) - 1)
                        for n in ipaddress.summarize_address_range(first, last):
                            nets.add(str(n))
            except Exception as e:
                logger.warning("apnic failed: %s", e)
        if nets:
            cache_file.write_text("\n".join(sorted(nets)))

    ranges: List[Tuple[int, int]] = []
    for n in nets:
        try:
            net = ipaddress.ip_network(n, strict=False)
            ranges.append((int(net.network_address), int(net.broadcast_address)))
        except ValueError:
            pass
    merged = _merge_ranges(ranges)
    with _cache_lock:
        _range_cache[cc] = merged
    if not merged[0]:
        logger.warning("no CIDR data for %s — gate disabled for it", cc)
    return merged


def build_gate(countries: List[str], force: bool = False) -> Optional[Callable[[str], bool]]:
    """Union gate for several countries. None if 'all' or any country lacks data."""
    if not countries or "ALL" in countries:
        return None
    all_ranges: List[Tuple[int, int]] = []
    for cc in countries:
        starts, ends = load_country_ranges(cc, force)
        if not starts:
            return None
        all_ranges += list(zip(starts, ends))
    starts, ends = _merge_ranges(all_ranges)

    def gate(ip: str) -> bool:
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return False
        i = bisect.bisect_right(starts, n) - 1
        return i >= 0 and n <= ends[i]

    return gate


# ============================================================================
# SOURCES
# ============================================================================
def build_sources(countries: List[str]) -> Dict[str, List[str]]:
    ccs = [c for c in countries if c != "ALL"]
    gh = "https://raw.githubusercontent.com/"

    def api_variants(make: Callable[[Optional[str]], str]) -> List[str]:
        return [make(c) for c in ccs] if ccs else [make(None)]

    def proxyscrape(proto):
        return api_variants(lambda c: "https://api.proxyscrape.com/v2/?request=displayproxies"
                            f"&protocol={proto}&timeout=10000" + (f"&country={c}" if c else ""))

    def pld(proto):
        return api_variants(lambda c: f"https://www.proxy-list.download/api/v1/get?type={proto}"
                            + (f"&country={c}" if c else ""))

    def geonode(proto, pages):
        out = []
        for c in (ccs or [None]):
            for pg in range(1, pages + 1):
                out.append("https://proxylist.geonode.com/api/proxy-list?limit=500"
                           f"&page={pg}&sort_by=lastChecked&sort_type=desc&protocols={proto}"
                           + (f"&country={c}" if c else ""))
        return out

    def proxyscrape_v4(proto):
        return ["https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies"
                f"&protocol={proto}&proxy_format=ipport&format=text"]

    # Multi-protocol feeds. Scheme-qualified lines are routed to the right
    # protocol; each URL is fetched once per scrape and shared by all buckets.
    mixed = [
        "https://proxy-scraper.de/all.txt",
        "https://proxy-scraper.de/stable.txt",
        "https://maximilianfeix/free-proxy-list/main/stable.txt",
        "https://maximilianfeix/free-proxy-list/main/elite.txt",
        "https://fineproxy.org/data/free-proxies/all.json",
        "https://proxylister.com/api/v1/proxies?limit=500",
        "https://roundproxies.com/api/get-free-proxies/",
        "https://litport.net/api/free-proxy",
        "https://papi.proxiware.com/proxies",
    ] + [f"https://freeproxydb.com/api/proxy/search?country=&protocol=http,socks4,socks5"
         f"&anonymity=&speed=0,60&https=1&page_index={pg}&page_size=100" for pg in (1, 2, 3, 4)]
    MIXED_SOURCES.clear()
    MIXED_SOURCES.update(mixed)

    # Curated fast sources from the 358-source catalog (probed 2026-12-06):
    # checked/protocol-tagged lists only; huge untagged dumps are skipped.
    catalog_http = [
        gh + p for p in (
            "trio666/proxy-checker/main/http.txt",
            "noctiro/getproxy/master/file/http_with_protocol.txt",
            "Riyoway/Proxies/master/http.txt",
            "dpangestuw/Free-PROXY/main/http_proxies.txt",
            "litportnet/free-proxy-list/main/proxies/http.txt",
            "elliottophellia/proxylist/master/results/http/global/http_checked.txt",
            "Argh94/Proxy-List/main/HTTP.txt",
            "Ch4120N/Ch4120N-Proxy-List/master/proxies/http.txt",
            "IPParrot/proxy_ips/main/proxies/http.txt",
            "proxy-free/free-proxy-list/main/http.txt",
            "xyzs996/free-proxy-health-list/main/http.txt",
            "Tianndev/free-proxy/main/proxy/http.txt",
            "TuanMinPay/live-proxy/master/http.txt",
            "nguyenduytan/NDT-Proxy-Scraper/main/http.txt",
            "mauricegift/free-proxies/master/files/http.json",
            "proxygenerator1/ProxyGenerator/main/ForAnonymity/elite/http.txt",
            "NikolaiT/free-proxy-list/main/proxies/http_working.txt",
            "stormsia/proxy-list/main/http.txt",
            "komutan234/Proxy-List-Free/main/proxies/http.txt",
            "b4mbo-o/Check-Free-Proxy/main/alive_http.txt",
            "SevenworksDev/proxy-list/main/proxies/https.txt",
        )
    ] + ["https://proxyspace.pro/http.txt",
         "https://proxyspace.pro/https.txt"]
    catalog_socks4 = [
        gh + p for p in (
            "trio666/proxy-checker/main/socks4.txt",
            "noctiro/getproxy/master/file/socks4_with_protocol.txt",
            "Riyoway/Proxies/master/socks4.txt",
            "dpangestuw/Free-PROXY/main/socks4_proxies.txt",
            "litportnet/free-proxy-list/main/proxies/socks4.txt",
            "elliottophellia/proxylist/master/results/socks4/global/socks4_checked.txt",
            "Argh94/Proxy-List/main/SOCKS4.txt",
            "Ch4120N/Ch4120N-Proxy-List/master/proxies/socks4.txt",
            "IPParrot/proxy_ips/main/proxies/socks4.txt",
            "proxy-free/free-proxy-list/main/socks4.txt",
            "xyzs996/free-proxy-health-list/main/socks4.txt",
            "Tianndev/free-proxy/main/proxy/socks4.txt",
            "TuanMinPay/live-proxy/master/socks4.txt",
            "nguyenduytan/NDT-Proxy-Scraper/main/socks4.txt",
            "mauricegift/free-proxies/master/files/socks4.json",
            "proxygenerator1/ProxyGenerator/main/ForAnonymity/elite/socks4.txt",
            "NikolaiT/free-proxy-list/main/proxies/socks4_working.txt",
            "komutan234/Proxy-List-Free/main/proxies/socks4.txt",
            "b4mbo-o/Check-Free-Proxy/main/alive_socks4.txt",
        )
    ] + ["https://proxyspace.pro/socks4.txt"]
    catalog_socks5 = [
        gh + p for p in (
            "trio666/proxy-checker/main/socks5.txt",
            "noctiro/getproxy/master/file/socks5_with_protocol.txt",
            "Riyoway/Proxies/master/socks5.txt",
            "dpangestuw/Free-PROXY/main/socks5_proxies.txt",
            "litportnet/free-proxy-list/main/proxies/socks5.txt",
            "elliottophellia/proxylist/master/results/socks5/global/socks5_checked.txt",
            "Argh94/Proxy-List/main/SOCKS5.txt",
            "Ch4120N/Ch4120N-Proxy-List/master/proxies/socks5.txt",
            "IPParrot/proxy_ips/main/proxies/socks5.txt",
            "proxy-free/free-proxy-list/main/socks5.txt",
            "xyzs996/free-proxy-health-list/main/socks5.txt",
            "Tianndev/free-proxy/main/proxy/socks5.txt",
            "TuanMinPay/live-proxy/master/socks5.txt",
            "nguyenduytan/NDT-Proxy-Scraper/main/socks5.txt",
            "mauricegift/free-proxies/master/files/socks5.json",
            "proxygenerator1/ProxyGenerator/main/ForAnonymity/elite/socks5.txt",
            "NikolaiT/free-proxy-list/main/proxies/socks5_working.txt",
            "stormsia/proxy-list/main/socks5.txt",
            "komutan234/Proxy-List-Free/main/proxies/socks5.txt",
            "b4mbo-o/Check-Free-Proxy/main/alive_socks5.txt",
        )
    ] + ["https://proxyspace.pro/socks5.txt"]
    catalog_mixed = [
        gh + p for p in (
            "CB-X2-Jun/proxy-lists/main/proxy.txt",
            "Pxys-io/DailyProxyList/master/working_proxies.txt",
            "Bes-js/public-proxy-list/main/proxies.txt",
            "rianilham28/proxian/main/out/proxies.txt",
            "BlacKSnowDot0/Proxy-Pulse/main/all.txt",
            "Thordata/awesome-free-proxy-list/main/docs/data/links/all.txt",
            "morawskidotmy/youtube-proxies/main/youtube-proxies.txt",
        )
    ]
    MIXED_SOURCES.update(catalog_mixed)

    http = (
        proxyscrape("http") + geonode("http", 3) + pld("http") + proxyscrape_v4("http")
        + [gh + p for p in (
            "monosans/proxy-list/main/proxies/http.txt",
            "TheSpeedX/PROXY-List/master/http.txt",
            "proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
            "proxmint/free-proxy-list/main/proxies/http.txt",
            "proxio-io/proxy-list/main/http.txt",
            "VPSLabCloud/VPSLab-Free-Proxy-List/main/http_all.txt",
            "mmpx12/proxy-list/master/http.txt",
            "roosterkid/openproxylist/main/HTTPS_RAW.txt",
            "ShiftyTR/Proxy-List/master/http.txt",
            "clarketm/proxy-list/master/proxy-list-raw.txt",
            "Zaeem20/FREE_PROXIES_LIST/master/http.txt",
            "prxchk/proxy-list/main/http.txt",
            "rdavydov/proxy-list/main/proxies/http.txt",
            "officialputuid/KangProxy/KangProxy/http/http.txt",
            "ALIILAPRO/Proxy/main/http.txt",
            "sunny9577/proxy-scraper/master/proxies.txt",
            "jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
            "MuRongPIG/Proxy-Master/main/http.txt",
            "Anonym0usWork1221/Free-Proxies/main/proxy_files/http_proxies.txt",
            "maximilianfeix/free-proxy-list/main/http.txt",
            "vakhov/fresh-proxy-list/master/http.txt",
            "B4RC0DE-TM/proxy-list/main/HTTP.txt",
            "TheSpeedX/SOCKS-List/master/http.txt",
            "ErcinDedeoglu/proxies/main/proxies/http.txt",
            "ErcinDedeoglu/proxies/main/proxies/https.txt",
            "proxy4parsing/proxy-list/main/http.txt",
            "Vann-Dev/proxy-list/main/proxies/http.txt",
            "Vann-Dev/proxy-list/main/proxies/https.txt",
            "r00tee/Proxy-List/main/Https.txt",
            "dpangestuw/Free-Proxy/main/http_proxies.txt",
            "jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt",
            "sunny9577/proxy-scraper/master/generated/http_proxies.txt",
            "zloi-user/hideip.me/main/http.txt",
            "zloi-user/hideip.me/main/https.txt",
            "iplocate/free-proxy-list/main/protocols/http.txt",
            "mmpx12/proxy-list/master/https.txt",
            "ShiftyTR/Proxy-List/master/https.txt",
            "claude89757/free_https_proxies/main/https_proxies.txt",
        )]
        + ["https://api.proxyscrape.com/?request=displayproxies&proxytype=http&timeout=10000",
           "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=5000"
           "&country=all&ssl=yes&anonymity=elite",
           "https://www.proxy-list.download/api/v1/get?type=https",
           "https://www.proxy-list.download/api/v1/get?type=http&anon=elite",
           "https://api.openproxylist.xyz/http.txt"]
        + ["https://free-proxy-list.net/", "https://www.sslproxies.org/",
           "https://www.us-proxy.org/", "https://spys.me/proxy.txt",
           "https://proxy-scraper.de/http.txt",
           "https://proxy-scraper.de/https.txt",
           "https://cdn.jsdelivr.net/gh/databay-labs/free-proxy-list@HEAD/http.txt",
           "https://cdn.jsdelivr.net/gh/databay-labs/free-proxy-list@HEAD/https.txt",
           "https://hproxy.com/api/proxy-list?format=txt&protocol=http",
           "https://freeproxyhub.com/api/v1/proxies?protocol=http&format=txt&download=1",
           "https://api.proxora.io/api/tools/free-proxies?format=txt&per_page=500&protocol=http",
           "https://raw.githubusercontent.com/MuhammadUsamaMX/Free-Proxy-Hunter/main/proxies/http.txt",
           "https://raw.githubusercontent.com/MuhammadUsamaMX/Free-Proxy-Hunter/main/proxies/https.txt",
           "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/http/data.txt",
           "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/https/data.txt"]
        + catalog_http + mixed + catalog_mixed
    )
    socks4 = (
        proxyscrape("socks4") + geonode("socks4", 2) + pld("socks4") + proxyscrape_v4("socks4")
        + [gh + p for p in (
            "monosans/proxy-list/main/proxies/socks4.txt",
            "TheSpeedX/PROXY-List/master/socks4.txt",
            "proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt",
            "proxio-io/proxy-list/main/socks4.txt",
            "VPSLabCloud/VPSLab-Free-Proxy-List/main/socks4_all.txt",
            "mmpx12/proxy-list/master/socks4.txt",
            "roosterkid/openproxylist/main/SOCKS4_RAW.txt",
            "prxchk/proxy-list/main/socks4.txt",
            "officialputuid/KangProxy/KangProxy/socks4/socks4.txt",
            "Anonym0usWork1221/Free-Proxies/main/proxy_files/socks4_proxies.txt",
            "maximilianfeix/free-proxy-list/main/socks4.txt",
            "ShiftyTR/Proxy-List/master/socks4.txt",
            "ALIILAPRO/Proxy/main/socks4.txt",
            "vakhov/fresh-proxy-list/master/socks4.txt",
            "B4RC0DE-TM/proxy-list/main/SOCKS4.txt",
            "MuRongPIG/Proxy-Master/main/socks4.txt",
            "ErcinDedeoglu/proxies/main/proxies/socks4.txt",
            "Vann-Dev/proxy-list/main/proxies/socks4.txt",
            "r00tee/Proxy-List/main/Socks4.txt",
            "dpangestuw/Free-Proxy/main/socks4_proxies.txt",
            "TheSpeedX/SOCKS-List/master/socks4.txt",
            "zloi-user/hideip.me/main/socks4.txt",
            "iplocate/free-proxy-list/main/protocols/socks4.txt",
            "Zaeem20/FREE_PROXIES_LIST/master/socks4.txt",
        )]
        + ["https://api.proxyscrape.com/?request=displayproxies&proxytype=socks4&timeout=10000",
           "https://api.openproxylist.xyz/socks4.txt",
           "https://proxy-scraper.de/socks4.txt",
           "https://cdn.jsdelivr.net/gh/databay-labs/free-proxy-list@HEAD/socks4.txt",
           "https://hproxy.com/api/proxy-list?format=txt&protocol=socks4",
           "https://freeproxyhub.com/api/v1/proxies?protocol=socks4&format=txt&download=1",
           "https://api.proxora.io/api/tools/free-proxies?format=txt&per_page=500&protocol=socks4",
           "https://raw.githubusercontent.com/MuhammadUsamaMX/Free-Proxy-Hunter/main/proxies/socks4.txt",
           "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/socks4/data.txt"]
        + catalog_socks4 + mixed + catalog_mixed
    )
    socks5 = (
        proxyscrape("socks5") + geonode("socks5", 2) + pld("socks5") + proxyscrape_v4("socks5")
        + [gh + p for p in (
            "monosans/proxy-list/main/proxies/socks5.txt",
            "TheSpeedX/PROXY-List/master/socks5.txt",
            "proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
            "hookzof/socks5_list/master/proxy.txt",
            "proxio-io/proxy-list/main/socks5.txt",
            "VPSLabCloud/VPSLab-Free-Proxy-List/main/socks5_all.txt",
            "mmpx12/proxy-list/master/socks5.txt",
            "roosterkid/openproxylist/main/SOCKS5_RAW.txt",
            "prxchk/proxy-list/main/socks5.txt",
            "ALIILAPRO/Proxy/main/socks5.txt",
            "officialputuid/KangProxy/KangProxy/socks5/socks5.txt",
            "jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt",
            "Anonym0usWork1221/Free-Proxies/main/proxy_files/socks5_proxies.txt",
            "maximilianfeix/free-proxy-list/main/socks5.txt",
            "vakhov/fresh-proxy-list/master/socks5.txt",
            "B4RC0DE-TM/proxy-list/main/SOCKS5.txt",
            "MuRongPIG/Proxy-Master/main/socks5.txt",
            "ErcinDedeoglu/proxies/main/proxies/socks5.txt",
            "Vann-Dev/proxy-list/main/proxies/socks5.txt",
            "r00tee/Proxy-List/main/Socks5.txt",
            "dpangestuw/Free-Proxy/main/socks5_proxies.txt",
            "TheSpeedX/SOCKS-List/master/socks5.txt",
            "iplocate/free-proxy-list/main/protocols/socks5.txt",
            "rdavydov/proxy-list/main/proxies/socks5.txt",
            "zloi-user/hideip.me/main/socks5.txt",
            "Zaeem20/FREE_PROXIES_LIST/master/socks5.txt",
        )]
        + ["https://api.proxyscrape.com/?request=displayproxies&proxytype=socks5&timeout=10000",
           "https://api.openproxylist.xyz/socks5.txt",
           "https://proxy-scraper.de/socks5.txt",
           "https://cdn.jsdelivr.net/gh/databay-labs/free-proxy-list@HEAD/socks5.txt",
           "https://hproxy.com/api/proxy-list?format=txt&protocol=socks5",
           "https://freeproxyhub.com/api/v1/proxies?protocol=socks5&format=txt&download=1",
           "https://api.proxora.io/api/tools/free-proxies?format=txt&per_page=500&protocol=socks5",
           "https://raw.githubusercontent.com/MuhammadUsamaMX/Free-Proxy-Hunter/main/proxies/socks5.txt",
           "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/socks5/data.txt"]
        + catalog_socks5 + mixed + catalog_mixed
    )
    return {"http": http, "socks4": socks4, "socks5": socks5}


# ============================================================================
# VERIFICATION
# ============================================================================
_real_ip_cache: Optional[str] = None
_real_ip_lock = threading.Lock()


def real_ip() -> str:
    global _real_ip_cache
    with _real_ip_lock:
        if _real_ip_cache is None:
            try:
                _real_ip_cache = requests.get("https://api.ipify.org", timeout=8).text.strip()
            except Exception:
                _real_ip_cache = ""
        return _real_ip_cache


def tcp_alive(proxy: str, timeout: float = 2.0) -> bool:
    host, port = proxy.rsplit("@", 1)[-1].rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def proxy_dict(ptype: str, proxy: str) -> Dict[str, str]:
    scheme = "socks5h" if ptype == "socks5" else ptype
    url = f"{scheme}://{proxy}"
    return {"http": url, "https": url}


def classify_anonymity(headers: Dict[str, str], origin: str, my_ip: str) -> str:
    blob = " ".join(headers.values()) + " " + origin
    if my_ip and my_ip in blob:
        return "transparent"
    if any(h in headers for h in LEAK_HEADERS) or "," in origin:
        return "anonymous"
    return "elite"


def compute_score(r: ProxyResult) -> float:
    lat = max(0.0, 3000 - r.latency_ms) / 30.0
    anon = {"elite": 40, "anonymous": 20, "transparent": 0}.get(r.anonymity, 5)
    return round(lat + anon + (15 if r.https else 0), 1)


def verify_one(ptype: str, proxy: str, timeout: float = 8.0) -> Optional[ProxyResult]:
    if FAST_MODE:
        timeout = min(timeout, 4.0)
    proxies = proxy_dict(ptype, proxy)
    res = ProxyResult(proxy=proxy, protocol=ptype)
    headers_seen: Dict[str, str] = {}
    have_headers = False
    origin = ""

    # Bound the total time spent per candidate. Dead-but-open proxies used to
    # burn up to 4 × 6 s across the echo endpoints; this caps the tail while
    # still trying all endpoints when they answer quickly.
    deadline = time.monotonic() + (5.0 if FAST_MODE else 60.0)
    for url in ECHO_ENDPOINTS:
        left = deadline - time.monotonic()
        if left <= 0.5:
            break
        t0 = time.perf_counter()
        try:
            r = requests.get(url, proxies=proxies, timeout=min(timeout, left),
                             headers={"User-Agent": UA}, allow_redirects=False)
            if r.status_code != 200:
                continue
            data = r.json()
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        raw = next((str(data[k]) for k in ("origin", "query", "ip") if data.get(k)), "")
        exit_ip = raw.split(",")[0].strip()
        try:
            ipaddress.ip_address(exit_ip)
        except ValueError:
            continue
        res.latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        res.exit_ip, origin = exit_ip, raw
        for k in ("countryCode", "country_iso", "country_code"):
            v = str(data.get(k) or "")
            if len(v) == 2 and v.isalpha():
                res.country = v.upper()
                break
        if isinstance(data.get("headers"), dict):
            headers_seen = {k.lower(): str(v) for k, v in data["headers"].items()}
            have_headers = True
        break

    if not res.exit_ip:
        return None

    res.anonymity = classify_anonymity(headers_seen, origin, real_ip()) if have_headers else "unknown"

    if not FAST_MODE:
        try:
            res.https = requests.get("https://httpbin.org/ip", proxies=proxies, timeout=timeout + 2,
                                     headers={"User-Agent": UA}).status_code == 200
        except Exception:
            res.https = False

    res.score = compute_score(res)
    return res


def geolocate(results: List[ProxyResult]) -> None:
    """Fill missing countries via ip-api batch endpoint (100 IPs / request, 15 req/min)."""
    ips = sorted({r.exit_ip for r in results if not r.country and r.exit_ip})
    mapping: Dict[str, str] = {}
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        for attempt in range(2):
            try:
                resp = requests.post("http://ip-api.com/batch?fields=query,countryCode",
                                     json=chunk, timeout=20)
                if resp.status_code == 429:
                    time.sleep(int(resp.headers.get("X-Ttl", "15")) + 1)
                    continue
                for row in resp.json():
                    if row.get("countryCode"):
                        mapping[row["query"]] = row["countryCode"].upper()
                break
            except Exception:
                break
        time.sleep(4.2)
    for r in results:
        if not r.country:
            r.country = mapping.get(r.exit_ip, "")


# ============================================================================
# SCRAPE PIPELINE
# ============================================================================
def parse_countries(value) -> List[str]:
    if isinstance(value, (list, tuple)):
        value = ",".join(value)
    ccs = [c.strip().upper() for c in re.split(r"[,\s]+", str(value or "all")) if c.strip()]
    return ["ALL"] if not ccs or "ALL" in ccs else ccs


def _verify_pool(items: List[Tuple[str, str]], workers: int, desc: str,
                 fn: Callable[[Tuple[str, str]], Optional[ProxyResult]]) -> List[ProxyResult]:
    live: List[ProxyResult] = []
    with ThreadPoolExecutor(max_workers=max(10, min(workers, thread_budget()))) as ex:
        futs = [ex.submit(fn, it) for it in items]
        it = as_completed(futs)
        if HAS_TQDM and sys.stdout.isatty():
            it = tqdm(it, total=len(futs), desc=desc, unit="p", leave=False)
        for fut in it:
            try:
                r = fut.result()
            except Exception:
                r = None
            if r:
                live.append(r)
    return live


def tcp_filter(proxies: List[str], workers: int) -> List[str]:
    with ThreadPoolExecutor(max_workers=max(10, min(workers, thread_budget()))) as ex:
        flags = list(ex.map(tcp_alive, proxies))
    return [p for p, ok in zip(proxies, flags) if ok]


def finalize(live: List[ProxyResult], countries: List[str], elite_only: bool) -> List[ProxyResult]:
    geolocate(live)
    out = []
    for r in live:
        if "ALL" not in countries and r.country and r.country not in countries:
            continue
        if elite_only and r.anonymity != "elite":
            continue
        out.append(r)
    out.sort(key=lambda r: r.latency_ms)
    return out


def run_scrape(types: List[str], countries: List[str], elite_only: bool = False,
               workers: int = 200, max_check: int = 8000, do_verify: bool = True,
               refresh_cidrs: bool = False) -> Dict[str, List[ProxyResult]]:
    countries = parse_countries(countries)
    session = requests.Session()
    # The source fetch phase runs up to 96 threads against a handful of hosts
    # (mostly raw.githubusercontent.com); the default pool of 10 would discard
    # healthy connections and flood bot.log with warnings.
    adapter = requests.adapters.HTTPAdapter(pool_connections=64, pool_maxsize=96, max_retries=0)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": UA})
    sources = build_sources(countries)
    gate = build_gate(countries, force=refresh_cidrs)
    results: Dict[str, List[ProxyResult]] = {t: [] for t in types}

    active: List[str] = []
    for ptype in types:
        if ptype in ("socks4", "socks5") and not HAS_SOCKS:
            logger.warning("PySocks missing — skipping %s (pip install pysocks)", ptype)
            continue
        active.append(ptype)
    if not active:
        return results

    # Fetch every unique source once. Multi-protocol feeds are fetched a single
    # time and their scheme/JSON protocol tags are shared by all three buckets.
    unique_urls = list(dict.fromkeys(u for t in active for u in sources.get(t, [])))
    typed_by_url: Dict[str, Dict[str, Set[str]]] = {}
    with ThreadPoolExecutor(max_workers=min(128, max(16, len(unique_urls)))) as ex:
        futs = {ex.submit(fetch_typed, session, u): u for u in unique_urls}
        for fut in as_completed(futs):
            url = futs[fut]
            typed = fut.result()
            typed_by_url[url] = typed
            logger.debug("[%5d] %s", sum(len(v) for v in typed.values()), url)

    per_source: Dict[str, List[Set[str]]] = {t: [] for t in active}
    for ptype in active:
        for url in sources.get(ptype, []):
            typed = typed_by_url.get(url) or {}
            got = set(typed.get(ptype, ()))
            if url not in MIXED_SOURCES:
                got |= typed.get("", set())
            if got:
                per_source[ptype].append(got)

    candidates: Dict[str, List[str]] = {}
    for ptype in active:
        sets = per_source[ptype]
        collected = set().union(*sets) if sets else set()
        logger.info("[%s] raw unique: %d", ptype, len(collected))

        # Fair-share sampling: one huge stale list must not crowd out the
        # smaller fresh ones. Every source contributes an equal slice.
        per_cap = max(40, max_check // max(1, len(sources.get(ptype, [])))) if max_check > 0 else 0
        seen: Set[str] = set()
        picked: List[str] = []
        for got in sets:
            items = list(got)
            random.shuffle(items)
            if per_cap:
                items = items[:per_cap]
            for p in items:
                if p not in seen:
                    seen.add(p)
                    picked.append(p)
        if max_check > 0 and len(picked) < max_check:
            rest = [p for p in collected if p not in seen]
            random.shuffle(rest)
            picked.extend(rest[:max_check - len(picked)])
        logger.info("[%s] fair pool: %d from %d sources", ptype, len(picked), len(sets))

        cand = [p for p in picked if gate is None or gate(p.rsplit("@", 1)[-1].split(":")[0])]
        if gate:
            logger.info("[%s] country gate: %d", ptype, len(cand))
        random.shuffle(cand)
        if max_check > 0:
            cand = cand[:max_check]
        candidates[ptype] = cand

    if not do_verify:
        for ptype in active:
            results[ptype] = [ProxyResult(proxy=p, protocol=ptype) for p in candidates[ptype]]
        return results

    # TCP-precheck all protocols in one pass, then verify everything in a single
    # shared pool. The ports stay saturated the whole run and one protocol's
    # slow tail no longer blocks the next protocol from starting.
    unique = list(dict.fromkeys(p for t in active for p in candidates[t]))
    alive = set(tcp_filter(unique, workers))
    logger.info("tcp-alive: %d/%d unique endpoints", len(alive), len(unique))

    queue = [(t, p) for t in active for p in candidates[t] if p in alive]
    logger.info("verify queue: %d", len(queue))
    live = _verify_pool(queue, workers, "verify all", lambda it: verify_one(*it))
    geolocate(live)

    for ptype in active:
        out = []
        for r in live:
            if r.protocol != ptype:
                continue
            if "ALL" not in countries and r.country and r.country not in countries:
                continue
            if elite_only and r.anonymity != "elite":
                continue
            out.append(r)
        out.sort(key=lambda r: r.latency_ms)
        results[ptype] = out
        logger.info("[%s] live: %d", ptype, len(out))
    return results


def check_list(items: Dict[str, str], workers: int = 150, elite_only: bool = False,
               max_items: int = 5000) -> Dict[str, List[ProxyResult]]:
    """items: proxy -> protocol hint ('' = unknown, try http/socks5/socks4)."""
    proxies = list(items)[:max_items]
    proxies = tcp_filter(proxies, workers)
    order = ["http"] + (["socks5", "socks4"] if HAS_SOCKS else [])

    def try_all(proxy: str) -> Optional[ProxyResult]:
        hint = items.get(proxy, "")
        for pt in ([hint] if hint in VALID_TYPES else order):
            if pt in ("socks4", "socks5") and not HAS_SOCKS:
                continue
            r = verify_one(pt, proxy)
            if r:
                return r
        return None

    live = _verify_pool([(p, p) for p in proxies], workers, "check", lambda it: try_all(it[0]))
    live = finalize(live, ["ALL"], elite_only)
    out: Dict[str, List[ProxyResult]] = {}
    for r in live:
        out.setdefault(r.protocol, []).append(r)
    return out


# ============================================================================
# FORMATTING
# ============================================================================
TITLES = {"http": "HTTP Proxies", "socks4": "SOCKS4 Proxies", "socks5": "SOCKS5 Proxies"}


def flag(cc: str) -> str:
    if len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())
    return "🌐"


def format_type_message(ptype: str, proxies: List[ProxyResult], max_show: int = TOP_SHOW,
                        label: str = "") -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    n = len(proxies)
    lines = [f"🔥 <b>{TITLES.get(ptype, ptype.upper())}</b> 🔥", "",
             f"📊 Number: <b>{n}</b> proxies", "✅ All tested and verified",
             "🏓 Sorted by ping", "", f"🕒 {now} UTC"]
    if label:
        lines.append(label)
    if n == 0:
        lines.append("\nNo live proxies this run.")
        return "\n".join(lines)
    lines.append("")
    for p in proxies[:max_show]:
        elite = "🛡" if p.anonymity == "elite" else ""
        lines.append(f"<code>{html.escape(p.proxy)}</code> {p.latency_ms:.0f}ms {flag(p.country)}{elite}")
    if n > max_show:
        lines.append(f"\n… +{n - max_show} more in the attached file")
    return "\n".join(lines)


def build_txt(ptype: str, proxies: List[ProxyResult]) -> bytes:
    head = (f"# {ptype.upper()} — sorted by ping (fastest first)\n"
            f"# {datetime.now(timezone.utc).isoformat()}\n# Count: {len(proxies)}\n\n")
    return (head + "\n".join(p.proxy for p in proxies) + "\n").encode()


# ============================================================================
# FILE OUTPUT (CLI)
# ============================================================================
def write_outputs(results: Dict[str, List[ProxyResult]]) -> None:
    buckets: Dict[str, List[str]] = {}

    def add(name: str, line: str):
        buckets.setdefault(name, []).append(line)

    flat: List[ProxyResult] = []
    for ptype, lst in results.items():
        for r in lst:
            flat.append(r)
            cc = (r.country or "xx").lower()
            add(f"all_{ptype}.txt", r.line())
            add("all_all.txt", r.line(True))
            add(f"{cc}_{ptype}.txt", r.line())
            add(f"{cc}_all.txt", r.line(True))
            if r.anonymity == "elite":
                add(f"elite_{ptype}.txt", r.line())
                add("elite_all.txt", r.line(True))
    for old in OUT_DIR.glob("*.txt"):
        old.unlink()
    for name, lines in buckets.items():
        (OUT_DIR / name).write_text("\n".join(sorted(set(lines))) + "\n", encoding="utf-8")

    best = sorted(flat, key=lambda r: (-r.score, r.latency_ms))
    (OUT_DIR / "metadata.json").write_text(
        json.dumps([asdict(r) for r in best], indent=2, ensure_ascii=False), encoding="utf-8")
    with (OUT_DIR / "ranked_best.txt").open("w", encoding="utf-8") as f:
        f.write("# protocol://proxy\tscore\tlatency_ms\tcountry\tanonymity\thttps\n")
        for r in best:
            f.write(f"{r.line(True)}\t{r.score:.1f}\t{r.latency_ms:.0f}\t{r.country}\t{r.anonymity}\t{r.https}\n")


def print_summary(results: Dict[str, List[ProxyResult]]) -> None:
    print("\n" + "=" * 60)
    for t, lst in results.items():
        el = sum(1 for r in lst if r.anonymity == "elite")
        print(f"  {t:<7} live: {len(lst):>5}   elite: {el:>5}")
    print(f"  output: {OUT_DIR}")
    print("=" * 60)


# ============================================================================
# TELEGRAM — plain HTTP helpers (used by --once, no PTB needed)
# ============================================================================
def tg_http(method: str, data: dict, files: Optional[dict] = None) -> None:
    try:
        r = requests.post(f"https://api.telegram.org/bot{TOKEN}/{method}",
                          data=data, files=files, timeout=60)
        if r.status_code != 200:
            logger.warning("telegram %s -> %s %s", method, r.status_code, r.text[:200])
    except Exception as e:
        logger.warning("telegram %s failed: %s", method, e)


def post_results_http(chat_id: str, results: Dict[str, List[ProxyResult]], cfg: dict, label: str = "") -> None:
    total = sum(len(v) for v in results.values())
    tg_http("sendMessage", {"chat_id": chat_id, "parse_mode": "HTML",
                            "text": f"✅ Finished — <b>{total}</b> live proxies"})
    for ptype, lst in results.items():
        tg_http("sendMessage", {"chat_id": chat_id, "parse_mode": "HTML",
                                "text": format_type_message(ptype, lst, TOP_SHOW, label)})
        if lst:
            tg_http("sendDocument", {"chat_id": chat_id, "caption": f"{ptype.upper()} — sorted by ping ({len(lst)})"},
                    {"document": (f"{ptype}_sorted_by_ping.txt", build_txt(ptype, lst))})


# ============================================================================
# TELEGRAM BOT
# ============================================================================
def load_settings() -> Dict[str, dict]:
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_settings() -> None:
    try:
        SETTINGS_FILE.write_text(json.dumps(SETTINGS, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as e:
        logger.warning("cannot save settings: %s", e)


SETTINGS: Dict[str, dict] = load_settings()


def _cgroup_text(path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except Exception:
        return ""


def auto_workers() -> int:
    """Pick the highest safe thread count for this container."""
    mem_mb = 0.0
    for path in ("/sys/fs/cgroup/memory.max",
                 "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        raw = _cgroup_text(path)
        if raw.isdigit():
            n = int(raw)
            if n < (1 << 60):  # ignore cgroup v1's "unlimited" sentinel
                mem_mb = n / (1024 * 1024)
                break
    if not mem_mb:
        try:
            mem_mb = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / (1024 * 1024)
        except (ValueError, OSError, AttributeError):
            mem_mb = 512.0

    cpu = 0.0
    raw = _cgroup_text("/sys/fs/cgroup/cpu.max")
    if raw:
        parts = raw.split()
        if len(parts) == 2 and parts[0].isdigit() and int(parts[1]) > 0:
            cpu = int(parts[0]) / int(parts[1])
    if not cpu:
        quota = _cgroup_text("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
        period = _cgroup_text("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
        if quota.isdigit() and period.isdigit() and int(quota) > 0 and int(period) > 0:
            cpu = int(quota) / int(period)
    if not cpu:
        cpu = float(os.cpu_count() or 1)

    # ~6 MB of RAM per active verifier; ~800 I/O-bound threads per full core.
    by_mem = int(mem_mb / 6.0)
    by_cpu = int(cpu * 800)
    n = min(by_mem, by_cpu)
    # Never exceed the container's task limit (threads + processes); keep 32
    # pids free for Telegram, logging, and transient Python threads.
    pids = pids_limit()
    if pids:
        n = min(n, max(30, pids - 32))
    return max(30, min(n, MAX_WORKERS))


# ---- hosting specs / live usage (cgroup v2 + v1) ----------------------------

def _read_first(*paths: str) -> str:
    for path in paths:
        try:
            return Path(path).read_text().strip()
        except Exception:
            continue
    return ""


def host_cpu_quota() -> float:
    """CPU limit in cores, e.g. 1.25 for 125%."""
    raw = _read_first("/sys/fs/cgroup/cpu.max")
    if raw:
        parts = raw.split()
        if len(parts) == 2 and parts[0].isdigit() and int(parts[1]) > 0:
            return int(parts[0]) / int(parts[1])
    quota = _read_first("/sys/fs/cgroup/cpu/cpu.cfs_quota_us",
                        "/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us")
    period = _read_first("/sys/fs/cgroup/cpu/cpu.cfs_period_us",
                         "/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us")
    if quota.isdigit() and period.isdigit() and int(quota) > 0 and int(period) > 0:
        return int(quota) / int(period)
    return float(os.cpu_count() or 1)


def host_cpu_usec() -> int:
    """Total CPU time used by this container, in microseconds."""
    for line in _read_first("/sys/fs/cgroup/cpu.stat").splitlines():
        if line.startswith("usage_usec "):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                break
    raw = _read_first("/sys/fs/cgroup/cpuacct/cpuacct.usage",
                      "/sys/fs/cgroup/cpu,cpuacct/cpuacct.usage")
    return int(raw) // 1000 if raw.isdigit() else 0


def host_mem() -> Tuple[int, int]:
    """(used, limit) in bytes."""
    limit_raw = _read_first("/sys/fs/cgroup/memory.max",
                            "/sys/fs/cgroup/memory/memory.limit_in_bytes")
    used_raw = _read_first("/sys/fs/cgroup/memory.current",
                           "/sys/fs/cgroup/memory/memory.usage_in_bytes")
    limit = int(limit_raw) if limit_raw.isdigit() and int(limit_raw) < (1 << 60) else 0
    used = int(used_raw) if used_raw.isdigit() else 0
    if not limit:
        try:
            page = os.sysconf("SC_PAGE_SIZE")
            limit = page * os.sysconf("SC_PHYS_PAGES")
            used = limit - page * os.sysconf("SC_AVPHYS_PAGES")
        except (ValueError, OSError, AttributeError):
            limit = used = 0
    return used, limit


def pids_limit() -> int:
    """Container task (thread/process) limit, 0 if unknown."""
    raw = _read_first("/sys/fs/cgroup/pids.max", "/sys/fs/cgroup/pids/pids.max")
    return int(raw) if raw.isdigit() else 0


def thread_budget(reserve: int = 24) -> int:
    """How many extra threads a pool can create without hitting pids.max."""
    limit = pids_limit()
    if not limit:
        return 600
    return max(30, limit - threading.active_count() - reserve)


def dir_size(path: Path) -> int:
    """Bytes actually used by the bot's own files (plan quota is separate)."""
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def _size(n: int) -> str:
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f} GB"
    return f"{n / (1024 ** 2):.0f} MB"


def _bar(pct: float, width: int = 10) -> str:
    pct = max(0.0, min(100.0, pct))
    filled = round(pct * width / 100)
    return "█" * filled + "░" * (width - filled)


def get_cfg(chat_id) -> dict:
    cfg = SETTINGS.setdefault(str(chat_id), {})
    for k, v in DEFAULTS.items():
        cfg.setdefault(k, list(v) if isinstance(v, list) else v)
    if not cfg.get("workers"):
        cfg["workers"] = auto_workers()
    return cfg


def set_cfg(chat_id, **kw) -> None:
    get_cfg(chat_id).update(kw)
    save_settings()


_running: Set[str] = set()
_last_manual: Dict[str, float] = {}
_global_sem: Optional[asyncio.Semaphore] = None  # one heavy scrape at a time (protects small hosts)


async def reply(update, text: str, html_mode: bool = True):
    return await update.effective_message.reply_text(text, parse_mode="HTML" if html_mode else None)


async def is_admin(update, context) -> bool:
    chat, user, msg = update.effective_chat, update.effective_user, update.effective_message
    if chat is None:
        return False
    if chat.type == ChatType.PRIVATE:
        return user is not None and (not ADMIN_IDS or str(user.id) in ADMIN_IDS)
    if chat.type == ChatType.CHANNEL:
        # Only channel admins can post in a channel.
        return True
    if ADMIN_IDS:
        # Strict mode: only the configured IDs can change settings, even in groups.
        return user is not None and str(user.id) in ADMIN_IDS
    if msg is not None and msg.sender_chat is not None and msg.sender_chat.id == chat.id:
        return True  # anonymous group admin (no ADMIN_IDS configured)
    if user is None:
        return False
    try:
        m = await context.bot.get_chat_member(chat.id, user.id)
        return m.status in ("administrator", "creator")
    except Exception:
        return False


async def need_admin(update, context) -> bool:
    if await is_admin(update, context):
        return True
    await reply(update, "Only admins can do that in groups.")
    return False


async def gate(update, context):
    """Block chats that are not in ALLOWED_CHATS (if configured)."""
    chat = update.effective_chat
    if ALLOWED_CHATS and chat is not None and str(chat.id) not in ALLOWED_CHATS:
        raise ApplicationHandlerStop
    # If ADMIN_IDS is configured, keep private use restricted to those users.
    if not ALLOWED_CHATS and ADMIN_IDS and chat is not None and chat.type == ChatType.PRIVATE:
        user = update.effective_user
        if user is None or str(user.id) not in ADMIN_IDS:
            raise ApplicationHandlerStop


async def send_results(bot, chat_id: int, results: Dict[str, List[ProxyResult]], cfg: dict, label: str = ""):
    total = sum(len(v) for v in results.values())
    await bot.send_message(chat_id, f"✅ Finished — <b>{total}</b> live proxies", parse_mode="HTML")
    for ptype, lst in results.items():
        await bot.send_message(chat_id, format_type_message(ptype, lst, TOP_SHOW, label),
                               parse_mode="HTML")
        if lst:
            await bot.send_document(chat_id, document=io.BytesIO(build_txt(ptype, lst)),
                                    filename=f"{ptype}_sorted_by_ping.txt",
                                    caption=f"{ptype.upper()} — sorted by ping ({len(lst)})")


async def scrape_and_send(app, chat_id: int, max_check: Optional[int] = None):
    global _global_sem
    if _global_sem is None:
        _global_sem = asyncio.Semaphore(1)
    key = str(chat_id)
    if key in _running:
        await app.bot.send_message(chat_id, "⏳ Already scraping for this chat…")
        return
    _running.add(key)
    cfg = get_cfg(chat_id)
    limit = cfg["max_check"] if max_check is None else max_check
    try:
        queued = _global_sem.locked()
        await app.bot.send_message(
            chat_id,
            f"🚀 {'Queued — another job is running. ' if queued else ''}Scraping <b>{', '.join(cfg['types'])}</b>\n"
            f"Country: <code>{cfg['country']}</code> | Elite: <code>{cfg['elite_only']}</code> | "
            f"Limit: <code>{limit}</code>/protocol\n"
            "Usually 1–3 minutes.", parse_mode="HTML")
        async with _global_sem:
            loop = asyncio.get_running_loop()
            results = await loop.run_in_executor(None, lambda: run_scrape(
                cfg["types"], parse_countries(cfg["country"]), cfg["elite_only"],
                cfg["workers"], limit))
        cfg["last_results"] = {t: len(v) for t, v in results.items()}
        cfg["last_run"] = datetime.now(timezone.utc).isoformat()
        save_settings()
        await send_results(app.bot, chat_id, results, cfg)
    except Exception as e:
        logger.exception("scrape error chat %s", chat_id)
        await app.bot.send_message(chat_id, f"❌ Error: {e}")
    finally:
        _running.discard(key)


HELP = (
    "🔥 <b>Proxy Hub</b>\n\n"
    "/scrape [300] — scrape &amp; send now (optional cap per protocol)\n"
    "/status — settings + last results\n"
    "/setinterval 60 — auto every N minutes (min 10)\n"
    "/stop — disable auto\n"
    "/types http,socks4,socks5\n"
    "/country all  or  US,TR,DE\n"
    "/elite on|off\n"
    "/workers auto|60  ·  /limit 3000 (per protocol)\n"
    "/check — send a .txt file with caption /check to re-test a list\n"
    "/host — server specs + live CPU/RAM/disk usage\n\n"
    "Admins only for changes in groups."
)


async def cmd_start(update, context):
    get_cfg(update.effective_chat.id)
    save_settings()
    await reply(update, HELP)


async def cmd_status(update, context):
    cfg = get_cfg(update.effective_chat.id)
    lines = ["<b>Settings for this chat</b>",
             f"Types: <code>{', '.join(cfg['types'])}</code>",
             f"Country: <code>{cfg['country']}</code>",
             f"Elite only: <code>{cfg['elite_only']}</code>",
             f"Interval: <code>{cfg['interval_min']} min</code>" if cfg["interval_min"] else "Interval: <code>off</code>",
             f"Workers: <code>{cfg['workers']}</code> · Limit: <code>{cfg['max_check']}</code>"]
    if not HAS_SOCKS:
        lines.append("⚠️ PySocks not installed — SOCKS disabled")
    if cfg.get("last_run"):
        lines.append(f"Last run: <code>{cfg['last_run'][:19]}</code>")
    for t, n in (cfg.get("last_results") or {}).items():
        lines.append(f"• {t}: <b>{n}</b>")
    lines.append("Host: <code>/host</code> for specs &amp; live usage")
    await reply(update, "\n".join(lines))


async def cmd_host(update, context):
    """Show the server's limits and the bot's live usage of them."""
    quota = host_cpu_quota()
    t0, c0 = time.monotonic(), host_cpu_usec()
    await asyncio.sleep(0.6)
    t1, c1 = time.monotonic(), host_cpu_usec()
    cpu_pct = max(0.0, (c1 - c0) / max(1.0, (t1 - t0) * 1_000_000) * 100.0)

    used, limit = host_mem()
    du = shutil.disk_usage(str(DATA_DIR))
    used_disk = dir_size(DATA_DIR)
    plan_disk = PLAN_DISK_MB * 1024 * 1024 if PLAN_DISK_MB else du.total
    mem_pct = used / limit * 100 if limit else 0.0
    disk_pct = used_disk / plan_disk * 100 if plan_disk else 0.0
    cpu_pct_of_quota = cpu_pct / (quota * 100) * 100 if quota else 0.0

    place = os.getenv("P_SERVER_LOCATION", "").strip()
    title = "Hosting — " + html.escape(place) if place else "Hosting"
    up = int(time.time() - START_TS)
    up_h, up_m = up // 3600, (up % 3600) // 60
    cfg = get_cfg(update.effective_chat.id)

    lines = [
        f"🖥 <b>{title}</b>",
        f"Node: <code>{html.escape(socket.gethostname())}</code>",
        f"CPU: <code>{quota:g} cores</code> ({quota * 100:.0f}% quota)",
        f"RAM: <code>{_size(limit)}</code>",
        f"Disk: <code>{_size(plan_disk)}</code>",
        "",
        "📊 <b>Live usage</b>",
        f"Status: <code>online</code> · uptime <code>{up_h}h {up_m}m</code>",
        f"CPU: <code>{cpu_pct:.1f}%</code> of {quota * 100:.0f}%  {_bar(cpu_pct_of_quota)}",
        f"RAM: <code>{_size(used)}</code> / {_size(limit)} ({mem_pct:.1f}%)  {_bar(mem_pct)}",
        f"Disk: <code>{_size(used_disk)}</code> / {_size(plan_disk)} ({disk_pct:.1f}%)  {_bar(disk_pct)}",
        f"Threads: <code>{threading.active_count()}</code> / {pids_limit() or '?'} limit · Workers: <code>{cfg['workers']}</code>",
    ]
    await reply(update, "\n".join(lines))


async def cmd_scrape(update, context):
    if not await need_admin(update, context):
        return
    cid = update.effective_chat.id
    wait = MANUAL_COOLDOWN - (time.time() - _last_manual.get(str(cid), 0))
    if wait > 0:
        await reply(update, f"⏱ Please wait {int(wait)}s before another manual scrape.")
        return
    override = None
    if context.args:
        try:
            override = max(30, min(int(context.args[0]), MAX_CHECK_CAP))
        except ValueError:
            await reply(update, "Usage: /scrape [candidates per protocol, e.g. 300]")
            return
    _last_manual[str(cid)] = time.time()
    # run in background so the bot stays responsive
    context.application.create_task(scrape_and_send(context.application, cid, override))


def schedule_chat(app, chat_id: int, mins: int, first: int = 20):
    jq = app.job_queue
    if jq is None:
        logger.warning('JobQueue missing: pip install "python-telegram-bot[job-queue]"')
        return
    for job in jq.get_jobs_by_name(f"auto_{chat_id}"):
        job.schedule_removal()
    jq.run_repeating(auto_job, interval=mins * 60, first=first, name=f"auto_{chat_id}", chat_id=chat_id)


async def auto_job(context):
    cid = context.job.chat_id
    if cid and get_cfg(cid)["interval_min"] > 0:
        await scrape_and_send(context.application, int(cid))


async def cmd_setinterval(update, context):
    if not await need_admin(update, context):
        return
    try:
        mins = int(context.args[0])
        assert mins >= 10
    except (IndexError, ValueError, AssertionError):
        await reply(update, "Usage: /setinterval 30  (minimum 10)")
        return
    cid = update.effective_chat.id
    set_cfg(cid, interval_min=mins)
    schedule_chat(context.application, cid, mins)
    await reply(update, f"✅ Auto-scrape every <b>{mins}</b> minutes.")


async def cmd_stop(update, context):
    if not await need_admin(update, context):
        return
    cid = update.effective_chat.id
    set_cfg(cid, interval_min=0)
    if context.application.job_queue:
        for job in context.application.job_queue.get_jobs_by_name(f"auto_{cid}"):
            job.schedule_removal()
    await reply(update, "⏹ Auto schedule stopped.")


async def cmd_types(update, context):
    if not await need_admin(update, context):
        return
    cfg = get_cfg(update.effective_chat.id)
    if not context.args:
        await reply(update, f"Current: <code>{', '.join(cfg['types'])}</code>\nUsage: /types http,socks5")
        return
    types = [t for t in re.split(r"[,\s]+", " ".join(context.args).lower()) if t in VALID_TYPES]
    if not types:
        await reply(update, "Valid values: http, socks4, socks5")
        return
    set_cfg(update.effective_chat.id, types=list(dict.fromkeys(types)))
    await reply(update, f"✅ Types → <code>{', '.join(types)}</code>")


async def cmd_country(update, context):
    if not await need_admin(update, context):
        return
    cid = update.effective_chat.id
    if not context.args:
        await reply(update, f"Current: <code>{get_cfg(cid)['country']}</code>\nUsage: /country all  or  /country US,TR")
        return
    ccs = parse_countries(" ".join(context.args))
    if ccs != ["ALL"] and not all(len(c) == 2 and c.isalpha() for c in ccs):
        await reply(update, "Use 2-letter country codes, e.g. /country US,DE,TR")
        return
    val = "all" if ccs == ["ALL"] else ",".join(ccs)
    set_cfg(cid, country=val)
    await reply(update, f"✅ Country filter → <code>{val}</code>")


async def cmd_elite(update, context):
    if not await need_admin(update, context):
        return
    cid = update.effective_chat.id
    if not context.args:
        await reply(update, f"Elite only: <code>{get_cfg(cid)['elite_only']}</code>\nUsage: /elite on|off")
        return
    val = context.args[0].lower() in ("on", "1", "true", "yes")
    set_cfg(cid, elite_only=val)
    await reply(update, f"✅ Elite only → <code>{val}</code>")


async def _num_cmd(update, context, key: str, lo: int, hi: int):
    if not await need_admin(update, context):
        return
    try:
        v = max(lo, min(int(context.args[0]), hi))
    except (IndexError, ValueError):
        await reply(update, f"Usage: /{'workers' if key == 'workers' else 'limit'} <{lo}-{hi}>")
        return
    set_cfg(update.effective_chat.id, **{key: v})
    label = "max_check (per protocol)" if key == "max_check" else key
    await reply(update, f"✅ {label} → {v}")


async def cmd_workers(update, context):
    if context.args and context.args[0].lower() in ("auto", "max"):
        if not await need_admin(update, context):
            return
        v = auto_workers()
        set_cfg(update.effective_chat.id, workers=0)  # 0 = re-tune on every boot
        await reply(update, f"✅ workers → auto ({v}, max {MAX_WORKERS})")
        return
    await _num_cmd(update, context, "workers", 30, MAX_WORKERS)


async def cmd_limit(update, context):
    await _num_cmd(update, context, "max_check", 30, MAX_CHECK_CAP)


async def cmd_check(update, context):
    if not await need_admin(update, context):
        return
    msg = update.effective_message
    doc = msg.document or (msg.reply_to_message.document if msg.reply_to_message else None)
    if doc is None:
        await reply(update, "Send a .txt proxy list with caption /check (or reply to one with /check).")
        return
    if doc.file_size and doc.file_size > 5_000_000:
        await reply(update, "File too big (5 MB max).")
        return
    cid = update.effective_chat.id
    cfg = get_cfg(cid)

    async def job():
        global _global_sem
        if _global_sem is None:
            _global_sem = asyncio.Semaphore(1)
        try:
            data = bytes(await (await doc.get_file()).download_as_bytearray())
            items: Dict[str, str] = {}
            for hint, p in iter_proxies(data.decode("utf-8", "ignore")):
                items.setdefault(p, hint)
            await context.bot.send_message(cid, f"🔎 Checking <b>{len(items)}</b> proxies…", parse_mode="HTML")
            async with _global_sem:
                res = await asyncio.get_running_loop().run_in_executor(
                    None, lambda: check_list(items, cfg["workers"], cfg["elite_only"]))
            await send_results(context.bot, cid, res or {"http": []}, cfg, "📁 checked from your file")
        except Exception as e:
            logger.exception("check error")
            await context.bot.send_message(cid, f"❌ Error: {e}")

    context.application.create_task(job())


async def post_init(app):
    if app.job_queue is None:
        return
    for chat_id, cfg in SETTINGS.items():
        mins = cfg.get("interval_min", 0)
        if mins >= 10:
            try:
                schedule_chat(app, int(chat_id), mins, first=30)
                logger.info("restored auto job chat %s every %d min", chat_id, mins)
            except ValueError:
                pass
    # Optional bootstrap so the schedule survives restarts on hosts with an
    # ephemeral disk (Render Free). Unset by default.
    if AUTO_CHAT_ID and AUTO_INTERVAL_MIN >= 10:
        try:
            cid = int(AUTO_CHAT_ID)
            set_cfg(cid, interval_min=AUTO_INTERVAL_MIN)
            schedule_chat(app, cid, AUTO_INTERVAL_MIN, first=60)
            logger.info("env auto job chat %s every %d min", cid, AUTO_INTERVAL_MIN)
        except ValueError:
            logger.warning("AUTO_CHAT_ID is not a valid chat id: %r", AUTO_CHAT_ID)


def start_health_server() -> None:
    port = os.getenv("PORT")
    if not port:
        return

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        do_HEAD = do_GET

        def log_message(self, *a):
            pass

    threading.Thread(target=HTTPServer(("0.0.0.0", int(port)), H).serve_forever, daemon=True).start()
    logger.info("health server on :%s", port)


def start_keepalive() -> None:
    """Ping our own public URL so Render Free does not spin the bot down."""
    base = (os.getenv("RENDER_EXTERNAL_URL") or os.getenv("SELF_URL") or "").rstrip("/")
    if not base:
        return

    def loop():
        time.sleep(45)
        while True:
            try:
                requests.get(base + "/", timeout=20)
            except Exception:
                pass
            time.sleep(10 * 60)

    threading.Thread(target=loop, daemon=True).start()
    logger.info("keepalive -> %s", base)


def run_bot() -> None:
    if not HAS_TG:
        sys.exit('pip install "python-telegram-bot[job-queue]"')
    if not TOKEN:
        sys.exit("Set BOT_TOKEN environment variable (token from @BotFather).")
    start_health_server()
    start_keepalive()
    logger.info("auto workers: %d (max %d, fast=%s)", auto_workers(), MAX_WORKERS, FAST_MODE)
    try:
        _mu, _ml = host_mem()
        _disk = PLAN_DISK_MB * 1048576 if PLAN_DISK_MB else shutil.disk_usage(str(DATA_DIR)).total
        logger.info("host limits: %.2f cores, RAM %d/%d MB, disk %d/%d MB, pids %s, thread budget %d",
                    host_cpu_quota(), _mu // 1048576, _ml // 1048576,
                    dir_size(DATA_DIR) // 1048576, _disk // 1048576,
                    pids_limit() or "?", thread_budget())
    except Exception:
        logger.exception("host limits unavailable")
    # On rolling deploys Render starts the new container before stopping the old one.
    # If both poll getUpdates at the same time Telegram kills one with a Conflict and
    # that instance goes deaf for good. Health is already up, so Render retires the old
    # instance during this pause and we start polling alone.
    delay = int(os.getenv("START_DELAY", "0"))
    if delay > 0:
        logger.info("startup delay %ds (waiting for the old instance to go away)", delay)
        time.sleep(delay)
    updates_req = HTTPXRequest(connect_timeout=30, read_timeout=30, write_timeout=30, pool_timeout=30)
    send_req = HTTPXRequest(connect_timeout=30, read_timeout=30, write_timeout=30, pool_timeout=30)
    app = (Application.builder()
           .token(TOKEN)
           .request(send_req)
           .get_updates_request(updates_req)
           .post_init(post_init)
           .build())
    app.add_handler(TypeHandler(Update, gate), group=-1)
    src = filters.UpdateType.MESSAGE | filters.UpdateType.CHANNEL_POST  # channels too
    for name, fn in (("start", cmd_start), ("help", cmd_start), ("scrape", cmd_scrape),
                     ("status", cmd_status), ("setinterval", cmd_setinterval), ("stop", cmd_stop),
                     ("types", cmd_types), ("country", cmd_country), ("elite", cmd_elite),
                     ("workers", cmd_workers), ("limit", cmd_limit), ("check", cmd_check),
                     ("host", cmd_host)):
        app.add_handler(CommandHandler(name, fn, filters=src))
    app.add_handler(MessageHandler(filters.Document.ALL & filters.CaptionRegex(r"^/check"), cmd_check))
    logger.info("Bot starting…")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


# ============================================================================
# CLI
# ============================================================================
def main() -> int:
    ap = argparse.ArgumentParser(description="PROXY HUB", formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__)
    ap.add_argument("--bot", action="store_true", help="run the Telegram bot")
    ap.add_argument("--once", action="store_true", help="scrape once and post to CHAT_IDS / --chat-id")
    ap.add_argument("--chat-id", default=os.getenv("CHAT_IDS", ""), help="comma separated (for --once)")
    ap.add_argument("-C", "--country", default="all")
    ap.add_argument("-t", "--types", default="http,socks4,socks5")
    ap.add_argument("-w", "--workers", type=int, default=250)
    ap.add_argument("-c", "--continuous", action="store_true")
    ap.add_argument("-i", "--interval", type=int, default=15, help="minutes (continuous)")
    ap.add_argument("--no-verify", action="store_true")
    ap.add_argument("--elite-only", action="store_true")
    ap.add_argument("--max-check", type=int, default=0, help="0 = unlimited")
    ap.add_argument("--refresh-cidrs", action="store_true")
    ap.add_argument("--check-file", default=None)
    args = ap.parse_args()

    if args.bot:
        run_bot()
        return 0

    types = [t for t in re.split(r"[,\s]+", args.types.lower()) if t in VALID_TYPES]
    countries = parse_countries(args.country)
    if not types:
        print("[!] no valid types")
        return 1

    if args.check_file:
        p = Path(args.check_file)
        if not p.exists():
            print(f"[!] not found: {p}")
            return 1
        items: Dict[str, str] = {}
        for hint, px in iter_proxies(p.read_text(encoding="utf-8", errors="ignore")):
            items.setdefault(px, hint)
        print(f"[*] {len(items)} candidates")
        res = check_list(items, args.workers, args.elite_only, max_items=10**9)
        write_outputs(res)
        print_summary(res)
        return 0

    if args.once:
        if not TOKEN or not args.chat_id:
            print("[!] --once needs BOT_TOKEN and CHAT_IDS / --chat-id")
            return 1
        cfg = dict(DEFAULTS)
        res = run_scrape(types, countries, args.elite_only, args.workers, args.max_check or cfg["max_check"])
        for cid in [c.strip() for c in args.chat_id.split(",") if c.strip()]:
            post_results_http(cid, res, cfg)
        print_summary(res)
        return 0

    def one_pass():
        res = run_scrape(types, countries, args.elite_only, args.workers, args.max_check,
                         not args.no_verify, args.refresh_cidrs)
        write_outputs(res)
        print_summary(res)

    if args.continuous:
        try:
            while True:
                one_pass()
                print(f"[sleep] next pass in {args.interval} min (Ctrl+C to stop)")
                time.sleep(args.interval * 60)
        except KeyboardInterrupt:
            print("\n[stopped]")
    else:
        one_pass()
    return 0


if __name__ == "__main__":
    sys.exit(main())
