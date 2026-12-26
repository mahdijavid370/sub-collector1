#!/usr/bin/env python3
"""جمع‌آوری کانفیگ همهٔ پروتکل‌ها از اشتراک‌ها و ساخت خروجی‌های javidsub.

خروجی‌ها:
- ``javidsub``: همهٔ پروتکل‌ها (VLESS, VMess, Trojan, Shadowsocks, SSR,
  Hysteria2, TUIC, WireGuard, SOCKS, AnyTLS, Naive, ...) به‌صورت متن، هر لینک
  در یک خط، بدون تکراری و با نام مرتب.
- ``json_configs/configs_N.json``: همان لینک‌ها در بسته‌های ۱۰۰۰تایی.
- ``json_configs/all_configs_b64.txt``: نسخهٔ Base64 فهرست کامل، برای
  برنامه‌هایی که اشتراک Base64 می‌خواهند.
- ``json_configs/stats.json``: آمار تعداد هر پروتکل (بدون آدرس منبع‌ها).
- ``final_sub.txt``: اشتراک استاندارد Base64 از همهٔ پروتکل‌ها؛ همان
  قالبی که v2rayNG و MahsaNG و برنامه‌های مشابه به‌عنوان Subscription
  می‌خوانند. (JSON کامل Xray اشتراک نیست و این برنامه‌ها آن را به‌عنوان
  ساب وصل نمی‌کنند.)
- ``json_configs/final_xray.json``: پیکربندی کامل Xray (JSON) با outbound
  پروتکل‌های سازگار با Xray و انتخاب خودکار کم‌تأخیرترین گره، برای
  استفاده به‌عنوان Custom Config.

اگر هیچ کانفیگی پیدا نشود یا همهٔ منبع‌ها شکست بخورند، برنامه با کد خطای
غیرصفر تمام می‌شود و فایل‌های قبلی دست‌نخورده می‌مانند.
"""

from __future__ import annotations

import base64
import collections
import gzip
import ipaddress
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional
from urllib.parse import parse_qs, quote, unquote, urlparse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# پروتکل‌ها
# ---------------------------------------------------------------------------

# نام یکدست هر scheme؛ aliasها به نام اصلی برمی‌گردند.
SCHEME_ALIASES = {
    "vless": "vless",
    "vmess": "vmess",
    "trojan": "trojan",
    "ss": "ss",
    "ssr": "ssr",
    "hysteria2": "hysteria2",
    "hy2": "hysteria2",
    "hysteria": "hysteria",
    "tuic": "tuic",
    "wireguard": "wireguard",
    "wg": "wireguard",
    "socks5": "socks",
    "socks": "socks",
    "anytls": "anytls",
    "shadowtls": "shadowtls",
    "naive": "naive",
    "naive+https": "naive",
    "naive+http": "naive",
}

DEFAULT_PORTS = {
    "vless": 443,
    "vmess": 443,
    "trojan": 443,
    "hysteria2": 443,
    "hysteria": 443,
    "tuic": 443,
    "anytls": 443,
    "shadowtls": 443,
    "naive": 443,
    "socks": 1080,
    "wireguard": 51820,
}

# ترتیب اولویت برای چیدن خروجی؛ خروجی به‌صورت یکی‌درمیان از پروتکل‌ها چیده
# می‌شود تا هم ابتدای فایل متنوع باشد و هم سقف final_sub متعادل بماند.
PROTOCOL_PRIORITY = [
    "vless", "trojan", "vmess", "hysteria2", "tuic", "ss", "wireguard",
    "socks", "anytls", "hysteria", "ssr", "shadowtls", "naive", "http",
]

# پروتکل‌هایی که به outbound در Xray تبدیل می‌شوند.
XRAY_PROTOCOLS = {"vless", "vmess", "trojan", "ss", "socks", "wireguard",
                  "hysteria2", "http"}

_LINK_RE = re.compile(
    r"(?i)\b(vless|vmess|trojan|ssr|ss|hysteria2|hy2|hysteria|tuic|"
    r"wireguard|wg|socks5|socks|anytls|shadowtls|naive(?:\+https?)?)"
    r"://[^\s\"'<>\]\)]+"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$"
)
_SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "camellia-128-cfb",
    "camellia-192-cfb", "camellia-256-cfb", "rc4-md5", "chacha20-ietf",
    "xchacha20", "salsa20", "chacha20", "none", "plain",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}


@dataclass
class Config:
    """یک کانفیگ استخراج‌شده و اعتبارسنجی‌شده."""

    protocol: str                 # نام یکدست پروتکل
    link: str                     # لینک نهایی (با نام مرتب‌شده)
    key: str                      # کلید حذف تکراری (بدون نام/remark)
    remark: str = ""              # نام اصلی
    parsed: dict = field(default_factory=dict)  # اجزای تجزیه‌شده برای Xray


# ---------------------------------------------------------------------------
# ابزار Base64
# ---------------------------------------------------------------------------

def b64_decode_text(data: str) -> Optional[str]:
    """Base64 استاندارد یا URL-safe، با یا بدون padding، را به متن تبدیل کن."""
    compact = re.sub(r"\s+", "", data.strip())
    if len(compact) < 8 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return None
    compact = compact.replace("-", "+").replace("_", "/")
    compact += "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(compact, validate=False).decode(
            "utf-8", errors="strict")
    except Exception:
        return None


def b64_encode_text(data: str) -> str:
    return base64.b64encode(data.encode("utf-8")).decode("ascii")


# ---------------------------------------------------------------------------
# استخراج لینک‌ها از متن اشتراک
# ---------------------------------------------------------------------------

def extract_links(text: str, _depth: int = 0) -> list[str]:
    """همهٔ لینک‌های کانفیگ را از متن (plain یا Base64 تو در تو) بیرون بکش."""
    if not text or _depth > 3:
        return []
    text = text.lstrip("\ufeff")
    links = [m.group(0).rstrip(".,;") for m in _LINK_RE.finditer(text)]

    # پروکسی HTTP/HTTPS فقط وقتی کل خط باشد، تا آدرس‌های معمولی وب
    # اشتباهی به‌عنوان کانفیگ جمع نشوند.
    for line in text.splitlines():
        line = line.strip().strip(",")
        if re.match(r"(?i)^https?://[^/@\s]+:[^/@\s]+@[^/\s]+:\d+/?(#.*)?$",
                    line):
            links.append(line)

    if links:
        return links

    # کل بدنه Base64 است؟
    decoded = b64_decode_text(text)
    if decoded:
        return extract_links(decoded, _depth + 1)

    # هر خط جداگانه Base64 است؟
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if len(line) >= 20 and "://" not in line:
            decoded_line = b64_decode_text(line)
            if decoded_line:
                out.extend(extract_links(decoded_line, _depth + 1))
    return out


# ---------------------------------------------------------------------------
# تجزیه و اعتبارسنجی هر پروتکل
# ---------------------------------------------------------------------------

def _valid_host_port(host: Optional[str], port: Optional[int],
                     protocol: str) -> Optional[tuple[str, int]]:
    if not host:
        return None
    host = host.strip().strip("[]").lower()
    if not host or " " in host:
        return None
    # کانفیگ‌های نمایشی/جعلی پنل‌ها (مثل 127.0.0.1) هیچ‌وقت وصل
    # نمی‌شوند و فقط ارور می‌دهند؛ از خروجی حذفشان کن.
    if host in ("localhost", "example.com", "example.org", "example.net"):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_unspecified \
                or ip.is_reserved or ip.is_link_local:
            return None
    except ValueError:
        pass
    if port is None:
        port = DEFAULT_PORTS.get(protocol)
        if port is None:
            return None
    if not (1 <= int(port) <= 65535):
        return None
    return host, int(port)


def _params(query: str) -> dict[str, str]:
    return {k.lower(): v[0] for k, v in parse_qs(query).items() if v}


def _query_key(params: dict[str, str]) -> str:
    drop = {"name", "remark", "remarks", "ps", "tag", "label"}
    items = sorted((k, v) for k, v in params.items() if k not in drop)
    return "&".join(f"{k}={v}" for k, v in items)


def _split_remark(link: str) -> tuple[str, str]:
    if "#" in link:
        base, remark = link.split("#", 1)
        return base, unquote(remark).strip()
    return link, ""


def parse_config(raw: str) -> Optional[Config]:
    """یک لینک خام را اعتبارسنجی و تجزیه کن؛ نامعتبرها None برمی‌گردانند."""
    raw = raw.strip().strip(",;")
    if "%3a%2f%2f" in raw.lower():
        raw = unquote(raw)
    m = re.match(r"(?i)^([a-z0-9+]+)://", raw)
    if not m:
        return None
    scheme = m.group(1).lower()
    if scheme in ("http", "https"):
        protocol = "http"
    elif scheme in SCHEME_ALIASES:
        protocol = SCHEME_ALIASES[scheme]
    else:
        return None

    base, remark = _split_remark(raw)
    try:
        if protocol == "vmess":
            return _parse_vmess(base, remark)
        if protocol == "ss":
            return _parse_ss(base, remark)
        if protocol == "ssr":
            return _parse_ssr(base, remark)
        return _parse_url_config(protocol, base, remark)
    except Exception:
        return None


def _parse_url_config(protocol: str, base: str,
                      remark: str) -> Optional[Config]:
    """vless/trojan/hysteria2/tuic/wireguard/socks/anytls/... با قالب URL."""
    # پورت‌های چندتایی Hysteria2 مثل host:443,8443 یا host:20000-30000
    port_range = ""
    work = base
    if protocol in ("hysteria2", "hysteria"):
        mm = re.search(r"@(\[[^\]]+\]|[^/@:?#]+):([\d,\-]+)([/?#]|$)", base)
        if mm and ("," in mm.group(2) or "-" in mm.group(2)):
            port_range = mm.group(2)
            first = re.split(r"[,\-]", port_range)[0]
            work = base[:mm.start(2)] + first + base[mm.end(2):]

    parsed = urlparse(work)
    try:
        port = parsed.port
    except ValueError:
        return None
    hp = _valid_host_port(parsed.hostname, port, protocol)
    if not hp:
        return None
    host, port = hp
    user = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    params = _params(parsed.query)

    # اعتبارسنجی اختصاصی هر پروتکل
    if protocol == "vless" and (not _UUID_RE.match(user)
                                or set(user.replace("-", "")) == {"0"}):
        return None
    if protocol == "trojan" and not user:
        return None
    if protocol in ("hysteria2", "hysteria", "anytls", "shadowtls") \
            and not user and not params.get("auth") \
            and not params.get("password"):
        return None
    if protocol == "tuic" and not (_UUID_RE.match(user) and password):
        return None
    if protocol == "wireguard" and not user:
        return None
    if protocol == "http" and not user:
        return None

    cred = user + (":" + password if password else "")
    key = "|".join([protocol, host, str(port), cred, port_range,
                    _query_key(params)])
    return Config(
        protocol=protocol, link=base, key=key, remark=remark,
        parsed={"host": host, "port": port, "user": user,
                "password": password, "params": params,
                "port_range": port_range},
    )


def _parse_vmess(base: str, remark: str) -> Optional[Config]:
    body = base.split("://", 1)[1]
    # قالب جدید URI: vmess://uuid@host:port?...
    if "@" in body:
        cfg = _parse_url_config("vmess", base, remark)
        if cfg and _UUID_RE.match(cfg.parsed["user"]):
            cfg.parsed["vmess_uri"] = True
            return cfg
        return None
    # قالب کلاسیک: vmess://base64(json)
    decoded = b64_decode_text(body)
    if not decoded:
        return None
    try:
        data = json.loads(decoded)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    try:
        port = int(data.get("port") or 443)
    except (TypeError, ValueError):
        return None
    hp = _valid_host_port(str(data.get("add") or ""), port, "vmess")
    uuid = str(data.get("id") or "")
    if not hp or not _UUID_RE.match(uuid):
        return None
    host, port = hp
    ps = str(data.get("ps") or remark or "")
    key_data = {k: v for k, v in data.items() if k != "ps"}
    key = "vmess|" + json.dumps(key_data, sort_keys=True, ensure_ascii=False)
    return Config(
        protocol="vmess", link=base, key=key, remark=ps,
        parsed={"host": host, "port": port, "user": uuid, "vmess": data},
    )


def _parse_ss(base: str, remark: str) -> Optional[Config]:
    body = base.split("://", 1)[1]
    plugin = ""
    if "?" in body:
        body, query = body.split("?", 1)
        plugin = _params(query).get("plugin", "")

    method = password = host = ""
    port: Optional[int] = None
    if "@" in body:
        # SIP002: ss://base64(method:password)@host:port یا متن ساده
        userinfo, _, hostport = body.rpartition("@")
        decoded = b64_decode_text(unquote(userinfo))
        cred = decoded if decoded and ":" in decoded else unquote(userinfo)
        if ":" not in cred:
            return None
        method, password = cred.split(":", 1)
        hp_parsed = urlparse("//" + hostport)
        try:
            port = hp_parsed.port
        except ValueError:
            return None
        host = hp_parsed.hostname or ""
    else:
        # قالب قدیمی: ss://base64(method:password@host:port)
        decoded = b64_decode_text(body)
        if not decoded or "@" not in decoded:
            return None
        cred, _, hostport = decoded.rpartition("@")
        if ":" not in cred:
            return None
        method, password = cred.split(":", 1)
        hp_parsed = urlparse("//" + hostport)
        try:
            port = hp_parsed.port
        except ValueError:
            return None
        host = hp_parsed.hostname or ""

    method = method.strip().lower()
    if method not in _SS_METHODS or not password:
        return None
    hp = _valid_host_port(host, port, "ss")
    if not hp:
        return None
    host, port = hp
    key = "|".join(["ss", host, str(port), method, password, plugin])
    return Config(
        protocol="ss", link=base, key=key, remark=remark,
        parsed={"host": host, "port": port, "method": method,
                "password": password, "plugin": plugin},
    )


def _parse_ssr(base: str, remark: str) -> Optional[Config]:
    body = base.split("://", 1)[1]
    decoded = b64_decode_text(body)
    if not decoded:
        return None
    main, _, query = decoded.partition("/?")
    parts = main.split(":")
    if len(parts) != 6:
        return None
    host, port_s, ssr_protocol, method, obfs, password_b64 = parts
    try:
        port = int(port_s)
    except ValueError:
        return None
    hp = _valid_host_port(host, port, "ssr")
    if not hp or not password_b64:
        return None
    host, port = hp
    params = _params(query)
    remarks = params.get("remarks", "")
    decoded_remark = b64_decode_text(remarks) if remarks else None
    key = "|".join(["ssr", host, str(port), ssr_protocol, method, obfs,
                     password_b64])
    return Config(
        protocol="ssr", link=base, key=key,
        remark=decoded_remark or remark,
        parsed={"host": host, "port": port, "method": method},
    )


# ---------------------------------------------------------------------------
# نام‌گذاری و چیدن خروجی
# ---------------------------------------------------------------------------

def order_configs(configs: list[Config]) -> list[Config]:
    """یکی‌درمیان از پروتکل‌ها بچین تا خروجی متنوع و متعادل باشد."""
    buckets: dict[str, list[Config]] = collections.defaultdict(list)
    for cfg in configs:
        buckets[cfg.protocol].append(cfg)
    order = [p for p in PROTOCOL_PRIORITY if p in buckets]
    order += [p for p in buckets if p not in order]
    out: list[Config] = []
    index = 0
    while len(out) < len(configs):
        for proto in order:
            if index < len(buckets[proto]):
                out.append(buckets[proto][index])
        index += 1
    return out


def rename_configs(configs: list[Config]) -> None:
    """نام یکدست JAVID-001-VLESS (با حفظ نام اصلی) روی هر لینک بگذار."""
    counters: collections.Counter = collections.Counter()
    for cfg in configs:
        counters[cfg.protocol] += 1
        label = f"JAVID-{counters[cfg.protocol]:03d}-{cfg.protocol.upper()}"
        original = re.sub(r"\s+", " ", cfg.remark).strip()[:60]
        if original and original.lower() not in label.lower():
            label = f"{label} | {original}"
        if cfg.protocol == "vmess" and "vmess" in cfg.parsed:
            data = dict(cfg.parsed["vmess"])
            data["ps"] = label
            cfg.parsed["vmess"] = data
            cfg.link = "vmess://" + b64_encode_text(
                json.dumps(data, ensure_ascii=False, separators=(",", ":")))
        else:
            base, _ = _split_remark(cfg.link)
            cfg.link = f"{base}#{quote(label, safe='|')}"
        cfg.remark = label


# ---------------------------------------------------------------------------
# دریافت اشتراک‌ها
# ---------------------------------------------------------------------------

def fetch_subscription(url: str, timeout: int = 20,
                       retries: int = 3) -> Optional[str]:
    """یک اشتراک را با تلاش مجدد و پشتیبانی gzip دریافت کن.

    آدرس منبع (که سکرت است) هیچ‌وقت در لاگ چاپ نمی‌شود.
    """
    last_error: Optional[Exception] = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                              "AppleWebKit/537.36 (KHTML, like Gecko) "
                              "Chrome/120.0 Safari/537.36",
                "Accept": "*/*",
                "Accept-Encoding": "gzip, deflate",
            })
            with urllib.request.urlopen(req, timeout=timeout) as response:
                raw = response.read()
                encoding = (response.headers.get("Content-Encoding")
                            or "").lower()
            if encoding == "gzip" or raw[:2] == b"\x1f\x8b":
                raw = gzip.decompress(raw)
            elif encoding == "deflate":
                raw = zlib.decompress(raw)
            return raw.decode("utf-8", errors="replace")
        except Exception as exc:  # شبکه/HTTP/فشرده‌سازی
            last_error = exc
            if attempt < retries:
                time.sleep(min(2 ** attempt, 8))
    logger.warning("A subscription source failed after %d tries: %s",
                   retries, type(last_error).__name__)
    return None


def collect(urls: list[str],
            fetcher: Callable[[str], Optional[str]] = fetch_subscription,
            ) -> tuple[list[Config], dict]:
    """از همهٔ منبع‌ها به‌صورت موازی جمع کن، تکراری‌ها را حذف کن."""
    stats = {"sources_total": len(urls), "sources_ok": 0,
             "sources_failed": 0, "raw_links": 0, "invalid_links": 0,
             "duplicates_removed": 0}
    seen: set[str] = set()
    configs: list[Config] = []

    def process(text: Optional[str]) -> None:
        if text is None:
            stats["sources_failed"] += 1
            return
        links = extract_links(text)
        if not links:
            stats["sources_failed"] += 1
            return
        stats["sources_ok"] += 1
        stats["raw_links"] += len(links)
        for link in links:
            cfg = parse_config(link)
            if cfg is None:
                stats["invalid_links"] += 1
                continue
            if cfg.key in seen:
                stats["duplicates_removed"] += 1
                continue
            seen.add(cfg.key)
            configs.append(cfg)

    if len(urls) == 1:
        process(fetcher(urls[0]))
    else:
        # نتیجه‌ها به ترتیب منبع‌ها پردازش می‌شوند تا خروجی پایدار بماند.
        with ThreadPoolExecutor(max_workers=min(8, len(urls))) as pool:
            futures = [pool.submit(fetcher, url) for url in urls]
            for future in futures:
                try:
                    process(future.result())
                except Exception:
                    stats["sources_failed"] += 1

    configs = order_configs(configs)
    rename_configs(configs)
    stats["total"] = len(configs)
    stats["by_protocol"] = dict(sorted(
        collections.Counter(c.protocol for c in configs).items()))
    return configs, stats


# ---------------------------------------------------------------------------
# تبدیل به outbound در Xray
# ---------------------------------------------------------------------------

def _truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes")


def build_stream_settings(params: dict[str, str], host: str,
                          default_security: str = "none") -> dict:
    """streamSettings مشترک برای vless/vmess/trojan از پارامترهای لینک."""
    network = (params.get("type") or params.get("net") or "tcp").lower()
    network = {"raw": "tcp", "websocket": "ws", "httpupgrade": "httpupgrade",
               "xhttp": "xhttp", "splithttp": "xhttp"}.get(network, network)
    if network not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade",
                       "kcp", "http"):
        network = "tcp"
    security = (params.get("security") or default_security).lower()
    if security not in ("none", "tls", "reality"):
        security = default_security

    stream: dict = {"network": network}
    path = unquote(params.get("path") or "/")
    host_header = params.get("host") or ""
    if network == "ws":
        ws: dict = {"path": path}
        if host_header:
            ws["headers"] = {"Host": host_header}
        stream["wsSettings"] = ws
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": params.get("servicename")
            or params.get("serviceName") or "",
            "multiMode": params.get("mode") == "multi",
        }
    elif network == "xhttp":
        xhttp: dict = {"path": path, "mode": params.get("mode") or "auto"}
        if host_header:
            xhttp["host"] = host_header
        stream["xhttpSettings"] = xhttp
    elif network == "httpupgrade":
        upgrade: dict = {"path": path}
        if host_header:
            upgrade["host"] = host_header
        stream["httpupgradeSettings"] = upgrade
    elif network == "http":
        stream["httpSettings"] = {
            "path": path,
            "host": [h.strip() for h in host_header.split(",") if h.strip()],
        }
    elif network == "kcp":
        stream["kcpSettings"] = {
            "mtu": 1350, "tti": 50, "uplinkCapacity": 12,
            "downlinkCapacity": 100, "congestion": False,
            "readBufferSize": 2, "writeBufferSize": 2,
            "header": {"type": params.get("headertype") or "none"},
            "seed": params.get("seed") or "",
        }

    sni = params.get("sni") or params.get("peer") or host_header or host
    alpn = [a.strip() for a in (params.get("alpn") or "").split(",")
            if a.strip()]
    fingerprint = params.get("fp") or "chrome"
    if security == "tls":
        tls: dict = {"serverName": sni, "fingerprint": fingerprint,
                     "allowInsecure": _truthy(params.get("allowinsecure")
                                              or params.get("insecure")
                                              or "0")}
        if alpn:
            tls["alpn"] = alpn
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "show": False,
            "fingerprint": fingerprint,
            "serverName": sni,
            "publicKey": params.get("pbk") or "",
            "shortId": params.get("sid") or "",
            "spiderX": unquote(params.get("spx") or "/"),
        }
    return stream


def to_xray_outbound(cfg: Config, tag: str) -> Optional[dict]:
    """کانفیگ را به outbound در Xray تبدیل کن؛ پشتیبانی‌نشده‌ها None."""
    p = cfg.parsed
    host, port = p.get("host"), p.get("port")
    params: dict[str, str] = p.get("params") or {}
    proto = cfg.protocol

    if proto == "vless" or (proto == "vmess" and p.get("vmess_uri")):
        user: dict = {"id": p["user"], "level": 8}
        if proto == "vless":
            user["encryption"] = params.get("encryption") or "none"
            if params.get("flow"):
                user["flow"] = params["flow"]
        else:
            user["alterId"] = 0
            user["security"] = params.get("encryption") or "auto"
        return {"tag": tag, "protocol": proto,
                "settings": {"vnext": [{"address": host, "port": port,
                                        "users": [user]}]},
                "streamSettings": build_stream_settings(params, host)}

    if proto == "vmess":
        data = p["vmess"]
        vmess_params = {
            "type": str(data.get("net") or "tcp"),
            "security": "tls" if str(data.get("tls") or "").lower()
            in ("tls", "true", "1") else "none",
            "path": str(data.get("path") or "/"),
            "host": str(data.get("host") or ""),
            "sni": str(data.get("sni") or ""),
            "alpn": str(data.get("alpn") or ""),
            "fp": str(data.get("fp") or "chrome"),
            "headertype": str(data.get("type") or "none"),
            "servicename": str(data.get("path") or ""),
        }
        try:
            alter_id = int(data.get("aid") or 0)
        except (TypeError, ValueError):
            alter_id = 0
        return {"tag": tag, "protocol": "vmess",
                "settings": {"vnext": [{
                    "address": host, "port": port,
                    "users": [{"id": p["user"], "alterId": alter_id,
                               "security": str(data.get("scy") or "auto"),
                               "level": 8}]}]},
                "streamSettings": build_stream_settings(vmess_params, host)}

    if proto == "trojan":
        server: dict = {"address": host, "port": port,
                        "password": p["user"]}
        if params.get("flow"):
            server["flow"] = params["flow"]
        return {"tag": tag, "protocol": "trojan",
                "settings": {"servers": [server]},
                "streamSettings": build_stream_settings(
                    params, host, default_security="tls")}

    if proto == "ss":
        if p.get("plugin"):
            return None  # پلاگین SIP003 در Xray JSON معادل مستقیمی ندارد
        return {"tag": tag, "protocol": "shadowsocks",
                "settings": {"servers": [{
                    "address": host, "port": port,
                    "method": p["method"], "password": p["password"],
                    "uot": True, "level": 8}]},
                "streamSettings": {"network": "tcp"}}

    if proto in ("socks", "http"):
        server = {"address": host, "port": port}
        if p.get("user"):
            server["users"] = [{"user": p["user"],
                                "pass": p.get("password") or "",
                                "level": 8}]
        return {"tag": tag, "protocol": proto,
                "settings": {"servers": [server]}}

    if proto == "wireguard":
        public_key = params.get("publickey") or params.get("publicKey") or ""
        addresses = [a.strip() for a in
                     unquote(params.get("address") or "").split(",")
                     if a.strip()]
        if not public_key or not addresses:
            return None
        settings: dict = {
            "secretKey": unquote(p["user"]),
            "address": addresses,
            "peers": [{
                "publicKey": public_key,
                "endpoint": f"{host}:{port}",
                "allowedIPs": ["0.0.0.0/0", "::/0"],
                "keepAlive": 25,
            }],
            "mtu": int(params["mtu"]) if params.get("mtu", "").isdigit()
            else 1280,
        }
        reserved = params.get("reserved") or ""
        if reserved:
            try:
                settings["reserved"] = [int(x) for x in
                                        unquote(reserved).split(",")]
            except ValueError:
                pass
        return {"tag": tag, "protocol": "wireguard", "settings": settings}

    if proto == "hysteria2":
        if p.get("port_range") or params.get("obfs"):
            return None  # port-hopping/obfs فقط در فهرست خام می‌ماند
        auth = p["user"] + (":" + p["password"] if p.get("password")
                            else "")
        auth = auth or params.get("auth") or ""
        if not auth:
            return None
        sni = params.get("sni") or host
        return {"tag": tag, "protocol": "hysteria",
                "settings": {"version": 2, "address": host, "port": port},
                "streamSettings": {
                    "network": "hysteria", "security": "tls",
                    "tlsSettings": {
                        "serverName": sni,
                        "allowInsecure": _truthy(
                            params.get("insecure") or "0"),
                        "alpn": ["h3"],
                    },
                    "hysteriaSettings": {"version": 2, "auth": auth},
                }}

    return None


# ---------------------------------------------------------------------------
# ساخت پیکربندی کامل Xray (json_configs/final_xray.json)
# ---------------------------------------------------------------------------

def generate_final_json(configs: list[Config], max_nodes: int = 300,
                        stats: Optional[dict] = None) -> tuple[dict, int]:
    """پیکربندی Xray با انتخاب خودکار کم‌تأخیرترین گره بساز.

    چون کانفیگ‌ها یکی‌درمیان از پروتکل‌ها چیده شده‌اند، سقف ``max_nodes``
    هم ترکیب پروتکلی متعادلی نگه می‌دارد و هم سربار تست دوره‌ای گره‌ها
    (observatory) را محدود می‌کند. فهرست کامل در ``javidsub`` است.
    """
    outbounds: list[dict] = []
    for cfg in configs:
        if len(outbounds) >= max_nodes:
            break
        if cfg.protocol not in XRAY_PROTOCOLS:
            continue
        tag = f"proxy-{len(outbounds) + 1:03d}-{cfg.protocol}"
        outbound = to_xray_outbound(cfg, tag)
        if outbound:
            outbounds.append(outbound)

    count = len(outbounds)
    # فاصلهٔ تست هر گره: دست‌کم ۳۰ ثانیه، و با گره‌های بیشتر طوری زیاد
    # می‌شود که نرخ متوسط تست از حدود ۲ درخواست در ثانیه بالاتر نرود.
    probe_interval = max(30, (count + 1) // 2)
    by_protocol = (stats or {}).get("by_protocol", {})
    summary = ", ".join(f"{k}:{v}" for k, v in by_protocol.items())

    config: dict = {
        "remarks": f"javidsub | {count} nodes in Xray"
                   + (f" | all: {summary}" if summary else ""),
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": {
                "dns.google": ["8.8.8.8", "8.8.4.4"],
                "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
            },
            "servers": [
                "1.1.1.1",
                {"address": "8.8.8.8",
                 "domains": ["geosite:google", "domain:dns.google"]},
                "localhost",
            ],
            "queryStrategy": "UseIP",
            "tag": "dns-module",
        },
        "inbounds": [
            {
                "tag": "socks-in", "listen": "127.0.0.1", "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
                "sniffing": {"enabled": True,
                             "destOverride": ["http", "tls", "quic"],
                             "routeOnly": True},
            },
            {
                "tag": "http-in", "listen": "127.0.0.1", "port": 10809,
                "protocol": "http",
                "settings": {"userLevel": 8},
                "sniffing": {"enabled": True,
                             "destOverride": ["http", "tls", "quic"],
                             "routeOnly": True},
            },
        ],
        "outbounds": outbounds + [
            {"tag": "direct", "protocol": "freedom",
             "settings": {"domainStrategy": "UseIP"}},
            {"tag": "block", "protocol": "blackhole",
             "settings": {"response": {"type": "http"}}},
        ],
        # observatory کلاسیک، نه burstObservatory: هستهٔ داخل v2rayNG و
        # MahsaNG در نسخه‌های مختلف هر دو را پشتیبانی نمی‌کند و یک فیلد
        # ناشناخته می‌تواند کل کانفیگ را از کار بیندازد.
        "observatory": {
            "subjectSelector": ["proxy-"],
            "probeUrl": "https://www.gstatic.com/generate_204",
            "probeInterval": f"{probe_interval}s",
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": [{
                "tag": "proxy-round",
                "selector": ["proxy-"],
                "fallbackTag": outbounds[0]["tag"] if outbounds else "direct",
                "strategy": {"type": "leastPing"},
            }],
            "rules": [
                # DNS داخلی از مسیر پروکسی (جلوگیری از نشت DNS)
                {"type": "field", "inboundTag": ["dns-module"],
                 "balancerTag": "proxy-round"},
                # شبکهٔ خصوصی مستقیم. عمداً geoip/geosite کشور خاصی
                # نیست: اگر فایل geo داخل برنامه آن دسته را نداشته
                # باشد، کل کانفیگ لود نمی‌شود.
                {"type": "field", "ip": ["geoip:private"],
                 "outboundTag": "direct"},
                {"type": "field", "domain": ["geosite:private"],
                 "outboundTag": "direct"},
                # بقیه از کم‌تأخیرترین گره
                {"type": "field", "network": "tcp,udp",
                 "balancerTag": "proxy-round"},
            ],
        },
        "policy": {
            "levels": {"8": {"handshake": 4, "connIdle": 300,
                             "uplinkOnly": 1, "downlinkOnly": 1}},
            "system": {"statsOutboundUplink": True,
                       "statsOutboundDownlink": True},
        },
        "stats": {},
    }
    return config, count


# ---------------------------------------------------------------------------
# نوشتن خروجی‌ها (اتمیک؛ خروجی قبلی با اجرای ناموفق خراب نمی‌شود)
# ---------------------------------------------------------------------------

def _atomic_write(path: str, content: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    os.replace(tmp, path)


def write_outputs(configs: list[Config], stats: dict,
                  max_nodes: int = 300, base_dir: str = ".") -> dict:
    # اول پیکربندی Xray را بساز؛ اگر هیچ گره قابل‌تبدیلی نبود، هیچ
    # فایلی جایگزین نمی‌شود.
    final_json, xray_count = generate_final_json(configs, max_nodes, stats)
    if xray_count == 0:
        raise RuntimeError(
            "No Xray-convertible configs (vless/vmess/trojan/ss/...) found")

    links = [c.link for c in configs]
    raw_text = "\n".join(links) + "\n"

    _atomic_write(os.path.join(base_dir, "javidsub"), raw_text)

    chunk_dir = os.path.join(base_dir, "json_configs")
    os.makedirs(chunk_dir, exist_ok=True)
    chunk_size = 1000
    chunks = [links[i:i + chunk_size]
              for i in range(0, len(links), chunk_size)] or [[]]
    for idx, chunk in enumerate(chunks, start=1):
        payload = {"chunk_index": idx, "total_configs": len(chunk),
                   "configs": chunk}
        _atomic_write(
            os.path.join(chunk_dir, f"configs_{idx}.json"),
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    # بسته‌های قدیمیِ اضافی را حذف کن تا خروجی کهنه نماند.
    for name in os.listdir(chunk_dir):
        m = re.fullmatch(r"configs_(\d+)\.json", name)
        if m and int(m.group(1)) > len(chunks):
            os.remove(os.path.join(chunk_dir, name))

    _atomic_write(os.path.join(chunk_dir, "all_configs_b64.txt"),
                  b64_encode_text(raw_text) + "\n")

    # final_sub.txt با همان نام قبلی، ولی اشتراک Base64 استاندارد:
    # قالبی که v2rayNG/MahsaNG به‌عنوان Subscription می‌خوانند.
    _atomic_write(os.path.join(base_dir, "final_sub.txt"),
                  b64_encode_text(raw_text) + "\n")
    _atomic_write(os.path.join(chunk_dir, "final_xray.json"),
                  json.dumps(final_json, ensure_ascii=False, indent=2) + "\n")

    full_stats = dict(stats)
    full_stats.update({
        "xray_nodes_in_final_xray": xray_count,
        "generated_at_utc": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
    })
    _atomic_write(os.path.join(chunk_dir, "stats.json"),
                  json.dumps(full_stats, ensure_ascii=False, indent=2) + "\n")
    return full_stats


def main() -> int:
    raw_urls = os.environ.get("SUB_URLS", "")
    urls: list[str] = []
    for token in re.split(r"[\s,]+", raw_urls):
        token = token.strip()
        if token and not token.startswith("#") \
                and token.lower().startswith(("http://", "https://")):
            urls.append(token)
    if not urls:
        logger.error("No subscription URLs in SUB_URLS environment variable")
        return 1

    try:
        max_nodes = int(os.environ.get("MAX_FINAL_NODES", "300"))
    except ValueError:
        max_nodes = 300
    max_nodes = max(1, max_nodes)

    configs, stats = collect(urls)
    logger.info("Sources ok=%d failed=%d | raw=%d invalid=%d dup=%d",
                stats["sources_ok"], stats["sources_failed"],
                stats["raw_links"], stats["invalid_links"],
                stats["duplicates_removed"])
    logger.info("Collected %d unique configs: %s",
                stats["total"], stats["by_protocol"])
    if not configs:
        logger.error("No valid configs collected; previous outputs kept")
        return 1

    try:
        full_stats = write_outputs(configs, stats, max_nodes)
    except Exception as exc:
        logger.error("Writing outputs failed: %s", exc)
        return 1
    logger.info("final_sub.txt: base64 subscription, %d links; "
                "final_xray.json: %d Xray nodes (cap %d)",
                stats["total"], full_stats["xray_nodes_in_final_xray"],
                max_nodes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
