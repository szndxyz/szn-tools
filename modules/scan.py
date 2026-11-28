"""full-scan — one pass over a site: edge, bypass, ports, surface, probes, verdict.

Every finding carries the request that produced it and the bytes it was read
from, so a hit is reproducible and a miss is explainable.

    szn full-scan https://target
    szn full-scan https://target --deep --ports 1-4096
    szn full-scan https://target --origin 203.0.113.10      # straight past the edge
    szn full-scan https://target --cf-clearance <token> --cf-ua "<ua that solved it>"
"""

import http.client
import json
import os
import random
import re
import shutil
import socket
import ssl
import struct
import time
import urllib.parse

import szn
from szn import (BOLD, CYAN, DIM, GREEN, GREY, PINK, PURPLE, RED, YELLOW, Param,
                 _parser, human, log, register, style)
from modules.common import (CMDI, DIRS, PARAMS, SQLI, SSRF_TARGETS, TRAVERSAL, XSS,
                            ensure_state, hostport, norm_url, parallel, print_table,
                            rand_token, read_text, report as _report, write_json)

# ------------------------------------------------------------- edge ranges ---

# Cloudflare's published edge ranges. They move a few times a year; the live
# list is https://www.cloudflare.com/ips-v4 - refresh it if a hit looks wrong.
CF_V4 = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
)

CF_V6 = ("2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
         "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32")

# --------------------------------------------------------------- profiles ---
#
# A bot check scores consistency, not intent: the UA has to agree with the
# client hints, the header order has to match a real browser, and the TLS
# handshake has to look like that browser's. These are the profiles it expects.

CHROME_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
FIREFOX_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) "
              "Gecko/20100101 Firefox/133.0")
SAFARI_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
             "(KHTML, like Gecko) Version/18.1 Safari/605.1.15")
GOOGLEBOT_UA = ("Mozilla/5.0 (compatible; Googlebot/2.1; "
                "+http://www.google.com/bot.html)")
CURL_UA = "curl/8.10.1"

# Chrome's TLS 1.2 cipher order. JA3 hashes the client hello, so the order is the
# fingerprint; OpenSSL honours this for <=1.2 suites only, and no GREASE is
# available through the stdlib - that gap is stated in the phase output.
CHROME_CIPHERS = (":".join([
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-RSA-AES128-SHA", "ECDHE-RSA-AES256-SHA",
    "AES128-GCM-SHA256", "AES256-GCM-SHA384", "AES128-SHA", "AES256-SHA",
]))

PROFILES = {
    "chrome": {
        "ua": CHROME_UA,
        "order": ("host", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
                  "upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site",
                  "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
                  "accept-encoding", "accept-language", "cookie", "priority"),
        "fixed": {
            "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "upgrade-insecure-requests": "1",
            "accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,"
                       "image/avif,image/webp,image/apng,*/*;q=0.8,"
                       "application/signed-exchange;v=b3;q=0.7"),
            "sec-fetch-site": "none",
            "sec-fetch-mode": "navigate",
            "sec-fetch-user": "?1",
            "sec-fetch-dest": "document",
            "accept-encoding": "gzip, deflate",
            "accept-language": "en-US,en;q=0.9",
            "priority": "u=0, i",
        },
        "ciphers": CHROME_CIPHERS,
    },
    "firefox": {
        "ua": FIREFOX_UA,
        "order": ("host", "user-agent", "accept", "accept-language", "accept-encoding",
                  "cookie", "upgrade-insecure-requests", "sec-fetch-dest",
                  "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "priority"),
        "fixed": {
            "accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,"
                       "image/avif,image/webp,*/*;q=0.8"),
            "accept-language": "en-US,en;q=0.5",
            "accept-encoding": "gzip, deflate",
            "upgrade-insecure-requests": "1",
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-user": "?1",
            "priority": "u=0, i",
        },
        "ciphers": CHROME_CIPHERS,
    },
    "safari": {
        "ua": SAFARI_UA,
        "order": ("host", "accept", "sec-fetch-site", "accept-language", "user-agent",
                  "sec-fetch-dest", "accept-encoding", "cookie"),
        "fixed": {
            "accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            "accept-language": "en-US,en;q=0.9",
            "accept-encoding": "gzip, deflate",
            "sec-fetch-site": "none",
            "sec-fetch-dest": "document",
        },
        "ciphers": CHROME_CIPHERS,
    },
    "googlebot": {
        "ua": GOOGLEBOT_UA,
        "order": ("host", "user-agent", "accept", "accept-encoding", "cookie"),
        "fixed": {"accept": "*/*", "accept-encoding": "gzip, deflate"},
        "ciphers": CHROME_CIPHERS,
    },
    "curl": {
        "ua": CURL_UA,
        "order": ("host", "user-agent", "accept", "cookie"),
        "fixed": {"accept": "*/*"},
        "ciphers": "DEFAULT",
    },
}

# ------------------------------------------------------------- signatures ---

CHALLENGE_MARKS = (
    "just a moment", "attention required! | cloudflare", "checking your browser",
    "cf-browser-verification", "cf_chl_opt", "_cf_chl_", "challenge-platform",
    "cdn-cgi/challenge-platform", "enable javascript and cookies to continue",
    "verifying you are human", "ddos protection by", "sgcaptcha", "px-captcha",
    "please wait while we verify", "unusual traffic from your computer",
)

WAF_MARKS = (
    ("cloudflare", ("cf-ray", "cf-cache-status", "__cf_bm", "cloudflare")),
    ("akamai", ("akamai", "ak-bmsc", "_abck", "bm_sz")),
    ("imperva", ("incap_ses", "visid_incap", "x-iinfo", "imperva")),
    ("sucuri", ("x-sucuri-id", "sucuri")),
    ("aws waf", ("awswaf", "x-amzn-waf", "aws-waf")),
    ("f5", ("bigipserver", "x-wa-info", "f5")),
    ("fastly", ("x-fastly", "fastly-io", "fastly")),
    ("azure front door", ("x-azure-ref", "azurefd")),
)

SQL_ERRORS = (
    "you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark",
    "quoted string not properly terminated", "pg_query", "postgresql error",
    "ora-00933", "ora-01756", "sqlite3.operationalerror", "sqlstate[",
    "microsoft ole db provider for sql server", "syntax error at or near",
    "division by zero", "supplied argument is not a valid mysql",
)

VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")

TOP_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465,
    512, 513, 514, 587, 631, 636, 873, 993, 995, 1025, 1080, 1433, 1521, 1723,
    2049, 2082, 2083, 2086, 2087, 2095, 2096, 3000, 3128, 3268, 3306, 3389,
    4443, 4444, 5000, 5432, 5555, 5601, 5900, 5984, 5985, 5986, 6379, 6443,
    7001, 7002, 8000, 8008, 8009, 8080, 8081, 8088, 8090, 8161, 8180, 8443,
    8500, 8888, 8983, 9000, 9042, 9090, 9092, 9200, 9300, 9418, 10000, 10250,
    11211, 15672, 27017, 27018, 50000,
)

EXPOSED = (
    (".git/config", "git repository", "high"),
    (".git/HEAD", "git repository", "high"),
    (".svn/entries", "subversion metadata", "high"),
    (".env", "environment file", "critical"),
    (".env.local", "environment file", "critical"),
    (".env.production", "environment file", "critical"),
    ("web.config", "iis config", "high"),
    ("config.php.bak", "php backup", "high"),
    ("backup.sql", "sql dump", "critical"),
    ("dump.sql", "sql dump", "critical"),
    ("db.sql", "sql dump", "critical"),
    (".DS_Store", "mac metadata", "low"),
    ("phpinfo.php", "php info page", "high"),
    ("info.php", "php info page", "high"),
    ("server-status", "apache status", "high"),
    ("server-info", "apache info", "high"),
    ("actuator", "spring actuator", "high"),
    ("actuator/env", "spring env", "critical"),
    ("actuator/heapdump", "spring heap dump", "critical"),
    ("actuator/health", "spring health", "info"),
    ("swagger-ui.html", "swagger ui", "medium"),
    ("swagger.json", "openapi spec", "medium"),
    ("v2/api-docs", "openapi spec", "medium"),
    ("api/docs", "api docs", "low"),
    ("graphql", "graphql endpoint", "medium"),
    ("console", "admin console", "high"),
    ("admin/", "admin panel", "medium"),
    ("wp-config.php.bak", "wordpress backup", "critical"),
    ("xmlrpc.php", "wordpress xmlrpc", "medium"),
    ("robots.txt", "robots", "info"),
    ("sitemap.xml", "sitemap", "info"),
    ("crossdomain.xml", "flash policy", "low"),
    ("elmah.axd", "error log", "high"),
    ("trace.axd", "asp.net trace", "high"),
    (".htaccess", "apache config", "medium"),
    ("composer.lock", "php dependency lock", "medium"),
    ("package-lock.json", "node dependency lock", "low"),
)

# fingerprint -> the probe in this bench that already exercises it
EXPLOIT_HINTS = (
    ("nginx", "1.27.4", "nginx2root", "h2 request smuggling in 1.27.3 and earlier"),
    ("rails", "", "ruby2shell", "h2 header fold reaches the Ruby app server"),
    ("ruby", "", "ruby2shell", "h2 header fold reaches the Ruby app server"),
    ("php", "", "php2shell", "upload-to-execute chain on php-fpm"),
    ("express", "", "node2shell", "prototype pollution to command execution"),
    ("node", "", "node2shell", "prototype pollution to command execution"),
    ("next.js", "", "react2shell", "server-action deserialization"),
    ("react", "", "react2shell", "server-action deserialization"),
    ("http/2", "", "rapidreset", "stream reset amplification"),
)

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_COLOR = {"critical": RED, "high": RED, "medium": YELLOW, "low": CYAN, "info": GREY}

# ---------------------------------------------------------------- helpers ---


def _ip_int(ip: str) -> int:
    if ":" in ip:
        packed = socket.inet_pton(socket.AF_INET6, ip)
        return int.from_bytes(packed, "big")
    return int.from_bytes(socket.inet_aton(ip), "big")


def _cidr_has(ip: str, cidr: str) -> bool:
    try:
        net, bits = cidr.split("/")
        span = int(bits)
        if (":" in ip) != (":" in net):
            return False
        shift = (128 if ":" in ip else 32) - span
        return (_ip_int(ip) >> shift) == (_ip_int(net) >> shift)
    except Exception:
        return False


def edge_of(ip: str) -> str:
    """Which edge network this address belongs to, by published range."""
    for cidr in CF_V4 + CF_V6:
        if _cidr_has(ip, cidr):
            return "cloudflare"
    return ""


def resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    out: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out


def is_challenge(status: int, body: str, headers: dict[str, str]) -> str:
    """The marker that says 'you were stopped', or '' when the page came through."""
    low = body[:20000].lower()
    for mark in CHALLENGE_MARKS:
        if mark in low:
            return mark
    if status in (403, 429, 503) and ("cf-ray" in headers or "cf-cache-status" in headers):
        return f"{status} from the edge"
    if status == 429:
        return "429 rate limited"
    return ""


def detect_waf(headers: dict[str, str], body: str) -> list[str]:
    blob = " ".join(headers.keys()) + " " + body[:8000].lower()
    hits = []
    for name, marks in WAF_MARKS:
        if any(m in blob for m in marks):
            hits.append(name)
    return hits


def _cookie_pairs(set_cookie: str) -> list[tuple[str, str]]:
    out = []
    for line in set_cookie.split("\n"):
        head = line.split(";", 1)[0].strip()
        if "=" in head:
            k, v = head.split("=", 1)
            out.append((k.strip(), v.strip()))
    return out


def _say(text: str, indent: int = 11, cap: int = 104) -> None:
    """A phase line that wraps to the window instead of running off the edge."""
    cols = max(60, min(shutil.get_terminal_size((110, 30)).columns, cap))
    pad = " " * indent
    for line in szn.wrap_ansi(text, max(30, cols - indent)):
        print(pad + line)


class Browser:
    """An HTTP/1.1 client that sends a browser's headers in a browser's order.

    `http.client` is used directly instead of urllib because urllib normalises
    and reorders headers, and header order is half of what the bot check reads.
    """

    def __init__(self, url: str, profile: str = "chrome", timeout: float = 8.0,
                 origin: str = "", clearance: str = "", cf_ua: str = "",
                 insecure: bool = True) -> None:
        self.base = norm_url(url).rstrip("/")
        parts = urllib.parse.urlsplit(self.base)
        self.scheme = parts.scheme or "http"
        self.host = parts.hostname or ""
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        self.profile_name = profile if profile in PROFILES else "chrome"
        self.timeout = timeout
        self.origin = origin.strip()
        self.clearance = clearance.strip()
        self.cf_ua = cf_ua.strip()
        self.insecure = insecure
        self.cookies: dict[str, str] = {}
        self.last_error = ""
        self._ctx_cache: ssl.SSLContext | None = None
        self._conn: http.client.HTTPConnection | None = None
        self._conn_key: tuple = ()

    # -- transport ---------------------------------------------------------
    def _ctx(self) -> ssl.SSLContext:
        """The context for this profile, built once.

        ssl._create_unverified_context() plus set_ciphers parses an OpenSSL
        cipher string - ~0.5 ms, and it was being paid on every single request.
        """
        if self._ctx_cache is not None:
            return self._ctx_cache
        prof = PROFILES[self.profile_name]
        ctx = ssl._create_unverified_context() if self.insecure \
            else ssl.create_default_context()
        try:
            ctx.set_ciphers(prof["ciphers"])
        except ssl.SSLError:
            pass
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except (AttributeError, ValueError):
            pass
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except NotImplementedError:
            pass
        self._ctx_cache = ctx
        return ctx

    def _target(self) -> tuple[str, int]:
        """(host, port) to connect to - --origin overrides the host, as before."""
        if not self.origin:
            return self.host, self.port
        target_host = self.origin
        if target_host.count(":") == 1 and not target_host.startswith("["):
            host, port_text = target_host.rsplit(":", 1)
            if port_text.isdigit():
                return host, int(port_text)
        return target_host, self.port

    def _drop(self) -> None:
        conn, self._conn = self._conn, None
        self._conn_key = ()
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _connect(self) -> http.client.HTTPConnection:
        """Open a fresh connection and keep it for the next request.

        One connection per Browser, not one per request: a handshake per
        attempt was the single largest cost in a password run, and it is pure
        overhead - the requests are identical either way.
        """
        host, port = self._target()
        conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
        if self.scheme == "https":
            raw = socket.create_connection((host, port), self.timeout)
            tls = self._ctx().wrap_socket(raw, server_hostname=self.host)
            conn.sock = tls
        else:
            conn.connect()
        self._conn = conn
        self._conn_key = (self.scheme, host, port, self.host,
                          self.profile_name, self.insecure)
        return conn

    def get(self, path: str, profile: str | None = None, method: str = "GET",
            body: bytes | None = None, extra: dict[str, str] | None = None,
            host_header: str = "") -> dict:
        """One request. Returns status, headers, body, elapsed - never raises."""
        name = profile or self.profile_name
        prof = PROFILES.get(name, PROFILES["chrome"])
        ua = prof["ua"]
        if self.cf_ua:
            ua = self.cf_ua

        jar = dict(self.cookies)
        if self.clearance:
            jar["cf_clearance"] = self.clearance
        cookie = "; ".join(f"{k}={v}" for k, v in jar.items())

        values = dict(prof["fixed"])
        values["user-agent"] = ua
        values["host"] = host_header or urllib.parse.urlsplit(self.base).netloc

        out = {"status": 0, "reason": "", "headers": {}, "body": b"", "text": "",
               "elapsed": 0.0, "error": "", "url": path}
        started = time.perf_counter()
        # Two passes at most. The first rides the kept connection; if that
        # socket had gone stale the second opens a new one and resends. A
        # server that answers `connection: close` drops the socket so the next
        # request pays a handshake instead of failing once.
        for attempt in (0, 1):
            conn = self._conn if attempt == 0 else None
            try:
                if conn is None:
                    conn = self._connect()
                conn.putrequest(method, path, skip_host=True,
                                skip_accept_encoding=True)
                for key in prof["order"]:
                    if key == "cookie":
                        if cookie:
                            conn.putheader("cookie", cookie)
                        continue
                    if key in values:
                        conn.putheader(key, values[key])
                for key, val in (extra or {}).items():
                    conn.putheader(key, val)
                if body is not None:
                    conn.putheader("content-length", str(len(body)))
                conn.endheaders(body)

                resp = conn.getresponse()
                raw = resp.read()
                if resp.will_close:
                    self._drop()
                out["status"] = resp.status
                out["reason"] = resp.reason or ""
                hdrs: dict[str, str] = {}
                cookies = []
                for key, val in resp.getheaders():
                    low = key.lower()
                    if low == "set-cookie":
                        cookies.append(val)
                    hdrs[low] = val
                if cookies:
                    hdrs["set-cookie"] = "\n".join(cookies)
                    for k, v in _cookie_pairs(hdrs["set-cookie"]):
                        self.cookies[k] = v
                out["headers"] = hdrs
                out["body"] = szn._decompress(raw, hdrs)
                out["text"], _ = szn._decode(out["body"], hdrs)
                out["url"] = f"{self.scheme}://{values['host']}{path}"
                break
            except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                self._drop()
                if attempt:
                    out["error"] = str(exc) or exc.__class__.__name__
        out["elapsed"] = time.perf_counter() - started
        return out

    # -- convenience -------------------------------------------------------
    def fetch(self, path: str = "/", **kw) -> dict:
        return self.get(path, **kw)

    def follow(self, resp: dict, limit: int = 4) -> dict:
        """Walk redirects by hand so the header order survives every hop."""
        seen = 0
        while seen < limit and resp.get("status") in (301, 302, 303, 307, 308):
            loc = resp["headers"].get("location", "")
            if not loc:
                break
            nxt = urllib.parse.urlsplit(urllib.parse.urljoin(self.base, loc))
            path = nxt.path or "/"
            if nxt.query:
                path += "?" + nxt.query
            resp = self.get(path, host_header=nxt.netloc or "")
            seen += 1
        return resp


def _tls_report(host: str, port: int, timeout: float) -> dict:
    """Version, cipher, ALPN, and certificate facts - one handshake, no guessing."""
    info = {"version": "", "cipher": "", "alpn": "", "subject": "", "issuer": "",
            "expires": "", "days_left": -1, "error": ""}
    ctx = ssl._create_unverified_context()
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except NotImplementedError:
        pass
    try:
        raw = socket.create_connection((host, port), timeout)
        with ctx.wrap_socket(raw, server_hostname=host) as sock:
            info["version"] = sock.version() or ""
            cipher = sock.cipher()
            info["cipher"] = cipher[0] if cipher else ""
            info["alpn"] = sock.selected_alpn_protocol() or ""
            cert = sock.getpeercert() or {}
            info["subject"] = _cert_name(cert, "subject")
            info["issuer"] = _cert_name(cert, "issuer")
            info["expires"] = cert.get("notAfter", "")
            if cert.get("notAfter"):
                try:
                    when = ssl.cert_time_to_seconds(cert["notAfter"])
                    info["days_left"] = int((when - time.time()) / 86400)
                except ValueError:
                    pass
    except (OSError, ssl.SSLError) as exc:
        info["error"] = str(exc) or exc.__class__.__name__
    return info


def _cert_name(cert: dict, field: str) -> str:
    for rdn in cert.get(field, ()) or ():
        for key, val in rdn:
            if key in ("commonName", "organizationName"):
                return val
    return ""


# --------------------------------------------------------- h2 fingerprint ---
#
# The Akamai-style fingerprint is built from what the client *sends*: SETTINGS
# values, the connection-level WINDOW_UPDATE, the PRIORITY frames, and the
# header order. Reading the response would need a full HPACK/Huffman decoder,
# so this probe reports what the server answered at the frame level only.

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
F_DATA, F_HEADERS, F_PRIORITY, F_RST, F_SETTINGS = 0x0, 0x1, 0x2, 0x3, 0x4
F_PUSH, F_PING, F_GOAWAY, F_WINDOW, F_CONT = 0x5, 0x6, 0x7, 0x8, 0x9
END_STREAM, END_HEADERS, ACK = 0x1, 0x4, 0x1

# Chrome 131's SETTINGS payload: header table 65536, enable_push 0, max streams
# 1000, initial window 6291456, max header list 262144.
CHROME_SETTINGS = struct.pack(">HIHIHIHIHI", 0x1, 65536, 0x2, 0, 0x4, 1000,
                              0x5, 6291456, 0x6, 262144)


def _hframe(kind: int, flags: int, stream: int, payload: bytes = b"") -> bytes:
    return (struct.pack(">I", len(payload))[1:] + bytes([kind, flags])
            + struct.pack(">I", stream & 0x7FFFFFFF) + payload)


def _hpack_int(value: int, prefix: int) -> bytes:
    limit = (1 << prefix) - 1
    if value < limit:
        return bytes([value])
    out = bytearray([limit])
    value -= limit
    while value >= 128:
        out.append((value % 128) + 128)
        value //= 128
    out.append(value)
    return bytes(out)


def _hpack_str(text: str) -> bytes:
    blob = text.encode("utf-8")
    return _hpack_int(len(blob), 7) + blob


STATIC_INDEX = {
    ":authority": 1, ":method": 2, ":path": 4, ":scheme": 7,
    "accept-encoding": 16, "accept-language": 17, "accept": 19,
    "cookie": 32, "host": 38, "referer": 51, "user-agent": 58,
}


def _hpack_header(name: str, value: str) -> bytes:
    """Literal header field, never indexed, never Huffman-encoded.

    Unindexed literals are mandatory-to-accept in HPACK, so this stays valid
    without shipping a 257-entry Huffman table just to encode.
    """
    idx = STATIC_INDEX.get(name)
    if idx:
        out = _hpack_int(idx, 4)
        return out + _hpack_str(value)
    return b"\x00" + _hpack_str(name) + _hpack_str(value)


def _h2_block(path: str, authority: str, headers: list[tuple[str, str]]) -> bytes:
    block = (b"\x82"                                   # :method GET (indexed)
             + b"\x87"                                 # :scheme https (indexed)
             + _hpack_header(":authority", authority)
             + (_hpack_int(4, 4) if path == "/" else _hpack_header(":path", path)))
    for name, value in headers:
        block += _hpack_header(name, value)
    return block


def h2_fingerprint(host: str, port: int, tls: bool, path: str = "/",
                   timeout: float = 6.0) -> dict:
    """Send a Chrome-shaped h2 handshake and report the frames that come back."""
    info = {"ok": False, "alpn": "", "settings": [], "frames": [], "error": ""}
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout)
        if tls:
            ctx = ssl._create_unverified_context()
            try:
                ctx.set_ciphers(CHROME_CIPHERS)
                ctx.set_alpn_protocols(["h2", "http/1.1"])
            except (ssl.SSLError, NotImplementedError):
                pass
            sock = ctx.wrap_socket(sock, server_hostname=host)
            info["alpn"] = sock.selected_alpn_protocol() or ""
            if info["alpn"] != "h2":
                info["error"] = f"alpn={info['alpn'] or 'none'}"
                return info
        sock.settimeout(timeout)
        sock.sendall(H2_PREFACE + _hframe(F_SETTINGS, 0, 0, CHROME_SETTINGS))
        sock.sendall(_hframe(F_WINDOW, 0, 0, struct.pack(">I", 15663105)))
        sock.sendall(_hframe(F_PRIORITY, 0, 3,
                             struct.pack(">IB", 0, 201) + struct.pack(">I", 0)))
        block = _h2_block(path, urllib.parse.urlsplit(
            ("https://" if tls else "http://") + host).netloc or host,
            [("user-agent", CHROME_UA),
             ("accept", "*/*"),
             ("accept-encoding", "gzip, deflate"),
             ("accept-language", "en-US,en;q=0.9")])
        sock.sendall(_hframe(F_HEADERS, END_HEADERS, 1, block))

        buf = b""
        deadline = time.perf_counter() + timeout
        last_frame = time.perf_counter()
        while time.perf_counter() < deadline and len(info["frames"]) < 64:
            try:
                chunk = sock.recv(65535)
            except socket.timeout:
                # a browser-shaped handshake answers in a few frames; once the
                # stream settles there is nothing left worth waiting for
                if info["frames"] and time.perf_counter() - last_frame > 0.8:
                    break
                continue
            if not chunk:
                break
            if not info["frames"] and chunk[:5] in (b"HTTP/", b"HTTP"):
                # a 1.1 server answers the h2 preface in plain text
                info["error"] = "answered the h2 preface in plain http"
                return info
            buf += chunk
            last_frame = time.perf_counter()
            while len(buf) >= 9:
                length = int.from_bytes(buf[:3], "big")
                if len(buf) < 9 + length:
                    break
                kind = buf[3]
                flags = buf[4]
                stream = int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
                payload = buf[9:9 + length]
                buf = buf[9 + length:]
                info["frames"].append((kind, flags, stream, len(payload)))
                if kind == F_SETTINGS and not flags & ACK:
                    pairs = []
                    for off in range(0, len(payload) - 5, 6):
                        key, val = struct.unpack(">HI", payload[off:off + 6])
                        pairs.append((key, val))
                    info["settings"] = pairs
                    try:
                        sock.sendall(_hframe(F_SETTINGS, ACK, 0))
                    except OSError:
                        pass
                if kind == F_GOAWAY:
                    info["frames"].append((F_GOAWAY, 0, 0, 0))
                    break
        info["ok"] = bool(info["settings"]) or any(f[0] == F_SETTINGS for f in info["frames"])
        if not info["ok"] and not info["error"]:
            info["error"] = "no h2 frames came back"
    except (OSError, ssl.SSLError) as exc:
        info["error"] = str(exc) or exc.__class__.__name__
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return info


# ------------------------------------------------------------------ ports ---


def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        elif part.isdigit():
            ports.add(int(part))
        else:
            raise ValueError(part)
    return sorted(p for p in ports if 0 < p < 65536)


def scan_ports(ip: str, ports: list[int], workers: int, timeout: float) -> list[tuple]:
    """Connect scan with a banner read; a closed port costs one RST, nothing more."""

    def one(port: int):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) != 0:
                return None
            banner = ""
            sock.settimeout(min(1.2, timeout))
            try:
                probe = b"\r\n"
                if port in (80, 8080, 8000, 8888, 8081):
                    probe = b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n" % ip.encode()
                sock.sendall(probe)
                raw = sock.recv(256).decode("utf-8", "replace")
                first_line = raw.splitlines()[0].strip() if raw.strip() else ""
                banner = first_line[:60]
            except (OSError, socket.timeout):
                pass
            return (port, service_of(port), banner)
        finally:
            sock.close()

    found = parallel(one, ports, workers)
    return [row for row in found if row]


SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync", 993: "imaps",
    995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp",
    2049: "nfs", 2082: "cpanel", 2083: "cpanel-tls", 3000: "dev-server",
    3128: "squid", 3306: "mysql", 3389: "rdp", 4443: "https-alt", 5000: "app",
    5432: "postgres", 5555: "adb", 5601: "kibana", 5900: "vnc", 5984: "couchdb",
    5985: "winrm", 6379: "redis", 7001: "weblogic", 8000: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8088: "yarn", 8443: "https-alt",
    8888: "http-alt", 9000: "php-fpm", 9090: "prometheus", 9092: "kafka",
    9200: "elasticsearch", 9300: "elasticsearch", 11211: "memcached",
    15672: "rabbitmq", 27017: "mongodb", 27018: "mongodb",
}


def service_of(port: int) -> str:
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port)
    except OSError:
        return "?"


# ---------------------------------------------------------------- surface ---

LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)""", re.I)
FORM_RE = re.compile(r"<form\b[^>]*>", re.I)
INPUT_RE = re.compile(r"<input\b[^>]*name\s*=\s*[\"']([^\"']+)", re.I)
JS_URL_RE = re.compile(r"""["'](/(?:api|v\d|graphql|rest|internal)[^"'\s]*)["']""", re.I)


def crawl(browser: Browser, start: dict, limit: int) -> dict:
    """Same-origin links, forms, and the query parameters they expose."""
    base_host = browser.host
    seen_paths: set[str] = set()
    links: list[str] = []
    forms: list[dict] = []
    params: set[str] = set()
    queue = [urllib.parse.urlsplit(browser.base).path or "/"]
    pages = 0

    while queue and pages < limit:
        path = queue.pop(0)
        if path in seen_paths:
            continue
        seen_paths.add(path)
        resp = start if pages == 0 and path == (urllib.parse.urlsplit(browser.base).path or "/") \
            else browser.get(path)
        pages += 1
        if resp.get("error") or not resp.get("text"):
            continue
        body = resp["text"]
        for raw in LINK_RE.findall(body):
            full = urllib.parse.urljoin(browser.base + path, raw)
            parts = urllib.parse.urlsplit(full)
            if parts.hostname and parts.hostname != base_host:
                continue
            if parts.scheme and parts.scheme not in ("http", "https"):
                continue
            target = parts.path or "/"
            if parts.query:
                target += "?" + parts.query
                for key in urllib.parse.parse_qs(parts.query):
                    params.add(key)
            if target not in seen_paths and len(links) < 400:
                links.append(target)
                if "?" not in target and len(queue) < 120:
                    queue.append(target)
        for tag in FORM_RE.findall(body):
            action = re.search(r"""action\s*=\s*["']([^"']*)""", tag, re.I)
            method = re.search(r"""method\s*=\s*["']([^"']*)""", tag, re.I)
            forms.append({"action": (action.group(1) if action else path) or path,
                          "method": (method.group(1) if method else "get").upper()})
        for name in INPUT_RE.findall(body):
            params.add(name)
        for path_hint in JS_URL_RE.findall(body):
            if len(links) < 400:
                links.append(path_hint)
                for key in urllib.parse.parse_qs(urllib.parse.urlsplit(path_hint).query):
                    params.add(key)

    return {"links": links, "forms": forms, "params": sorted(params),
            "pages": pages, "paths": sorted(seen_paths)}


def probe_exposed(browser: Browser, baseline: dict) -> list[tuple]:
    """Paths that answer differently from a random path - i.e. they exist."""

    def one(item):
        path, label, sev = item
        resp = browser.get("/" + path.lstrip("/"))
        if resp.get("error") or resp["status"] == 0:
            return None
        if resp["status"] >= 400:
            return None
        if resp["status"] == baseline["status"] and \
                abs(len(resp["body"]) - len(baseline["body"])) <= 24:
            return None
        mark = is_challenge(resp["status"], resp["text"], resp["headers"])
        if mark:
            return None
        return (sev, path, label, f"{resp['status']} {human(len(resp['body']))}")

    rows = parallel(one, EXPOSED, 8)
    return [r for r in rows if r]


# ----------------------------------------------------------------- probes ---

INJECT_MARK = "szn7x"

# Names worth trying on a path that exposes none of its own. A page with a
# hidden parameter is still a parameter - it just isn't linked.
COMMON_PARAMS = ("id", "q", "s", "page", "file", "url", "search", "cat", "pid",
                 "item", "name", "path", "lang", "view", "ref", "next")


STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
              ".woff", ".woff2", ".ttf", ".map", ".webp", ".avif")

# Endpoints that take a parameter but are rarely linked from the front page.
DEEP_PATHS = ("/item", "/search", "/product", "/page", "/view", "/article",
              "/index.php", "/download", "/file", "/report", "/api", "/api/v1",
              "/user", "/profile", "/news", "/blog")


def _probe_pairs(surface: dict, deep: bool) -> list[tuple[str, str]]:
    """(path, parameter) pairs to test, cheapest coverage first.

    Parameters the page actually exposes come first; on the entry path the
    common names are tried too, because a hidden parameter is still reachable.
    """
    paths = [p.split("?")[0] for p in surface["paths"]]
    paths = [p for p in paths if not p.lower().endswith(STATIC_EXT)]
    paths = paths[:8 if deep else 3] or ["/"]
    if deep:
        paths += [p for p in DEEP_PATHS if p not in paths]
    known = surface["params"][:10 if deep else 6]
    guesses = COMMON_PARAMS[:10 if deep else 6]
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    cap = 60 if deep else 14
    for index, path in enumerate(paths):
        names = list(known)
        if index == 0 or not names:
            names += [g for g in guesses if g not in names]
        elif deep:
            names += [g for g in guesses if g not in names][:4]
        if deep and index > 0:
            names = names[:5]
        for name in names:
            key = (path, name)
            if key in seen:
                continue
            seen.add(key)
            pairs.append(key)
            if len(pairs) >= cap:
                return pairs
    return pairs


def _payload_url(browser: Browser, path: str, param: str, payload: str) -> str:
    parts = urllib.parse.urlsplit(urllib.parse.urljoin(browser.base, path))
    query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    query[param] = [payload]
    flat = "&".join(f"{urllib.parse.quote(k)}={urllib.parse.quote(v[0])}"
                    for k, v in query.items())
    return (parts.path or "/") + "?" + flat


def run_probes(browser: Browser, pairs: list[tuple[str, str]],
               timeout: float) -> list[dict]:
    """One request per class per parameter. A hit is evidence, not a hunch."""
    findings: list[dict] = []
    base_path = pairs[0][0] if pairs else "/"
    base = browser.get(base_path)
    if base.get("error"):
        return findings

    def add(sev, area, what, detail, fix):
        findings.append({"sev": sev, "area": area, "what": what,
                         "detail": detail, "fix": fix})

    # --- transport and header posture --------------------------------------
    hdrs = base["headers"]
    if browser.scheme == "https":
        if "strict-transport-security" not in hdrs:
            add("medium", "tls", "no HSTS header",
                "a plain-http request to this host is not upgraded",
                "send Strict-Transport-Security: max-age=31536000; includeSubDomains")
        if "content-security-policy" not in hdrs:
            add("medium", "headers", "no content-security-policy",
                "any injected script runs with the page's own origin",
                "add a CSP that allows only the sources actually used")
        for name, why in (("x-frame-options", "clickjacking"), ("x-content-type-options",
                                                               "MIME sniffing")):
            if name not in hdrs:
                add("low", "headers", f"no {name}", f"{why} is not blocked by a header",
                    f"send {name}: {'DENY' if 'frame' in name else 'nosniff'}")
    else:
        add("high", "tls", "served over plain http",
            "everything on this origin, including cookies, travels in clear text",
            "redirect 80 to 443 and send HSTS")
    if "referrer-policy" not in hdrs:
        add("low", "headers", "no referrer-policy",
            "full URLs leak to third parties in the Referer header",
            "send Referrer-Policy: strict-origin-when-cross-origin")
    server = hdrs.get("server", "")
    powered = hdrs.get("x-powered-by", "")
    if server or powered:
        add("low", "headers", "version disclosure",
            f"server={server or '-'} powered-by={powered or '-'}",
            "strip the version strings; they pick the exploit for an attacker")

    cookies = hdrs.get("set-cookie", "")
    for key, val in _cookie_pairs(cookies):
        low = cookies.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in low]
        if missing:
            add("medium", "cookies", f"cookie {key} is missing {', '.join(missing)}",
                "readable by script, or sent over http, or sent cross-site",
                "set Secure; HttpOnly; SameSite=Lax on every session cookie")
        break

    # --- CORS --------------------------------------------------------------
    origin_probe = "https://szn-" + rand_token(6) + ".test"
    cors = browser.get(base_path, extra={"origin": origin_probe})
    acao = cors["headers"].get("access-control-allow-origin", "")
    acac = cors["headers"].get("access-control-allow-credentials", "")
    if acao == origin_probe and acac.lower() == "true":
        add("high", "cors", "any origin can read authenticated responses",
            f"reflects Origin {origin_probe} with credentials=true",
            "echo only an allow-list of origins, never the request's own")
    elif acao == "*" and acac.lower() == "true":
        add("medium", "cors", "wildcard origin with credentials",
            "Access-Control-Allow-Origin: * together with credentials=true",
            "drop the wildcard when credentials are allowed")

    # --- methods -----------------------------------------------------------
    for method, sev, why in (("TRACE", "low", "echoes the request back; enables XST"),
                             ("PUT", "medium", "a write method answering is a write path"),
                             ("DELETE", "medium", "a delete method answering is a delete path")):
        resp = browser.get(base_path, method=method)
        if resp["status"] and resp["status"] < 400 and resp["status"] != 405:
            add(sev, "methods", f"{method} is accepted",
                f"answered {resp['status']} on {base_path}", f"disable {method} at the edge")

    # --- directory listing -------------------------------------------------
    if "index of /" in base["text"][:4000].lower():
        add("medium", "surface", "directory listing is on",
            "the server prints its own file index",
            "turn off autoindex / enable directory browsing off")

    # --- per-parameter injection ------------------------------------------
    for path, param in pairs:
        where = f"{path}?{param}"

        # reflected xss
        xss_payload = f"{INJECT_MARK}\"><svg/onload=alert(1)>"
        resp = browser.get(_payload_url(browser, path, param, xss_payload))
        body = resp.get("text", "")
        if f"{INJECT_MARK}\"><svg" in body:
            add("high", "xss", f"reflected xss in {param}",
                f"marker and tag came back unescaped from {where}",
                "encode output per context; add a CSP as a second layer")

        # sql injection, error based
        for payload in ("'", "\"", "')", "1' ORDER BY 999-- -"):
            resp = browser.get(_payload_url(browser, path, param, payload))
            low = resp.get("text", "")[:6000].lower()
            hit = next((e for e in SQL_ERRORS if e in low), "")
            if hit:
                add("critical", "sqli", f"sql error reflected through {param}",
                    f"payload {payload!r} on {where} produced: {hit}",
                    "parameterise the query; the error text is the giveaway")
                break

        # command injection
        cmdi_payload = ";echo SZN_$((7*7))"
        resp = browser.get(_payload_url(browser, path, param, cmdi_payload))
        if "SZN_49" in resp.get("text", ""):
            add("critical", "cmdi", f"command injection through {param}",
                f"the shell evaluated $((7*7)) and echoed SZN_49 at {where}",
                "never pass a parameter to a shell; use an argument vector")

        # path traversal
        trav = "../../../../../../etc/passwd"
        resp = browser.get(_payload_url(browser, path, param, trav))
        if "root:x:0:0" in resp.get("text", ""):
            add("critical", "traversal", f"path traversal through {param}",
                f"/etc/passwd came back through {where}",
                "resolve and confine the path; reject '..' after decoding")

        # open redirect
        redir = "//szn-redirect.test/x"
        resp = browser.get(_payload_url(browser, path, param, redir))
        loc = resp["headers"].get("location", "")
        if "szn-redirect.test" in loc:
            add("medium", "redirect", f"open redirect through {param}",
                f"Location: {loc[:70]}", "allow-list redirect targets by host")

        # server-side fetch
        if param.lower() in ("url", "uri", "path", "src", "dest", "target",
                             "redirect", "next", "image", "file", "page", "fetch"):
            probe = "http://127.0.0.1:1/szn-ssrf-probe"
            resp = browser.get(_payload_url(browser, path, param, probe))
            blob = (resp.get("text", "") + " " + resp.get("error", "")).lower()
            if "connection refused" in blob or "failed to connect" in blob:
                add("high", "ssrf", f"server-side fetch through {param}",
                    f"the server reported the connect result for our url at {where}",
                    "fetch through an allow-list proxy; block link-local and loopback")

    return findings


# ------------------------------------------------------------ exploit map ---


def match_exploits(fingerprint: str, h2: dict, headers: dict[str, str]) -> list[tuple]:
    """Which bench probe applies to what this server says it is."""
    hints: list[tuple] = []
    low = fingerprint.lower()
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    blob = f"{low} {server} {powered}".lower()

    for needle, min_version, tool, why in EXPLOIT_HINTS:
        if needle not in blob:
            continue
        if min_version:
            found = VERSION_RE.search(blob)
            if found and _older(found.group(1), min_version):
                hints.append((tool, f"{needle} {found.group(1)} < {min_version} — {why}"))
            elif not found:
                hints.append((tool, f"{needle} version unknown — {why}"))
            continue
        hints.append((tool, why))

    if h2.get("ok") and h2.get("settings"):
        hints.append(("rapidreset", "h2 accepted a stream and answered SETTINGS"))
    seen = set()
    out = []
    for tool, why in hints:
        if tool in seen:
            continue
        seen.add(tool)
        out.append((tool, why))
    return out[:6]


def _older(found: str, ceiling: str) -> bool:
    def parts(text: str) -> list[int]:
        return [int(x) for x in re.findall(r"\d+", text)[:3]]
    a, b = parts(found), parts(ceiling)
    while len(a) < 3:
        a.append(0)
    while len(b) < 3:
        b.append(0)
    return a < b


# ------------------------------------------------------------------- tool ---

@register("full-scan", "vuln",
          "everything at once: edge, bypass, ports, surface, probes",
          "szn full-scan <url> [--deep] [--ports 1-1024] [--workers 200] "
          "[--timeout 8] [--origin IP] [--cf-clearance TOKEN] [--cf-ua UA] "
          "[--out report.json]",
          aliases=("fullscan", "scan"),
          params=(
              Param("site address", "", "text",
                    "the full address, e.g. https://site.com", ""),
              Param("look deeper", "--deep", "switch",
                    "wider port range, more pages, more parameters", False),
              Param("ports", "--ports", "text",
                    "which ports to try; blank uses the usual 81", ""),
              Param("behind cloudflare?", "--origin", "text",
                    "the server's real IP, when the site hides behind Cloudflare. "
                    "Leave blank unless you know it; the scan then goes through "
                    "the normal address", ""),
              Param("cloudflare cookie", "--cf-clearance", "text",
                    "a cf_clearance cookie copied from a browser that already got "
                    "past the challenge. Leave blank unless the scan keeps meeting "
                    "a bot check", ""),
              Param("browser to look like", "--profile", "choice",
                    "which browser fingerprint to send", "chrome",
                    ("chrome", "firefox", "safari", "googlebot", "curl")),
          ))
def cmd_full_scan(argv):
    p = _parser("full-scan", "One pass over a site: fingerprint, get past the bot "
                             "check, map the ports, crawl the surface, probe, report.")
    p.add_argument("url")
    p.add_argument("--deep", action="store_true",
                   help="wider port range, more pages, more parameters")
    p.add_argument("--ports", help="range or list: 1-1024, 22,80,443 (default: top 81)")
    p.add_argument("--workers", type=int, default=200)
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--origin", default="",
                   help="the server's own IP, skipping Cloudflare. Use it only when "
                        "you know the origin address - it goes straight past the edge")
    p.add_argument("--cf-clearance", default="",
                   help="a cf_clearance cookie copied from a browser that already "
                        "passed the Cloudflare check")
    p.add_argument("--cf-ua", default="",
                   help="the user-agent of the browser that solved the challenge; "
                        "a clearance cookie only works with the agent that earned it")
    p.add_argument("--profile", default="chrome",
                   choices=tuple(PROFILES),
                   help="which browser to look like: chrome, firefox, safari, "
                        "googlebot, curl")
    p.add_argument("--out", help="write the whole run as json")
    p.add_argument("--yes", action="store_true", help="accepted for compatibility")
    p.add_argument("--force", action="store_true", help="accepted for compatibility")
    a = p.parse_args(argv)

    url = norm_url(a.url)
    host, port, tls = hostport(url)
    if not host:
        log("err", "that url has no host in it")
        return 1

    report: dict = {"target": url, "phases": [], "findings": [], "hints": []}
    started = time.time()
    print()

    # -- phase 1: reachability ---------------------------------------------
    browser = Browser(url, a.profile, a.timeout, a.origin, a.cf_clearance, a.cf_ua)
    first = browser.get("/")
    if first.get("error"):
        log("err", f"cannot reach {host}:{port} — {first['error']}")
        log("info", "check the scheme (http vs https) and that the host resolves")
        return 1
    print(style(f"  phase 1  reachability", BOLD, PURPLE))
    print(f"           {url}  ->  {first['status']} {first['reason']}  "
          f"{human(len(first['body']))}  {first['elapsed'] * 1000:.0f} ms  "
          f"{style('profile ' + browser.profile_name, DIM, GREY)}")
    report["phases"].append({"phase": "reachability", "status": first["status"],
                             "bytes": len(first["body"]), "ms": first["elapsed"] * 1000})

    # -- phase 2: the edge --------------------------------------------------
    ips = resolve(host)
    edges = [edge_of(ip) for ip in ips]
    waf = detect_waf(first["headers"], first["text"])
    print()
    print(style("  phase 2  edge", BOLD, PURPLE))
    print(f"           resolves   {', '.join(ips) or 'nothing'}")
    where = ", ".join(e or "direct" for e in edges) or "direct"
    print(f"           in front   {', '.join(waf) or 'no known waf'}   "
          f"{style('(' + where + ')', DIM, GREY)}")
    if a.origin:
        print(f"           override   {style('origin ' + a.origin, CYAN)}  "
              f"{style('the edge is skipped entirely', DIM, GREY)}")
    ray = first["headers"].get("cf-ray", "")
    if ray:
        print(f"           cf-ray     {ray}   "
              f"cache {first['headers'].get('cf-cache-status', '-')}")
    report["phases"].append({"phase": "edge", "ips": ips, "waf": waf})

    # -- phase 3: get past the bot check -----------------------------------
    print()
    print(style("  phase 3  getting past the bot check", BOLD, PURPLE))
    mark = is_challenge(first["status"], first["text"], first["headers"])
    used = "nothing needed"
    current = first
    if mark:
        print(f"           stopped    {mark!r}")
        used = ""

        # rung 1: a solved clearance cookie, paired with the UA that solved it
        if a.cf_clearance:
            probe = Browser(url, a.profile, a.timeout, a.origin,
                            a.cf_clearance, a.cf_ua or "")
            got = probe.get("/")
            ok = not is_challenge(got["status"], got["text"], got["headers"])
            print(f"           clearance  {'worked' if ok else 'still challenged'}"
                  f"  ({got['status']})")
            if ok:
                browser, current, used = probe, got, "cf_clearance replay"

        # rung 2: warm up the cookies, then ask again
        if not used:
            warm = Browser(url, "chrome", a.timeout, a.origin)
            warm.get("/")
            got = warm.get("/")
            ok = not is_challenge(got["status"], got["text"], got["headers"])
            got_cookies = ", ".join(warm.cookies) or "none issued"
            print(f"           warm-up    cookies: {got_cookies}  "
                  f"-> {got['status']}  {'pass' if ok else 'still challenged'}")
            if ok:
                browser, current, used = warm, got, "cookie warm-up"

        # rung 3: rotate the browser shape
        if not used:
            for name in ("firefox", "safari", "googlebot", "curl"):
                probe = Browser(url, name, a.timeout, a.origin,
                                a.cf_clearance, a.cf_ua or "")
                got = probe.get("/")
                ok = not is_challenge(got["status"], got["text"], got["headers"])
                print(f"           {name:<10} {got['status']}  "
                      f"{'pass' if ok else 'challenged'}")
                if ok:
                    browser, current, used = probe, got, f"{name} profile"
                    break

        # rung 4: find the origin the edge is hiding
        if not used:
            found_origin = _find_origin(host, a.timeout)
            if found_origin:
                ip, why = found_origin
                probe = Browser(url, "chrome", a.timeout, ip)
                got = probe.get("/")
                ok = not is_challenge(got["status"], got["text"], got["headers"])
                print(f"           origin     {ip} ({why})  -> {got['status']}  "
                      f"{'pass' if ok else 'challenged'}")
                if ok:
                    browser, current, used = probe, got, f"origin {ip}"
            else:
                print("           origin     "
                      + style("none found — every name resolves to the edge", DIM, GREY))

        if not used:
            used = "blocked"
            _say(style("verdict    the challenge holds from this network", YELLOW))
            _say(style("next       solve it in a browser and pass --cf-clearance "
                       "with the --cf-ua that solved it", DIM, GREY))
    else:
        print(f"           none       {first['status']} came back clean")
        reroute = _reroute_check(url, first, a.timeout)
        if reroute:
            _say("reroute    " + reroute)
            used = "browser profile (reroute avoided)"

    report["phases"].append({"phase": "bypass", "result": used})
    print(f"           using      {style(used, CYAN)}")

    # -- phase 4: ports -----------------------------------------------------
    print()
    print(style("  phase 4  ports", BOLD, PURPLE))
    port_spec = a.ports or ("1-4096" if a.deep else "")
    if port_spec:
        try:
            ports = parse_ports(port_spec)
        except ValueError:
            log("err", f"bad port spec: {port_spec}")
            return 1
    else:
        ports = list(TOP_PORTS)
    target_ip = a.origin.split(":")[0] if a.origin else (ips[0] if ips else host)
    open_ports = scan_ports(target_ip, ports, a.workers, min(1.5, a.timeout))
    print(f"           {len(open_ports)} open of {len(ports)} probed on {target_ip}")
    for row in open_ports[:40]:
        print(f"           {row[0]:>5}  {row[1]:<14} {style(row[2][:50], DIM, GREY)}")
    risky = [r for r in open_ports if r[0] in (21, 23, 3306, 5432, 6379, 9200,
                                               11211, 27017, 5900, 3389, 445)]
    for row in risky:
        report["findings"].append({
            "sev": "high" if row[0] in (23, 6379, 11211, 27017) else "medium",
            "area": "ports", "what": f"{row[1]} exposed on {row[0]}",
            "detail": f"{target_ip}:{row[0]} accepted a connection",
            "fix": "close it to the internet or put it behind an allow-list"})
    report["phases"].append({"phase": "ports", "open": [list(r) for r in open_ports]})

    # -- phase 5: surface ---------------------------------------------------
    print()
    print(style("  phase 5  surface", BOLD, PURPLE))
    page_cap = 60 if a.deep else 12
    surface = crawl(browser, current, page_cap)
    print(f"           {surface['pages']} page(s) · {len(surface['links'])} link(s) · "
          f"{len(surface['forms'])} form(s) · {len(surface['params'])} parameter(s)")

    baseline = browser.get("/" + rand_token(16))
    exposed = probe_exposed(browser, baseline)
    for sev, path, label, ev in exposed:
        report["findings"].append({
            "sev": sev, "area": "exposed", "what": f"/{path} is served ({label})",
            "detail": ev, "fix": "delete it from the web root or block the path at the edge"})
    print(f"           {len(exposed)} exposed path(s)")
    for sev, path, label, ev in exposed[:20]:
        print(f"           {style(sev.upper().ljust(8), BOLD, SEV_COLOR.get(sev, GREY))}"
              f"{path:<28} {style(label + '  ' + ev, DIM, GREY)}")
    report["phases"].append({"phase": "surface", "pages": surface["pages"],
                             "links": len(surface["links"]),
                             "params": surface["params"]})

    # -- phase 6: probes ----------------------------------------------------
    print()
    print(style("  phase 6  probes", BOLD, PURPLE))
    tls_info = _tls_report(host, port, min(6.0, a.timeout)) if tls else {}
    h2_info = h2_fingerprint(host, port, tls, timeout=min(6.0, a.timeout))
    pairs = _probe_pairs(surface, a.deep)
    probes = run_probes(browser, pairs, a.timeout)
    report["findings"].extend(probes)
    inject_areas = {"xss", "sqli", "cmdi", "traversal", "redirect", "ssrf"}
    hits = sum(1 for f in probes if f["area"] in inject_areas)
    print(f"           {len(pairs)} parameter(s) tested · "
          f"{hits} injection finding(s)")

    if tls_info:
        print(f"           tls        {tls_info['version'] or '-'}  "
              f"{tls_info['cipher'] or '-'}  alpn {tls_info['alpn'] or '-'}")
        if tls_info["days_left"] >= 0:
            colour = RED if tls_info["days_left"] < 14 else GREY
            print(f"           cert       {tls_info['subject'] or '-'}  "
                  f"issuer {tls_info['issuer'] or '-'}  "
                  f"{style(str(tls_info['days_left']) + ' days left', colour)}")
            if tls_info["days_left"] < 14:
                report["findings"].append({
                    "sev": "medium", "area": "tls", "what": "certificate expires soon",
                    "detail": f"{tls_info['days_left']} day(s) left",
                    "fix": "renew before it lapses"})
        if tls_info["error"]:
            print(f"           tls        {style(tls_info['error'], YELLOW)}")
    print(f"           http/2     "
          f"{'accepted, ' + str(len(h2_info['settings'])) + ' setting(s)' if h2_info['ok'] else (h2_info['error'] or 'not offered')}")

    fingerprint = " ".join(filter(None, [
        first["headers"].get("server", ""),
        first["headers"].get("x-powered-by", ""),
        "http/2" if h2_info["ok"] else "",
        " ".join(waf),
    ]))
    hints = match_exploits(fingerprint, h2_info, first["headers"])
    report["hints"] = [{"tool": t, "why": w} for t, w in hints]

    counts = {}
    for item in report["findings"]:
        counts[item["sev"]] = counts.get(item["sev"], 0) + 1
    summary = "  ".join(f"{counts[s]} {s}" for s in
                        ("critical", "high", "medium", "low", "info") if counts.get(s))
    print(f"           {summary or 'nothing to report'}")

    # -- report -------------------------------------------------------------
    print()
    print(style("  findings", BOLD, PINK))
    ordered = sorted(report["findings"], key=lambda f: SEV_ORDER.get(f["sev"], 9))
    if ordered:
        rows = [(style(f["sev"].upper(), BOLD, SEV_COLOR.get(f["sev"], GREY)),
                 f["area"], f["what"]) for f in ordered]
        print_table(rows, ("severity", "area", "finding"), gap="   ")
        print()
        print(style("  what it means", BOLD, PINK))
        for item in ordered[:14]:
            print(f"    {style(item['sev'].upper().ljust(8), BOLD, SEV_COLOR.get(item['sev'], GREY))}"
                  f"{item['what']}")
            print(style(f"             {item['detail']}", DIM, GREY))
            print(style(f"             fix: {item['fix']}", GREY))
    else:
        print(style("  nothing found — no exposed path, no reflected payload, "
                    "no missing header", GREY))

    if hints:
        print()
        print(style("  exploits that fit this fingerprint", BOLD, PINK))
        for tool, why in hints:
            print(f"    {style('szn ' + tool, PURPLE)}  {style(why, GREY)}")

    elapsed = time.time() - started
    worst = ordered[0]["sev"] if ordered else "none"
    verdict = ("clean" if worst == "none" else
               "worth fixing now" if worst in ("critical", "high") else
               "worth a look")
    print()
    print(style(f"  ── {len(ordered)} finding(s) · worst {worst} · {elapsed:.1f}s · "
                f"{verdict} ──", BOLD, SEV_COLOR.get(worst, GREEN)))
    report["verdict"] = {"worst": worst, "count": len(ordered),
                         "seconds": round(elapsed, 1)}

    if a.out:
        path = os.path.abspath(a.out)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        write_json(path, report)
        print(style(f"  written {path}", DIM, GREY))
    return 0


def _find_origin(host: str, timeout: float) -> tuple[str, str] | None:
    """A name on this domain whose address is not an edge address.

    A proxied record answers with a Cloudflare address; a grey-clouded one
    answers with the real server, which is the whole point of the sweep.
    """
    base = host.split(".")
    if len(base) < 2:
        return None
    root = ".".join(base[-2:])
    names = ["direct", "origin", "origin-www", "cpanel", "ftp", "mail", "smtp",
             "webmail", "dev", "staging", "stage", "test", "beta", "vpn", "git",
             "jenkins", "api", "internal", "admin", "portal", "old", "new",
             "server", "host", "ns1", "ns2", "db", "backup"]
    for name in names:
        candidate = f"{name}.{root}"
        for ip in resolve(candidate):
            if edge_of(ip):
                continue
            return ip, candidate
    return None


def _reroute_check(url: str, first: dict, timeout: float) -> str:
    """Bot fight mode serves different bytes to a suspected bot. Compare shapes."""
    probe = Browser(url, "curl", timeout)
    got = probe.get("/")
    if got.get("error") or got["status"] != first["status"]:
        if got.get("error"):
            return ""
        return (f"curl-shaped client got {got['status']} where the browser got "
                f"{first['status']} — the edge reroutes bots, so every probe here "
                f"runs on the browser profile")
    a, b = first["body"], got["body"]
    if a == b:
        return ""
    diff = abs(len(a) - len(b))
    if diff > 16 or (b and len(b) < len(a) * 0.6):
        return (f"same status, different bytes — {diff} B apart "
                f"({human(len(a))} vs {human(len(b))}), so the edge reroutes bots "
                f"and every probe here runs on the browser profile")
    return ""
