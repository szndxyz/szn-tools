"""Shared primitives for szn modules.

Imported by modules/*.py only. szn.py loads those modules at the bottom of its
own body, so `from szn import ...` here always resolves to the already-defined
core (szn aliases __main__ into sys.modules before the first module import).
"""

import os
import string
import time

import szn

# Heavy stdlib is a stand-in until a tool runs the line that needs it. `shutil`
# on its own drags in bz2, lzma and compression.zstd (~45 ms), socket/ssl bring
# the whole TLS stack, and urllib.parse pulls ipaddress - none of it belongs in
# `szn uuid`.
hashlib = szn.lazy("hashlib")
httpclient = szn.lazy("http.client")
json = szn.lazy("json")
random = szn.lazy("random")
socket = szn.lazy("socket")
ssl = szn.lazy("ssl")
subprocess = szn.lazy("subprocess")
urllib = szn.lazy_ns(parse=szn.lazy("urllib.parse"))

# os.name is instant. platform.system() shells out to WMI on Windows and costs
# ~120 ms at import - paid by every command, including --version.
WINDOWS = os.name == "nt"
STATE = os.path.join(os.path.expanduser("~"), ".szn")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

# ---------------------------------------------------------------- state -----


def ensure_state(sub: str = "") -> str:
    path = os.path.join(STATE, sub) if sub else STATE
    os.makedirs(path, exist_ok=True)
    return path


def read_json(path: str, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, default=str)


def read_text(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except Exception:
        return default


def read_bytes(path: str, default: bytes = b"") -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except Exception:
        return default


def lines_from(path: str, default: tuple[str, ...] = ()) -> list[str]:
    """A wordlist off disk, or the caller's fallback when it is missing or empty.

    A list written by an editor on Windows can start with a byte-order mark;
    left in, the first entry never matches ("\\ufeffadmin" is not "admin").
    """
    got = [line.strip().lstrip("\ufeff").strip()
           for line in read_text(path).splitlines()]
    got = [line for line in got if line]
    return got or list(default)


# ---------------------------------------------------------------- http ------


class Resp:
    """One HTTP response, never raising — failures land in .error."""

    __slots__ = ("status", "reason", "headers", "body", "text", "elapsed", "url", "error")

    def __init__(self) -> None:
        self.status = 0
        self.reason = ""
        self.headers: dict[str, str] = {}
        self.body = b""
        self.text = ""
        self.elapsed = 0.0
        self.url = ""
        self.error = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def size(self) -> int:
        return len(self.body)


def req(url: str, method: str = "GET", data=None, headers: dict | None = None,
        timeout: float = 10.0, insecure: bool = False, follow: bool = True,
        max_redirects: int = 5) -> Resp:
    """Stateless request with redirect following, gzip, and charset detection."""
    # Imported here, not at module level: urllib.request drags in http.client,
    # http.cookiejar and logging - ~100 ms that only this function needs.
    import urllib.error
    import urllib.request

    r = Resp()
    r.url = url
    body = data.encode() if isinstance(data, str) else data
    hdrs = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
    }
    hdrs.update(headers or {})
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    current = url
    for _ in range(max_redirects + 1):
        started = time.perf_counter()
        try:
            request = urllib.request.Request(current, data=body, headers=hdrs, method=method)
            try:
                with opener.open(request, timeout=timeout) as resp:
                    raw = resp.read()
                    r.status = resp.status
                    r.reason = resp.reason or ""
                    r.headers = {k.lower(): v for k, v in resp.headers.items()}
                    # dict() collapses repeated headers; cookies need every line.
                    cookies = resp.headers.get_all("Set-Cookie") or []
                    if cookies:
                        r.headers["set-cookie"] = "\n".join(cookies)
                    r.url = resp.geturl()
            except urllib.error.HTTPError as exc:
                raw = exc.read() or b""
                r.status = exc.code
                r.reason = exc.reason or ""
                r.headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
                cookies = (exc.headers.get_all("Set-Cookie") if exc.headers else None) or []
                if cookies:
                    r.headers["set-cookie"] = "\n".join(cookies)
                r.url = exc.geturl() or current
        except ssl.SSLError as exc:
            # No silent downgrade: a cert failure is reported, not retried unverified.
            # Pass insecure=True when the target's cert is known-bad on purpose.
            r.error = f"tls: {exc}" if str(exc) else "tls"
            r.elapsed = time.perf_counter() - started
            return r
        except Exception as exc:
            r.error = str(exc) or exc.__class__.__name__
            r.elapsed = time.perf_counter() - started
            return r
        r.elapsed = time.perf_counter() - started
        r.body = szn._decompress(raw, r.headers)
        r.text, _ = szn._decode(r.body, r.headers)
        if follow and r.status in (301, 302, 303, 307, 308) and r.headers.get("location"):
            current = urllib.parse.urljoin(r.url, r.headers["location"])
            r.url = current
            continue
        return r
    return r


def raw_http(host: str, port: int, payload: bytes, timeout: float = 8.0,
             tls: bool = False) -> bytes:
    """Byte-exact send for request smuggling / malformed framing tests."""
    sock = socket.create_connection((host, port), timeout)
    try:
        if tls:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        sock.sendall(payload)
        sock.settimeout(timeout)
        out = b""
        try:
            while len(out) < 1 << 20:
                chunk = sock.recv(65535)
                if not chunk:
                    break
                out += chunk
        except socket.timeout:
            pass
        return out
    finally:
        try:
            sock.close()
        except Exception:
            pass


# ------------------------------------------------------------- utilities ----


def parallel(fn, items, workers: int = 8) -> list:
    items = list(items)
    if not items:
        return []
    # concurrent.futures costs ~80 ms to import and only this helper needs it.
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(items)))) as pool:
        return list(pool.map(fn, items))


def pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round((p / 100.0) * (len(ordered) - 1)))))
    return ordered[k]


def hostport(url: str) -> tuple[str, int, bool]:
    parts = urllib.parse.urlsplit(url)
    tls = parts.scheme == "https"
    return parts.hostname or "", parts.port or (443 if tls else 80), tls


def norm_url(raw: str) -> str:
    return raw if "://" in raw else "https://" + raw


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {c: text.count(c) for c in set(text)}
    total = len(text)
    import math
    value = -sum((n / total) * math.log2(n / total) for n in counts.values())
    return 0.0 if value == 0 else value


def rand_token(n: int = 8) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def now_stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def run(cmd: list[str], timeout: float = 20.0, cwd: str | None = None) -> tuple[int, str]:
    """Subprocess with an optional hard timeout (0 = run until it exits); never raises."""
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout or None, cwd=cwd,
                              text=True, errors="replace")
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except Exception as exc:
        return 127, str(exc)


def powershell(script: str, timeout: float = 25.0) -> tuple[int, str]:
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout)


def writable_dir(path: str) -> bool:
    """Real test, not an ACL guess: try to create a file."""
    if not path or not os.path.isdir(path):
        return False
    probe = os.path.join(path, ".szn-probe-%s" % rand_token(6))
    try:
        with open(probe, "w") as fh:
            fh.write("x")
        os.remove(probe)
        return True
    except Exception:
        return False


def is_user_writable(path: str) -> bool:
    """True only when a write actually succeeds — an ACL guess is not evidence."""
    if not path:
        return False
    if os.path.isdir(path):
        return writable_dir(path)
    parent = os.path.dirname(path)
    return writable_dir(parent) if parent else False


def bar(value: int, total: int, width: int = 24) -> str:
    if total <= 0:
        return " " * width
    filled = int(round(width * min(1.0, value / total)))
    return "█" * filled + "·" * (width - filled)


def term_cols(default: int = 120) -> int:
    """Terminal width without paying for shutil (and its bz2/lzma/zstd chain)."""
    try:
        cols = int(os.environ.get("COLUMNS") or 0)
    except ValueError:
        cols = 0
    if cols > 0:
        return cols
    try:
        return os.get_terminal_size().columns
    except OSError:
        return default


def print_table(rows: list[tuple], headers: tuple[str, ...], gap: str = "  ") -> None:
    """Plain column layout that shrinks to the terminal instead of wrapping.

    Colour is applied by the caller's cell strings; truncation happens on the
    plain text before any escape is added, so a wide table stays inside the
    window without cutting a colour sequence in half.
    """
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], szn.width(str(cell)))

    cols = term_cols(120)
    total = sum(widths) + len(gap) * (len(headers) - 1)
    while total > cols - 2 and max(widths) > 8:
        widest = widths.index(max(widths))
        widths[widest] -= 1
        total -= 1

    def fit(text: str, limit: int) -> str:
        if szn.width(text) <= limit:
            return text
        out = ""
        for ch in text:
            if szn.width(out + ch) > limit - 1:
                break
            out += ch
        return out + "…"

    print(gap.join(szn.style(fit(h, widths[i]).ljust(widths[i]), szn.PURPLE, szn.BOLD)
                   for i, h in enumerate(headers)))
    print(gap.join(szn.style("─" * widths[i], szn.GREY) for i in range(len(headers))))
    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            text = fit(str(cell), widths[i])
            cells.append(text + " " * max(0, widths[i] - szn.width(text)))
        print(gap.join(cells))


def report(title: str, rows: list[tuple], headers: tuple[str, ...]) -> None:
    """Titled table with the row count — the shape every test module reports in."""
    print(szn.style(f"  {title}", szn.BOLD, szn.PURPLE))
    if not rows:
        print(szn.style("  nothing found", szn.DIM, szn.GREY))
        return
    print()
    print_table(rows, headers, gap="   ")
    print()
    print(szn.style(f"  {len(rows)} row(s)", szn.DIM, szn.GREY))


# ------------------------------------------------------------ wordlists -----

DIRS = (
    "admin", "api", "assets", "backup", "backups", "bin", "cgi-bin", "config",
    "console", "css", "dashboard", "data", "db", "debug", "dev", "docs", "download",
    "downloads", "env", "files", "fonts", "graphql", "health", "hidden", "images",
    "img", "include", "includes", "internal", "js", "logs", "login", "media",
    "metrics", "old", "panel", "phpinfo.php", "private", "public", "robots.txt",
    "sitemap.xml", "src", "staging", "static", "status", "swagger", "temp", "test",
    "tmp", "uploads", "user", "users", "v1", "v2", "vendor", "web.config", ".git/config",
    ".env", ".htaccess", "server-status", "actuator", "actuator/health", "admin/login",
    "api/v1", "api/v2", "api/docs", "wp-admin", "wp-login.php", "xmlrpc.php",
)

PARAMS = ("id", "q", "s", "search", "page", "file", "path", "url", "next", "redirect",
          "return", "callback", "view", "lang", "template", "name", "user", "email",
          "cmd", "exec", "debug", "token", "key", "api_key", "format", "type", "action")

SQLI = ("'", "\"", "'--", "' OR '1'='1", "' OR 1=1--", "1' AND '1'='1", "1' AND '1'='2",
        "1 AND 1=1", "1 AND 1=2", "1' ORDER BY 1--", "1 UNION SELECT NULL--",
        "'||(SELECT 'a')||'", "1;SELECT pg_sleep(3)--", "1' AND SLEEP(3)--",
        "1' AND (SELECT 1 FROM (SELECT SLEEP(3))x)--", "1 WAITFOR DELAY '0:0:3'--",
        "admin'--", "' OR 'x'='x")

XSS = ("<script>alert(1)</script>", "\"><script>alert(1)</script>",
       "'><img src=x onerror=alert(1)>", "javascript:alert(1)",
       "<svg/onload=alert(1)>", "\"><svg onload=alert(1)>",
       "'-alert(1)-'", "{{7*7}}", "${7*7}", "<iframe srcdoc=<script>alert(1)</script>>")

TRAVERSAL = ("../../../../etc/passwd", "..\\..\\..\\..\\windows\\win.ini",
             "....//....//....//etc/passwd", "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
             "..%2f..%2f..%2f..%2fetc%2fpasswd", "..%252f..%252f..%252fetc%252fpasswd",
             "/etc/passwd%00", "..\\..\\..\\..\\boot.ini",
             "....\\....\\....\\windows\\win.ini", "/%2e%2e/%2e%2e/etc/passwd")

CMDI = (";id", "|id", "||id", "&id", "&&id", "`id`", "$(id)", "; whoami", "| whoami",
        "%0aid", "\nid", "; ping -n 3 127.0.0.1", "& ping -n 3 127.0.0.1",
        "; sleep 3", "| sleep 3")

UPLOAD_NAMES = ("shell.php", "shell.phtml", "shell.php5", "shell.phar", "shell.jsp",
                "shell.jspx", "shell.aspx", "shell.ashx", "shell.svg", "shell.html",
                "shell.php.jpg", "shell.jpg.php", "shell.php%00.jpg", "shell.php;.jpg",
                "shell.pHp", "shell.PhP5", ".htaccess", "shell.php.", "shell.php::$DATA")

UPLOAD_TYPES = ("application/x-php", "image/jpeg", "text/plain", "application/octet-stream")

CREDS = (
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"), ("admin", "123456"),
    ("administrator", "password"), ("root", "root"), ("root", "toor"), ("test", "test"),
    ("user", "user"), ("guest", "guest"), ("admin", "letmein"), ("admin", "changeme"),
)

SSRF_TARGETS = ("http://127.0.0.1/", "http://127.0.0.1:80/", "http://localhost/",
                "http://[::1]/", "http://169.254.169.254/latest/meta-data/",
                "http://metadata.google.internal/computeMetadata/v1/",
                "http://100.100.100.200/latest/meta-data/", "file:///etc/passwd",
                "file:///c:/windows/win.ini", "gopher://127.0.0.1:6379/_INFO",
                "dict://127.0.0.1:11211/stat")

USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "sqlmap/1.8.7#stable (https://sqlmap.org)",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "",  # empty UA: some WAFs only score on a missing agent
)
