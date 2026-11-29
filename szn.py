#!/usr/bin/env python3
# file: szn.py
# SZN Tools — animated TUI toolbench. single file, stdlib only, python 3.10+.
#
#   szn                    animated menu (arrow keys / WASD)
#   szn <tool> [args]      direct call
#   szn help <tool>        usage for one tool
#   szn --selectable       allow text selection (QuickEdit stays on)
#   szn --no-color         plain output
#
# Windows: console title set to "SZN Tools", QuickEdit disabled so the frame
# cannot be dragged/selected, VT enabled for truecolor. The script registers
# its own folder on the user PATH once, so `szn` works in a fresh shell.

from __future__ import annotations

import importlib
import os
import sys
import time


class _Lazy:
    """Module imported on the first attribute hit - keeps startup off the disk."""

    __slots__ = ("_name", "_mod")

    def __init__(self, name: str) -> None:
        self._name = name
        self._mod = None

    def __getattr__(self, attr: str) -> object:
        mod = self._mod
        if mod is None:
            mod = self._mod = importlib.import_module(self._name)
        return getattr(mod, attr)


def lazy(name: str) -> _Lazy:
    """Public name for the proxy above - modules use it for their heavy imports."""
    return _Lazy(name)


def lazy_ns(**parts: object) -> _LazyNS:
    """Dotted access to a package without importing it: lazy_ns(parse=...) ."""
    return _LazyNS(**parts)


# `re` costs ~28 ms (it pulls enum, functools and collections) and the only
# module-level use is the ANSI stripper, so the pattern is built on first call.
re = lazy("re")
_ANSI_RE = None


def _ansi_re():
    global _ANSI_RE
    if _ANSI_RE is None:
        _ANSI_RE = re.compile(r"\033\[[0-9;]*m")
    return _ANSI_RE


class _LazyNS:
    """Dotted access for a namespace package: urllib.parse.quote."""

    __slots__ = ("_attrs",)

    def __init__(self, **attrs: object) -> None:
        self._attrs = attrs

    def __getattr__(self, attr: str) -> object:
        try:
            return self._attrs[attr]
        except KeyError:
            raise AttributeError(attr) from None


ctypes = _Lazy("ctypes")
hashlib = _Lazy("hashlib")
secrets = _Lazy("secrets")
socket = _Lazy("socket")
ssl = _Lazy("ssl")
urllib = lazy_ns(parse=lazy("urllib.parse"))

VERSION = "1.14.0"

# Where this build lives. The boot screen asks for the VERSION file once every
# 12 hours and says so when GitHub has a newer one; `szn update` does the same
# on demand and can unpack the archive over this folder.
UPDATE_REPO = "szndxyz/szn-tools"
UPDATE_RAW = "https://raw.githubusercontent.com/%s/main/VERSION" % UPDATE_REPO
UPDATE_ZIP = "https://codeload.github.com/%s/zip/refs/heads/main" % UPDATE_REPO

# ---------------------------------------------------------------- settings ----

SETTINGS_PATH = os.path.join(os.path.expanduser("~"), ".szn", "settings.json")
DEFAULT_SETTINGS = {
    "color": True,
    "animation": True,
    "speed": "normal",
    "selectable": False,
}
SETTINGS = dict(DEFAULT_SETTINGS)
SPEED_DELAY = {"slow": 0.10, "normal": 0.05, "fast": 0.02}
CYCLES = {
    "speed": ["slow", "normal", "fast"],
}
SETTING_HELP = {
    "color": "truecolor output — off falls back to plain text",
    "animation": "advance the gradient phase every frame",
    "speed": "frame interval: slow 100 ms, normal 50 ms, fast 20 ms",
    "selectable": "on restores QuickEdit so the frame can be copied",
}


def load_settings() -> None:
    try:
        import json
        with open(SETTINGS_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            for key in DEFAULT_SETTINGS:
                if key in data:
                    SETTINGS[key] = data[key]
    except Exception:
        pass


def save_settings() -> None:
    try:
        import json
        os.makedirs(os.path.dirname(SETTINGS_PATH), exist_ok=True)
        with open(SETTINGS_PATH, "w", encoding="utf-8") as fh:
            json.dump(SETTINGS, fh, indent=2)
    except Exception:
        pass


def color_enabled() -> bool:
    return (bool(SETTINGS["color"]) and not os.environ.get("NO_COLOR")
            and sys.stdout.isatty())

# ---------------------------------------------------------------- banner -----

BANNER = [
    '  ██████ ▒███████▒ ███▄   ██    ▄▄▄█████▓ ▒█████   ▒█████   ██▓      ██████',
    '▒██    ▒ ▒ ▒ ▒ ▄▀░ ██ ▀█  ██    ▓  ██▒ ▓▒▒██▒  ██▒▒██▒  ██▒▓██▒    ▒██    ▒',
    '░ ▓██▄   ░ ▒ ▄▀▒░ ▓██  ▀█ ██▒   ▒ ▓██░ ▒░▒██░  ██▒▒██░  ██▒▒██░    ░ ▓██▄',
    '  ▒   ██▒  ▄▀▒   ░▓██▒  ▐▌██▒   ░ ▓██▓ ░ ▒██   ██░▒██   ██░▒██░      ▒   ██▒',
    '▒██████▒▒▒███████▒▒██░   ▓██░     ▒██▒ ░ ░ ████▓▒░░ ████▓▒░░██████▒▒██████▒▒',
    '▒ ▒▓▒ ▒ ░░▒▒ ▓░▒░▒░ ▒░   ▒ ▒      ▒ ░░   ░ ▒░▒░▒░ ░ ▒░▒░▒░ ░ ▒░▓  ░▒ ▒▓▒ ▒ ░',
    '░ ░▒  ░ ░░░▒ ▒ ░ ▒░ ░░   ░ ▒░       ░      ░ ▒ ▒░   ░ ▒ ▒░ ░ ░ ▒  ░░ ░▒  ░ ░',
    '░  ░  ░  ░ ░ ░ ░ ░   ░   ░ ░      ░      ░ ░ ░ ▒  ░ ░ ░ ▒    ░ ░   ░  ░  ░',
    '      ░    ░ ░             ░                 ░ ░      ░ ░      ░  ░      ░',
    '         ░',
]

# ---------------------------------------------------------------- render -----

USE_COLOR = True

BOLD = "1"
DIM = "2"
CYAN = "38;5;51"
PURPLE = "38;5;141"
PINK = "38;5;213"
GREY = "38;5;245"
GREEN = "92"
RED = "91"
YELLOW = "93"
SEL_BG = "48;5;57"
SEL_FG = "38;5;231"

# rolling palette: purple -> cyan -> pink -> purple. cyan is the pairing that
# keeps violet from going muddy on dark terminals.
STOPS = [
    (0.00, (168, 85, 247)),
    (0.34, (34, 211, 238)),
    (0.66, (244, 114, 182)),
    (1.00, (168, 85, 247)),
]

FRAME_DELAY = 0.05
PHASE_STEP = 0.018


def style(text: str, *codes: str) -> str:
    if not USE_COLOR or not codes:
        return text
    return "\033[" + ";".join(codes) + "m" + text + "\033[0m"


def width(s: str) -> int:
    if "\033" not in s:
        return len(s)
    return len(_ansi_re().sub("", s))


def _term_size(default: tuple[int, int] = (100, 30)) -> tuple[int, int]:
    """(columns, lines) straight from the tty - shutil would drag in bz2/lzma."""
    try:
        size = os.get_terminal_size()
        return size.columns, size.lines
    except OSError:
        return default


LOG_TAGS = {
    "info": (CYAN, "INFO"),
    "ok": (GREEN, " OK "),
    "warn": (YELLOW, "WARN"),
    "err": (RED, " ERR"),
}


def log(kind: str, message: str) -> None:
    """One tag, four levels, same column everywhere."""
    color, tag = LOG_TAGS.get(kind, (GREY, "----"))
    print(f"  {style(tag, BOLD, color)}  {message}")


def highlight(text: str, pointer: bool = True) -> str:
    """Selection marker: purple bar in colour, a pointer when colour is off."""
    if not USE_COLOR:
        return ("▸ " + text) if pointer else text
    return "\033[" + SEL_BG + ";" + SEL_FG + "m" + text + "\033[0m"


def truncate_ansi(s: str, n: int) -> str:
    """Cut to n visible characters without splitting an escape sequence."""
    out: list[str] = []
    visible = 0
    i = 0
    while i < len(s) and visible < n:
        m = _ansi_re().match(s, i)
        if m:
            out.append(m.group())
            i = m.end()
            continue
        out.append(s[i])
        visible += 1
        i += 1
    return "".join(out) + ("\033[0m" if USE_COLOR else "")


def wrap_ansi(text: str, limit: int) -> list[str]:
    """Word-wrap to `limit` visible columns, carrying colour across the break.

    Escape sequences are zero-width, so they ride along without counting. A word
    longer than the line is hard-split rather than pushed off the edge, and the
    active colour is re-opened on the continuation line.
    """
    limit = max(1, limit)
    if width(text) <= limit:
        return [text]

    out: list[str] = []
    line: list[str] = []
    visible = 0
    active = ""          # last SGR seen, re-opened after a break
    i, n = 0, len(text)

    def flush() -> None:
        nonlocal line, visible
        out.append("".join(line) + ("\033[0m" if USE_COLOR else ""))
        line = [active] if active else []
        visible = 0

    while i < n:
        m = _ansi_re().match(text, i)
        if m:
            seq = m.group()
            line.append(seq)
            if seq in ("\033[0m", "\033[m"):
                active = ""
            else:
                active = seq
            i = m.end()
            continue

        ch = text[i]
        if ch == " ":
            j = i
            while j < n and text[j] == " ":
                j += 1
            word_vis = 0
            k = j
            while k < n:
                mm = _ansi_re().match(text, k)
                if mm:
                    k = mm.end()
                    continue
                if text[k] == " ":
                    break
                word_vis += 1
                k += 1
            gap = j - i
            if visible > 0 and visible + gap + word_vis > limit:
                flush()
                i = j
                continue
            line.append(" " * gap)
            visible += gap
            i = j
            continue

        line.append(ch)
        visible += 1
        if visible >= limit:
            flush()
        i += 1

    if "".join(line).strip():
        out.append("".join(line) + ("\033[0m" if USE_COLOR else ""))
    return out or [""]


def wrap_block(lines: list[str], limit: int) -> list[str]:
    """Wrap a whole block, preserving existing blank lines."""
    out: list[str] = []
    for line in lines:
        if not line.strip():
            out.append("")
            continue
        out.extend(wrap_ansi(line, limit))
    return out


def plain_exit(code: int) -> tuple[str, str]:
    """(short label, colour) for an exit code, in words instead of a number."""
    if code == 0:
        return "finished cleanly", GREEN
    if code == 130:
        return "stopped by you", YELLOW
    if code == 124:
        return "ran out of time", YELLOW
    if code == 2:
        return "bad settings — nothing was run", RED
    return "finished with a problem", RED


def _lerp(a, b, t):
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b))


def _ramp(t: float):
    t = t % 1.0
    for i in range(len(STOPS) - 1):
        p0, c0 = STOPS[i]
        p1, c1 = STOPS[i + 1]
        if p0 <= t <= p1:
            return _lerp(c0, c1, (t - p0) / (p1 - p0) if p1 > p0 else 0.0)
    return STOPS[-1][1]


def _paint(text: str, t: float) -> str:
    if not USE_COLOR:
        return text
    r, g, b = _ramp(t)
    return f"\033[38;2;{r};{g};{b}m{text}"


def banner_lines(phase: float) -> list[str]:
    """Masthead, one gradient stop per glyph, rolling with phase."""
    lines = [ln.rstrip() for ln in BANNER]
    maxw = max(len(ln) for ln in lines) or 1
    maxh = max(len(lines) - 1, 1)
    out = []
    for y, line in enumerate(lines):
        buf = []
        for x, ch in enumerate(line):
            if ch == " ":
                buf.append(" ")
            else:
                buf.append(_paint(ch, 0.60 * (x / maxw) + 0.40 * (y / maxh) + phase))
        out.append("".join(buf) + ("\033[0m" if USE_COLOR else ""))
    return out


def wordmark_line(phase: float) -> str:
    text = "S Z N   T O O L S"
    buf = []
    for i, ch in enumerate(text):
        buf.append(" " if ch == " " else _paint(ch, i / max(len(text), 1) + phase))
    return "  " + "".join(buf) + ("\033[0m" if USE_COLOR else "")


def tagline_line(count: int) -> str:
    return ("  " + style("toolbench", DIM, GREY) + style("  ·  ", GREY)
            + style("v" + VERSION, PURPLE) + style("  ·  ", GREY)
            + style(f"{count} tools", DIM, GREY))


def banner_block() -> str:
    return "\n".join(banner_lines(0.0)) + "\n\n" + tagline_line(visible_count())


# ---------------------------------------------------------------- tools ------

class Param:
    """One setting a tool asks for before it runs.

    `word` is what the prompt shows and what a person would call it ("threads"),
    `flag` is how it lands on the command line ("--threads"). An empty flag means
    a positional value, asked for in declaration order.
    """

    __slots__ = ("word", "flag", "kind", "help", "default", "choices", "when")

    def __init__(self, word: str, flag: str = "", kind: str = "text", help: str = "",
                 default: object = None, choices: tuple[str, ...] = (),
                 when: object = None) -> None:
        self.word = word
        self.flag = flag
        self.kind = kind
        self.help = help
        self.default = default
        self.choices = choices
        self.when = when

    def label(self) -> str:
        return self.word

    def hint(self) -> str:
        bits = []
        if self.help:
            bits.append(self.help)
        if self.kind == "choice" and self.choices:
            bits.append("type the number or the word")
        if self.kind == "switch":
            bits.append("y or n")
        if self.default not in (None, "", False):
            bits.append(f"enter keeps {self.default}")
        return " · ".join(bits)


class Tool:
    __slots__ = ("name", "group", "desc", "usage", "fn", "aliases", "params")

    def __init__(self, name: str, group: str, desc: str, usage: str,
                 fn: Callable[[list[str]], int | None], aliases: tuple[str, ...] = (),
                 params: tuple[Param, ...] = ()) -> None:
        self.name = name
        self.group = group
        self.desc = desc
        self.usage = usage
        self.fn = fn
        self.aliases = aliases
        self.params = params


TOOLS: dict[str, Tool] = {}
ALIASES: dict[str, str] = {}

# the five tabs, left to right. four hold tools, the last holds the options.
TABS = ["pc", "website", "vuln", "misc", "settings"]
TOOL_TABS = TABS[:-1]
GROUP_ORDER = TOOL_TABS
GROUP_TITLE = {
    "pc": "PC",
    "website": "WEBSITE",
    "vuln": "VULN",
    "misc": "MISC",
    "settings": "SETTINGS",
}
HIDDEN_IN_TUI = {"menu", "banner"}


def register(name: str, group: str, desc: str, usage: str, aliases: tuple[str, ...] = (),
             params: tuple[Param, ...] = ()):
    def deco(fn):
        tool = Tool(name, group, desc, usage, fn, aliases, params)
        prior = TOOLS.get(name)
        if prior is not None and prior.group != group:
            print(style(f"warning: tool {name!r} re-registered by {group} "
                        f"(was {prior.group})", YELLOW), file=sys.stderr)
        TOOLS[name] = tool
        for a in aliases:
            ALIASES[a] = name
        return fn
    return deco


# Plain words for the prompts. The flag stays as it is on the command line; this
# is only what a person reads when the tool asks.
PLAIN_WORD = {
    "-n": "how many", "--count": "how many", "--requests": "requests",
    "-c": "at once", "--concurrency": "at once", "--threads": "threads",
    "--workers": "threads", "--time": "seconds", "--seconds": "seconds",
    "--burst": "attempts", "--attempts": "attempts", "--frames": "packets",
    "--packets": "packets", "--size": "bytes", "--bytes": "bytes",
    "--delay": "wait between", "--wait": "wait between", "-w": "wait between",
    "--columns": "max columns", "--limit": "limit", "-l": "length",
    "--length": "length", "--depth": "depth", "-p": "passes", "--passes": "passes",
    "--port": "port", "--proto": "protocol", "-m": "method", "--method": "method",
    "--dbms": "database", "--param": "parameter", "--path": "path",
    "--stub": "payload kind", "--lang": "language", "--os": "target os",
    "--group": "tab", "-f": "format", "--format": "format", "--mode": "mode",
    "--reset": "resets", "--streams": "streams", "--top": "common ports",
    "--tech": "read versions", "--dump": "dump a row", "--tls": "force tls",
    "--gadget": "gadget chain", "--osv": "check osv", "--all": "everything",
    "--public": "public only", "--urlsafe": "url-safe", "--upper": "upper case",
    "--no-dash": "no dashes", "--no-symbols": "letters+digits", "--pin": "pin only",
    "-d": "decode", "--decode": "decode", "-e": "encode", "--encode": "encode",
    "-u": "unicode", "--diff": "show diff", "--list": "list only",
    "--check": "check", "--json": "json", "--only": "only", "--grep": "name filter",
    "-a": "algorithm", "--algo": "algorithm", "-r": "recursive",
    "--recursive": "recursive", "--field": "field name", "--origin": "origin",
    "--callback": "callback host", "--stored-check-url": "stored check url",
    "--user-field": "user field", "--pass-field": "password field",
    "--action-id": "action id", "--context": "context lines", "--note": "note",
    "--desc": "description", "--class": "class", "--target": "target",
    "--fixed": "fixed version", "--lengths": "lengths", "--mem": "memory cap",
    "--timeout": "timeout", "--keep": "keep scratch", "--cwd": "working dir",
    "--marker": "marker", "--title": "title", "--name": "name", "-x": "extensions",
    "--ext": "extensions", "--wordlist": "wordlist", "--template": "template",
    "--expect-exit": "expected exit", "--cmd": "command",
}

# Flags that are only worth asking for when the tool has nothing else to ask.
ADVANCED_FLAGS = {"-o", "--out", "--poc", "-H", "--header", "--callback",
                  "--stored-check-url", "--template", "--wordlist", "-w",
                  "--user-field", "--pass-field", "--action-id", "--only",
                  "--marker", "--title", "--note", "--desc", "--cwd", "--keep"}

NUMERIC_FLAGS = {"-n", "--count", "--requests", "-c", "--concurrency", "--threads",
                 "--workers", "--time", "--seconds", "--burst", "--attempts",
                 "--frames", "--packets", "--size", "--bytes", "--delay", "--wait",
                 "--columns", "--limit", "-l", "--length", "--depth", "-p",
                 "--passes", "--port", "--reset", "--streams", "--context", "--mem",
                 "--timeout", "--expect-exit", "-b"}

CHOICE_FLAGS = {"-m", "--method", "--proto", "--dbms", "--lang", "--os", "--group",
                "-f", "--format", "--stub", "--class", "--mode"}

_FORM_CACHE: dict[str, tuple[Param, ...]] = {}


def _split_default(text: str) -> tuple[str, str]:
    """'--param name' -> ('--param', 'name');  '--dump' -> ('--dump', '')."""
    parts = text.split(None, 1)
    return parts[0], (parts[1].strip() if len(parts) > 1 else "")


def _usage_tokens(text: str) -> list[str]:
    """Split a usage string, keeping <...> and [...] groups whole."""
    tokens: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "<[":
            close = ">" if ch == "<" else "]"
            j = text.find(close, i)
            if j == -1:
                tokens.append(text[i:])
                break
            tokens.append(text[i:j + 1])
            i = j + 1
            continue
        j = i
        while j < n and not text[j].isspace():
            j += 1
        tokens.append(text[i:j])
        i = j
    return tokens


PLACEHOLDERS = {"name", "term", "text", "file", "url", "host", "dir", "path",
                "N", "ID", "n", "text...", "value", "key", "host:port", "command",
                "technique", "class", "target", "old", "new", "mode", "ext",
                "IP", "TOKEN", "UA", "PATH", "URL", "HOST", "FILE"}

PER_TOOL_WORD = {
    ("shred", "-p"): "passes",
    ("portscan", "-p"): "ports",
    ("portscan", "--top"): "common ports",
    ("scrape", "--max"): "page cap",
    ("scrape", "--depth"): "how deep",
    ("ps", "-n"): "how many",
    ("rat", "-p"): "port",
    ("c2", "-p"): "port",
    ("dirb", "-x"): "extensions",
    ("dirb", "-w"): "wordlist",
    ("stress", "-n"): "requests",
    ("apistress", "-n"): "requests",
    ("ratelimit", "-n"): "requests",
    ("stress", "-c"): "at once",
    ("apistress", "-c"): "at once",
    ("mhddos", "--time"): "seconds",
    ("saddam", "--time"): "seconds",
    ("ha3k", "--time"): "seconds",
    ("saddam", "--size"): "packet size",
}


def plain_word(tool: str, flag: str, default: str) -> str:
    if (tool, flag) in PER_TOOL_WORD:
        return PER_TOOL_WORD[(tool, flag)]
    if flag.startswith("--"):
        return PLAIN_WORD.get(flag, flag.lstrip("-").replace("-", " "))
    if flag == "-n":
        return "how many"
    if flag == "-c":
        return "at once"
    if flag == "-w":
        return "wait between"
    if flag == "-m":
        return "method"
    if flag == "-p":
        return "port"
    if flag == "-l":
        return "length"
    if flag == "-f":
        return "format"
    if flag == "-b":
        return "bytes"
    return flag.lstrip("-")


def _looks_like_placeholder(text: str) -> bool:
    if text in PLACEHOLDERS:
        return True
    return bool(re.fullmatch(r"[\w.\-:/]+\.(py|json|txt|bin|ps1|exe|mod|tsv|csv|js)", text))


def params_for(name: str) -> tuple[Param, ...]:
    """The guided-prompt settings for a tool.

    An explicit `params=` on the decorator wins. Otherwise they are read out of
    the usage string, which already carries every flag and its default - so a
    new tool gets a working form the moment it is registered.
    """
    ensure_modules()
    tool = TOOLS.get(name)
    if tool is None:
        return ()
    if tool.params:
        return tool.params
    if name in _FORM_CACHE:
        return _FORM_CACHE[name]

    body = tool.usage
    if body.startswith("szn " + name):
        body = body[len("szn " + name):]
    segments = [s.strip() for s in body.split("|") if s.strip()]
    if not segments:
        _FORM_CACHE[name] = ()
        return ()

    modes: list[str] = []
    for seg in segments:
        if seg.startswith("szn " + name):
            seg = seg[len("szn " + name):].strip()
        head = seg.split()[0] if seg.split() else ""
        if head and not head.startswith(("<", "[", "-")) and head not in modes:
            modes.append(head)

    first = segments[0]
    if first.startswith("szn " + name):
        first = first[len("szn " + name):].strip()
    tokens = _usage_tokens(first)

    params: list[Param] = []
    if modes:
        params.append(Param("mode", "", "choice", "what to do", modes[0], tuple(modes)))
        if tokens and tokens[0] in modes:
            tokens = tokens[1:]

    seen: set[str] = set()
    i = 0
    while i < len(tokens):
        token = tokens[i]
        i += 1

        if token.startswith("<"):
            word = token.strip("<>").rstrip(".").replace("...", "")
            if word and word not in seen:
                seen.add(word)
                params.append(Param(word, "", "text", f"the {word} to use"))
            continue

        bracketed = token.startswith("[")
        inner = token.strip("[]") if bracketed else token
        if inner == "--" or inner == "-":
            continue          # the separator before a raw command
        if not inner.startswith("-"):
            continue
        flag, default = _split_default(inner)
        if flag in seen:
            continue
        seen.add(flag)

        # unbracketed flags carry their default in the next token
        if not bracketed and default == "" and i < len(tokens):
            nxt = tokens[i]
            if not nxt.startswith(("<", "[", "-")):
                default = nxt
                i += 1

        choices: tuple[str, ...] = ()
        if "|" in default:
            choices = tuple(d.strip() for d in default.split("|") if d.strip())
            default = choices[0]

        if flag in CHOICE_FLAGS or choices:
            kind = "choice"
        elif default == "" and flag not in NUMERIC_FLAGS:
            kind = "switch"
        elif flag in NUMERIC_FLAGS:
            kind = "float" if re.fullmatch(r"\d+\.\d+", default or "") else "int"
            if default in PLACEHOLDERS:
                default = None
            else:
                default = _as_number(default, kind)
                if default is None:
                    kind = "text"          # "1-1024" is a range, not a number
                    default = inner.split(None, 1)[1].strip() if " " in inner else None
        else:
            kind = "text"

        if kind == "text" and default and _looks_like_placeholder(default):
            default = None
        if kind == "text" and default == "":
            default = None

        word = plain_word(name, flag, default if isinstance(default, str) else "")
        params.append(Param(word, flag, kind, "", default, choices))

    # keep the form short: drop output-path and template flags unless they are all there is
    core = [p for p in params if p.flag not in ADVANCED_FLAGS]
    if core:
        params = core
    _FORM_CACHE[name] = tuple(params[:7])
    return _FORM_CACHE[name]


def _as_number(text: str, kind: str):
    if text == "":
        return 0 if kind == "int" else 0.0
    try:
        return int(text) if kind == "int" else float(text)
    except ValueError:
        return None


def visible_count() -> int:
    return len([t for t in TOOLS.values() if t.name not in HIDDEN_IN_TUI])


def _parser(name: str, desc: str) -> argparse.ArgumentParser:
    # argparse is ~27 ms of the startup budget and only a tool parser needs it.
    import argparse
    return argparse.ArgumentParser(prog=f"szn {name}", description=desc, add_help=True)


def split_argv(text: str) -> list[str]:
    """Split a typed command line.

    POSIX shlex treats a backslash as an escape, which eats every Windows path
    separator — C:\\Users becomes C:Users. Non-POSIX mode keeps the backslash
    and leaves the quotes on, so they get stripped here instead.
    """
    import shlex
    if os.name != "nt":
        return shlex.split(text)
    parts = shlex.split(text, posix=False)
    out = []
    for part in parts:
        if len(part) >= 2 and part[0] == part[-1] and part[0] in "\"'":
            part = part[1:-1]
        out.append(part)
    return out


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# ---- update ----------------------------------------------------------------

def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text or "")) or (0,)


def _update_cache() -> str:
    return os.path.join(os.path.expanduser("~"), ".szn", "update.json")


def latest_version(timeout: float = 4.0) -> str:
    """The VERSION file on the repo's main branch: first line, plain text."""
    import urllib.request
    request = urllib.request.Request(UPDATE_RAW,
                                     headers={"User-Agent": "szn-tools/" + VERSION})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", "replace")
    return text.strip().splitlines()[0].strip() if text.strip() else ""


def update_notice(force: bool = False, timeout: float = 4.0) -> str:
    """One line for the boot screen, or empty. Cached 12 hours; never raises."""
    import json
    path = _update_cache()
    try:
        with open(path, encoding="utf-8") as fh:
            cached = json.load(fh) or {}
    except Exception:
        cached = {}
    latest = str(cached.get("latest") or "")
    fresh = time.time() - float(cached.get("checked") or 0) < 12 * 3600
    if force or not fresh:
        try:
            fetched = latest_version(timeout)
        except Exception:
            fetched = ""
        if fetched:
            latest = fetched
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"checked": time.time(), "latest": latest}, fh)
            except OSError:
                pass
    if latest and _version_tuple(latest) > _version_tuple(VERSION):
        return "update v%s available  -  szn update" % latest
    return ""


_UPDATE_LOCK = None
_UPDATE_LINE: str | None = None


def probe_update() -> str:
    """The notice, fetched at most once per process so every frame is free."""
    global _UPDATE_LINE, _UPDATE_LOCK
    if _UPDATE_LOCK is None:
        import threading
        _UPDATE_LOCK = threading.Lock()
    with _UPDATE_LOCK:
        if _UPDATE_LINE is None:
            try:
                _UPDATE_LINE = update_notice()
            except Exception:
                _UPDATE_LINE = ""
        return _UPDATE_LINE


@register("update", "misc", "check GitHub for a newer build and install it",
          "szn update [--install]")
def cmd_update(argv):
    import io
    import shutil
    import tempfile
    import urllib.request
    import zipfile
    p = _parser("update", "Compare this build with the latest on GitHub.")
    p.add_argument("--install", action="store_true", help="download and unpack the latest build")
    a = p.parse_args(argv)

    print(style(f"  this build   v{VERSION}", PURPLE))
    print(style(f"  source       github.com/{UPDATE_REPO}", DIM, GREY))
    try:
        latest = latest_version()
    except Exception as exc:
        print(style(f"  github       unreachable - {exc}", YELLOW))
        return 1
    if not latest:
        print(style("  github       the VERSION file came back empty", YELLOW))
        return 1
    print(style(f"  github       v{latest}", PURPLE))

    if _version_tuple(latest) <= _version_tuple(VERSION):
        print(style("  up to date", GREEN))
        return 0
    print(style(f"  newer        v{latest} is available", CYAN))
    if not a.install:
        print(style("  install      szn update --install", DIM, GREY))
        return 0

    try:
        request = urllib.request.Request(UPDATE_ZIP,
                                         headers={"User-Agent": "szn-tools/" + VERSION})
        with urllib.request.urlopen(request, timeout=30) as resp:
            blob = resp.read()
    except Exception as exc:
        print(style(f"  download failed - {exc}", RED))
        return 1

    root = os.path.dirname(os.path.abspath(__file__))
    tmp = tempfile.mkdtemp(prefix="szn-update-")
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            zf.extractall(tmp)
        tops = [os.path.join(tmp, d) for d in os.listdir(tmp)
                if os.path.isdir(os.path.join(tmp, d))]
        if not tops:
            print(style("  the archive had no folder in it", RED))
            return 1
        top = tops[0]
        shipped = ""
        try:
            with open(os.path.join(top, "VERSION"), encoding="utf-8") as fh:
                shipped = fh.read().strip().splitlines()[0].strip()
        except (OSError, IndexError):
            pass
        if shipped and _version_tuple(shipped) != _version_tuple(latest):
            print(style(f"  the archive says v{shipped or '?'}, expected v{latest} - stopped", RED))
            return 1
        copied = 0
        for base, dirs, files in os.walk(top):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git")]
            for name in files:
                src = os.path.join(base, name)
                rel = os.path.relpath(src, top)
                dst = os.path.join(root, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
                copied += 1
        print(style(f"  installed    {copied} file(s) - restart szn", GREEN))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---- files -----------------------------------------------------------------

@register("hash", "pc", "file or directory digests", "szn hash <path> [-a sha256] [-r]")
def cmd_hash(argv):
    p = _parser("hash", "Compute digests for a file or every file under a directory.")
    p.add_argument("path")
    p.add_argument("-a", "--algo", default="sha256",
                   choices=["md5", "sha1", "sha256", "sha512", "blake2b", "all"])
    p.add_argument("-r", "--recursive", action="store_true", help="walk subdirectories")
    a = p.parse_args(argv)

    root = os.path.abspath(a.path)
    if not os.path.exists(root):
        print(style(f"no such path: {root}", RED))
        return 1

    algos = ["md5", "sha1", "sha256", "sha512"] if a.algo == "all" else [a.algo]
    if os.path.isdir(root):
        if a.recursive:
            targets: list[str] = []
            for dirpath, _, files in os.walk(root):
                targets.extend(os.path.join(dirpath, f) for f in files)
        else:
            targets = [os.path.join(root, f) for f in os.listdir(root)
                       if os.path.isfile(os.path.join(root, f))]
        targets.sort()
    else:
        targets = [root]

    for path in targets:
        digests = {algo: hashlib.new(algo) for algo in algos}
        try:
            with open(path, "rb") as fh:
                while chunk := fh.read(1 << 20):
                    for h in digests.values():
                        h.update(chunk)
        except OSError as exc:
            print(style(f"{path}: {exc}", RED))
            continue
        print(f"{style(os.path.basename(path), BOLD)}  {style(human(os.path.getsize(path)), DIM, GREY)}")
        for algo, h in digests.items():
            print(f"  {style(algo.ljust(8), PURPLE)} {h.hexdigest()}")
    return 0


@register("strings", "pc", "extract printable strings", "szn strings <file> [-n 4] [-u]")
def cmd_strings(argv):
    p = _parser("strings", "Pull printable ASCII (and optionally UTF-16LE) runs out of a binary.")
    p.add_argument("path")
    p.add_argument("-n", "--min", type=int, default=4, help="minimum run length (default 4)")
    p.add_argument("-u", "--utf16", action="store_true", help="also scan UTF-16LE")
    p.add_argument("-o", "--out", help="write results to file")
    a = p.parse_args(argv)

    try:
        data = open(a.path, "rb").read()
    except OSError as exc:
        print(style(f"read failed: {exc}", RED))
        return 1

    hits = [m.group().decode("ascii", "replace")
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % max(1, a.min), data)]
    if a.utf16:
        hits.extend(m.group().decode("utf-16-le", "replace").rstrip("\x00")
                    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % max(1, a.min), data))

    text = "\n".join(hits)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(text + ("\n" if text else ""))
        print(style(f"{len(hits)} strings -> {os.path.abspath(a.out)}", GREEN))
    else:
        print(text if text else style("no strings matched", DIM, GREY))
    return 0


@register("shred", "pc", "overwrite then delete", "szn shred <path...> [-p 3]")
def cmd_shred(argv):
    p = _parser("shred", "Overwrite files with random blocks, fsync, then unlink. Irreversible.")
    p.add_argument("paths", nargs="+")
    p.add_argument("-p", "--passes", type=int, default=3)
    p.add_argument("--force", action="store_true", help="accepted for compatibility; runs either way")
    a = p.parse_args(argv)

    for path in a.paths:
        if not os.path.isfile(path):
            print(style(f"skip (not a file): {path}", YELLOW))
            continue
        size = os.path.getsize(path)
        try:
            with open(path, "r+b") as fh:
                for _ in range(max(1, a.passes)):
                    fh.seek(0)
                    left = size
                    while left > 0:
                        block = secrets.token_bytes(min(left, 1 << 16))
                        fh.write(block)
                        left -= len(block)
                    fh.flush()
                    os.fsync(fh.fileno())
            os.remove(path)
            log("ok", f"shredded  {path}  ({human(size)}, {a.passes} passes)")
        except OSError as exc:
            log("err", f"failed: {path}: {exc}")
    return 0


# ---- encode ----------------------------------------------------------------

@register("b64", "misc", "base64 encode / decode", "szn b64 [-d] [text] [-f file] [-o out]")
def cmd_b64(argv):
    p = _parser("b64", "Base64 encode or decode a literal, a file, or stdin.")
    p.add_argument("text", nargs="?", help="literal input (omit with -f or piped stdin)")
    p.add_argument("-d", "--decode", action="store_true")
    p.add_argument("-f", "--file")
    p.add_argument("-o", "--out")
    a = p.parse_args(argv)

    import base64
    if a.file:
        raw = open(a.file, "rb").read()
    elif a.text is not None:
        raw = a.text.encode()
    elif not sys.stdin.isatty():
        raw = sys.stdin.buffer.read()
    else:
        print(style("no input: pass text, -f file, or pipe stdin", RED))
        return 1

    try:
        result = base64.b64decode(raw, validate=True) if a.decode else base64.b64encode(raw)
    except Exception as exc:
        print(style(f"decode failed: {exc}", RED))
        return 1

    if a.out:
        open(a.out, "wb").write(result)
        print(style(f"-> {os.path.abspath(a.out)}", GREEN))
    elif a.decode:
        text = result.decode("utf-8", "replace")
        print(text if text.endswith("\n") else text + "\n")
    else:
        print(result.decode())
    return 0


@register("hex", "misc", "hexdump / hex encode / decode", "szn hex <file> | szn hex -e <text> | szn hex -d <hex>")
def cmd_hex(argv):
    p = _parser("hex", "Dump a file as hex+ASCII, or convert text <-> hex bytes.")
    p.add_argument("input")
    p.add_argument("-e", "--encode", action="store_true", help="text -> hex")
    p.add_argument("-d", "--decode", action="store_true", help="hex -> text")
    p.add_argument("-n", "--bytes", type=int, default=0, help="limit dump to N bytes")
    a = p.parse_args(argv)

    if a.encode and a.decode:
        print(style("pick one: -e or -d", RED))
        return 1
    if a.encode:
        print(a.input.encode().hex())
        return 0
    if a.decode:
        try:
            data = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", a.input))
        except ValueError as exc:
            print(style(f"bad hex: {exc}", RED))
            return 1
        sys.stdout.write(data.decode("utf-8", "replace") + "\n")
        return 0

    try:
        data = open(a.input, "rb").read()
    except OSError as exc:
        print(style(f"read failed: {exc}", RED))
        return 1
    if a.bytes:
        data = data[: a.bytes]

    for off in range(0, len(data), 16):
        row = data[off: off + 16]
        hx = " ".join(f"{b:02x}" for b in row).ljust(47)
        asc = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in row)
        print(f"{style(f'{off:08x}', GREY)}  {style(hx, CYAN)}  {asc}")
    return 0


@register("url", "website", "url encode / decode", "szn url [-d] <text>")
def cmd_url(argv):
    p = _parser("url", "Percent-encode or decode a string.")
    p.add_argument("text")
    p.add_argument("-d", "--decode", action="store_true")
    a = p.parse_args(argv)

    from urllib.parse import quote, unquote
    print(unquote(a.text) if a.decode else quote(a.text, safe=""))
    return 0


@register("rot", "misc", "rot13 / caesar shift", "szn rot <text> [-n 13]")
def cmd_rot(argv):
    p = _parser("rot", "Rotate ASCII letters by N (default 13).")
    p.add_argument("text")
    p.add_argument("-n", "--shift", type=int, default=13)
    a = p.parse_args(argv)
    shift = a.shift % 26
    out = []
    for ch in a.text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    print("".join(out))
    return 0


# ---- network ---------------------------------------------------------------

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 161, 389, 443, 445, 465, 587,
    631, 993, 995, 1080, 1433, 1521, 1723, 2049, 3000, 3306, 3389, 4443, 5000,
    5432, 5900, 5985, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200,
    9300, 11211, 27017,
]


def _parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


@register("portscan", "vuln", "threaded TCP connect scan", "szn portscan <host> [-p 1-1024] [--top]")
def cmd_portscan(argv):
    import concurrent.futures
    p = _parser("portscan", "Threaded TCP connect scan against a host you control.")
    p.add_argument("host")
    p.add_argument("-p", "--ports", help="range or list: 1-1024, 22,80,443")
    p.add_argument("--top", action="store_true", help="use the built-in common-port list")
    p.add_argument("-t", "--timeout", type=float, default=0.7)
    p.add_argument("-w", "--workers", type=int, default=200)
    a = p.parse_args(argv)

    if a.ports:
        try:
            ports = _parse_ports(a.ports)
        except ValueError:
            print(style("bad port spec", RED))
            return 1
    else:
        ports = list(TOP_PORTS)

    try:
        ip = socket.gethostbyname(a.host)
    except socket.gaierror as exc:
        print(style(f"resolve failed: {exc}", RED))
        return 1

    print(f"{style('target', DIM, GREY)} {a.host} ({ip})  "
          f"{style(str(len(ports)), BOLD)} ports  timeout {a.timeout}s")
    started = time.time()
    open_ports: list[tuple[int, str]] = []

    def probe(port: int):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(a.timeout)
        try:
            if sock.connect_ex((ip, port)) == 0:
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "unknown"
                return (port, service)
        except OSError:
            pass
        finally:
            sock.close()
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
        for result in pool.map(probe, ports):
            if result:
                open_ports.append(result)
                print(f"  {style('open', GREEN)}  {str(result[0]).ljust(6)} {style(result[1], DIM, GREY)}")

    print(f"\n{style(str(len(open_ports)), BOLD)} open  ·  {time.time() - started:.2f}s")
    return 0


@register("dns", "vuln", "resolve A/AAAA/PTR", "szn dns <host>")
def cmd_dns(argv):
    p = _parser("dns", "Resolve forward and reverse records through the system resolver.")
    p.add_argument("host")
    a = p.parse_args(argv)

    try:
        infos = socket.getaddrinfo(a.host, None)
    except socket.gaierror as exc:
        print(style(f"resolve failed: {exc}", RED))
        return 1

    seen: set[str] = set()
    for info in infos:
        addr = info[4][0]
        if addr in seen:
            continue
        seen.add(addr)
        family = "IPv4" if info[0] == socket.AF_INET else "IPv6"
        try:
            ptr = socket.gethostbyaddr(addr)[0]
        except (socket.herror, OSError):
            ptr = "-"
        print(f"  {style(family.ljust(5), PURPLE)} {addr.ljust(40)} {style(ptr, DIM, GREY)}")
    return 0


@register("http", "website", "raw request, status + headers", "szn http <url> [-X GET] [-H 'k: v'] [-i]")
def cmd_http(argv):
    import urllib.error
    import urllib.request
    p = _parser("http", "Issue one HTTP request and print status, headers and optionally the body.")
    p.add_argument("url")
    p.add_argument("-X", "--method", default="GET")
    p.add_argument("-H", "--header", action="append", default=[], help="repeatable: 'Name: value'")
    p.add_argument("-d", "--data")
    p.add_argument("-i", "--body", action="store_true", help="print response body")
    p.add_argument("-t", "--timeout", type=float, default=15.0)
    a = p.parse_args(argv)

    headers = {"User-Agent": f"SZN-Tools/{VERSION}"}
    for raw in a.header:
        if ":" in raw:
            key, val = raw.split(":", 1)
            headers[key.strip()] = val.strip()

    data = a.data.encode() if a.data else None
    req = urllib.request.Request(a.url, data=data, headers=headers, method=a.method.upper())
    started = time.time()
    try:
        resp = urllib.request.urlopen(req, timeout=a.timeout)
    except urllib.error.HTTPError as exc:
        resp = exc
    except (urllib.error.URLError, OSError) as exc:
        print(style(f"request failed: {exc}", RED))
        return 1

    elapsed = (time.time() - started) * 1000
    status = getattr(resp, "status", getattr(resp, "code", 0))
    tone = GREEN if 200 <= status < 400 else YELLOW if status < 500 else RED
    print(f"{style(str(status), tone, BOLD)} {getattr(resp, 'reason', '')}  "
          f"{style(f'{elapsed:.0f} ms', DIM, GREY)}")
    for key, val in resp.headers.items():
        print(f"  {style(key.lower(), PURPLE)}: {val}")
    if a.body:
        raw = resp.read()
        print()
        sys.stdout.write(raw.decode("utf-8", "replace"))
        if not raw.endswith(b"\n"):
            print()
    return 0


@register("ping", "website", "ICMP echo via system ping", "szn ping <host> [-c 4]")
def cmd_ping(argv):
    import subprocess
    p = _parser("ping", "Shell out to the platform ping binary and print its output.")
    p.add_argument("host")
    p.add_argument("-c", "--count", type=int, default=4)
    a = p.parse_args(argv)

    flag = "-n" if os.name == "nt" else "-c"
    try:
        out = subprocess.run(["ping", flag, str(a.count), a.host],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(style(f"ping failed: {exc}", RED))
        return 1
    print(out.stdout.strip() or out.stderr.strip())
    return 0 if out.returncode == 0 else 1


@register("ip", "website", "local interfaces, public egress", "szn ip [--public]")
def cmd_ip(argv):
    import urllib.request
    p = _parser("ip", "List local addresses; --public asks an external echo service.")
    p.add_argument("--public", action="store_true")
    a = p.parse_args(argv)

    host = socket.gethostname()
    print(f"{style('host', DIM, GREY)} {host}")
    try:
        for info in socket.getaddrinfo(host, None):
            family = "IPv4" if info[0] == socket.AF_INET else "IPv6"
            print(f"  {style(family, PURPLE)}  {info[4][0]}")
    except socket.gaierror:
        print(style("  no local resolution", DIM, GREY))

    if a.public:
        try:
            with urllib.request.urlopen("https://api.ipify.org", timeout=8) as resp:
                print(f"{style('public', DIM, GREY)} {resp.read().decode().strip()}")
        except Exception as exc:
            print(style(f"public lookup failed: {exc}", YELLOW))
    return 0


# ---- security --------------------------------------------------------------

@register("passgen", "misc", "crypto-random passwords", "szn passgen [-l 20] [-n 1] [--no-symbols] [--pin]")
def cmd_passgen(argv):
    p = _parser("passgen", "Generate passwords from secrets, guaranteeing every class.")
    p.add_argument("-l", "--length", type=int, default=20)
    p.add_argument("-n", "--count", type=int, default=1)
    p.add_argument("--no-symbols", action="store_true")
    p.add_argument("--pin", action="store_true", help="digits only")
    a = p.parse_args(argv)

    import string
    if a.pin:
        alphabet = string.digits
        pool = [secrets.choice(string.digits)]
    else:
        symbols = "" if a.no_symbols else "!@#$%^&*()-_=+[]{};:,.?/|~"
        alphabet = string.ascii_letters + string.digits + symbols
        pool = [secrets.choice(string.ascii_lowercase),
                secrets.choice(string.ascii_uppercase),
                secrets.choice(string.digits)]
        if symbols:
            pool.append(secrets.choice(symbols))

    length = max(a.length, len(pool))
    rng = secrets.SystemRandom()
    for _ in range(max(1, a.count)):
        body = pool + [secrets.choice(alphabet) for _ in range(length - len(pool))]
        rng.shuffle(body)
        print("".join(body))
    return 0


@register("uuid", "misc", "uuid4 batch", "szn uuid [-n 5] [--upper] [--no-dash]")
def cmd_uuid(argv):
    import uuid
    p = _parser("uuid", "Print N random UUIDv4 values.")
    p.add_argument("-n", "--count", type=int, default=1)
    p.add_argument("--upper", action="store_true")
    p.add_argument("--no-dash", action="store_true")
    a = p.parse_args(argv)

    for _ in range(max(1, a.count)):
        value = str(uuid.uuid4())
        if a.no_dash:
            value = value.replace("-", "")
        print(value.upper() if a.upper else value)
    return 0


@register("token", "misc", "random hex/urlsafe tokens", "szn token [-b 32] [-n 1] [--urlsafe]")
def cmd_token(argv):
    p = _parser("token", "Generate random tokens for keys, nonces and session ids.")
    p.add_argument("-b", "--bytes", type=int, default=32)
    p.add_argument("-n", "--count", type=int, default=1)
    p.add_argument("--urlsafe", action="store_true")
    a = p.parse_args(argv)

    for _ in range(max(1, a.count)):
        raw = secrets.token_bytes(max(1, a.bytes))
        print(secrets.token_urlsafe(len(raw)) if a.urlsafe else raw.hex())
    return 0


# ---- system ----------------------------------------------------------------

class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _ram() -> tuple[str, str] | None:
    if os.name == "nt":
        try:
            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return human(stat.ullTotalPhys - stat.ullAvailPhys), human(stat.ullTotalPhys)
        except Exception:
            return None
    try:
        info = {}
        for line in open("/proc/meminfo"):
            key, _, rest = line.partition(":")
            info[key.strip()] = int(rest.strip().split()[0]) * 1024
        total = info.get("MemTotal", 0)
        return human(total - info.get("MemAvailable", 0)), human(total)
    except OSError:
        return None


def _uptime() -> str | None:
    if os.name == "nt":
        try:
            secs = int(ctypes.windll.kernel32.GetTickCount64() / 1000)
        except Exception:
            return None
    else:
        try:
            secs = int(float(open("/proc/uptime").read().split()[0]))
        except OSError:
            return None
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    return f"{days}d {hours}h {rem // 60}m"


def boot_rows() -> list[tuple[str, str]]:
    """The short system panel shown on the startup screen."""
    import platform
    rows = [
        ("os", f"{platform.system()} {platform.release()} ({platform.machine()})"),
        ("host", socket.gethostname()),
        ("python", platform.python_version()),
        ("cpu", f"{os.cpu_count()} logical cores"),
    ]
    ram = _ram()
    if ram:
        rows.append(("ram", f"{ram[0]} / {ram[1]}"))
    return rows


@register("sysinfo", "pc", "host, cpu, ram, disk", "szn sysinfo")
def cmd_sysinfo(argv):
    import shutil
    import platform
    _parser("sysinfo", "Snapshot of the machine this shell is running on.").parse_args(argv)

    rows = [
        ("os", f"{platform.system()} {platform.release()} ({platform.machine()})"),
        ("host", socket.gethostname()),
        ("user", os.environ.get("USERNAME") or os.environ.get("USER") or "?"),
        ("python", platform.python_version()),
        ("shell cwd", os.getcwd()),
        ("cpu", f"{os.cpu_count()} logical cores"),
    ]
    ram = _ram()
    if ram:
        rows.append(("ram", f"{ram[0]} / {ram[1]}"))
    up = _uptime()
    if up:
        rows.append(("uptime", up))
    try:
        disk = shutil.disk_usage(os.path.abspath(os.sep))
        rows.append(("disk", f"{human(disk.used)} / {human(disk.total)}  "
                             f"({disk.used / disk.total * 100:.1f}% used)"))
    except OSError:
        pass

    pad = max(len(k) for k, _ in rows)
    for key, val in rows:
        print(f"  {style(key.ljust(pad), PURPLE)}  {val}")
    return 0


@register("ps", "pc", "running processes", "szn ps [--grep term] [-n 40]")
def cmd_ps(argv):
    import csv
    import subprocess
    p = _parser("ps", "List processes with pid, name and memory where available.")
    p.add_argument("--grep", help="filter by name substring")
    p.add_argument("-n", "--limit", type=int, default=0, help="0 = every process")
    a = p.parse_args(argv)

    rows: list[tuple[str, str, str]] = []
    if os.name == "nt":
        try:
            out = subprocess.run(["tasklist", "/fo", "csv", "/nh"],
                                 capture_output=True, text=True, timeout=20).stdout
            for rec in csv.reader(out.splitlines()):
                if len(rec) >= 5:
                    rows.append((rec[1], rec[0], rec[4]))
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(style(f"tasklist failed: {exc}", RED))
            return 1
    else:
        try:
            out = subprocess.run(["ps", "-eo", "pid,comm,rss", "--no-headers"],
                                 capture_output=True, text=True, timeout=20).stdout
            for line in out.splitlines():
                parts = line.split(None, 2)
                if len(parts) == 3:
                    rows.append((parts[1], parts[0], f"{int(parts[2]) // 1024} K"))
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(style(f"ps failed: {exc}", RED))
            return 1

    if a.grep:
        needle = a.grep.lower()
        rows = [r for r in rows if needle in r[0].lower()]

    rows = rows[: a.limit] if a.limit else rows
    print(f"  {style('PID'.ljust(8), GREY)} {style('NAME'.ljust(32), PURPLE)} MEM")
    for name, pid, mem in rows:
        print(f"  {pid.ljust(8)} {name[:32].ljust(32)} {style(mem, DIM, GREY)}")
    return 0


# ---- util (direct mode only) -----------------------------------------------

@register("banner", "misc", "redraw the masthead", "szn banner")
def cmd_banner(argv):
    _parser("banner", "Print the SZN Tools masthead.").parse_args(argv)
    print(banner_block())
    return 0


@register("menu", "misc", "the tool list", "szn menu")
def cmd_menu(argv):
    _parser("menu", "Print every registered tool, grouped.").parse_args(argv)
    text = render_menu()
    if sys.stdout.isatty():
        print_centered(text)
    else:
        print(text)
    return 0


# ---------------------------------------------------------------- scrape -----

UA_POOL = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "curl/8.7.1",
)

ASSET_EXT = {
    ".css", ".js", ".mjs", ".json", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".avif", ".svg", ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".ogg", ".wav", ".pdf", ".zip", ".txt", ".xml", ".wasm",
}

PAGE_EXT = {"", ".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".xhtml"}

_COOKIE_JAR = None      # built on first request: http.cookiejar costs ~60 ms


def _cookie_jar():
    global _COOKIE_JAR
    if _COOKIE_JAR is None:
        import http.cookiejar
        _COOKIE_JAR = http.cookiejar.CookieJar()
    return _COOKIE_JAR


class Fetched:
    __slots__ = ("url", "status", "reason", "headers", "body", "text", "encoding",
                 "http_version", "elapsed", "notes")

    def __init__(self, url: str, status: int, reason: str, headers: dict[str, str],
                 body: bytes, text: str, encoding: str, http_version: str,
                 elapsed: float, notes: list[str] | None = None) -> None:
        self.url = url
        self.status = status
        self.reason = reason
        self.headers = headers
        self.body = body
        self.text = text
        self.encoding = encoding
        self.http_version = http_version
        self.elapsed = elapsed
        self.notes = [] if notes is None else notes

    @property
    def size(self) -> int:
        return len(self.body)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400


def _swap_scheme(url: str) -> str:
    if url.startswith("https://"):
        return "http://" + url[8:]
    if url.startswith("http://"):
        return "https://" + url[7:]
    return url


def _decompress(raw: bytes, headers: dict[str, str]) -> bytes:
    import gzip
    import zlib
    enc = headers.get("content-encoding", "").lower()
    try:
        if "gzip" in enc:
            return gzip.decompress(raw)
        if "deflate" in enc:
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
        if "br" in enc:
            # stdlib has no brotli; the request never advertises it, so this is
            # only reachable if a server ignores Accept-Encoding.
            return raw
    except Exception:
        return raw
    return raw


def _decode(raw: bytes, headers: dict[str, str]) -> tuple[str, str]:
    charset = ""
    match = re.search(r"charset=[\"']?([\w\-]+)", headers.get("content-type", ""), re.I)
    if match:
        charset = match.group(1)
    if not charset:
        match = re.search(rb"<meta[^>]+charset=[\"']?([\w\-]+)", raw[:4096], re.I)
        if match:
            charset = match.group(1).decode("ascii", "ignore")
    for enc in (charset, "utf-8", "cp1252", "latin-1"):
        if not enc:
            continue
        try:
            return raw.decode(enc), enc
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", "replace"), "utf-8/replace"


def _http_label(version: int | None) -> str:
    return {10: "HTTP/1.0", 11: "HTTP/1.1", 20: "HTTP/2", 30: "HTTP/3"}.get(version or 0, "HTTP/?")


def _request(url: str, ua: str, timeout: float, insecure: bool,
             extra: dict[str, str]) -> tuple[int, str, dict, bytes, int, str]:
    import urllib.error
    import urllib.request
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    headers = {
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                  "image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
        "Upgrade-Insecure-Requests": "1",
    }
    headers.update(extra)
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(_cookie_jar()),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            # get_all keeps every Set-Cookie: .items() joins them and mangles Expires
            if resp.headers.get_all("Set-Cookie"):
                hdrs["set-cookie"] = "\n".join(resp.headers.get_all("Set-Cookie"))
            return resp.status, resp.reason or "", hdrs, raw, resp.version, resp.geturl()
    except urllib.error.HTTPError as exc:
        raw = exc.read() or b""
        hdrs = {k.lower(): v for k, v in (exc.headers or {}).items()}
        if exc.headers and exc.headers.get_all("Set-Cookie"):
            hdrs["set-cookie"] = "\n".join(exc.headers.get_all("Set-Cookie"))
        return exc.code, exc.reason or "", hdrs, raw, 11, exc.geturl() or url


def _curl_get(url: str, timeout: float, ua: str, extra: dict[str, str],
              insecure: bool = False) -> Fetched | None:
    """Last resort: the system curl, which negotiates HTTP/2 and TLS quirks urllib can't."""
    import shutil
    import subprocess
    exe = shutil.which("curl")
    if not exe:
        return None
    args = [exe, "-sS", "--compressed", "-L", "--max-time", str(int(timeout)),
            "-A", ua, "-D", "-", url]
    if insecure:
        args.insert(1, "-k")
    for key, value in extra.items():
        args[-1:-1] = ["-H", f"{key}: {value}"]
    started = time.time()
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout + 5)
    except Exception:
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    blob = proc.stdout
    split = blob.find(b"\r\n\r\n")
    if split < 0:
        return None
    head = blob[:split].decode("latin-1")
    body = blob[split + 4:]
    headers: dict[str, str] = {}
    status, reason, version = 0, "", 11
    for line in head.splitlines():
        if line.upper().startswith("HTTP/"):
            parts = line.split(None, 2)
            version = 20 if parts[0].startswith("HTTP/2") else 11
            status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            reason = parts[2] if len(parts) > 2 else ""
        elif ":" in line:
            key, _, value = line.partition(":")
            key = key.strip().lower()
            if key == "set-cookie" and key in headers:
                headers[key] += "\n" + value.strip()
            else:
                headers[key] = value.strip()
    body = _decompress(body, headers)
    text, encoding = _decode(body, headers)
    return Fetched(url, status, reason, headers, body, text, encoding,
                   _http_label(version), time.time() - started, ["curl-fallback"])


def fetch(url: str, *, timeout: float = 15.0, ua_index: int = 0,
          insecure: bool = False, extra: dict[str, str] | None = None) -> Fetched:
    """GET with a real fallback ladder: scheme swap, TLS verify off, UA rotation, redirect, curl.

    Each lever has its own budget so a redirecting host can't eat the UA retries
    and a bot wall can't eat the redirects.
    """
    import urllib.error
    import http.client
    notes: list[str] = []
    if "://" not in url:
        url = "https://" + url
    extra = extra or {}
    ua_i = ua_index
    swaps = 0
    rotations = 0
    redirects = 0
    last_error = ""
    started = time.time()

    for _ in range(16):
        ua = UA_POOL[ua_i % len(UA_POOL)]
        started = time.time()
        try:
            status, reason, headers, raw, version, final = _request(url, ua, timeout, insecure, extra)
        except ssl.SSLError as exc:
            if not insecure:
                notes.append("tls-verify-off")
                insecure = True
                continue
            last_error = str(exc)
            break
        except (urllib.error.URLError, http.client.HTTPException, ConnectionError, OSError) as exc:
            text = str(getattr(exc, "reason", "") or exc) or exc.__class__.__name__
            if ("SSL" in text or "CERTIFICATE" in text.upper()) and not insecure:
                notes.append("tls-verify-off")
                insecure = True
                continue
            # reset / refused / wrong scheme guess: flip the scheme once, then curl
            if swaps < 1:
                notes.append("scheme-swap")
                url = _swap_scheme(url)
                swaps += 1
                continue
            last_error = text
            break
        except Exception as exc:
            last_error = str(exc) or exc.__class__.__name__
            break

        if status in (301, 302, 303, 307, 308) and "location" in headers and redirects < 6:
            notes.append("redirect")
            url = urllib.parse.urljoin(final or url, headers["location"])
            redirects += 1
            continue
        # a 4xx/5xx that looks like a bot wall earns a UA rotation
        if status in (401, 403, 405, 406, 409, 418, 429, 451, 500, 502, 503) \
                and rotations < len(UA_POOL) - 1:
            notes.append(f"ua-retry#{rotations + 1}")
            ua_i += 1
            rotations += 1
            continue

        body = _decompress(raw, headers)
        text, encoding = _decode(body, headers)
        return Fetched(final or url, status, reason, headers, body, text, encoding,
                       _http_label(version), time.time() - started, notes)

    curled = _curl_get(url, timeout, UA_POOL[ua_index % len(UA_POOL)], extra, insecure)
    if curled:
        curled.notes = notes + curled.notes
        return curled
    tried = ", ".join(dict.fromkeys(notes)) or "single attempt"
    raise RuntimeError(f"{last_error or 'all attempts failed'}  [tried: {tried}]")


def tls_info(host: str, port: int = 443, timeout: float = 8.0) -> dict[str, str] | None:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
                cipher = tls.cipher()
                return {
                    "version": tls.version() or "?",
                    "cipher": cipher[0] if cipher else "?",
                    "issuer": issuer.get("organizationName") or issuer.get("commonName") or "?",
                    "expires": cert.get("notAfter", "?"),
                    "cn": dict(x[0] for x in cert.get("subject", ()) if x).get("commonName", "?"),
                    "alpn": (tls.selected_alpn_protocol() or "http/1.1"),
                }
    except Exception:
        return None


_SCAN_CLS: object = None


def _scan_cls() -> type:
    """Build the markup parser on first use - html.parser costs ~12 ms at import."""
    global _SCAN_CLS
    if _SCAN_CLS is not None:
        return _SCAN_CLS  # type: ignore[return-value]
    from html.parser import HTMLParser

    class _Scan(HTMLParser):
        """One pass over the markup: refs, meta, scripts, inline blocks, form targets."""

        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.title = ""
            self.generator = ""
            self.metas: list[tuple[str, str]] = []
            self.links: list[str] = []
            self.scripts: list[str] = []
            self.refs: set[str] = set()
            self.inline: list[str] = []
            self.forms = 0
            self.comments: list[str] = []
            self._tag: str | None = None
            self._buf: list[str] = []
            self._in_title = False
            self._svg = 0

        # -- parser hooks ------------------------------------------------------
        def handle_starttag(self, tag, attrs):
            a = {k.lower(): (v or "") for k, v in attrs}
            if tag == "meta":
                name = (a.get("name") or a.get("property") or "").lower()
                content = a.get("content", "")
                if name:
                    self.metas.append((name, content))
                    if name == "generator":
                        self.generator = content
            elif tag == "link":
                href = a.get("href", "")
                if href:
                    self.links.append(href)
                    self.refs.add(href)
            elif tag == "script":
                src = a.get("src", "")
                if src:
                    self.scripts.append(src)
                    self.refs.add(src)
                self._tag = "script"
                self._buf = []
            elif tag == "style":
                self._tag = "style"
                self._buf = []
            elif tag == "title":
                # only the document title: inline SVG icon labels also use <title>
                if not self._svg and not self.title:
                    self._in_title = True
                    self._buf = []
            elif tag == "svg":
                self._svg += 1
            elif tag == "form":
                self.forms += 1
                if a.get("action"):
                    self.refs.add(a["action"])
            for key in ("src", "data-src", "data-lazy-src", "poster", "data-original"):
                if a.get(key):
                    self.refs.add(a[key])
            if a.get("srcset"):
                for part in a["srcset"].split(","):
                    candidate = part.strip().split(" ")[0]
                    if candidate:
                        self.refs.add(candidate)
            if a.get("style") and "url(" in a["style"]:
                self.refs.update(_css_urls(a["style"]))
            if a.get("href") and tag in ("a", "area"):
                self.refs.add(a["href"])

        def handle_startendtag(self, tag, attrs):
            self.handle_starttag(tag, attrs)
            if tag in ("script", "style"):
                self._tag = None
                self._buf = []

        def handle_data(self, data):
            if self._tag in ("script", "style"):
                self._buf.append(data)
            elif self._in_title:
                self._buf.append(data)

        def handle_comment(self, data):
            if len(self.comments) < 200:
                self.comments.append(data)

        def handle_endtag(self, tag):
            if tag in ("script", "style") and self._tag == tag:
                self.inline.append("".join(self._buf))
                self._tag = None
                self._buf = []
            elif tag == "title" and self._in_title:
                self._in_title = False
                self.title = " ".join("".join(self._buf).split())
                self._buf = []
            elif tag == "svg" and self._svg:
                self._svg -= 1

    _SCAN_CLS = _Scan
    return _Scan


def _scan() -> object:
    """One parser instance; the class is built once."""
    return _scan_cls()()


def _css_urls(text: str) -> set[str]:
    found: set[str] = set()
    for match in re.finditer(r"url\(\s*['\"]?([^)'\"]+)['\"]?\s*\)", text, re.I):
        found.add(match.group(1).strip())
    for match in re.finditer(r"@import\s+['\"]([^'\"]+)['\"]", text, re.I):
        found.add(match.group(1).strip())
    return found


def _norm(base: str, ref: str) -> str | None:
    if not ref:
        return None
    ref = ref.strip()
    if ref.startswith(("data:", "javascript:", "mailto:", "tel:", "#", "about:")):
        return None
    try:
        absolute = urllib.parse.urljoin(base, ref)
    except Exception:
        return None
    parsed = urllib.parse.urlsplit(absolute)
    if parsed.scheme not in ("http", "https"):
        return None
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/",
                                    parsed.query, ""))


def _ext(url: str) -> str:
    path = urllib.parse.urlsplit(url).path.lower()
    return os.path.splitext(path)[1]


def _ver(patterns: tuple[str, ...], *sources: str) -> str | None:
    for pattern in patterns:
        for source in sources:
            if not source:
                continue
            match = re.search(pattern, source, re.I)
            if match:
                if not match.groups():
                    return "detected"
                return match.group(1).strip(".").strip() or "detected"
    return None


def _asset_version(token: str, *sources: str) -> str | None:
    """Pull a version out of the asset URL that carries this library's name.

    Filenames (`jquery-3.7.1.min.js`) and query strings (`bootstrap.css?v=5.3.2`)
    both land here, so a CDN that hides the version in the query still reports.
    """
    needle = token.lower()
    for source in sources:
        if not source:
            continue
        for chunk in re.split(r"[\s\"'<>()]+", source):
            if needle not in chunk.lower():
                continue
            match = re.search(r"(\d+(?:\.\d+){1,3})", chunk)
            if match:
                return match.group(1).rstrip(".")
    return None



def detect_tech(page: Fetched, scan: _Scan, tls: dict[str, str] | None) -> list[tuple[str, str]]:
    """Every version the target exposes, read from headers, markup and asset names."""
    rows: list[tuple[str, str]] = []
    h = page.headers
    html = page.text
    assets = " ".join(scan.scripts + scan.links)
    blob = " ".join((html, assets, " ".join(c for _, c in scan.metas), " ".join(scan.inline)))
    cookie_blob = h.get("set-cookie", "")

    def add(category: str, name: str, version: str | None) -> None:
        if version:
            rows.append((category, f"{name} {version}".strip() if version != "detected" else name))

    # server / edge -------------------------------------------------------
    server = h.get("server", "")
    for name, pattern in (
        ("nginx", r"nginx/([\d.]+)"), ("openresty", r"openresty/([\d.]+)"),
        ("Apache", r"apache/([\d.]+)"), ("LiteSpeed", r"litespeed"),
        ("Microsoft-IIS", r"microsoft-iis/([\d.]+)"), ("Caddy", r"caddy"),
        ("gunicorn", r"gunicorn/([\d.]+)"), ("Werkzeug", r"werkzeug/([\d.]+)"),
        ("Kestrel", r"kestrel"), ("Jetty", r"jetty\(([\d.]+)"),
    ):
        add("server", name, _ver((pattern,), server))
    if "cloudflare" in server or "cf-ray" in h:
        add("edge", "Cloudflare", "detected")
    if "x-vercel-id" in h:
        add("edge", "Vercel", "detected")
    if "x-nf-request-id" in h:
        add("edge", "Netlify", "detected")
    if "x-fastly-request-id" in h or "x-served-by" in h:
        add("edge", "Fastly", "detected")
    if "x-amz-cf-id" in h or "cloudfront" in h.get("via", "").lower():
        add("edge", "CloudFront", "detected")
    if "akamai" in h.get("server", "").lower() or "x-akamai" in " ".join(h):
        add("edge", "Akamai", "detected")
    if "x-github-request-id" in h:
        add("edge", "GitHub edge", "detected")

    # runtime -------------------------------------------------------------
    add("runtime", "PHP", _ver((r"php/([\d.]+)",), h.get("x-powered-by", ""), server))
    add("runtime", "ASP.NET", _ver((r"([\d.]+)",), h.get("x-aspnet-version", "")))
    add("runtime", "ASP.NET MVC", _ver((r"([\d.]+)",), h.get("x-aspnetmvc-version", "")))
    add("runtime", "Express", _ver((r"express",), h.get("x-powered-by", "")))
    add("runtime", "Node.js", _ver((r"node(?:\.js)?/?([\d.]+)?",), h.get("x-powered-by", "")))
    add("runtime", "Java", _ver((r"servlet/([\d.]+)", r"jsp/([\d.]+)"), server, cookie_blob))
    if "jsessionid" in cookie_blob.lower():
        add("runtime", "Java (JSESSIONID)", "detected")
    if "phpsessid" in cookie_blob.lower():
        add("runtime", "PHP (PHPSESSID)", "detected")
    if "asp.net_sessionid" in cookie_blob.lower():
        add("runtime", "ASP.NET session", "detected")

    # cms / platform ------------------------------------------------------
    gen = scan.generator
    if re.search(r"wordpress", gen + html, re.I):
        add("cms", "WordPress",
            _ver((r"wordpress\s*([\d.]+)", r"wp-includes/.*?\?ver=([\d.]+)",
                  r"wp-emoji-release\.min\.js\?ver=([\d.]+)"), gen, html, assets))
    if re.search(r"drupal", gen + html, re.I):
        add("cms", "Drupal", _ver((r"drupal\s*([\d.]+)", r"Drupal\.settings"), gen, html))
    if re.search(r"joomla", gen + html, re.I):
        add("cms", "Joomla", _ver((r"joomla!?\s*([\d.]+)",), gen, html))
    if "cdn.shopify.com" in html or "shopify" in cookie_blob.lower():
        add("cms", "Shopify", _ver((r"shopify[^\d]{0,8}([\d.]+)",), html))
    if "static.wixstatic.com" in html:
        add("cms", "Wix", "detected")
    if "squarespace" in html.lower():
        add("cms", "Squarespace", "detected")
    if "ghost" in gen.lower():
        add("cms", "Ghost", _ver((r"ghost\s*([\d.]+)",), gen))
    if "magento" in html.lower():
        add("cms", "Magento", _ver((r"magento[^\d]{0,8}([\d.]+)",), html))
    if "wp-content" in html:
        add("cms", "WordPress theme assets", "detected")

    # js / css libraries --------------------------------------------------
    # filename or ?v= — whichever the CDN left readable
    LIBS = (
        ("jQuery", ("jquery",)),
        ("Bootstrap", ("bootstrap.min", "bootstrap.css", "bootstrap.js", "bootstrap@")),
        ("React", ("react-dom", "react@", "react.min", "react.production")),
        ("Vue", ("vue@", "vue.min", "vue.global", "vue.js")),
        ("Angular", ("angular@", "angular.min", "angular.js")),
        ("Next.js", ("/_next/", "next@")),
        ("Nuxt", ("/_nuxt/", "nuxt@")),
        ("Svelte", ("svelte@", "svelte.js")),
        ("Tailwind", ("tailwind",)),
        ("GSAP", ("gsap",)),
        ("Swiper", ("swiper",)),
        ("Lodash", ("lodash",)),
        ("Moment", ("moment.min", "moment.js", "moment@")),
        ("Day.js", ("dayjs",)),
        ("Alpine", ("alpinejs", "alpine@")),
        ("htmx", ("htmx",)),
        ("Three.js", ("three.min", "three.module", "three@")),
        ("D3", ("d3.min", "d3@", "d3.v")),
        ("Chart.js", ("chart.min", "chart.js", "chart@")),
        ("Popper", ("popper",)),
        ("Font Awesome", ("font-awesome", "fontawesome")),
        ("Bootstrap Icons", ("bootstrap-icons",)),
        ("Google Fonts", ("fonts.googleapis.com", "fonts.gstatic.com")),
        ("Sentry", ("sentry",)),
    )
    lowered = blob.lower()
    for label, tokens in LIBS:
        version = None
        for token in tokens:
            version = _asset_version(token, assets, html)
            if version:
                break
        if not version and any(token in lowered for token in tokens):
            version = "detected"
        add("js", label, version)

    # markers that only exist in the rendered DOM --------------------------
    if "__NEXT_DATA__" in html:
        add("js", "Next.js (SSR payload)", "detected")
    if "__NUXT__" in html:
        add("js", "Nuxt (SSR payload)", "detected")
    if "data-reactroot" in html or ('id="root"' in html and "react" in lowered):
        add("js", "React (hydrated DOM)", "detected")
    if "data-v-" in html:
        add("js", "Vue (scoped styles)", "detected")
    if "svelte-" in html:
        add("js", "Svelte (compiled)", "detected")

    # analytics / payment / CDN tags --------------------------------------
    for pattern, label, category in (
        (r"gtag/js\?id=(G-[A-Z0-9]{4,})", "GA4", "analytics"),
        (r"UA-(\d{4,}-\d+)", "Universal Analytics", "analytics"),
        (r"gtm\.js\?id=(GTM-[A-Z0-9]{4,})", "Tag Manager", "analytics"),
        (r"connect\.facebook\.net/[^\"'\s>]*?id=(\d{6,})", "Meta Pixel", "analytics"),
        (r"clarity\.ms/tag/([a-z0-9]{6,})", "Microsoft Clarity", "analytics"),
        (r"static\.hotjar\.com/c/hotjar-(\d+)", "Hotjar", "analytics"),
        (r"analytics\.tiktok\.com", "TikTok Pixel", "analytics"),
        (r"snap\.licdn\.com", "LinkedIn Insight", "analytics"),
        (r"static\.ads-twitter\.com", "X Pixel", "analytics"),
        (r"cdn\.segment\.com", "Segment", "analytics"),
        (r"js\.stripe\.com", "Stripe.js", "payment"),
        (r"checkout\.razorpay\.com", "Razorpay", "payment"),
        (r"js\.paypal\.com", "PayPal SDK", "payment"),
        (r"cdn\.jsdelivr\.net", "jsDelivr", "cdn"),
        (r"unpkg\.com", "unpkg", "cdn"),
        (r"cdnjs\.cloudflare\.com", "cdnjs", "cdn"),
    ):
        match = re.search(pattern, html + " " + assets, re.I)
        if match:
            ident = match.group(1) if match.groups() else ""
            rows.append((category, f"{label} {ident}".strip()))


    # transport -----------------------------------------------------------
    if server and not any(r[0] == "server" for r in rows):
        rows.append(("server", server[:70]))
    powered = h.get("x-powered-by", "")
    if powered and not any(powered.split("/")[0].lower() in r[1].lower() for r in rows):
        rows.append(("runtime", powered[:70]))
    if tls:
        rows.append(("tls", f"{tls['version']} · {tls['cipher']}"))
        rows.append(("cert", f"{tls['issuer']} · expires {tls['expires']}"))
    rows.append(("http", page.http_version))
    if h.get("alt-svc"):
        rows.append(("http", "Alt-Svc " + h["alt-svc"][:60]))
    if h.get("content-type"):
        rows.append(("type", h["content-type"].split(";")[0]))
    if h.get("strict-transport-security"):
        rows.append(("security", "HSTS " + h["strict-transport-security"][:40]))
    if h.get("content-security-policy"):
        rows.append(("security", "CSP present"))
    if h.get("x-frame-options"):
        rows.append(("security", "X-Frame-Options " + h["x-frame-options"]))
    cookies: list[str] = []
    for line in cookie_blob.splitlines():
        if "=" not in line:
            continue
        name = line.split("=", 1)[0].strip()
        if name and name.lower() not in ("expires", "path", "domain", "secure",
                                         "httponly", "samesite", "max-age"):
            cookies.append(name)
    if cookies:
        rows.append(("cookies", ", ".join(dict.fromkeys(cookies))[:70]))
    return rows


def _report(page: Fetched, scan: _Scan, tls: dict[str, str] | None, redirects: int) -> str:
    rows = detect_tech(page, scan, tls)
    label_w = max([len(r[0]) for r in rows] + [6])
    lines = [
        f"  {style('target', PURPLE)}  {page.url}",
        f"  {style('status', PURPLE)}  {page.status} {page.reason}  ·  {page.http_version}"
        f"  ·  {page.elapsed * 1000:.0f} ms  ·  {human(page.size)}"
        + (f"  ·  {redirects} redirect(s)" if redirects else ""),
    ]
    if scan.title:
        lines.append(f"  {style('title', PURPLE)}   {scan.title[:90]}")
    if page.encoding:
        lines.append(f"  {style('charset', PURPLE)} {page.encoding}")
    for key, value in rows:
        lines.append(f"  {style(key.ljust(label_w), PURPLE)}  {value}")
    if page.notes:
        lines.append(f"  {style('fallbacks', PURPLE)}  {', '.join(page.notes)}")
    lines.append(f"  {style('refs', PURPLE)}    {len(scan.refs)} · "
                 f"{len(scan.scripts)} script · {len(scan.links)} link · {scan.forms} form")
    return "\n".join(lines)


_WIN_RESERVED = {"con", "prn", "aux", "nul",
                 *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}


def _safe_seg(segment: str) -> str:
    """One path segment that survives Win32 and POSIX alike."""
    segment = re.sub(r"[<>:\"|?*\x00-\x1f\\]", "_", segment)
    segment = segment.strip(" .")
    if not segment:
        return "_"
    if segment.split(".")[0].lower() in _WIN_RESERVED:
        segment = "_" + segment
    return segment


def _save_path(root: str, host: str, url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    rel = "/".join(s for s in parts.path.split("/") if s not in ("", ".", ".."))
    if not rel or parts.path.endswith("/"):
        rel = (rel + "/index.html") if rel else "index.html"
    if parts.query:
        digest = hashlib.sha1(parts.query.encode()).hexdigest()[:8]
        stem, dot, ext = rel.rpartition(".")
        rel = f"{stem}_{digest}.{ext}" if dot else f"{rel}_{digest}"
    segments = [_safe_seg(s) for s in rel.split("/")]
    host_dir = _safe_seg(host or "host")
    path = os.path.join(root, host_dir, *segments)
    # Win32 MAX_PATH: squeeze the basename once the absolute path gets long
    if len(path) > 240:
        base = segments[-1]
        stem, dot, ext = base.rpartition(".")
        tag = hashlib.sha1(path.encode()).hexdigest()[:12]
        base = f"{stem[:40]}_{tag}.{ext}" if dot else f"{base[:40]}_{tag}"
        path = os.path.join(root, host_dir, *segments[:-1], base)
    return path


def _dedupe_path(path: str, url: str) -> str:
    stem, dot, ext = path.rpartition(".")
    tag = hashlib.sha1(url.encode()).hexdigest()[:8]
    return f"{stem}_{tag}.{ext}" if dot else f"{path}_{tag}"


def _seed_urls(origin: str, timeout: float, insecure: bool,
               extra: dict[str, str], cap: int) -> list[str]:
    """robots.txt + sitemap discovery, so a mirror finds pages no nav links to."""
    found: list[str] = []
    maps: list[str] = []

    robots = None
    try:
        robots = fetch(origin + "/robots.txt", timeout=timeout, insecure=insecure, extra=extra)
    except Exception:
        robots = None
    if robots and robots.ok:
        for line in robots.text.splitlines():
            lowered = line.lower()
            if lowered.startswith("sitemap:"):
                maps.append(line.split(":", 1)[1].strip())
            elif lowered.startswith("disallow:") or lowered.startswith("allow:"):
                value = line.split(":", 1)[1].strip()
                if value and value != "/" and "*" not in value and not value.startswith("?"):
                    found.append(origin + value)

    maps.extend([origin + "/sitemap.xml", origin + "/sitemap_index.xml"])
    for map_url in dict.fromkeys(maps):
        if len(found) >= cap:
            break
        try:
            page = fetch(map_url, timeout=timeout, insecure=insecure, extra=extra)
        except Exception:
            continue
        if not page.ok:
            continue
        for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", page.text, re.I):
            found.append(loc.strip())
            if len(found) >= cap:
                break
    return found


def _crawl(start: Fetched, scan: _Scan, out_dir: str, *, depth: int, limit: int,
           workers: int, delay: float, any_origin: bool, timeout: float,
           insecure: bool, extra: dict[str, str]) -> list[tuple[str, int, str, int]]:
    """Mirror pages and assets under out_dir. Returns (url, status, path, bytes)."""
    import concurrent.futures
    import threading
    import urllib.request
    split = urllib.parse.urlsplit(start.url)
    host = split.netloc
    origin = f"{split.scheme}://{host}"
    seen: set[str] = set()
    taken: set[str] = set()
    guard = threading.Lock()
    results: list[tuple[str, int, str, int]] = []

    def write(url: str, page: Fetched) -> str:
        path = _save_path(out_dir, host, url)
        with guard:
            while path in taken:
                path = _dedupe_path(path, url)
            taken.add(path)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(page.body)
        return path

    root_path = write(start.url, start)
    seen.add(start.url)
    results.append((start.url, start.status, root_path, start.size))

    queue: list[str] = []
    seeds = list(scan.refs)
    for block in scan.inline:
        seeds.extend(_css_urls(block))
    seeds.extend(_seed_urls(origin, timeout, insecure, extra, max(limit, 50)))
    for ref in seeds:
        absolute = _norm(start.url, ref)
        if absolute:
            queue.append(absolute)

    pages_left = max(0, depth)
    assets: list[str] = []

    def harvest(base: str, page: Fetched) -> list[str]:
        """Refs out of a fetched HTML page or stylesheet."""
        if "css" in page.headers.get("content-type", ""):
            return [u for u in (_norm(base, r) for r in _css_urls(page.text)) if u]
        sub = _scan()
        try:
            sub.feed(page.text)
        except Exception:
            pass
        out = []
        for ref in list(sub.refs) + list(sub.scripts) + list(sub.links):
            absolute = _norm(base, ref)
            if absolute:
                out.append(absolute)
        for block in sub.inline:
            for url in (_norm(base, r) for r in _css_urls(block)):
                if url:
                    out.append(url)
        return out

    while queue:
        url = queue.pop(0)
        if url in seen:
            continue
        if not any_origin and urllib.parse.urlsplit(url).netloc != host:
            continue
        if len(seen) >= limit:
            break
        ext = _ext(url)
        is_page = ext in PAGE_EXT
        if is_page and pages_left <= 0:
            assets.append(url)
            continue
        if not is_page and ext not in ASSET_EXT:
            continue
        try:
            page = fetch(url, timeout=timeout, insecure=insecure, extra=extra)
        except Exception:
            continue
        seen.add(url)
        results.append((url, page.status, write(url, page), page.size))
        if is_page:
            pages_left -= 1
        for absolute in harvest(url, page):
            if absolute not in seen:
                queue.append(absolute)
        if delay:
            time.sleep(delay)

    def grab(url: str):
        try:
            page = fetch(url, timeout=timeout, insecure=insecure, extra=extra)
            path = write(url, page)
            extra_refs = harvest(url, page) if "css" in page.headers.get("content-type", "") else []
            return (url, page.status, path, page.size, extra_refs)
        except Exception as exc:
            return (url, 0, f"failed: {exc}", 0, [])

    depth_round = assets[: max(0, limit - len(seen))]
    round_no = 0
    while depth_round and round_no < 3:
        round_no += 1
        again: list[str] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            for url, status, path, size, refs in pool.map(grab, depth_round):
                results.append((url, status, path, size))
                seen.add(url)
                for ref in refs:
                    if ref not in seen and len(seen) + len(again) < limit \
                            and (any_origin or urllib.parse.urlsplit(ref).netloc == host):
                        again.append(ref)
        depth_round = again
    return results



@register("scrape", "website",
          "full source + the target's tech versions",
          "szn scrape <url> [--tech] [-o file] [--crawl dir] [--depth N] [--max N]")
def cmd_scrape(argv):
    import csv
    import urllib.request
    p = _parser("scrape",
                "Pull a site's full source, fingerprint the versions it runs, mirror every asset.")
    p.add_argument("url")
    p.add_argument("--tech", action="store_true", help="version report only, no source")
    p.add_argument("-o", "--out", help="write the full source to this file")
    p.add_argument("--crawl", metavar="DIR", help="mirror pages and assets under DIR")
    p.add_argument("--depth", type=int, default=1, help="extra pages to follow (default 1)")
    p.add_argument("--max", type=int, default=300, help="max files to write (default 300)")
    p.add_argument("--workers", type=int, default=8, help="parallel asset fetches")
    p.add_argument("--delay", type=float, default=0.0, help="seconds between page fetches")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--any-origin", action="store_true", help="follow third-party hosts")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification")
    p.add_argument("--ua", type=int, default=0, help=f"user-agent index 0..{len(UA_POOL) - 1}")
    p.add_argument("-H", "--header", action="append", default=[], metavar="K: V")
    a = p.parse_args(argv)

    extra: dict[str, str] = {}
    for raw in a.header:
        key, _, value = raw.partition(":")
        if key.strip():
            extra[key.strip()] = value.strip()

    try:
        page = fetch(a.url, timeout=a.timeout, ua_index=a.ua, insecure=a.insecure, extra=extra)
    except Exception as exc:
        log("err", f"fetch failed: {exc}")
        return 1

    scan = _scan()
    try:
        scan.feed(page.text)
    except Exception as exc:
        log("warn", f"markup parse stopped early: {exc}")

    parts = urllib.parse.urlsplit(page.url)
    tls = tls_info(parts.hostname, parts.port or 443) if parts.scheme == "https" else None
    redirects = sum(1 for n in page.notes if n == "redirect")

    if not page.ok:
        log("warn", f"server returned {page.status} {page.reason} — body may be an error page")

    print(_report(page, scan, tls, redirects))

    if a.crawl:
        os.makedirs(a.crawl, exist_ok=True)
        print()
        print(f"  {style('crawl', PURPLE)}   {os.path.abspath(a.crawl)}")
        entries = _crawl(page, scan, a.crawl, depth=a.depth, limit=a.max,
                         workers=a.workers, delay=a.delay, any_origin=a.any_origin,
                         timeout=a.timeout, insecure=a.insecure, extra=extra)
        manifest = os.path.join(a.crawl, "manifest.tsv")
        with open(manifest, "w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh, delimiter="\t")
            writer.writerow(["status", "bytes", "sha256", "url", "path"])
            for url, status, path, size in entries:
                digest = ""
                if status and os.path.isfile(path):
                    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]
                writer.writerow([status, size, digest, url, path])
                print(f"  {status:>3}  {human(size):>9}  {url[:88]}")
        print()
        print(f"  {style('files', PURPLE)}   {len(entries)} written  ·  manifest.tsv")

    if not a.tech:
        print()
        print(f"  {style('source', PURPLE)}  {human(page.size)} of {page.url}")
        print("  " + style("─" * 70, GREY))
        if a.out:
            with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(page.text)
            print(f"  {style('saved', PURPLE)}   {os.path.abspath(a.out)}")
        else:
            print(page.text)
    return 0


# ---------------------------------------------------------------- console ----

class Console:
    """Owns the Windows console: VT, title, QuickEdit lock, raw key polling."""

    def __init__(self) -> None:
        self.win = os.name == "nt"
        self.h_out = None
        self.h_in = None
        self.out_mode = None
        self.in_mode = None
        self.term_state = None
        self.locked = False

    # -- lifecycle ---------------------------------------------------------
    def open(self, selectable: bool = False) -> None:
        if self.win:
            self._open_win(selectable)
        else:
            self._open_posix()

    def _open_win(self, selectable: bool) -> None:
        try:
            k32 = ctypes.windll.kernel32
            self.h_out = k32.GetStdHandle(-11)
            self.h_in = k32.GetStdHandle(-10)
            mode = ctypes.c_uint32()
            if k32.GetConsoleMode(self.h_out, ctypes.byref(mode)):
                self.out_mode = mode.value
                k32.SetConsoleMode(self.h_out, mode.value | 0x0004)  # VT processing
            if k32.GetConsoleMode(self.h_in, ctypes.byref(mode)):
                self.in_mode = mode.value
                if not selectable:
                    # ENABLE_EXTENDED_FLAGS | ~ENABLE_QUICK_EDIT_MODE
                    # quick edit is the flag that lets a drag select the frame
                    k32.SetConsoleMode(self.h_in, (mode.value | 0x0080) & ~0x0040)
                    self.locked = True
            k32.SetConsoleTitleW("SZN Tools")
        except Exception:
            pass

    def set_selectable(self, state: bool) -> None:
        """Flip the QuickEdit lock while the TUI is running."""
        if not self.win or self.in_mode is None or self.h_in is None:
            return
        try:
            k32 = ctypes.windll.kernel32
            if state:
                k32.SetConsoleMode(self.h_in, self.in_mode)
                self.locked = False
            else:
                k32.SetConsoleMode(self.h_in, (self.in_mode | 0x0080) & ~0x0040)
                self.locked = True
        except Exception:
            pass

    def _open_posix(self) -> None:
        try:
            import termios
            import tty
            fd = sys.stdin.fileno()
            self.term_state = termios.tcgetattr(fd)
            tty.setcbreak(fd)
        except Exception:
            self.term_state = None

    def close(self) -> None:
        if sys.stdout.isatty():
            self.write("\033[0m\033[?25h")
        if self.win:
            try:
                k32 = ctypes.windll.kernel32
                if self.out_mode is not None and self.h_out:
                    k32.SetConsoleMode(self.h_out, self.out_mode)
                if self.in_mode is not None and self.h_in:
                    k32.SetConsoleMode(self.h_in, self.in_mode)
            except Exception:
                pass
        elif self.term_state is not None:
            try:
                import termios
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, self.term_state)
            except Exception:
                pass

    # -- io ----------------------------------------------------------------
    @staticmethod
    def write(s: str) -> None:
        try:
            sys.stdout.write(s)
            sys.stdout.flush()
        except Exception:
            pass

    def size(self) -> tuple[int, int]:
        try:
            cols, lines = _term_size()
            return max(40, cols), max(12, lines)
        except Exception:
            return 100, 30

    # -- input -------------------------------------------------------------
    def poll(self) -> tuple[str, str] | None:
        return self._poll_win() if self.win else self._poll_posix()

    def _poll_win(self):
        import msvcrt
        if not msvcrt.kbhit():
            return None
        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            code = msvcrt.getwch()
            return ("key", {"H": "up", "P": "down", "K": "left", "M": "right",
                            "I": "pgup", "Q": "pgdn", "G": "home", "O": "end"}.get(code, "none"))
        if ch == "\r":
            return ("key", "enter")
        if ch == "\x1b":
            return ("key", "esc")
        if ch in ("\x08", "\x7f"):
            return ("key", "backspace")
        if ch == "\x03":
            return ("key", "quit")
        if ch == "\t":
            return ("key", "tab")
        return ("char", ch)

    def _poll_posix(self):
        import select
        try:
            ready, _, _ = select.select([sys.stdin], [], [], 0)
        except Exception:
            return None
        if not ready:
            return None
        data = os.read(sys.stdin.fileno(), 1)
        if not data:
            return ("key", "quit")
        if data == b"\x1b":
            seq = b""
            while True:
                more, _, _ = select.select([sys.stdin], [], [], 0.01)
                if not more:
                    break
                seq += os.read(sys.stdin.fileno(), 1)
                if len(seq) >= 2:
                    break
            return ("key", {b"[A": "up", b"[B": "down", b"[C": "right", b"[D": "left"}.get(seq, "esc"))
        ch = data.decode("utf-8", "replace")
        if ch == "\r":
            return ("key", "enter")
        if ch in ("\x7f", "\x08"):
            return ("key", "backspace")
        if ch == "\x03":
            return ("key", "quit")
        return ("char", ch)


# ---------------------------------------------------------------- tui --------

def center(s: str, cols: int) -> str:
    """Push one line onto the terminal's horizontal axis."""
    w = width(s)
    if w >= cols:
        return truncate_ansi(s, max(1, cols - 1))
    return " " * ((cols - w) // 2) + s


def center_block(lines: list[str], cols: int, inner: bool = False) -> list[str]:
    """Centre a group of lines as one block so columns stay aligned."""
    bw = max((width(l) for l in lines), default=0)
    pad = max(0, (cols - bw) // 2)
    out: list[str] = []
    for line in lines:
        left = (bw - width(line)) // 2 if inner else 0
        out.append(" " * (pad + left) + line)
    return out


def _name_w() -> int:
    names = [t.name for t in TOOLS.values() if t.name not in HIDDEN_IN_TUI]
    return max((len(n) for n in names), default=8)


class TUI:
    TAB_GAP = 5

    def __init__(self, console: Console, status: str = "") -> None:
        ensure_modules()
        self.c = console
        self.phase = 0.0
        self.tab_i = 0
        self.sel = 0
        self.offset = 0
        self.mode = "boot"
        self.boot_t = 0.0
        self.filter = ""
        self.filtering = False
        self.status = status
        self.buffer = ""
        self.tool: str | None = None
        self.result: list[str] = []
        self.scroll = 0
        self.code = 0
        self.blink = 0
        self.first = True
        self.form: list[Param] = []
        self.all_form: list[Param] = []
        self.form_i = 0
        self.form_vals: dict[str, object] = {}
        self.form_note = ""
        self.last_argv: list[str] = []
        self.update_line = ""
        import threading
        threading.Thread(target=self._probe_update, daemon=True).start()

    def _probe_update(self) -> None:
        try:
            self.update_line = probe_update()
        except Exception:
            self.update_line = ""

    # -- rendering ---------------------------------------------------------
    def render_frame(self) -> list[str]:
        cols, rows = self.c.size()
        hint = self._hint_lines(cols)
        avail = max(3, rows - 2 - len(hint))

        if self.mode == "boot":
            content = self._boot_lines(cols)
        elif self.mode == "menu":
            content = self._menu_lines(cols)
        elif self.mode == "form":
            content = self._form_lines(cols)
        elif self.mode == "input":
            content = self._input_lines(cols)
        else:
            content = self._result_lines(cols)

        content = content[:avail]
        top = max(0, (avail - len(content)) // 2)
        body = [""] * top + content
        body += [""] * max(0, avail - len(body))
        lines = body[:avail] + ["", self._footer(cols)] + hint
        return [truncate_ansi(l, max(1, cols - 1)) for l in lines][:rows]

    def draw(self) -> None:
        lines = self.render_frame()
        prefix = "\033[2J\033[H" if self.first else "\033[H"
        self.first = False
        self.c.write(prefix + "\033[?25l" + "\n".join(line + "\033[K" for line in lines) + "\033[J")

    def _masthead(self, cols: int) -> list[str]:
        _, rows = self.c.size()
        if rows >= 30 and cols >= 96:
            return center_block(banner_lines(self.phase), cols) + [""]
        return [center(wordmark_line(self.phase), cols), ""]

    # -- screens -----------------------------------------------------------
    def _boot_lines(self, cols: int) -> list[str]:
        rows = boot_rows()
        pct = min(1.0, self.boot_t / 0.95)
        shown = min(len(rows), int(self.boot_t / 0.09))

        body: list[tuple[str, bool]] = []
        for key, val in rows[:shown]:
            body.append((style(key.ljust(8), PURPLE) + "  " + val, False))
        body += [("", False)] * (len(rows) - len(body))
        body.append(("", False))

        bar_w = 30
        filled = int(bar_w * pct)
        bar = style("█" * filled, PURPLE) + style("░" * (bar_w - filled), GREY)
        if pct < 0.34:
            label = "loading config"
        elif pct < 0.67:
            label = "initializing modules"
        elif pct < 1.0:
            label = "preparing environment"
        else:
            label = "ready"
        body.append((style("[", GREY) + bar + style("]", GREY)
                     + f"  {pct * 100:3.0f}%  " + style(label, DIM, GREY), True))

        if pct >= 1.0:
            body.append(("", False))
            text = "press enter to start"
            body.append(("".join(_paint(ch, self.phase + i / len(text))
                                 for i, ch in enumerate(text))
                         + ("\033[0m" if USE_COLOR else ""), True))
            if self.update_line:
                body.append(("", False))
                body.append((style(self.update_line, DIM, CYAN), True))

        bw = max(width(t) for t, _ in body)
        pad = max(0, (cols - bw) // 2)
        out: list[str] = []
        for text, inner in body:
            left = (bw - width(text)) // 2 if inner else 0
            out.append(" " * (pad + left) + text)
        return self._masthead(cols) + out

    def _menu_lines(self, cols: int) -> list[str]:
        _, rows = self.c.size()
        out = self._masthead(cols)
        out.append(center(tagline_line(visible_count()), cols))
        out.append("")
        out.append(center(self._tab_bar(cols), cols))
        out.append("")

        if TABS[self.tab_i] == "settings":
            return out + self._settings_lines(cols, rows - 3 - len(out))

        names = self._tab_tools()
        if not names:
            out.append(center(style("no tool matches that filter", DIM, GREY), cols))
            return out

        room = max(1, rows - 3 - len(out))
        self.sel = max(0, min(self.sel, len(names) - 1))
        if self.sel < self.offset:
            self.offset = self.sel
        if self.sel >= self.offset + room:
            self.offset = self.sel - room + 1
        self.offset = max(0, min(self.offset, max(0, len(names) - room)))

        rows_out = [self._tool_row(nm, i == self.sel) for i, nm in enumerate(names)]
        out.extend(center_block(rows_out[self.offset:self.offset + room], cols))
        return out

    def _tab_bar(self, cols: int) -> str:
        labels = [GROUP_TITLE[t] for t in TABS]
        natural = max(len(l) for l in labels) + 6
        w = max(6, min(natural, (cols - 2) // len(TABS)))
        cells: list[str] = []
        for i, label in enumerate(labels):
            if i == self.tab_i:
                # the pointer sits inside the cell so the bar keeps its width
                text = (label if USE_COLOR else "▸ " + label).center(w)[:w]
                cells.append(highlight(text, pointer=False))
            else:
                cells.append(style(label.center(w)[:w], DIM, GREY))
        return "".join(cells)

    def _settings_rows(self) -> list[tuple[str, str, str]]:
        """(key, label, value) for the options pane, plus the read-only rows."""
        rows = [
            ("color", "color", "on" if SETTINGS["color"] else "off"),
            ("animation", "animation", "on" if SETTINGS["animation"] else "off"),
            ("speed", "speed", str(SETTINGS["speed"])),
            ("selectable", "selectable", "on" if SETTINGS["selectable"] else "off"),
        ]
        return rows

    def _settings_lines(self, cols: int, room: int) -> list[str]:
        rows = self._settings_rows()
        self.sel = max(0, min(self.sel, len(rows) - 1))
        label_w = max(len(l) for _, l, _ in rows)
        out: list[str] = []
        for i, (_, label, value) in enumerate(rows):
            head = f"{label:<{label_w}}   {value:<7}"
            if i == self.sel:
                out.append(highlight(head))
            else:
                out.append(style(f"{label:<{label_w}}", PURPLE) + "   "
                           + style(f"{value:<7}", DIM, GREY))
        out.append("")
        path_state = "on PATH" if _on_path() else "not on PATH"
        out.append(style("path", PURPLE) + " " * (label_w - 4 + 3)
                   + style(path_state, DIM, GREY))
        out.append(style("version", PURPLE) + " " * (label_w - 7 + 3)
                   + style(VERSION, DIM, GREY))
        if not USE_COLOR:
            # the pointer occupies the same two columns on every row
            out = ["  " + line if line else "" for line in out]
        return center_block(out, cols)

    def _tool_row(self, name: str, selected: bool) -> str:
        """Only '[+] name' carries the highlight; the description stays plain."""
        label = f"[+] {name:<{_name_w()}}"
        if selected:
            head = highlight(label)
        else:
            head = style("[+]", CYAN) + " " + style(f"{name:<{_name_w()}}", PURPLE)
        row = head + "   " + style(TOOLS[name].desc, DIM, GREY)
        return row if USE_COLOR else "  " + row

    def _page_header(self, cols: int) -> list[str]:
        name = self.tool or ""
        if self.mode == "result":
            label, colour = plain_exit(self.code)
            tail = style(label, colour)
        else:
            tail = style(TOOLS[name].desc if name in TOOLS else "", DIM, GREY)
        head = style("[+] " + name, BOLD, PURPLE) + "   " + tail
        rule = style("─" * max(10, min(cols - 4, 70)), GREY)
        return [center(head, cols), center(rule, cols)]

    def _input_lines(self, cols: int) -> list[str]:
        out = self._page_header(cols)
        out.append("")
        if self.tool in TOOLS:
            for line in wrap_ansi(style("usage   " + TOOLS[self.tool].usage, DIM, GREY),
                                  max(8, cols - 4)):
                out.append(center(line, cols))
            out.append("")
        cursor = "▌" if self.blink % 20 < 10 else " "
        prompt = style("extra args ❯", PURPLE) + " " + self.buffer + style(cursor, CYAN)
        out.append(center(prompt, cols))
        return out

    def _form_lines(self, cols: int) -> list[str]:
        """One question per line: answered ones dim, the current one live."""
        out = self._page_header(cols)
        out.append("")
        cur = self.form[self.form_i] if self.form_i < len(self.form) else None
        label_w = max((len(p.label()) for p in self.form), default=6)
        cursor = "▌" if self.blink % 20 < 10 else " "

        for i, p in enumerate(self.form):
            label = style(p.label().ljust(label_w), PURPLE if i == self.form_i else GREY)
            if i < self.form_i:
                shown = self.form_vals.get(p.word)
                shown = "" if shown in (None, False) else str(shown)
                text = label + style(" › ", GREY) + style(shown or "—", DIM, GREY)
            elif i == self.form_i:
                text = label + style(" › ", PURPLE) + style(self.buffer, BOLD) + style(cursor, CYAN)
            else:
                text = label + style(" › ", GREY) + style("", GREY)
            out.append(center(text, cols))

        if cur is not None and cur.kind == "choice" and cur.choices:
            parts = []
            for n, name in enumerate(cur.choices, 1):
                parts.append(style(f"{n} {name}", CYAN if name == cur.default else GREY))
            out.append("")
            for line in wrap_ansi("   ".join(parts), max(8, cols - 4)):
                out.append(center(line, cols))

        if cur is not None and cur.hint():
            out.append("")
            for line in wrap_ansi(style(cur.hint(), DIM, GREY), max(8, cols - 4)):
                out.append(center(line, cols))
        if self.form_note:
            out.append(center(style(self.form_note, YELLOW), cols))
        left = len(self.form) - self.form_i
        out.append("")
        out.append(center(style(f"{left} setting(s) left · tab for raw args · esc back", DIM, GREY),
                          cols))
        return out

    def _result_lines(self, cols: int) -> list[str]:
        _, rows = self.c.size()
        out = self._page_header(cols)

        # what actually ran — the exact argv, so the result is never a mystery
        ran = self.tool or ""
        if self.last_argv:
            ran += " " + " ".join(self.last_argv)
        else:
            ran += "  (no extra settings)"
        for line in wrap_ansi(style("ran  ", DIM, GREY) + style(ran, GREY), max(16, cols - 6)):
            out.append(center(line, cols))
        out.append("")

        room = max(1, rows - 5 - len(out))
        body_src = wrap_block(self.result, max(16, cols - 6))
        total = len(body_src)
        self.scroll = max(0, min(self.scroll, max(0, total - room)))
        body = [truncate_ansi(l, max(0, cols - 3))
                for l in body_src[self.scroll:self.scroll + room]]
        out.extend(center_block(body, cols))

        if self.code == 0:
            tail = f"── end of output · {total} line(s) · esc goes back ──"
        else:
            tail = f"── end of output · {total} line(s) · esc goes back and change a setting ──"
        out.append("")
        out.append(center(style(tail, DIM, GREY), cols))
        return out

    def _footer(self, cols: int) -> str:
        if self.mode == "boot":
            return ""
        narrow = cols < 72
        if self.mode == "menu":
            if self.filtering:
                hint = "type to filter    ↵ open    esc cancel"
            elif self._in_settings():
                hint = ("←→ tab   ↑↓ option   ↵ change   esc quit" if narrow else
                        "←→ / A D  tab    ↑↓ / W S  option    ↵ change    esc  quit")
            else:
                hint = ("←→ tab   ↑↓ move   ↵ open   / filter   esc quit" if narrow else
                        "←→ / A D  tab    ↑↓ / W S  tool    ↵ open    /  filter    esc  quit")
        elif self.mode == "form":
            hint = "↵  next    tab  raw args    esc  back"
        elif self.mode == "input":
            hint = "↵  run    esc  back"
        else:
            hint = "↑↓ scroll    esc back" if narrow else "↑↓ / W S  scroll    esc  back"
        line = style(hint, DIM, GREY)
        if self.filtering and self.mode == "menu":
            line = (style("/", PURPLE) + style(self.filter, BOLD) + style("▌", CYAN)
                    + "    " + style(hint, DIM, GREY))
        if self.status:
            line = line + "   " + style(self.status, DIM, CYAN)
        return center(line, cols)

    def _hint_lines(self, cols: int) -> list[str]:
        """Footer note for the highlighted row, wrapped instead of cut."""
        if self.mode == "menu" and self._in_settings():
            rows = self._settings_rows()
            key = rows[min(self.sel, len(rows) - 1)][0]
            text = style(SETTING_HELP.get(key, ""), DIM, GREY)
            return [center(l, cols) for l in wrap_ansi(text, max(8, cols - 2))]
        name = self._selected()
        if self.mode == "menu" and name and name in TOOLS:
            full = (style(TOOLS[name].desc, GREY) + style("   ", GREY)
                    + style(TOOLS[name].usage, DIM, GREY))
            return [center(l, cols) for l in wrap_ansi(full, max(8, cols - 2))]
        return []

    # -- state -------------------------------------------------------------
    def _in_settings(self) -> bool:
        return TABS[self.tab_i] == "settings"

    def _tab_tools(self) -> list[str]:
        if self._in_settings():
            return []
        q = self.filter.strip().lower()
        if q:
            return [t.name for t in TOOLS.values()
                    if t.name not in HIDDEN_IN_TUI
                    and (q in t.name.lower() or q in t.desc.lower())]
        tab = TABS[self.tab_i]
        return [t.name for t in TOOLS.values()
                if t.group == tab and t.name not in HIDDEN_IN_TUI]

    def _selected(self) -> str | None:
        names = self._tab_tools()
        if not names:
            return None
        return names[min(self.sel, len(names) - 1)]

    def _switch_tab(self, delta: int) -> None:
        self.tab_i = (self.tab_i + delta) % len(TABS)
        self.sel = 0
        self.offset = 0
        self.filter = ""
        self.filtering = False

    def _move_sel(self, delta: int) -> None:
        if self._in_settings():
            rows = self._settings_rows()
            self.sel = max(0, min(self.sel + delta, len(rows) - 1))
            return
        names = self._tab_tools()
        if not names:
            return
        self.sel = max(0, min(self.sel + delta, len(names) - 1))

    def _cycle_setting(self) -> None:
        """Enter on an option: booleans flip, enumerated values advance."""
        rows = self._settings_rows()
        if not rows:
            return
        key = rows[min(self.sel, len(rows) - 1)][0]
        if key in CYCLES:
            order = CYCLES[key]
            SETTINGS[key] = order[(order.index(SETTINGS[key]) + 1) % len(order)] \
                if SETTINGS[key] in order else order[0]
        else:
            SETTINGS[key] = not bool(SETTINGS[key])

        if key == "color":
            global USE_COLOR
            USE_COLOR = color_enabled()
        elif key == "selectable":
            self.c.set_selectable(bool(SETTINGS[key]))
        save_settings()
        self.status = "saved"

    def _open(self) -> None:
        ensure_modules()
        name = self._selected()
        if not name:
            return
        self.tool = name
        self.buffer = ""
        self.status = ""
        self.form_note = ""
        params = params_for(name) if name in TOOLS else ()
        if params:
            self.form = list(params)
            self.all_form = list(params)
            self.form_i = 0
            self.form_vals = {}
            self._fit_form()
            self.mode = "form"
        else:
            self.form = []
            self.all_form = []
            self.mode = "input"

    # -- guided settings ---------------------------------------------------
    def _commit_field(self) -> None:
        """Accept the current answer, validate it, and move to the next."""
        param = self.form[self.form_i]
        raw = self.buffer.strip()

        if raw == "":
            value = param.default
            if param.kind == "switch":
                value = bool(param.default)
        elif param.kind == "int":
            try:
                value = int(raw)
            except ValueError:
                self.form_note = f"{param.word} wants a whole number — try again"
                return
        elif param.kind == "float":
            try:
                value = float(raw)
            except ValueError:
                self.form_note = f"{param.word} wants a number — try again"
                return
        elif param.kind == "choice":
            low = raw.lower()
            names = [c.lower() for c in param.choices]
            if param.choices and low.isdigit() and 1 <= int(low) <= len(param.choices):
                value = param.choices[int(low) - 1]
            elif param.choices and low not in names:
                self.form_note = (f"{param.word} is one of: {', '.join(param.choices)}"
                                  " - type the number or the word")
                return
            else:
                value = param.choices[names.index(low)] if param.choices else low
        elif param.kind == "switch":
            low = raw.lower()
            if low in ("y", "yes", "true", "1", "on"):
                value = True
            elif low in ("n", "no", "false", "0", "off"):
                value = False
            else:
                self.form_note = "answer y or n"
                return
        else:
            value = raw

        self.form_vals[param.word] = value
        self.buffer = ""
        self.form_note = ""
        self._fit_form(param)
        if self.form_i >= len(self.form):
            self._run_form()

    def _pos(self, param: Param) -> int:
        for i, p in enumerate(self.all_form):
            if p is param:
                return i
        return len(self.all_form)

    def _fit_form(self, after: Param | None = None) -> None:
        """Rebuild the live questions from every declared one.

        A setting whose `when` says it does not apply is dropped, but the full
        list is kept, so an answer given later can bring it back.
        """
        source = self.all_form or self.form
        kept = [p for p in source if p.when is None or p.when(self.form_vals)]
        self.form = kept
        if after is None:
            self.form_i = min(self.form_i, max(0, len(kept) - 1))
            return
        mark = self._pos(after)
        self.form_i = len(kept)
        for i, p in enumerate(kept):
            if self._pos(p) > mark:
                self.form_i = i
                break

    def _form_argv(self) -> list[str]:
        """Answered settings as a command line: positionals first, then flags."""
        positionals: list[str] = []
        flags: list[str] = []
        for param in self.form:
            if param.word not in self.form_vals:
                continue
            value = self.form_vals[param.word]
            if param.kind == "switch":
                if value and param.flag:
                    flags.append(param.flag)
                continue
            if value in (None, ""):
                continue
            if param.flag:
                flags.extend([param.flag, str(value)])
            else:
                positionals.append(str(value))
        return positionals + flags

    def _run_form(self) -> None:
        self._execute(self._form_argv())

    def _run(self) -> None:
        try:
            argv = split_argv(self.buffer) if self.buffer.strip() else []
        except ValueError as exc:
            self.result = [f"could not read those args: {exc}"]
            self.code = 2
            self.mode = "result"
            self.status = ""
            return
        self._execute(argv)

    def _execute(self, argv: list[str]) -> None:
        import contextlib
        import io
        assert self.tool is not None
        self.last_argv = list(argv)
        self.status = f"running {self.tool}…"
        self.draw()
        sink = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(err):
            self.code = run_tool(self.tool, argv)
        text = sink.getvalue() + err.getvalue()
        self.result = text.splitlines() or ["(no output)"]
        self.scroll = 0
        self.mode = "result"
        self.status = ""

    # -- input -------------------------------------------------------------
    def handle(self, key: tuple[str, str]) -> bool:
        kind, val = key

        if self.mode == "boot":
            self.mode = "menu"
            return True

        if self.mode == "menu":
            if self.filtering:
                if kind == "key":
                    if val == "esc":
                        self.filtering = False
                        self.filter = ""
                        self.sel = 0
                        self.offset = 0
                    elif val == "enter":
                        self.filtering = False
                        self._open()
                    elif val == "backspace":
                        self.filter = self.filter[:-1]
                        self.sel = 0
                        self.offset = 0
                    elif val == "up":
                        self._move_sel(-1)
                    elif val == "down":
                        self._move_sel(1)
                    elif val == "left":
                        self._switch_tab(-1)
                    elif val == "right":
                        self._switch_tab(1)
                    elif val == "quit":
                        return False
                elif val.isprintable():
                    self.filter += val
                    self.sel = 0
                    self.offset = 0
                return True

            if kind == "key":
                if val == "up":
                    self._move_sel(-1)
                elif val == "down":
                    self._move_sel(1)
                elif val in ("left", "right", "tab"):
                    self._switch_tab(1 if val in ("right", "tab") else -1)
                elif val == "enter":
                    if self._in_settings():
                        self._cycle_setting()
                    else:
                        self._open()
                elif val in ("esc", "quit"):
                    return False
            else:
                c = val.lower()
                if c == "w":
                    self._move_sel(-1)
                elif c == "s":
                    self._move_sel(1)
                elif c == "a":
                    self._switch_tab(-1)
                elif c == "d":
                    self._switch_tab(1)
                elif c == "q":
                    return False
                elif c == "/" and not self._in_settings():
                    self.filtering = True
                    self.filter = ""
                    self.sel = 0
                    self.offset = 0
            return True

        if self.mode == "form":
            if kind == "key":
                if val == "enter":
                    self._commit_field()
                elif val == "tab":
                    # jump to raw args with what has been answered so far
                    self.buffer = " ".join(self._form_argv())
                    self.mode = "input"
                    self.form = []
                    self.form_note = ""
                elif val == "esc":
                    self.mode = "menu"
                    self.form = []
                    self.form_note = ""
                    self.status = ""
                elif val == "backspace":
                    self.buffer = self.buffer[:-1]
                    self.form_note = ""
                elif val == "quit":
                    return False
            elif val.isprintable():
                self.buffer += val
                self.form_note = ""
            return True

        if self.mode == "input":
            if kind == "key":
                if val == "enter":
                    self._run()
                elif val == "esc":
                    self.mode = "menu"
                    self.status = ""
                elif val == "backspace":
                    self.buffer = self.buffer[:-1]
                elif val == "quit":
                    return False
            elif val.isprintable():
                self.buffer += val
            return True

        # result
        if kind == "key":
            if val == "up":
                self.scroll -= 1
            elif val == "down":
                self.scroll += 1
            elif val == "pgup":
                self.scroll -= 10
            elif val == "pgdn":
                self.scroll += 10
            elif val in ("esc", "enter", "left"):
                self.mode = "menu"
            elif val == "quit":
                return False
        else:
            c = val.lower()
            if c == "w":
                self.scroll -= 1
            elif c == "s":
                self.scroll += 1
            elif c in ("a", "q"):
                self.mode = "menu"
        return True

    # -- loop --------------------------------------------------------------
    def _delay(self) -> float:
        base = SPEED_DELAY.get(SETTINGS.get("speed", "normal"), FRAME_DELAY)
        return base if SETTINGS.get("animation", True) else max(base, 0.08)

    def _tick(self) -> None:
        if SETTINGS.get("animation", True):
            self.phase = (self.phase + PHASE_STEP) % 1.0

    def loop(self) -> int:
        try:
            while self.mode == "boot":
                self.draw()
                key = self.c.poll()
                if key is not None:
                    kind, val = key
                    if kind == "key" and val == "quit":
                        return 0
                    if kind == "key" and val in ("enter", "esc"):
                        self.mode = "menu"
                        break
                    self.boot_t = max(self.boot_t, 1.0)  # any other key skips ahead
                    continue
                time.sleep(self._delay())
                self._tick()
                self.boot_t = min(1.35, self.boot_t + 0.045)

            self.draw()
            while True:
                key = self.c.poll()
                if key is None:
                    time.sleep(self._delay())
                    self._tick()
                    self.blink += 1
                    self.draw()
                    continue
                if not self.handle(key):
                    break
                self.draw()
        except KeyboardInterrupt:
            pass
        finally:
            self.c.write("\033[0m\033[?25h\033[2J\033[H")
        return 0


# ---------------------------------------------------------------- menu -------

def render_menu(inner: int = 66) -> str:
    ensure_modules()
    lines: list[str] = []
    for group in GROUP_ORDER:
        items = [t for t in TOOLS.values() if t.group == group and t.name not in HIDDEN_IN_TUI]
        if not items:
            continue
        if lines:
            lines.append("")
        lines.append(style(GROUP_TITLE[group], BOLD, CYAN))
        for tool in items:
            room = inner - 2 - 14
            desc = tool.desc[:room] if len(tool.desc) > room else tool.desc
            lines.append("  " + style("[+]", CYAN) + " " + style(tool.name.ljust(10), PURPLE) + " " + desc)

    lines.append("")
    lines.append(style("↑↓ / WS", PURPLE) + " navigate   " + style("↵ / D", PURPLE) + " open   "
                 + style("esc / A", PURPLE) + " quit")

    top = "╭─ " + style("SZN TOOLS", BOLD, PINK) + " " + "─" * (inner - 12) + "╮"
    bottom = "╰" + "─" * inner + "╯"
    body = ["│ " + line + " " * max(0, inner - 2 - width(line)) + " │" for line in lines]
    return "\n".join([top, *body, bottom])


# ---------------------------------------------------------------- system -----

def _broadcast_env() -> None:
    try:
        result = ctypes.c_size_t()
        ctypes.windll.user32.SendMessageTimeoutW(
            0xFFFF, 0x001A, 0, "Environment", 0x0002, 3000, ctypes.byref(result))
    except Exception:
        pass


def _on_path() -> bool:
    """Is this folder already in HKCU\\Environment\\Path?"""
    if os.name != "nt":
        return False
    try:
        import winreg
        target = os.path.normcase(os.path.normpath(os.path.dirname(os.path.abspath(__file__))))
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as key:
            try:
                current, _ = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                return False
        for entry in current.split(";"):
            entry = entry.strip().strip('"')
            if entry and os.path.normcase(os.path.normpath(entry)) == target:
                return True
    except Exception:
        return False
    return False


def ensure_on_path() -> str:
    """Register this folder on the user PATH once. Returns a notice or ''."""
    if os.name != "nt" or os.environ.get("SZN_NO_PATH"):
        return ""
    here = os.path.dirname(os.path.abspath(__file__))
    if "site-packages" in here or "dist-packages" in here:
        # installed by pip: the console script is already on PATH, and adding
        # site-packages to PATH would be noise
        return ""
    try:
        import winreg
        target = here
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as key:
            try:
                current, kind = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                current, kind = "", winreg.REG_EXPAND_SZ

        entries = [e.strip().strip('"') for e in current.split(";") if e.strip()]
        seen = {os.path.normcase(os.path.normpath(e)) for e in entries}
        if os.path.normcase(os.path.normpath(target)) in seen:
            return ""

        merged = ";".join(entries + [target])
        if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            kind = winreg.REG_EXPAND_SZ
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, "Path", 0, kind, merged)
        _broadcast_env()
        return f"added to PATH · {target}"
    except Exception:
        return ""


# ---------------------------------------------------------------- shell ------

def resolve(name: str) -> str | None:
    if name in TOOLS:
        return name
    if name in ALIASES:
        return ALIASES[name]
    stem = TOOL_MODULE.get(name)
    if stem:
        try:
            _load_module(stem)
        except Exception as exc:
            print(style(f"module {stem} failed to load: {exc}", RED), file=sys.stderr)
        if name in TOOLS:
            return name
        if name in ALIASES:
            return ALIASES[name]
    ensure_modules()
    if name in TOOLS:
        return name
    return ALIASES.get(name)


def run_tool(name: str, argv: list[str]) -> int:
    if name not in TOOLS:
        ensure_modules()
    tool = TOOLS[name]
    try:
        result = tool.fn(argv)
    except SystemExit as exc:  # argparse -h / parse error
        return int(exc.code or 0)
    except KeyboardInterrupt:
        print()
        return 130
    except FileNotFoundError as exc:
        log("err", f"nothing at {exc.filename or 'that path'} — check the name and try again")
        return 1
    except PermissionError as exc:
        log("err", f"not allowed to touch {exc.filename or 'that path'}")
        return 1
    except OSError as exc:
        log("err", f"could not use {exc.filename or 'that path'}: {exc.strerror or exc}")
        return 1
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        log("err", f"that input did not fit: {exc}")
        log("info", "nothing was changed — adjust the setting and run it again")
        return 1
    return int(result or 0)


def print_centered(text: str) -> None:
    """Centre every line on the terminal axis (used by the plain fallbacks)."""
    cols = _term_size((120, 30))[0]
    for line in text.splitlines():
        print(" " * max(0, (cols - width(line)) // 2) + line)


def usage() -> str:
    ensure_modules()
    return (
        f"{style('SZN Tools', BOLD, PINK)} {VERSION}\n\n"
        f"  tabs  {style(' · '.join(GROUP_TITLE[t] for t in TABS), PURPLE)}\n\n"
        f"  {style('szn', PURPLE)}                    animated menu\n"
        f"  {style('szn <tool> [args]', PURPLE)}      run one tool\n"
        f"  {style('szn help <tool>', PURPLE)}        usage for one tool\n"
        f"  {style('szn menu', PURPLE)}               plain tool list\n\n"
        f"  {style('←→ / A D', GREY)} tab   {style('↑↓ / W S', GREY)} select   "
        f"{style('↵', GREY)} open   {style('esc', GREY)} quit\n\n"
        f"  {style('--selectable', GREY)}  re-enable text selection\n"
        f"  {style('--no-color', GREY)}    plain output\n"
        f"  {style('--version', GREY)}     print version\n\n"
        f"tools: {', '.join(sorted(TOOLS))}"
    )


# Which module registers which tool, and which tool each alias points at. A
# direct call (`szn random`) then imports one module instead of all seven; a
# name that is missing here, or that a newer module claims, falls through to a
# full load - so a stale row costs an import and never a wrong answer.
TOOL_MODULE = {
    "apistress": "website", "auth": "website", "dirb": "website",
    "fuzz": "website", "paramfuzz": "website", "passlist": "website",
    "random": "website", "ratelimit": "website", "session": "website",
    "smuggle": "website", "sqli": "website", "ssrf": "website",
    "stress": "website", "upload": "website", "waf": "website",
    "ws": "website", "xss": "website",
    "full-scan": "scan", "fullscan": "scan", "scan": "scan",
    "c2": "pc", "dllaudit": "pc", "edr": "pc", "expval": "pc",
    "inject": "pc", "persist": "pc", "privesc": "pc", "ransim": "pc",
    "rat": "pc", "service": "pc", "tokaudit": "pc", "trojan": "pc",
    "uac": "pc",
    "cases": "misc", "env": "misc", "exec": "misc", "export": "misc",
    "labs": "misc", "modgen": "misc", "payloads": "misc", "pocs": "misc",
    "replay": "misc",
    "cmdi": "vuln", "deps": "vuln", "deser": "vuln",
    "detect2shell": "vuln", "ha3k": "vuln", "http2shell": "vuln",
    "mhddos": "vuln", "node2shell": "vuln", "patchdiff": "vuln",
    "php2shell": "vuln", "pocbuilder": "vuln", "react2shell": "vuln",
    "regress": "vuln", "reproduce": "vuln", "saddam": "vuln",
    "sandbox": "vuln", "traversal": "vuln",
    "h2continuation": "cve", "nginx2root": "cve", "rapidreset": "cve",
    "ruby2shell": "cve",
    # aliases
    "numbf": "website", "randbf": "website",
    "passbf": "website", "password-BF": "website", "pbf": "website",
}


def _load_module(stem: str) -> None:
    """Import modules/<stem>.py with szn.py aliased into sys.modules first."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    sys.modules.setdefault("szn", sys.modules[__name__])
    importlib.import_module("modules." + stem)


def load_modules() -> list[str]:
    """Import every modules/*.py so its @register call lands in TOOLS.

    szn.py runs as __main__, so it aliases itself into sys.modules as "szn"
    first — that is what lets a module do `import szn` and get this exact
    instance instead of a second copy with an empty registry.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    mods_dir = os.path.join(here, "modules")
    if not os.path.isdir(mods_dir):
        return []
    loaded: list[str] = []
    for entry in sorted(os.listdir(mods_dir)):
        if not entry.endswith(".py") or entry.startswith("_"):
            continue
        stem = entry[:-3]
        if stem == "common":
            continue
        try:
            _load_module(stem)
            loaded.append(stem)
        except Exception as exc:
            print(style(f"module {stem} failed to load: {exc}", RED), file=sys.stderr)
    return loaded


MODULES: list[str] = []


def ensure_modules() -> list[str]:
    """Load the tool modules once, the first time something needs the registry.

    `szn --version` and a bare `szn` on a non-tty never call this, so they skip
    the whole import of every module - which is most of the startup cost.
    """
    global MODULES
    if not MODULES:
        MODULES = load_modules()
    return MODULES


def main(argv: list[str] | None = None) -> int:
    global USE_COLOR
    import difflib

    if os.name == "nt":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    args = list(sys.argv[1:] if argv is None else argv)

    # Fast path. No settings, no console setup, no path check, no modules:
    # `szn --version` should not pay for a toolbench it will not use.
    if len(args) == 1 and args[0] in ("-V", "--version", "version"):
        print(f"SZN Tools {VERSION}")
        return 0

    load_settings()
    selectable = "--selectable" in args or bool(SETTINGS.get("selectable"))
    if "--selectable" in args:
        args.remove("--selectable")
    if "--no-color" in args:
        args.remove("--no-color")
        SETTINGS["color"] = False
    USE_COLOR = color_enabled()

    console = Console()
    console.open(selectable=selectable)
    try:
        notice = ensure_on_path()
        if notice:
            sys.stderr.write(f"  {style('INFO', BOLD, CYAN)}  {notice}\n")
            sys.stderr.flush()

        if not args:
            ensure_modules()
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                text = banner_block() + "\n\n" + render_menu()
                if sys.stdout.isatty():
                    print_centered(text)
                else:
                    print(text)
                return 0
            return TUI(console, status=notice).loop()

        if args[0] in ("-h", "--help") and len(args) == 1:
            ensure_modules()
            print(usage())
            return 0

        head, rest = args[0], args[1:]

        if head == "help":
            target = resolve(rest[0]) if rest else None
            if not target:
                print(usage())
                return 0
            print(f"  {style('szn ' + target, BOLD, PURPLE)}  —  {TOOLS[target].desc}")
            print(f"  {style(TOOLS[target].usage, DIM, GREY)}\n")
            return run_tool(target, ["-h"])

        target = resolve(head)
        if not target:
            close = difflib.get_close_matches(head, list(TOOLS), n=3, cutoff=0.5)
            print(style(f"unknown command: {head}", RED))
            print(style("did you mean: " + ", ".join(close), DIM, GREY) if close else usage())
            return 2

        return run_tool(target, rest)
    finally:
        console.close()


if __name__ == "__main__":
    raise SystemExit(main())

