"""MISC tab — operational development tools.

These are not random utilities: every one of them supports the testing modules
in the other three tabs. Payload and PoC stores feed the fuzzers, the request
replayer and case builder feed the regress harness, the sandbox and execution
managers keep runs contained, and the exporter turns a run into evidence.
"""

import os
import re
import sys
import time

import szn
from szn import (DIM, GREEN, GREY, PURPLE, RED, YELLOW, _parser,
                 human, log, register, style)
from modules.common import (CMDI, DIRS, PARAMS, SQLI, SSRF_TARGETS, TRAVERSAL,
                            UPLOAD_NAMES, USER_AGENTS, XSS, WINDOWS, ensure_state,
                            now_stamp, print_table, rand_token, read_json, req,
                            write_json, lines_from, read_bytes, read_text)

# Imported on the call, not at module load. Together these are ~90 ms of
# interpreter start-up - ctypes pulls _ctypes, shutil pulls bz2/lzma/zstd, and
# `platform` shells out to WMI on Windows.
csv = szn.lazy("csv")
ctypes = szn.lazy("ctypes")
hashlib = szn.lazy("hashlib")
html = szn.lazy("html")
io = szn.lazy("io")
json = szn.lazy("json")
platform = szn.lazy("platform")
shutil = szn.lazy("shutil")
subprocess = szn.lazy("subprocess")
argparse = szn.lazy("argparse")

ROOT = ensure_state()
PAYLOAD_DIR = ensure_state("payloads")
POC_DIR = ensure_state("pocs")
LAB_DIR = ensure_state("labs")
EXEC_DIR = ensure_state("exec")


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _mtime(path: str) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(path)))


def _alive(pid: int) -> bool:
    """Real liveness test: an exit-code read, not a name match in a task list."""
    if pid <= 0:
        return False
    if WINDOWS:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        handle = k32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = ctypes.c_ulong(0)
        ok = k32.GetExitCodeProcess(handle, ctypes.byref(code))
        k32.CloseHandle(handle)
        return bool(ok) and code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _kill(pid: int) -> bool:
    if not _alive(pid):
        return False
    try:
        if WINDOWS:
            code, _out = __import__("modules.common", fromlist=["run"]).run(
                ["taskkill", "/PID", str(pid), "/T", "/F"], timeout=15)
            return code == 0
        os.kill(pid, 15)
        return True
    except Exception:
        return False


# ========================================================== payloads ========

BUILTIN = {
    "sqli": SQLI,
    "xss": XSS,
    "traversal": TRAVERSAL,
    "cmdi": CMDI,
    "ssrf": SSRF_TARGETS,
    "upload": UPLOAD_NAMES,
    "dirs": DIRS,
    "params": PARAMS,
    "ua": USER_AGENTS,
}


def _payload_path(name: str) -> str:
    safe = re.sub(r"[^\w.\-]", "_", name)
    return os.path.join(PAYLOAD_DIR, safe + ".txt")


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return [line.rstrip("\r\n") for line in fh if line.strip()]
    except OSError:
        return []


@register("payloads", "misc", "manage benign test payload sets",
          "szn payloads list | seed | show <name> | add <name> -l VALUE | rm <name> | export <name> -o file")
def cmd_payloads(argv):
    p = _parser("payloads", "Named payload files under ~/.szn/payloads, seeded from the builtin sets.")
    sub = p.add_subparsers(dest="mode", required=True)
    sub.add_parser("list")
    seed = sub.add_parser("seed")
    seed.add_argument("--force", action="store_true", help="overwrite existing sets")
    show = sub.add_parser("show")
    show.add_argument("name")
    show.add_argument("-n", "--limit", type=int, default=0)
    add = sub.add_parser("add")
    add.add_argument("name")
    add.add_argument("-l", "--line", action="append", default=[])
    add.add_argument("-f", "--file")
    rm = sub.add_parser("rm")
    rm.add_argument("name")
    exp = sub.add_parser("export")
    exp.add_argument("name")
    exp.add_argument("-o", "--out", required=True)
    a = p.parse_args(argv)

    if a.mode == "list":
        rows = []
        for entry in sorted(os.listdir(PAYLOAD_DIR)):
            path = os.path.join(PAYLOAD_DIR, entry)
            if not entry.endswith(".txt") or not os.path.isfile(path):
                continue
            lines = _read_lines(path)
            rows.append((entry[:-4], str(len(lines)),
                         human(sum(len(l) + 1 for l in lines)), _mtime(path)))
        if not rows:
            print(style("  no payload sets — run: szn payloads seed", DIM, GREY))
            return 0
        print_table(rows, ("set", "lines", "size", "modified"))
        return 0

    if a.mode == "seed":
        written = 0
        for name, values in BUILTIN.items():
            path = _payload_path(name)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                for value in values:
                    fh.write(value.replace("\n", " ") + "\n")
            written += 1
        print(style(f"  seeded {written} set(s) into {PAYLOAD_DIR}", GREEN))
        print(style(f"  {len(BUILTIN)} builtin set(s) available", DIM, GREY))
        return 0

    if a.mode == "show":
        path = _payload_path(a.name)
        lines = _read_lines(path)
        if not lines:
            log("err", f"no payload set named {a.name!r}")
            return 1
        shown = lines[:a.limit] if a.limit else lines
        for i, line in enumerate(shown, 1):
            print(f"  {style(str(i).rjust(3), GREY)}  {line}")
        if a.limit and len(lines) > a.limit:
            print(style(f"  … {len(lines) - a.limit} more", DIM, GREY))
        print(style(f"  {len(lines)} value(s) in {a.name}", DIM, GREY))
        return 0

    if a.mode == "add":
        values = list(a.line)
        if a.file:
            if not os.path.isfile(a.file):
                log("err", f"no such file: {a.file}")
                return 1
            values += _read_lines(a.file)
        if not values:
            log("err", "nothing to add — pass -l VALUE or -f FILE")
            return 2
        path = _payload_path(a.name)
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            for value in values:
                fh.write(value.replace("\n", " ") + "\n")
        print(style(f"  appended {len(values)} value(s) to {path}", GREEN))
        print(style(f"  {len(_read_lines(path))} total", DIM, GREY))
        return 0

    if a.mode == "rm":
        path = _payload_path(a.name)
        if not os.path.isfile(path):
            log("err", f"no payload set named {a.name!r}")
            return 1
        os.remove(path)
        print(style(f"  removed {a.name}", YELLOW))
        return 0

    lines = _read_lines(_payload_path(a.name))
    if not lines:
        log("err", f"no payload set named {a.name!r}")
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(a.out)) or ".", exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        for line in lines:
            fh.write(line + "\n")
    print(style(f"  wrote {len(lines)} line(s) to {os.path.abspath(a.out)}", GREEN))
    return 0


# ============================================================== pocs ========

POC_INDEX = os.path.join(POC_DIR, "index.json")


def _poc_index() -> dict:
    return read_json(POC_INDEX, {})


@register("pocs", "misc", "organize vulnerability demonstrations",
          "szn pocs list | add <file> --class sqli --target URL | show <name> | run <name> | rm <name>")
def cmd_pocs(argv):
    p = _parser("pocs", "Index PoC scripts with their class, target and notes, then run them.")
    sub = p.add_subparsers(dest="mode", required=True)
    sub.add_parser("list")
    add = sub.add_parser("add")
    add.add_argument("path")
    add.add_argument("--class", dest="klass", default="custom")
    add.add_argument("--target", default="")
    add.add_argument("--note", default="")
    show = sub.add_parser("show")
    show.add_argument("name")
    run = sub.add_parser("run")
    run.add_argument("name")
    run.add_argument("args", nargs=argparse.REMAINDER)
    rm = sub.add_parser("rm")
    rm.add_argument("name")
    a = p.parse_args(argv)

    index = _poc_index()

    if a.mode == "list":
        if not index:
            print(style("  index is empty — szn pocbuilder builds one, then: szn pocs add <file>",
                        DIM, GREY))
            return 0
        rows = [(name, info.get("class", "-"), info.get("target", "-")[:34],
                 str(info.get("runs", 0)), info.get("created", "-"))
                for name, info in sorted(index.items())]
        print_table(rows, ("name", "class", "target", "runs", "created"))
        return 0

    if a.mode == "add":
        if not os.path.isfile(a.path):
            log("err", f"no such file: {a.path}")
            return 1
        name = os.path.splitext(os.path.basename(a.path))[0]
        stored = os.path.join(POC_DIR, os.path.basename(a.path))
        shutil.copyfile(a.path, stored)
        index[name] = {
            "path": stored,
            "class": a.klass,
            "target": a.target,
            "note": a.note,
            "sha256": _sha256(stored),
            "created": time.strftime("%Y-%m-%d %H:%M"),
            "runs": 0,
        }
        write_json(POC_INDEX, index)
        print(style(f"  indexed {name}", GREEN))
        print(style(f"  {stored}  {index[name]['sha256'][:16]}…", DIM, GREY))
        return 0

    if a.mode == "show":
        info = index.get(a.name)
        if not info:
            log("err", f"no PoC named {a.name!r}")
            return 1
        for key in ("path", "class", "target", "note", "sha256", "created", "runs"):
            print(f"  {style(key.ljust(8), PURPLE)} {info.get(key, '-')}")
        print()
        print(style("  ── source " + "─" * 40, GREY))
        for line in _read_lines(info["path"]):
            print("  " + line)
        return 0

    if a.mode == "run":
        info = index.get(a.name)
        if not info:
            log("err", f"no PoC named {a.name!r}")
            return 1
        if not os.path.isfile(info["path"]):
            log("err", f"indexed path is gone: {info['path']}")
            return 1
        cmd = [sys.executable, info["path"]] + [x for x in a.args if x != "--"]
        print(style("  run  " + " ".join(cmd), DIM, GREY))
        code, out = __import__("modules.common", fromlist=["run"]).run(cmd, timeout=0)
        for line in out.splitlines():
            print("  " + line)
        info["runs"] = int(info.get("runs", 0)) + 1
        index[a.name] = info
        write_json(POC_INDEX, index)
        print(style(f"  exit {code}  (run #{info['runs']})", GREEN if code == 0 else YELLOW))
        return code

    info = index.pop(a.name, None)
    if not info:
        log("err", f"no PoC named {a.name!r}")
        return 1
    write_json(POC_INDEX, index)
    print(style(f"  removed {a.name} from the index (file kept at {info.get('path')})", YELLOW))
    return 0


# ============================================================ replay ========

def _parse_raw(text: str) -> tuple[str, str, dict, bytes]:
    lines = text.replace("\r\n", "\n").split("\n")
    parts = (lines[0].split(" ") + ["", "", ""])[:3]
    method, path = parts[0] or "GET", parts[1] or "/"
    headers: dict[str, str] = {}
    i = 1
    while i < len(lines) and lines[i].strip():
        key, _, value = lines[i].partition(":")
        if key.strip():
            headers[key.strip()] = value.strip()
        i += 1
    body = "\n".join(lines[i + 1:]).strip()
    host = headers.get("Host", "")
    scheme = "https" if host.endswith(":443") else "http"
    url = path if path.startswith("http") else f"{scheme}://{host}{path}"
    for drop in ("Host", "Content-Length", "Connection"):
        headers.pop(drop, None)
    return method, url, headers, body.encode()


@register("replay", "misc", "replay HTTP requests and diff responses",
          "szn replay <request.txt> [-n 3] [--diff] [-H 'K: V'] [-o out.bin]")
def cmd_replay(argv):
    p = _parser("replay", "Replay a captured request; --diff compares the first and last shot.")
    p.add_argument("source", help="raw request file, or a URL with -u semantics")
    p.add_argument("-n", "--count", type=int, default=1)
    p.add_argument("--diff", action="store_true", help="compare body hashes across shots")
    p.add_argument("-H", "--header", action="append", default=[])
    p.add_argument("-m", "--method")
    p.add_argument("-d", "--data")
    p.add_argument("-o", "--out")
    p.add_argument("--insecure", action="store_true")
    p.add_argument("--timeout", type=float, default=15.0)
    a = p.parse_args(argv)

    if os.path.isfile(a.source):
        method, url, headers, body = _parse_raw(read_text(a.source))
    else:
        url = a.source if "://" in a.source else "https://" + a.source
        method, headers, body = "GET", {}, b""
    if a.method:
        method = a.method.upper()
    if a.data is not None:
        body = a.data.encode()
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    for raw in a.header:
        key, _, value = raw.partition(":")
        if key.strip():
            headers[key.strip()] = value.strip()

    print(style(f"  {method} {url}", PURPLE))
    print(style(f"  {len(body)} B body · {len(headers)} header(s) · {a.count} shot(s)", DIM, GREY))
    print()
    rows = []
    hashes = []
    last = None
    for i in range(1, max(1, a.count) + 1):
        r = req(url, method, body or None, headers, timeout=a.timeout, insecure=a.insecure)
        digest = hashlib.sha256(r.body).hexdigest()
        hashes.append(digest)
        last = r
        rows.append((str(i), str(r.status or "ERR"), human(r.size()),
                     f"{r.elapsed * 1000:.0f} ms", digest[:12],
                     (r.header("location") or "-")[:30]))
    print_table(rows, ("shot", "status", "size", "time", "sha256", "location"))

    if a.diff and len(hashes) > 1:
        unique = len(set(hashes))
        print()
        if unique == 1:
            print(style(f"  all {len(hashes)} responses are byte-identical", GREEN))
        else:
            print(style(f"  {unique} distinct response bodies across {len(hashes)} shots", YELLOW))
            for i, digest in enumerate(hashes, 1):
                print(f"  {style(str(i).rjust(3), GREY)}  {digest[:24]}")

    if a.out and last is not None:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)) or ".", exist_ok=True)
        with open(a.out, "wb") as fh:
            fh.write(last.body)
        print()
        print(style(f"  wrote {human(len(last.body))} to {os.path.abspath(a.out)}", GREEN))
    return 0 if last is not None and not last.error else 1


# ============================================================= cases ========

def _load_cases(path: str) -> list:
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception:
        return []
    return data if isinstance(data, list) else []


@register("cases", "misc", "build and run repeatable test-case manifests",
          "szn cases new <file> | add <file> --name N --cmd '...' [--expect-exit 0] | list <file> | run <file>")
def cmd_cases(argv):
    p = _parser("cases", "A manifest is a JSON list the regress harness can execute directly.")
    sub = p.add_subparsers(dest="mode", required=True)
    new = sub.add_parser("new")
    new.add_argument("file")
    new.add_argument("--force", action="store_true")
    add = sub.add_parser("add")
    add.add_argument("file")
    add.add_argument("--name", required=True)
    add.add_argument("--cmd", required=True, help="shell-style command string")
    add.add_argument("--expect-exit", type=int, default=0)
    add.add_argument("--expect-stdout")
    add.add_argument("--timeout", type=float, default=30.0)
    lst = sub.add_parser("list")
    lst.add_argument("file")
    run = sub.add_parser("run")
    run.add_argument("file")
    a = p.parse_args(argv)

    if a.mode == "new":
        existed = os.path.exists(a.file)
        write_json(a.file, [])
        print(style(f"  {os.path.abspath(a.file)}", GREEN)
              + (style("  (overwritten)", DIM, GREY) if existed else ""))
        if not existed:
            print(style("  add cases with: szn cases add <file> --name N --cmd 'python poc.py'", DIM, GREY))
        return 0

    if a.mode == "add":
        cases = _load_cases(a.file)
        cases.append({"name": a.name, "cmd": szn.split_argv(a.cmd),
                      "expect_exit": a.expect_exit,
                      "expect_stdout": a.expect_stdout,
                      "timeout": a.timeout})
        write_json(a.file, cases)
        print(style(f"  added {a.name}  ({len(cases)} case(s))", GREEN))
        return 0

    if a.mode == "list":
        cases = _load_cases(a.file)
        if not cases:
            print(style("  no cases in that manifest", DIM, GREY))
            return 0
        rows = [(str(i), c.get("name", "?"), " ".join(c.get("cmd", []))[:44],
                 str(c.get("expect_exit", 0)), (c.get("expect_stdout") or "-")[:20])
                for i, c in enumerate(cases, 1)]
        print_table(rows, ("#", "name", "command", "exit", "marker"))
        return 0

    if not os.path.isfile(a.file):
        log("err", f"no such manifest: {a.file}")
        return 1
    from modules.vuln import cmd_regress
    return cmd_regress([a.file])


# ============================================================== labs ========

def _lab_path(name: str) -> str:
    return os.path.join(LAB_DIR, re.sub(r"[^\w.\-]", "_", name))


@register("labs", "misc", "manage isolated lab directories",
          "szn labs new <name> [--os windows|linux] [--note TEXT] | list | path <name> | rm <name>")
def cmd_labs(argv):
    p = _parser("labs", "Per-lab scratch dir with metadata; the sandbox runner defaults into it.")
    sub = p.add_subparsers(dest="mode", required=True)
    new = sub.add_parser("new")
    new.add_argument("name")
    new.add_argument("--os", dest="target_os", choices=("windows", "linux"), default="windows")
    new.add_argument("--note", default="")
    sub.add_parser("list")
    path = sub.add_parser("path")
    path.add_argument("name")
    note = sub.add_parser("note")
    note.add_argument("name")
    note.add_argument("text")
    rm = sub.add_parser("rm")
    rm.add_argument("name")
    rm.add_argument("--force", action="store_true")
    a = p.parse_args(argv)

    if a.mode == "new":
        target = _lab_path(a.name)
        existed = os.path.isdir(target)
        os.makedirs(target, exist_ok=True)
        meta = {"name": a.name, "os": a.target_os, "note": a.note,
                "created": time.strftime("%Y-%m-%d %H:%M"), "status": "idle"}
        write_json(os.path.join(target, "lab.json"), meta)
        with open(os.path.join(target, "README.txt"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"SZN lab: {a.name}\ntarget OS: {a.target_os}\n"
                     f"created: {meta['created']}\nnote: {a.note or '-'}\n\n"
                     "Everything in this directory is disposable test material.\n"
                     "Run a PoC here with:\n"
                     f"  szn sandbox --cwd \"{target}\" -- python poc.py\n")
        print(style(f"  lab      {target}", GREEN))
        print(style(f"  target   {a.target_os}" + ("  (reused)" if existed else ""), DIM, GREY))
        return 0

    if a.mode == "list":
        rows = []
        for entry in sorted(os.listdir(LAB_DIR)):
            path = os.path.join(LAB_DIR, entry)
            if not os.path.isdir(path):
                continue
            meta = read_json(os.path.join(path, "lab.json"), {})
            size = sum(os.path.getsize(os.path.join(base, f))
                       for base, _d, files in os.walk(path) for f in files)
            rows.append((entry, meta.get("os", "-"), meta.get("status", "-"),
                         str(len(os.listdir(path))), human(size), meta.get("created", "-")))
        if not rows:
            print(style("  no labs yet — szn labs new <name>", DIM, GREY))
            return 0
        print_table(rows, ("lab", "os", "status", "entries", "size", "created"))
        return 0

    target = _lab_path(a.name)
    if not os.path.isdir(target):
        log("err", f"no lab named {a.name!r}")
        return 1

    if a.mode == "path":
        print(os.path.abspath(target))
        return 0

    if a.mode == "note":
        meta = read_json(os.path.join(target, "lab.json"), {})
        meta["note"] = a.text
        write_json(os.path.join(target, "lab.json"), meta)
        print(style(f"  note set on {a.name}", GREEN))
        return 0

    count = sum(len(files) for _b, _d, files in os.walk(target))
    shutil.rmtree(target, ignore_errors=True)
    print(style(f"  removed {a.name}  ({count} file(s))", YELLOW))
    return 0


# ============================================================ modgen ========

MODULE_TEMPLATE = '''"""{name} — {desc}

Generated by szn modgen. The decorator at the bottom is what puts the tool on
the {group} tab; nothing else registers it.
"""

import szn
from szn import (BOLD, DIM, GREEN, GREY, PURPLE, RED, YELLOW, _parser, log,
                 register, style)
from modules.common import ensure_state, print_table, rand_token


@register("{name}", "{group}", "{desc}", "szn {name} <arg>")
def cmd_{fn}(argv):
    p = _parser("{name}", "{desc}")
    p.add_argument("arg", nargs="?", default="world")
    p.add_argument("--repeat", type=int, default=1)
    a = p.parse_args(argv)

    for i in range(max(1, a.repeat)):
        print(style(f"  {{i + 1:>2}}  hello {{a.arg}}  {{rand_token(6)}}", PURPLE))
    print(style(f"  state dir {{ensure_state()}}", DIM, GREY))
    return 0
'''


@register("modgen", "misc", "generate a new Python module template",
          "szn modgen <name> [--group pc|website|vuln|misc] [--desc TEXT]")
def cmd_modgen(argv):
    p = _parser("modgen", "Write modules/<name>.py with the register wiring already in place.")
    p.add_argument("name")
    p.add_argument("--group", choices=("pc", "website", "vuln", "misc"), default="misc")
    p.add_argument("--desc", default="")
    p.add_argument("--force", action="store_true")
    a = p.parse_args(argv)

    name = re.sub(r"[^\w]", "_", a.name).lower()
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", name):
        log("err", "name must be a python identifier (letters, digits, underscore)")
        return 2
    here = os.path.dirname(os.path.abspath(szn.__file__))
    target = os.path.join(here, "modules", name + ".py")
    overwrote = os.path.exists(target)
    desc = a.desc or f"{name} test module"
    body = MODULE_TEMPLATE.format(name=name, group=a.group, desc=desc,
                                  fn=name.replace("-", "_"))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(body)
    print(style(f"  wrote {target}" + ("  (overwritten)" if overwrote else ""), GREEN))
    print(style(f"  registered as  szn {name}  on the {a.group.upper()} tab", DIM, GREY))
    print(style("  it loads on the next szn start — no other file needs editing", DIM, GREY))
    return 0


# ============================================================== exec ========

def _exec_path(name: str) -> str:
    return os.path.join(EXEC_DIR, re.sub(r"[^\w.\-]", "_", name))


def _exec_meta(name: str) -> dict:
    return read_json(os.path.join(_exec_path(name), "meta.json"), {})


@register("exec", "misc", "manage background test runs",
          "szn exec start <name> -- <command...> | list | log <name> [-n 40] | stop <name> | rm <name>")
def cmd_exec(argv):
    p = _parser("exec", "Start a run detached with its output captured, then tail or stop it.")
    sub = p.add_subparsers(dest="mode", required=True)
    start = sub.add_parser("start")
    start.add_argument("name")
    start.add_argument("--cwd")
    start.add_argument("cmd", nargs=argparse.REMAINDER)
    sub.add_parser("list")
    lg = sub.add_parser("log")
    lg.add_argument("name")
    lg.add_argument("-n", "--lines", type=int, default=0, help="0 = the whole log")
    stop = sub.add_parser("stop")
    stop.add_argument("name")
    rm = sub.add_parser("rm")
    rm.add_argument("name")
    a = p.parse_args(argv)

    if a.mode == "start":
        cmd = [x for x in a.cmd if x != "--"]
        if not cmd:
            log("err", "no command — szn exec start <name> -- <command...>")
            return 2
        base = _exec_path(a.name)
        os.makedirs(base, exist_ok=True)
        log_path = os.path.join(base, "output.log")
        fh = open(log_path, "w", encoding="utf-8", errors="replace")
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, plus breakaway so the run
        # survives a parent that lives inside a job object (a terminal that
        # kills its tree on exit). Breakaway is refused in some jobs — retry
        # without it rather than failing the start.
        base_flags = 0x00000008 | 0x00000200
        flags = (base_flags | 0x01000000) if WINDOWS else 0

        def spawn(creation: int):
            return subprocess.Popen(cmd, cwd=a.cwd or None, stdin=subprocess.DEVNULL,
                                    stdout=fh, stderr=subprocess.STDOUT,
                                    creationflags=creation, close_fds=True)

        try:
            try:
                proc = spawn(flags)
            except OSError:
                proc = spawn(base_flags if WINDOWS else 0)
        except FileNotFoundError as exc:
            fh.close()
            log("err", f"cannot start: {exc}")
            return 127
        finally:
            try:
                fh.close()
            except Exception:
                pass
        meta = {"name": a.name, "cmd": cmd, "pid": proc.pid, "cwd": a.cwd or os.getcwd(),
                "log": log_path, "started": time.strftime("%Y-%m-%d %H:%M:%S")}
        write_json(os.path.join(base, "meta.json"), meta)
        print(style(f"  started  {a.name}  pid {proc.pid}", GREEN))
        print(style(f"  log      {log_path}", DIM, GREY))
        return 0

    if a.mode == "list":
        rows = []
        for entry in sorted(os.listdir(EXEC_DIR)):
            base = os.path.join(EXEC_DIR, entry)
            if not os.path.isdir(base):
                continue
            meta = read_json(os.path.join(base, "meta.json"), {})
            pid = int(meta.get("pid") or 0)
            state = "running" if _alive(pid) else "stopped"
            size = os.path.getsize(meta["log"]) if os.path.isfile(meta.get("log", "")) else 0
            rows.append((entry, str(pid), state, human(size),
                         " ".join(meta.get("cmd", []))[:38], meta.get("started", "-")))
        if not rows:
            print(style("  no runs recorded", DIM, GREY))
            return 0
        print_table(rows, ("name", "pid", "state", "output", "command", "started"))
        return 0

    base = _exec_path(a.name)
    meta = _exec_meta(a.name)
    if not meta:
        log("err", f"no run named {a.name!r}")
        return 1

    if a.mode == "log":
        path = meta.get("log", "")
        if not os.path.isfile(path):
            log("err", "log file is gone")
            return 1
        lines = _read_lines(path)
        for line in (lines[-a.lines:] if a.lines else lines):
            print("  " + line)
        pid = int(meta.get("pid") or 0)
        print(style(f"  {len(lines)} line(s) · pid {pid} · "
                    f"{'running' if _alive(pid) else 'stopped'}", DIM, GREY))
        return 0

    if a.mode == "stop":
        pid = int(meta.get("pid") or 0)
        if not _alive(pid):
            print(style(f"  {a.name} is not running (pid {pid})", YELLOW))
            return 0
        ok = _kill(pid)
        print(style(f"  {'stopped' if ok else 'could not stop'} {a.name} (pid {pid})",
                    GREEN if ok else RED))
        return 0 if ok else 1

    shutil.rmtree(base, ignore_errors=True)
    print(style(f"  removed run record {a.name}", YELLOW))
    return 0


# ============================================================ export ========

def _rows_from(path: str) -> tuple[list[str], list[list[str]]]:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        data = json.load(open(path, encoding="utf-8"))
        if isinstance(data, list) and data and isinstance(data[0], dict):
            cols = list(data[0].keys())
            return cols, [[str(row.get(c, "")) for c in cols] for row in data]
        if isinstance(data, dict):
            cols = list(data.keys())
            return cols, [[str(data[c]) for c in cols]]
        return ["value"], [[str(x)] for x in (data if isinstance(data, list) else [data])]
    if ext in (".tsv", ".tab", ".csv"):
        delimiter = "\t" if ext != ".csv" else ","
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            rows = list(csv.reader(fh, delimiter=delimiter))
        if not rows:
            return [], []
        return rows[0], rows[1:]
    lines = _read_lines(path)
    return ["line"], [[line] for line in lines]


def _render(cols: list[str], rows: list[list[str]], fmt: str, title: str) -> str:
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(cols)
        writer.writerows(rows)
        return buf.getvalue()
    if fmt == "json":
        return json.dumps([dict(zip(cols, row)) for row in rows], indent=2) + "\n"
    if fmt == "html":
        out = [f"<!doctype html><meta charset=\"utf-8\"><title>{html.escape(title)}</title>",
               "<style>body{background:#12101a;color:#e6e1f5;font:14px ui-monospace,monospace;"
               "padding:2rem}table{border-collapse:collapse}th,td{border:1px solid #3a3355;"
               "padding:.4rem .7rem;text-align:left}th{background:#241f38;color:#c084fc}"
               "</style>", f"<h1>{html.escape(title)}</h1>", "<table>", "<tr>"]
        out += [f"<th>{html.escape(c)}</th>" for c in cols]
        out.append("</tr>")
        for row in rows:
            out.append("<tr>" + "".join(f"<td>{html.escape(v)}</td>" for v in row) + "</tr>")
        out += ["</table>"]
        return "\n".join(out) + "\n"
    widths = [len(c) for c in cols]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(value))
    def line(cells):
        return "| " + " | ".join(c.ljust(widths[i]) for i, c in enumerate(cells)) + " |"
    out = [f"# {title}", "", line(cols),
           "| " + " | ".join("-" * widths[i] for i in range(len(cols))) + " |"]
    out += [line(row) for row in rows]
    out.append("")
    out.append(f"_{len(rows)} row(s), exported by szn {szn.VERSION}_")
    return "\n".join(out) + "\n"


@register("export", "misc", "export results as evidence",
          "szn export <input.json|.tsv|.csv|.txt> [-f md|csv|html|json] [-o out] [--title T]")
def cmd_export(argv):
    p = _parser("export", "Normalise a result file and print the output's SHA-256 for the chain.")
    p.add_argument("input")
    p.add_argument("-f", "--format", choices=("md", "csv", "html", "json"), default="md")
    p.add_argument("-o", "--out")
    p.add_argument("--title")
    a = p.parse_args(argv)
    if not os.path.isfile(a.input):
        log("err", f"no such file: {a.input}")
        return 1
    try:
        cols, rows = _rows_from(a.input)
    except Exception as exc:
        log("err", f"cannot parse {a.input}: {exc}")
        return 1
    if not cols:
        log("err", "input produced no columns")
        return 1
    title = a.title or f"szn results — {os.path.basename(a.input)}"
    body = _render(cols, rows, a.format, title)
    out = a.out or f"szn-export-{now_stamp()}.{a.format}"
    os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(body)
    print(style(f"  {len(rows)} row(s) × {len(cols)} column(s) → {a.format}", PURPLE))
    print(style(f"  wrote    {os.path.abspath(out)}  ({human(len(body.encode()))})", GREEN))
    print(style(f"  sha256   {_sha256(out)}", DIM, GREY))
    return 0


# =============================================================== env ========

@register("env", "misc", "manage test dependencies and environment",
          "szn env [--check] [--json]")
def cmd_env(argv):
    p = _parser("env", "Report the runtime, state dirs, PATH wiring and egress the bench needs.")
    p.add_argument("--check", action="store_true", help="exit 1 if a critical check fails")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)

    checks: list[tuple[str, str, str]] = []
    py_ok = sys.version_info >= (3, 10)
    checks.append(("python", platform.python_version(), "ok" if py_ok else "needs 3.10+"))
    checks.append(("platform", f"{platform.system()} {platform.release()}", "ok"))
    state_ok = False
    try:
        probe = os.path.join(ROOT, ".probe-" + rand_token(4))
        with open(probe, "w") as fh:
            fh.write("x")
        os.remove(probe)
        state_ok = True
    except Exception:
        pass
    checks.append(("state", ROOT, "writable" if state_ok else "NOT writable"))

    on_path = shutil.which("szn") or ""
    checks.append(("path", on_path or "not on PATH",
                   "ok" if on_path else "run szn once without SZN_NO_PATH"))
    checks.append(("deps", "stdlib only", "no pip installs required"))
    checks.append(("modules", str(len(szn.TOOLS)) + " tools",
                   ", ".join(f"{t}:{sum(1 for x in szn.TOOLS.values() if x.group == t)}"
                             for t in szn.TOOL_TABS)))

    try:
        import socket
        socket.setdefaulttimeout(4)
        socket.gethostbyname("example.com")
        dns = "ok"
    except Exception as exc:
        dns = exc.__class__.__name__
    checks.append(("dns", dns, "ok" if dns == "ok" else "egress blocked"))

    usage_total = 0
    for sub in ("payloads", "pocs", "labs", "exec"):
        path = os.path.join(ROOT, sub)
        if os.path.isdir(path):
            usage_total += sum(os.path.getsize(os.path.join(b, f))
                               for b, _d, files in os.walk(path) for f in files)
    checks.append(("state size", human(usage_total), "ok"))

    if a.json:
        print(json.dumps([{"check": c, "value": v, "state": s} for c, v, s in checks], indent=2))
    else:
        print_table([(c, v[:52], s) for c, v, s in checks], ("check", "value", "state"))
        free = shutil.disk_usage(ROOT).free if os.path.isdir(ROOT) else 0
        print(style(f"  disk free  {human(free)}", DIM, GREY))

    if a.check:
        critical = [c for c, _v, s in checks
                    if c in ("python", "state") and not s.startswith(("ok", "writable"))]
        if critical:
            print(style(f"  {len(critical)} critical check(s) failing: {', '.join(critical)}", RED))
            return 1
        print(style("  critical checks pass", GREEN))
    return 0
