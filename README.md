# SZN Tools

Animated terminal toolbench. Core is one Python file, tools are plain modules — stdlib only, no pip, no venv, no build step.

```
  ██████ ▒███████▒ ███▄   ██    ▄▄▄█████▓ ▒█████   ▒█████   ██▓      ██████
▒██    ▒ ▒ ▒ ▒ ▄▀░ ██ ▀█  ██    ▓  ██▒ ▓▒▒██▒  ██▒▒██▒  ██▒▓██▒    ▒██    ▒
░ ▓██▄   ░ ▒ ▄▀▒░ ▓██  ▀█ ██▒   ▒ ▓██░ ▒░▒██░  ██▒▒██░  ██▒▒██░    ░ ▓██▄
  ▒   ██▒  ▄▀▒   ░▓██▒  ▐▌██▒   ░ ▓██▓ ░ ▒██   ██░▒██   ██░▒██░      ▒   ██▒
▒██████▒▒▒███████▒▒██░   ▓██░     ▒██▒ ░ ░ ████▓▒░░ ████▓▒░░██████▒▒██████▒▒
▒ ▒▓▒ ▒ ░░▒▒ ▓░▒░▒░ ▒░   ▒ ▒      ▒ ░░   ░ ▒░▒░▒░ ░ ▒░▒░▒░ ░ ▒░▓  ░▒ ▒▓▒ ▒ ░
░ ░▒  ░ ░░░▒ ▒ ░ ▒░ ░░   ░ ▒░       ░      ░ ▒ ▒░   ░ ▒ ▒░ ░ ░ ▒  ░░ ░▒  ░ ░
░  ░  ░  ░ ░ ░ ░ ░   ░   ░ ░      ░      ░ ░ ░ ▒  ░ ░ ░ ▒    ░ ░   ░  ░  ░
      ░    ░ ░             ░                 ░ ░      ░ ░      ░  ░      ░
         ░
```

## Start

```
szn
```

Two ways in, both stdlib-only:

```bat
pip install szn-tools        # from PyPI, puts szn on PATH
pip install git+https://github.com/szndxyz/szn-tools.git
pip install .                # from a clone
```

Or run it straight from the folder with nothing installed — on first run the script
writes its own folder to `HKCU\Environment\Path` and broadcasts `WM_SETTINGCHANGE`,
so a fresh shell resolves `szn` to `szn.bat` here.

```bat
python szn.py        # if the folder is not on PATH yet
```

Installed by pip, the `szn` console script is what runs; the PATH self-registration
skips itself when it is inside `site-packages` so nothing is added twice.

To cut a wheel yourself: `python -m pip wheel . --no-deps -w dist`.

## Startup

The boot screen reveals the machine's os/host/python/cpu/ram, runs a progress bar over
three init stages (`loading config` → `initializing modules` → `preparing environment`),
then holds on **press enter to start**. It does not slide into the menu on a timer —
`enter` is the trigger, `esc` or `q` exits.

## Tabs

Five tabs across the top, switched with `←→` or `A D`:

| tab | holds |
|-|-|
| `PC` | hash, strings, shred, sysinfo, ps, rat, trojan, ransim, persist, privesc, inject, dllaudit, service, tokaudit, uac, edr, c2, expval |
| `WEBSITE` | url, http, ping, ip, scrape, stress, apistress, fuzz, paramfuzz, dirb, auth, session, passlist, random, sqli, xss, ssrf, smuggle, upload, ws, waf, ratelimit, nginx2root, ruby2shell, rapidreset, h2continuation |
| `VULN` | full-scan, portscan, dns, php2shell, node2shell, react2shell, http2shell, pocbuilder, reproduce, patchdiff, deps, deser, cmdi, traversal, sandbox, regress, detect2shell, mhddos, saddam, ha3k |
| `MISC` | b64, hex, rot, passgen, uuid, token, banner, menu, payloads, pocs, replay, cases, labs, modgen, exec, export, env |
| `SETTINGS` | colour, animation, speed, selection, PATH state |

Eighty-two tools registered, eighty in the tab lists (`menu` and `banner` are callable
but hidden from the menu). Every tab's tools are laid out vertically under the bar and
scroll when the list is longer than the window; only `[+] name` takes the purple highlight —
the description beside it stays plain.

## Navigation

| key | action |
|-|-|
| `←` / `→` / `A` / `D` | previous / next tab |
| `↑` / `↓` / `W` / `S` | previous / next tool (or option in SETTINGS) |
| `↵` | open the tool, or change the highlighted setting |
| `/` | filter every tool by name or description |
| `esc` / `Q` | back (in the menu: quit) |
| `↑↓` / `W S` in a result | scroll the output |

Open a tool and it asks for its settings one at a time, in plain words, with the current
default shown — `url ›`, `requests ›`, `at once ›`. `↵` takes the answer (an empty line keeps
the default), `tab` drops you onto a raw `extra args ❯` line with what you already answered
carried over, `esc` goes back. Tools with nothing to tune open straight on the raw line.

Output lands in a scrollable pane that wraps instead of cutting, leads with the exact
command that ran, and closes with the result in words — `finished cleanly` rather than
`exit 0`.

Direct calls skip the menu entirely:

```
szn hash .\build\app.exe -a all
szn portscan 10.0.0.5 -p 1-1024
szn passgen -l 32 -n 4
szn scrape https://example.com -o page.html
```

## Scrape

`szn scrape <url>` prints the site's **full source** and a report of the versions it runs.

```
szn scrape https://example.com               # report + full source to stdout
szn scrape https://example.com -o page.html  # source to a file instead
szn scrape https://example.com --tech        # version report only
szn scrape https://example.com --crawl site  # mirror every page and asset under site/
```

| flag | default | effect |
|-|-|-|
| `-o, --out` | stdout | write the full source to this file |
| `--tech` | off | report only, skip the source dump |
| `--crawl DIR` | off | mirror pages and assets under `DIR`, plus `manifest.tsv` |
| `--depth N` | 1 | extra HTML pages to follow beyond the entry page |
| `--max N` | 300 | hard cap on files written |
| `--workers N` | 8 | parallel asset fetches |
| `--delay S` | 0 | pause between page fetches |
| `--timeout S` | 15 | per-request timeout |
| `--any-origin` | off | follow third-party hosts too |
| `--insecure` | off | skip TLS verification |
| `--ua N` | 0 | start at this user-agent index |
| `-H "K: V"` | — | extra request header, repeatable |

**Fallbacks, in the order they fire.** Wrong scheme → flip `https`↔`http` once. Cert
rejected → retry unverified and record `tls-verify-off`. `401/403/405/406/409/418/429/451/500/502/503`
→ rotate the user-agent and retry (five agents: Chrome, Safari, Firefox, Googlebot, curl).
3xx → follow up to six hops. Still nothing → hand the request to the system `curl`, which
negotiates HTTP/2 and TLS versions urllib cannot. Body decoding falls back
`gzip` → `deflate` → raw, and charset falls back header → `<meta charset>` → `utf-8` →
`cp1252` → `latin-1`. Every lever that fired is printed on the `fallbacks` line, so the
report never pretends the first attempt worked.

**What the report lists.** Server and edge (`nginx`, `Apache`, `IIS`, `LiteSpeed`,
Cloudflare, Fastly, Vercel, Netlify, Akamai, CloudFront, GitHub), runtime (`PHP`, `ASP.NET`,
`Node`, `Java`), CMS (`WordPress`, `Drupal`, `Joomla`, `Shopify`, `Magento`, `Ghost`, `Wix`,
`Squarespace`), and JS/CSS libraries read from the asset URL — filename (`jquery-3.7.1.min.js`)
or query string (`bootstrap.css?v=5.3.2`) both resolve, so a CDN that hides the version in
the query still reports it. Then analytics and payment tags with their IDs (GA4, GTM, Meta
Pixel, Clarity, Hotjar, Stripe, PayPal), TLS version + cipher, certificate issuer and expiry,
HTTP version, HSTS/CSP/X-Frame-Options, and the cookie names the site sets.

**What the mirror writes.** The entry page, every same-origin page up to `--depth`, every
referenced asset, and then every asset the fetched CSS points at (`url()`, `@import`), two
rounds deep. `robots.txt` and `sitemap.xml` are read first so pages with no inbound link
still get found. Paths are sanitised for Win32 (colons in host:port, reserved names, `MAX_PATH`),
query strings become a hash suffix, and two URLs that would collide get a hash instead of
overwriting. `manifest.tsv` records `status`, `bytes`, `sha256`, `url`, `path` per file.


## Settings

The fifth tab edits live behaviour. `↑↓` picks the row, `↵` changes it, and every change is
written to `%USERPROFILE%\.szn\settings.json` so the next launch starts the same way.

| option | values | effect |
|-|-|-|
| `color` | on / off | truecolor output; off falls back to plain text |
| `animation` | on / off | freeze the gradient phase |
| `speed` | slow / normal / fast | frame interval 100 / 50 / 20 ms |
| `selectable` | on / off | on restores QuickEdit so the frame can be copied |

`path` and `version` are read-only rows — `path` reports whether this folder is already on
`HKCU\Environment\Path`.

## Tools

Every row in the menu is prefixed `[+]`. Eighty tools, grouped by tab.

### PC — Windows endpoint

| tool | what it does |
|-|-|
| `[+] hash` | md5 / sha1 / sha256 / sha512 / blake2b, single file or recursive walk |
| `[+] strings` | printable ASCII runs, optional UTF-16LE scan, `-o` to file |
| `[+] shred` | random-block overwrite + fsync + unlink |
| `[+] sysinfo` | os, host, cpu, ram, uptime, disk |
| `[+] ps` | process list, `--grep` filter |
| `[+] rat` | remote-access behaviour: `gen` a beacon, `listen` for the call-back |
| `[+] trojan` | unicode bidi trojan-source `encode` / `scan` |
| `[+] ransim` | ransomware simulator: `encrypt` / `decrypt` a canary tree, paired key + note |
| `[+] persist` | audit startup: HKCU/HKLM Run, Startup folders, scheduled tasks, services, WMI |
| `[+] privesc` | audit local privilege-escalation surfaces — writable PATH, service DACLs, unquoted paths |
| `[+] inject` | process-injection simulator (VirtualAllocEx → WriteProcessMemory → CreateRemoteThread) |
| `[+] dllaudit` | find DLL search-path hijack exposure across running processes |
| `[+] service` | audit service permissions, weak DACLs, unquoted binary paths |
| `[+] tokaudit` | examine token privileges, groups, integrity level, elevation |
| `[+] uac` | assess User Account Control configuration |
| `[+] edr` | assess endpoint detection coverage — AV, real-time, AMSI, ETW, process |
| `[+] c2` | generate recognizable command-and-control test traffic (`listen` / `sim`) |
| `[+] expval` | validate known local weaknesses, one control check per row |

### WEBSITE — web assessment

| tool | what it does |
|-|-|
| `[+] url` | url encode / decode |
| `[+] http` | raw request, status + headers + timing, `-i` for body |
| `[+] ping` | ICMP echo via system ping |
| `[+] ip` | local interfaces, public egress |
| `[+] scrape` | full source, the target's stack versions, and a complete mirror of its pages and assets |
| `[+] stress` | controlled HTTP load test — throughput, status mix, p50/p90/p99 |
| `[+] apistress` | API capacity test with JSON bodies |
| `[+] fuzz` | discover unexpected application behaviour from a payload set |
| `[+] paramfuzz` | test request parameters with type and boundary payloads |
| `[+] dirb` | discover exposed web paths against a baseline shape |
| `[+] auth` | assess login security: default credentials, enumeration, lockout |
| `[+] session` | assess session and cookie weaknesses — flags, entropy, CSRF, headers |
| `[+] sqli` | SQL injection across error, boolean, union, stacked, time-based and keyword-split bypasses, with per-class verdicts |
| `[+] xss` | validate cross-site scripting exposure — reflection context and encoding |
| `[+] ssrf` | validate server-side request forgery exposure |
| `[+] smuggle` | test HTTP parsing inconsistencies (CL.TE / TE.CL / TE.TE) |
| `[+] upload` | test upload validation across filename × MIME combinations |
| `[+] ws` | assess WebSocket handshake and framing |
| `[+] waf` | evaluate defensive behaviour and fingerprint the WAF |
| `[+] ratelimit` | evaluate request throttling and `Retry-After` handling |
| `[+] passlist` | try a list of passwords against one login page, report the one that is accepted |
| `[+] random` | try random numbers of one length against one login page |
| `[+] nginx2root` | NGINX2Root — CVE-2026-123633 / CVE-2026-123634 unauthenticated h2 stream-teardown UAF |
| `[+] ruby2shell` | Ruby2Shell — CVE-2026-132825 one-byte heap overflow in Rails / Sinatra param parsing |
| `[+] rapidreset` | CVE-2023-44487 — h2 HEADERS + RST_STREAM reset amplification |
| `[+] h2continuation` | CVE-2023-45288 — Go `net/http` CONTINUATION flood |

### CVE probes — behaviour, not banners

The four HTTP/2 probes speak the protocol directly: they open a socket, send the client preface,
and count frames. A version string never marks a host vulnerable on its own — each tool records
the fingerprint, then runs the request sequence and reports what the server did.

| tool | sequence | the signal |
|-|-|-|
| `nginx2root` | `HEADERS`+`DATA`+`RST_STREAM` triples, then a canary request; second connection reuses a closed stream id | canary stops answering = worker died; `GOAWAY`/`ENHANCE_YOUR_CALM` = throttled at the edge |
| `ruby2shell` | multipart field names at `0x7FFF`/`0x8000`/`0xFFFE`/`0xFFFF`/`0x10000`, then a 64-deep nested param | 5xx or reset on one length, then a dead canary |
| `rapidreset` | `HEADERS` immediately followed by `RST_STREAM`, timed | reset rate the server accepts before it sends `GOAWAY` |
| `h2continuation` | `HEADERS` without `END_HEADERS`, then a CONTINUATION flood | bytes buffered before the connection is cut |

Each takes `--poc out.py` and writes a standalone replay script carrying the same sequence, and
`--yes` is accepted so old command lines keep parsing (it does nothing).

### VULN — research and load engines

| tool | what it does |
|-|-|
| `[+] full-scan` | one pass over a site — edge, bot-check bypass, ports, surface, probes, verdict |
| `[+] portscan` | threaded TCP connect scan, `-p 1-1024`, `--top`, worker/timeout knobs |
| `[+] dns` | A/AAAA forward + PTR reverse via system resolver |
| `[+] php2shell` | PHP vulnerability research: LFI, deserialization, type juggling, shell + gadget artifacts |
| `[+] node2shell` | Node.js research: prototype pollution to a sink |
| `[+] react2shell` | React Server Components research (RSC action surface) |
| `[+] http2shell` | HTTP/2 research: rapid-reset and framing behaviour |
| `[+] pocbuilder` | build a runnable vulnerability demonstration from a class + target |
| `[+] reproduce` | reproduce a recorded request against a lab target, N shots, marker check |
| `[+] patchdiff` | identify security-relevant code changes between two revisions |
| `[+] deps` | test dependency versions against advisories (local table, optional OSV) |
| `[+] deser` | assess unsafe deserialization |
| `[+] cmdi` | validate command injection exposure |
| `[+] traversal` | validate file path handling |
| `[+] sandbox` | execute a PoC in a scratch cwd; `--timeout 0` / `--mem 0` mean no cap |
| `[+] regress` | verify vulnerability fixes with a case manifest |
| `[+] detect2shell` | map a technique to the telemetry that catches it |
| `[+] mhddos` | layer-7 load engine (MHDDoS-style methods) |
| `[+] saddam` | layer-4 load engine (UDP / TCP connect) |
| `[+] ha3k` | HTTP flood with rotating identity headers |

### MISC — operational tooling

| tool | what it does |
|-|-|
| `[+] b64` | encode/decode literal, file, or stdin |
| `[+] hex` | hexdump with ASCII column, `-e` text→hex, `-d` hex→text |
| `[+] rot` | rot13 / arbitrary caesar shift |
| `[+] passgen` | secrets-based, every character class guaranteed |
| `[+] uuid` | uuid4 batch |
| `[+] token` | random hex / urlsafe tokens |
| `[+] banner` | redraw the masthead |
| `[+] menu` | the tool list |
| `[+] payloads` | manage benign test payload sets — seed, list, show, add, export, rm |
| `[+] pocs` | organize vulnerability demonstrations — add, list, run, show, rm |
| `[+] replay` | replay HTTP requests and diff responses across shots |
| `[+] cases` | build and run repeatable test-case manifests |
| `[+] labs` | manage isolated lab directories |
| `[+] modgen` | generate a new Python module template in `modules/` |
| `[+] exec` | manage background test runs — start, list, log, stop, rm |
| `[+] export` | export results as evidence - md, csv, html, json |
| `[+] env` | manage test dependencies and environment |
| `[+] update` | check GitHub for a newer build, `--install` unpacks it over this folder |

## full-scan

`szn full-scan <url>` runs six phases in one pass and prints one verdict. The only
setting you have to supply is the address; the form explains the rest in plain words,
and leaving them blank is the normal case.

| setting | plain words |
|-|-|
| site address | the full address, `https://site.com` |
| look deeper | more ports, more pages, more parameters |
| ports | which ports to try; blank uses the usual 81 |
| behind cloudflare? | the server's real IP. Only when you already know it — it skips Cloudflare entirely |
| cloudflare cookie | a `cf_clearance` cookie copied from a browser that already passed the challenge. Only when the scan keeps meeting a bot check |
| browser to look like | chrome, firefox, safari, googlebot, curl |

| phase | what it does |
|-|-|
| 1 reachability | one request, status, size, timing, which browser profile answered |
| 2 edge | resolves the name, classifies every address against Cloudflare's published ranges, names the WAF |
| 3 bot check | detects the challenge, then works a ladder until something gets through |
| 4 ports | threaded connect scan with banner reads; `--deep` widens to 1-4096 |
| 5 surface | same-origin crawl for links, forms, parameters, then probes exposed paths against a random-path baseline |
| 6 probes | headers, cookies, CORS, methods, then per-parameter xss / sqli / cmdi / traversal / redirect / ssrf |

### The bypass ladder

A managed challenge scores consistency, so each rung makes the client more like
the browser it expects. Every rung reports what it tried and what came back.

| rung | what it does | why it works |
|-|-|-|
| `--cf-clearance` + `--cf-ua` | replays a solved clearance token with the UA that solved it | the token is bound to that UA and that IP |
| cookie warm-up | fetches `/` first, keeps `__cf_bm`, then asks again | the clearance cookie is issued on the first pass |
| profile rotation | chrome → firefox → safari → googlebot → curl | UA, client hints, header order and TLS cipher order move together |
| origin discovery | sweeps `direct`, `origin`, `dev`, `staging`, `mail`, `cpanel`, … for an address outside the edge ranges | a grey-clouded record points at the real server |
| `--origin IP:port` | connects straight to an address with the real `Host` | the edge never sees the request |

Bot rerouting is checked separately: the same page is fetched with a curl-shaped
client, and if the bytes differ while the status matches, the run says so and
keeps every probe on the browser profile.

Header order is set by hand over `http.client`, because urllib normalises it.
TLS cipher order is set through `set_ciphers`, which shapes JA3 for TLS 1.2
suites; the stdlib cannot send GREASE or reorder TLS 1.3 suites, and the phase
output says so rather than pretending the handshake is byte-identical to Chrome.

The HTTP/2 probe sends Chrome's SETTINGS, a connection-level WINDOW_UPDATE, a
PRIORITY frame and an HPACK header block in browser order, then reports the
frames that come back. It does not decode response headers — that would need the
full HPACK Huffman table, and the fingerprint is built from what the client
sends.


## passlist / random

Both send real requests at the page you name. Neither guesses at the form: the page has
to hold **exactly one password field**. Zero means there is no login box there; two means
a sign-up or change-password form, and testing that tells you nothing about a login. The
tool says which case it hit and stops.

| tool | what it sends |
|-|-|
| `passlist` | each line of a list - built-in common passwords, or `--list file` |
| `random` | asks first: random digits of `--length`, or the lines of a passlist |

```
szn passlist https://site.com/login
szn passlist https://site.com/login --list rockyou.txt --count 5000 --delay 0.2
szn random   https://site.com/login --source numbers --length 6 --count 1000
szn random   https://site.com/login --source passlist --list rockyou.txt --count 5000
```

`random` opens with **values from** and two answers, `1 numbers` or `2 passlist`.
Pick `numbers` and it asks how many digits; pick `passlist` and it asks for the
wordlist instead. The setting that does not apply is not shown, so the form never
asks for a digit count when you are sending words. `--source` does the same thing
from the command line.

The request goes to the address you typed, not to wherever the form's `action` points —
the url in the command is the url that gets the POST. The username field, hidden tokens
and the method are read off that page; if the page has no user field, only the password
is sent.

A verdict is a difference from a baseline, not a guess. One deliberately wrong password
is sent first to learn what rejection looks like, then each attempt is compared against
it: status change, redirect target change, the failure word disappearing, or the page
changing shape by more than 25%. Anything 4xx/5xx is a rejection no matter what the body
says. The reason is printed next to the row, so a hit is explainable and a miss is too.

| setting | plain words |
|-|-|
| login page | the full address, `https://site.com/login` |
| values from | `numbers` for random digits, `passlist` for the lines of a list |
| user name | the account to try; leave it if the page has no user field |
| wordlist | a text file, one password per line; blank uses the built-in list |
| length | how many digits each random password has - only asked for `numbers` |
| how many | how many values to try; 0 means the whole list, or never stop |
| wait between | seconds between attempts; raise it if the site throttles |
| success text | a word that only appears once logged in, e.g. `logout` — the strongest signal there is |

Every run writes a json report: the target, the fields used, the baseline, each attempt
with status/size/redirect, and the accepted value if there is one.

## Rendering

- Everything sits on the terminal's horizontal axis: masthead, tagline, tab bar, tool rows,
  page headers, output and footer are each centred as a block, and the whole body is
  centred vertically in the space above the footer.
- The masthead is a rolling gradient: one truecolor stop per glyph, phase advancing every
  frame. Palette cycles purple `#A855F7` → cyan `#22D3EE` → pink `#F472B6` → purple. Cyan
  is the second colour because it keeps violet readable on dark terminals instead of
  letting it collapse into navy.
- The frame is drawn with `ESC[H` + line-by-line `ESC[K` + `ESC[J`, one write per frame, so
  nothing flickers and no stale characters survive a resize.
- Terminals shorter than 30 rows or narrower than 96 columns drop to a one-line gradient
  wordmark; the frame always fits exactly `rows` lines.
- Output uses one tag column — `INFO`, ` OK `, `WARN`, ` ERR` — so log lines line up.

## Console behaviour

- Window title is set to **SZN Tools** via `SetConsoleTitleW`.
- **QuickEdit is disabled** (`ENABLE_EXTENDED_FLAGS`, `~ENABLE_QUICK_EDIT_MODE`), so the
  frame cannot be drag-selected or frozen by a stray click. Both console modes are restored
  on exit, and the SETTINGS tab can flip the lock at runtime.
- `szn --selectable` starts unlocked when you actually need to copy something.
- Color turns itself off when stdout is not a terminal, when `NO_COLOR` is set, or with
  `--no-color`. Piped output carries no escape codes at all.

## No gates

Nothing in the bench asks permission. There is no confirmation prompt, no dry-run default, no
scope check, no cap that silently trims a run.

- `stress`, `apistress`, `mhddos`, `saddam`, `ha3k` fire on the first invocation. `--yes` is
  still parsed so old command lines keep working, and it does nothing.
- `shred`, `cases new`, `labs new`, `labs rm`, `modgen`, `payloads seed` write or delete on the
  first call; an existing target is overwritten and the output says so. `--force` is accepted
  and ignored.
- `ps` and `dllaudit` walk every process by default; `-n/--limit 0` is the default and means
  no cap.
- `sandbox` has no timeout and no memory cap unless you pass `--timeout` or `--mem`; `0` in
  either field means unlimited.
- `pocs run` waits for the PoC to exit, and `exec log` prints the whole log.
- `req()` reports a TLS failure instead of silently retrying unverified — pass `insecure=True`
  (or `--insecure` where a tool exposes it) when the bad cert is the point.

The only thing that stops a run is the process exiting, the OS refusing a call, or the target
answering. There is no fallback that turns a refusal into a softer action.

## Adding a tool

Two routes, same registry.

**In `szn.py`** — one function, one decorator line, the tab is the second argument:

```python
@register("reverse", "misc", "reverse a string", "szn reverse <text>")
def cmd_reverse(argv):
    p = _parser("reverse", "Reverse a string.")
    p.add_argument("text")
    print(p.parse_args(argv).text[::-1])
    return 0
```

**In a module** — `szn modgen <name>` writes `modules/<name>.py` from the template; fill in
`cmd_<name>` and it registers itself on the next start. No other file changes.

```python
import szn
from szn import _parser, log, register, style
from modules.common import ensure_state

@register("demo", "misc", "a demo tool", "szn demo <word>")
def cmd_demo(argv):
    p = _parser("demo", "Say hello.")
    p.add_argument("word")
    print(style(f"hello {p.parse_args(argv).word}", szn.PURPLE))
    print(style(f"state dir {ensure_state()}", szn.DIM, szn.GREY))
    return 0
```

The tab, filter, `help`, direct dispatch and the tool counter pick it up automatically.
`modules/common.py` holds the shared primitives every module imports — `req`, `raw_http`,
`parallel`, `print_table`, `report`, `writable_dir`, the wordlists — so a fix there lands in
all of them at once.

## Why one file plus modules

The startup layer, the renderer and the registry live in `szn.py` on purpose: one file is one
`python szn.py` away from working on any box, and nothing has to resolve a package path before
the first frame. The domain tools sit in `modules/` because eighty-two functions in one file
stop being readable. The loader inserts the script directory on `sys.path`, aliases the running
`__main__` as `szn`, then imports every `modules/*.py` except `common` — a module that throws
prints one red line and the rest still load, so a half-written module never breaks the bench.

## Layout

```
szn.py                 core: banner, renderer, registry, TUI, scrape, base tools
szn.bat                launcher (py -3, falls back to python)
VERSION                the version the boot screen compares against GitHub
pyproject.toml         packaging: console script `szn`, version read from VERSION
MANIFEST.in            what the sdist carries (modules/, VERSION, szn.bat)
modules/__init__.py    package marker
modules/common.py      shared HTTP / state / wordlist / table helpers
modules/pc.py          Windows endpoint modules
modules/website.py     web assessment modules
modules/vuln.py        research + load engines
modules/misc.py        operational tooling
modules/cve.py         HTTP/2 + app-server CVE probes
modules/scan.py        full-scan: edge, bypass ladder, ports, surface, probes
```

State written by the MISC tools lives under `%USERPROFILE%\.szn\` — `payloads/`, `pocs/`,
`labs/`, `exec/`, `jobs/`, `update.json`, and `settings.json`.

## Packaging

`pyproject.toml` declares one module (`szn`) and one package (`modules`), reads the version
out of `VERSION`, and installs `szn` as a console script. Three ways to get it:

```
python -m pip install .                                  # from a clone
python -m pip install git+https://github.com/szndxyz/szn-tools.git
python -m pip install szn-tools                          # from PyPI
```

To build the artifacts yourself: `python -m pip install build && python -m build`, which
leaves a wheel and an sdist in `dist/`. Uploading is `python -m twine upload dist/*` with a
PyPI token in `~/.pypirc` or `TWINE_PASSWORD`.

## Releasing

`.github/workflows/publish.yml` does the upload, with no token stored anywhere. PyPI trusts
the repository over OpenID Connect, so each run mints its own short-lived credential.

The PyPI side is filled in once, at
<https://pypi.org/manage/account/publishing/> (or the pending-publisher form on your first
upload):

| field | value |
|-|-|
| PyPI project name | `szn-tools` |
| owner | `szndxyz` |
| repository name | `szn-tools` |
| workflow name | `publish.yml` |
| environment | `pypi` |

Then a release is two commands:

```
# bump VERSION and the VERSION line in szn.py, commit, push
git tag v1.14.0
git push origin v1.14.0
```

The tag starts the workflow. It refuses to build unless the tag, `VERSION` and `szn.py`
all agree, runs the compile and `-h` smoke checks, builds the wheel and sdist, asserts the
`modules/*` code is inside both artifacts, and only then publishes through the `pypi`
environment. A bad tag fails before anything reaches the index.

`workflow_dispatch` is enabled too, so the same run can be started by hand from the
Actions tab — useful for the very first upload.


