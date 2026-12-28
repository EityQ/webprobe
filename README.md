<div align="center">

# webprobe

**Authorized web security assessment from the terminal. Detection only, no dependencies.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-51%2F51%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

A small toolkit for assessing web applications you are allowed to
test: security header and cookie audits, TLS certificate inspection,
reflected XSS and SQL injection detection probes, and a bounded
same-origin crawler that inventories the attack surface.
Pure Python standard library, nothing to install.
One clean terminal interface: aligned plain-text output by default,
`--json` on every command when you want to pipe it somewhere.

## Authorized use only

Only test systems you own or have written permission to test.
Unauthorised testing can be illegal. Every command enforces this:
without an explicit `--authorized` flag confirming you may test the
target, webprobe refuses to make any request at all.

webprobe is detection only. It does not extract data, dump
databases, bypass authentication, attack credentials, or send
exploitation payloads. The XSS probe uses a harmless marker with
benign special characters; the SQLi probe looks for DBMS error
signatures and boolean differentials. A positive result is a lead
to confirm manually, not proof of a vulnerability, and a clean
result is not proof of safety: the probes are deliberately shallow.

Requests are kept polite: short timeouts, a capped response size,
a pause between requests, and hard caps on request counts
(at most 4 for the SQLi probe, 1 for the XSS probe, and bounded
depth/page limits for the crawler).

## Quick start

```bash
git clone https://github.com/EityQ/webprobe
cd webprobe
python -m webprobe --help
```

## Tools

| Command | What it does |
| --- | --- |
| `headers` | Audit security response headers (CSP, HSTS, X-Content-Type-Options, clickjacking protection, Referrer-Policy, Permissions-Policy) and grade the result |
| `cookies` | Audit `Set-Cookie` flags: Secure, HttpOnly, SameSite |
| `tls` | Inspect the TLS certificate: issuer, subject/SANs, expiry, protocol version, hostname match |
| `xss` | Probe one query parameter for reflected XSS with a harmless marker; reports the reflection context (HTML body, attribute, script) and whether output is escaped |
| `sqli` | Probe one query parameter for SQL injection indicators: DBMS error signatures after a single quote, plus boolean differential analysis against a baseline |
| `crawl` | Bounded same-origin crawl (GET only, never submits forms) inventorying pages, links, forms and parameters |
| `scan` | Headers + cookies + TLS in one pass, findings aggregated by severity |

## Usage

The output below is real, captured against a local test server.
Swap in your own target and keep `--authorized` on every command.

```console
$ python -m webprobe headers http://127.0.0.1:8765/insecure --authorized
url     http://127.0.0.1:8765/insecure
status  200
grade   F

header                     value
-------------------------  ---------
Content-Security-Policy    (missing)
Strict-Transport-Security  (missing)
X-Content-Type-Options     (missing)
X-Frame-Options            (missing)
Referrer-Policy            (missing)
Permissions-Policy         (missing)

findings (medium 2, low 4, info 2):
  [medium] Missing Content-Security-Policy
           No CSP header; the page has no policy restricting where scripts and other resources may load from.
  [medium] No clickjacking protection
           Neither X-Frame-Options nor a CSP frame-ancestors directive restricts framing of this page.
  [low   ] Page served over plain HTTP
           Traffic is unencrypted; HSTS only takes effect over HTTPS, so move the site to HTTPS first.
  [low   ] Missing X-Content-Type-Options
           Browsers may MIME-sniff responses into a different content type than the server declared.
  [low   ] Missing Referrer-Policy
           Full URLs may leak to third parties in the Referer header; strict-origin-when-cross-origin is a sane default.
  [low   ] Missing Permissions-Policy
           Powerful browser features (camera, microphone, geolocation) are not restricted by policy.
  [info  ] X-Powered-By header discloses the stack
           Value: FixturePHP/8.0. Harmless on its own, but free fingerprinting for an attacker; consider removing it.
  [info  ] Server header discloses software details
           Value: FixtureServer/1.0.

$ python -m webprobe xss 'http://127.0.0.1:8765/reflect?q=test' --authorized
url        http://127.0.0.1:8765/reflect?q=test
parameter  q
status     200
reflected  yes
context    html body
verdict    reflected unescaped in html body

findings (high 1):
  [high  ] Parameter reflected unescaped
           Parameter 'q' is reflected without escaping in the html body context, special characters included. This is the precondition for reflected XSS; confirm manually with a harmless proof before reporting.

$ python -m webprobe sqli 'http://127.0.0.1:8765/search?id=1' --authorized
url          http://127.0.0.1:8765/search?id=1
parameter    id
requests     4
dbms errors  MySQL
similarity   true 1.00 / false 0.61
verdict      possible SQL injection

findings (high 1, medium 1):
  [high  ] DBMS error after single quote
           Appending a quote to parameter 'id' produced a MySQL error signature ('You have an error in your SQL syntax') that the baseline response does not contain. Classic error-based SQL injection indicator; confirm manually.
  [medium] Boolean differential observed
           Parameter 'id': true condition matches the baseline (similarity 1.00) while the false condition differs (similarity 0.61). Consistent with the value reaching a SQL query; confirm manually.

$ python -m webprobe crawl http://127.0.0.1:8765/ --depth 1 --authorized
start url         http://127.0.0.1:8765/
pages crawled     4
links found       6
forms found       3
form parameters   email, id, password, q, username
query parameters  id

pages:
status  depth  url
------  -----  ---------------------------------
   200      0  http://127.0.0.1:8765/
   200      1  http://127.0.0.1:8765/secure
   200      1  http://127.0.0.1:8765/page2
   200      1  http://127.0.0.1:8765/search?id=1

forms:
  GET http://127.0.0.1:8765/search
    parameters: id (text), q (search)
  POST http://127.0.0.1:8765/login
    parameters: username (text), password (password)
  POST http://127.0.0.1:8765/subscribe
    parameters: email (email)
```

Without `--authorized`, every command refuses before any request:

```console
$ python -m webprobe headers http://127.0.0.1:8765/insecure
webprobe: error: refusing to test http://127.0.0.1:8765/insecure without --authorized. Only test systems you own or have written permission to test. Unauthorised testing can be illegal.
Re-run with --authorized to confirm you may test it.
```

More commands:

```bash
python -m webprobe cookies https://example.com/login --authorized
python -m webprobe tls example.com --authorized
python -m webprobe scan https://example.com --authorized --json
```

Run `python -m webprobe <command> --help` for per-command examples.
Exit codes: `0` success (findings do not change the exit code),
`1` runtime error such as an unreachable target, `2` usage error,
including a missing `--authorized`. Errors are one line on stderr,
never a traceback.

## Tests

```bash
python -m unittest discover -s tests
```

51/51 tests passing. The suite runs entirely against a local
`http.server` fixture on 127.0.0.1 (pages with and without security
headers, escaped and unescaped reflection contexts, a DBMS error
page, cookie variants, a form/link graph); TLS logic is unit-tested
with fabricated certificate dicts. No test touches an external site.

## Project layout

```
webprobe/
  headers.py   cookies.py   tls.py       xss.py
  sqli.py      crawl.py     report.py    _http.py
  cli.py       __main__.py
tests/         fixture server plus one test file per tool group,
               report tests, and CLI tests
```

## Roadmap

Planned work lives in the [issues](https://github.com/EityQ/webprobe/issues):
stored-XSS reflection checks on form parameters, redirect-chain
inspection, and an HTML report export.

Found a bug? DM `80qo` on Discord.

---

Built by EityQ. Discord: 80qo
