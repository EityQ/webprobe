<div align="center">

# webprobe

**Authorized web security assessment from the terminal. Detection only, no dependencies.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-74%2F74%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

A small toolkit for assessing web applications you are allowed to
test: security header and cookie audits, TLS certificate inspection,
reflected XSS and SQL injection detection probes (including blind
boolean differentials and header reflection), parameter discovery,
sensitive-path exposure checks, and a bounded same-origin crawler
that inventories the attack surface.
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
signatures and boolean differentials, never reading data out. The
exposure check reports status codes and content lengths only:
response bodies of sensitive paths are never printed or stored.
Parameter discovery is inventory from form fields, documented
inline-script heuristics, and JSON keys; nothing discovered is
submitted or probed automatically. A positive result is a lead
to confirm manually, not proof of a vulnerability, and a clean
result is not proof of safety: the probes are deliberately shallow.

Requests are kept polite: short timeouts, a capped response size,
a pause between requests, and hard caps on request counts
(at most 4 for the SQLi probe, 9 with `--blind`; 1 for the XSS
probe, 3 with `--headers`; 1 for parameter discovery; 16 for the
exposure check; bounded depth/page limits for the crawler).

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
| `xss` | Probe one query parameter for reflected XSS with a harmless marker; reports the reflection context (HTML body, attribute, script, JSON string) and whether output is escaped. `--headers` also probes Referer and User-Agent reflection |
| `sqli` | Probe one query parameter for SQL injection indicators: DBMS error signatures after a single quote, plus boolean differential analysis against a baseline. `--blind` deepens it to three true/false condition pairs with volatile-content normalization and a baseline-stability repeat |
| `crawl` | Bounded same-origin crawl (GET only, never submits forms) inventorying pages, links, forms and parameters |
| `params` | Discover parameter names from one page or JSON response, grouped by source: form fields, inline-script heuristics, JSON keys |
| `exposure` | Check 16 curated sensitive paths at the origin root (`.git/config`, `.env`, backups, config leftovers; `robots.txt`/`security.txt` classified as expected-public), reporting status and content length only, never body content |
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
requests   1
reflected  yes
context    html body
verdict    reflected unescaped in html body

findings (high 1):
  [high  ] Parameter 'q' reflected unescaped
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
$ python -m webprobe sqli 'http://127.0.0.1:8765/blind-search?id=1' --blind --authorized
url            http://127.0.0.1:8765/blind-search?id=1
parameter      id
requests       9
dbms errors    (none)
similarity     true 0.99 / false 0.71
blind pairs    3 of 3 differential, baseline stability 1.00
blind verdict  blind differential confirmed
verdict        possible SQL injection

findings (high 1):
  [high  ] Blind boolean differential confirmed
           Parameter 'id': 3 of 3 true/false condition pairs match the baseline on the true condition and diverge on the false one (status, normalized length and content), and the baseline itself is stable (similarity 1.00). Strong blind SQL injection indicator; confirm manually. No data was extracted.

$ python -m webprobe params http://127.0.0.1:8765/params-page --authorized
url         http://127.0.0.1:8765/params-page
status      200
parameters  13

source  count  parameters
------  -----  -----------------------------------------------------
form        5  category, notes, password, q, username
script      8  avatar, draft, filter, limit, page, sort, term, title
json        0  (none)

$ python -m webprobe exposure http://127.0.0.1:8765/ --authorized
url       http://127.0.0.1:8765/
root      http://127.0.0.1:8765
requests  16
exposed   /.git/config, /.env

path                       status  bytes  classification  severity
-------------------------  ------  -----  --------------  --------
/.git/config                  200     94  exposed         high
/.git/HEAD                    404     35  not found       -
/.env                         200     59  exposed         high
/.env.bak                     404     35  not found       -
/backup.zip                   404     35  not found       -
/backup.sql                   404     35  not found       -
/db.sql                       404     35  not found       -
/config.php.bak               404     35  not found       -
/wp-config.php.bak            404     35  not found       -
/.svn/entries                 404     35  not found       -
/phpinfo.php                  404     35  not found       -
/server-status                404     35  not found       -
/.DS_Store                    404     35  not found       -
/robots.txt                   200     32  public          info
/security.txt                 200     37  public          info
/.well-known/security.txt     200     37  public          info

findings (high 2, info 3):
  [high  ] Exposed /.git/config
           /.git/config answered 200 (94 bytes). Git repository config; usually means the whole .git directory is downloadable, source history included. Remove it from the web root and rotate anything it contained; webprobe did not read the body.
  [high  ] Exposed /.env
           /.env answered 200 (59 bytes). Environment file; typically holds database credentials and API keys. Remove it from the web root and rotate anything it contained; webprobe did not read the body.
  [info  ] Public file /robots.txt present
           /robots.txt answered 200. Expected-public crawler guidance; check it does not list sensitive paths.
  [info  ] Public file /security.txt present
           /security.txt answered 200. Expected-public vulnerability-disclosure contact file.
  [info  ] Public file /.well-known/security.txt present
           /.well-known/security.txt answered 200. Expected-public vulnerability-disclosure contact file (canonical location).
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
python -m webprobe xss 'https://example.com/search?q=test' --headers --authorized
python -m webprobe scan https://example.com --authorized --json
```

Run `python -m webprobe <command> --help` for per-command examples.
Exit codes: `0` success (findings do not change the exit code),
`1` runtime error such as an unreachable target, `2` usage error,
including a missing `--authorized`. Errors are one line on stderr,
never a traceback.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

```bash
python -m unittest discover -s tests
```

74/74 tests passing. The suite runs entirely against a local
`http.server` fixture on 127.0.0.1 (pages with and without security
headers, escaped and unescaped reflection contexts including JSON
and request headers, DBMS error and blind boolean SQLi endpoints
plus safe variants, cookie variants, a form/link graph, a
parameter-discovery page, and exposed sensitive paths whose dummy
contents the tests assert never appear in output); TLS logic is
unit-tested with fabricated certificate dicts. No test touches an
external site.

## Project layout

```
webprobe/
  headers.py   cookies.py   tls.py       xss.py
  sqli.py      crawl.py     params.py    exposure.py
  report.py    _http.py     cli.py       __main__.py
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
