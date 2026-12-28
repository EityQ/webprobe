"""Command line interface tying the webprobe checks together.

Design rules: plain text that reads well in a terminal and pipes
cleanly, aligned labels, no colour codes, and --json on every
subcommand for structured output. User errors get one clear line on
stderr, never a traceback.

Safety: every subcommand touches the network, so every subcommand
requires --authorized, confirming the target is yours or you hold
written permission to test it. Without it, webprobe refuses.
"""

import argparse
import json
import sys

from . import __version__
from . import (_http, cookies, crawl, exposure, headers, params,
               report, sqli, tls, xss)

PROG = "webprobe"


class Parser(argparse.ArgumentParser):
    """ArgumentParser with a shorter, friendlier error footer."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "%s: error: %s\nTry '%s --help' for usage.\n"
                  % (self.prog, message, self.prog))


def _fields(pairs):
    """Print (label, value) pairs with aligned labels."""
    width = max(len(label) for label, _ in pairs)
    for label, value in pairs:
        print("%-*s  %s" % (width, label, value))


def _table(headers_row, rows, right_align=()):
    """Print a simple aligned table. right_align holds column indexes."""
    rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(header) for header in headers_row]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def render(cells):
        parts = []
        for index, cell in enumerate(cells):
            if index in right_align:
                parts.append(cell.rjust(widths[index]))
            else:
                parts.append(cell.ljust(widths[index]))
        return "  ".join(parts).rstrip()

    print(render(headers_row))
    print(render(["-" * width for width in widths]))
    for row in rows:
        print(render(row))


def _emit_json(data):
    print(json.dumps(data, indent=2, default=str))


def _print_findings(findings):
    print("findings (%s):" % report.summary_line(report.summarize(findings)))
    for line in report.render_findings(findings):
        print(line)


def _subcommand(sub, name, help_text, description, examples, target="url"):
    parser = sub.add_parser(
        name, help=help_text, description=description,
        epilog="examples:\n" + "\n".join("  " + line for line in examples)
               + "\n\n" + _http.AUTHORIZED_WARNING,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(target, help="target URL" if target == "url"
                        else "target URL or hostname")
    parser.add_argument("--authorized", action="store_true",
                        help="confirm you own the target or have written "
                             "permission to test it (required)")
    parser.add_argument("--timeout", type=float,
                        default=_http.DEFAULT_TIMEOUT, metavar="SECONDS",
                        help="per-request timeout (default: %g, max: %g)"
                             % (_http.DEFAULT_TIMEOUT, _http.MAX_TIMEOUT))
    parser.add_argument("--json", action="store_true",
                        help="print structured JSON instead of text")
    return parser


def build_parser():
    parser = Parser(
        prog=PROG,
        description="webprobe - authorized web security assessment "
                    "toolkit. Detection only, stdlib only.\n"
                    + _http.AUTHORIZED_WARNING,
        epilog="Run '%s <command> --help' for per-command examples. "
               "Every command requires --authorized and accepts --json."
               % PROG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="%s %s" % (PROG, __version__))
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    _subcommand(
        sub, "headers", "audit security response headers",
        "Fetch a URL once and grade its defensive headers: CSP, HSTS, "
        "X-Content-Type-Options, clickjacking protection, "
        "Referrer-Policy and Permissions-Policy.",
        ["webprobe headers https://example.com --authorized",
         "webprobe headers https://example.com --authorized --json"])

    _subcommand(
        sub, "cookies", "audit Set-Cookie flags",
        "Fetch a URL once and audit the flags on every cookie it sets: "
        "Secure, HttpOnly and SameSite.",
        ["webprobe cookies https://example.com/login --authorized"])

    _subcommand(
        sub, "tls", "inspect the TLS certificate",
        "Connect once and report the certificate: issuer, subject, "
        "SANs, expiry, negotiated protocol and hostname match. "
        "Accepts an https:// URL or a bare hostname.",
        ["webprobe tls example.com --authorized",
         "webprobe tls https://example.com --authorized --json"],
        target="target")

    p = _subcommand(
        sub, "xss", "probe a parameter for reflected XSS",
        "Send one request with a harmless unique marker plus benign "
        "special characters in a query parameter, and report the "
        "reflection context (HTML body, attribute, script, JSON "
        "string) and whether the characters came back escaped. "
        "With --headers, two more requests probe reflection of the "
        "Referer and User-Agent headers. No script payload is sent; "
        "this is detection, not exploitation.",
        ["webprobe xss 'https://example.com/search?q=test' --authorized",
         "webprobe xss 'https://example.com/search?q=test' "
         "--headers --authorized --json"])
    p.add_argument("--param", metavar="NAME",
                   help="query parameter to probe (default: the only "
                        "parameter in the URL)")
    p.add_argument("--headers", action="store_true",
                   help="also probe Referer and User-Agent header "
                        "reflection (2 extra requests)")

    p = _subcommand(
        sub, "sqli", "probe a parameter for SQL injection indicators",
        "At most four requests: baseline, a single quote (watching "
        "for known DBMS error signatures), and a boolean true/false "
        "pair compared against the baseline. With --blind, at most "
        "nine requests: three true/false condition pairs compared "
        "by status, length and normalized content, plus a repeated "
        "baseline to rule out a page that changes on its own. "
        "Detection only: nothing is extracted and no login is "
        "bypassed.",
        ["webprobe sqli 'https://example.com/item?id=1' --authorized",
         "webprobe sqli 'https://example.com/item?id=1' "
         "--blind --authorized --json"])
    p.add_argument("--param", metavar="NAME",
                   help="query parameter to probe (default: the only "
                        "parameter in the URL)")
    p.add_argument("--blind", action="store_true",
                   help="deepen the boolean check to three condition "
                        "pairs with a baseline-stability repeat "
                        "(at most 9 requests)")

    p = _subcommand(
        sub, "crawl", "inventory same-origin links and forms",
        "Breadth-first crawl of the same origin (GET only, bounded "
        "depth and page count, never submits a form) listing pages, "
        "links, forms and parameters: the attack surface a manual "
        "assessment starts from.",
        ["webprobe crawl https://example.com --authorized",
         "webprobe crawl https://example.com --depth 1 "
         "--max-pages 10 --authorized --json"])
    p.add_argument("--depth", type=int, default=2, metavar="N",
                   help="maximum link depth, 0-%d (default: 2)"
                        % crawl.MAX_DEPTH)
    p.add_argument("--max-pages", type=int, default=20, metavar="N",
                   help="maximum pages to fetch, 1-%d (default: 20)"
                        % crawl.MAX_PAGES)

    _subcommand(
        sub, "params", "discover parameter names on a page",
        "Fetch a URL once and harvest parameter names, grouped by "
        "source: HTML form fields, inline-script heuristics (query "
        "strings in fetch/ajax URLs, FormData and URLSearchParams "
        "append/set, object keys in data/params/JSON payloads), and "
        "object keys when the response is JSON. Inventory only: "
        "nothing is submitted or probed.",
        ["webprobe params https://example.com/search --authorized",
         "webprobe params https://example.com/api/items "
         "--authorized --json"])

    _subcommand(
        sub, "exposure", "check for exposed sensitive paths",
        "Request %d curated paths at the origin root (.git/config, "
        ".env, backups, config leftovers, plus expected-public "
        "robots.txt and security.txt) and report status code and "
        "content length per path. Response bodies are never "
        "printed or stored. Redirects are not followed."
        % exposure.MAX_REQUESTS,
        ["webprobe exposure https://example.com --authorized",
         "webprobe exposure https://example.com --authorized --json"])

    _subcommand(
        sub, "scan", "headers + cookies + TLS in one pass",
        "Run the header audit, cookie audit and TLS inspection "
        "together and aggregate the findings by severity. The TLS "
        "section is skipped for plain-HTTP targets.",
        ["webprobe scan https://example.com --authorized",
         "webprobe scan https://example.com --authorized --json"])
    return parser


# --- shared guards ----------------------------------------------------------

def _guard(args):
    """Authorization gate, timeout sanity, URL validation.

    Returns an exit code if the command must stop, else None. The
    authorization check runs first: no flag, no network, no debate.
    """
    target = getattr(args, "url", None) or getattr(args, "target", "")
    if not args.authorized:
        print("%s: error: refusing to test %s without --authorized. %s"
              % (PROG, target, _http.AUTHORIZED_WARNING), file=sys.stderr)
        print("Re-run with --authorized to confirm you may test it.",
              file=sys.stderr)
        return 2
    if not 0 < args.timeout <= _http.MAX_TIMEOUT:
        print("%s: error: --timeout must be between 0 and %g seconds"
              % (PROG, _http.MAX_TIMEOUT), file=sys.stderr)
        return 2
    if args.command == "tls":
        try:
            tls.parse_target(args.target)
        except ValueError as exc:
            print("%s: error: %s" % (PROG, exc), file=sys.stderr)
            return 2
    else:
        try:
            _http.validate_url(args.url)
        except ValueError as exc:
            print("%s: error: %s" % (PROG, exc), file=sys.stderr)
            return 2
    return None


def _resolve_param(args):
    """Pick the parameter to probe, or return (None, exit_code)."""
    if args.param:
        return args.param, None
    names = [name for name, _value in _http.query_params(args.url)]
    if len(names) == 1:
        return names[0], None
    if not names:
        print("%s: error: URL has no query parameter to probe; add one "
              "(?q=test) or pass --param NAME" % PROG, file=sys.stderr)
    else:
        print("%s: error: URL has several parameters (%s); pick one "
              "with --param NAME" % (PROG, ", ".join(names)),
              file=sys.stderr)
    return None, 2


# --- per-command handlers; each returns an exit code -----------------------

def _cmd_headers(args):
    result = headers.audit_url(args.url, timeout=args.timeout)
    if args.json:
        _emit_json(result)
        return 0
    _fields([("url", result["url"]),
             ("status", result["status"]),
             ("grade", result["grade"])])
    print()
    _table(["header", "value"],
           [(name, value if value else "(missing)")
            for name, value in result["headers"].items()])
    print()
    _print_findings(result["findings"])
    return 0


def _cmd_cookies(args):
    result = cookies.audit_url(args.url, timeout=args.timeout)
    if args.json:
        _emit_json(result)
        return 0
    _fields([("url", result["url"]),
             ("status", result["status"]),
             ("cookies set", len(result["cookies"]))])
    if result["cookies"]:
        print()
        _table(["cookie", "secure", "httponly", "samesite"],
               [(cookie["name"],
                 "yes" if cookie["secure"] else "no",
                 "yes" if cookie["httponly"] else "no",
                 cookie["samesite"] or "(missing)")
                for cookie in result["cookies"]])
    print()
    _print_findings(result["findings"])
    return 0


def _tls_fields(result):
    subject = result["subject"].get("commonName", "(none)")
    issuer = (result["issuer"].get("organizationName")
              or result["issuer"].get("commonName") or "(none)")
    days = result["days_remaining"]
    return [
        ("host", "%s:%d" % (result["host"], result["port"])),
        ("subject", subject),
        ("issuer", issuer),
        ("san", ", ".join(result["san"]) or "(none)"),
        ("expires", "%s (%s)" % (result["not_after"],
                                 "expired" if result["expired"]
                                 else "%d days left" % days)),
        ("protocol", result["protocol"] or "(unknown)"),
        ("cipher", result["cipher"] or "(unknown)"),
        ("hostname match", "yes" if result["hostname_match"] else "NO"),
        ("verified", "yes" if result["verified"] else "NO"),
    ]


def _cmd_tls(args):
    result = tls.inspect_tls(args.target, timeout=args.timeout)
    if args.json:
        _emit_json(result)
        return 0
    _fields(_tls_fields(result))
    print()
    _print_findings(result["findings"])
    return 0


def _cmd_xss(args):
    param, error = _resolve_param(args)
    if error is not None:
        return error
    result = xss.probe_xss(args.url, param, timeout=args.timeout,
                           headers=args.headers)
    if args.json:
        _emit_json(result)
        return 0
    fields = [("url", result["url"]),
              ("parameter", result["parameter"]),
              ("status", result["status"]),
              ("requests", result["requests"]),
              ("reflected", "yes" if result["reflected"] else "no"),
              ("context", result["context"] or "(none)"),
              ("verdict", result["verdict"])]
    for probe in result["header_probes"]:
        fields.append(("%s header" % probe["header"].lower(),
                       probe["verdict"]))
    _fields(fields)
    print()
    _print_findings(result["findings"])
    return 0


def _cmd_sqli(args):
    param, error = _resolve_param(args)
    if error is not None:
        return error
    result = sqli.probe_sqli(args.url, param, timeout=args.timeout,
                             blind=args.blind)
    if args.json:
        _emit_json(result)
        return 0
    fields = [("url", result["url"]),
              ("parameter", result["parameter"]),
              ("requests", result["requests"]),
              ("dbms errors", ", ".join(
                  match["dbms"] for match in result["error_signatures"])
               or "(none)"),
              ("similarity", "true %.2f / false %.2f"
               % (result["similarity"]["boolean_true"],
                  result["similarity"]["boolean_false"]))]
    if result["blind_result"]:
        blind = result["blind_result"]
        fields.append(("blind pairs", "%d of %d differential, "
                       "baseline stability %.2f"
                       % (blind["pairs_differential"],
                          blind["pairs_total"],
                          blind["baseline_stability"])))
        fields.append(("blind verdict", blind["verdict"]))
    fields.append(("verdict", result["verdict"]))
    _fields(fields)
    print()
    _print_findings(result["findings"])
    return 0


def _cmd_crawl(args):
    if not 0 <= args.depth <= crawl.MAX_DEPTH:
        print("%s: error: --depth must be between 0 and %d"
              % (PROG, crawl.MAX_DEPTH), file=sys.stderr)
        return 2
    if not 1 <= args.max_pages <= crawl.MAX_PAGES:
        print("%s: error: --max-pages must be between 1 and %d"
              % (PROG, crawl.MAX_PAGES), file=sys.stderr)
        return 2
    result = crawl.crawl(args.url, max_depth=args.depth,
                         max_pages=args.max_pages, timeout=args.timeout)
    if args.json:
        _emit_json(result)
        return 0
    _fields([("start url", result["start_url"]),
             ("pages crawled", len(result["pages"])),
             ("links found", len(result["links"])),
             ("forms found", len(result["forms"])),
             ("form parameters",
              ", ".join(result["form_parameters"]) or "(none)"),
             ("query parameters",
              ", ".join(result["query_parameters"]) or "(none)")])
    if result["pages"]:
        print("\npages:")
        _table(["status", "depth", "url"],
               [(page["status"], page["depth"], page["url"])
                for page in result["pages"]],
               right_align=(0, 1))
    if result["forms"]:
        print("\nforms:")
        for form in result["forms"]:
            fields = ", ".join("%s (%s)" % (field["name"], field["type"])
                               for field in form["parameters"]) or "(none)"
            print("  %s %s" % (form["method"], form["action"]))
            print("    parameters: %s" % fields)
    if result["errors"]:
        print("\nerrors:")
        for entry in result["errors"]:
            print("  - %s: %s" % (entry["url"], entry["error"]))
    return 0


def _cmd_params(args):
    result = params.discover_parameters(args.url, timeout=args.timeout)
    if args.json:
        _emit_json(result)
        return 0
    _fields([("url", result["url"]),
             ("status", result["status"]),
             ("parameters", len(result["parameters"]))])
    print()
    _table(["source", "count", "parameters"],
           [(source, result["counts"][source],
             ", ".join(result["sources"][source]) or "(none)")
            for source in ("form", "script", "json")],
           right_align=(1,))
    return 0


def _cmd_exposure(args):
    result = exposure.check_exposure(args.url, timeout=args.timeout)
    if args.json:
        _emit_json(result)
        return 0
    _fields([("url", result["url"]),
             ("root", result["root"]),
             ("requests", result["requests"]),
             ("exposed", ", ".join(result["exposed"]) or "(none)")])
    print()
    _table(["path", "status", "bytes", "classification", "severity"],
           [(item["path"],
             item["status"] if item["status"] is not None else "-",
             item["content_length"]
             if item["content_length"] is not None else "-",
             item["classification"],
             item["severity"] or "-")
            for item in result["results"]],
           right_align=(1, 2))
    print()
    _print_findings(result["findings"])
    return 0


def _cmd_scan(args):
    response = _http.fetch(args.url, timeout=args.timeout)
    https = _http.is_https(response["url"])
    present, header_findings = headers.audit_headers(
        response["headers"], https=https)
    cookie_list, cookie_findings = cookies.audit_cookies(
        response["headers"], https=https)
    sections = {
        "headers": {"url": response["url"], "status": response["status"],
                    "https": https, "headers": present,
                    "grade": headers.grade(header_findings),
                    "findings": header_findings},
        "cookies": {"url": response["url"], "status": response["status"],
                    "https": https, "cookies": cookie_list,
                    "findings": cookie_findings},
    }
    if https:
        try:
            sections["tls"] = tls.inspect_tls(response["url"],
                                              timeout=args.timeout)
        except _http.FetchError as exc:
            sections["tls"] = {"skipped": False, "error": str(exc),
                               "findings": [_http.finding(
                                   "tls", "medium",
                                   "TLS inspection failed", str(exc))]}
    else:
        sections["tls"] = {"skipped": True,
                           "reason": "target is plain HTTP, no TLS to "
                                     "inspect",
                           "findings": []}
    result = report.build_report(response["url"], sections)
    result["status"] = response["status"]
    if args.json:
        _emit_json(result)
        return 0
    _fields([("target", result["target"]),
             ("status", result["status"]),
             ("header grade", sections["headers"]["grade"]),
             ("cookies set", len(cookie_list)),
             ("tls", sections["tls"].get("reason")
              or sections["tls"].get("error")
              or "%s, %d days left" % (sections["tls"]["protocol"],
                                       sections["tls"]["days_remaining"])),
             ("findings", report.summary_line(result["summary"]))])
    print()
    _print_findings(result["findings"])
    return 0


_HANDLERS = {
    "headers": _cmd_headers,
    "cookies": _cmd_cookies,
    "tls": _cmd_tls,
    "xss": _cmd_xss,
    "sqli": _cmd_sqli,
    "crawl": _cmd_crawl,
    "params": _cmd_params,
    "exposure": _cmd_exposure,
    "scan": _cmd_scan,
}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    refused = _guard(args)
    if refused is not None:
        return refused
    try:
        return _HANDLERS[args.command](args)
    except _http.FetchError as exc:
        print("%s: error: %s" % (PROG, exc), file=sys.stderr)
        return 1
    except ValueError as exc:
        print("%s: error: %s" % (PROG, exc), file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
