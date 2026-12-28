"""Error-based and boolean-differential SQL injection detection.

Four requests at most: a baseline, the baseline value plus a single
quote (looking for known DBMS error signatures in the response), and
a true/false boolean pair whose responses are compared against the
baseline. Detection only: nothing is extracted, no data is read, and
no authentication bypass is attempted. A positive result means
"investigate this parameter", not "database compromised".
"""

import difflib
import re

from . import _http

MAX_REQUESTS = 4

# (dbms, compiled signature) - specific signatures before generic ones.
ERROR_SIGNATURES = [
    ("MySQL", re.compile(r"You have an error in your SQL syntax", re.I)),
    ("MySQL", re.compile(r"mysql_(fetch|query|num_rows)", re.I)),
    ("MySQL", re.compile(r"MySQL server version for the right syntax",
                         re.I)),
    ("PostgreSQL", re.compile(r"PG::SyntaxError|pg_query\(\)", re.I)),
    ("PostgreSQL", re.compile(r"syntax error at or near", re.I)),
    ("MSSQL", re.compile(r"Microsoft OLE DB Provider for SQL Server",
                         re.I)),
    ("MSSQL", re.compile(r"Unclosed quotation mark after the character "
                         r"string", re.I)),
    ("MSSQL", re.compile(r"\[SQL Server\]|Microsoft SQL Server", re.I)),
    ("Oracle", re.compile(r"\bORA-\d{5}\b")),
    ("Oracle", re.compile(r"Oracle error|quoted string not properly "
                          r"terminated", re.I)),
    ("SQLite", re.compile(r"SQLite3::SQLException|sqlite3\.OperationalError",
                          re.I)),
    ("SQLite", re.compile(r"near \"[^\"]*\": syntax error|unrecognized "
                          r"token:", re.I)),
]


def match_error_signatures(body):
    """Return [{dbms, signature}] for known DBMS errors in body."""
    matches = []
    seen = set()
    for dbms, pattern in ERROR_SIGNATURES:
        found = pattern.search(body)
        if found and dbms not in seen:
            seen.add(dbms)
            matches.append({"dbms": dbms, "signature": found.group(0)})
    return matches


def similarity(first, second):
    """Response similarity ratio in [0, 1] (length + content)."""
    if first == second:
        return 1.0
    return difflib.SequenceMatcher(None, first, second).ratio()


def boolean_pair(value):
    """True/false variants of a parameter value for differential tests."""
    if value.isdigit():
        return value + " AND 1=1", value + " AND 1=2"
    return value + "' AND '1'='1", value + "' AND '1'='2"


def probe_sqli(url, param, timeout=_http.DEFAULT_TIMEOUT,
               delay=_http.REQUEST_DELAY):
    """Probe one query parameter for SQL injection. Max 4 requests."""
    _http.validate_url(url)
    original = dict(_http.query_params(url)).get(param, "1") or "1"
    true_value, false_value = boolean_pair(original)
    steps = [
        ("baseline", original),
        ("single-quote", original + "'"),
        ("boolean-true", true_value),
        ("boolean-false", false_value),
    ]
    responses = {}
    for index, (name, value) in enumerate(steps):
        if index:
            _http.pause(delay)
        responses[name] = _http.fetch(
            _http.set_query_param(url, param, value), timeout=timeout)

    baseline = responses["baseline"]
    quote = responses["single-quote"]
    baseline_errors = {m["dbms"]
                       for m in match_error_signatures(baseline["body"])}
    quote_errors = [m for m in match_error_signatures(quote["body"])
                    if m["dbms"] not in baseline_errors]

    true_ratio = similarity(baseline["body"],
                            responses["boolean-true"]["body"])
    false_ratio = similarity(baseline["body"],
                             responses["boolean-false"]["body"])
    differential = (
        responses["boolean-true"]["status"] == baseline["status"]
        and true_ratio >= 0.95
        and (false_ratio < 0.90
             or responses["boolean-false"]["status"] != baseline["status"]))

    findings = []
    if quote_errors:
        for match in quote_errors:
            findings.append(_http.finding(
                "sqli", "high", "DBMS error after single quote",
                "Appending a quote to parameter %r produced a %s error "
                "signature (%r) that the baseline response does not "
                "contain. Classic error-based SQL injection indicator; "
                "confirm manually."
                % (param, match["dbms"], match["signature"])))
    if differential:
        findings.append(_http.finding(
            "sqli", "medium", "Boolean differential observed",
            "Parameter %r: true condition matches the baseline "
            "(similarity %.2f) while the false condition differs "
            "(similarity %.2f). Consistent with the value reaching a "
            "SQL query; confirm manually."
            % (param, true_ratio, false_ratio)))
    if not findings:
        findings.append(_http.finding(
            "sqli", "info", "No SQL injection indicators",
            "No DBMS error signatures and no boolean differential for "
            "parameter %r. Absence of indicators is not proof of "
            "safety; this probe is deliberately shallow." % param))

    return {
        "url": url,
        "parameter": param,
        "baseline_value": original,
        "requests": len(steps),
        "statuses": {name: resp["status"]
                     for name, resp in responses.items()},
        "error_signatures": quote_errors,
        "similarity": {"boolean_true": round(true_ratio, 3),
                       "boolean_false": round(false_ratio, 3)},
        "boolean_differential": differential,
        "verdict": ("possible SQL injection" if (quote_errors or differential)
                    else "no indicators found"),
        "findings": findings,
    }
