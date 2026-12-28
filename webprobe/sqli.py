"""Error-based and boolean-differential SQL injection detection.

Four requests by default: a baseline, the baseline value plus a
single quote (looking for known DBMS error signatures in the
response), and a true/false boolean pair whose responses are
compared against the baseline.

With blind=True the boolean check deepens into a proper blind
differential: three independent true/false condition pairs (nine
requests in total, hard cap), each compared against the baseline by
status, normalized-body similarity and length. Volatile content
(timestamps, long hex tokens such as CSRF values) is normalized away
before comparison, and the baseline is fetched a second time at the
end so a page that changes on its own is reported as inconclusive
instead of producing a false positive. Two of the three pairs must
differentially match before the result is called positive.

Detection only in both modes: nothing is extracted, no data is
read, and no authentication bypass is attempted. A positive result
means "investigate this parameter", not "database compromised".
"""

import difflib
import re

from . import _http

MAX_REQUESTS = 4
MAX_BLIND_REQUESTS = 9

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

# Volatile fragments stripped before blind comparisons: ISO dates and
# times, UUIDs, and long hex tokens (session ids, CSRF values, cache
# busters). Short numbers are kept: they may be the actual content
# that differs between a true and a false condition.
_VOLATILE = [
    re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?"),
    re.compile(r"\b\d{2}:\d{2}:\d{2}\b"),
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
               r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    re.compile(r"\b[0-9a-fA-F]{16,}\b"),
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


def normalize_body(body):
    """Replace volatile fragments with a placeholder for comparison."""
    for pattern in _VOLATILE:
        body = pattern.sub("<volatile>", body)
    return body


def boolean_pair(value):
    """True/false variants of a parameter value for differential tests."""
    if value.isdigit():
        return value + " AND 1=1", value + " AND 1=2"
    return value + "' AND '1'='1", value + "' AND '1'='2"


def boolean_pairs(value):
    """Three independent true/false condition pairs for blind checks.

    Different condition shapes (equality, comparison, string equality)
    so one coincidental page change cannot confirm a result on its
    own. String values keep the open-quote style of boolean_pair,
    relying on the application's own closing quote.
    """
    if value.isdigit():
        conditions = [("1=1", "1=2"), ("2>1", "2<1"),
                      ("'a'='a'", "'a'='b'")]
        return [(value + " AND " + true, value + " AND " + false)
                for true, false in conditions]
    conditions = [("'1'='1", "'1'='2"), ("'2'>'1", "'2'<'1"),
                  ("'a'='a", "'a'='b")]
    return [(value + "' AND " + true, value + "' AND " + false)
            for true, false in conditions]


def _pair_differential(baseline, true_response, false_response):
    """Score one true/false pair against the baseline response.

    Differential means: the true condition looks like the baseline
    (same status, near-identical normalized body) while the false
    condition clearly does not (different status, dissimilar body,
    or a large length change).
    """
    base_body = normalize_body(baseline["body"])
    true_ratio = similarity(base_body,
                            normalize_body(true_response["body"]))
    false_ratio = similarity(base_body,
                             normalize_body(false_response["body"]))
    base_length = max(len(base_body), 1)
    false_length_ratio = abs(len(normalize_body(false_response["body"]))
                             - base_length) / base_length
    differential = (
        true_response["status"] == baseline["status"]
        and true_ratio >= 0.95
        and (false_response["status"] != baseline["status"]
             or false_ratio < 0.90
             or false_length_ratio > 0.25))
    return {
        "true_status": true_response["status"],
        "false_status": false_response["status"],
        "true_length": len(true_response["body"]),
        "false_length": len(false_response["body"]),
        "true_similarity": round(true_ratio, 3),
        "false_similarity": round(false_ratio, 3),
        "differential": differential,
    }


def probe_sqli(url, param, timeout=_http.DEFAULT_TIMEOUT,
               delay=_http.REQUEST_DELAY, blind=False):
    """Probe one query parameter for SQL injection.

    At most MAX_REQUESTS (4) requests, or MAX_BLIND_REQUESTS (9)
    with blind=True: baseline, single quote, three true/false pairs
    and a repeated baseline for stability.
    """
    _http.validate_url(url)
    original = dict(_http.query_params(url)).get(param, "1") or "1"
    pairs = boolean_pairs(original) if blind else [boolean_pair(original)]
    steps = [("baseline", original), ("single-quote", original + "'")]
    for index, (true_value, false_value) in enumerate(pairs):
        suffix = "" if index == 0 else "-%d" % (index + 1)
        steps.append(("boolean-true" + suffix, true_value))
        steps.append(("boolean-false" + suffix, false_value))
    if blind:
        steps.append(("baseline-repeat", original))
    assert len(steps) <= (MAX_BLIND_REQUESTS if blind else MAX_REQUESTS)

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

    pair_results = []
    for index, (true_value, false_value) in enumerate(pairs):
        scored = _pair_differential(
            baseline,
            responses["boolean-true" + ("" if index == 0
                                        else "-%d" % (index + 1))],
            responses["boolean-false" + ("" if index == 0
                                         else "-%d" % (index + 1))])
        scored["true_condition"] = true_value
        scored["false_condition"] = false_value
        pair_results.append(scored)
    differential_count = sum(1 for pair in pair_results
                             if pair["differential"])
    # Default mode keeps the original single-pair meaning; blind mode
    # requires a majority of pairs so one fluke cannot confirm.
    differential = (differential_count >= 2 if blind
                    else differential_count == 1)

    blind_result = None
    stability = None
    if blind:
        stability = similarity(normalize_body(baseline["body"]),
                               normalize_body(
                                   responses["baseline-repeat"]["body"]))
        stable = (stability >= 0.90
                  and responses["baseline-repeat"]["status"]
                  == baseline["status"])
        if differential and stable:
            blind_verdict = "blind differential confirmed"
        elif differential:
            blind_verdict = "inconclusive: baseline is unstable"
            differential = False
        else:
            blind_verdict = "no blind differential"
        blind_result = {
            "pairs": pair_results,
            "pairs_differential": differential_count,
            "pairs_total": len(pair_results),
            "baseline_stability": round(stability, 3),
            "baseline_stable": stable,
            "verdict": blind_verdict,
        }

    first = pair_results[0]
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
    if blind and blind_result["verdict"] == "blind differential confirmed":
        findings.append(_http.finding(
            "sqli", "high", "Blind boolean differential confirmed",
            "Parameter %r: %d of %d true/false condition pairs match "
            "the baseline on the true condition and diverge on the "
            "false one (status, normalized length and content), and "
            "the baseline itself is stable (similarity %.2f). Strong "
            "blind SQL injection indicator; confirm manually. No data "
            "was extracted."
            % (param, differential_count, len(pair_results), stability)))
    elif blind and blind_result["verdict"].startswith("inconclusive"):
        findings.append(_http.finding(
            "sqli", "low", "Blind check inconclusive: unstable baseline",
            "Parameter %r: condition pairs differed, but the baseline "
            "page also changed between two identical requests "
            "(similarity %.2f), so the difference cannot be trusted. "
            "Re-check manually on a stable page."
            % (param, stability)))
    elif differential:
        findings.append(_http.finding(
            "sqli", "medium", "Boolean differential observed",
            "Parameter %r: true condition matches the baseline "
            "(similarity %.2f) while the false condition differs "
            "(similarity %.2f). Consistent with the value reaching a "
            "SQL query; confirm manually."
            % (param, first["true_similarity"],
               first["false_similarity"])))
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
        "blind": blind,
        "statuses": {name: resp["status"]
                     for name, resp in responses.items()},
        "error_signatures": quote_errors,
        "similarity": {"boolean_true": first["true_similarity"],
                       "boolean_false": first["false_similarity"]},
        "boolean_differential": differential,
        "blind_result": blind_result,
        "verdict": ("possible SQL injection" if (quote_errors or differential)
                    else "no indicators found"),
        "findings": findings,
    }
