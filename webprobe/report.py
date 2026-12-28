"""Aggregate findings from several checks into one report.

Findings are plain dicts (check, severity, title, detail) produced
by the individual modules. This module counts them by severity,
finds the worst one, and renders the aligned plain-text form the
CLI prints. JSON rendering is left to the CLI: the report dict is
already JSON-shaped.
"""

from . import _http

_SEVERITY_RANK = {name: rank for rank, name in enumerate(_http.SEVERITIES)}


def count_severities(findings):
    """{severity: count} with every severity present, worst first."""
    counts = {severity: 0 for severity in reversed(_http.SEVERITIES)}
    for item in findings:
        counts[item["severity"]] += 1
    return counts


def highest_severity(findings):
    if not findings:
        return None
    return max((item["severity"] for item in findings),
               key=lambda severity: _SEVERITY_RANK[severity])


def summarize(findings):
    return {
        "total": len(findings),
        "counts": count_severities(findings),
        "highest": highest_severity(findings),
    }


def sort_findings(findings):
    """Worst severity first, stable within a severity."""
    return sorted(findings,
                  key=lambda item: -_SEVERITY_RANK[item["severity"]])


def build_report(target, sections):
    """Combine per-check result dicts into one aggregate report.

    sections maps a check name to its result dict; results without a
    findings list (for example a skipped TLS section) contribute no
    findings but stay in the report.
    """
    findings = []
    for result in sections.values():
        if isinstance(result, dict):
            findings.extend(result.get("findings", []))
    findings = sort_findings(findings)
    return {
        "target": target,
        "sections": sections,
        "findings": findings,
        "summary": summarize(findings),
    }


def summary_line(summary):
    counts = summary["counts"]
    parts = ["%s %d" % (severity, counts[severity])
             for severity in counts if counts[severity]]
    return ", ".join(parts) if parts else "no findings"


def render_findings(findings):
    """Aligned plain-text findings block, worst first."""
    if not findings:
        return ["  (none)"]
    lines = []
    for item in sort_findings(findings):
        lines.append("  [%-6s] %s" % (item["severity"], item["title"]))
        lines.append("           %s" % item["detail"])
    return lines
