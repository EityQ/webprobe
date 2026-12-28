"""Report aggregation: severity counts, sorting, rendering."""

import unittest

from webprobe import _http, report


def sample_findings():
    return [
        _http.finding("headers", "low", "Missing Referrer-Policy", "d"),
        _http.finding("xss", "high", "Reflected unescaped", "d"),
        _http.finding("cookies", "info", "No cookies set", "d"),
        _http.finding("tls", "medium", "Certificate expires soon", "d"),
    ]


class TestReport(unittest.TestCase):
    def test_counts_and_highest(self):
        summary = report.summarize(sample_findings())
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["counts"],
                         {"high": 1, "medium": 1, "low": 1, "info": 1})
        self.assertEqual(summary["highest"], "high")
        self.assertEqual(report.summarize([])["highest"], None)

    def test_summary_line(self):
        line = report.summary_line(report.summarize(sample_findings()))
        self.assertEqual(line, "high 1, medium 1, low 1, info 1")
        self.assertEqual(
            report.summary_line(report.summarize([])), "no findings")

    def test_sort_worst_first(self):
        ordered = [item["severity"]
                   for item in report.sort_findings(sample_findings())]
        self.assertEqual(ordered, ["high", "medium", "low", "info"])

    def test_build_report_aggregates_sections(self):
        built = report.build_report("https://example.com", {
            "headers": {"findings": sample_findings()[:2]},
            "tls": {"skipped": True, "reason": "plain HTTP",
                    "findings": []},
            "cookies": {"findings": sample_findings()[2:]},
        })
        self.assertEqual(built["target"], "https://example.com")
        self.assertEqual(built["summary"]["total"], 4)
        self.assertEqual(built["findings"][0]["severity"], "high")

    def test_render_findings(self):
        lines = report.render_findings(sample_findings())
        self.assertIn("[high  ] Reflected unescaped", lines[0])
        self.assertEqual(report.render_findings([]), ["  (none)"])


if __name__ == "__main__":
    unittest.main()
