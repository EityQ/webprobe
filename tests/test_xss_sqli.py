"""Reflected XSS and SQLi detection probes against the fixture."""

import unittest

from fixture_server import FixtureServer
from webprobe import sqli, xss


class TestXss(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.server.__exit__()

    def test_unescaped_reflection_in_body(self):
        result = xss.probe_xss(self.server.url("/reflect?q=test"), "q",
                               marker="wpdeadbeef")
        self.assertTrue(result["reflected"])
        self.assertFalse(result["escaped"])
        self.assertEqual(result["context"], "html body")
        self.assertEqual(result["findings"][0]["severity"], "high")
        self.assertEqual(result["requests"], 1)

    def test_escaped_reflection_is_info(self):
        result = xss.probe_xss(self.server.url("/reflect-escaped?q=test"),
                               "q", marker="wpdeadbeef")
        self.assertTrue(result["reflected"])
        self.assertTrue(result["escaped"])
        self.assertEqual(result["findings"][0]["severity"], "info")

    def test_attribute_context(self):
        result = xss.probe_xss(self.server.url("/reflect-attr?q=test"),
                               "q", marker="wpdeadbeef")
        self.assertEqual(result["context"], "attribute")
        self.assertFalse(result["escaped"])

    def test_script_context(self):
        result = xss.probe_xss(self.server.url("/reflect-script?q=test"),
                               "q", marker="wpdeadbeef")
        self.assertEqual(result["context"], "script")
        self.assertFalse(result["escaped"])

    def test_not_reflected(self):
        result = xss.probe_xss(self.server.url("/secure?q=test"), "q",
                               marker="wpdeadbeef")
        self.assertFalse(result["reflected"])
        self.assertEqual(result["verdict"], "not reflected")

    def test_analyze_reflection_units(self):
        probe = "wp1234\"'<>"
        self.assertEqual(
            xss.analyze_reflection("nothing here", "wp1234", probe)
            ["verdict"], "not reflected")
        escaped = xss.analyze_reflection(
            "value wp1234&quot;&#x27;&lt;&gt; end", "wp1234", probe)
        self.assertTrue(escaped["escaped"])


class TestSqli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.server.__exit__()

    def test_error_and_differential_detected(self):
        result = sqli.probe_sqli(self.server.url("/search?id=1"), "id",
                                 delay=0)
        self.assertEqual(result["verdict"], "possible SQL injection")
        self.assertEqual(result["requests"], 4)
        self.assertEqual([m["dbms"] for m in result["error_signatures"]],
                         ["MySQL"])
        self.assertTrue(result["boolean_differential"])
        severities = [item["severity"] for item in result["findings"]]
        self.assertIn("high", severities)
        self.assertIn("medium", severities)

    def test_safe_endpoint_has_no_indicators(self):
        result = sqli.probe_sqli(self.server.url("/safe-search?id=1"),
                                 "id", delay=0)
        self.assertEqual(result["verdict"], "no indicators found")
        self.assertEqual(result["error_signatures"], [])
        self.assertFalse(result["boolean_differential"])
        self.assertEqual(result["findings"][0]["severity"], "info")

    def test_error_signatures_per_dbms(self):
        cases = {
            "MySQL": "You have an error in your SQL syntax",
            "PostgreSQL": "ERROR: syntax error at or near \"'\"",
            "MSSQL": "Unclosed quotation mark after the character string",
            "Oracle": "ORA-01756: quoted string not properly terminated",
            "SQLite": "sqlite3.OperationalError: unrecognized token: \"'\"",
        }
        for dbms, body in cases.items():
            matches = sqli.match_error_signatures(body)
            self.assertIn(dbms, [match["dbms"] for match in matches],
                          body)

    def test_boolean_pair_shapes(self):
        self.assertEqual(sqli.boolean_pair("1"),
                         ("1 AND 1=1", "1 AND 1=2"))
        self.assertEqual(sqli.boolean_pair("abc"),
                         ("abc' AND '1'='1", "abc' AND '1'='2"))

    def test_similarity(self):
        self.assertEqual(sqli.similarity("same", "same"), 1.0)
        self.assertLess(sqli.similarity("a" * 100, "b" * 100), 0.5)


if __name__ == "__main__":
    unittest.main()
