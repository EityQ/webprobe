"""CLI-level tests: authorization gate, help, --json, exit codes.

Every network subcommand must refuse without --authorized, before
any request is made. Authorized runs go against the local fixture
server only.
"""

import contextlib
import io
import json
import unittest

from fixture_server import FixtureServer
from webprobe import cli

COMMANDS = ("headers", "cookies", "tls", "xss", "sqli", "crawl",
            "params", "exposure", "scan")


def run(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), \
            contextlib.redirect_stderr(stderr):
        code = cli.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestHelpAndVersion(unittest.TestCase):
    def test_no_args_prints_help_and_exits_zero(self):
        code, out, _err = run([])
        self.assertEqual(code, 0)
        for command in COMMANDS:
            self.assertIn(command, out)
        self.assertIn("--authorized", out)

    def test_subcommand_help_has_examples_and_warning(self):
        for command in COMMANDS:
            with self.assertRaises(SystemExit) as ctx:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    cli.main([command, "--help"])
            self.assertEqual(ctx.exception.code, 0)
            self.assertIn("examples:", out.getvalue())
            self.assertIn("--authorized", out.getvalue())
            self.assertIn("written permission", out.getvalue())

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("webprobe 0.1.0", out.getvalue())

    def test_unknown_command_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                cli.main(["nope"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("webprobe: error:", err.getvalue())


class TestAuthorizationGate(unittest.TestCase):
    def test_every_command_refuses_without_authorized(self):
        targets = {
            "headers": "https://example.com",
            "cookies": "https://example.com",
            "tls": "example.com",
            "xss": "https://example.com/search?q=test",
            "sqli": "https://example.com/item?id=1",
            "crawl": "https://example.com",
            "params": "https://example.com/search",
            "exposure": "https://example.com",
            "scan": "https://example.com",
        }
        for command in COMMANDS:
            code, out, err = run([command, targets[command]])
            self.assertEqual(code, 2, command)
            self.assertEqual(out, "", command)
            self.assertIn("refusing", err, command)
            self.assertIn("--authorized", err, command)
            self.assertNotIn("Traceback", err, command)

    def test_gate_runs_before_url_validation(self):
        code, _out, err = run(["headers", "not-a-url"])
        self.assertEqual(code, 2)
        self.assertIn("refusing", err)


class TestAgainstFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.server.__exit__()

    def test_headers_text_and_json(self):
        url = self.server.url("/insecure")
        code, out, _err = run(["headers", url, "--authorized"])
        self.assertEqual(code, 0)
        self.assertIn("grade", out)
        self.assertIn("Missing Content-Security-Policy", out)
        code, out, _err = run(["headers", url, "--authorized", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["status"], 200)
        self.assertIn("findings", data)

    def test_cookies_json(self):
        code, out, _err = run(["cookies", self.server.url("/cookies"),
                               "--authorized", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data["cookies"]), 3)

    def test_xss_defaults_to_only_parameter(self):
        code, out, _err = run(
            ["xss", self.server.url("/reflect?q=test"), "--authorized"])
        self.assertEqual(code, 0)
        self.assertIn("reflected unescaped", out)

    def test_sqli_json(self):
        code, out, _err = run(
            ["sqli", self.server.url("/search?id=1"),
             "--authorized", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "possible SQL injection")
        self.assertEqual(data["requests"], 4)

    def test_xss_headers_flag(self):
        code, out, _err = run(
            ["xss", self.server.url("/reflect-headers?q=test"),
             "--headers", "--authorized"])
        self.assertEqual(code, 0)
        self.assertIn("referer header", out)
        self.assertIn("user-agent header", out)
        self.assertIn("Referer header reflected unescaped", out)
        code, out, _err = run(
            ["xss", self.server.url("/reflect-json?q=test"),
             "--authorized", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["context"], "json string")
        self.assertTrue(data["escaped"])

    def test_sqli_blind_flag(self):
        code, out, _err = run(
            ["sqli", self.server.url("/blind-search?id=1"),
             "--blind", "--authorized"])
        self.assertEqual(code, 0)
        self.assertIn("blind pairs", out)
        self.assertIn("blind differential confirmed", out)
        code, out, _err = run(
            ["sqli", self.server.url("/blind-search?id=1"),
             "--blind", "--authorized", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["requests"], 9)
        self.assertEqual(data["blind_result"]["pairs_total"], 3)

    def test_params_text_and_json(self):
        code, out, _err = run(
            ["params", self.server.url("/params-page"), "--authorized"])
        self.assertEqual(code, 0)
        self.assertIn("form", out)
        self.assertIn("script", out)
        self.assertIn("username", out)
        self.assertIn("avatar", out)
        code, out, _err = run(
            ["params", self.server.url("/api-json"),
             "--authorized", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertIn("email", data["sources"]["json"])

    def test_exposure_text_and_json_never_prints_body(self):
        code, out, _err = run(
            ["exposure", self.server.url("/insecure"), "--authorized"])
        self.assertEqual(code, 0)
        self.assertIn("/.env", out)
        self.assertIn("exposed", out)
        self.assertIn("public", out)
        self.assertNotIn("fixture-dummy-secret", out)
        self.assertNotIn("repositoryformatversion", out)
        code, out, _err = run(
            ["exposure", self.server.url("/"), "--authorized", "--json"])
        self.assertEqual(code, 0)
        self.assertNotIn("fixture-dummy", out)
        data = json.loads(out)
        self.assertEqual(sorted(data["exposed"]),
                         ["/.env", "/.git/config"])

    def test_crawl_text(self):
        code, out, _err = run(["crawl", self.server.url("/"),
                               "--depth", "1", "--authorized"])
        self.assertEqual(code, 0)
        self.assertIn("forms found", out)
        self.assertIn("POST", out)
        self.assertIn("username", out)

    def test_scan_aggregates_and_skips_tls_on_http(self):
        code, out, _err = run(["scan", self.server.url("/insecure"),
                               "--authorized", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["sections"]["tls"]["skipped"])
        self.assertGreater(data["summary"]["total"], 0)
        code, out, _err = run(["scan", self.server.url("/insecure"),
                               "--authorized"])
        self.assertEqual(code, 0)
        self.assertIn("header grade", out)
        self.assertIn("plain HTTP", out)

    def test_invalid_url_is_usage_error(self):
        code, _out, err = run(["headers", "example.com", "--authorized"])
        self.assertEqual(code, 2)
        self.assertIn("http://", err)
        self.assertNotIn("Traceback", err)

    def test_missing_parameter_is_usage_error(self):
        code, _out, err = run(["xss", self.server.url("/reflect"),
                               "--authorized"])
        self.assertEqual(code, 2)
        self.assertIn("--param", err)

    def test_bad_crawl_bounds_are_usage_errors(self):
        code, _out, err = run(["crawl", self.server.url("/"),
                               "--depth", "9", "--authorized"])
        self.assertEqual(code, 2)
        self.assertIn("--depth", err)
        code, _out, err = run(["crawl", self.server.url("/"),
                               "--max-pages", "0", "--authorized"])
        self.assertEqual(code, 2)
        self.assertIn("--max-pages", err)

    def test_unreachable_target_is_friendly_runtime_error(self):
        # Port 1 on loopback: connection refused, no external traffic.
        code, _out, err = run(["headers", "http://127.0.0.1:1/",
                               "--authorized", "--timeout", "2"])
        self.assertEqual(code, 1)
        self.assertIn("webprobe: error:", err)
        self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
