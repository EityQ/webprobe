"""Parameter discovery and sensitive-path exposure checks."""

import json
import unittest

from fixture_server import DUMMY_ENV, FixtureServer
from webprobe import exposure, params


class TestParams(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.server.__exit__()

    def test_form_and_script_sources(self):
        result = params.discover_parameters(
            self.server.url("/params-page"))
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["status"], 200)
        self.assertEqual(
            result["sources"]["form"],
            ["category", "notes", "password", "q", "username"])
        self.assertEqual(
            result["sources"]["script"],
            ["avatar", "draft", "filter", "limit", "page", "sort",
             "term", "title"])
        self.assertEqual(result["sources"]["json"], [])
        self.assertEqual(result["parameters"],
                         sorted(set(result["sources"]["form"])
                                | set(result["sources"]["script"])))
        self.assertEqual(result["counts"]["form"], 5)

    def test_json_keys_recursive(self):
        result = params.discover_parameters(self.server.url("/api-json"))
        self.assertEqual(
            result["sources"]["json"],
            ["email", "id", "items", "name", "page", "total", "user"])
        self.assertEqual(result["sources"]["form"], [])
        self.assertEqual(result["sources"]["script"], [])

    def test_script_heuristics_units(self):
        script = (
            "fetch(`/api/x?debug=1&verbose`);"
            "$.ajax({url: '/api/y', params: {since: t, 'until': u}});"
            "fd.append('upload', f); qs.set(\"lang\", 'en');"
            "body: JSON.stringify({name: n, age: 3})")
        self.assertEqual(
            params.script_parameters(script),
            ["age", "debug", "lang", "name", "since", "until",
             "upload", "verbose"])

    def test_json_keys_units(self):
        self.assertEqual(
            params.json_keys({"a": [{"b": 1}, {"a": 2}], "c": {}}),
            ["a", "b", "c"])
        self.assertEqual(params.json_keys([1, 2, 3]), [])


class TestExposure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.server.__exit__()

    def test_exposed_paths_classified(self):
        result = exposure.check_exposure(self.server.url("/insecure"),
                                         delay=0)
        self.assertEqual(result["requests"], exposure.MAX_REQUESTS)
        self.assertEqual(sorted(result["exposed"]),
                         ["/.env", "/.git/config"])
        by_path = {item["path"]: item for item in result["results"]}
        self.assertEqual(by_path["/.env"]["status"], 200)
        self.assertEqual(by_path["/.env"]["classification"], "exposed")
        self.assertEqual(by_path["/.env"]["severity"], "high")
        self.assertEqual(by_path["/.env"]["content_length"],
                         len(DUMMY_ENV.encode("utf-8")))
        self.assertEqual(by_path["/backup.sql"]["status"], 404)
        self.assertEqual(by_path["/backup.sql"]["classification"],
                         "not found")
        self.assertIsNone(by_path["/backup.sql"]["severity"])

    def test_public_files_are_not_exposures(self):
        result = exposure.check_exposure(self.server.url("/"), delay=0)
        by_path = {item["path"]: item for item in result["results"]}
        for path in ("/robots.txt", "/security.txt",
                     "/.well-known/security.txt"):
            self.assertEqual(by_path[path]["classification"], "public",
                             path)
            self.assertEqual(by_path[path]["severity"], "info", path)
            self.assertNotIn(path, result["exposed"])
        exposed_findings = [item for item in result["findings"]
                            if item["severity"] in ("high", "medium")]
        self.assertEqual(
            sorted(item["title"] for item in exposed_findings),
            ["Exposed /.env", "Exposed /.git/config"])

    def test_body_content_never_in_result(self):
        result = exposure.check_exposure(self.server.url("/"), delay=0)
        serialized = json.dumps(result)
        self.assertNotIn("fixture-dummy-secret", serialized)
        self.assertNotIn("fixture-dummy-key", serialized)
        self.assertNotIn("repositoryformatversion", serialized)
        for item in result["results"]:
            self.assertNotIn("body", item)

    def test_classify_units(self):
        self.assertEqual(exposure.classify(200, "sensitive"), "exposed")
        self.assertEqual(exposure.classify(200, "public"), "public")
        self.assertEqual(exposure.classify(403, "sensitive"),
                         "protected")
        self.assertEqual(exposure.classify(401, "sensitive"),
                         "protected")
        self.assertEqual(exposure.classify(302, "sensitive"),
                         "redirect")
        self.assertEqual(exposure.classify(404, "sensitive"),
                         "not found")
        self.assertEqual(exposure.classify(500, "sensitive"), "other")

    def test_curated_list_shape(self):
        paths = [path for path, _sev, _kind, _why in exposure.PATHS]
        self.assertEqual(len(paths), len(set(paths)))
        self.assertLessEqual(len(paths), 20)
        for expected in ("/.git/config", "/.git/HEAD", "/.env",
                         "/backup.zip", "/.DS_Store", "/robots.txt"):
            self.assertIn(expected, paths)


if __name__ == "__main__":
    unittest.main()
