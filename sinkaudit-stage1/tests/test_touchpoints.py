"""Touchpoints classification + manifest format (byte-compatibility with liveprobe.py)."""
import unittest
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from util import fresh_tables
from sinkaudit.parser import make_source
from sinkaudit.touchpoints import (classify_touchpoint, collect_touchpoints, build_touchpoints,
                                    render_touchpoints_txt)


class Classify(unittest.TestCase):
    def test_endpoint(self):
        self.assertEqual(classify_touchpoint("/api/v1/users"), ("endpoint", True))

    def test_plain_path(self):
        self.assertEqual(classify_touchpoint("/about/team"), ("path", True))

    def test_asset(self):
        self.assertEqual(classify_touchpoint("/static/app.js"), ("asset", True))

    def test_cross_origin(self):
        self.assertEqual(classify_touchpoint("https://other.example.com/api"), ("endpoint", False))

    def test_proto_relative(self):
        k, same = classify_touchpoint("//cdn.example.com/lib.js")
        self.assertFalse(same)

    def test_namespace_host_ignored(self):
        self.assertIsNone(classify_touchpoint("http://www.w3.org/2000/svg"))

    def test_query_endpoint(self):
        self.assertEqual(classify_touchpoint("/api/search?q=")[0], "endpoint")

    def test_not_a_path(self):
        self.assertIsNone(classify_touchpoint("just a sentence"))


class Collect(unittest.TestCase):
    def setUp(self):
        fresh_tables()

    def test_finds_literals_from_strings_only(self):
        # the /api/... inside a comment must NOT be collected (AST skips comments)
        code = "// see /api/secret/comment\nfetch('/api/v1/real');"
        s = make_source("a.js", code)
        tps = collect_touchpoints(s)
        paths = {t["path"] for t in tps}
        self.assertIn("/api/v1/real", paths)
        self.assertNotIn("/api/secret/comment", paths)


class Manifest(unittest.TestCase):
    def setUp(self):
        fresh_tables()

    def test_txt_omits_assets_and_cross_origin(self):
        code = "fetch('/api/v1/u'); load('/static/x.png'); go('https://ext.example.com/api');"
        s = make_source("a.js", code)

        class Side:
            label = "A"
            touchpoints = collect_touchpoints(s)
        recs = build_touchpoints([Side])
        txt = render_touchpoints_txt(recs)
        lines = [l for l in txt.splitlines() if l and not l.startswith("#")]
        self.assertIn("/api/v1/u", lines)
        self.assertNotIn("/static/x.png", lines)      # asset omitted
        self.assertNotIn("https://ext.example.com/api", lines)  # cross-origin omitted

    def test_txt_lines_are_bare_paths(self):
        code = "fetch('/api/v1/u');"
        s = make_source("a.js", code)

        class Side:
            label = "A"
            touchpoints = collect_touchpoints(s)
        txt = render_touchpoints_txt(build_touchpoints([Side]))
        for l in txt.splitlines():
            if l and not l.startswith("#"):
                self.assertTrue(l.startswith("/"))
                self.assertNotIn(" ", l)   # no inline comment on a path line


if __name__ == "__main__":
    unittest.main()
