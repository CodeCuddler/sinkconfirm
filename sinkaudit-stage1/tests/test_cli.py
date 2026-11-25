"""Determinism + CLI integration: byte-identical reports, probe mode, exit codes, SARIF, query."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RUN = os.path.join(ROOT, "sinkaudit.py")

SAMPLE = {
    "app.js": "var q=location.hash.slice(1);\nfunction render(p){document.getElementById('o').innerHTML=p}\n"
              "render(q);\nvar s=DOMPurify.sanitize(location.search);\ndocument.body.innerHTML=s;\n"
              "fetch('/api/v1/user?x='+q);\n",
    "vendor/jquery.plugin.js": "jQuery.fn.jquery='3.6.0';\n$('#x').html(location.hash);\n",
}


def write_site(d):
    for rel, content in SAMPLE.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p) or d, exist_ok=True)
        with open(p, "w") as f:
            f.write(content)


def run(*args):
    return subprocess.run([sys.executable, RUN, *args], capture_output=True, text=True)


class Determinism(unittest.TestCase):
    def test_byte_identical_repeat_and_parallel(self):
        with tempfile.TemporaryDirectory() as d:
            site = os.path.join(d, "site"); os.makedirs(site)
            write_site(site)
            o1, o2, o3 = (os.path.join(d, x) for x in ("o1", "o2", "o3"))
            run(site, "-o", o1, "--sarif", "--ci-summary", "--lane", "all")
            run(site, "-o", o2, "--sarif", "--ci-summary", "--lane", "all")
            run(site, "-o", o3, "--sarif", "--ci-summary", "--lane", "all", "-j", "2")
            for name in ("findings.jsonl", "summary.txt", "index.txt", "findings.sarif",
                         "touchpoints.txt", "probe.txt"):
                a = open(os.path.join(o1, name), "rb").read()
                b = open(os.path.join(o2, name), "rb").read()
                c = open(os.path.join(o3, name), "rb").read()
                self.assertEqual(a, b, f"{name} not stable across repeat runs")
                self.assertEqual(a, c, f"{name} not stable serial-vs-parallel")


class CliModes(unittest.TestCase):
    def test_probe_only(self):
        with tempfile.TemporaryDirectory() as d:
            site = os.path.join(d, "site"); os.makedirs(site); write_site(site)
            out = os.path.join(d, "out")
            r = run(site, "-o", out, "--probe")
            self.assertEqual(r.returncode, 0)
            self.assertTrue(os.path.exists(os.path.join(out, "probe.txt")))
            self.assertFalse(os.path.exists(os.path.join(out, "findings.jsonl")))

    def test_fail_on_priority_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            site = os.path.join(d, "site"); os.makedirs(site); write_site(site)
            out = os.path.join(d, "out")
            r = run(site, "-o", out, "--lane", "all", "--fail-on-priority", "1")
            self.assertEqual(r.returncode, 1)

    def test_sarif_is_valid(self):
        with tempfile.TemporaryDirectory() as d:
            site = os.path.join(d, "site"); os.makedirs(site); write_site(site)
            out = os.path.join(d, "out")
            run(site, "-o", out, "--sarif", "--lane", "all")
            doc = json.load(open(os.path.join(out, "findings.sarif")))
            self.assertEqual(doc["version"], "2.1.0")
            self.assertTrue(doc["runs"][0]["results"])

    def test_query_filters(self):
        with tempfile.TemporaryDirectory() as d:
            site = os.path.join(d, "site"); os.makedirs(site); write_site(site)
            out = os.path.join(d, "out")
            run(site, "-o", out, "--lane", "all")
            r = run("--query", out, "--prio", "1", "--type", "finding")
            self.assertEqual(r.returncode, 0)
            self.assertIn("match(es)", r.stdout)
            # confidence filter
            r2 = run("--query", out, "--confidence", "high", "--type", "finding")
            self.assertEqual(r2.returncode, 0)

    def test_engine_info(self):
        r = run("--engine-info")
        self.assertIn("ast-flow", r.stdout)


if __name__ == "__main__":
    unittest.main()
