"""Stage-1 hand-off package (candidates.jsonl) contract tests.

The hand-off must: carry the four non-collapsible epistemic labels; never assert a verdict;
never go silent when a path it was modelling hits an unmodelled construct; and enrich opaque /
source-lost candidates with the nearest recoverable facts.
"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from util import records
from sinkaudit.report import build_candidates, HANDOFF_SCHEMA_VERSION

EVIDENCE = {"static_fully_modeled", "static_opaque", "static_source_lost", "static_sink_only"}
OPACITY = {"fully_modeled", "opaque_transform", "source_lost", "none"}
REQUIRED = {"schema_version", "candidate_id", "engine", "engine_version", "verification_status",
            "evidence_kind", "opacity", "opacity_detail", "sink", "source", "path", "impact",
            "confidence", "framework_context", "suggested_injection", "touchpoint_ids",
            "verification_readiness"}


def cands(code):
    f, _ = records(code)
    c, _tp = build_candidates(f, [])
    return c


class SchemaContract(unittest.TestCase):
    def test_required_fields_and_labels(self):
        for code in ["el.innerHTML = location.hash;",
                     "el.innerHTML = wrap(location.hash);",
                     "el.innerHTML = makeStuff();"]:
            for c in cands(code):
                self.assertTrue(REQUIRED <= set(c), f"missing fields: {REQUIRED - set(c)}")
                self.assertEqual(c["schema_version"], HANDOFF_SCHEMA_VERSION)
                self.assertEqual(c["verification_status"], "unverified")
                self.assertIn(c["evidence_kind"], EVIDENCE)
                self.assertIn(c["opacity"], OPACITY)

    def test_never_asserts_a_verdict(self):
        import json
        for code in ["el.innerHTML = location.hash;", "el.innerHTML = wrap(location.hash);"]:
            blob = json.dumps(cands(code)).lower()
            for banned in ("confirmed", "refuted", "exploitable", "proven vuln", "vulnerability found"):
                self.assertNotIn(banned, blob)


class EpistemicDistinctions(unittest.TestCase):
    def test_fully_modeled(self):
        c = cands("el.innerHTML = location.hash;")[0]
        self.assertEqual(c["opacity"], "fully_modeled")
        self.assertEqual(c["evidence_kind"], "static_fully_modeled")
        self.assertIsNotNone(c["source"])
        self.assertFalse(c["opacity_detail"]["lost"])

    def test_opaque_names_the_transform(self):
        c = cands("el.innerHTML = wrap(location.hash);")[0]
        self.assertEqual(c["opacity"], "opaque_transform")
        self.assertEqual(c["evidence_kind"], "static_opaque")
        self.assertIn("wrap", c["opacity_detail"]["transforms"])
        self.assertTrue(c["opacity_detail"]["lost"])

    def test_source_lost_recovers_nearby_http(self):
        # a dynamic value reaches the sink; an HTTP call is visible in the same function
        code = ("function load(){ this.http.get('/api/x').subscribe((data) => "
                "{ el.innerHTML = data.field; }); }")
        cs = cands(code)
        sink = [c for c in cs if "innerHTML" in c["sink"]["label"]]
        self.assertTrue(sink)
        c = sink[0]
        self.assertIn(c["opacity"], ("source_lost", "none"))
        # the subscribe/http call should be recovered as a nearest fact
        rec = c["opacity_detail"].get("nearest_recoverable_facts", {})
        self.assertTrue(rec.get("http_calls"), "expected an http call to be recovered in scope")

    def test_sink_only_when_nothing_inputish(self):
        c = cands("el.innerHTML = computePure();")[0]
        self.assertEqual(c["opacity"], "none")
        self.assertEqual(c["evidence_kind"], "static_sink_only")


class NoSilentDrop(unittest.TestCase):
    """The core contract: an unmodelled construct on a tainted path must surface a candidate,
    never disappear."""
    def test_opaque_transform_not_silent(self):
        self.assertTrue(any(c["opacity"] == "opaque_transform"
                            for c in cands("el.innerHTML = JSON.parse(wrap(location.hash));")))

    def test_dynamic_value_not_silent(self):
        # container round-trip loses the source but must still emit a candidate at the sink
        code = "const a=[]; a.push(location.hash); el.innerHTML = a[0];"
        self.assertTrue(cands(code), "a dynamic value reaching a sink must still be a candidate")


if __name__ == "__main__":
    unittest.main()
