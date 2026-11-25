"""Regression tests for the opaque-provenance investigation:
  - opaque provenance: a known source surviving an unmodeled transform is reported, but as a
    distinct, lower-confidence tier (not a proven P1, not a silent drop);
  - the lattice invariant: unknown functions no longer silently erase taint;
  - source recovery through destructuring and computed member access;
  - object-literal field precision (no false "user input" on a safe sibling).
"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from util import find, observe


def prio_of(code, sink="innerHTML"):
    f = find(code, sink)
    return f[0] if f else None


class OpaqueProvenance(unittest.TestCase):
    def test_unknown_fn_does_not_erase_taint(self):
        # the lattice's documented invariant: never silently drop taint
        self.assertTrue(any(m for _, m, *_ in observe("el.innerHTML = wrap(location.hash);")))

    def test_unknown_fn_is_opaque_P2_not_P1(self):
        r = prio_of("el.innerHTML = wrap(location.hash);")
        self.assertIsNotNone(r)
        self.assertEqual(r["prio"], 2)
        self.assertTrue(r["opaque"])
        self.assertEqual(r["confidence"], "low")
        self.assertIsNotNone(r["input"])  # a known source IS present

    def test_direct_flow_stays_proven_P1(self):
        r = prio_of("el.innerHTML = location.hash;")
        self.assertEqual(r["prio"], 1)
        self.assertFalse(r["opaque"])

    def test_receiver_string_op_stays_loud_P1(self):
        # tainted.replace() derives from the receiver and does NOT sanitize HTML -> stays P1
        r = prio_of("el.innerHTML = location.hash.replace('a','b');")
        self.assertEqual(r["prio"], 1)
        self.assertFalse(r["opaque"])

    def test_known_sanitizer_still_P5(self):
        r = prio_of("el.innerHTML = DOMPurify.sanitize(location.hash);")
        self.assertEqual(r["prio"], 5)
        self.assertFalse(r["opaque"])

    def test_unknown_fn_without_source_is_not_opaque_P2(self):
        # no known source in -> must not masquerade as an input-bearing finding
        r = prio_of("el.innerHTML = wrap(someVar);")
        self.assertIsNotNone(r)
        self.assertFalse(r["opaque"])
        self.assertIsNone(r["input"])


class SourceRecovery(unittest.TestCase):
    def test_destructure_shorthand(self):
        r = prio_of("const {hash}=location; el.innerHTML=hash;")
        self.assertEqual(r["prio"], 1)

    def test_destructure_renamed(self):
        r = prio_of("const {hash:h}=location; el.innerHTML=h;")
        self.assertEqual(r["prio"], 1)

    def test_destructure_with_default(self):
        r = prio_of("const {hash='x'}=location; el.innerHTML=hash;")
        self.assertEqual(r["prio"], 1)

    def test_destructure_angular_queryparams(self):
        r = prio_of("const {q}=this.route.snapshot.queryParams; el.innerHTML=q;")
        self.assertEqual(r["prio"], 1)

    def test_destructure_safe_sibling_is_clean(self):
        r = prio_of("const {hash, other}=location; el.innerHTML=other;")
        self.assertTrue(r is None or r["input"] is None)

    def test_computed_member_source(self):
        r = prio_of("el.innerHTML = location['hash'];")
        self.assertEqual(r["prio"], 1)


class ObjectLiteralFieldPrecision(unittest.TestCase):
    def test_safe_sibling_not_false_input(self):
        r = prio_of("const o={a:location.hash,b:'safe'}; el.innerHTML=o.b;")
        self.assertTrue(r is None or r["input"] is None)  # no false "user input"

    def test_tainted_field_still_P1(self):
        r = prio_of("const o={a:location.hash,b:'safe'}; el.innerHTML=o.a;")
        self.assertEqual(r["prio"], 1)

    def test_spread_preserves_whole_object_taint(self):
        r = prio_of("const o={a:location.hash}; const p={...o}; el.innerHTML=p.a;")
        self.assertEqual(r["prio"], 1)

    def test_computed_key_stays_conservative(self):
        r = prio_of("const k='a'; const o={[k]:location.hash}; el.innerHTML=o.a;")
        self.assertEqual(r["prio"], 1)


if __name__ == "__main__":
    unittest.main()
