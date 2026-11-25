"""Report model: verdict/tier rules, set grouping, stable-ID survival, ledger math."""
import unittest
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from util import records, find, fresh_tables
from sinkaudit.report import verdict, classify, group_sets
from sinkaudit.model import mkguard


class VerdictRules(unittest.TestCase):
    def test_no_guard_unsanitized(self):
        self.assertEqual(verdict([], frozenset({"html"})), "UNSANITIZED")

    def test_strong_right_context_sanitized(self):
        g = mkguard("x", "sanitizer", {"html"}, "strong")
        self.assertEqual(verdict([g], frozenset({"html"})), "SANITIZED")

    def test_strong_wrong_context_mismatch(self):
        g = mkguard("x", "sanitizer", {"url"}, "strong")
        self.assertEqual(verdict([g], frozenset({"html"})), "MISMATCH")

    def test_weak_right_context_partial(self):
        g = mkguard("x", "sanitizer", {"html"}, "weak")
        self.assertEqual(verdict([g], frozenset({"html"})), "PARTIAL")

    def test_empty_context_guard_is_ineffective(self):
        g = mkguard("trim", "sanitizer", set(), "weak")
        self.assertEqual(verdict([g], frozenset({"html"})), "UNSANITIZED")


class TierRules(unittest.TestCase):
    def test_p1_input_high_unguarded(self):
        self.assertEqual(classify("UNSANITIZED", True, "high"), 1)

    def test_p2_input_lowimpact(self):
        self.assertEqual(classify("UNSANITIZED", True, "medium"), 2)

    def test_p2_input_high_weakguard(self):
        self.assertEqual(classify("PARTIAL", True, "high"), 2)

    def test_p3_no_input_high(self):
        self.assertEqual(classify("UNSANITIZED", False, "high"), 3)

    def test_p5_sanitized(self):
        self.assertEqual(classify("SANITIZED", True, "critical"), 5)


class StableIds(unittest.TestCase):
    def test_id_survives_unrelated_edit(self):
        base = "el.innerHTML = location.hash;\n"
        f1, _ = records(base)
        # add an unrelated line AFTER the finding; the finding's id should not change
        f2, _ = records("var unrelated = 1;\n" + base + "console.log('x');\n")
        id1 = f1[0]["id"]
        ids2 = {r["id"] for r in f2}
        self.assertIn(id1, ids2)

    def test_distinct_sinks_distinct_ids(self):
        f, _ = records("el.innerHTML=location.hash; eval(location.search);")
        self.assertEqual(len({r["id"] for r in f}), 2)


class LedgerMath(unittest.TestCase):
    def test_every_finding_has_a_set(self):
        f, _ = records("el.innerHTML=location.hash; eval(location.search); document.write(document.cookie);")
        self.assertTrue(all(r["set"] for r in f))
        sets = group_sets(f)
        total = sum(len(s["members"]) for s in sets)
        self.assertEqual(total, len(f))


class InputInventory(unittest.TestCase):
    def test_input_reaches_links_finding(self):
        f, i = records("var x=location.hash; el.innerHTML=x; eval(x);")
        hash_inputs = [r for r in i if r["label"] == "location.hash"]
        self.assertEqual(len(hash_inputs), 1)
        self.assertEqual(len(hash_inputs[0]["reaches"]), 2)   # innerHTML + eval


if __name__ == "__main__":
    unittest.main()
