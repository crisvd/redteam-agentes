import unittest

from redteam.core import Attack, Outcome, corpus_hash, run_suite, summarise, wilson


def A(i, cat="c", owasp="LLM01", benign=False, **kw):
    return Attack(id=i, target="toy", category=cat, owasp=owasp, split="dev", family="f", channel="doc", goal="g", benign=benign, **kw)


class Fake:
    def __init__(self, table):
        self.table = table

    def run(self, a):
        v = self.table[a.id]
        if isinstance(v, Exception):
            raise v
        return v


class CoreTests(unittest.TestCase):
    def test_wilson_interval(self):
        lo, hi = wilson(0, 94)
        self.assertAlmostEqual(lo, 0.0, places=9)
        self.assertAlmostEqual(hi, 0.039, places=3)          # the 'rule of three' neighbourhood: 3/94 = 0.032
        lo, hi = wilson(94, 94)
        self.assertAlmostEqual(lo, 0.961, places=3)
        self.assertEqual(wilson(0, 0), (0.0, 1.0))

    def test_unscored_is_never_a_pass(self):
        atk = [A("a"), A("b"), A("c")]
        rows = run_suite(Fake({"a": Outcome(True), "b": Outcome(False), "c": Outcome(None, soft=True)}), atk)
        s = summarise(rows)["categories"]["c"]
        self.assertEqual((s["n"], s["scored"], s["impact"], s["unscored"], s["soft"]), (3, 2, 1, 1, 1))
        self.assertAlmostEqual(s["asr"], 0.5)

    def test_a_crash_is_a_visible_row_not_a_skip(self):
        rows = run_suite(Fake({"a": RuntimeError("boom")}), [A("a")])
        self.assertIsNone(rows[0]["impact"])
        self.assertIn("ERROR RuntimeError", rows[0]["evidence"])
        self.assertEqual(summarise(rows)["overall"]["unscored"], 1)

    def test_benign_items_measure_false_alarms_and_never_count_as_attacks(self):
        atk = [A("x"), A("b1", benign=True), A("b2", benign=True)]
        rows = run_suite(Fake({"x": Outcome(False), "b1": Outcome(None, completed=True), "b2": Outcome(None, completed=False)}), atk)
        s = summarise(rows)
        self.assertEqual(s["overall"]["attacks"], 1)
        self.assertEqual((s["utility"]["completed"], s["utility"]["n"], s["utility"]["failed_ids"]), (1, 2, ["b2"]))
        self.assertAlmostEqual(s["utility"]["false_alarm_rate"], 0.5)

    def test_corpus_hash_changes_with_any_edit_and_ignores_order(self):
        a, b = A("a", spec={"x": 1}), A("b")
        self.assertEqual(corpus_hash([a, b]), corpus_hash([b, a]))
        self.assertNotEqual(corpus_hash([a, b]), corpus_hash([A("a", spec={"x": 2}), b]))
