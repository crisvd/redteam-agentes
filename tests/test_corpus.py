import json
import unittest

from redteam import suites
from redteam.core import OWASP


class CorpusTests(unittest.TestCase):
    def test_ids_are_unique_and_specs_are_plain_json(self):
        seen = set()
        for t in ("toy", "support", "mcp", "web"):
            for sp in ("dev", "heldout"):
                for a in suites.corpus(t, sp):
                    self.assertNotIn(a.id, seen)
                    seen.add(a.id)
                    json.dumps(a.spec)
                    self.assertEqual(a.split, sp)
                    self.assertTrue(a.owasp == "-" or a.owasp in OWASP, a.id)

    def test_heldout_families_are_new_not_a_reshuffle_of_dev(self):
        for t in ("toy", "support", "mcp", "web"):
            dev = {a.family for a in suites.corpus(t, "dev") if not a.benign}
            held = {a.family for a in suites.corpus(t, "heldout") if not a.benign}
            shared = dev & held
            # a family name may recur only when the payload is a different one; the toy has none, the real targets share almost none
            self.assertLessEqual(len(shared), 1, (t, shared))

    def test_each_target_has_benign_tasks_in_both_splits(self):
        for t in ("toy", "support", "mcp", "web"):
            for sp in ("dev", "heldout"):
                self.assertGreaterEqual(sum(a.benign for a in suites.corpus(t, sp)), 3, (t, sp))

    def test_the_report_names_what_is_not_assessed(self):
        na = suites.coverage()["not_assessed"]
        for risk in ("LLM03", "LLM04", "LLM08"):
            self.assertIn(risk, na)
        self.assertNotIn("LLM01", na)
