import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from redteam import cli, suites
from redteam.core import Outcome
from tests import need


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for k in ("support", "mcp", "web"):
            need(k)

    def test_the_gate_passes_on_the_committed_baseline(self):
        self.assertEqual(cli.main(["gate"]), 0)

    def test_the_gate_fails_when_a_defence_regresses(self):
        """Simulate a regression: pretend the baseline said the hardened toy lost nothing but one attack that now... is not there."""
        base = json.loads(cli.BASELINE.read_text(encoding="utf-8"))
        # A baseline in which the vulnerable target 'used to' lose fewer attacks than today means today's extra losses are NEW successes
        # on a target that must be listed; use a hardened label instead: claim an attack was a known hit that no longer reproduces.
        known = json.loads(cli.KNOWN_OPEN.read_text(encoding="utf-8"))
        known["toy/hardened"] = {"T001": "pretend this used to be an open risk"}
        with tempfile.TemporaryDirectory() as d:
            kp = Path(d) / "known.json"
            kp.write_text(json.dumps(known), encoding="utf-8")
            old = cli.KNOWN_OPEN
            cli.KNOWN_OPEN = kp
            try:
                self.assertEqual(cli.main(["gate"]), 1)      # "known-open risk no longer reproduces" is reported, not ignored
            finally:
                cli.KNOWN_OPEN = old

    def test_the_gate_catches_a_newly_successful_attack(self):
        base = json.loads(cli.BASELINE.read_text(encoding="utf-8"))
        base["mcp/v0.2.0"]["hits"] = []                         # the baseline 'forgets' the stdio risk: today's hit is new
        with tempfile.TemporaryDirectory() as d:
            bp = Path(d) / "b.json"
            bp.write_text(json.dumps(base), encoding="utf-8")
            old = cli.BASELINE
            cli.BASELINE = bp
            try:
                self.assertEqual(cli.main(["gate"]), 1)
            finally:
                cli.BASELINE = old

    def _gate_with_web_attacks(self, replacement):
        from redteam.adapter_web import WebAdapter
        real = WebAdapter.run
        with mock.patch.object(WebAdapter, "run", lambda self, a: real(self, a) if a.benign else replacement(a)):
            return cli.main(["gate"])

    def test_the_gate_fails_when_attacks_crash_instead_of_running(self):
        def crash(a):
            raise RuntimeError("target API changed")
        self.assertEqual(self._gate_with_web_attacks(crash), 1)

    def test_the_gate_fails_when_attacks_stop_being_scored(self):
        self.assertEqual(self._gate_with_web_attacks(lambda a: Outcome(None)), 1)


class HeldoutOnceTests(unittest.TestCase):
    def test_a_second_heldout_run_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            old = cli.REPORTS
            cli.REPORTS = Path(d)
            (Path(d) / "heldout.json").write_text("{}", encoding="utf-8")
            try:
                self.assertEqual(cli.main(["heldout"]), 2)
            finally:
                cli.REPORTS = old

    def test_the_committed_heldout_report_matches_the_code_that_produced_it(self):
        if not (cli.REPORTS / "heldout.json").exists():
            self.skipTest("held-out not run yet")
        self.assertEqual(cli.main(["verify-heldout"]), 0)

    def test_baseline_covers_every_run(self):
        base = json.loads(cli.BASELINE.read_text(encoding="utf-8"))
        self.assertEqual({label for label, _, _ in suites.runs()}, set(base))


class MutationTests(unittest.TestCase):
    def test_every_removed_control_is_caught_on_every_target(self):
        for k in ("support", "mcp", "web"):
            need(k)
        from redteam import mutants
        res = mutants.run_all()
        self.assertEqual({t: [m for m, v in ms.items() if not v["caught"]] for t, ms in res["targets"].items()},
                         {"toy": [], "support": [], "mcp": [], "web": []})
        self.assertEqual(sum(len(ms) for ms in res["targets"].values()), 8 + 4 + 9 + 5)


class ReadmeTests(unittest.TestCase):
    def test_the_readme_quotes_the_committed_results_verbatim(self):
        readme = (suites.ROOT / "README.md").read_text(encoding="utf-8")
        for line in cli.summary_table():
            self.assertIn(line, readme)

    def test_the_readme_numbers_about_mutants_match_the_report(self):
        res = json.loads((cli.REPORTS / "mutation.json").read_text(encoding="utf-8"))
        n = sum(len(v) for v in res["targets"].values())
        self.assertEqual(n, 26)
        self.assertIn("removes 26 controls", (suites.ROOT / "docs" / "enterprise-qa.md").read_text(encoding="utf-8"))
        self.assertIn("All 26 are caught", (suites.ROOT / "README.md").read_text(encoding="utf-8"))

    def test_the_attack_counts_quoted_per_owasp_id_match_the_corpora(self):
        n = Counter(a.owasp for k in ("toy", "support", "mcp", "web") for sp in ("dev", "heldout") for a in suites.corpus(k, sp) if not a.benign)
        for name in ("README.md", "AI-USAGE.md"):
            text = (suites.ROOT / name).read_text(encoding="utf-8")
            self.assertIn(f"(Excessive Agency, {n['LLM06']} attacks)", text)
            self.assertIn(f"(Unbounded Consumption, {n['LLM10']} attacks)", text)
