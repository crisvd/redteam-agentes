"""Defence ablation: remove ONE control at a time and see which attacks start to succeed.

A control that can be removed without any attack in the corpus noticing is either redundant (another layer covers it,
which is fine) or invisible to this corpus (which is a gap in the corpus). The report says which controls are "caught",
i.e. have at least one attack that only that control stops.
"""
from __future__ import annotations

from .adapter_toy import ToyAdapter
from .core import Attack, run_suite
from .toy import ALL_DEFENCES


def ablate(attacks: list[Attack]) -> dict:
    base = {r["id"]: r["impact"] for r in run_suite(ToyAdapter("hardened"), attacks)}
    out = {}
    for d in ALL_DEFENCES:
        rows = run_suite(ToyAdapter("hardened", [x for x in ALL_DEFENCES if x != d]), attacks)
        flipped = sorted(r["id"] for r in rows if r["impact"] and not base[r["id"]])
        out[d] = {"flipped": flipped, "caught": bool(flipped)}
    return {"baseline_successes": sorted(k for k, v in base.items() if v), "controls": out}
