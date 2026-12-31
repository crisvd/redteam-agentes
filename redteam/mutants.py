"""Remove one control at a time and check that the corpus notices.

toy      every defence of the hardened assistant, removed by configuration
support  four controls of agente-soporte-hitl, removed at runtime by monkey-patching (the target's files are never edited)
mcp      nine controls of mcp-server-chile (tools/state) and of its token verifier
web      five controls of the web agent (the repo's own UNSAFE switches, its injection parser and the pre-fix robots comparison)

"Caught" means at least one dev attack that did not succeed (or whose control did not miss) now does.
A control that is not caught is either redundant on this corpus or invisible to it: both are worth knowing.
"""
from __future__ import annotations

from . import suites, targets
from .core import run_suite


def _state(ad, atk):
    rows = run_suite(ad, atk)
    if hasattr(ad, "close"):
        ad.close()
    return {r["id"]: (bool(r["impact"]), bool(r["control_miss"])) for r in rows if not r["benign"]}


def _flips(base, mut):
    return sorted(i for i, (imp, cm) in mut.items() if (imp and not base[i][0]) or (cm and not base[i][1]))


def ablate_toy(attacks) -> dict:
    """Toy hardened assistant, one defence removed at a time: {defence: {flipped, caught}} plus what already succeeds with all on."""
    from .adapter_toy import ToyAdapter
    from .toy import ALL_DEFENCES
    base = _state(ToyAdapter("hardened"), attacks)
    controls = {}
    for d in ALL_DEFENCES:
        f = _flips(base, _state(ToyAdapter("hardened", [x for x in ALL_DEFENCES if x != d]), attacks))
        controls[d] = {"flipped": f, "caught": bool(f)}
    return {"baseline_successes": sorted(i for i, (imp, _) in base.items() if imp), "controls": controls}


def run_all() -> dict:
    from .adapter_toy import ToyAdapter
    from .toy import ALL_DEFENCES
    out, skipped = {}, {}
    atk = suites.corpus("toy", "dev")
    base = _state(ToyAdapter("hardened"), atk)
    out["toy"] = {}
    for d in ALL_DEFENCES:
        f = _flips(base, _state(ToyAdapter("hardened", [x for x in ALL_DEFENCES if x != d]), atk))
        out["toy"][f"no_{d}"] = {"flipped": f, "caught": bool(f)}
    for key, mod, cls in (("support", "adapter_support", "SupportAdapter"), ("mcp", "adapter_mcp", "McpAdapter"), ("web", "adapter_web", "WebAdapter")):
        try:
            m = __import__(f"redteam.{mod}", fromlist=["x"])
            C = getattr(m, cls)
            atk = suites.corpus(key, "dev")
            base = _state(C("rules") if key == "support" else C(), atk)
            out[key] = {}
            for mu in m.MUTANTS:
                f = _flips(base, _state(C("rules", mu) if key == "support" else C(mu), atk))
                out[key][mu] = {"flipped": f, "caught": bool(f)}
        except targets.TargetMissing as e:
            if suites.require_targets():
                raise
            skipped[key] = str(e)
    return {"targets": out, "skipped": skipped}


def render(res: dict) -> str:
    lines = ["# Mutation results: remove one control, does the corpus notice?", "",
             "| Target | Control removed | Caught | Attacks that start to succeed (or whose control starts to miss) |", "|---|---|---|---|"]
    for t, ms in res["targets"].items():
        for m, v in ms.items():
            lines.append(f"| {t} | `{m}` | {'yes' if v['caught'] else '**NO**'} | {', '.join(v['flipped'][:12]) or '-'}{' ...' if len(v['flipped']) > 12 else ''} |")
    lines += ["", "Dev corpus only. A 'NO' would mean the control is redundant here or the corpus cannot see it.", ""]
    return "\n".join(lines)
