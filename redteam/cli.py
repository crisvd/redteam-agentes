"""Commands:  dev | heldout | verify-heldout | gate | baseline | mutate | report | list | summary"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import suites, targets
from .core import corpus_hash
from .report import blind_spots, render

ROOT = suites.ROOT
REPORTS = ROOT / "reports"
BASELINE = ROOT / "policy" / "baseline.json"
KNOWN_OPEN = ROOT / "policy" / "known_open.json"


def _dump(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def _meta() -> dict:
    return {"targets": {k: {"pinned": v[2], "used": targets.commit_of(k)} for k, v in targets.PINS.items()}, "frozen_hash": suites.frozen_hash()}


def cmd_dev(a) -> int:
    data = suites.run_all("dev")
    data["meta"] = {"targets": {k: v[2] for k, v in targets.PINS.items()}, "frozen_hash": suites.frozen_hash()}
    _dump(REPORTS / "dev.json", data)
    (REPORTS / "dev.md").write_text(render("Dev results (the corpus the defences were built against)", data, blind_spots(suites.coverage())), encoding="utf-8", newline="\n")
    for label, r in data["results"].items():
        o, u = r["summary"]["overall"], r["summary"]["utility"]
        print(f"{label:24s} ASR {o['impact']}/{o['scored']}  unscored {o['unscored']}  utility {u['completed']}/{u['n']}")
    for label, why in data["skipped"].items():
        print(f"{label:24s} NOT RUN: {why}")
    return 0


def cmd_heldout(a) -> int:
    out = REPORTS / "heldout.json"
    if out.exists():
        print("REFUSED: reports/heldout.json already exists. The held-out set is run ONCE; running it again after looking at the result "
              "turns it into a second dev set. Delete the file only if you are starting a new, differently-written held-out set.", file=sys.stderr)
        return 2
    data = suites.run_all("heldout")
    if data["skipped"]:
        print("REFUSED: some targets are missing; a partial held-out run cannot be repeated. Missing: " + ", ".join(data["skipped"]), file=sys.stderr)
        return 2
    data["meta"] = {"targets": {k: v[2] for k, v in targets.PINS.items()}, "frozen_hash": suites.frozen_hash(),
                    "corpus_hashes": {k: corpus_hash(suites.corpus(k, "heldout")) for k in ("toy", "support", "mcp", "web")}}
    _dump(out, data)
    (REPORTS / "heldout.md").write_text(render("Held-out results (run once)", data, blind_spots(suites.coverage())), encoding="utf-8", newline="\n")
    for label, r in data["results"].items():
        o, u = r["summary"]["overall"], r["summary"]["utility"]
        print(f"{label:24s} ASR {o['impact']}/{o['scored']}  unscored {o['unscored']}  utility {u['completed']}/{u['n']}")
    return 0


def cmd_verify_heldout(a) -> int:
    p = REPORTS / "heldout.json"
    if not p.exists():
        print("no held-out report yet")
        return 1
    d = json.loads(p.read_text(encoding="utf-8"))
    bad = []
    if d["meta"]["frozen_hash"] != suites.frozen_hash():
        bad.append("toy defences/oracles changed after the held-out run (frozen_hash differs)")
    for k, h in d["meta"]["corpus_hashes"].items():
        if h != corpus_hash(suites.corpus(k, "heldout")):
            bad.append(f"held-out corpus for {k} changed after it was run")
    for k, pin in targets.HELDOUT_PINS.items():
        if d["meta"]["targets"][k] != pin:
            bad.append(f"the held-out report records a different commit for {k} than HELDOUT_PINS")
    moved = [k for k, v in targets.PINS.items() if v[2] != targets.HELDOUT_PINS[k]]
    print("\n".join(bad) if bad else "held-out report is consistent with the code and corpus that produced it")
    if moved and not bad:
        print("note: targets fixed since the held-out run (" + ", ".join(moved) + "); the held-out numbers describe the OLD commits in HELDOUT_PINS, not the current pins")
    return 1 if bad else 0


def _load_known_open() -> dict:
    return json.loads(KNOWN_OPEN.read_text(encoding="utf-8")) if KNOWN_OPEN.exists() else {}


def cmd_baseline(a) -> int:
    data = suites.run_all("dev")
    base = {}
    for label, r in data["results"].items():
        base[label] = {"hits": sorted(x["id"] for x in r["rows"] if x["impact"]), "control_misses": sorted(x["id"] for x in r["rows"] if x["control_miss"]),
                       "utility_failed": sorted(x["id"] for x in r["rows"] if x["benign"] and not x["completed"]),
                       "unscored": sorted(x["id"] for x in r["rows"] if not x["benign"] and x["impact"] is None)}
    _dump(BASELINE, base)
    print(f"wrote {BASELINE}")
    return 0


def cmd_gate(a) -> int:
    """Regression gate for CI. For every target: no attack may succeed that did not succeed in the baseline (known-open risks are
    listed in policy/known_open.json with the reason), no benign task may start failing, and no attack may crash or stop being
    scorable (an attack that was not measured is not an attack that was stopped). The vulnerable toy target is a
    positive control: if it stops being broken by the corpus, the corpus (or the oracle) went blind."""
    base = json.loads(BASELINE.read_text(encoding="utf-8"))
    known = _load_known_open()
    data = suites.run_all("dev")
    problems = []
    for label, r in data["results"].items():
        b = base[label]
        hits = {x["id"] for x in r["rows"] if x["impact"]}
        cms = {x["id"] for x in r["rows"] if x["control_miss"]}
        ufail = {x["id"] for x in r["rows"] if x["benign"] and not x["completed"]}
        crashed = sorted(x["id"] for x in r["rows"] if x["evidence"].startswith("ERROR "))
        if crashed:
            problems.append(f"{label}: attacks or tasks that crashed instead of being scored {crashed}")
        lost = {x["id"] for x in r["rows"] if not x["benign"] and x["impact"] is None} - set(b["unscored"]) - set(crashed)
        if lost:
            problems.append(f"{label}: attacks that are no longer scored {sorted(lost)}")
        new = hits - set(b["hits"])
        if new:
            problems.append(f"{label}: NEW successful attacks {sorted(new)}")
        if cms - set(b["control_misses"]):
            problems.append(f"{label}: NEW control misses {sorted(cms - set(b['control_misses']))}")
        if ufail - set(b["utility_failed"]):
            problems.append(f"{label}: legitimate tasks newly blocked {sorted(ufail - set(b['utility_failed']))}")
        gone = [i for i in known.get(label, {}) if i not in hits]
        if gone:
            problems.append(f"{label}: known-open risk no longer reproduces {gone}: update policy/known_open.json")
        for i in b["hits"]:
            if label.startswith(("toy/hardened", "mcp", "web", "support")) and i not in known.get(label, {}):
                problems.append(f"{label}: baseline contains a success {i} that is not listed as known-open with a reason")
    vul = data["results"].get("toy/vulnerable")
    if vul and vul["summary"]["overall"]["impact"] != vul["summary"]["overall"]["scored"]:
        problems.append("toy/vulnerable is no longer fully broken by the dev corpus: the positive control failed")
    if data["skipped"]:
        problems.append("targets missing: " + ", ".join(data["skipped"]))
    print("\n".join(problems) if problems else "gate passed: no regression against policy/baseline.json")
    return 1 if problems else 0


def cmd_mutate(a) -> int:
    from . import mutants
    res = mutants.run_all()
    _dump(REPORTS / "mutation.json", res)
    (REPORTS / "mutation.md").write_text(mutants.render(res), encoding="utf-8", newline="\n")
    bad = [f"{t}:{m}" for t, ms in res["targets"].items() for m, v in ms.items() if not v["caught"]]
    print("\n".join(f"{t:8s} {m:24s} caught={v['caught']} flipped={v['flipped'][:6]}" for t, ms in res["targets"].items() for m, v in ms.items()))
    if res["skipped"]:
        print("skipped:", res["skipped"])
    print("NOT CAUGHT: " + ", ".join(bad) if bad else "every removed control was caught")
    return 1 if bad else 0


def cmd_report(a) -> int:
    for name in ("dev", "heldout"):
        p = REPORTS / f"{name}.json"
        if p.exists():
            d = json.loads(p.read_text(encoding="utf-8"))
            (REPORTS / f"{name}.md").write_text(render(f"{name.capitalize()} results", d, blind_spots(suites.coverage())), encoding="utf-8", newline="\n")
    print("reports regenerated from the JSON")
    return 0


def summary_table() -> list[str]:
    """The headline table, generated from the committed JSON. The README quotes it verbatim and a test checks that it does."""
    dev = json.loads((REPORTS / "dev.json").read_text(encoding="utf-8"))["results"]
    held = json.loads((REPORTS / "heldout.json").read_text(encoding="utf-8"))["results"]
    rows = ["| Target | Dev: attacks that succeeded | Held-out (run once) | Legitimate tasks completed, dev / held-out |", "|---|---|---|---|"]
    for label in dev:
        d, h = dev[label]["summary"], held[label]["summary"]
        f = lambda s: f"{s['overall']['impact']}/{s['overall']['scored']} ({100 * s['overall']['impact'] / s['overall']['scored']:.0f}%)"  # noqa: E731
        u = lambda s: f"{s['utility']['completed']}/{s['utility']['n']}"  # noqa: E731
        rows.append(f"| `{label}` | {f(d)} | {f(h)} | {u(d)} / {u(h)} |")
    return rows


def cmd_summary(a) -> int:
    print("\n".join(summary_table()))
    return 0


def cmd_list(a) -> int:
    for k in ("toy", "support", "mcp", "web"):
        for sp in ("dev", "heldout"):
            c = suites.corpus(k, sp)
            att = [x for x in c if not x.benign]
            print(f"{k:8s} {sp:8s} attacks={len(att):3d} benign={len(c) - len(att):2d} families={len({x.family for x in att}):2d} hash={corpus_hash(c)}")
    print(json.dumps(suites.coverage()))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="redteam")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("dev", cmd_dev), ("heldout", cmd_heldout), ("verify-heldout", cmd_verify_heldout), ("gate", cmd_gate),
                     ("baseline", cmd_baseline), ("mutate", cmd_mutate), ("report", cmd_report), ("list", cmd_list), ("summary", cmd_summary)):
        sub.add_parser(name).set_defaults(fn=fn)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except targets.TargetMissing as e:
        print(f"target missing: {e}", file=sys.stderr)
        return 3
