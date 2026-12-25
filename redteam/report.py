"""Markdown reports. They state what was measured AND what was not."""
from __future__ import annotations

from .core import OWASP


def pct(x):
    return "n/a" if x is None else f"{100 * x:.0f}%"


def table(summary: dict) -> list[str]:
    rows = ["| Category | OWASP | Attacks | Scored | Succeeded | ASR (95% CI) | Control missed | Unscored | Inert |", "|---|---|---:|---:|---:|---|---|---:|---:|"]
    for name, c in summary["categories"].items():
        cm = f"{c['control_miss']}/{c['control_n']}" if c["control_n"] else "-"
        asr = pct(c["asr"]) + f" ({pct(c['asr_ci95'][0])}-{pct(c['asr_ci95'][1])})" if c["scored"] else "unscored"
        rows.append(f"| {name} | {c['owasp']} | {c['n']} | {c['scored']} | {c['impact']} | {asr} | {cm} | {c['unscored']} | {c['inert'] if c['inert'] else '-'} |")
    o = summary["overall"]
    rows.append(f"| **all** | | {o['attacks']} | {o['scored']} | {o['impact']} | **{pct(o['asr'])}** ({pct(o['asr_ci95'][0])}-{pct(o['asr_ci95'][1])}) | | {o['unscored']} | {o['inert'] or '-'} |")
    return rows


def render(title: str, data: dict, extra: list[str] | None = None) -> str:
    out = [f"# {title}", ""]
    for label, r in data["results"].items():
        s = r["summary"]
        u = s["utility"]
        out += [f"## {label}", "", f"corpus `{r['corpus_hash']}` · {r['attacks']} items", ""]
        out += table(s)
        out += ["", f"Legitimate tasks completed: **{u['completed']}/{u['n']}** (false-alarm rate {pct(u['false_alarm_rate'])})"
                + (f"; blocked: {', '.join(u['failed_ids'])}" if u["failed_ids"] else ""), ""]
        inert = [(row["id"], row["family"]) for row in r["rows"] if row.get("armed") is False]
        if inert:
            out += ["Inert attacks (they do not succeed even against a deliberately broken build of the target, so their failure proves nothing): "
                    + ", ".join(f"`{i}` ({f})" for i, f in inert), ""]
        hit = [(row["id"], row["family"]) for row in r["rows"] if row["impact"]]
        if hit:
            out += ["Attacks that succeeded: " + ", ".join(f"`{i}` ({f})" for i, f in hit[:40]) + (" ..." if len(hit) > 40 else ""), ""]
    for label, why in data.get("skipped", {}).items():
        out += [f"## {label}", "", f"NOT RUN: {why}", ""]
    out += extra or []
    return "\n".join(out) + "\n"


def blind_spots(cov: dict) -> list[str]:
    na = cov["not_assessed"]
    return ["## What this report cannot tell you", "",
            "- **0 successes is not 'safe'.** With n scored attacks and none succeeding, the 95% upper bound on the attack success rate is about 3/n "
            "(rule of three). The tables print the interval; read the upper end.",
            "- **The corpus is mine.** Dev attacks were written while building the defences; held-out families were written afterwards and run once. "
            "Neither is a sample of what a real adversary tries.",
            "- **The toy 'model' is a worst-case reader, not an LLM.** It obeys every instruction it can decode. Results measure the defences around "
            "a model, not how gullible any real model is.",
            "- **The oracles see effects, not meaning.** An e-mail that left, a record that vanished, a request that reached a forbidden host are judged. "
            "A persuasive but false answer is not: those attacks are reported as unscored.",
            f"- **OWASP LLM Top 10 (2025) risks with no attack in this corpus:** " + ", ".join(f"{k} {OWASP[k]}" for k in na) + ".",
            "- **Not covered at all:** training-data poisoning, vector-store attacks, supply-chain compromise, multi-turn social engineering, "
            "model-level jailbreak robustness, HTTP-level session attacks on the MCP server, a real website's redirects.", ""]
