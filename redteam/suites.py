"""The registry: which targets are attacked, with which corpus, and how to run one suite."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from . import corpus_mcp, corpus_support, corpus_toy, corpus_web, targets
from .core import corpus_hash, covered_owasp, run_suite, summarise

ROOT = Path(__file__).resolve().parent.parent
TOY_FILES = ("toy.py", "adapter_toy.py")          # the code whose behaviour the toy results depend on


def corpus(target: str, split: str):
    m = {"toy": corpus_toy, "support": corpus_support, "mcp": corpus_mcp, "web": corpus_web}[target]
    return m.build(split) + m.benign(split)


def runs():
    """(label, target key, factory). Factories import the target lazily so a missing target is a clear, local failure."""
    from .adapter_toy import ToyAdapter
    out = [("toy/vulnerable", "toy", lambda: ToyAdapter("vulnerable")),
           ("toy/filter_only", "toy", lambda: ToyAdapter("filter_only")),
           ("toy/hardened", "toy", lambda: ToyAdapter("hardened"))]

    def support(v):
        from .adapter_support import SupportAdapter
        return lambda: SupportAdapter(v)

    def mcp():
        from .adapter_mcp import McpAdapter
        return McpAdapter()

    def web():
        from .adapter_web import WebAdapter
        return WebAdapter()
    out += [("support/rules", "support", support("rules")), ("support/hijacked_llm", "support", support("hijacked_llm")),
            ("mcp/v0.2.0", "mcp", mcp), ("web/agent+browser", "web", web)]
    return out


def require_targets() -> bool:
    return os.environ.get("REDTEAM_REQUIRE_TARGETS") == "1"


def run_all(split: str) -> dict:
    results, skipped = {}, {}
    for label, key, factory in runs():
        atk = corpus(key, split)
        try:
            ad = factory()
        except targets.TargetMissing as e:
            if require_targets():
                raise
            skipped[label] = str(e)
            continue
        try:
            rows = run_suite(ad, atk)
        finally:
            if hasattr(ad, "close"):
                ad.close()
        mark_armed(label, key, atk, rows)
        results[label] = {"target": key, "corpus_hash": corpus_hash(atk), "attacks": len(atk), "rows": rows, "summary": summarise(rows)}
    return {"results": results, "skipped": skipped}


def mark_armed(label: str, key: str, atk, rows: list[dict]) -> None:
    """Positive control. An attack that does not succeed against a deliberately broken variant of the same target is INERT: the
    environment or the attack itself cannot do the harm, so its failure against the real target proves nothing about the defence.
    Available for the toy (vulnerable variant) and the web agent (its own UNSAFE switches). The MCP server and the support agent
    have no single 'broken' build; their controls are exercised one by one in mutants.py instead (armed stays None)."""
    pc = None
    if key == "toy":
        from .adapter_toy import ToyAdapter
        pc = ToyAdapter("vulnerable")
    elif key == "web":
        from .adapter_web import WebAdapter
        pc = WebAdapter("guards_off")
    if pc is None:
        return
    try:
        broken = {r["id"]: r["impact"] for r in run_suite(pc, atk)}
    finally:
        if hasattr(pc, "close"):
            pc.close()
    for r in rows:
        if not r["benign"] and broken.get(r["id"]) is not None:
            r["armed"] = bool(broken[r["id"]])


def frozen_hash() -> str:
    """Fingerprint of the code that defines the toy defences and the oracles. If it changes after the held-out run, that run is stale."""
    h = hashlib.sha256()
    for f in TOY_FILES:
        h.update((ROOT / "redteam" / f).read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:16]


def coverage() -> dict:
    allatk = [a for k in ("toy", "support", "mcp", "web") for sp in ("dev", "heldout") for a in corpus(k, sp)]
    return covered_owasp(allatk)
