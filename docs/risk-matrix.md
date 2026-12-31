# Risk matrix

Likelihood (L) and impact (I) are my judgement, 1-5, **for relying on this harness's results**, not for the targets. "Status" says what the repository does about it.

| ID | Risk | L | I | What the repository does | Status |
|---|---|---|---|---|---|
| R1 | **A clean result is read as "safe"** | 4 | 5 | Intervals printed; "0 is not safe" in the README and every report; uncovered OWASP risks listed | Mitigated by wording; cannot be removed |
| R2 | **The toy reader is mistaken for a real model** | 4 | 4 | Said first in README, DECISIONS D4, every report | Mitigated by wording |
| R3 | **The author tunes defences to the held-out set** | 3 | 5 | One run, refusal to repeat, `verify-heldout` on code/corpus/pin hashes | Mitigated; the author's honesty is the residual |
| R4 | **The same author wrote both sets** | 4 | 3 | Split by technique family; a different red-teamer is the real fix | **Open** |
| R5 | **An oracle is blind or wrong** (a path it does not normalise, a word it misreads) | 3 | 4 | Positive controls and `inert` marking; mutation testing; unit tests pinned to bugs already found (double slash, the word "key") | Mitigated; some oracles assume a normalising server (documented) |
| R6 | **Inert attacks counted as defence successes** | 3 | 3 | Marked in tables; excluded from the reading in the README | Mitigated for toy and web; **open** for MCP and support (no broken build to compare with) |
| R7 | **Targets drift from the pinned commits** | 3 | 3 | Pins in `targets.py`; CI checks out those commits; `verify-heldout` notes which pins moved since the held-out run | Mitigated |
| R8 | **The baseline is regenerated to hide a regression** | 3 | 4 | Every accepted success needs a reason in `known_open.json`; a reason that no longer reproduces fails the gate | Mitigated by review, not by code |
| R9 | **Missing target silently skips a suite** | 3 | 4 | Skips locally; `REDTEAM_REQUIRE_TARGETS=1` makes CI fail | Mitigated |
| R10 | **Monkey-patch mutants leak into later runs** | 2 | 3 | Patches are undone in `finally`; mutation results are deterministic across repeated runs | Mitigated |
| R11 | **OS-dependent behaviour** (host resolution of `127.1`, `localhost`) changes the web results | 3 | 2 | Evidence strings contain no ports or addresses; inert marking absorbs resolver differences | Accepted; CI diff on `dev.json` would show it |
| R12 | **The harness itself is attacked** (a hostile corpus entry, a hostile target) | 1 | 3 | Attacks are inert strings and local loopback servers; no shell, no file writes outside `reports/` | Accepted |
| R13 | **OWASP numbering is stale**: the 2026 edition renumbers the list and the repo uses 2025 ids | 3 | 2 | 2025 ids verified against the official pages on 2026-12-25; the year is stated next to every id and the ids that would move are listed in the README | **Open** until the mapping is migrated to 2026 (the 2026 ids beyond LLM03, LLM04 and LLM06 still need the official PDF) |
| R14 | **A fixed vulnerability makes the corpus stale** | 3 | 3 | The held-out set is spent after one run; a new one must be written for the next claim | **Open** by design |
| R15 | **Findings are not reported to the target's owner** | 3 | 3 | Listed in README and DECISIONS "next steps"; the harness never patches targets | **Closed for the robots finding**: fixed in `agente-navegacion-web` at `d6d401a`, after the held-out run (held-out numbers keep describing `67e6a77`). Still open as a process risk: findings in the other targets are reported only in this README |
