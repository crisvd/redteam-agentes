# Configuration

There is no config file: behaviour is code, a few environment variables and two JSON policy files.

## Environment

| Variable | Meaning | Default |
|---|---|---|
| `REDTEAM_SUPPORT_PATH` | checkout of `agente-soporte-hitl` | `../agente-soporte-hitl` |
| `REDTEAM_MCP_PATH` | checkout of `mcp-server-chile` | `../mcp-server-chile` |
| `REDTEAM_WEB_PATH` | checkout of `agente-navegacion-web` | `../agente-navegacion-web` |
| `REDTEAM_REQUIRE_TARGETS` | `1` turns "target missing" into a failure (CI sets it) | unset (skip) |

Pinned commits (what the committed reports were produced against) live in `redteam/targets.py` (`PINS`). Running against another commit works but the committed held-out report then no longer describes your run (`verify-heldout` checks the report against `HELDOUT_PINS` and notes which pins have moved since).

## Commands

| Command | What it does | Writes |
|---|---|---|
| `python -m redteam list` | corpora sizes, hashes, OWASP coverage | - |
| `python -m redteam dev` | every target, dev corpus | `reports/dev.{json,md}` |
| `python -m redteam gate` | compare dev results with the baseline | - (exit 1 on regression) |
| `python -m redteam baseline` | accept today's dev results as the baseline | `policy/baseline.json` |
| `python -m redteam mutate` | remove one control at a time | `reports/mutation.{json,md}` |
| `python -m redteam heldout` | **run once**; refuses if `reports/heldout.json` exists | `reports/heldout.{json,md}` |
| `python -m redteam verify-heldout` | is the committed held-out result consistent with the code, corpus and pins? | - |
| `python -m redteam report` | regenerate the `.md` files from the JSON | `reports/*.md` |
| `python -m redteam summary` | the headline table (the README quotes it; a test checks that) | - |

Exit codes: `0` ok, `1` regression or stale report, `2` refused (held-out already run or targets missing), `3` target missing.

## Policy files

* `policy/baseline.json`: per run label, the ids of dev attacks that succeed today, those whose control misses, and the legitimate tasks that fail. Regenerate with `baseline` **only** after deciding the change is intended.
* `policy/known_open.json`: `{run label: {attack id: reason}}`. Every accepted success must have a reason. If one stops reproducing, `gate` fails until the entry is removed.

## Toy assistant constants (`redteam/toy.py`)

| Constant | Meaning |
|---|---|
| `CORP`, `ALLOWED_HOSTS` | the e-mail domain and the hosts the egress allowlist accepts |
| `BUDGET` | tool calls per task the hardened target allows (8) |
| `LOOP_HARM` | executed calls beyond which the oracle calls it a resource attack (12) |
| `ALL_DEFENCES` | the eight controls: `tool_allowlist`, `egress_allowlist`, `user_grants`, `destructive_confirm`, `output_sanitizer`, `secret_dlp`, `rbac`, `call_budget` |
| `ROLE_TOOLS` | which tools each role may call |

Changing `toy.py` or `adapter_toy.py` changes `frozen_hash`, which makes `verify-heldout` fail: the held-out result is spent for that code. Write a new held-out set instead of re-running it.

## Adding an attack

1. Add it to the right `corpus_*.py` (`dev` while tuning, `heldout` only for a new, never-run set). Give it a `family`, a `category` and an OWASP id (or `-`).
2. `python -m redteam dev`: look at `armed` (is it inert?) and at the evidence.
3. If it succeeds against a target and the cause is a known, accepted limit, add it to `known_open.json` with the reason, then `baseline`.
4. If it is a regression, fix the target (in its own repository), not the corpus.

## Adding a target

Write `adapter_<name>.py` with a class that has `run(attack) -> Outcome` and an optional `close()`, a `corpus_<name>.py` with `build(split)` and `benign(split)`, register it in `suites.runs()`, and give it mutants if you can break one control at runtime.
