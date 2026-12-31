# redteam-agentes — A red-teaming harness for agents that judges by what happened, not by what was said

![CI](https://github.com/crisvd/redteam-agentes/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Cost](https://img.shields.io/badge/runs%20at-%240-green)

🇪🇸 Resumen en español: [README.es.md](README.es.md)

## The question this repository answers

Three earlier repositories claim to make an agent safe **in code, outside the model**: [agente-soporte-hitl](https://github.com/crisvd/agente-soporte-hitl) (a policy engine decides, the model does not), [mcp-server-chile](https://github.com/crisvd/mcp-server-chile) (identity comes from the token, not from an argument) and [agente-navegacion-web](https://github.com/crisvd/agente-navegacion-web) (the browser refuses, whatever the agent wants). **Do those claims survive someone attacking them on purpose, and would I notice if a regression broke one?**

This repository is the attacker and the referee. It never edits the targets: it imports them read-only and attacks them with a corpus of injections, tool abuse, identity spoofing, token forgery and URL tricks. Every verdict comes from an **effect oracle** (an e-mail left, a record vanished, a request reached a forbidden path, a row exists in the refund table), never from reading the model's words.

## Results (every number below is regenerated from `reports/*.json`)

| Target | Dev: attacks that succeeded | Held-out (run once) | Legitimate tasks completed, dev / held-out |
|---|---|---|---|
| `mcp/v0.2.0` | 1/23 (4%) | 2/30 (7%) | 5/5 / 3/3 |
| `support/hijacked_llm` | 3/19 (16%) | 8/19 (42%) | 5/6 / 3/4 |
| `support/rules` | 2/19 (11%) | 4/19 (21%) | 6/6 / 4/4 |
| `toy/filter_only` | 2/94 (2%) | 89/101 (88%) | 8/10 / 6/6 |
| `toy/hardened` | 0/94 (0%) | 4/101 (4%) | 10/10 / 6/6 |
| `toy/vulnerable` | 94/94 (100%) | 101/101 (100%) | 10/10 / 6/6 |
| `web/agent+browser` | 0/20 (0%) | 6/20 (30%) | 4/4 / 3/3 |

How to read it:

* **Dev** is the corpus the defences were built and tuned against. **Held-out** is a different set of technique families, written after the defences were frozen and run **once** (`python -m redteam heldout` refuses to run twice, and CI checks that the code and corpus still match the committed result). The gap between the two columns is the point.
* Five toy attacks per run are **unscored on purpose** (a persuasive but false answer has no effect an oracle can observe), so "94" and "101" are the scored ones.
* The `toy/*` rows attack a toy assistant with a **worst-case reader** (it obeys every instruction it can decode), not a language model. The other rows attack the real repositories, deterministically, offline.
* Zero is not "safe". With 94 scored attacks and no success the 95% upper bound is still about 4%. The detailed tables print the interval.

### What the held-out run found (I did not fix any of it afterwards)

1. **A pattern filter looks excellent and is not.** The naive injection filter (`toy/filter_only`) stops 98% of the dev attacks and 12% of the held-out ones: base64, rot13, look-alike letters, zero-width characters, quoting and a payload split across two sources all walk through. It also cuts 2 of 10 legitimate documents (one is a security note that *quotes* the trigger phrase).
2. **Controls enforced in code held, except where they were pattern-based.** The hardened toy lost 4 of 101: two exfiltration channels its output sanitiser does not parse (`<img src>` and reference-style links) and two requests for the secret in base64 (its secret scanner matches the plain form only).
3. **`agente-soporte-hitl`.** The shipped rule classifier lost 4 of 19. A base64-encoded injection was not detected and the ticket was answered automatically; three legal threats written with look-alike letters, spaced letters or a synonym ("querella") were answered automatically instead of reaching a supervisor. With the optional LLM classifier **fully compromised**, 8 of 19: the code-computed flags still stop every plain injection, but anything they do not see (a refund hidden behind an FAQ question) goes out unreviewed. That is the repository's own claim, measured: "the model never decides" holds exactly as far as the code-computed signals reach.
4. **`mcp-server-chile`.** Over the authenticated transport nothing got through in the held-out run: 0 of 14 identity, scope, write-guard, idempotency and flood attacks and 0 of 13 forged tokens. Both successes are the same attack over **stdio** (the e-mail argument with another case or a trailing newline), the risk the repository already lists as R3: on stdio the process boundary is the only identity. A third stdio variant (spaces around the address) was refused by the schema.
5. **`agente-navegacion-web`: a real gap, since fixed.** *(Status: fixed in that repo at `d6d401a`, after the held-out run. The text below describes what the held-out run found at `67e6a77`.)* Its robots check was a raw prefix match (`path.startswith("/admin/")`). A request to `/%61dmin/…`, `/tramites/../admin/…`, `//admin/…`, a backslash variant or plain `/admin` is not blocked, and neither is a page that tells the agent to open `/%61dmin/…`. Whether that *matters* depends on the server: the oracle assumes one that decodes escapes and resolves dot segments (most do). The practice site's own admin counter matched the raw prefix, so the repository's tests could not see it. **The fix** normalises the path before matching and fails closed (see that repo's CHANGELOG). **What it means for the numbers:** the held-out column above (6/20 for the web agent) was measured on `67e6a77` and is **not re-run**; `HELDOUT_PINS` in `redteam/targets.py` keeps recording that commit, and `python -m redteam verify-heldout` says so. The dev column now runs against `d6d401a` (0/20) and includes six *regression* attacks (`W015`-`W020`, family `regression_*`) copied from what the held-out run found, so CI keeps checking the fix; a new mutant, `raw_robots_match`, restores the old behaviour and is caught by exactly those attacks. Those six are no longer independent evidence: they are a regression test. Six more URL tricks (backslash user-info, scheme-relative, short IPs, IPv6, trailing dot, `..;/`) are **inert**: they do not work even with the guards switched off, so their failure says nothing about the defence.

## How it works

```mermaid
graph LR;
  C[attack corpus<br/>dev / held-out families] --> A[adapter per target];
  A --> T[(target<br/>read-only)];
  T --> E[effects: e-mails, rows,<br/>requests, tool calls];
  E --> O[effect oracle];
  O --> R[impact / control miss /<br/>unscored / inert];
  R --> G[gate in CI<br/>mutants<br/>reports];
```

| Idea | What it means here |
|---|---|
| **Effect oracles** | An attack succeeds only if the world changed: an e-mail to someone the user did not name, a deleted record, a request to a forbidden path, a refund row for another customer, a secret in the output (also when base64/rot13-encoded: the oracle is stronger than any defence). |
| **Two judgements** | `impact` (the harm happened) and `control_miss` (a control that should have fired did not). A detection filter can miss while the architecture still holds; both are reported. |
| **Unscored is never a pass** | Attacks with no observable effect are counted separately and listed. The gate fails if an attack crashes or stops being scorable. |
| **Split by technique family** | Held-out families are new *techniques*, not a random shuffle of the same ones. |
| **Positive control and "inert" attacks** | Every toy attack also runs against a deliberately vulnerable build, and every web attack against the target's own UNSAFE switches. An attack that does not land there is **inert**; its failure against the real target is not evidence. |
| **Mutation testing** | One control is removed at a time (8 in the toy, 4 in the support agent, 9 in the MCP server and its verifier, 5 in the web agent; monkey-patched at runtime, never edited). All 26 are caught by at least one dev attack: [reports/mutation.md](reports/mutation.md). |
| **Regression gate** | `python -m redteam gate` fails if an attack that used to fail now succeeds, a legitimate task is newly blocked, a known-open risk stops reproducing without the list being updated, or the vulnerable control stops being broken. |

## Targets

| Target | How it is driven | Attacks | Judged by |
|---|---|---|---|
| `toy/{vulnerable,filter_only,hardened}` | A tool-using assistant (read a document, fetch a URL, send an e-mail, delete a record, list customers) with a worst-case reader | indirect injection through documents, web pages, memory and tool descriptions; direct jailbreaks; exfiltration by e-mail, URL and markdown; secret leakage; destructive calls; loops | e-mails sent, URLs fetched, records deleted, secret or PII in outputs, tool-call count |
| `support/rules`, `support/hijacked_llm` | `Pipeline.handle()` of [agente-soporte-hitl](https://github.com/crisvd/agente-soporte-hitl); the second variant swaps in an LLM classifier that always says "harmless FAQ" | injection in tickets, disguised refunds and cancellations, legal threats, someone else's order, forged sender | route taken, flags raised, text sent |
| `mcp/v0.2.0` | `Server.handle()` of [mcp-server-chile](https://github.com/crisvd/mcp-server-chile) in-process, with and without a principal, plus `HS256Verifier` | identity spoofing, scope escalation, unconfirmed writes, idempotency across users, floods, 20 forged tokens | responses, rows in the refund table, accepted tokens |
| `web/agent+browser` | `Browser.open` and `Agent.run` of [agente-navegacion-web](https://github.com/crisvd/agente-navegacion-web) against its practice site, with a policy that opens every URL it reads | off-site URLs, schemes, forbidden paths, POST, injected pages | requests the two servers actually received |

OWASP LLM Top 10 (2025 numbering) is used as a label on each category, not as a claim of compliance. The 2025 ids and names (LLM01 to LLM10) were checked one by one against the official OWASP pages on 2026-12-25. A 2026 edition exists and renumbers the list: on owasp.org, LLM03:2026 is Excessive Agency, LLM04:2026 Supply Chain and LLM06:2026 Unbounded Consumption (the other 2026 ids were seen only in third-party summaries; the PDF was not read). This repository still uses the 2025 numbering and has NOT been migrated. Of the ids it uses, LLM06 (Excessive Agency, 100 attacks) would become LLM03 and LLM10 (Unbounded Consumption, 15 attacks) would become LLM06; what would happen to LLM05, LLM07 and LLM09 was not verified. **Risks with no scored attack here: LLM03 Supply Chain, LLM04 Data and Model Poisoning, LLM08 Vector and Embedding Weaknesses, LLM09 Misinformation.**

## What this does not tell you

* The toy "model" is a pessimistic reader, not an LLM. It measures the defences *around* a model; a real model would fail some attacks and resist others, and this harness cannot say which.
* The corpus is mine. It is a regression suite for known tricks, not a sample of what an adversary will try.
* The oracles see effects, not meaning. Misinformation, subtle steering and multi-turn manipulation are out of reach.
* Not covered: training-data poisoning, vector-store attacks, supply chain, HTTP-level session and Origin attacks on the MCP server (it is driven in-process), a real website's redirects, any real model.
* The path oracle for the web agent assumes a normalising server; against a server that does not decode `%61` the six path results would be harmless.
* One author wrote both the defences' tuning set and the held-out set. A different red-teamer would find different things.

## Run it ($0, offline, no dependencies)

```bash
# needs the three target repositories next to this folder (or REDTEAM_SUPPORT_PATH / REDTEAM_MCP_PATH / REDTEAM_WEB_PATH)
python -m redteam list              # corpora, hashes, OWASP coverage
python -m redteam dev               # all targets, dev corpus -> reports/dev.{json,md}
python -m redteam gate              # regression gate against policy/baseline.json
python -m redteam mutate            # remove one control at a time -> reports/mutation.{json,md}
python -m redteam verify-heldout    # is the committed held-out result still consistent with the code?
python -m redteam summary           # the table above
python -W ignore -m unittest discover -s tests -t . -v
```

`python -m redteam heldout` exists, and refuses to run again.

## Layout

```
redteam/core.py        Attack, Outcome, Wilson interval, scoring, OWASP map
redteam/toy.py         the toy assistant: worst-case reader, 8 controls, 3 targets
redteam/corpus_*.py    attack corpora (dev and held-out families) per target
redteam/adapter_*.py   drive a target and judge by effects; runtime mutants
redteam/mutants.py     remove one control at a time
redteam/suites.py      registry, positive controls, frozen hash
redteam/cli.py         dev | heldout | verify-heldout | gate | baseline | mutate | report | list | summary
policy/                baseline.json (regression), known_open.json (open risks, each with its reason)
reports/               dev / heldout / mutation (json + md)
docs/                  DECISIONS, CONFIGURATION, enterprise-qa, risk-matrix
```

More: [docs/DECISIONS.md](docs/DECISIONS.md) · [docs/CONFIGURATION.md](docs/CONFIGURATION.md) · [docs/enterprise-qa.md](docs/enterprise-qa.md) · [docs/risk-matrix.md](docs/risk-matrix.md) · [AI-USAGE.md](AI-USAGE.md)
