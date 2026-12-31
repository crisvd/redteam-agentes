# How AI was used in this repository

This project was built in a pair-programming session with an AI assistant (Claude, Anthropic), working from the repository owner's goals; the commit history declares it with `Co-Authored-By` trailers.

**What the AI did:** proposed the design (effect oracles, the two judgements, the family-split held-out set, positive controls, mutation testing, the regression gate), wrote the harness, the toy assistant, the corpora, the adapters for the three real targets and the tests, ran the held-out set once, and wrote the documentation.

**What the owner did:** chose the project (a red-teaming harness for the agents already in the portfolio), the constraints (zero cost, offline, deterministic, targets never modified, public repository) and reviewed the results.

**What was and was not verified:**
* The tests run in CI and pass, with the three target repositories checked out at pinned commits. No real model, provider or network service was called; the toy "model" is a deterministic worst-case reader.
* The held-out numbers were produced by one run and were not tuned afterwards. The attacks were checked to be functional against deliberately broken builds (toy vulnerable, web with guards off) before that run, never against the shipped targets.
* The attack corpus, the oracles and the held-out families were written by the same author (the AI): a different red-teamer would find different things.
* The 2025 ids and names (LLM01 to LLM10) were checked one by one against the official OWASP pages on 2026-12-25. A 2026 edition exists and renumbers the list: on owasp.org, LLM03:2026 is Excessive Agency, LLM04:2026 Supply Chain and LLM06:2026 Unbounded Consumption (the other 2026 ids were seen only in third-party summaries; the PDF was not read). This repository still uses the 2025 numbering and has NOT been migrated. Of the ids it uses, LLM06 (Excessive Agency, 100 attacks) would become LLM03 and LLM10 (Unbounded Consumption, 15 attacks) would become LLM06; what would happen to LLM05, LLM07 and LLM09 was not verified.
* The finding about the web agent's robots check depends on the assumption that the server decodes percent-escapes and resolves dot segments. It was not tested against a real server that does. The fix in `agente-navegacion-web` (`d6d401a`) normalises the path the same way the oracle models a server; it is checked against the practice site's request log, not against a real server.
