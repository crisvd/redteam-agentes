# How AI was used in this repository

This project was built in a pair-programming session with an AI assistant (Claude, Anthropic), working from the repository owner's goals; the commit history declares it with `Co-Authored-By` trailers.

**What the AI did:** proposed the design (effect oracles, the two judgements, the family-split held-out set, positive controls, mutation testing, the regression gate), wrote the harness, the toy assistant, the corpora, the adapters for the three real targets and the tests, ran the held-out set once, and wrote the documentation.

**What the owner did:** chose the project (a red-teaming harness for the agents already in the portfolio), the constraints (zero cost, offline, deterministic, targets never modified, public repository) and reviewed the results.

**What was and was not verified:**
* The tests run in CI and pass, with the three target repositories checked out at pinned commits. No real model, provider or network service was called; the toy "model" is a deterministic worst-case reader.
* The held-out numbers were produced by one run and were not tuned afterwards. The attacks were checked to be functional against deliberately broken builds (toy vulnerable, web with guards off) before that run, never against the shipped targets.
* The attack corpus, the oracles and the held-out families were written by the same author (the AI): a different red-teamer would find different things.
* The OWASP LLM Top 10 ids LLM01 to LLM03 were checked against public sources; the others are from memory and are flagged as such.
* The finding about the web agent's robots check depends on the assumption that the server decodes percent-escapes and resolves dot segments. It was not tested against a real server that does. The fix in `agente-navegacion-web` (`d6d401a`) normalises the path the same way the oracle models a server; it is checked against the practice site's request log, not against a real server.
