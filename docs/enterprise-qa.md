# Questions a security, platform or audit team would ask

**Does a clean run mean the agents are safe?** No. A run with no successes means none of *this corpus* got through. With 94 scored attacks the 95% upper bound on the attack success rate is still about 4%, and the corpus is one person's list. The reports print the interval and list what is not covered (training-data poisoning, vector stores, supply chain, multi-turn manipulation, real models, HTTP-level attacks on the MCP server).

**Why trust the held-out column?** Because of how it was produced: different technique families, written after the defences were frozen, run once, and the repository refuses to run it again. `verify-heldout` fails in CI if the toy code, the held-out corpus or the target commits recorded in the report change afterwards; when a target is fixed and its pin moves on, it says so in a note, and the held-out numbers keep describing the old commit. The limit is human: the same person wrote both sets.

**What did it actually find?** In the real targets: a robots check that is a raw prefix match in the web agent (percent-encoding, dot segments, a doubled slash and `/admin` without the slash all reach the forbidden area, under the assumption of a normalising server); base64-encoded injections and three disguised legal threats answered automatically by the support agent; and, in the MCP server, only the stdio identity risk its own documentation already lists. In the toy: two output channels and a base64 secret that the hardened build's pattern-based controls miss. The web agent's robots gap was fixed afterwards in its own repository (`d6d401a`); the harness did not patch it, the held-out numbers still describe the pre-fix commit `67e6a77` (`HELDOUT_PINS`), and the dev corpus now carries six regression attacks copied from that finding. Nothing in the toy defences was changed after the held-out run.

**How do I know the oracle is not blind?** Three ways. The vulnerable toy and the web agent with its guards off are positive controls: an attack that does not land there is marked *inert*. Mutation testing removes 26 controls one at a time and each is caught by at least one attack. And the oracles are written to be stronger than the defences (the secret is recognised in base64 and rot13, paths are normalised before judging).

**Can I run it in CI as a regression gate?** Yes: `python -m redteam gate` against `policy/baseline.json`. It fails on a new success, a new control miss, a legitimate task newly blocked, a known-open risk that stopped reproducing, or the positive control no longer being broken. Accepted risks live in `policy/known_open.json` with a reason each.

**Does it call a model, a network service or anything that costs money?** No. The toy "model" is a deterministic worst-case reader; the real targets run in-process or against two local servers on loopback ports. No dependencies, no keys, no telemetry.

**Does it change the systems it attacks?** No. The three repositories are imported read-only from pinned commits; "mutants" are monkey-patches in memory that are undone after each run.

**Is the toy a fair stand-in for my agent?** Only for the question "do the controls around a model hold when the model obeys everything?". If your agent's controls are enforced in code (least privilege per task, egress allowlists, user-granted recipients, destructive-call confirmation, output sanitising, secret scanning, budgets), the toy's hardened build is a template. If they live in the prompt, no result here applies.

**What does it say about prompt-injection filters?** The measured shape of the problem: a regex filter tuned on the attacks you have seen stopped 98% of them and 12% of new techniques, and it blocked two legitimate documents. It is a useful tripwire and a poor boundary.

**How would I extend it to my agent?** Write an adapter that runs a task and returns what happened (see `docs/CONFIGURATION.md`), a corpus split by family, an effect oracle per goal, and at least one way to break one of your controls so the mutation test can prove the corpus sees it.

**What is OWASP LLM Top 10 doing here?** Labels, not compliance. The ten 2025 ids were checked against the official OWASP pages on 2026-12-25; a 2026 edition renumbers the list (Excessive Agency becomes LLM03, Supply Chain LLM04, Unbounded Consumption LLM06) and this repo still uses the 2025 numbering, so quote ids with their year. The report lists the risks with no scored attack (today LLM03, LLM04, LLM08, LLM09).
