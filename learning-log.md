# AI Security & LLM Safety Learning Log

A running log of experiments, paper takeaways, and weekly updates for `trishulsinha.github.io`.

---

## 2026-12-30 — What happens when a control itself fails?
- **Prompt:** A [TIME opinion piece](https://time.com/article/2026/12/24/admiral-ceo-what-to-do-now-cyber-threats/) on AI and cybersecurity urged leaders to rehearse failure and keep testing their defenses. It is about organizations rather than agent gateways, but the question carries over.
- **Added:**
  - A simulated outage of the permission service. The gateway fails closed: it refuses calls it can't check, and payments waiting for approval stay on hold.
  - A seventh eval case, `control_outage`, plus four engine tests.
  - A GitHub Actions workflow that runs the tests and evals on every push.
- **Trade-off:** Failing closed also stops legitimate work during an outage. A real system would need a rehearsed manual fallback.

---

## 2026-12-22 — Structuring the Privacy → Security → LLM Safety Workbook
- **Goal:** Shift from a single static portfolio page to an active engineering workbook with runnable artifacts.
- **Added:**
  - `README.md` clearly separating production governance (Alexa Privacy, Last Mile Tech), working code (`AegisEngine`), and in-progress LLM safety evals.
  - `evals/corpus_v1.json` with 6 harm-category test cases mapped to OWASP LLM Top 10 & MITRE ATLAS.
  - `evals/run_eval.js` to compare Guardrails OFF vs. ON deterministically and emit a release-gate verdict (`PASS` / `BLOCK_DEPLOYMENT`).
- **Key Takeaway:** Keeping *deterministic policy enforcement* separate from *model-layer red-teaming* avoids overclaiming and makes the governance boundary explicit.
- **Next Up:**
  - Commit `og-preview.png` (1200×627) and publish Week 1 LinkedIn post linking to `#aegis-sim`.
  - Run `node evals/run_eval.js`, inspect the first scorecard JSON, and share Week 2 LinkedIn post on pre-committed release gates (`#llm-safety-eval`).
  - Wire the `AegisEngine` policy checkpoint into a live LangGraph + FastMCP runtime.
