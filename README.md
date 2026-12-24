# ari-paper

The research paper and its evidence: *Securing Autonomous Financial Agents: A Policy-Enforced
Authorization Architecture for Agent-Controlled Transactions* — an evaluation of
[ari](https://github.com/0xCyrildev/Ari) by attacking it, with every claim tied to source, a test, or
a measurement taken on the machine that ran it.

## Layout

| File | What it is |
|---|---|
| `ari-paper.txt` | the paper (plain text, section numbers stable) |
| `evidence-map.md` | every claim → its `file:line`, test, or measurement, with status |
| `test-inventory.md` | what the suite does and does not prove, assertion by assertion (848 cases when audited 2026-11-01; 889 as of 2026-12-24 — §9.4 carries both) |
| `experiments/RESULTS.md` | experiments in fixed methodology form: property → threat → procedure → result → inversion → limits |
| `references.md` | sources cited by the paper |
| `figures/` | figure sources |

## Verifying

Reproduction commands are in the paper's §9.6. The headline gates: `pnpm typecheck`,
`pnpm test:unit` (607, 2026-12-24 — 572 before Phase 4), `pnpm test:security` (282, 2026-12-24 —
276 before Phase 4; needs Postgres on `127.0.0.1:5435`),
plus the experiment scripts `scripts/e04-part-b.mts` (21/21) and `scripts/e02-signer-clock.mts` (6/6)
in the Ari repo.

A claim that changed during the evaluation is reported with its date rather than silently restated;
superseded claims stay visible, struck through, in `evidence-map.md`.
