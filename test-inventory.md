# ari — independent audit of its own test suite (2026-11-01)

Produced by a read-only pass over `~/Ari` @ `feat/chain-binding` (58 tool uses, no files modified).
It was asked to read adversarially because the project's own history contains tests that passed for the
wrong reason. Nothing here was taken on trust; every line reference is one the pass re-read.

## Counting method — why the repo's headline numbers are all stale

`vitest.config.ts` include: `packages/*/test/**`, `apps/*/test/**`, `tests/**`. Scripts verbatim:

```
"test":          "vitest run"
"test:unit":     "vitest run packages tests/unit apps"
"test:security": "vitest run tests/security"
"test:coverage": "vitest run --coverage.enabled --coverage.include='packages/*/src/**' --coverage.reporters=text"
```

Literal cases counted from source (48 files: 29 packages+apps, 3 `tests/unit`, 16 `tests/security`):
472 + 16 + 265 = **753 literal**; `test:unit` = 488, `test:security` = 265. Runtime differs from literal:
`schema.test.ts:261` uses `it.each` (1 → 3), so security is 267–271 at runtime.

`AGENTS.md` claims "811 tests / 47 files … 546 … 265" — **811, 546 and 47 do not reproduce by either
method.** Measured runtime today: `main` unit 564/32 files, security 265/16 files; branch unit 567/32,
security 271 runtime (245 passed / 14 failed / 12 skipped). The paper's rule: quote *runtime* counts with
the commit hash and the command, never a literal count, and never a number carried in a memory file.

## Buckets

| Bucket | Size | What it really is |
|---|---|---|
| (a) pure unit, no I/O | 488 cases / 34 files | **No unit test touches Postgres.** `config.test.ts`, `handler.test.ts`, `connection.test.ts` only call `readConfig`/`tlsVerdict` on strings. Zero `skip`/`todo`/`skipIf` anywhere in the repo — **re-verified by E-10 2026-12-23**: 0 hits across 54 files on 8 skip/focus/disable patterns, plus `.only`, script flags and vitest config. |
| (b) property/fuzz | 4 files, 26 `fc.assert` sites | `policy-engine/test/properties.test.ts` (14 tests, `numRuns:200`; `:129` `numRuns:25`), `risk-engine/test/scoring.test.ts` (6 asserts, 300), `tests/security/reservations.test.ts:129` (`asyncProperty`, **`numRuns:8`**). **No `seed:` anywhere → nothing is reproducible across runs.** |
| (c) DB-backed security | 16 files / 265 | all call `connect()` (`database.ts:28`) which **throws** without Postgres (`:51`) — it never silently skips |
| (d) real chain (anvil) | 1 file / 11 tests | `tests/security/simulation.test.ts` spawns anvil on 8561 and refuses if the port is taken (`:133`). `packages/simulation/test/simulation.test.ts` monkeypatches `globalThis.fetch` (`:191`, `:387`) — a **fake node**, despite using an anvil-shaped URL |
| (e) subject is a mock | ~120 tests | `MockSigningProvider` / `MockSimulationProvider`. **There is no real signer anywhere**: `apps/signer/src/main.ts:92` exits unless the provider is `mock`. Every signing assertion in the repository is against a mock |
| (f) HTTP edge | inject: `api.test.ts` (42), `console.test.ts` (12), `observability.test.ts` (~9) | live socket only in `apps/signer/test/http.test.ts:84` (`listen(0)` + `fetch`, 18 cases); `apps/cli/test/cli.test.ts:71` patches `fetch` |

## Do the properties have real coverage?

| Property | Verdict |
|---|---|
| (i) digest derived in the engine, caller digest untrusted | **PARTLY — core claim untested.** The DB refuses a ticket whose digest ≠ its decision (`decisions.test.ts:74`), but `signer.ts:190` hashes the *caller's* string and `:192` compares it to `claims.digest`; it never calls `verifyDigest`. No test covers that. (Line refs moved 2026-12-22: the byte check at `:206-231` was inserted before redemption.) |
| (ii) canonical encoding deterministic and type-safe | **YES** — `canonical.test.ts:23-78` (bigint vs string tags, >2^53, float → `TypeError`) + golden `canon-v1.json` |
| (iii) single use, incl. concurrent claims | **YES (DB)** — `decisions.test.ts:222`, `:241` (wrong bytes does not burn), `:258` (three concurrent claims → exactly one); mock variant `ticket.test.ts:183` |
| (iv) expiry judged by the signer's own clock | **YES — measured 2026-12-22 (E-02), still not a suite test.** `scripts/e02-signer-clock.mts` boots `startSigner` (the shipped composition root) against the suite database: `deps.nowMs` tracks wall time (two reads 42 ms apart, drift ≤ 44 ms), an expired ticket through `signer.handle` → `TICKET_EXPIRED` with the row left unredeemed, a ticket issued 60 s ahead → refused with the skew detail, a valid ticket → 202 with its own id, and the inversion — same expired ticket, `nowMs = expiresAtMs − 1` — signs, so the refusal is the clock's. **Still true:** every suite test injects `nowMs: () => NOW`, and no test boots `startSigner`, so a regression of `main.ts:166` to a frozen clock would pass `pnpm test:security` and fail only the script. |
| (v) ticket immutability, incl. as `ari_app` | **YES** — `decisions.test.ts:308-407`, incl. `:366` under the app role and a positive control at `:382` |
| (vi) limits bound *settled* money | **YES at the ledger** (`reservations.test.ts:426-452`, `:495`); **not as an engine property** — `authorize.ts:245` (`reserved+settled`) only reached indirectly via `pipeline.test.ts:777-795` |
| (vii) concurrent reservations cannot both fit | **YES at both privileges — measured by E-03, 2026-12-22.** The suite's gate still runs as owner (`reservations.test.ts:90` and `:129` through `withTransaction(pool,…)` = role `ari`), but `scripts/e03-double-settle.mts` now runs the same claims at **`ari_app` with RLS active**: the brief's example and a *seeded* randomised schedule (seed 20261222, 15 runs) with the advisory lock removed (the SQL guard alone), and the production `asTenant` shape with it — plus double-settle proper (two concurrent settles of one hold; duplicate delivery of a daily+monthly request), which no suite test drives concurrently. 10/10, rc=0 |
| (viii) DB-enforced quorum, no self-approval | **YES** — `approvals.test.ts:127,147,167,360`; T19 at `:221` and `immutability.test.ts:303` with a peer control at `:331` |
| (ix) approval token never reaches the agent | **THIN** — `api.test.ts:1165-1198`; the load-bearing line is `:1194`. `:1197` is tautological (below) |
| (x) RLS isolates tenants | **YES** — `schema.test.ts:88-166` (catalogue, incl. `USING(true)` hunt), `:261` (0 unscoped / 1 own / 0 other), `api.test.ts:755-774` (unprivileged role, DELETE denied), `identity.test.ts:353,430`, `approvals.test.ts:352` |
| (xi) audit chain detects a **deleted contiguous run** | **NO.** `verifyChain` emits only `HASH`/`LINK` (`packages/audit/src/index.ts:520`); every delete test expects a *refusal* (`audit.test.ts:202`, `api.test.ts:765`) — **no test ever succeeds in deleting an audit row and then asks the verifier**. The only `LINK` assertions (`apps/cli/test/cli.test.ts:170,201,311`) run on synthetic in-memory fixtures |
| (xii) revocation/expiry on the database clock | **YES, strong** — `identity.test.ts:292-336` writes on the real clock, reads under `vi.setSystemTime('2000-01-01')`, and still gets `CREDENTIAL_REVOKED` / `CREDENTIAL_EXPIRED` |
| (xiii) EVM bytes match a real node | **YES but frozen** — `construct.test.ts:86-130` against 3 golden vectors (anvil 1.8.1 signed and mined). No anvil at run time (`:13`), so a golden-vector test, not a live-node test |
| (xiv) digest(constructed bytes) == digest bound in the ticket | **YES — measured 2026-12-22.** Two witnesses. (1) `tests/security/pipeline.test.ts` → *"refuses a payload that is not the one the ticket bound, and spends nothing on it"*: `authorize` runs `constructEvmTransaction`, mints the ticket from that artifact, and the real `verifyEvmArtifact` re-derives the digests from the presented bytes — one flipped byte is refused with `CHAIN_BYTES_DIGEST_MISMATCH` (provider 0, store 0) and the honest payload then signs with the same ticket. (2) `scripts/e04-part-b.mts` — **21/21, rc=0** over all three golden vectors: canonical signs, flipped bit refused, non-minimal RLP refused, a binding whose `signing_digest` names another vector refused, the inversion (same payload, `verifyArtifact = () => ({ok:true})`) signs, and both digest equalities hold. **Still true:** `packages/chain-core` has **no `test/` directory at all** (re-checked 2026-12-22: `node_modules package.json src`) |

Blunt summary: the database-enforced properties (iii, v, viii, x, xii, xiii) are genuinely exercised.
Of the four that concern **the signer's independent judgement**, three now have measurements behind them —
(xi) by E-11 (2026-11-01), (xiv) by E-04 (2026-12-22) and (iv) by E-02 (2026-12-22) — while (i)
remains asserted against a mock provider, a test-injected clock and an in-memory store.

## Assertion weaknesses, with locations

**Cannot fail / tautological**
- `packages/signing/test/ticket.test.ts:245` — `expect(forged.length).toBeGreaterThan(0)` on `'x'.repeat(120)`.
- `ticket.test.ts:258` — `expect(smuggled.ticketId).toBe(authorised.ticketId)`; same object spread both sides.
- `ticket.test.ts:232-239` — zero assertions, only `@ts-expect-error`.
- `tests/security/audit.test.ts:183` — `expect(fields).toBeDefined()` on a literal.
- `tests/security/policies.test.ts:251` — `expect(index).toBeGreaterThanOrEqual(0)` on `.entries()`.
- `tests/security/api.test.ts:1197` — `expect(JSON.stringify(granted.json())).toContain(token ?? 'absent')` where `token` was *read out of that same response*.
- `tests/unit/sql-hygiene.test.ts:81,83` — `expect(sql?.[0]).toBeDefined()`, a regex-against-a-literal self-test; and the scanner only matches backtick literals, so concatenated SQL (`api.test.ts:774`-style) is invisible to it.

**Broad rejection — passes on any error, not the named refusal**
- `tests/security/immutability.test.ts:349-351` — `/does not hold owner|violates foreign key constraint/`: an FK violation alone satisfies it, so the trigger is *not* proven.
- `immutability.test.ts:376`, `:450`, `:145`, `:251`; `decisions.test.ts:411,417` (`…|check constraint`).
- `packages/chain-evm/test/construct.test.ts:152` — `expect(after === null || after !== built.signingDigest).toBe(true)`.

**Vacuous passes**
- `tests/security/identity.test.ts:407-412` — a `for` loop over rows with an inner `if`; an empty result set asserts nothing (and RLS already scopes the read).
- `tests/security/console.test.ts:339-345` — loop body with no length guard.
- `packages/policy-engine/test/properties.test.ts:135-165` — the documented offender, still shaped that way: `:142 if (decision.outcome !== 'ALLOW') return;` over a generator that rarely produces ALLOW, so most runs assert nothing; same shape at `:174, 206, 219, 241, 247, 280, 304, 356`. `:129` runs 25 iterations of `bytes(f(x)) === bytes(f(x))`, which cannot fail.
- `tests/security/reservations.test.ts:129` — the Phase-2 concurrency gate at `numRuns: 8`.

**Circular, self-witnessed**
- `packages/chain-sui/test/adapter.test.ts:81` — "the fixture writer matches the decoder it is tested against"; its own header (`:14-17`) says a writer and a reader that guess alike agree with each other and nobody else. The file it names as the fix, `packages/chain-sui/test/vectors.test.ts`, **still does not exist**.

**Structural**
- `tests/security/global-setup.ts:23-63` replays migrations and **never truncates**: any future unscoped count is a latent flake; `api.test.ts:769-774`'s global `count(*) = 0` survives only because RLS fails closed, not because the table is empty.
- `tests/security/audit.test.ts:316` scans `generate_series(1,200000)` **twice** (`:341`, `:346` re-derive the same collision pair) against one shared Postgres — the recorded 30 s timeout.

## What this changes in the paper

1. §9 must state that **~120 of the cases assert behaviour of a mock**, and that no real signer exists in
   the repository — the strongest true sentence available is about *protocol* correctness across a process
   boundary with a mock provider, not about a signing device.
2. The four unproven properties (i, iv, xi, xiv) are the paper's "experiments we ran because the suite did
   not": E-11 (delete an audit run as owner, then verify) — **DONE 2026-11-01**, E-02 (signer clock at
   runtime, through `startSigner`) — **DONE 2026-12-22, 6/6**, E-04 (ticket minted from constructed bytes;
   digest equality with the bound `signing_digest`) — **DONE 2026-12-22, 21/21**, and the owner-vs-`ari_app`
   privilege split for (vii) — **DONE 2026-12-22, 10/10 (E-03)**, which also measured double-settle
   concurrently for the first time. Only (i) remains unmeasured.
3. Property tests cannot be cited as evidence without a seed. Either add fixed seeds or report them as
   non-reproducible — the brief demanded reproducible seeds, and today the repo has none. *Partially
   addressed 2026-12-22:* E-03's schedule run pins `seed: 20261222` and reports counterexamples with
   it; the suite's own `fc.assert` sites are still unseeded.
4. Broad-rejection regexes mean several "refusal" results in §9 are *not* attributable to a specific guard
   until tightened. Tighten them as part of E-04 rather than quoting them as-is.
