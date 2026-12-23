# ari — evidence map

Every paper claim maps to something re-read from the source today, a measurement taken today, or a
dated recorded run. Nothing here is recalled. `Status` is the whole point: a claim marked
`RECORDED-RUN` must not be printed as if it were measured for the paper, and `NOT-TRUE` claims are
kept visible because the paper's value is partly in refusing them.

Convention: the system is written **ari** (lowercase) in prose; `@ari/*` are packages; `ari` is the CLI.
Paths are repo-relative. Line numbers are as of `feat/chain-binding` @ `7af604a` + today's two edits
(`migrations/017`, `tests/security/decisions.test.ts`), and go stale — the claim is the file, the line
is a pointer.

## A. Architecture and mechanism

| # | Claim | Evidence | Status |
|---|---|---|---|
| A1 | Two deployables; the decision plane holds policy and the signer holds the key | `apps/api/`, `apps/signer/`, `packages/signing/` | VERIFIED-IN-CODE |
| A2 | Exactly three outcomes: `ALLOW`, `REQUIRE_HUMAN_APPROVAL`, `DENY` | `packages/policy-engine/src/index.ts:238-265` (`deny`/`escalate`/`note` constructors) | VERIFIED-IN-CODE |
| A3 | The digest is derived inside the engine and never accepted from the caller | `index.ts:215-226` — `digestOf()` memoises `computeDigest(candidate, {policyVersionId})`; header records that `evaluate()` used to take `state.digest` | VERIFIED-IN-CODE |
| A4 | `DENY` carries no digest | `index.ts:238-245` — `deny()` omits the field entirely; `escalate()` sets it | VERIFIED-IN-CODE |
| A5 | `canon/v1` is type-tagged, length-prefixed, keys-sorted; refuses `number` and non-plain objects | `packages/transaction-engine/src/index.ts:28-29` (`CANONICAL_VERSION`, `PREFIX`), `:38-72` (`canonicalEncode`), `:70-73` float refusal, `:55-59` prototype guard | VERIFIED-IN-CODE |
| A6 | Digest = sha256 over the canonical encoding, branded return | `transaction-engine/src/index.ts:106-112` `computeDigest` | VERIFIED-IN-CODE |
| A7 | One field allowlist, owned by the schema package | `packages/schemas/src/transaction.ts:166-182` | VERIFIED-IN-CODE |
| A8 | A test forces every candidate key to be digested or excluded | `transaction.ts:184-191` (`DELIBERATELY_NOT_IN_DIGEST = ['requestId','idempotencyKey','usdEstimate']`) + the completeness test it names | VERIFIED-IN-CODE (test itself: SEE-B-3) |
| A9 | Recipient/amount/chain/asset are immutable after a decision | `transaction.ts:193-194` `IMMUTABLE_AFTER_DECISION` | VERIFIED-IN-CODE |
| A10 | Active policy version is mixed into the digest | `transaction-engine/src/index.ts` `canonicalize` sets `selected.__policyVersion = context.policyVersionId` | VERIFIED-IN-CODE |
| A11 | A ticket must have an ALLOW underneath it, enforced by a trigger | `migrations/002_decisions_and_tickets.sql:42-73` `ari.ticket_requires_allow()` + `signing_tickets_require_allow` | VERIFIED-IN-CODE |
| A12 | Ticket claims are a strict schema with amount, nonce, expiry, authority mode | `packages/schemas/src/contracts.ts:271-296` | VERIFIED-IN-CODE |
| A13 | `mintTicket` derives the tenant from the decision row, never from the caller | `packages/ledger/src/decisions.ts:70-90` (`SELECT d.org_id … FROM authorization_decisions d WHERE d.id = $2`, `rowCount===0` → throw) | VERIFIED-IN-CODE |
| A14 | A chain artifact is required in the type to mint a ticket, and the payload it names is stored with it | `ledger/src/decisions.ts:55-61` (`readonly artifact: ChainArtifact`, `bytes: Uint8Array` required) → `mintTicket` writes `artifact_bytes` (`migrations/019_the_ticket_carries_the_bytes.sql`, column named in `signing_ticket_is_immutable()`) | VERIFIED-IN-CODE, PERSISTED |
| A15 | Reservation states: claimed/held/settled/released/abandoned; never deleted | `packages/ledger/src/index.ts:55-71` | VERIFIED-IN-CODE; transitions raced and counted once by E-03 (2026-12-22) — MEASURED |
| A16 | The signer's verification sequence: open seal → TTL bound → clock-skew bound → expiry → wallet held → digest match → **chain artifact verified against the presented bytes** → redeem → provider | `packages/signing/src/signer.ts:160-242` (byte check at `:206-231`, before `store.redeem` at `:241`) | VERIFIED-IN-CODE |
| A17 | Both ticket lifetime and expiry are re-derived by the signer, not believed | `signer.ts:166-183` — TTL check, then `claims.issuedAtMs > now + TICKET_CLOCK_SKEW_MS`, then `now >= claims.expiresAtMs`; header states the endpoints are self-reported. The runtime `now` is wall time read per attempt (`apps/signer/src/main.ts:166`) — measured by E-02 (2026-12-22), not just read | VERIFIED-IN-CODE, MEASURED (E-02) |
| A18 | A `user_gated` wallet returns `AWAITING_USER_SHARE` and deliberately does NOT consume the ticket | `signer.ts:234-238` — and it now sits *after* the byte check, so the payload is verified even for a ticket this process cannot finish | VERIFIED-IN-CODE |
| A19 | Approval tokens seal an explicit field list; the transaction canonicaliser is not reused | `packages/approvals/src/token.ts:63-76` | VERIFIED-IN-CODE |
| A20 | Approval verification HMACs the bytes it received, ring-aware, and cannot name which key failed | `token.ts:78-114` + its comment on the ambiguity price | VERIFIED-IN-CODE |
| A21 | Expiry judgements are SQL predicates, not process comparisons | `AGENTS.md` "No credential function takes a caller's clock"; credential path reads `revoked_at <= now()` / `expires_at <= now()` | VERIFIED-IN-CODE (regression: E-08) |
| A22 | Risk scoring has no `outcome` field, so it structurally cannot decide | `packages/risk-engine/src/scoring.ts:1-15` header; `RiskAssessment` has `score/level/signals/explanation`, no outcome (`schemas/src/contracts.ts:183-196`) | VERIFIED-IN-CODE |
| A23 | Nine signals are computable; five declared names are excluded by the type | `scoring.ts:41-51` (`WEIGHTS`, 9 keys) and `:36-40` (`ComputedSignal = Exclude<…6 names>`) | VERIFIED-IN-CODE — note: 6 excluded, 9 computed |
| A24 | A missing risk assessment is itself a decision | `policy-engine/src/index.ts:402-414` — `state.risk === null` → deny or escalate on the policy's fallback, with a comment saying the old shape was silently permissive | VERIFIED-IN-CODE |
| A25 | Simulated answers are advisory and recorded with block/chain/timestamp | `packages/simulation/` + `AGENTS.md` "Ran against a chain" | RECORDED-RUN 2026-09-26 |
| A26 | Audit chain is a per-tenant hash chain with the head cached inside the transaction, made sound by the tenant advisory lock | `packages/audit/`, `AGENTS.md` thread 10a | VERIFIED-IN-CODE / MEASURED earlier |
| A27 | A deleted contiguous run cannot be verified as "nothing missing" because the window claim takes its anchor from the log | audit `verifyEventLog` anchor design | VERIFIED-IN-CODE (design), SEE-E-11 for coverage |
| A28 | `signing_tickets` is the one tenant-bearing table with no row security (signer redeems cross-tenant) | `migrations/011_*` documented exception; `tests/security/decisions.test.ts:255-260` | VERIFIED-IN-CODE |
| A29 | The app role is `ari_app`, set at connect time, and services refuse to start otherwise | `packages/ledger` pool setup + `AGENTS.md` decisions | VERIFIED-IN-CODE |
| A30 | Chain adapters: `chain-core` contract, `chain-evm`, `chain-sui` implement it | `packages/chain-*/src/` listing 2026-11-01 | MEASURED-TODAY |
| A31 | **`chain-solana` does not exist** | `ls -d packages/chain-*` → core, evm, sui only | MEASURED-TODAY |
| A32 | `txDigest` is nullable because an unsigned EVM payload has no transaction hash | `packages/chain-core/src/adapter.ts:362` + `migrations/017` header | VERIFIED-IN-CODE |
| A33 | Fee fields are mandatory and digested (`gasLimit`, `maxFeePerUnit`, `maxPriorityFeePerUnit`) | `packages/schemas/src/transaction.ts:38-52` | VERIFIED-IN-CODE |
| A34 | EVM construction round-trips through its own reader and refuses `DECODER_ERROR` | `packages/chain-evm/src/construct.ts` header | VERIFIED-IN-CODE |
| A35 | Three EVM payloads signed and mined by anvil; construct-vs-node digest equality asserted | `packages/chain-evm/test/vectors/evm-signing-payloads.json` + `scripts/gen-evm-signing-vectors.mts` | RECORDED-RUN 2026-10-27 |
| A36 | `@ari/client` is Apache-2.0 while the platform is BUSL-1.1; nothing published | root `LICENSE` line 1, `packages/client/LICENSE` line 1, `package.json` license fields | MEASURED-TODAY |
| A37 | `chain-core` ↔ `schemas` is a **cyclic workspace dependency** | `pnpm install` warning 2026-11-01 + `packages/chain-core/package.json:11-14` depends on `@ari/schemas` while `packages/schemas/package.json` gained `@ari/chain-core` | MEASURED-TODAY (new finding; see D-7) |

## B. Enforcement gaps that are TRUE today (the paper must not overstate)

| # | Statement | Evidence | Status |
|---|---|---|---|
| B1 | ~~The signer compares `sha256(caller-supplied canonical string)` to the ticket's `canon/v1` tail — it does **not** verify chain bytes~~ **SUPERSEDED 2026-12-22**: the canonical-string comparison is still there (`signer.ts:192`), and it is now *preceded* by the payload check (`:206-231`) — both are enforced | was `signer.ts:104-106`, `:155-159`; now `signer.ts:192` + `:206-231` (`verifyEvmArtifact`) | WAS-TRUE-2026-11-01, CLOSED-BY `d576d7a`, PROVEN BY E-04 |
| B2 | ~~Invariant 3 ("the signing boundary enforces the authorization against the chain artifact") is therefore **reachable but not enforced**; Part A binds the columns, Part B is absent~~ **SUPERSEDED 2026-12-22**: Part A (`017`) + persistence (`019`) + Part B (`verify.ts`, wired through `redeemAndSign`) are all in place | was `migrations/017` header + `AGENTS.md` "None of this is enforced yet"; now `packages/chain-evm/src/verify.ts`, `scripts/e04-part-b.mts` (21/21), `tests/security/pipeline.test.ts` | WAS-TRUE-2026-11-01, CLOSED-BY `d576d7a`, PROVEN BY E-04 |
| B3 | `TicketClaims` on `main` carries only `canon/v1`; the chain-bound version exists only on `feat/chain-binding` | `git diff --stat main feat/chain-binding` → `contracts.ts +20` | MEASURED-TODAY |
| B4 | ~~The branch's security suite is red (14 failures across 4 files in a combined run) while `main` is green~~ **SUPERSEDED 2026-12-22**: every one of the 14 was a fixture gap; the branch is green | was `/tmp/exp-sec-full.log` (2026-11-01); now `pnpm test:security` **276/276, 16 files, rc=0** on `d576d7a`+ | WAS-TRUE-2026-11-01, CLOSED |
| B5 | Both deployed services run `SIGNING_PROVIDER=mock` and `SIMULATION_PROVIDER=mock` | `AGENTS.md` thread 14 | RECORDED; re-verify before publishing |
| B6 | No server-side price feed: a `usd_gte` rule therefore always escalates rather than deciding | `policy-engine/src/index.ts:537-552` (absent → `return true`; stale or future-stamped → `return true`) | VERIFIED-IN-CODE |
| B7 | Nonce authority is asserted in a comment and enforced by nothing; the guard field is null unless a deployment supplies an observed value | `schemas/src/transaction.ts:39`, `chain-evm` `EvmValidationPolicy.expectedNonce` | VERIFIED-IN-CODE |
| B8 | `usageOf` supplies `ikaSpentTodayRaw: 0n`, so the signing-budget rule cannot fire | `AGENTS.md` thread 10b | RECORDED; re-read the file before citing |
| B9 | Minted-but-unredeemed tickets accumulate; the table has no row security and nothing prunes | `AGENTS.md` thread 12; live count 2026-11-01: **5,709 tickets, 84 with a chain binding** | MEASURED-TODAY (count) |
| B10 | Ika/dWallet address derivation is not implemented; signer-backed wallets are `WALLET_ADDRESS_UNKNOWN` (a refusal by design) | `AGENTS.md` thread 11(d), `docs/ASSUMPTIONS.md` §6.1 | RECORDED |
| B11 | No external security review has been done (Phase 11 not started) | `AGENTS.md` phase table | RECORDED |
| B12 | The console renders a labelled sample tenant; its vocabulary is copied from named packages | `AGENTS.md` phase 10 row; `apps/web/lib/ari/sample.ts:628` builds `canon/v1:<uuid hex>` — a fixture digest | MEASURED-TODAY |

## C. Defects found, fixed, and regression-tested (results section material)

| # | Defect | How it was found | Fix | Regression | Status |
|---|---|---|---|---|---|
| C1 | **`017`'s `signing_tickets_chain_known` CHECK was bypassed by SQL three-valued logic**: `chain='evm'` with `signing_digest`, `bytes_sha256`, `byte_length` NULL evaluates the conjunction to UNKNOWN, and a CHECK accepts UNKNOWN. A ticket could claim a chain binding while naming no bytes. | E-01 (2026-11-01): four `INSERT … SELECT` probes accepted, then reproduced deterministically by stripping the guards from the migration and running the suite → exactly 3 named cases fail | Guards `IS NOT NULL` added for the three columns; migration re-applied twice with RC=0 against a DB holding 84 bound rows | `tests/security/decisions.test.ts` → 5 refusal cases + 1 acceptance control, savepoint-wrapped; **seen to fail** against the un-guarded predicate | FIXED-TODAY, PROVEN-IN-BOTH-DIRECTIONS |
| C2 | A refusal test that writes when it should refuse: the first version of C1's tests committed 6 rows on failure, and the restored migration then refused to validate (`ADD CONSTRAINT` violated by existing rows), poisoning every later run | My own mutation experiment failed and the next suite run died in `global-setup` | Tests rewritten with `SAVEPOINT probe` / `ROLLBACK TO probe` so nothing persists either way | Debris count after the failing run: **0** | FIXED-TODAY |
| C3 | `@ari/chain-core` was unlinked in `node_modules` on the branch, so `packages/schemas/src/contracts.ts:19` failed to import and every suite errored at collection — presented as "test failures" but was an install-state artifact | `npx vitest run tests/security/decisions.test.ts` → `Cannot find package '@ari/chain-core'` | `pnpm install --frozen-lockfile` (lockfile untouched, verified by `git status`) | n/a — environment | RESOLVED-TODAY, recorded as a methodology trap |
| C4–C8 | The five recorded 2026-10-25 chain-adapter defects (digest split index, empty-hex harness crash, missing barrel file, no `ChainAdapter` implementation, incomplete type re-exports) | session file | each was addressed in `7761aea` era | — | NOT-YET-REVERIFIED — each must be re-read in the source before it appears in the paper (they may be fixed, and `index.ts` now exists, which suggests at least C4-3 is closed) |
| C9 | Caller-supplied clock affecting expiry; retired credentials authenticating | historical, fixed 2026-10-24 | DB-written `revoked_at`/`expires_at`, SQL verdicts | `tests/security/identity.test.ts` | RECORDED — E-08 re-checks the current source, not the story |
| C10 | Unscoped `count(*)` in a cross-suite assertion | historical | scope by `org_id` | see B-8 thread rule | RECORDED — E-09 greps the current suite for surviving unscoped counts (see D-6) |
| C11 | 68-byte calldata above 2^256 | historical (`a81111f`) | `encodeTransfer` throws; `VALUE_NOT_UINT256` added | `packages/simulation/test/encoding.test.ts` + **E-05 re-derived the boundary 2026-12-22** (14-point sweep in both encoders, `cast` oracle at all 7 accepted points, mechanical proof, `anvil` at the node) — 9/9, rc=0 | RECORDED, RE-DERIVED (E-05) |
| C12 | RLP long-form off-by-one, in the *oracle*, not the code | historical | n/a | `construct.test.ts` | **E-06 DONE 2026-12-23** — 239/239, rc=0; harness encoder (spec-written) byte-equal to `cast` across all 11 RLP branches, 18/18 inversions of the buggy header fail, 33+30 reader verdicts match pre-written expectations, 3 divergences recorded (all Ari-stricter: cast and anvil accept trailing bytes Ari refuses) | RECORDED, RE-RUN (E-06) |

## D. Open questions the paper must answer with a measurement, not a citation

1. Does the ticket's bound `signing_digest` survive a re-encoding of the same logical transaction (e.g. padded RLP length)? → **E-04 — ANSWERED 2026-12-22: it does not. 21/21 across all three vectors (`scripts/e04-part-b.mts`, rc=0), plus the pipeline-level case in `tests/security/pipeline.test.ts`.**
2. Can two concurrent authorizations both settle against a limit with room for one? → **E-03 — ANSWERED 2026-12-22: no, in every shape measured. 10/10, rc=0 (`scripts/e03-double-settle.mts`, `ari_app` with RLS). Direct double-settle moves the money once (status CAS); duplicate delivery of a daily+monthly request moves $1,000 once, raw *and* through `asTenant`; a settle racing a new reserve refuses the reserve under either serialisation; 15 seeded randomised schedules never exceed the cap. The suite's own gate still runs as table owner — the gap is now covered by the script, not closed in the suite.**
3. Does an approval made under policy version *n* still redeem after a rollback to *n−1*? → **E-07**
4. Are there unscoped row counts left in the suite that would pass on history? → **E-09**
5. Which of the 12 tests skipped in today's run are skipped *always* rather than for a missing dependency, and does any of them carry a security assertion? → **E-10**
6. Does any test assert on a value produced by a mock provider as though it were a chain fact? → **E-10b**
7. What does the `chain-core ↔ schemas` cycle (`A37`) cost: is there a rule the kernel can no longer enforce because the schema package now imports the adapter layer? → **E-12**
8. Does the signer's `TICKET_CLOCK_SKEW` bound hold against a ticket minted with a far-future `issuedAtMs` *and* an in-window expiry? → **E-02 — ANSWERED 2026-12-22: yes. Issued 60 s ahead with a 60 s in-window lifetime is refused before the store is consulted; note the refusal code is `TICKET_INVALID` with a detail naming the bound (`signer.ts:177-181`) — there is no `TICKET_CLOCK_SKEW` reason code, only the `TICKET_CLOCK_SKEW_MS` constant. 6/6, rc=0 (`scripts/e02-signer-clock.mts`, through `startSigner`).**

## E. Provenance of every non-code claim

- Test counts: measured 2026-11-01 — `main` (`a81111f`): typecheck RC=0, unit 564/564 (32 files), security 265/265 (16 files). `feat/chain-binding`: unit/typecheck **not yet re-measured today**; security 245 passed / 14 failed / 12 skipped (combined run, `4` files failing).
  **Re-measured 2026-12-22 on `feat/chain-binding` @ `d576d7a`/`7cf527b` (uncommitted work included):** `pnpm typecheck` RC=0 (0 errors); `pnpm test:unit` **572/572, 32 files, rc=0**; `pnpm test:security` **276/276, 16 files, rc=0**; `migrations/019` applied twice under `ON_ERROR_STOP`, RC=0 both times; E-04 `scripts/e04-part-b.mts` **21/21, rc=0**. **Re-measured again 2026-12-22 on `feat/chain-binding` @ `1ab7b4a` (the commit that added `scripts/e02-signer-clock.mts`):** typecheck RC=0; unit **572/572, 32 files, rc=0**; security **276/276, 16 files, rc=0**; E-04 **21/21, rc=0**; E-02 **6/6, rc=0**. **Re-measured again 2026-12-22 on `feat/chain-binding` @ `46f27f8` (the commit that added `scripts/e03-double-settle.mts`):** typecheck RC=0; unit **572/572, 32 files, rc=0**; security **276/276, 16 files, rc=0**; E-03 **10/10, rc=0**. **Re-measured again 2026-12-22 on `feat/chain-binding` @ `9e715b3` (the commit that added `scripts/e05-encoder-boundary.mts`):** typecheck RC=0; unit **572/572, 32 files, rc=0**; security **276/276, 16 files, rc=0**; E-05 **9/9, rc=0**. Two earlier intermediate runs hit load-related 30 s timeouts (`audit.test.ts`'s `hashtext` collision pair, `identity.test.ts`'s catalogue walk); each passed alone (21/21, 23/23) and `AGENTS.md` records the first as a known load artifact. Node v24.18.0 (the 2026-11-01 environment line says 26.3.0 — the box changed; re-check before publishing).
- Live database census 2026-11-01: `signing_tickets` 5,709 rows, 84 with a chain binding, 84 fully bound, 0 violating `signing_tickets_chain_known`; `authorization_decisions` with `outcome='ALLOW'`: 4,611 joined to a wallet.
- Historical runs quoted in the paper (6×$900 cap loop, approval loop, anvil simulation matrix) are from `~/ari/AGENTS.md` / `~/Ari/AGENTS.md` dated 2026-09-26, and the mainnet USDC and public-gateway measurements from `~/ari.AGENTS.threads.md` §11 dated 2026-09-29. They must be labelled as prior observations, or re-run.
- Related work and standards: awaiting the literature pass; nothing from memory enters §13.
