# ari — experimental results

Method per experiment (fixed in advance so the record is uniform): **property → threat and attacker
capability → initial state → procedure → expected → actual → implementation → verdict → remediation →
residual limits**. A result is only as good as its control: where an experiment can be inverted to make
a test fail, it is inverted, and the inversion is reported.

Environment for 2026-11-01's work: `~/Ari` @ `feat/chain-binding` (`7af604a`) plus two local edits;
PostgreSQL 18.4 client against the containerised server on `127.0.0.1:5435` (`ari-postgres`, healthy,
up 4 days); Node 26.3.0; vitest 5.0.1. `pnpm install --frozen-lockfile` (lockfile verified unchanged).
E-04 was run later, 2026-12-22, and states its own environment in its section (Node v24.18.0 — the box
changed between sessions).

| Exp | Property under test | Status |
|---|---|---|
| E-01 | Ticket-to-bytes binding is a database fact, not only a type | **DONE — defect found and fixed** |
| E-02 | Signer distrusts self-reported ticket clock | **DONE 2026-12-22 — 6/6, rc=0, through `startSigner`** |
| E-03 | A limit cannot be double-settled by two concurrent requests — and the reservation/settlement races hold at the privilege the service actually holds (`ari_app`), not only as table owner (answers test-inventory vii's wrong-privilege gap) | **DONE 2026-12-22 — 10/10, rc=0, both lines of defence measured** |
| E-04 | A re-encoded payload does not inherit the sealed digest | **DONE 2026-12-22 — Part B enforced; 21/21 across three vectors, rc=0** |
| E-05 | Calldata encoder refuses the top of the range, not just negatives | **DONE 2026-12-22 — 9/9, rc=0, boundary re-derived against `cast` and `anvil`** |
| E-06 | RLP long-form boundaries against an independent oracle | **DONE 2026-12-23 — 239/239, rc=0, 3 recorded divergences (all Ari-stricter)** |
| E-07 | An approval is bound to the policy version that produced it | **DONE 2026-12-23 — 29/29, rc=0, run twice with identical verdicts** |
| E-08 | Expiry/revocation judgements are made by the database | **DONE 2026-12-23 — 25/25, rc=0, run twice with identical verdicts** |
| E-09 | Unscoped row counts no longer hide behind history | **DONE 2026-12-23 — 11/11, rc=0, run twice with identical verdicts; committed `3b2be6f`, pushed** |
| E-10 | The 12 skipped tests: what they skip, and whether anything is silently unproven | **DONE 2026-12-23 — 9/9, rc=0, run twice with identical verdicts; committed `5aa5365`, pushed** |
| E-11 | Audit chain detects a deleted contiguous run | **DONE 2026-11-01 — cases a/b/e PASS, case (b) the stated ceiling** |
| E-12 | Cost of the `chain-core ↔ schemas` cycle on the kernel's import rules | **DONE 2026-12-23 — 8/8, rc=0, run three times with identical verdicts; committed `9383def`, pushed. RE-RUN 2026-12-24 after Phase 4: surface-5's literal proxy (any test mentioning `intent-engine`) fired on `tests/security/intent.test.ts`, a behavioral test that names `policy-engine` but not `transaction-engine`; proxy refined to count only tests naming both kernel roots, literal count printed beside it — 8/8, still 0/5; committed `af9f7c9`, pushed** |

---

## E-01 — the schema guard for ticket↔bytes binding was bypassable by NULL

**Property.** Invariant 3's database half: a row in `signing_tickets` that names a chain must name the
bytes the signature will cover — a chain-scoped signing digest, a SHA-256 of the serialized payload, and
a positive byte length. `migrations/017_the_ticket_names_the_bytes.sql` is the artifact that is supposed
to make this a fact about the *database*, on the codebase's own stated reasoning that a guard belongs
below the application because the application is the thing that can be buggy or compromised (T18).

**Threat and attacker capability.** An attacker who can write to `signing_tickets` with the privileges of
the application or the decision plane — a bug in the minting path, a compromised decision process, or a
future code path that mints without a constructed artifact. The capability assumed is *SQL writes*, not
key theft. The goal is a ticket that passes "is this bound?" checks while binding nothing, so that when
Part B lands (the signer recomputing the digest of the bytes it is shown) the comparison has no referent
— and the row still looks bound to any reader, dashboard, or reconciliation pass that tests
`chain IS NOT NULL`.

**Initial state.** Live test database, 5,709 tickets, of which 62 carried a chain binding, all 62 with
every field populated (which is *not* the same as the constraint enforcing it — the app populates them).
Constraint `signing_tickets_chain_known` as committed on the branch.

**Procedure.**
1. Read the predicate. Every non-guard sub-condition is either a regex match (`signing_digest ~ '…'`) or
   an inequality (`byte_length > 0`).
2. Attempt, inside a rolled-back transaction, `INSERT … SELECT` with `chain='evm'` and the byte columns
   omitted, then with `bytes_sha256 NULL`, then with `byte_length NULL`, then `byte_length = 0`, then an
   EVM row carrying a `sui/…` digest.
3. Fix the predicate by making the three columns explicitly `IS NOT NULL`-strict, and re-apply.
4. Invert: strip the guards from the *migration file* and re-run the new tests.
5. Restore, re-run.

**Expected behaviour.** Cases 1–4 refused by the constraint; case 5 refused (the cross-chain rule was
already correct); after the fix, the inversion in step 4 must make the regression tests fail — otherwise
the tests assert nothing.

**Actual behaviour.**
- Step 2, pre-fix: **all three NULL-shaped rows were accepted.** The zero-byte row and the cross-chain
  row were refused, as designed. `ADD CONSTRAINT` *validated* the NULL rows as satisfying the rule.
- Cause: in SQL's three-valued logic `NULL ~ 'pattern'` yields UNKNOWN, `TRUE AND UNKNOWN` yields
  UNKNOWN, and `FALSE OR UNKNOWN` yields UNKNOWN. A `CHECK` constraint rejects only `FALSE`; `UNKNOWN`
  passes. So `chain='evm'` with three NULL columns was a satisfying row.
- Post-fix: the same three inserts fail with
  `new row for relation "signing_tickets" violates check constraint "signing_tickets_chain_known"`.
  A well-formed row (with `tx_digest` legitimately NULL, which is the EVM case) still inserts — the guard
  is not over-strict. Restoring the guard also re-validated 84 existing bound rows without error.
- Inversion (step 4): **3 failed | 3 passed** — precisely the three NULL shapes failed, while the
  zero-byte, cross-chain, and well-formed cases passed. That is the control that makes the fix and the
  tests both evidence rather than decoration.

**Implementation.**
- Fix: `migrations/017_the_ticket_names_the_bytes.sql`, three `IS NOT NULL` conjuncts plus a comment
  stating the three-valued-logic reason, so the next reader does not "simplify" it away.
- Tests: `tests/security/decisions.test.ts` → `describe('a ticket that names a chain must name the bytes')`,
  6 cases, driven from a shape table so a new column has an obvious place.
- Replay proof: `psql -v ON_ERROR_STOP=1 -f migrations/017…` twice, RC=0, 0 error lines, before and after.

**Remediation discovered along the way (C2).** The first version of these tests used
`expect(withTransaction(…)).rejects.toThrow(…)`. When the guard was absent nothing errored, so the
transaction **committed**, the assertion failed afterwards, and 6 rows landed in `signing_tickets`. The
next suite run died in `global-setup` with *"check constraint … is violated by some row"* — the discovery
run had poisoned the database for every run after it. Fixed by wrapping each attempt in
`SAVEPOINT probe` / `ROLLBACK TO probe`, after which the failing run leaves **0** rows. The six
experiment rows were deleted by explicit id after confirming they were all mine (fixture digest
`canon/v1:aaaa…`, unredeemed, `created_at` within the experiment minutes). This is a general property of
refusal tests over a database that is never truncated: **a test that asserts rejection must be written so
that its own failure cannot persist state.**

**Methodology traps worth citing.**
- Mutating the live schema and then running the suite proves nothing, because the suite's `global-setup`
  re-applies every migration before workers start — it silently reverted my first mutation and the tests
  "passed" against the strong predicate. The mutation has to be made in the migration file.
- `cp` and `rm` are aliased to `-i` on this machine; a `cp` in a `&&` chain prompted, read nothing, did
  nothing, and left the mutated file in place. `command cp -f` is the only safe form in a script.
- An `INSERT … SELECT` that selects nothing reports success with zero rows, which is indistinguishable
  from an accepted attack unless the cardinality of the `SELECT` is measured. It was measured here
  (4,611 ALLOW decisions joined to a wallet) *after* the first probes, so the earlier probes were
  re-run through the test harness, which asserts on the error text.

**Verdict.** Defect confirmed, fixed, regression-tested in both directions, and the fix verified to leave
existing data valid. **Impact while unremediated: defence-in-depth, not a live bypass** — no application
path mints such a row today, because `mintTicket` takes a required `ChainArtifact` and populates all five
columns (all 84 bound rows in the live database are fully populated). The claim being repaired is the
weaker-sounding but more important one: the property the migration says the *database* enforces was
enforced only by TypeScript.

**Residual limits.**
- The constraint still accepts `chain IS NULL` rows — that is deliberate (17 migrations of existing
  history, and a NOT NULL would make the migration unreplayable against a database that already holds
  tickets, as `017`'s own comment says). Consequence: "boundness" is optional per row, and the caller of
  the check must ask for it. The right follow-up is an assertion at the minting boundary rather than a
  schema NOT NULL, plus a reconciliation query that reports tickets minted unbound.
- Nothing yet verifies that the bound `signing_digest` corresponds to the bytes actually signed, because
  the signer still compares a caller-supplied canonical string (`signer.ts:104-106`, `:155-159`). That is
  E-04 and Part B, and until Part B lands this fix hardens the *record*, not the *check*.
  **Superseded 2026-12-22:** Part B landed and E-04 was run — see the E-04 section below. The bullet stays
  because it is what was true when E-01 was measured, and the distance between the two is the point.
- A writer with owner privileges can `DROP CONSTRAINT`; RLS does not help here because this table
  deliberately has none (`011`). The guard is against mistakes and a compromised application role, not
  against the DBA.

---

## E-11 — what the audit verifier actually answers when history is removed

**Property.** "Append-only" and "no break from &lt;event&gt; to the chain head" — the trail's two
promises, and the second one is what an operator is *told*. The suite asserted refusals of DELETE and
UPDATE from every role; **no test had ever removed rows and asked the verifier** (confirmed by the
independent inventory pass: `verifyChain` emits only `HASH`/`LINK`, and every delete test expects the
statement to be rejected).

**Threat and attacker capability.** An actor who can remove committed audit rows: the table owner, or
anyone who can `DISABLE TRIGGER`. The question is not "can they" (DDL is out of reach of every guard
here) but *what the verifier says afterwards* — because the paper's §6 claim is that the claim is
checkable.

**Initial state.** Fresh synthetic tenant, 5 chained events. Verified clean first
(`verifyChain(pool, orgId).ok === true`), so a later break cannot be an artifact of the fixture.

**Procedure and results.**

| Case | Attack | Expected | Actual | Verdict |
|---|---|---|---|---|
| a | delete the middle 2 rows, verify | exactly one `LINK` break at the row after the gap, `events: 3` | as expected | **PASS** |
| b | delete the newest 2 rows, verify | `ok: true` with a *different* head | as expected | **PASS — and this is the ceiling, not a bug** |
| c | `DELETE` under `SET LOCAL ari.audit_maintenance='amend'` | either permitted, or refused loudly | **`DELETE 0`** — silently affected no rows while `UPDATE` under the same flag reported `UPDATE 1` | **DEFECT (C13)** |
| d | `TRUNCATE ari.audit_events` as owner | refused (the guard exists to say no) | refused only *after* `018`; before it, no TRUNCATE trigger existed and the catalogue reported `has_table_privilege('ari','ari.audit_events','TRUNCATE') = true` | **DEFECT (C14), now refused** |
| e | `TRUNCATE` under the amendment flag | permitted (stated intent) then rolled back; org's 5 rows intact | as expected | **PASS** |

**Case (a) is the interesting positive result.** The single break is a `LINK`, not a `HASH`: the
surviving rows are untouched, so each still recomputes its own hash correctly. A verifier that hashed
rows and compared to the stored column — which is what "verify the chain" naively means — would call
this trail clean. Only the link walk notices that the row after the gap points at a hash that is no
longer in the chain.

**Case (b) is the limitation the paper must state, now with a measurement behind it.** After removing
the tail, `verifyChain` returns `ok: true` with three events and a *different* head. That is not a
defect: the remaining rows are internally consistent, so the verifier answers the question it was built
to ask. Making truncation visible requires holding a head from somewhere else — which is exactly why the
report exports `head`, and exactly what Certificate Transparency provides and ari does not: a signed tree
head, consistency proofs between heads, and external monitors. The test asserts the true behaviour
(`ok: true`, `events: 3`, `head` changed) so that a future claim of tamper-evidence without that
qualifier fails a test rather than a reviewer.

**C13 — the amendment hatch could not amend, in one direction only.** `003`'s guard is
`BEFORE UPDATE OR DELETE … FOR EACH ROW`, and its escape branch returned `NEW` for every operation. In a
BEFORE DELETE row trigger **`NEW` is null**, and a null return from a BEFORE trigger means "skip this
row". So under `SET LOCAL ari.audit_maintenance = 'amend'`, UPDATE worked (`UPDATE 1`, measured) and
DELETE became a silent `DELETE 0` against rows that demonstrably existed. The damage is epistemic: an
operator following the documented procedure reads zero affected rows and concludes the row was never
there. Fix: the hatch now raises `… is not permitted, even under amendment` for DELETE while still
permitting UPDATE — refusal over a capability nobody asked for, and consistent with the file's own
reasoning that amending a trail is an edit rather than an erasure. Regression test asserts both halves
(the refusal, and that UPDATE still works under the same flag), so the guard cannot quietly stop
functioning in either direction.

**C14 — TRUNCATE was never in the set of things "append-only" meant.** Found by asking the catalogue
rather than the docs: zero TRUNCATE triggers on the table, and the owner holds TRUNCATE. `018` adds a
`BEFORE TRUNCATE … FOR EACH STATEMENT` guard that honours the same flag, so a stated amendment can empty
the trail and an unstated one cannot. `ari_app` has no TRUNCATE privilege (verified by
`has_table_privilege`), so this closed a DDL-adjacent gap rather than an application-role one — and the
guard is deliberately bypassable by intent-statement, because a guard that cannot be opened becomes a
reason to `DROP TRIGGER`, which no row-level defence can prevent.

**My own methodology failure, recorded because it is the repo's most-repeated one.** The first version of
case (e) counted `audit_events` **globally** to prove nothing had been lost. In a combined run against one
shared Postgres with fifteen parallel workers, that count is other suites' traffic: the test failed with
`expected '229104' to be '229087'`. Corrected to a tenant-scoped count (`WHERE org_id = …`, or count
nothing) — the same class as thread 8's historical `count(*)` bug, reproduced by me eleven minutes after
reading about it.

**Residual limits.** Deletion by `DISABLE TRIGGER`/`DROP TRIGGER` remains possible to anyone with DDL
rights, and case (b) shows the verifier cannot see its result on a tail; the protection is therefore
"the trail resists every writer, and the verifier resists every edit short of wholesale removal of
recent history". Fixing that properly means an external witness (periodic head publication, a Merkle
tree, or a second log) — recorded as future work, not as a property ari has.

---

## E-04 — a re-encoded payload does not inherit the sealed digest

**Property.** Invariant 3's *check*, not its record. The digest sealed into a ticket is the digest of
the bytes a signature will cover, so: (i) the value sealed is the value the adapter recomputes from the
bytes the signer is handed, and (ii) any other byte string — including a re-encoding of the same logical
transaction — does not inherit it, and is refused before the ticket is spent.

**Threat and attacker capability.** Anyone who can influence what the signing process is handed while
holding a valid ticket: a corrupted transport, a substituted payload, a decision plane that seals a
consistent description and then delivers different bytes. The ticket is a capability; the question is
whether that capability is scoped to *these bytes* or to *a request*.

**Initial state.** No database. Three tickets — one per golden vector in
`packages/chain-evm/test/vectors/evm-signing-payloads.json`, the payloads anvil 1.8.1 signed and a block
accepted (a 52-byte native transfer, a 68-byte-calldata ERC-20 transfer, an unlimited ERC-20 approve) —
each sealed by `sealTicket` over the output of `constructEip1559Payload` for its own vector, presented
through `redeemAndSign` with `verifyArtifact = verifyEvmArtifact`, which is exactly the wiring
`apps/signer/src/main.ts` installs. Node v24.18.0, `~/Ari` @ `d5f61f4` plus this session's uncommitted
work, 2026-12-22.

**Procedure and results.** One script, seven expectations per vector — **21 total**,
`node --import tsx scripts/e04-part-b.mts`, **rc=0, 21/21**:

| # | Presentation (each of the three vectors) | Expected | Actual | Verdict |
|---|---|---|---|---|
| 1 | the canonical payload | SIGNED | `SIGNED` ×3 | **PASS** (control) |
| 2 | one bit flipped | `REJECTED CHAIN_BYTES_DIGEST_MISMATCH`, nothing spent | as expected, `provider=0, store=0` ×3 | **PASS** |
| 3 | non-minimal RLP list header, same transaction | refused | `CHAIN_BYTES_DIGEST_MISMATCH`, `provider=0` ×3 | **PASS** |
| 4 | byte hash right, `signingDigest` names another vector's transaction | refused | `CHAIN_BYTES_DIGEST_MISMATCH` ×3 | **PASS** |
| 5 | inversion: presentation 3 through `() => ({ok: true})` | SIGNED | `SIGNED` ×3 | **PASS** |
| 6 | sealed digest == `evmSigningDigestOf(bytes)`, sealed sha256 == sha256(bytes) | true | `digest: true; sha256: true` ×3 | **PASS** |
| 7 | re-encoded payload's recomputed digest | differs or is `null` | `null` vs the sealed digest ×3 | **PASS** |

**Row 5 is what makes rows 2–4 attributable.** The same three presentations, through a verifier that
never says no, are all signed — so the refusals are the byte check's answers, not an artifact of the base64
round trip, the store, the wallet list or the clock. Before Part B that inversion *was* the production
behaviour: the boundary hashed the caller's canonical string and never looked at a payload.

**Row 3 is the property in E-04's title.** Two byte strings, one logical transaction: the padded form
decodes to the same fields under a lenient reader, and it must not inherit the canonical form's sealed
digest. The rewrite is chosen from each payload's own list header — the 52-byte native transfer carries a
short-form list (`0xc0+len`) padded to the one-byte long form, the two 114-byte ERC-20 payloads carry
`0xf8 LL` padded to `0xf9 00 LL` — so all three are shapes a lenient reader accepts as the canonical one.
None inherits the digest: the reader refuses the non-minimal length outright (`MALFORMED_BYTES …
zero-padded`), so `evmSigningDigestOf` returns `null` rather than a familiar digest. The adapter-layer
version of this (`construct.test.ts:165`) predates Part B; what is new is that the same payload is refused
*at the signing boundary*, with the ticket already sealed.

**Row 4 separates the two digests.** A binding whose `bytes_sha256` is the presented payload's own hash
but whose `signing_digest` names a *different* vector's transaction is refused — for each vector, with the
next one's digest — which means the two fields are checked independently rather than corroborating each
other.

**Implementation.** `scripts/e04-part-b.mts` (the seven-per-vector run above). The same property also runs
in the suite, on the real path rather than a fixture:
`tests/security/pipeline.test.ts` → *"`refuses a payload that is not the one the ticket bound, and spends
nothing on it"`* — `authorize` constructs the bytes, seals them into a ticket, one flipped byte is
refused with `CHAIN_BYTES_DIGEST_MISMATCH` (provider 0, store 0), and the honest payload then signs with
the same ticket and the same store.

**Gates, same session, quoted with the command** (`~/Ari`, `d5f61f4` + uncommitted):
`pnpm typecheck` RC=0 (0 errors, including the script); `pnpm test:unit` **572/572, 32 files, rc=0**;
`pnpm test:security` **276/276, 16 files, rc=0**; `migrations/019_the_ticket_carries_the_bytes.sql`
applied twice under `ON_ERROR_STOP`, RC=0 both times. Two load-related timeouts occurred in intermediate
runs (`audit.test.ts`'s `hashtext` collision pair, `identity.test.ts`'s catalogue walk); each passed when
re-run alone (`21/21`, `23/23`), and both are recorded in `AGENTS.md` as load artifacts rather than
removed from the record.

**Verdict.** PASS — the property holds, in both directions: the authorized bytes sign, every other byte
string is refused, and the refusal disappears when the check is removed (which is the measurement that
makes it a check).

**Residual limits.**
- **The verifier is EVM-only.** A ticket binding `sui` is refused as `CHAIN_IDENTITY_MISMATCH` — an
  identity refusal, not a content one. No payload on any other chain is verified by anything.
- **Still a mock provider.** `apps/signer/src/main.ts:92` exits unless the provider is `mock`, so every
  SIGNED here is a mock's acknowledgement. What is measured is protocol correctness across the boundary,
  not signing-device behaviour — the same ceiling the paper states elsewhere.
- **The bytes cross a process boundary in the HTTP body** (base64, size- and shape-bounded at the
  handler). The check protects the *content* of that body; it does not protect the channel, and
  non-canonical base64 is caught only by re-encoding (Node's decoder discards what it does not
  understand rather than failing).
- **`artifact_bytes` is nullable in the database** (`019`, deliberately: a NOT NULL would make the
  migration unreplayable against a database already holding tickets). Presence is enforced by the
  application — `ChainArtifact.bytes` is required, and a pre-`019` row cannot be re-sealed because
  `storedArtifact` returns null and `replay()` refuses — but no schema constraint asserts it.
- **E-04 covers the vector set, not every payload shape.** All three golden vectors are exercised at the
  boundary (the claim is now "the vector set", not "one payload"), but they share one envelope type:
  EIP-1559, `0x02`, data either empty or ERC-20 calldata. A contract-creation payload, a blob
  transaction, or a non-EVM envelope is not covered by this experiment — and only EVM envelopes are
  covered by the verifier at all.

---

## E-02 — expiry is judged by the signer's own clock, and the shipped clock is wall time

**Property.** Both endpoints of a ticket's window are self-reported by the sealer, so the check is only
worth what the signing process re-derives: expiry and skew must be judged against *this* process's clock,
read per attempt. The half the suite could not reach (test-inventory property iv) is the wiring — every
suite test injects `nowMs: () => NOW`, so nothing established that the deployed signer supplies a live
clock at all.

**Threat and attacker capability.** Anyone who can mint or replay a ticket while holding the sealing key
(the HMAC key is shared by design): a window claiming to be issued now and expiring in a year, a ticket
presented after it expired, or a runtime whose clock was frozen at boot, taken from the ticket, or read
once per process instead of per attempt. The capability assumed is *ticket minting*, not key theft beyond
the key the design already shares.

**Initial state.** No fixture clock. `startSigner` — the composition root `apps/signer` actually runs —
against the suite's Postgres (`127.0.0.1:5435`), connecting as `ari_app` the way the deployed process
does, with its real `claimTicket` store, its real handler, an ephemeral port, and
`MockSigningProvider`. Three tickets sealed over one constructed EIP-1559 payload (chainId 31337,
21,000 gas, 1 Twei value): **valid** (issued now), **expired** (issued 120 s ago, so expired 60 s ago
with a full 60 s lifetime), **ahead** (issued 60 s in the future, beyond the 5 s skew bound, lifetime
in-window). The first two are minted into `signing_tickets` behind real `ALLOW` decisions; the third
deliberately has no row because it is refused before the store is consulted. Node v24.18.0, `~/Ari` @
`1ab7b4a`, 2026-12-22.

**Procedure and results.** `node --import tsx scripts/e02-signer-clock.mts`, **rc=0, 6/6**:

| # | Case | Expected | Actual | Verdict |
|---|---|---|---|---|
| 1 | `deps.nowMs()` twice, 40 ms apart | second read later, both within 100 ms of `Date.now()` | `t2-t1=42ms, drift=(-42ms, 0ms)` | **PASS** |
| 2 | expired ticket, runtime clock, through `signer.handle` | `403 TICKET_EXPIRED`, row not redeemed | `403 TICKET_EXPIRED`, `redeemed_at=null` | **PASS** |
| 3 | ticket issued 60 s ahead, runtime clock | refused with a detail naming the skew bound | `403 TICKET_INVALID — issued at …, which is more than 5000ms ahead of this signer's …` | **PASS** |
| 4 | valid ticket, runtime clock (control) | `202` with its own ticket id | `202 tkt_01a29e3c-8e6d…` | **PASS** |
| 5 | inversion: same expired ticket, only `nowMs` replaced (`expiresAtMs − 1`) | `202 SIGNED` | `202 tkt_01a29e3c-9105…` | **PASS** |
| 6 | the row behind case 5 is expired by wall time | yet case 5 redeemed it | `expiresAtMs=…035684 < now=…099722`, case 5 `SIGNED` | **PASS** |

**Case 5 makes case 2 attributable.** The same ticket, the same handle shape, the same store — only the
clock differs — and one is refused while the other signs. Before that inversion, case 2's refusal could
have been the seal, the wallet list, the digest or the store answering differently; it is the clock.
Case 4 is the other control: under the *same* runtime clock a valid ticket still signs, so cases 2 and 3
are not a signer that refuses everything.

**Case 6 records whose time the database uses.** `claimTicket`'s guard is `expires_at_ms > $3` where
`$3` is the presenter's `nowMs` — its own comment says so deliberately ("nowMs is the *presenter's*
clock … that direction is the whole point"), because the seal's expiry is a claim while the row's expiry
was fixed at mint. The measurement matters because "the database checks expiry" reads naturally as "the
database's *own* clock checks expiry", which is a different claim: credentials really do work that way
(test-inventory xii), tickets do not. The two ticket checks — the TypeScript one and the SQL one — share
one clock, so they are a defence against a forgotten check, not against a wrong clock.

**Two script errors, recorded because both produced a wrong answer that looked like a result.**
(1) The first version expected code `TICKET_CLOCK_SKEW` for case 3 and got `TICKET_INVALID`. There is
no `TICKET_CLOCK_SKEW` reason code — `TICKET_CLOCK_SKEW_MS` is the *constant*, and `signer.ts:177-181`
answers the skew branch with `TICKET_INVALID` plus a detail string. The grep that "found" the code had
matched the constant's name; re-reading the line corrected the expectation, and case 3 now asserts on
the detail text, which is what identifies the branch. (2) Cases 4 and 5 first failed
`TICKET_ALREADY_USED` because `mintTicket` generates the row id itself: the tickets were sealed with
their own ids, so `claimTicket`'s `WHERE id = $1` found nothing. The script now mints first, seals over
the row's id, and asserts the seal's window equals the row's `expires_at_ms` — the ordering bug is in
the script, but the refusal it produced is the store working.

**Implementation.** `scripts/e02-signer-clock.mts`. The property it measures is still *not* a suite test:
nothing in `pnpm test:security` boots `startSigner`, so a regression of `main.ts:166` to a frozen clock
would pass every gate except this script.

**Gates, same session, quoted with the command** (`~/Ari`, `1ab7b4a`):
`pnpm typecheck` RC=0 (0 errors, script included); `pnpm test:unit` **572/572, 32 files, rc=0**;
`pnpm test:security` **276/276, 16 files, rc=0** (re-run on this tree — see the gate note in §9.6 of the
paper for the load caveat).

**Verdict.** PASS — expiry and skew are judged against a clock this process reads per attempt, the
deployed wiring's clock is wall time, a refusal spends nothing, and the same ticket signs the moment the
clock is the only thing changed.

**Residual limits.**
- **Measured, not guarded.** E-02 is a script; the suite still injects its clock everywhere. A
  regression to a frozen or ticket-supplied runtime clock would not fail `pnpm test:security`.
- **One clock feeds both checks.** The TS expiry check and the SQL `expires_at_ms > $3` comparison
  consume the same `nowMs`. They catch a forgotten check; they cannot catch a wrong clock — a signer
  whose clock runs slow would be agreed with by its own database.
- **The skew refusal has no distinct reason code** (`TICKET_INVALID`, detail string only), so anything
  keyed on reason codes cannot distinguish "issued too far ahead" from "wallet not held". Observation,
  not a defect: the detail is precise and the refusal is correct.
- **Boundaries from one direction.** TTL (60 s) and skew (5 s) are violated, not swept: no claim here
  about behaviour exactly at `expiresAtMs == now` or `issuedAtMs == now + 5000` — the suite's
  `ticket.test.ts` covers adjacent fixed-clock cases.
- **Still a mock provider**, and the socket itself was not used: cases go through `signer.handle`, not
  HTTP. The clock lives in `deps`, which both paths share, but the transport is unmeasured here.

---

## E-03 — double-settle, and the concurrency gate at the privilege the service holds

**Property.** Two claims, neither of which the suite establishes as run.
(a) *Double-settle*: `settle` CASes on `status = 'HELD'`, but every suite test settles sequentially —
nothing drove two settles of one hold (or two deliveries of one request) concurrently, which is the
shape a duplicate delivery or a retry after a lost response produces.
(b) *Property (vii) at the right privilege*: the suite's concurrency gate — the brief's two-$4,000
example (`reservations.test.ts:90`) and the randomised schedule (`:129`) — runs through
`withTransaction(pool, …)`, role `ari`, the table owner, outside both the grants and row security.
The file's own header says an owner is blind to a class of bug and names the instance: the over-limit
path deleted its own idempotency claim while every test was green.

**Two lines of defence, measured one at a time.** Reading the source first changed the design: every
production money transaction runs through `asTenant`, which takes
`pg_advisory_xact_lock(hashtextextended(orgId))` as its **first statement** and holds it to commit
(`packages/identity/src/tenant.ts:97`), so same-org transactions cannot overlap at all. That gives
two independent mechanisms in front of the counter:

1. **the advisory lock** — the production shape (cases 9–10);
2. **the SQL guard alone** — the counter's `current_reserved + settled + $5 <= max` single-statement
   check-and-increment, the reservation status CAS, and RLS, with the advisory lock **removed**
   (cases 3–8). This is not a production path; it is the shape that answers "if line 1 were gone,
   does line 2 hold?", which is what the suite's owner-role gate cannot answer because an owner
   bypasses the RLS half of line 2 as well.

**Threat and attacker capability.** A caller who can issue concurrent authorization requests —
legitimately or by replaying a delivery — against a window with room for one. No key theft, no
malicious insider: the worst case is ordinary concurrency plus a duplicate delivery.

**Initial state.** A pool opened with `-c role=ari_app` the way `ari-api` opens its own (role
asserted at connect), 16 connections, row security on `ari.reservations` verified live
(`relrowsecurity = true`), a fresh org per case, `READ COMMITTED`. The *raw* shape is an
`ari_app` transaction that sets `ari.org_id` exactly as `asTenant` does and takes no lock. The
*production* shape is `asTenant` itself. Node v24.18.0, `~/Ari` @ `46f27f8`, 2026-12-22.

**Procedure and results.** `node --import tsx scripts/e03-double-settle.mts`, **rc=0, 10/10**:

| # | Case | Expected | Actual | Verdict |
|---|---|---|---|---|
| 1 | witness: `asTenant` shape | `role=ari_app`, tenant scope set | `role=ari_app, ari.org_id=org_01a29e8b-9e62…` | **PASS** |
| 2 | witness: raw shape | same role, RLS on the money table | `role=ari_app, …, rls=true` | **PASS** |
| 3 | brief's example, raw: two $4,000 vs $5,000 | one HELD, one refused, counter $4,000 | `["HELD","LIMIT_EXCEEDED"], held=4000000000, counter=4000000000` | **PASS** |
| 4 | randomised schedule, raw, **seeded** | 15 schedules ≤ cap, held sum = counter, integrity | `15/15, max admitted 4977402830, integrity after each` (seed 20261222) | **PASS** |
| 5 | one idempotency key, two concurrent raw claims | HELD + ALREADY_HELD, counted once | `["ALREADY_HELD","HELD"], counter=400000000` | **PASS** |
| 6 | settle racing a new reserve near the cap, raw | $2,000 refused either way; final (0 parked, $4,000 settled) | `settle=SETTLED, reserve=LIMIT_EXCEEDED, counter=(0, 4000000000), integrity=true` | **PASS** |
| 7 | two concurrent settles of one hold, raw | one SETTLED, one NOT_HELD, counted once | `["NOT_HELD","SETTLED"], (0, 700000000, settledRequests 1), integrity=true` | **PASS** |
| 8 | duplicate delivery, raw: two `settleForRequest`, daily+monthly | $1,000 moved once, counters exact | `moved total=1000000000, loser moved=0 after seeing 2 HELD row(s)` | **PASS** |
| 9 | duplicate delivery through `asTenant` | $1,000 moved once, counters exact | `moved total=1000000000, loser moved=0 after seeing 0 HELD row(s)` | **PASS** |
| 10 | concurrent over-cap reserves through `asTenant` | one HELD, one refused, critical sections disjoint | `["HELD","LIMIT_EXCEEDED"], intervals [..207264] vs [..207303] disjoint=true` | **PASS** |

**The two duplicate-delivery rows are the experiment's point.** Same money, same function, two
shapes: the raw loser *saw* 2 HELD rows and lost the status CAS (line 2 deciding alone); the
`asTenant` loser saw **0** rows because the advisory lock had already serialised it before it read
(line 1 deciding first, line 2 never consulted). Case 10 measures line 1 directly — the two critical
sections' wall-clock intervals do not overlap. Case 6 is the concurrency form of the latent money bug
the reservations header records (cap checked against parked money only): under *either*
serialisation the $2,000 is refused, because `current_reserved + settled` binds either way.

**Case 4 is reproducible where the suite is not.** The suite's `fc.assert` sites carry no seed
(test-inventory (b)) — a failing schedule cannot be replayed. This run pins `seed: 20261222`,
`numRuns: 15`, and reports the counterexample with its seed on failure.

**Three script errors, each of which produced a wrong answer that looked like a result.**
(1) A window key of `'sched'` violated `014`'s `reservations_window_matches_dimension` — `daily*`
keys must match `YYYY-MM-DD`. The first version's case 4 caught the constraint error inside
`fc.assert` and recorded a FAIL whose message named the seed rather than the real cause, while case
8 crashed on `'dup'`. (2) The raw witness typed `relrowsecurity` as a string; `pg` returns a
boolean, so `=== 'true'` failed against a correct database. (3) The duplicate-delivery fixture
settled by a `requestId` the holds never carried — `reserveInput` generated its own — so both
deliveries found 0 rows and "moved total=0" read like a double-settle refusal instead of a fixture
bug. All three are fixed; (1) and (3) are the kind that pass review if you only read the numbers.

**Implementation.** `scripts/e03-double-settle.mts`.

**Gates, same session, quoted with the command** (`~/Ari`, `46f27f8`):
`pnpm typecheck` RC=0 (0 errors, script included); `pnpm test:unit` **572/572, 32 files, rc=0**;
`pnpm test:security` **276/276, 16 files, rc=0**.

**Verdict.** PASS — the money moves once under a direct double-settle, under a duplicate delivery of
a two-window request, and under a settle racing a new reserve; the cap holds over seeded randomised
schedules at `ari_app` with RLS active and no advisory lock; and the production shape's advisory
lock is observed to serialise same-org critical sections. Property (vii)'s privilege gap is closed:
the gate now exists at the role the service runs as.

**Residual limits.**
- **The raw shape is a probe, not a path.** No production code runs a money transaction without
  `asTenant`; cases 3–8 measure the second line of defence deliberately, and their passing says
  nothing about the lock's own failure modes (a lock that is simply not taken because someone
  bypasses `asTenant` is exactly what case 10's witness cannot detect — the witness asserts the
  lock's *effect* for this call, not for every caller).
- **Finite schedules.** 15 seeded runs of 8–12 concurrent requests, not an exhaustive schedule
  space; the seed makes runs replayable, not complete.
- **No crash mid-transaction.** A process that dies between claim and capacity leaves a `PENDING`
  row the reclaim path reuses; that path exists and is tested sequentially, but no case here kills a
  transaction mid-flight to watch two survivors race it.
- **READ COMMITTED only**, single box, one Postgres. `SERIALIZABLE` is not used and not measured.
- **The loser's `rows` observation (case 8: 2, case 9: 0) is timing-shaped** — under a different
  schedule the raw loser could also see 0 rows. The invariant asserted is the money (moved once,
  counters exact); the row counts are evidence about *which* mechanism decided, not a stable output.
- **Cross-org concurrency is not exercised**: counters are keyed per `(org, agent, window,
  dimension)` and RLS scopes every statement, so two orgs cannot share a counter by construction —
  asserted by design, not measured here.

---

## E-05 — the encoder's upper boundary, re-derived against `cast` and `anvil`

**Property.** An amount is an unbounded non-negative bigint by design, so the reach of "the amount
must fit a uint256 word" is a caller's. C11 recorded the historical failure: `pad32` pads and never
truncates, so an amount of 2^256 produced a **68.5-byte** calldata — 65-digit word, odd-length hex,
and a node answer about it indistinguishable from a real revert, which is an encoder defect reported
as a fact about the chain. The suite asserts the boundary at point values (including byte-matching
`cast` at `type(uint256).max`). This experiment *re-derives* it: sweeps the neighbourhood of the
boundary in **both** encoders, checks every accepted value against an independent oracle, proves the
mechanical reason the boundary sits exactly at 2^256, and walks the same "top of the range" question
across the encoder's other numeric field and the other plane.

**Threat and attacker capability.** A caller who can name any non-negative amount (`amount.raw` is
unbounded by schema) or any hex calldata for a `contract_call` — i.e. an ordinary agent request, no
privileges beyond submitting a candidate.

**Initial state.** No database, no network beyond localhost. `cast` 1.8.1 (foundry) as the independent
oracle; `anvil` 1.8.1 on `127.0.0.1:9547`, fresh (no code at the token address), spawned and killed
by the script; `WALLET` is anvil's prefunded account #0. The sweep set: both negatives (−2, −1),
zero, one, two, both edges of the top word (2^255−1, 2^255, 2^256−2, 2^256−1), and four ways past
the top (2^256, 2^256+1, 2^256+2^255, 2^300, 2^512 — 14 points, 7 in range). Node v24.18.0,
`~/Ari` @ `9e715b3`, 2026-12-22.

**Procedure and results.** `node --import tsx scripts/e05-encoder-boundary.mts`, **rc=0, 9/9**:

| # | Case | Expected | Actual | Verdict |
|---|---|---|---|---|
| 1 | 14-point sweep, `uint256Hex`/`encodeTransfer` | accept exactly the 7 in-range points | accept `["0","1","2","2^255−1","2^255","2^256−2","2^256−1"]`, refuse the 7 outside | **PASS** |
| 2 | `@ari/chain-evm`'s encoder, same sweep | same partition, byte-equal on accepts | same 7, refuse 7, `drift []` | **PASS** |
| 3 | `cast calldata` oracle | byte-equality at all 7; cast refuses 2^256 | `7/7 match`; cast at 2^256: non-zero exit, `parser error` | **PASS** |
| 4 | shape of every accepted encoding | 138 chars (68 bytes), even, round-trips | `7/7 well-shaped` | **PASS** |
| 5 | mechanics of the boundary | 2^256 word 65 digits → 137 assembled (odd, 68.5 bytes); max 64 → 136 (68); accept⟺ fits 64 digits | `137 digits (odd=true) … 136 digits; boundary re-derived over sweep=true` | **PASS** |
| 6 | layering: schema vs encoder | schema refuses −1, lets 2^256 through; encoder refuses both (and a schema-bypassing negative) | `parse(-1)=refused, parse(2^256)=accepted, encoder(top)=VALUE_NOT_UINT256, encoder(bypass negative)=VALUE_NOT_UINT256` | **PASS** |
| 7 | anvil control | a well-formed `eth_call` answers | `result=0x` | **PASS** |
| 8 | `contract_call.value` at 2^256 | emitted by the encoder; node refuses the 65-digit quantity; 1 wei from a funded account answers | `emitted 67 chars (0x1000000000…); node: error -32602: invalid value: string "0x1000…"; node at 0x1: result=0x` | **PASS** |
| 9 | odd calldata `0x123` | schema passes, simulation emits, construction throws, node refuses | `schema=passed; simulation=emitted 13 chars (odd); construction=THREW: hex calldata has an odd number of digits; node=error -32602` | **PASS** |

**What the sweep adds over the suite's point tests.** The suite asserts −1, 2^256 and `UINT256_MAX`
individually; the sweep asserts the *partition* — seven accept, seven refuse, nothing in between —
and case 2 asserts the two encoders take the *same* partition with byte-equal output on every
accept, which is the T10 drift guard (one simulated payment, one signed payment) re-derived at the
boundary rather than at the suite's three fixtures. Case 3 puts an oracle that is not this
repository's reasoning under every accepted point: `cast` byte-equals all seven and *itself* refuses
2^256 with a parser error, so the boundary is not an ari-specific idea. Case 5 re-derives the
*reason*: the guard accepts exactly the values whose hex fits 64 digits, and without it the
assembled calldata for 2^256 is 137 digits — odd, 68.5 bytes — which is C11 reproduced
mechanically without triggering it.

**Case 6 shows where each refusal lives.** The schema refuses the negative (`RawBigInt`'s `^\d+$`,
then `min(0n)`) and *lets 2^256 through* (no max — by design, `amount.raw` is unbounded); the
encoder refuses that one layer down with `VALUE_NOT_UINT256`. So "not just negatives" is literally
the architecture: negatives stop at the parser, the top of the range stops at the encoder, and a
negative injected past the parser is refused at the encoder too (defence in depth, measured by
construction — the schema-bypassing candidate).

**Two observations from the boundary walk, both classified as observations, not defects.**

1. **`contract_call.value` has no encoder bound (case 8).** `encodeCall` emits `0x` + 65 hex
   digits for 2^256 without complaint; the node refuses it as an invalid param (`-32602`), while
   1 wei from a funded account answers — so the format refusal is the node's, not the encoder's.
   Nothing signable is affected: `evmCallFieldsFor` refuses **all** nonzero contract value
   (`AUTHORITY_EXERCISED`, no policy bound exists on native value), so the only path where the
   emitted value could become a signed transaction is closed upstream. How the simulation plane
   would classify the node's `-32602` is *read*, not executed: `describeError` maps an `RpcFailure`
   with no revert data and a message containing neither "revert" nor "gas" to `RPC_ERROR` — "we
   have no answer", never "the chain said no" — and `RpcFailure` is not exported, so that branch
   cannot be driven from outside the package. Stated as read-derived rather than measured.
2. **The planes disagree on odd calldata (case 9).** For `calldata: 0x123` the schema passes
   (its regex has no even-length rule), the simulation encoder emits it (`0x095ea7b3123`,
   13 chars — odd), the construction encoder **throws** (`hex calldata has an odd number of
   digits`, via `hexToBytes` at `construct.ts:87`), and the node refuses the emitted bytes
   (`-32602 invalid value`). So a candidate that can be simulated can never be signed. Nothing
   false reaches a user — the node's refusal becomes *unavailable*, not a chain fact, and the
   signing path is closed — but the two planes do not agree on what "encodable" means, and
   `evmCallFieldsFor`'s throw escapes its own `CallFieldsResult` type (fail-closed, but by
   exception rather than by result). Observation, not a boundary violation: recorded because a
   future caller that catches the throw and soft-fails it, or a simulation path that starts
   treating node refusals as answers, would change the classification.

**Three script errors, each producing a wrong answer that looked like a result.** (1) The
`value` control initially ran without a `from`: anvil answered `-32003 insufficient funds` for the
default zero address — a *balance* answer where a *format* answer was the point — and the row
failed on the control rather than on the thing under test. Fixed by sending from anvil's prefunded
account #0. (2) The first version typed `relrowsecurity`… no — that was E-03; the second here: the
first sweep draft compared the encoder against a restatement of its own guard (`v < 2^256`), which
would have proved nothing; it now compares against the independent mechanical rule "hex fits 64
digits" and asserts the two agree over the whole sweep. (3) `@ari/simulation`'s index does not
re-export `encoding.js`, so the first import failed at typecheck — path import, the pattern the
suite's own drift-guard header already explains.

**Implementation.** `scripts/e05-encoder-boundary.mts`.

**Gates, same session, quoted with the command** (`~/Ari`, `9e715b3`):
`pnpm typecheck` RC=0 (0 errors, script included); `pnpm test:unit` **572/572, 32 files, rc=0**;
`pnpm test:security` **276/276, 16 files, rc=0**.

**Verdict.** PASS — the encoder refuses exactly [0, 2^256−1] over the swept neighbourhood, both
encoders agree byte-for-byte where both accept, `cast` confirms every accepted point and refuses
the top itself, every accepted encoding is well-shaped and round-trips, and the mechanical reason
for the boundary is reproduced rather than asserted. The two adjacent fields' behaviours are
recorded as observations with their classification and its basis.

**Residual limits.**
- **A sweep is not a proof.** 14 points around the boundary; the rule they agree with is simple
  enough to eyeball (`v.toString(16).length ≤ 64`), but no claim here covers `uint256Hex` for all
  2^256 inputs — the mechanical argument in case 5 does, and it is an argument, not an execution.
- **`cast` is the only external oracle for encoding.** One tool, one version (1.8.1); its refusal
  at 2^256 is a parser error, which agrees with the guard but is a different implementation's idea.
- **anvil, not a mainnet node.** The `-32602` verbatim answers are anvil 1.8.1's; another client
  may word or code the refusal differently. The public-gateway measurements [2026-09-29] are why
  this is not run against a public endpoint.
- **The `describeError` classification for case 8 is read-derived**, stated as such: `RpcFailure`
  is package-internal, so the mapping from anvil's `-32602` to `RPC_ERROR` was established by
  reading `evm.ts:109-160`, not by executing it.
- **Odd calldata's full path is not traced.** Case 9 establishes what each plane does at its own
  boundary; it does not run an odd-calldata candidate through the whole pipeline (policy →
  simulation → authorize → sign) to watch where it stops.
- **`contract_call.value` at the signing path is refused for *any* nonzero value**, so the
  top-of-range question there is moot by construction — but that also means no measurement here
  covers a value-carrying EVM envelope's RLP encoding. **Superseded 2026-12-23:** E-06 below
  covers exactly that, across the long-form boundaries.

## E-06 — RLP long-form boundaries against an independent oracle (foundry/alloy)

**Property.** C12 recorded the historical defect: the off-by-one in RLP's long-form header
(`0x80+56+n`/`0xc0+56+n`, producing `b9`/`f9` where `b8`/`f8` is correct) lived in the *independent
oracle*, not in Ari's encoder — `construct.test.ts` was green the whole time, because the oracle's
own control only exercised the short-form branch (`~/ari.SESSION.2026-10-25.md:558`). The property
under test is therefore two-sided: **Ari's encoder produces byte-for-byte what an independently
written encoder produces at every RLP branch — short, long1 and long2, strings and quantities and
lists — and Ari's reader refuses what the independent readers refuse, in particular every
non-canonical long-form placement.** A control exists for each direction: the historical buggy
formula is re-run deliberately and must fail, and a one-field change must break signer recovery.

**Threat and attacker capability.** Anyone who can influence the bytes a transaction is signed over
— a caller supplying calldata, an amount, a nonce — and any consumer of the resulting envelope
(alloy's decoder, an EVM node). A header off-by-one at the long-form boundary changes which bytes
the digest covers: either the writer emits bytes no standard reader accepts (the transaction is
dead on arrival), or the writer and a reader disagree about where an item ends (two implementations
reading one envelope as two different transactions). The historical bug was caught by luck of a
short-only control; the attacker's version of that luck is a payload that never leaves short form
in anyone's tests.

**Initial state.** `~/Ari` @ `feat/chain-binding` `144b841`→`9455699`, Node v24.18.0, foundry
`cast`/`anvil` 1.8.1, a per-run anvil on a free ephemeral port (a leaked instance from an earlier
run once reused spent nonces — see script errors below). No database.

**Procedure.** `scripts/e06-rlp-oracle.mts`, four sections run in order:
1. **Writer (129 rows).** A harness encoder written from the spec (`offset+55+lenOfLen`, minimal
   quantities, canonical single-byte ≤0x7f) — *not* imported from Ari — encodes 21 configs
   (short/long list, 1- and 2-byte lengths, quantity boundaries, legacy, ABI calldata to 32 kB,
   create code to the argv cap) and must equal `cast mktx`'s envelope **byte-for-byte**; the
   harness's unsigned payload must equal `constructEip1559Payload`'s bytes; alloy must recover our
   address from a `cast wallet sign --no-hash` signature over those bytes (yParity 0/1 in byte 65;
   alloy JSON `r`/`s` are minimal-length, padded to 64 before use). A final union row asserts
   **all 11 required RLP branches** (`str:single/short/long1/long2`, `qty:zero/single/multi/high`,
   `list:short/long1/long2`) were exercised — the run fails if any is missing.
2. **Inversions (36 rows).** The 2026-10-25 header formula is re-run deliberately on every config:
   `E==B` must fail every time (the control discriminates the historical bug), and a one-field
   change must flip the recovered signer on every config.
3. **Reader (68 rows).** 32 mutations with expectations written down *before* running — truncate,
   trailing bytes, non-canonical zeros, long-form-for-short at string/quantity/list level, type
   byte flips, empty buffer, oversized fields — each judged twice where alloy accepts signed input:
   Ari's verdict (`decodeEnvelope`/`decodeSigningPayload`) and alloy's (`cast decode-transaction`),
   plus two field-agreement rows (Ari's decoded fields == alloy's).
4. **Node (6 rows).** Constructed EIP-1559, legacy and second-signer envelopes must mine with
   status `0x1`; a zero-padded header must be refused *at decode* (`-32602 Failed to decode`); a
   trailing-byte envelope's fate is observed, not assumed; the `list:long2` envelope (65 533-byte
   CALL) is sent because `cast decode-transaction` cannot be argv-fed that far.

**Expected.** Every writer equality byte-identical; every inversion failing as predicted; every
reader verdict matching the pre-written expectation on both readers; three envelopes mined, one
node refusal at decode; all 11 branches covered; 0 failures.

**Actual.** **239 rows, 0 failures, 3 recorded divergences — rc=0.** All 21 harness==cast envelopes
byte-identical; 10/10 runnable harness==Ari payload equalities (9 writer configs N/A: Ari has no
contract-creation writer — `EvmSigningRequest.to` is a required string — and 2 legacy N/A: Ari
constructs EIP-1559 only); 20/20 runnable signer-recovery rows recovered the same address (1 tool
limit, below); all 18 inversions failed exactly as predicted (`E==B` false every time, signer
changed every time); all 33 Ari and all 30 runnable cast reader verdicts matched the pre-written
expectations (3 payload-level mutations recorded as not run — A0, alloy refuses unsigned input);
both field-agreement rows passed; all 11 branches in the union row; node: three envelopes mined
`0x1`, zero-padded refused at decode, `list:long2` accepted and mined `0x1`.

**The three divergences, all in Ari's stricter direction.** (1–2) `m2`/`m3`: one and three trailing
bytes after a valid envelope — **cast accepts them and recovers the same signer; Ari refuses**
(`MALFORMED_BYTES`). (3) The node section: the same trailing-byte envelope was *predicted* refused
(decoding from Ari's refusal) and was instead **accepted into anvil's pool and mined, status
`0x1`** — the prediction is refuted in-row, dated 2026-12-23, not restated. Direction: Ari refuses
bytes that both alloy and anvil will happily read. For digest binding this is the safe direction —
Ari never signs bytes it would refuse to read — but it means Ari is *stricter than the network* at
this boundary, and that is now a measured fact, not an assumption.

**Implementation.** `scripts/e06-rlp-oracle.mts`.

**Gates, same session, quoted with the command** (`~/Ari`, `9455699`):
`pnpm typecheck` RC=0 (0 errors, script included); `pnpm test:unit` **572/572, 32 files, rc=0**;
`pnpm test:security` **276/276, 16 files, rc=0**; `node --import tsx scripts/e06-rlp-oracle.mts`
→ **239 rows, 0 failures, 3 recorded divergences, rc=0**, run twice for determinism, no leaked
anvil left listening.

**Verdict.** PASS — the writer reproduces the oracle's bytes at every branch and the reader
disagrees with neither independent reader on any of the 32 pre-committed mutations; the historical
C12 bug is re-proven discriminable by the control that originally missed it; and the one prediction
the run refuted (trailing bytes at the node) is recorded as a dated divergence in Ari's stricter
direction.

**Script errors, each producing a wrong answer that looked like a result.**
(1) The first full run failed on `w5`/`w17` expecting `b737abab` — but 55-byte data is *short form*
(`b7` = 0x80+55), so the envelope contains `b7abab…`: the expectation was wrong, not the encoder.
(2) `mktxArgs` never pushed `--legacy`, so cast built an EIP-1559 envelope where the harness
assembled legacy-6 — two different transactions compared as if one, and the signer-recovery row
failed for an unrelated reason. (3) The `m0` control (unmutated baseline, nonce 0) carried a
`nonce1` expectation copied from the nonce-1 config, so the control itself failed. (4) The node
receipt was fetched once, immediately: the third tx read `pending`, and the trailing-byte row passed
for the wrong reason (`pending !== 0x1` — a *failure* status reading as "not mined" satisfied
`!ok`). Receipts are now polled, and a refusal only counts if the node says it could not *decode*.
(5) `process.exit` skipped the `.finally` that killed anvil: the second run found the first run's
anvil still listening, with spent nonces turning every node probe into `nonce too low` — fixed by
binding each run to a free ephemeral port. (6) The legacy signing preimage was hashed as the bare
six-field list instead of `[...fields, chainId, 0, 0]`, so EIP-155 verification could never have
matched. (7) The `list:long2` node probe used CREATE: anvil refuses initcode above 49 152 bytes
(EIP-3860) *before* decoding teaches anything — a CALL carries the same 65 533-byte data with no
initcode limit. (8) The branch-coverage bookkeeping cleared its set *after* `coreItemsFor` had
already encoded the fields, so each config recorded only signature/list branches; the union
assertion added at the end of `main()` failed the run on `str:long1`, `str:long2` and `qty:high`
immediately — which is the argument for coverage being a row the run fails on rather than output a
reader reconstructs from truncation.

**Residual limits.**
- **One RLP lineage, honestly.** `cast`, `anvil` and alloy's decoder are one implementation family
  (foundry/alloy); there is no second external RLP library on this box. The harness encoder is
  independent *code* (written from the spec, byte-equal to the oracle), and the node is an
  independent *implementation* of the reader — but "independent oracle" here means independent of
  Ari, not independent of alloy.
- **`cast decode-transaction` takes one argv argument; this kernel caps it at ~131 071 chars.**
  The 65 533-byte create envelope (131 262 hex chars) cannot be fed to it — `@file` is not
  supported ("invalid character '@'"). That config's writer rows still run (mktx's stdout is not
  argv) and its *reader* question is answered by the node instead; the signer-recovery row for it
  is recorded as a tool limit, not passed over.
- **Payload-level mutations are Ari-only (A0).** alloy refuses unsigned payloads, so the long-form
  reader cases at payload level have one reader; envelope-level mutations run on both.
- **32 mutations, not a differential fuzz.** Expectations were written down before running, but the
  mutation set is chosen, not exhaustive; trailing-byte acceptance at the node is one observed
  behaviour of anvil 1.8.1, not a claim about every client.
- **anvil, not a mainnet node** (same reason as E-05: public-gateway measurements [2026-09-29]).

## E-07 — an approval is bound to the policy version that produced it

**Property.** The evidence-map's open question, verbatim: *does an approval made under policy
version n still redeem after a rollback to n−1?* The design answer is spread across four
commitments in four places, and the property is that all four name the same version:

1. **The pipeline's ACTIVE gate** (`apps/api/src/authorize.ts:318-321`): every `authorize` call
   loads the *grant's* pinned policy version and refuses — "the governing policy version is not
   active" — before evaluation when that version is not ACTIVE. Rollback makes the approval's
   version SUPERSEDED, so redemption never reaches the approval.
2. **The digest** (`transaction-engine/src/index.ts:97`): `canonicalize` injects
   `__policyVersion` into the hashed bytes, so the approved digest commits to the version;
   `spendApproval` refuses a presented digest that differs (`APPROVAL_DIGEST_MISMATCH`).
3. **The approval row** (migration `014`): `policy_version_id`, digest and every other
   voting-relevant column are frozen under the voters — only `status` and `consumed_at` move.
4. **The approval token** (`approvals/src/token.ts:63-76`): the HMAC input names
   `policyVersionId` as its own field.

A fifth commitment was *discovered by this experiment's first run*: the request row's stored
digest (below, Q3a).

**Threat and attacker capability.** An operator (or an attacker who is one) who rolls a policy
back — the legitimate incident response — while approvals are outstanding; and an agent holding a
valid approval token who presents it after the ground has moved. The question is whether a
payment a human approved under one version of the rules can be signed under a different version's
rules, either by reusing the pending request or by presenting the same token elsewhere. Rollback
is a *normal* operation (it costs a justification, not a privilege), so the sequence is not
adversarial in origin; the adversary is the one who chooses which version's rules the signature
finally obeys.

**Initial state.** `~/Ari` @ `feat/chain-binding` `d48abe7`, Node v24.18.0, PostgreSQL in the
`ari-postgres` container on `127.0.0.1:5435` (schema replayed by prior suite runs), no chain
(`simulation: null`, the pipeline test's own configuration). The script drives `authorize` in
process with the security suite's own fixtures — the same `PipelineDeps`, keys and fixed clock
`tests/security/pipeline.test.ts` uses — so any difference from that suite is the variable under
test, not fixture drift.

**Procedure.** `scripts/e07-approval-version.mts`, four worlds, expectations written down before
running:

- **Control** (no rollback): v1 created+activated, v2 proposed+activated, grant pinned to v2;
  a $2,000 payment asked and granted under v2; the token opened and its claims read back;
  redemption; digest equality across ticket, approval row and `computeDigest(·, v2)`; the
  canonical strings compared field-for-field.
- **Q3** (the question): the same setup, approval granted, then rollback — activate v1 with a
  written justification — and the original retry with its token; the refusal's side effects
  (request state, approval row, tickets); a fresh request under the dead pin; the grant repinned
  to v1 (one variable flipped); the same token presented again against a *fresh key for the same
  payment*; the recovery control.
- **Isolation**: layer 2 alone (a direct `claimApproval` with the wrong version's digest, then
  the right one, then a replay) with the pipeline gate entirely absent; and the spent approval
  presented to the real pipeline.
- **Restore**: rollback, then reactivate v2 with a justification, then redeem the original.
- **Freeze**: a direct `UPDATE` of the approval's `policy_version_id`.

**Expected.** Control redeems with all records equal; rollback → REFUSED at the gate with nothing
written or spent; the repinned fresh-key presentation → `DENIED [APPROVAL_DIGEST_MISMATCH]` with
the approval unconsumed and a critical event; the recovery request → TICKET_ISSUED; the bypassed
claim spends and the replay is refused; the restored version redeems; the UPDATE is refused.

**Actual.** **29/29, rc=0, run twice with identical verdicts.** Every expectation above met. The
specific measurements:

- The answer to the question is **no**: after the rollback the same token is refused at the
  ACTIVE gate — `REFUSED — "the governing policy version is not active"` — the request stays
  `APPROVAL_PENDING` (a REFUSED writes no transition), the approval stays `GRANTED` with
  `consumed_at` null, and zero tickets exist. A fresh $500 under the dead pin is refused with the
  same sentence and no request row is written: the gate is not approval-specific, a rollback
  disables the grant's *entire* authority until an operator repins it.
- **Q3a — the discovery.** After repinning the grant to v1, retrying the *same* request with its
  token does not reach `spendApproval` at all: `recordRequest` throws
  `idempotency conflict: same key, different transaction` (`entities.ts:363` compares the stored
  digest against the recomputed one), the tenant transaction rolls back, and the measured state
  afterwards is unchanged — request `APPROVAL_PENDING`, approval `GRANTED`, tickets 0. The
  binding here is the **request row's stored digest**: because `requestId` and `idempotencyKey`
  are `DELIBERATELY_NOT_IN_DIGEST`, a moved policy version changes the digest of the *same
  payment*, so a pending request cannot be re-canonicalised under another version. The property
  holds; the *shape* of the refusal is an exception rather than a result — fail-closed, but by
  throw. In production that path reaches fastify's error handler (`routes.ts:153-183`) and
  answers `500 {code:'INTERNAL'}` with no audit event for the attempt (the transaction rolled
  back) — the HTTP mapping is **read-derived**, not executed here.
- **Q3b — layer 2 measured cleanly.** A fresh idempotency key for the identical payment (same
  amount, recipient, wallet, replay fields; only the un-digested ids differ) with the same token:
  the isolation row proves `computeDigest(fresh, v2)` equals the approved digest and
  `computeDigest(fresh, v1)` does not — the two digests differ *only* at `__policyVersion` — and
  the pipeline returns `DENIED [APPROVAL_DIGEST_MISMATCH]`, the approval stays `GRANTED`, the
  fresh request ends `DENIED`, the refusal is witnessed as `approval.claim_refused` at severity
  `critical` carrying the code, and tickets stay 0. The original request never moves from
  `APPROVAL_PENDING`.
- **Recovery control**: the same fresh $500 candidate that was refused under the dead pin
  succeeds (`TICKET_ISSUED`) after the repin — the Q3 refusal was the pin variable and nothing
  else.
- **Isolation** (gate absent): a direct `claimApproval` with the v1 digest is refused
  `APPROVAL_DIGEST_MISMATCH` while the row stays `GRANTED`; with the approved digest it
  **succeeds** — `spendApproval` consults no policy-version status, so layer 1 is the only
  status gate — and the replay is refused `APPROVAL_ALREADY_CONSUMED`. The spent approval still
  yields no ticket when presented to the real pipeline, because the gate is upstream of the
  claim: each line of defence is measured with the other removed, and the composition is what
  holds.
- **Restore** (the binding is symmetric): after reactivating v2 — justification required and
  recorded, 45 chars — the original approval redeems: `TICKET_ISSUED`, digest equal to the
  approval row, `CONSUMED`, one ticket. The approval is neither portable to another version nor
  permanently dead: it governs exactly while its own version does.
- **Freeze**: `UPDATE … SET policy_version_id` fails with `… is not editable: its humans are
  already voting on these bytes` and the stored value is unchanged.
- **Digest layer, field-level**: `computeDigest(candidate, v1) ≠ computeDigest(candidate, v2)`,
  and the canonical strings become equal after swapping the version id — the version is inside
  the hashed bytes and only there.
- **Witnesses**: the rollback activation is `policy.activated` at severity `warning` with a
  40-char justification on the row; the restore activation is `severity=info` (the code sets
  `warning` only for widening or a number-downgrade, and reactivating a *newer* version is
  neither) — recorded as an observation: the justification is on the row, but the event that
  reads backwards is not flagged by severity.

**Implementation.** `scripts/e07-approval-version.mts`.

**Gates, same session, quoted with the command** (`~/Ari`, `d48abe7`): `pnpm typecheck` RC=0 (0
errors, script included); `pnpm test:unit` **572/572, 32 files, rc=0**;
`pnpm test:security` **276/276, 16 files, rc=0**; `node --import tsx scripts/e07-approval-version.mts`
→ **29/29, rc=0**, run twice with identical verdicts.

**Verdict.** PASS — the question is answered **no**, and each of the four (plus the discovered
fifth) commitments is measured with the others held constant: the gate refuses before evaluation,
the digest refuses when the gate is satisfied, the row cannot be rewritten, the token names its
version, and the request row cannot be re-decided under a moved version. The control proves the
redemption works when the version governs, and the restore proves the binding is to the version
rather than to the clock.

**Script errors, each producing a wrong answer that looked like a result.**
(1) The first run died uncaught on the Q3a path: the layer-2 row had been written expecting
`DENIED [APPROVAL_DIGEST_MISMATCH]` for the *same* request, because `spendApproval` was assumed to
be the next thing after the repin — `recordRequest` runs first and throws. The row was split into
Q3a (measured throw, with its rollback assertions) and Q3b (fresh key, the clean digest refusal),
and the discovery is dated here rather than folded into the original prediction.
(2) The control's "approval consumed" row read the approval row captured *before* the
redemption, so it asserted `GRANTED` against an expectation of `CONSUMED` and failed while the
ticket it counted was already issued — a stale read, fixed by re-reading after the redemption.

**Residual limits.**
- **In-process, not over HTTP.** The `500 {code:'INTERNAL'}` mapping for Q3a is read from
  `routes.ts:153-183`, not executed; the experiment drives `authorize` directly.
- **One policy shape**: quorum 1, one escalation rule, `amount_gt`, delegated mode, no risk or
  simulation arm (`simulation: null`, risk present). A `usd_gte` policy, a quorum of 2, or a
  failing risk provider each change the path around the binding, not the binding itself — but
  none of them was run.
- **Expiry was never crossed**: every claim happened inside the approval's 900-second window;
  the interaction between rollback and an *expired* approval is untested (it should only add a
  refusal).
- **Approver voting after the rollback** (the token minted from a decision recorded while the
  version was out) was not measured; redemption would still hit the same gates, but the
  sequence was not driven.
- **The severity=info reactivation** is one code path read and observed once; whether an
  operator's alerting reads `justification` rather than severity is outside this repository.

## E-08 — expiry and revocation judgements are made by the database

**Property.** Every expiry and revocation *verdict* is made by the database, on the database's
clock — no value the process clock can move changes a verdict. The experiment separates three
clock roles the codebase routinely calls "the clock":

1. **The judge.** SQL `now()` inside `verifyCredential` (`(expires_at <= now()) AS expired`,
   `credentials.ts:216-217`), `verifyUserCredential` (`:475-476`), `activeScopes`
   (`entities.ts:518`), `recordDecision` (`expires_at <= now() AS expired`, with a comment
   saying why it is not the process clock) and `spendApproval` (the consume statement's
   `AND expires_at > now()`, `approvals/index.ts:341`). The TypeScript on either side only
   reads the boolean the database computed.
2. **The writer of the judged value.** Credentials: the database — `now() + ($7 * interval
   '1 millisecond')`, with `credentials.ts` stating it was moved off `tx.startedAtMs` for
   exactly this reason. Approvals: **the process** — `expiresAtMs = tx.startedAtMs + ttlMs`
   where `startedAtMs = BigInt(Date.now())` (`tenant.ts:103`). This run measures what that
   two-clock write buys (below).
3. **The runtime window clock.** `deps.nowMs` writes ticket expiry, the usage windows and the
   risk plane's subject, and judges only values it wrote itself (the re-seal lapse at
   `authorize.ts:935` reads the `ticket_expires_at_ms` that `authorize.ts:768` wrote). It is
   pinned to a fixed instant here and shown never to move.

**Threat and attacker capability.** A process whose clock has drifted, been deliberately
set, or is being patched mid-run — the direction that matters historically (C9: "a lagging
reader honour a credential the database had already retired") and the direction that matters
for windows (a clock *ahead* extends whatever it stamps). The capability needed to *be* the
process is not the point: the property is that the verdict layer is unreachable from any
clock the caller or the host controls.

**Method — the two clocks are made to disagree.** `Date.now` is patched (the process clock
only; the database's `now()` is not reachable from the script) at every discriminating row,
so the process view and the database view of the *same stored timestamp* are opposite, and
the verdict is recorded against both. Where the process would say *live* and the database
*expired*, a refusal proves the database judged; where the process would say *expired* and
the database *live*, a success proves it. Controls run with the patch agreeing or absent, so
a broken patch cannot masquerade as a result.

**Initial state.** `~/Ari` @ `feat/chain-binding` `159d296`, Node v24.18.0, PostgreSQL in the
`ari-postgres` container on `127.0.0.1:5435`, no chain (`simulation: null`), the security
suite's own fixtures (`PipelineDeps`, keys, fixed `nowMs` = 2026-09-26T09:00Z). The policy's
`transactionTtlSeconds` floor is 30 (schemas/policy.ts `min(30)`), so the pipeline approval
worlds sleep 31 s; the unit-level approval rows call `requestApproval` directly with their
own `ttlMs` (same code path, shorter parameter).

**Procedure.** `scripts/e08-clock-verdicts.mts`, expectations written down before running:

- **Census** (structural): `Date.now` occurrences in the three verdict modules; arity of the
  seven judging functions (a clock parameter would show up); the catalogue
  (`pg_get_constraintdef`) for the credential and approval tables' expiry constraints; and
  the `entities.ts` doc comment vs the `credentials.ts` code.
- **Credentials**: live controls (agent + user); patch control (agreeing direction); the
  discriminating pair (process −1 h vs a database-expired row after a real 5.5 s sleep;
  process +2 h vs a database-live row); the revocation *write* executed under the patch;
  the discriminating revocation verify with `remainingActive` cross-checked by an
  independent count; un-revoke; both verdicts through `authorize`.
- **Approvals (unit)**: unpatched control; a born-expired approval (process −1 h at
  creation); the two-clock write measured on the row with both edit directions attempted;
  a claim with process +2 h; a claim with process −1 h after a real sleep.
- **Approvals (pipeline)**: the same three shapes through `authorize` — born-expired
  decision, claim ahead, claim expired (31 s).

**Expected.** Every discriminating row follows the database, not the process: expired and
revoked verdicts land with the process clock saying live; live verdicts land with the
process clock saying dead; the revocation write ignores the patch; the born-expired
approval's stored lifetime is negative; the stretched approval's stored lifetime is
TTL + skew; both edit directions are refused; the pipeline mirrors the unit results; the
close row shows `Date.now` restored and `deps.nowMs()` unmoved.

**Actual.** **25/25, rc=0, run twice with identical verdicts.** Specifics:

- **Census.** `Date.now` counts = 0, 0, 0 in `approvals/index.ts`, `credentials.ts`,
  `entities.ts`. Arity exactly as expected (`verifyCredential` 3, `verifyUserCredential` 3,
  `activeScopes` 2, `spendApproval` 4, `openApproval` 2, `recordDecision` 2,
  `requestApproval` 2) — no judging function takes a clock. The catalogue: both credential
  tables carry `expires_at > created_at` (2 checks), `approval_requests` carries no
  constraint mentioning `expires_at` (0) — an approval's lifetime is not constraint-guarded
  at INSERT (it is guarded by `ttlMs > 0` at the application boundary and frozen by `014`
  afterwards), which is what lets the born-expired row below exist.
- **Documentation drift, dated.** `entities.ts`'s `activeScopes` comment still says
  `verifyCredential` "answers the same question with the process clock a few lines
  earlier", while `credentials.ts:216-217` computes the same verdict in SQL with `now()`
  (and `credentials.ts`'s own comment says the refusals "used to be decided by this
  process's clock, and now are not"). The code is the database clock; the comment describes
  the pre-fix design. Direction is safe either way — the comment itself notes divergence
  lands on a refusal. A stale comment, not a defect.
- **Credential expiry, both directions.** With the process an hour behind and the database
  past the 5 s TTL: `CREDENTIAL_EXPIRED` for agent *and* user credentials while the process
  view reads `live` (displayed per row: both clocks' verdicts and both timestamps). With
  the process two hours ahead and the database inside a 1 h TTL: `ok` while the process
  view reads `EXPIRED`. The patch control (agreeing direction) verifies cleanly, so the
  machinery works under a patch in both cases.
- **Revocation.** The *write* executed under the process clock an hour behind lands on the
  database clock: `|revoked_at − db now| < 5 s` while `|revoked_at − process now| > 55 min`
  — a process-dated write would have landed an hour in the past (and hit the
  `revoked_at >= created_at` constraint on a freshly minted credential). The verify under
  the patch returns `CREDENTIAL_REVOKED` with the process view reading *not yet revoked*;
  `remainingActive` (2) equals an independent count of the agent's live credentials (the
  world credential and the 1 h one — the 5 s one is expired, this one revoked).
- **Un-revoke.** `UPDATE … SET revoked_at = NULL` refused — *"… was revoked at … and does
  not become live again"* — value unchanged.
- **Pipeline credential verdicts.** Under the patch: an expired credential and a revoked
  credential each produce `DENIED [SCOPE_MISSING]` (the kernel denies on the scopes the
  database withheld) with zero tickets.
- **Born-expired approval.** Under the process clock an hour behind, `recordDecision`
  refuses `APPROVAL_EXPIRED` while the process view shows 29 s of window left and the
  database view shows the window closed an hour ago; the row is marked `EXPIRED`, the
  refusal is witnessed critical carrying the code, and the stored lifetime is **negative**
  (`expires_at < created_at`) — the asymmetry the catalogue row predicted.
- **The two-clock write, measured on the row.** With the process clock two hours ahead at
  creation, the approval's stored lifetime is `7230 s` = TTL (30 s) + skew (2 h), ±3 s.
  **This is the finding-shaped observation of this experiment, dated here: approval expiry
  is the last two-clock write** — `expires_at = tx.startedAtMs + ttlMs` (`Date.now`,
  `tenant.ts:103`) *written* by the process and *judged* by SQL `now()`. A process clock
  ahead of the database extends an approval's window by exactly the skew (fail-open on
  window length, bounded by the skew; the verdict itself remains database-side); a clock
  behind shortens it (fail-closed). Credentials were deliberately moved off this pattern
  (`now() + interval`, `credentials.ts` says why); approvals were not. Both edit directions
  are then refused by `014` — *"approval … is not editable: its humans are already voting on
  these bytes"* — so the schema cannot correct a stretched window after the fact.
- **Claim, both directions.** Process +2 h against a database-live window: consumed,
  `CONSUMED`, while the process view reads `EXPIRED`. Process −1 h after a real sleep past
  a 5 s TTL: refused `APPROVAL_EXPIRED` (detail *"expired while pending"* — recorded as
  observed text: the row is `GRANTED`, the message names pending), row still `GRANTED` with
  `consumed_at` null, critical event, while the process view reads `live`.
- **Pipeline, the same three shapes.** Born-expired: `authorize` opens the approval under
  the patch (negative stored lifetime), the human's decision is refused `APPROVAL_EXPIRED`,
  the row is `EXPIRED`, and the request stays `APPROVAL_PENDING` with zero tickets. Claim
  ahead: `TICKET_ISSUED`, `CONSUMED`, tickets = 1 — a process clock two hours dead could
  not refuse a live window. Claim expired (31 s later, process behind): `DENIED
  [APPROVAL_EXPIRED]`, request → `DENIED`, row `GRANTED` unconsumed, critical event, no new
  ticket (still 1) — both clocks' views printed in the row.
- **Close.** `Date.now === originalNow` (the original function identity, restored in the
  `finally` as well), `deps.nowMs() === NOW` after ±2 h patches and 42 s of real sleep.

**Implementation.** `scripts/e08-clock-verdicts.mts`.

**Gates, same session, quoted with the command** (`~/Ari`, `159d296`): `pnpm typecheck` RC=0
(0 errors, script included); `pnpm test:unit` **572/572, 32 files, rc=0**;
`pnpm test:security` **276/276, 16 files, rc=0**; `node --import tsx
scripts/e08-clock-verdicts.mts` → **25/25, rc=0**, run twice with identical verdicts.

**Verdict.** PASS — the property holds in both directions for credentials (expiry and
revocation, agent and user, unit and pipeline) and for approval *verdicts*, with the process
clock patched to disagree with the database at every discriminating row. Two qualifications
are recorded rather than folded in: approval expiry is *judged* by the database but
*written* by the process (the two-clock observation above), and one doc comment still
describes the pre-fix design.

**Script errors, each producing a wrong answer that looked like a result.**
(1) A stray `let unrevokeError` line written with a space (`let un revokeError`) failed
typecheck before any run — caught by the compiler, not by a green-looking output.
(2) The revocation-dating row's first expectation was `|revoked_at − db now| < 1 s`
measured *after* the call returned: it measured the gap between two reads (1287 ms, the
revoke transaction's own work), not which clock wrote the value — the row was rewritten to
run the *write itself* under the patch, which is the discriminating measurement it should
have been.
(3) `remainingActive` was expected to be 0 after revoking; it counts the agent's *other*
live credentials (`revokeCredential` returns "what is still live for that agent"), which was
2. The expectation was wrong, not the code; the row now cross-checks it against an
independent `COUNT(*)` on the same predicate.
(4) The revocation views were computed after `restoreClock()` (so the patch was not active
in the display) through `views()`, whose polarity is expiry-shaped — a `revoked_at`
timestamp read as an expiry printed `EXPIRED` for both clocks and proved nothing. Fixed by a
dedicated `revokeViews` with reversed polarity, computed while the patch is active.

**Residual limits.**
- **Skew of ±1–2 h, not every magnitude.** Two offsets and both directions; a skewed clock
  whose sign flips mid-transaction, or an offset larger than the TTL, is not run (the
  verdicts are per-statement `now()` comparisons, so no magnitude changes their direction).
- **`Date.now` only.** The patch moves the process clock; `performance.now`, a stepped
  clock, or a paused-then-resumed container are not simulated. The property under test is
  about which clock the *code* reads, and the census rows bound that independently of how
  the host clock misbehaves.
- **One approval TTL shape per row** (30 s policy floor, 5 s direct); the interaction of a
  stretched window with quorum voting *after* the stretch (does a human's decision arrive
  inside the real or the stretched window — `recordDecision` judges SQL-side, so the answer
  follows the stored value) is implied by the rows but not driven end-to-end.
- **The re-seal lapse check** (`authorize.ts:935`, `deps.nowMs` judging a `deps.nowMs`
  value) is census-classified as a runtime-window judgement, not re-measured: E-02 measured
  the signer's clock, and this experiment's close row pins `deps.nowMs` but does not drive
  the re-seal path under skew.
- **`spendApproval`'s refusal detail** for an expired `GRANTED` row reads *"expired while
  pending"* — observed text, recorded as wording, not analysed for operator impact.

## E-09 — unscoped row counts no longer hide behind history

**Property.** Every row count the suite asserts on is scoped to its own tenant, to an
explicit reference, or to a deliberate self-guarding shape — so no count-shaped assertion can
pass on history it does not own. C10 (historical: an unscoped `count(*)` in a cross-suite
assertion, fixed 2026-10-24) is re-checked against current source *and* reproduced
behaviourally. This answers open question 4.

**Threat and attacker capability.** The "attacker" here is history itself: this database is
never truncated between runs (the suite's own comment says so), so a count over a shared table
measures every earlier run and every other file. Two failure shapes: an assertion like
"greater than zero" passes for a tenant that did nothing (the C10 shape), and an exact-count
assertion fails because someone else's rows moved the number. Neither needs an adversary —
the suite produces them itself.

**Method — two halves.**

1. **Census (structural).** Every `count(` in `tests/` and in the shipped source
   (`packages/`, `apps/`) is found mechanically (case-insensitive, identifier lookbehind so
   `requestCount(` is not a site), the SQL extracted from the literal that contains it —
   accepted only when it opens on `SELECT`/`WITH`, which separates a real query from a
   comment that quotes one — and classified: **SCOPED** (a tenant/agent/wallet/request/
   reference id in the statement), **SPLICE** (a table name spliced in — the row-security
   test shape, where the unscoped read *is* the assertion), **PREMISE** (a count over
   generated ids, not tenant rows), or **UNKNOWN** (an unscoped count of tenant data with
   nothing guarding it — the failure this run exists to find). A second scan looks for
   loose-direction assertions (`toBeGreaterThan*`, `toBeLessThan*`) within twelve lines after
   a count site: "more than zero" is the shape that passes on history even when scoped. The
   five dated guard comments that document C10's fix are matched by content, and
   `sql-hygiene`'s actual scope is checked against the comment that cites it.
2. **Behavioural.** On the **owner pool** — the connection the suite's counts actually run
   on, which row security does not bind — two tenants each leave one over-cap denial (the
   suite's own path: a denial writes the request row, the decision and its audit events);
   history then grows for one of them between two reads; a third tenant is created and does
   nothing. The suite's own helper queries are read on both sides of the growth, **extracted
   verbatim from the test files rather than copied**, and the row-security backstop gets its
   control: the same unscoped statement through the `ari_app` role, with and without a tenant
   scope.

**Initial state.** `~/Ari` @ `feat/chain-binding` `3b2be6f` (gates ran in the same session,
script committed with them), Node v24.18.0, PostgreSQL in the `ari-postgres` container on
`127.0.0.1:5435`. The database is the long-lived one: **30,460 `transaction_requests` and
267,066 `audit_events` already present** — the history the experiment is about, measured not
assumed.

**Procedure.** `scripts/e09-unscoped-counts.mts`, expectations written down before running:
census rows (tests, source, guard comments, loose-direction scan, sql-hygiene scope), then
seed control, the requests differential, the audit-events differential, the fresh-tenant C10
reproduction, the verbatim-helper row, the RLS backstop.

**Expected.** Census: 0 UNKNOWN everywhere; exactly 2 SPLICE and 1 PREMISE in tests, none in
source; all five guard comments present; exactly two loose-direction hits, both classified;
`sql-hygiene` scans packages+apps while the citing comment says "repo-wide". Behaviourally:
scoped counts exact and immune to growth (Δ0), unscoped counts tracking it (Δ+1), a fresh
tenant reading 0 scoped against thousands unscoped, the verbatim helpers stable, RLS
returning only the scoped tenant's rows and 0 with no scope.

**Actual.** **11/11, rc=0, run twice with identical verdicts.** Specifics:

- **Census, tests.** 26 SQL sites: **23 SCOPED, 2 SPLICE** (`api.test.ts:774` — the
  literal-list loop whose unscoped read asserts *0*; `schema.test.ts:248` — the paired
  0/1/0 assertions that keep its unscoped half non-vacuous), **1 PREMISE**
  (`audit.test.ts:477` — the `generate_series` hash-collision CTE), **0 UNKNOWN, 0 OTHER**,
  2 comment mentions skipped, 0 non-SQL.
- **Census, source.** 22 SQL sites, **all SCOPED** (risk-engine's baseline CTE, the six
  reconciliation findings, credential remaining-counts, `authorize`'s rate window, `reads.ts`
  dashboard, the approvals tally); 0 splice/premise/unknown; 1 comment skip; the 3 non-SQL
  `count(` are the CLI flags helper (all flags-shaped).
- **Guard comments.** All five present: *"Scoped on purpose"* and *"counts every earlier
  run"* (api.test.ts), *"assertion about other people's traffic"* (pipeline.test.ts —
  line-wrapped in the file), *"an unscoped read would return zero rows"* (reservations),
  *"or count nothing"* (audit). C10's fix is still documented where it was applied.
- **Loose-direction scan.** Exactly 2 hits in the windows: `pipeline.test.ts:780`
  (`preview.statements` — a JS statement counter, not a row count) and `:812`
  (`byType.get(...)` — an org-scoped audit tally). **0 unclassified.**
- **`sql-hygiene` scope, dated observation.** `TARGETS = [...sourcesUnder('packages'),
  ...sourcesUnder('apps')]` — tests/ is **not** scanned — while `api.test.ts`'s splice-site
  comment cites the test as keeping the rule true *"repo-wide"*. Citation gap, safe
  direction: both test splices are local literal lists guarded by their own comments, and
  nothing outside either file reaches the `table` variable. Recorded, not a defect.
- **Seed control.** Both tenants DENIED (the suite's `usd(6_000n)` over-cap path); scoped
  A=1, B=1 exact; **owner-unscoped = 30,460** (30,458 of it prior-run history); each tenant
  wrote 14 audit events (≥2 expected); unscoped events = 267,066.
- **DISCRIMINATING — requests differential.** B's second denial between two reads: scoped A
  **1→1 (Δ0)**, scoped B **1→2 (Δ+1)**, unscoped **30,460→30,461 (Δ+1)**. The scoped count
  did not move while history grew; the unscoped count did — the two behaviours C10's fix
  exists to choose between, observed on the same table in the same seconds.
- **Audit-events differential.** Scoped A **14→14 (Δ0)**, unscoped **267,066→267,072
  (Δ+6)** — B's denial wrote its events and only its events were visible unscoped.
- **DISCRIMINATING — C10's failure mode, reproduced.** A fresh tenant that did nothing:
  **scoped = 0, unscoped = 30,461**. An unscoped `expect(count).toBeGreaterThan(0)` passes
  for this tenant on the other two tenants' work; the scoped count correctly refuses to.
- **The suite's verbatim helper queries.** `requestCount` (api.test.ts) text and the
  five-table `counts()` (reconciliation.test.ts) text, extracted from the files (both
  extraction checks asserted): requestCount A **1→1**; counts() **every table Δ0**
  (`transaction_requests 1→1, reservations 0→0, approval_requests 0→0,
  authorization_decisions 0→0, audit_events 14→14`) while the unscoped read on the same
  table moved +1 in the same window.
- **Row-security backstop.** The same unscoped `count(*)` on `audit_events` through
  `ari_app`: with A's scope set → **14 = exactly A's owner-scoped count** (B's 267k+
  invisible), owner-unscoped 267,073; with **no scope → 0**. History cannot satisfy the
  unscoped shape through RLS either — which is why `api.test.ts`'s unscoped read asserts 0.

**Implementation.** `scripts/e09-unscoped-counts.mts`.

**Gates, same session, quoted with the command** (`~/Ari`, `3b2be6f`): `pnpm typecheck` RC=0
(0 errors, script included); `pnpm test:unit` **572/572, 32 files, rc=0**;
`pnpm test:security` **276/276, 16 files, rc=0** — with an honest note. The first two security
attempts failed, both on the *same* test: a **30 s timeout** in `audit.test.ts`'s
"appends concurrently for a colliding pair" (the suite's heaviest concurrency test).
Controls run before accepting the green re-run: the file passes **alone (21/21, 17.74 s)
during the red window**; E-09's rows were present in the green run (so the rows are ruled
out — same rows, different outcome); no lingering connections or locks were left (checked
`pg_stat_activity` and process list); the test's queries are org-scoped to *generated* ids
and index-backed (`audit_events (org_id, seq)`); suite duration tracks system load —
**67.6 s green / 118 s, 96 s red / 75.6 s green** — on an 8-core box with desktop load
averaging ~4. Verdict: load-sensitive test-infra flake, **recorded not fixed**; candidate if
it recurs: raise that test's timeout or reduce its 60-round shape. It is a property of the
harness, not of the code under test, and it does not touch any E-09 measurement.

**Verdict.** PASS — the answer to open question 4 is **no**: zero unscoped counts of tenant
data survive anywhere in the suite or the source; the three unscoped sites are deliberate and
self-guarding (two row-security test-under-test reads whose paired scoped assertions keep
them non-vacuous, one count over generated ids); and the historical failure mode itself was
reproduced on the connection the suite's counts run on, against 30k rows of real history,
with the scoped/unscoped differential and the RLS backstop both measured.

**Script errors, each producing a wrong answer that looked like a result.**
(1) and (2): two expectations pinned *absolute* unscoped counts (`unscoped=2` at seed,
`=3` after growth) — wrong on a database that is never truncated, which is the experiment's
own premise; the actual was 30,460 and the discriminating quantity is the **delta**, which
the code measured correctly all along. The expectations were wrong, not the query.
(3) a guard-comment phrase written as one contiguous substring while the file line-wraps it
(`"...it is an" / "// assertion about other people's traffic."`) — matched by content after
the fix, and the row now cites the wrap.

**Residual limits.**
- **`count(` only.** `sum(`, `max(`, array-length and `toHaveLength` assertions are not
  scanned; the loose-direction scan is bounded to twelve lines after a count site, so a
  loose assertion further away (or before) its count is not seen.
- **`scripts/` is out of census scope** — the experiment scripts themselves contain counts
  (E-08's own cross-check is agent-scoped); they are not part of the shipped suite.
- **Classification is heuristic** (regex scope markers over the extracted literal). A
  genuinely unscoped count written in an unusual construct would surface as OTHER — which
  fails the row and forces a look — but a marker appearing in an odd position could in
  principle misclassify one as SCOPED. Every one of the 48 SQL sites was read by hand this
  run; the census's job is to catch the *next* one.
- **One database, one history.** The behavioural numbers (30,460 / 267,066 / 14) are this
  long-lived box's, not a fresh install's; the *deltas* and the 0-vs-thousands shape are the
  claims, not the absolutes.
- **The load-flake is a harness property**, not a product measurement; it is recorded in the
  gates note above and not folded into the verdict.

## E-10 — the 12 skipped tests: what they skip, and whether anything is silently unproven

**Property.** Open question 5: *which* of the 12 tests skipped in the 2026-11-01 run are
skipped **always** rather than for a missing dependency, and does any of them carry a
security assertion?

**Threat and attacker capability.** No adversary: the threat is a *summary*. A skipped test
reads as a passed test in every count that matters (the suite's own `database.ts` says so:
"a skipped gate reads as a passed one in every summary that matters"). If a security
assertion can end up skipped — particularly always-skipped, or skipped without the run going
red — then the suite's green numbers overstate what was proven.

**Method — four kinds of evidence, the historical fact located rather than recalled.**

1. **Census (structural).** Every test file (`tests/`, every package/app `test/` directory,
   54 files) scanned for the eight authored skip/focus/disable shapes (`.skip`, `.todo`,
   `.skipIf`, `.runIf`, `xit`/`xdescribe`/`fit`/`fdescribe`, `vi.skip`/`each.skip`, `.only`);
   the `package.json` test scripts scanned for skip flags; `vitest.config.ts` for
   `skip`/`allowOnly`; and every test file scanned for early `return;` — each site
   classified by whether an assertion (or an explicit throw) sits above it in the same
   branch, because an early return that reaches its exit without asserting *is* a silent
   skip.
2. **Documentary.** The 12 are named from two files on disk: `~/ari.SESSION.2026-11-01.md`
   (the run total and the fixture diagnosis) and the original session transcript
   (`~/.qoder/projects/…/fda39e5b-….jsonl`, the per-file pairing as raw bytes).
3. **Behavioural controls.** (a) The same file today — is any of the 12 skipped *always*?
   (b) **Inversion**: a copy of the file with one chain key removed reproduces the
   historical signature from the historical cause; (c) a dead `DATABASE_URL` — the one
   quiet warn path must still end red; (d) port 8561 held — the foreign-node refusal must
   fire.
4. **Assertion inventory.** The file's 12 `it(` titles extracted verbatim from source and
   classified against a pre-registered security-keyword set (tenant boundary, refusal,
   integrity property).

**Initial state.** `~/Ari` @ `feat/chain-binding` `5aa5365` (script committed with the
gates), Node v24.18.0, PostgreSQL in the `ari-postgres` container on `127.0.0.1:5435`,
port 8561 free before the run.

**Procedure.** `scripts/e10-skipped-tests.mts`, expectations written down before running:
census rows, shapes row, history row, titles row, then the four behavioural controls (two
of which spawn `vitest` on a single file from inside the script; the inversion copy is
written and deleted in a `finally`).

**Expected.** 0 authored constructs; no skip flags/config; 0 *unasserted* early returns;
the three conditional guards fail-loud; both historical sources name the 12 and the cause;
exactly 12 titles with ≥6 security-shaped; control green (12 passed, 0 skipped); inversion
red with `12 skipped (12)` and the cause named; dead-db red naming `Postgres is not usable`;
port-held red naming `anvil is already listening`.

**Actual.** **9/9, rc=0, run twice with identical verdicts.** Specifics:

- **Census, authored skips: 0 hits in 54 files** across all eight patterns (including
  `.only` — nothing focuses, so nothing shrinks the run). No skip flag in any test script;
  `vitest.config.ts` configures no skip/allowOnly.
- **Early returns: 2 sites, both post-assertion branch exits, 0 unasserted.**
  `ticket.test.ts:235` — the seal-refusal branch asserts `reason` contains "lifetime" one
  line above the return; `cli.test.ts:464` — the accept-branch asserts exit 0, report shape,
  permits, escalates and name before returning past the refusal assertions. Neither path
  reaches its exit asserting nothing.
- **The three conditional guards are fail-loud by construction.** `connect()` throws
  *"Postgres is not usable at … Run `pnpm db:up`"* with the comment that a skipped gate
  reads as a passed one; `simulation.test.ts`'s `beforeAll` throws *"anvil is already
  listening … will not run against a node it did not start"*; `global-setup.ts` warns
  *"security migrations skipped"* only when nothing answers — bounded by the dead-db
  control below.
- **History (both sources on disk).** Session file: `14 failed / 245 passed / 12 skipped`
  and the diagnosis *"reconciliation.test.ts (file-level) — booted the API without the five
  chain keys `017` made mandatory"*. Transcript: the raw per-file pairing
  `=== FILE: tests/security/reconciliation.test.ts === / RC=1 / Test Files 1 failed (1) /
  Tests 12 skipped (12)`. **The 12 = the whole of `reconciliation.test.ts`.**
- **Titles: 12 extracted, 7 security-shaped** (pre-registered keyword set): cross-tenant
  isolation *"on the table that has no row security"*; *"changes nothing except the one
  event it is asked to write"*; *"leaves the chain intact"*; vocabulary refusal at the row;
  *"refuse an agent credential, because the pass is an operator act"*; *"answer a GET
  without writing"*; threshold refusal. The other 5 are accuracy/functional properties of
  the pass.
- **CONTROL — none is skipped always.** The file as it stands: **rc=0, `Tests 12 passed
  (12)`**, no `skipped` in the summary.
- **INVERSION — the 2026-11-01 signature reproduced from the 2026-11-01 cause.** A copy of
  the file with `EVM_ALLOWED_CHAIN_IDS` removed: `readConfig`'s `chainBindingFromEnv`
  throws *"the chain binding is unconfigured"* inside `beforeAll` → **rc=1, `Tests 12
  skipped (12)`**, cause named in the output, copy deleted (`file left behind=false`).
  Same vitest, same file, same cause, same signature as the transcript.
- **The quiet warn path cannot produce a green run.** Dead `DATABASE_URL` (port 9) against
  `decisions.test.ts`: **rc=1**, `Tests 21 skipped (21)`, output names *"Postgres is not
  usable"* — global-setup may warn, but the run is red with its reason.
- **The foreign-node guard fires.** Port 8561 held by the script's own server against
  `simulation.test.ts`: **rc=1**, `Tests 11 skipped (11)`, output contains *"anvil is
  already listening"* — the suite refuses rather than asserting against a node it did not
  start (the exact accident its header documents).

**Implementation.** `scripts/e10-skipped-tests.mts`.

**Gates, same session, quoted with the command** (`~/Ari`, `5aa5365`): `pnpm typecheck`
RC=0; `pnpm test:unit` **572/572, 32 files, rc=0, 0 skipped**; `pnpm test:security`
**276/276, 16 files, rc=0, 0 skipped**.

**Verdict.** Answer to open question 5, both halves. **Which are skipped always? None** —
the same file runs 12/12 green today, and the census finds no authored skip construct
anywhere in the suite. The 12 were skipped **for a missing dependency** (an incomplete
fixture against a config `017` had just made strict), reproduced exactly by inversion.
**Does any carry a security assertion? Yes** — all 12 live in `tests/security/`, and 7 of
12 titles assert a tenant boundary, a refusal or an integrity property. So the historical
state did leave security assertions unrun — but *loudly*: the file was reported failed with
rc=1, not green. The residual risk is bounded to whoever reads a **skipped count** without
the file status beside it, which is why the run's shape (hook failure → skipped-in-failed-
file) is now itself a measured fact rather than an assumption.

**Script errors, each producing a wrong answer that looked like a result.** One: the census
row originally demanded **0 early `return;` sites outright** and failed on the two real
ones. The property being tested was never "no early returns" — it is "no early return that
reaches its exit without asserting". Both sites were read: each asserts immediately above
its return (the evidence is printed in the row), and the row now classifies sites as
asserted/unasserted instead of counting them. The expectation was corrected to the property,
not relaxed away from it.

**Residual limits.**
- **The keyword classification of titles is a heuristic** over the pre-registered set; all
  12 titles are printed in the row so a reader can re-classify by hand (done here: 7
  security-shaped, 5 accuracy/functional).
- **The 20-line assertion window** for early returns is a window, not full control-flow
  analysis; both sites were hand-read this run, and the census's job is to catch the next
  one (a site with no assertion above it in the window fails the row and forces a look).
- **Two of the four controls run `vitest` from inside the script** (single file each), so
  they measure that file's behaviour, not the full suite's; the full-suite 0-skipped claim
  comes from the gates above, run in the same session.
- **The transcript is machine-local history** (`~/.qoder/…`); if that file is ever cleaned,
  the history row fails loudly with the missing path rather than passing quietly — the
  documentary half would then need re-sourcing from wherever the record moved.

## E-12 — what the `chain-core ↔ schemas` cycle costs, and whether the kernel lost a rule

**Property.** Open question 7 (A37): *what does the cycle cost: is there a rule the
kernel can no longer enforce because the schema package now imports the adapter layer?*

**Threat and attacker capability.** No adversary: the threat is a *drifted boundary*. The
architecture states that `policy-engine` and `transaction-engine` import nothing from
`intent-engine`, `risk-engine`, `simulation`, `ledger` or `signing` — *"that import graph
is the statement 'the LLM is not the security boundary'"* — and claims the rule is
*enforced by lint*. A cyclic workspace dependency is how a boundary quietly reopens: the
kernel's closure can grow an edge nobody decided on, and if the enforcement is only a
sentence in a document, the growth is silent. The attacker capability being tested is
therefore a *future commit's*: what could be added today without any check noticing?

**Method — three claims, each measured rather than argued.**

1. **The cycle's shape.** pnpm warns about it at install; but a cycle needs two edges and
   only one may carry traffic. The workspace graph is computed from `package.json`
   dependencies, every elementary cycle enumerated by DFS, and the graph re-computed with
   the suspect declaration removed — if one deletion ends every cycle, the warning is
   about dead weight, not design. Each direction checked separately: import sites in
   `chain-core`'s source for the `→ schemas` edge; the `contracts.ts` import line, its
   type-only-ness, and the barrel re-export for the `→ chain-core` edge.
2. **What the kernel's closure now contains.** Two independent measurements: a
   *package-level* transitive closure from each kernel package over workspace edges, and a
   *runtime* closure — a module-resolution logger (an ESM loader hook) records every
   specifier that resolves while `@ari/policy-engine` is imported. Plus the property the
   rule exists to protect: `chain-core` itself must carry no I/O.
3. **The enforcement the docs claim.** The `enforced by lint` phrase found in
   `docs/ARCHITECTURE.md` §12 and its introducing commit located with `git log -S`; then
   every enforcement surface that could exist, counted: a `lint` script in any workspace
   `package.json`, an eslint/biome/oxlint dependency, a linter config file, a CI workflow,
   a test naming the rule's own vocabulary (`intent-engine`). The claim still being in
   today's docs is the negative control — the check is of enforcement, not of the sentence.

**Initial state.** `~/Ari` @ `feat/chain-binding` `5aa5365` (script committed with the
gates), Node v24.18.0.

**Procedure.** `scripts/e12-kernel-cycle.mts`, expectations written down before running.
The runtime-closure row registers a loader hook in-process, imports the kernel, reads the
resolution log and deletes its temp directory in a `finally`.

**Expected.** Both edges declared + pnpm warns; 0 import sites for `chain-core → schemas`
with its introducing commit findable; the live edge value-level through the barrel;
package closure containing `chain-core` but none of the five forbidden packages and
neither adapter implementation; runtime closure same shape over 258-ish resolutions;
`chain-core` I/O-free with zod its only external dependency; the lint claim in docs with
findable origin but **0 of 5** enforcement surfaces; exactly 1 cycle, 0 after pruning.

**Actual.** **8/8, rc=0, run three times with identical verdicts.** Specifics:

- **Cycle: both edges declared, pnpm warns.** `edge schemas→chain-core=true`,
  `edge chain-core→schemas=true`; `pnpm install --frozen-lockfile --dry-run` prints
  *"There are cyclic workspace dependencies: … chain-core, … schemas"* (rc=0).
- **The other edge carries no traffic.** **0 import sites** across `chain-core`'s three
  source files; 1 comment mention (its own doc comment referencing schemas' `EvmAddress`);
  the declaration was introduced by **`7761aea`** (2026-10-27, the bytes-ticket commit) —
  one commit touches the edge.
- **The live edge is runtime, through the barrel.** `contracts.ts:19`:
  `import { ChainFamily, ChainTransactionDigest } from '@ari/chain-core';` — not
  type-only; both symbols are `z.enum`/`.brand()` zod schemas (runtime values) in
  `chain-core/src/adapter.ts`; `schemas/src/index.ts` re-exports `contracts.js`, so every
  consumer of the schema barrel loads the adapter contract.
- **Package closure.** `policy-engine → {schemas, transaction-engine, chain-core, …}` and
  `transaction-engine → {schemas, chain-core, …}`: `chain-core` in both, **forbidden in
  closure: none**, **implementations in closure: none** (`chain-evm`/`chain-sui` absent).
- **Runtime closure (independent measurement).** A resolution logger registered before
  `import('@ari/policy-engine')` recorded **258 resolutions**, including
  `chain-core=true, schemas=true, transaction-engine=true` (as bare specifier or resolved
  path — tsx rewrites some before the hook sees them), and **no forbidden peripheral, no
  adapter implementation**.
- **Purity.** **0 I/O imports** in `chain-core` (fs/net/http/child_process/fetch scan);
  its only external dependency is `zod`.
- **The lint claim: 0 of 5 surfaces.** Claim present in today's docs, origin commit
  findable (`eca6f3f`, the 2026-09-25 baseline: *"Dependency rule, enforced by lint"*).
  But: `lint` script in **0** package.jsons; eslint/biome/oxlint dependency in **0**;
  linter config files **none** (no eslint.config/biome.json/.eslintrc/.oxlintrc);
  `.github/workflows` **none**; boundary test naming `intent-engine` **none**.
- **One cycle, zero after pruning.** DFS finds exactly `schemas → chain-core → schemas`;
  removing `chain-core → schemas` (the unused declaration) leaves **0** cycles.

**Implementation.** `scripts/e12-kernel-cycle.mts`.

**Gates, same session, quoted with the command** (`~/Ari`, `9383def`): `pnpm typecheck`
RC=0; `pnpm test:unit` **572/572, 32 files, rc=0**; `pnpm test:security` first attempt
**1 failed — the documented `audit.test.ts:499` 30 s load flake** (box load average 6.2),
single-file control `vitest run tests/security/audit.test.ts` **21/21 rc=0** in the same
window, full re-run **276/276, 16 files, rc=0, 0 skipped**.

**Verdict.** Answer to open question 7, in two halves. *What the kernel kept:* the
boundary the rule states still holds — both closures (package-level and runtime) exclude
all five forbidden peripherals and both adapter implementations, and `chain-core` itself
is I/O-free contract + zod, so *"evaluation has no I/O to be surprised by"* survives the
cycle. The cycle's cost is not capability but **enforcement**: `chain-core` (the adapter
contract) is now inside the kernel's closure as a decided-but-unwatched edge, and the
docs' claim that the rule is *enforced by lint* is **enforced by nothing** — 0 of 5
surfaces exist. The rule holds because nobody has violated it. And the whole pnpm warning
is **one dead edge**: `chain-core → schemas` is a declared dependency with 0 import sites;
deleting it ends every cycle. So the fix is a one-line deletion, and the check the docs
promise is this script's closure rows.

**Script errors, each producing a wrong answer that looked like a result.** Two, both in
row assertions rather than measurements: (1) the cycle-membership check tested bare
`'schemas'`/`'chain-core'` against arrays holding `'@ari/schemas'`/`'@ari/chain-core'` —
substring-in-array on the wrong string, failing a row whose underlying DFS was correct;
(2) the runtime row called `loaded('@ari/chain-core')` while the helper already prefixes
`'@ari/'`, double-prefixing so *every* check was false and the row read "none loaded"
against a log that contained all three. A probe script printing the raw log lines
isolated (2); both were fixed in the assertion, not in the expectation.

**Residual limits.**
- **The runtime closure measures one import path** (`@ari/policy-engine`); other entry
  points (e.g. `transaction-engine` first) could load more, though the package-level row
  covers the static worst case from both kernel roots.
- **The 5-surface enforcement census is a finite list**, not a proof no other mechanism
  exists; it is the list the docs' own phrase implies (a linter, its config, its CI hook,
  or a test), and each surface was checked by existence, not by running it.
- **`git log -S` on the lint phrase finds the commit that added it**, not the intent; the
  claim's date (2026-09-25 baseline) is recorded as history, not as a commitment that a
  linter ever existed — no lint file has ever been in the tree (checked: no
  `--diff-filter=A` match for eslint/biome paths across all refs).
- **The pnpm warning is pnpm's**, reproduced with `--dry-run` so the run never mutates
  `node_modules`; the DFS graph comes from `package.json` `workspace:*` edges only, so a
  dependency cycle through an *external* package would not appear (none exists: both
  packages' only external deps are zod and dev tooling).
