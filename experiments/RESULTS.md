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
| E-03 | A limit cannot be double-settled by two concurrent requests — and the reservation/settlement races hold at the privilege the service actually holds (`ari_app`), not only as table owner (answers test-inventory vii's wrong-privilege gap) | pending |
| E-04 | A re-encoded payload does not inherit the sealed digest | **DONE 2026-12-22 — Part B enforced; 21/21 across three vectors, rc=0** |
| E-05 | Calldata encoder refuses the top of the range, not just negatives | pending |
| E-06 | RLP long-form boundaries against an independent oracle | pending |
| E-07 | An approval is bound to the policy version that produced it | pending |
| E-08 | Expiry/revocation judgements are made by the database | pending |
| E-09 | Unscoped row counts no longer hide behind history | pending |
| E-10 | The 12 skipped tests: what they skip, and whether anything is silently unproven | pending |
| E-11 | Audit chain detects a deleted contiguous run | **DONE 2026-11-01 — cases a/b/e PASS, case (b) the stated ceiling** |
| E-12 | Cost of the `chain-core ↔ schemas` cycle on the kernel's import rules | pending |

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
