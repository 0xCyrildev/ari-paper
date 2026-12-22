# ari — figure sources

Rendered copies are not required for the paper (§5.1 and §4.3 carry text versions that survive any editor),
but these are the Mermaid sources so the diagrams are reproducible rather than hand-drawn once.

## F1 — Two planes, one boundary

```mermaid
flowchart LR
  subgraph DP["DECISION PLANE · ari-api (role ari_app)"]
    A[agent candidate] --> P[strict schema parse<br/>bigint money]
    P --> R[risk plane<br/>advisory, no outcome field]
    R --> K[compiled policy kernel]
    K -->|ALLOW / REQUIRE_HUMAN_APPROVAL / DENY| D[digest derived here<br/>canon/v1]
    D --> L[reservations<br/>claim - hold - settle / release / abandon]
    L --> T[ticket mint<br/>seal: digest, amount, expiry, nonce, chain binding]
  end
  T -->|single-use sealed ticket| SP
  subgraph SP["SIGNING PLANE · ari-signer (holds key)"]
    S1[open seal] --> S2[TTL bound] --> S3[clock-skew bound] --> S4[expiry]
    S4 --> S5[wallet held?] --> S6[digest match] --> S7[redeem one-way] --> S8[provider]
  end
  DP --- DB[(Postgres<br/>RLS · triggers · CHECKs · hash-chained audit)]
  SP --- DB
```

Note for the caption: S6 is where the paper's central negative result sits — it compares a *caller-supplied
canonical string*, not the chain bytes. The chain-binding columns added by `017` are recorded by T and read
by nothing.

## F2 — Authorization lifecycle

```mermaid
stateDiagram-v2
  [*] --> PROPOSED
  PROPOSED --> PARSED --> VALIDATED --> SIMULATED --> POLICY_EVALUATED
  POLICY_EVALUATED --> RISK_EVALUATED
  RISK_EVALUATED --> DECIDED
  DECIDED --> AWAITING_APPROVAL : REQUIRE_HUMAN_APPROVAL
  AWAITING_APPROVAL --> APPROVED : quorum rows
  AWAITING_APPROVAL --> DENIED : expiry | refusal
  DECIDED --> RESERVE_HELD : ALLOW
  APPROVED --> RESERVE_HELD
  RESERVE_HELD --> TICKET_MINTED
  TICKET_MINTED --> SIGNING_INITIATED --> SIGNING_COMPLETE --> BROADCAST --> BROADCAST_CONFIRMED
  DECIDED --> DENIED
  DENIED --> [*]
  BROADCAST_CONFIRMED --> [*]
```

Each arrow is guarded twice: by `transaction-engine`'s table and by an SQL trigger mirroring it, tested
against each other over every (source, target) pair.

## F3 — Threat to mechanism

```mermaid
flowchart TD
  T1[injected instruction to overspend] --> M1[compiled policy; agent authors nothing] --> P1[P1 P3]
  T2[caller-supplied digest] --> M2[digest derived in kernel; DENY carries none] --> P2[P2]
  T3[approve A, sign B] --> M3[ticket seals digest<br/>signer byte-check MISSING] --> P3[P2 P3 partial]
  T4[ticket replay] --> M4[one-way redemption + trigger] --> P4[P4]
  T5[concurrent limit overrun] --> M5[reservation state machine in rows] --> P5[P5]
  T6[agent self-approval] --> M6[separate credential types; quorum rows; T19] --> P6[P6]
  T7[clock skew] --> M7[SQL now() predicates] --> P7[P7]
  T8[silent history edit/delete/truncate] --> M8[row triggers + grants + 018 statement guard] --> P8[P8]
  T9[cross-tenant read] --> M9[RLS everywhere; org_id derived] --> P9[P9]
```

## F4 — What the audit verifier can and cannot see (measured, §9.3)

```mermaid
flowchart LR
  E[5 chained events] --> Q{rows removed}
  Q -->|middle run| B["verifyChain → ok:false<br/>exactly 1 LINK break, 0 HASH breaks"]
  Q -->|newest run / tail| C["verifyChain → ok:true<br/>events:3, head changed"]
  C --> W[detectable only by comparing head<br/>against an externally held value]
  B --> N[no external witness needed]
```

The right-hand branch is the limitation RFC 6962 closes with a signed tree head, consistency proofs and
monitors [21,22]; ari has none of the three, and the test asserts the true behaviour rather than a wish.
