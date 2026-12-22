# ari — references (verified pass, 2026-11-01)

Each entry was fetched this session by the literature pass. `VERIFIED` = the primary source or the
venue's own page was read. `UNVERIFIED` = could not confirm; **do not cite as written.** The
"relation" line is what the paper may claim from it, and nothing more.

## Threats to agent systems
- **[V] Greshake, Abdelnabi, Mishra, Endres, Holz, Fritz (2023).** *Not what you've signed up for:
  Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection.* arXiv:2302.12173,
  ACM AISec '23, DOI 10.1145/3605764.3623985. Defines indirect prompt injection — the collapse of the
  instruction/data distinction in LLM-integrated apps.
  → ari's structural answer: injected text cannot itself mint authority, because a deterministic policy decides.
- **[V] Debenedetti, Zhang, Balunović, Beurer-Kellner, Fischer, Tramèr (2024).** *AgentDojo: A Dynamic
  Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents.* NeurIPS 2024 Datasets &
  Benchmarks; arXiv:2406.13352. 97 tasks, 629 security cases over tool-using agents.
  → complementary: a benchmark, not an enforcement mechanism. Cite for "attacks exist and are measurable".
- **[V] OWASP GenAI Security Project (2025).** *LLM Top 10 for 2025*, item **LLM06:2025 Excessive Agency**
  — genai.owasp.org/llmrisk/llm062025-excessive-agency/. **Correction: the item is LLM06 in the 2025
  revision; LLM08 was the 2023 numbering, which was NOT re-verified — do not cite an item number for 2023.**
- **[V] OWASP GenAI Security Project (2025-12-10).** *Top 10 for Agentic Applications (2026)* —
  genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/. Contemporaneous agent-risk taxonomy.

## Authority, delegation, and the confused deputy
- **[V] Hardy, Norman (1988).** *The Confused Deputy: (or why capabilities might have been invented).*
  ACM SIGOPS Operating Systems Review 22(4):36–38, DOI 10.1145/54289.871709.
  → the signer *is* the confused deputy ari tries to make unusable; ari's own docs concede a compromised
  decision plane can still seal a bad payment, so state the residual gap rather than the folklore fix.
- **[V] Miller, Mark S. (2006).** *Robust Composition: Towards a Unified Approach to Access Control and
  Concurrency Control.* PhD thesis, Johns Hopkins. papers.agoric.com.
- **[UNVERIFIED] CapTP / KeyKOS primary literature** — only secondary lists found. Cite Miller [above] instead.
- **[V] Hardt, Ed. (2012).** *RFC 6749: The OAuth 2.0 Authorization Framework.* Scoped, short-lived delegation.
- **[V] Lodderstedt, Bradley, Labunets, Fett (2025).** *RFC 9700 / BCP 240: Best Current Practice for OAuth
  2.0 Security.* §2.2 Token Replay Prevention recommends sender-constraining (DPoP/mTLS). Does **not**
  obsolete RFC 6749.
- **[V] Jones, Bradley, Sakimura (2015).** *RFC 7519: JSON Web Token.* §4.1.7: `jti` only *can* be used to
  prevent replay; validity requirements are explicitly out of scope. §4.1.4/4.1.5 permit "a few minutes" of
  clock-skew leeway.
  → the precise licence ari takes: the ticket is a sealed string whose **single use lives in a database row**,
  because the format guarantees neither single use nor freshness.
- **[V] Fett et al. (2023).** *RFC 9449: DPoP.* Sender-constrained tokens; §11 proof replay + clock skew.
- **[V] Popov, Nystroem, Balfanz, Hodges (2018).** *RFC 8471: Token Binding 1.0.*
- **[V] Neuman et al. (2005).** *RFC 4120: Kerberos V5.* Bounded clock skew (default ~5 min,
  `KRB_AP_ERR_SKEW`) explicitly reopening a replay window — the canonical authorisation-on-local-clock hazard.
  (Read via a mirror; cite the IETF page.)

## Transaction integrity and signing payloads
- **[V] Bloemen, Logvinov, Evans (2017).** *EIP-712: Typed structured data hashing and signing.* Motivates
  opaque-hex signing ("little context") and states plainly **"It does not include replay protection."**
  → ari's canonical digest is the same family of idea, plus the single-use row EIP-712 declines to define.
- **[V] Erinle, Kethepalli, Feng, Xu (2025).** *SoK: Design, Vulnerabilities, and Security Measures of
  Cryptocurrency Wallets.* Computer Networks 273:111691; arXiv:2307.12874. Systematises wallet trust models
  and signing failures across 84 incidents.
- **[UNVERIFIED] a "clear signing"/Keycard primary specification** — only vendor glossaries found. Drop.

## Policy-controlled accounts and agent payments (what already exists)
- **[V] Buterin, Weiss, Tirosh, Nacson, Forshtat, Gazso, Hess (2021).** *ERC-4337: Account Abstraction Using
  Alt Mempool.* On-chain `validateUserOp`, `validAfter`/`validUntil`, paymasters.
  → differs: policy enforced on-chain at the smart account; ari enforces off-chain before a key ever signs.
- **[V] Safe (safe-global/safe-contracts, docs/overview.md).** Transaction guards ("checks before and after")
  and modules for "spending limits, whitelists". **Closest prior art to ari's gate**, but on-chain and
  per-account; no peer-reviewed guard analysis was found (**UNVERIFIED** gap).
- **[V] Coinbase / x402 Foundation (2025).** *x402: HTTP 402 native payments* — x402.org. Negotiates and
  settles; evaluates no policy, gates no human approval.
- **[V] Google et al. (2025).** *Agent Payments Protocol (AP2)* — uses verifiable-credential
  "Intent-to-Pay" mandates. **Nearest concept to ari's digest+approval**, but a cross-provider negotiation
  framework, not a deterministic enforcement engine holding the key.
- **[V] Stripe + OpenAI (2025).** *Agentic Commerce Protocol (ACP)* — docs.stripe.com/agentic-commerce/protocols/acp.
  Checkout negotiation; enforces no per-agent spending authority.
  → the sentence the paper may defend: payment protocols negotiate, smart-account guards enforce on-chain,
  OAuth sender-constraint binds transport — none is an off-chain, cross-chain, deterministic authority
  boundary with a hash-chained trail and a key separated by a process boundary.

## Tamper-evident logs — and where ari is weaker
- **[V] Laurie, Langley, Kasper (2013).** *RFC 6962: Certificate Transparency* (Experimental; obsoleted by
  RFC 9162). Append-only Merkle tree, Signed Tree Head, inclusion proofs, **consistency proofs**, §7.3
  fork/truncation detection via STH comparison and monitor gossip.
- **[V] Crosby & Wallach (2009).** *Efficient Data Structures for Tamper-Evident Logging* (history trees),
  USENIX Security 2009 — cited by RFC 6962 itself.
- **[UNVERIFIED] Schneider et al. "append-only signatures"** — not located; drop.
- Honest comparison the paper must print: ari's audit is a **per-tenant SHA-256 hash chain, not a Merkle
  tree**, and its event hash deliberately excludes `seq` and `made_at` (those are protected by triggers and
  grants, not by the digest). So ari's verifier **cannot** do what CT can: detect tail truncation or a
  conflicting head (no signed STH, no consistency proof, no external monitor — a shorter still-valid chain
  is undetectable unless the auditor independently holds a later head and count); cheap per-entry inclusion
  (ari re-hashes the whole prefix, O(n) vs O(log n)); or prove absence in a window.

## Database correctness — the basis of E-01/C1
- **[V] PostgreSQL docs, §5.5.1 Check Constraints** (postgresql.org/docs/current/ddl-constraints.html):
  **"A check constraint is satisfied if the check expression evaluates to true or the null value."**
  → the authoritative statement of exactly the defect found in `migrations/017`: `CHECK (byte_length > 0)`
  passes when `byte_length IS NULL`. Cite this, not a blog post.
- **[V] PostgreSQL docs, Row Security Policies** (ddl-rowsecurity.html): *"Superusers and roles with the
  BYPASSRLS attribute always bypass the row security system… Table owners normally bypass row security as
  well, though a table owner can choose to be subject to row security with ALTER TABLE … FORCE ROW LEVEL
  SECURITY."* → binds ari's rule that a service pool must not connect as the table owner, and says what
  `FORCE` would add.
- **[V] Codd, E. F. (1979).** *Extending the Database Relational Model to Capture More Meaning.* ACM TODS
  4(4), SIGMOD '79 — the origin of the NULL/unknown critique. (**UNVERIFIED:** the separately-recalled title
  "Is 'Null' Null and Void?" is a different 1979 item and was not fetched — cite this one.)

## Time and ordering
- **[V] Lamport, Leslie (1978).** *Time, Clocks, and the Ordering of Events in a Distributed System.* CACM
  21(7):558–565, DOI 10.1145/359545.359563. → why expiry verdicts belong in SQL predicates rather than in
  wall-clock comparisons between machines.
- **[V] Mills, Martin, Burbank, Kasch (2010).** *RFC 5905: NTPv4.* (via RFC 6962's reference list.)

## Positioning paragraph (draft material, no marketing)
Every mechanism in ari is borrowed from a lineage that is individually citable: scoped delegation (RFC 6749,
RFC 9700), sender-constrained and replay-bounded tokens (RFC 9449, RFC 8471, RFC 4120), single-use as a
*store* property rather than a token-format property (RFC 7519 §4.1.7, EIP-712's explicit exclusion of
replay protection), human-verifiable commitments (EIP-712, AP2 mandates), least agency and the confused
deputy (OWASP LLM06:2025, Hardy 1988, Miller 2006), on-chain policy gates (ERC-4337, Safe guards), and
append-only auditing modelled on CT (RFC 6962) but implemented more weakly. The contribution is the
**combination and the placement**: a deterministic compiled policy between an LLM agent and a key-holding
process, whose limits, single-use, immutability and tenant isolation are all enforced as Postgres row state,
with the digest derived inside the engine rather than accepted from the caller. What ari does *not* provide,
and must not be read as providing: CT-strength tamper evidence, an external witness, on-chain policy, or
protection against a compromised decision plane sealing a bad payment.
