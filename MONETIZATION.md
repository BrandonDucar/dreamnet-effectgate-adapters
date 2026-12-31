# Monetization & Commercial Model — `dreamnet-effectgate-adapters`

- **Entity:** `Brandon Ducar (Sole Proprietor)`
- **Repository Visibility:** `PUBLIC`
- **Open-Source License:** `MIT`
- **Pricing Status:** `pricing: null` (Brandon Ducar sets all final commercial prices and licensing fees.)
- **Governance Invariants:** `authority_granted: false` | `self_certification_forbidden: true` | `appeal_route: "SUPER_THREAD_FISH_JURY"`

---

## 1. Open-Core Ecosystem Boundary

| Layer | Visibility & License | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Adapters & Conformance SDK** (this repository) | `PUBLIC` (`MIT`) | Canonical `EffectGateContract` evaluator (`evaluateEffect`), adapters for AWS Strands (`adaptStrandsToolCall`), Closegate (`adaptClosegateAction`), and DreamNet/OpenClaw (`adaptDreamNetOpenClawBead`), capability-lease & receipt-commitment builders, anti-self-certification checks, Proxy/getter/BigInt/prototype-pollution sanitization, and `runConformanceSuite`. |
| **Enterprise Control Plane & Certification Badges** | `PRIVATE` (Commercial Hosted / Enterprise License) | Multi-tenant central lease authority & revocation bus, Ed25519-pinned `"DreamNet Verified"` runtime conformance badges, real-time cross-framework policy distribution, fleet-wide effect telemetry, and `SUPER_THREAD_FISH_JURY` escalation console. |

---

## 2. Commercial Tiers & Packaging Models (`pricing: null`)

### Tier 1 — Open-Source Adapters & Local Conformance Runner (MIT)
- **Target Audience:** Agent framework maintainers (AWS Strands, Closegate, OpenClaw, LangGraph/custom runtimes), security researchers, and startups.
- **Included:** Full MIT-licensed adapters, local `runConformanceSuite` parity harness, and deterministic SHA-256 `effect_receipt_sha256` / `suite_receipt_sha256` generation.
- **Cost:** `$0.00` (MIT permissive adoption).
- **Seal Status:** Local/self-verified conformance receipts only (`authority_granted: false`). Does **not** grant `"DreamNet Verified"` endorsement badges (see `TRADEMARK.md`).

### Tier 2 — Conformance Certification Badge & Independent Verifier Registry
- **Target Audience:** Third-party agent platforms, tool marketplaces, and MCP/tool-server vendors seeking verifiable runtime safety attestations.
- **Model:** Per-adapter certification audit + annual renewal or usage-tiered verification API (`pricing: null`).
- **Included:**
  - Independent adversarial conformance suite execution across dissimilar verifier model families.
  - Cryptographically signed Ed25519 `"DreamNet Verified"` adapter conformance badge and public verification manifest.

### Tier 3 — Enterprise Control Plane & Fleet Lease Orchestration
- **Target Audience:** Enterprises running multi-framework agent fleets requiring centralized capability-lease issuance, instant revocation, and compliance auditability.
- **Model:** Annual enterprise subscription per workspace/cluster or custom enterprise agreement (`pricing: null`).
- **Included:**
  - Centralized private lease minting (`issuer_id` separation enforced), single-use lease ledger, and cross-framework policy distribution.
  - Automated `AUTHORITY_ESCALATION` routing to `SUPER_THREAD_FISH_JURY` human-in-the-loop signoff and carrier-grade audit exports.

---

## 3. Why MIT for Adapters + Private Control Plane Works

1. **Zero Friction for Framework Integration:** Permissive MIT licensing eliminates legal friction for third-party runtimes (Strands, Closegate, OpenClaw, custom agents) to embed `EffectGateContract` directly in their tool-call pipelines.
2. **Standardization Before Monetization:** Every framework that adopts the open MIT envelope contract expands the addressable market for DreamNet's private Enterprise Control Plane and Conformance Certification Badges.
3. **Clear Trust Boundary:** Open-source code stays 100% inspectable (`authority_granted: false`), while authoritative lease minting, revocation state, and `"DreamNet Verified"` badges remain strictly private and trademark-protected.
