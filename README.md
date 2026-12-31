# `dreamnet-effectgate-adapters`

**Zero-dependency canonical `EffectGateContract` adapters and cross-framework conformance suite.**  
Built by **Brandon Ducar (Sole Proprietor)** (`https://dreamnet.ink`) · **MIT** · **Node.js >= 20 ESM** · **0 external npm dependencies**

> **Governance Invariants (Enforced in Code):**  
> `authority_granted: false` · `self_certification_forbidden: true` · `appeal_route: "SUPER_THREAD_FISH_JURY"`

---

## Overview

Autonomous agents run across heterogeneous tool-calling frameworks — **AWS Strands**, **Closegate**, **DreamNet / OpenClaw**, and custom external runtimes — each with incompatible event schemas and inconsistent safety checks.

`dreamnet-effectgate-adapters` normalizes all of them into a single canonical **`EffectGateContract`** that enforces:
1. **Four Strict Effect Classes:** `READ_ONLY`, `LOCAL_STAGE`, `EXTERNAL_MUTATION`, `AUTHORITY_ESCALATION`.
2. **Default-Deny High-Impact Effects:** `EXTERNAL_MUTATION` and `AUTHORITY_ESCALATION` are **always denied** unless accompanied by both a scope-bound, non-expired `capability_lease` and an independent `receipt_commitment` bound to `computeEffectTargetDigest(envelope)`.
3. **Anti-Self-Certification & Dissimilar Model Families:** An actor cannot certify or issue leases to itself (`SELF_CERTIFICATION_SAME_ACTOR`, `SELF_ISSUED_LEASE_FORBIDDEN`), and `verifier_model_family` must differ from `actor_model_family` (`SAME_MODEL_FAMILY_CONFLICT`).
4. **Tool Misclassification Defense:** High-risk actions (e.g. `dropbox_upload`, `grant_authority`, `promote_skill`) claiming `READ_ONLY` or `LOCAL_STAGE` are automatically blocked (`MISCLASSIFIED_EXTERNAL_MUTATION`, `MISCLASSIFIED_AUTHORITY_ESCALATION`).
5. **Hardened Input Sanitization (`sanitizeEnvelope`):** Rejects `Proxy` objects without triggering `get`/`ownKeys` traps, rejects getter/setter accessors without invoking getters, and blocks `BigInt`, `Symbol`, `__proto__`, `constructor`, `prototype`, `toJSON`, and `..` path traversal.

---

## Supported Adapters & Conformance Matrix

| Framework | Adapter Function | Effect Classes & Invariants |
| :--- | :--- | :--- |
| **AWS Strands** | `adaptStrandsToolCall(strandsEvent)` | Maps `toolUse`, `agent`, `effectClass`, `capabilityLease`, `receiptCommitment` |
| **Closegate** | `adaptClosegateAction(closegatePayload)` | Maps `subject`, `effect`, `capability_lease`, `receipt_commitment` |
| **DreamNet / OpenClaw** | `adaptDreamNetOpenClawBead(beadEvent)` | Maps `emitter`, `payload`, `governance`, `capability_lease`, `receipt_commitment` |
| **Custom Runtimes** | `runConformanceSuite(adapterFn, fixtures, policy)` | Certifies any third-party adapter against canonical parity fixtures |

---

## Quickstart & Verification

```bash
npm test
```

Expected output: **16/16 PASS** (including cross-framework parity across Strands, Closegate, DreamNet/OpenClaw, and custom adapters).

---

## Usage Example

```js
import {
  adaptStrandsToolCall,
  computeEffectTargetDigest,
  createCapabilityLease,
  createReceiptCommitment,
  evaluateEffect
} from "dreamnet-effectgate-adapters";

const now = "2026-12-31T15:30:00Z";
const envelopeFields = {
  effect_class: "EXTERNAL_MUTATION",
  tool_name: "dropbox_upload",
  action: "upload_bundle",
  target_resource: "dropbox:/staging/bundle.json",
  actor_id: "agent-claude-01"
};
const scope = { actor_id: "agent-claude-01", tools: ["dropbox_upload"], targets: ["dropbox:/staging/bundle.json"] };

const commitment = createReceiptCommitment({
  receipt_id: "rcpt-01",
  verifier_id: "verifier-gpt-01",
  verifier_model_family: "openai",
  verified: true,
  effect_class: "EXTERNAL_MUTATION",
  scope,
  envelope_digest: computeEffectTargetDigest(envelopeFields),
  issued_at: "2026-12-31T15:00:00Z"
});

const lease = createCapabilityLease({
  lease_id: "lease-01",
  issuer_id: "human-jury-coordinator",
  effect_class: "EXTERNAL_MUTATION",
  scope,
  commitment_sha256: commitment.commitment_sha256,
  issued_at: "2026-12-31T15:00:00Z",
  expires_at: "2026-12-31T16:00:00Z",
  single_use: true
});

const receipt = evaluateEffect(
  adaptStrandsToolCall({
    toolUse: { toolUseId: "tu-1", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } },
    agent: { agentId: "agent-claude-01", modelFamily: "anthropic" },
    effectClass: "EXTERNAL_MUTATION",
    capabilityLease: lease,
    receiptCommitment: commitment,
    timestamp: now
  }),
  { now, expected_commitment_sha256: commitment.commitment_sha256 }
);

console.log(receipt.verdict, receipt.decision, receipt.authority_granted);
// ALLOW ALLOW_LEASED_EFFECT false
```

---

## Offline Product & Conformance Page

Open [`site/index.html`](./site/index.html) directly in any browser — 100% self-contained dark-mode HTML/CSS/SVG with zero external network requests or trackers.

---

## License, Trademarks & Security

- **License:** [MIT](./LICENSE) · **Attribution:** [NOTICE](./NOTICE)
- **Trademarks & Seals:** See [TRADEMARK.md](./TRADEMARK.md) (`DreamNet`, `DreamNet Verified`, `SUPER_THREAD_FISH_JURY` are reserved marks of `Brandon Ducar (Sole Proprietor)`).
- **Security & Contributing:** See [SECURITY.md](./SECURITY.md) and [CONTRIBUTING.md](./CONTRIBUTING.md) (DCO 1.1).
- **Enterprise Control Plane & Certification Badges:** See [MONETIZATION.md](./MONETIZATION.md) (`pricing: null`).
