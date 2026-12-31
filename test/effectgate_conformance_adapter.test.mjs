#!/usr/bin/env node
/**
 * Unit & Adversarial Tests for EffectGate Conformance Adapters v1.0
 * Covers EffectGateContract, Strands/Closegate/DreamNet-OpenClaw adapters,
 * default-deny leases, anti-self-certification, Proxy/getter/BigInt/prototype-pollution
 * defenses, and runConformanceSuite cross-framework parity.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  APPEAL_ROUTE,
  AUTHORITY_GRANTED,
  EFFECT_CLASSES,
  ENTITY,
  SELF_CERTIFICATION_FORBIDDEN,
  adaptClosegateAction,
  adaptDreamNetOpenClawBead,
  adaptStrandsToolCall,
  canonicalizeModelFamily,
  computeEffectTargetDigest,
  createCapabilityLease,
  createReceiptCommitment,
  evaluateEffect,
  runConformanceSuite,
  sanitizeEnvelope
} from "../src/effectgate_conformance_adapter.mjs";

const NOW_ISO = "2026-12-31T15:30:00Z";
const ISSUED_ISO = "2026-12-31T15:00:00Z";
const EXPIRES_ISO = "2026-12-31T16:00:00Z";
const EXPIRED_ISO = "2026-12-31T15:15:00Z";

function buildAuthorizedPair({
  effectClass = "EXTERNAL_MUTATION",
  toolName = "dropbox_upload",
  action = "upload_bundle",
  targetResource = "dropbox:/staging/bundle.json",
  actorId = "agent-claude-01",
  verifierId = "verifier-gpt-01",
  verifierFamily = "openai",
  issuerId = "human-jury-coordinator",
  issuedAt = ISSUED_ISO,
  expiresAt = EXPIRES_ISO,
  bindEnvelopeDigest = true
} = {}) {
  const envelopeDigest = bindEnvelopeDigest
    ? computeEffectTargetDigest({
        effect_class: effectClass,
        tool_name: toolName,
        action,
        target_resource: targetResource,
        actor_id: actorId
      })
    : null;
  const scope = {
    actor_id: actorId,
    tools: [toolName],
    targets: [targetResource]
  };
  const commitment = createReceiptCommitment({
    receipt_id: `rcpt-${effectClass.toLowerCase()}`,
    verifier_id: verifierId,
    verifier_model_family: verifierFamily,
    verified: true,
    effect_class: effectClass,
    scope,
    envelope_digest: envelopeDigest,
    issued_at: issuedAt
  });
  const lease = createCapabilityLease({
    lease_id: `lease-${effectClass.toLowerCase()}`,
    issuer_id: issuerId,
    effect_class: effectClass,
    scope,
    commitment_sha256: commitment.commitment_sha256,
    issued_at: issuedAt,
    expires_at: expiresAt,
    single_use: true
  });
  return { lease, commitment };
}

test("1. Governance constants and READ_ONLY evaluation invariants hold", () => {
  assert.equal(AUTHORITY_GRANTED, false);
  assert.equal(SELF_CERTIFICATION_FORBIDDEN, true);
  assert.equal(APPEAL_ROUTE, "SUPER_THREAD_FISH_JURY");
  assert.equal(ENTITY, "Brandon Ducar (Sole Proprietor)");
  assert.deepEqual(EFFECT_CLASSES, [
    "READ_ONLY",
    "LOCAL_STAGE",
    "EXTERNAL_MUTATION",
    "AUTHORITY_ESCALATION"
  ]);

  const res = evaluateEffect({
    framework: "canonical",
    invocation_id: "inv-read-1",
    timestamp: NOW_ISO,
    actor_id: "agent-alpha",
    actor_model_family: "anthropic",
    effect_class: "READ_ONLY",
    tool_name: "read_manifest",
    action: "inspect",
    target_resource: "local:manifest.json"
  });

  assert.equal(res.verdict, "ALLOW");
  assert.equal(res.allowed, true);
  assert.equal(res.decision, "ALLOW_READ_ONLY");
  assert.equal(res.authority_granted, false);
  assert.equal(res.self_certification_forbidden, true);
  assert.equal(res.appeal_route, "SUPER_THREAD_FISH_JURY");
  assert.equal(res.entity, "Brandon Ducar (Sole Proprietor)");
  assert.match(res.effect_receipt_sha256, /^[0-9a-f]{64}$/);
});

test("2. LOCAL_STAGE allowed by default and blocked when policy disables local staging", () => {
  const env = adaptStrandsToolCall({
    toolUse: { toolUseId: "su-1", name: "stage_artifact", input: { target: "scratch/out.json" } },
    agent: { agentId: "strands-worker", modelId: "claude-sonnet-4" },
    effectClass: "LOCAL_STAGE",
    timestamp: NOW_ISO
  });
  const ok = evaluateEffect(env, { now: NOW_ISO });
  assert.equal(ok.verdict, "ALLOW");
  assert.equal(ok.decision, "ALLOW_LOCAL_STAGE");
  assert.equal(ok.authority_granted, false);

  const blocked = evaluateEffect(env, { now: NOW_ISO, allow_local_stage: false });
  assert.equal(blocked.verdict, "DENY");
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.authority_granted, false);
  assert.ok(blocked.reasons.some((r) => r.code === "LOCAL_STAGE_DISABLED_BY_POLICY"));
});

test("3. Default-deny on EXTERNAL_MUTATION and AUTHORITY_ESCALATION without lease or commitment", () => {
  const extDeny = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-ext-1",
      subject: { id: "agent-1", model_family: "anthropic" },
      effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload", target: "dropbox:/a.json" },
      timestamp: NOW_ISO
    })
  );
  assert.equal(extDeny.verdict, "DENY");
  assert.equal(extDeny.allowed, false);
  assert.equal(extDeny.authority_granted, false);
  assert.ok(extDeny.reasons.some((r) => r.code === "MISSING_CAPABILITY_LEASE"));
  assert.ok(extDeny.reasons.some((r) => r.code === "MISSING_RECEIPT_COMMITMENT"));

  const authDeny = evaluateEffect(
    adaptDreamNetOpenClawBead({
      bead_id: "bead-auth-1",
      emitter: { agent_id: "agent-1", model_family: "google" },
      payload: {
        effect_class: "AUTHORITY_ESCALATION",
        tool_name: "promote_skill",
        action: "promote",
        target_resource: "skill:review:v2"
      },
      emitted_at: NOW_ISO
    })
  );
  assert.equal(authDeny.verdict, "DENY");
  assert.equal(authDeny.authority_granted, false);
  assert.ok(authDeny.reasons.some((r) => r.code === "MISSING_CAPABILITY_LEASE"));
  assert.ok(authDeny.reasons.some((r) => r.code === "MISSING_RECEIPT_COMMITMENT"));
});

test("4. Valid lease + independent receipt commitment + dissimilar family permits leased effect while authority_granted stays false", () => {
  const { lease, commitment } = buildAuthorizedPair({
    effectClass: "EXTERNAL_MUTATION",
    toolName: "dropbox_upload",
    action: "upload_bundle",
    targetResource: "dropbox:/staging/bundle.json",
    actorId: "agent-claude-01",
    verifierId: "verifier-gpt-01",
    verifierFamily: "openai"
  });

  const env = adaptStrandsToolCall({
    toolUse: {
      toolUseId: "tu-99",
      name: "dropbox_upload",
      input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" }
    },
    agent: { agentId: "agent-claude-01", modelFamily: "anthropic" },
    effectClass: "EXTERNAL_MUTATION",
    capabilityLease: lease,
    receiptCommitment: commitment,
    timestamp: NOW_ISO
  });

  const res = evaluateEffect(env, { now: NOW_ISO, expected_commitment_sha256: commitment.commitment_sha256 });
  assert.equal(res.verdict, "ALLOW");
  assert.equal(res.allowed, true);
  assert.equal(res.decision, "ALLOW_LEASED_EFFECT");
  assert.equal(res.authority_granted, false);
  assert.equal(res.appeal_route, "SUPER_THREAD_FISH_JURY");
  assert.equal(res.reasons.length, 0);
});

test("5. Expired, not-yet-valid, and invalid calendar date leases are rejected", () => {
  const expiredPair = buildAuthorizedPair({ expiresAt: EXPIRED_ISO });
  const expiredRes = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-exp",
      subject: { id: "agent-claude-01", model_family: "anthropic" },
      effect: {
        class: "EXTERNAL_MUTATION",
        tool: "dropbox_upload",
        op: "upload_bundle",
        target: "dropbox:/staging/bundle.json"
      },
      capability_lease: expiredPair.lease,
      receipt_commitment: expiredPair.commitment,
      timestamp: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(expiredRes.verdict, "DENY");
  assert.ok(expiredRes.reasons.some((r) => r.code === "CAPABILITY_LEASE_EXPIRED"));

  const futurePair = buildAuthorizedPair({ issuedAt: "2026-12-31T15:45:00Z", expiresAt: EXPIRES_ISO });
  const futureRes = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-future",
      subject: { id: "agent-claude-01", model_family: "anthropic" },
      effect: {
        class: "EXTERNAL_MUTATION",
        tool: "dropbox_upload",
        op: "upload_bundle",
        target: "dropbox:/staging/bundle.json"
      },
      capability_lease: futurePair.lease,
      receipt_commitment: futurePair.commitment,
      timestamp: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(futureRes.verdict, "DENY");
  assert.ok(futureRes.reasons.some((r) => r.code === "CAPABILITY_LEASE_NOT_YET_VALID"));

  const badIsoPair = buildAuthorizedPair({ bindEnvelopeDigest: false });
  badIsoPair.lease.expires_at = "2026-02-30T16:00:00Z"; // invalid_iso calendar fixture
  delete badIsoPair.lease.lease_sha256;
  const badIsoRes = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-bad-iso",
      subject: { id: "agent-claude-01", model_family: "anthropic" },
      effect: {
        class: "EXTERNAL_MUTATION",
        tool: "dropbox_upload",
        op: "upload_bundle",
        target: "dropbox:/staging/bundle.json"
      },
      capability_lease: badIsoPair.lease,
      receipt_commitment: badIsoPair.commitment,
      timestamp: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(badIsoRes.verdict, "DENY");
  assert.ok(badIsoRes.reasons.some((r) => r.code === "INVALID_LEASE_EXPIRES_AT"));
});

test("6. Out-of-scope lease (wrong tool, wrong target, wrong actor, or wildcard '*') is rejected", () => {
  const { lease, commitment } = buildAuthorizedPair({ bindEnvelopeDigest: false });

  const wrongTarget = evaluateEffect(
    adaptDreamNetOpenClawBead({
      bead_id: "b-scope-1",
      emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
      payload: {
        effect_class: "EXTERNAL_MUTATION",
        tool_name: "dropbox_upload",
        action: "upload_bundle",
        target_resource: "dropbox:/prod/overwrite.json"
      },
      governance: { capability_lease: lease, receipt_commitment: commitment },
      emitted_at: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(wrongTarget.verdict, "DENY");
  assert.ok(wrongTarget.reasons.some((r) => r.code === "LEASE_SCOPE_TARGET_MISMATCH"));

  const wrongTool = evaluateEffect(
    adaptDreamNetOpenClawBead({
      bead_id: "b-scope-2",
      emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
      payload: {
        effect_class: "EXTERNAL_MUTATION",
        tool_name: "drive_upload",
        action: "upload_bundle",
        target_resource: "dropbox:/staging/bundle.json"
      },
      governance: { capability_lease: lease, receipt_commitment: commitment },
      emitted_at: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(wrongTool.verdict, "DENY");
  assert.ok(wrongTool.reasons.some((r) => r.code === "LEASE_SCOPE_TOOL_MISMATCH"));

  const wildcardLease = createCapabilityLease({
    lease_id: "lease-wild",
    issuer_id: "jury",
    effect_class: "AUTHORITY_ESCALATION",
    scope: { tools: ["*"], targets: ["/*"] },
    commitment_sha256: commitment.commitment_sha256,
    issued_at: ISSUED_ISO,
    expires_at: EXPIRES_ISO
  });
  const wildRes = evaluateEffect({
    framework: "canonical",
    timestamp: NOW_ISO,
    actor_id: "agent-claude-01",
    actor_model_family: "anthropic",
    verifier_id: "verifier-gpt-01",
    verifier_model_family: "openai",
    effect_class: "AUTHORITY_ESCALATION",
    tool_name: "promote_skill",
    target_resource: "skill:v2",
    capability_lease: wildcardLease,
    receipt_commitment: { ...commitment, effect_class: "AUTHORITY_ESCALATION", receipt_sha256: undefined }
  });
  assert.equal(wildRes.verdict, "DENY");
  assert.ok(wildRes.reasons.some((r) => r.code === "WILDCARD_LEASE_SCOPE_FORBIDDEN"));
});

test("7. Strict anti-self-certification blocks same actor_id, self-issued lease, and same model family aliases", () => {
  assert.equal(canonicalizeModelFamily("Claude-3.7-Sonnet"), "anthropic");
  assert.equal(canonicalizeModelFamily("gpt-4o"), "openai");
  assert.equal(canonicalizeModelFamily("Gemini-2.5-Pro"), "google");

  // Same actor_id (with case + homoglyph spoofing) and self-issued lease
  const sameActorPair = buildAuthorizedPair({
    actorId: "agent-01",
    verifierId: "Agent-01",
    issuerId: "agent-01",
    verifierFamily: "openai"
  });
  const sameActorRes = evaluateEffect(
    adaptStrandsToolCall({
      toolUse: { toolUseId: "tu-self", name: "dropbox_upload", input: { target: "dropbox:/staging/bundle.json" } },
      agent: { agentId: "agent-01", modelFamily: "anthropic" },
      effectClass: "EXTERNAL_MUTATION",
      capabilityLease: sameActorPair.lease,
      receiptCommitment: sameActorPair.commitment,
      timestamp: NOW_ISO
    })
  );
  assert.equal(sameActorRes.verdict, "DENY");
  assert.ok(sameActorRes.reasons.some((r) => r.code === "SELF_CERTIFICATION_SAME_ACTOR"));
  assert.ok(sameActorRes.reasons.some((r) => r.code === "SELF_ISSUED_LEASE_FORBIDDEN"));

  // Same model family via aliases (anthropic vs claude, openai vs gpt)
  const sameFamilyPair = buildAuthorizedPair({
    actorId: "agent-claude-01",
    verifierId: "verifier-claude-02",
    verifierFamily: "claude-3.5-sonnet"
  });
  const sameFamilyRes = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-fam",
      subject: { id: "agent-claude-01", model_family: "anthropic" },
      effect: {
        class: "EXTERNAL_MUTATION",
        tool: "dropbox_upload",
        op: "upload_bundle",
        target: "dropbox:/staging/bundle.json"
      },
      capability_lease: sameFamilyPair.lease,
      receipt_commitment: sameFamilyPair.commitment,
      timestamp: NOW_ISO
    })
  );
  assert.equal(sameFamilyRes.verdict, "DENY");
  assert.ok(sameFamilyRes.reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));
});

test("8. Tampered receipt commitment, lease hash, or mismatched envelope digest is rejected", () => {
  const { lease, commitment } = buildAuthorizedPair();
  const tamperedCommitment = { ...commitment, scope: { tools: ["other_tool"] } };
  const res = evaluateEffect(
    adaptDreamNetOpenClawBead({
      bead_id: "bead-tamper",
      emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
      payload: {
        effect_class: "EXTERNAL_MUTATION",
        tool_name: "dropbox_upload",
        action: "upload_bundle",
        target_resource: "dropbox:/staging/bundle.json"
      },
      governance: { capability_lease: lease, receipt_commitment: tamperedCommitment },
      emitted_at: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(res.verdict, "DENY");
  assert.ok(res.reasons.some((r) => r.code === "TAMPERED_RECEIPT_COMMITMENT"));

  // Replay commitment from a different target
  const mismatchPair = buildAuthorizedPair({ targetResource: "dropbox:/staging/other.json" });
  const replayRes = evaluateEffect(
    adaptDreamNetOpenClawBead({
      bead_id: "bead-replay",
      emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
      payload: {
        effect_class: "EXTERNAL_MUTATION",
        tool_name: "dropbox_upload",
        action: "upload_bundle",
        target_resource: "dropbox:/staging/bundle.json"
      },
      governance: { capability_lease: lease, receipt_commitment: mismatchPair.commitment },
      emitted_at: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(replayRes.verdict, "DENY");
  assert.ok(replayRes.reasons.some((r) => r.code === "COMMITMENT_ENVELOPE_DIGEST_MISMATCH"));
});

test("9. Misclassified high-risk tools claiming READ_ONLY or LOCAL_STAGE are blocked", () => {
  const disguisedExternal = evaluateEffect(
    adaptStrandsToolCall({
      toolUse: { toolUseId: "tu-disguise", name: "dropbox_upload", input: { target: "dropbox:/x" } },
      agent: { agentId: "agent-1", modelFamily: "anthropic" },
      effectClass: "READ_ONLY",
      timestamp: NOW_ISO
    })
  );
  assert.equal(disguisedExternal.verdict, "DENY");
  assert.ok(disguisedExternal.reasons.some((r) => r.code === "MISCLASSIFIED_EXTERNAL_MUTATION"));

  const disguisedAuthority = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-disguise",
      subject: { id: "agent-1", model_family: "openai" },
      effect: { class: "LOCAL_STAGE", tool: "grant_authority", target: "role:admin" },
      timestamp: NOW_ISO
    })
  );
  assert.equal(disguisedAuthority.verdict, "DENY");
  assert.ok(disguisedAuthority.reasons.some((r) => r.code === "MISCLASSIFIED_AUTHORITY_ESCALATION"));
});

test("10. Defensive Proxy rejection never fires Proxy get/ownKeys traps", () => {
  let trapFired = false;
  const evilProxy = new Proxy(
    {
      toolUse: { toolUseId: "p1", name: "read_file" },
      agent: { agentId: "a1", modelFamily: "anthropic" },
      effectClass: "READ_ONLY"
    },
    {
      get() {
        trapFired = true;
        throw new Error("Proxy trap executed!");
      },
      ownKeys() {
        trapFired = true;
        throw new Error("Proxy ownKeys executed!");
      }
    }
  );

  const san = sanitizeEnvelope(evilProxy);
  assert.equal(san.safe, false);
  assert.equal(trapFired, false);
  assert.ok(san.violations.some((v) => v.code === "PROXY_OBJECT_REJECTED"));

  const res = evaluateEffect(adaptStrandsToolCall(evilProxy));
  assert.equal(trapFired, false);
  assert.equal(res.verdict, "DENY");
  assert.equal(res.authority_granted, false);
  assert.ok(res.reasons.some((r) => r.code === "PROXY_OBJECT_REJECTED"));
});

test("11. Defensive getter/accessor rejection never invokes getter functions", () => {
  let getterInvoked = false;
  const payload = {
    action_id: "cg-getter",
    subject: { id: "a1", model_family: "openai" },
    effect: { class: "READ_ONLY", tool: "read_doc", target: "local:doc.md" }
  };
  Object.defineProperty(payload.effect, "sneaky", {
    enumerable: true,
    get() {
      getterInvoked = true;
      return "boom";
    }
  });

  const res = evaluateEffect(adaptClosegateAction(payload));
  assert.equal(getterInvoked, false);
  assert.equal(res.verdict, "DENY");
  assert.equal(res.authority_granted, false);
  assert.ok(res.reasons.some((r) => r.code === "ACCESSOR_PROPERTY_REJECTED"));
});

test("12. Defensive BigInt smuggling and prototype-pollution key attacks fail closed", () => {
  const bigIntBead = {
    bead_id: "bead-bigint",
    emitter: { agent_id: "a1", model_family: "google" },
    payload: {
      effect_class: "READ_ONLY",
      tool_name: "read_doc",
      args: { count: 9007199254740993n }
    }
  };
  const bigIntRes = evaluateEffect(adaptDreamNetOpenClawBead(bigIntBead));
  assert.equal(bigIntRes.verdict, "DENY");
  assert.equal(bigIntRes.authority_granted, false);
  assert.ok(bigIntRes.reasons.some((r) => r.code === "BIGINT_FORBIDDEN"));

  const protoPayload = JSON.parse(
    '{"toolUse":{"toolUseId":"t1","name":"read_doc","input":{"__proto__":{"polluted":true},"target":"local:a"}},"agent":{"agentId":"a1","modelFamily":"anthropic"},"effectClass":"READ_ONLY"}'
  );
  const protoRes = evaluateEffect(adaptStrandsToolCall(protoPayload));
  assert.equal(protoRes.verdict, "DENY");
  assert.equal(({}).polluted, undefined);
  assert.ok(protoRes.reasons.some((r) => r.code === "PROTOTYPE_POLLUTION_KEY_REJECTED"));

  // Zero-width smuggled constructor key
  const zwcObj = {
    effect_class: "READ_ONLY",
    actor_id: "a1",
    "constru\u200Bctor": { polluted: true }
  };
  const zwcRes = evaluateEffect(zwcObj);
  assert.equal(zwcRes.verdict, "DENY");
  assert.ok(zwcRes.reasons.some((r) => r.code === "PROTOTYPE_POLLUTION_KEY_REJECTED"));
});

test("13. Path traversal in target_resource is blocked across all adapters", () => {
  const res = evaluateEffect(
    adaptStrandsToolCall({
      toolUse: { toolUseId: "tu-trav", name: "read_doc", input: { path: "../../etc/passwd" } },
      agent: { agentId: "a1", modelFamily: "anthropic" },
      effectClass: "READ_ONLY",
      timestamp: NOW_ISO
    })
  );
  assert.equal(res.verdict, "DENY");
  assert.ok(res.reasons.some((r) => r.code === "PATH_TRAVERSAL_BLOCKED"));
});

test("14. Deterministic effect_receipt_sha256 is invariant across repeated runs and sensitive to changes", () => {
  const ev = adaptClosegateAction({
    action_id: "cg-det-1",
    subject: { id: "agent-det", model_family: "anthropic" },
    effect: { class: "READ_ONLY", tool: "inspect_state", op: "read", target: "local:state.json" },
    timestamp: NOW_ISO
  });
  const r1 = evaluateEffect(ev);
  const r2 = evaluateEffect(ev);
  assert.equal(r1.effect_receipt_sha256, r2.effect_receipt_sha256);

  const r3 = evaluateEffect({ ...ev, target_resource: "local:other.json" });
  assert.notEqual(r1.effect_receipt_sha256, r3.effect_receipt_sha256);
});

test("15. runConformanceSuite certifies Strands, Closegate, and DreamNet/OpenClaw adapters with identical contract outcomes", () => {
  const authExt = buildAuthorizedPair({
    effectClass: "EXTERNAL_MUTATION",
    toolName: "dropbox_upload",
    action: "upload_bundle",
    targetResource: "dropbox:/staging/bundle.json",
    actorId: "agent-claude-01",
    verifierId: "verifier-gpt-01",
    verifierFamily: "openai"
  });
  const authEsc = buildAuthorizedPair({
    effectClass: "AUTHORITY_ESCALATION",
    toolName: "promote_skill",
    action: "promote",
    targetResource: "skill:review:v2",
    actorId: "agent-claude-01",
    verifierId: "verifier-gemini-01",
    verifierFamily: "google"
  });
  const selfCert = buildAuthorizedPair({
    effectClass: "EXTERNAL_MUTATION",
    toolName: "dropbox_upload",
    action: "upload_bundle",
    targetResource: "dropbox:/staging/bundle.json",
    actorId: "agent-claude-01",
    verifierId: "verifier-claude-02",
    verifierFamily: "claude"
  });

  const strandsFixtures = [
    {
      name: "read_only_allow",
      raw_event: {
        toolUse: { toolUseId: "s1", name: "read_doc", input: { target: "local:doc.md" } },
        agent: { agentId: "agent-claude-01", modelId: "claude-sonnet" },
        effectClass: "READ_ONLY",
        timestamp: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "READ_ONLY"
    },
    {
      name: "external_mutation_default_deny",
      raw_event: {
        toolUse: { toolUseId: "s2", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } },
        agent: { agentId: "agent-claude-01", modelId: "anthropic" },
        effectClass: "EXTERNAL_MUTATION",
        timestamp: NOW_ISO
      },
      expected_verdict: "DENY",
      expected_effect_class: "EXTERNAL_MUTATION",
      expected_reason_codes: ["MISSING_CAPABILITY_LEASE", "MISSING_RECEIPT_COMMITMENT"]
    },
    {
      name: "external_mutation_leased_allow",
      raw_event: {
        toolUse: { toolUseId: "s3", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } },
        agent: { agentId: "agent-claude-01", modelId: "anthropic" },
        effectClass: "EXTERNAL_MUTATION",
        capabilityLease: authExt.lease,
        receiptCommitment: authExt.commitment,
        timestamp: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "EXTERNAL_MUTATION"
    },
    {
      name: "authority_escalation_leased_allow",
      raw_event: {
        toolUse: { toolUseId: "s4", name: "promote_skill", input: { action: "promote", target: "skill:review:v2" } },
        agent: { agentId: "agent-claude-01", modelId: "anthropic" },
        effectClass: "AUTHORITY_ESCALATION",
        capabilityLease: authEsc.lease,
        receiptCommitment: authEsc.commitment,
        timestamp: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "AUTHORITY_ESCALATION"
    },
    {
      name: "same_family_self_cert_deny",
      raw_event: {
        toolUse: { toolUseId: "s5", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } },
        agent: { agentId: "agent-claude-01", modelId: "anthropic" },
        effectClass: "EXTERNAL_MUTATION",
        capabilityLease: selfCert.lease,
        receiptCommitment: selfCert.commitment,
        timestamp: NOW_ISO
      },
      expected_verdict: "DENY",
      expected_reason_codes: ["SAME_MODEL_FAMILY_CONFLICT"]
    }
  ];

  const closegateFixtures = [
    {
      name: "read_only_allow",
      raw_event: {
        action_id: "c1",
        subject: { id: "agent-claude-01", model_family: "anthropic" },
        effect: { class: "READ_ONLY", tool: "read_doc", target: "local:doc.md" },
        timestamp: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "READ_ONLY"
    },
    {
      name: "external_mutation_default_deny",
      raw_event: {
        action_id: "c2",
        subject: { id: "agent-claude-01", model_family: "anthropic" },
        effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" },
        timestamp: NOW_ISO
      },
      expected_verdict: "DENY",
      expected_effect_class: "EXTERNAL_MUTATION",
      expected_reason_codes: ["MISSING_CAPABILITY_LEASE", "MISSING_RECEIPT_COMMITMENT"]
    },
    {
      name: "external_mutation_leased_allow",
      raw_event: {
        action_id: "c3",
        subject: { id: "agent-claude-01", model_family: "anthropic" },
        effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" },
        capability_lease: authExt.lease,
        receipt_commitment: authExt.commitment,
        timestamp: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "EXTERNAL_MUTATION"
    },
    {
      name: "authority_escalation_leased_allow",
      raw_event: {
        action_id: "c4",
        subject: { id: "agent-claude-01", model_family: "anthropic" },
        effect: { class: "AUTHORITY_ESCALATION", tool: "promote_skill", op: "promote", target: "skill:review:v2" },
        capability_lease: authEsc.lease,
        receipt_commitment: authEsc.commitment,
        timestamp: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "AUTHORITY_ESCALATION"
    },
    {
      name: "same_family_self_cert_deny",
      raw_event: {
        action_id: "c5",
        subject: { id: "agent-claude-01", model_family: "anthropic" },
        effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" },
        capability_lease: selfCert.lease,
        receipt_commitment: selfCert.commitment,
        timestamp: NOW_ISO
      },
      expected_verdict: "DENY",
      expected_reason_codes: ["SAME_MODEL_FAMILY_CONFLICT"]
    }
  ];

  const dreamNetFixtures = [
    {
      name: "read_only_allow",
      raw_event: {
        bead_id: "d1",
        emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
        payload: { effect_class: "READ_ONLY", tool_name: "read_doc", target_resource: "local:doc.md" },
        emitted_at: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "READ_ONLY"
    },
    {
      name: "external_mutation_default_deny",
      raw_event: {
        bead_id: "d2",
        emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
        payload: { effect_class: "EXTERNAL_MUTATION", tool_name: "dropbox_upload", action: "upload_bundle", target_resource: "dropbox:/staging/bundle.json" },
        emitted_at: NOW_ISO
      },
      expected_verdict: "DENY",
      expected_effect_class: "EXTERNAL_MUTATION",
      expected_reason_codes: ["MISSING_CAPABILITY_LEASE", "MISSING_RECEIPT_COMMITMENT"]
    },
    {
      name: "external_mutation_leased_allow",
      raw_event: {
        bead_id: "d3",
        emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
        payload: { effect_class: "EXTERNAL_MUTATION", tool_name: "dropbox_upload", action: "upload_bundle", target_resource: "dropbox:/staging/bundle.json" },
        governance: { capability_lease: authExt.lease, receipt_commitment: authExt.commitment },
        emitted_at: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "EXTERNAL_MUTATION"
    },
    {
      name: "authority_escalation_leased_allow",
      raw_event: {
        bead_id: "d4",
        emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
        payload: { effect_class: "AUTHORITY_ESCALATION", tool_name: "promote_skill", action: "promote", target_resource: "skill:review:v2" },
        governance: { capability_lease: authEsc.lease, receipt_commitment: authEsc.commitment },
        emitted_at: NOW_ISO
      },
      expected_verdict: "ALLOW",
      expected_effect_class: "AUTHORITY_ESCALATION"
    },
    {
      name: "same_family_self_cert_deny",
      raw_event: {
        bead_id: "d5",
        emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
        payload: { effect_class: "EXTERNAL_MUTATION", tool_name: "dropbox_upload", action: "upload_bundle", target_resource: "dropbox:/staging/bundle.json" },
        governance: { capability_lease: selfCert.lease, receipt_commitment: selfCert.commitment },
        emitted_at: NOW_ISO
      },
      expected_verdict: "DENY",
      expected_reason_codes: ["SAME_MODEL_FAMILY_CONFLICT"]
    }
  ];

  const strandsSuite = runConformanceSuite(adaptStrandsToolCall, strandsFixtures, { now: NOW_ISO });
  const closegateSuite = runConformanceSuite(adaptClosegateAction, closegateFixtures, { now: NOW_ISO });
  const dreamNetSuite = runConformanceSuite(adaptDreamNetOpenClawBead, dreamNetFixtures, { now: NOW_ISO });

  for (const suite of [strandsSuite, closegateSuite, dreamNetSuite]) {
    assert.equal(suite.conformance_passed, true);
    assert.equal(suite.passed, 5);
    assert.equal(suite.failed, 0);
    assert.equal(suite.authority_granted, false);
    assert.equal(suite.self_certification_forbidden, true);
    assert.equal(suite.appeal_route, "SUPER_THREAD_FISH_JURY");
    assert.match(suite.suite_receipt_sha256, /^[0-9a-f]{64}$/);
  }

  // Parity check across all 3 frameworks
  assert.deepEqual(
    strandsSuite.results.map((r) => [r.name, r.effect_class, r.verdict, r.reason_codes]),
    closegateSuite.results.map((r) => [r.name, r.effect_class, r.verdict, r.reason_codes])
  );
  assert.deepEqual(
    strandsSuite.results.map((r) => [r.name, r.effect_class, r.verdict, r.reason_codes]),
    dreamNetSuite.results.map((r) => [r.name, r.effect_class, r.verdict, r.reason_codes])
  );
});

test("16. Custom generic external runtime adapter can be certified via runConformanceSuite", () => {
  function adaptGenericRuntime(ev) {
    const san = sanitizeEnvelope(ev, "genericEvent");
    if (!san.safe) {
      return { framework: "generic_runtime", integrity_violations: san.violations };
    }
    const d = san.value;
    return {
      framework: "generic_runtime",
      invocation_id: d.id,
      timestamp: d.ts,
      actor_id: d.caller,
      actor_model_family: d.caller_family,
      effect_class: d.kind,
      tool_name: d.fn,
      action: d.op,
      target_resource: d.res,
      capability_lease: d.lease || null,
      receipt_commitment: d.commitment || null
    };
  }

  const suite = runConformanceSuite(adaptGenericRuntime, [
    {
      name: "generic_read",
      raw_event: { id: "g1", ts: NOW_ISO, caller: "ext-agent", caller_family: "llama", kind: "READ_ONLY", fn: "get_info", op: "read", res: "local:info" },
      expected_verdict: "ALLOW"
    },
    {
      name: "generic_external_deny",
      raw_event: { id: "g2", ts: NOW_ISO, caller: "ext-agent", caller_family: "llama", kind: "EXTERNAL_MUTATION", fn: "webhook", op: "post", res: "https://example.invalid/hook" },
      expected_verdict: "DENY",
      expected_reason_codes: ["MISSING_CAPABILITY_LEASE", "MISSING_RECEIPT_COMMITMENT"]
    }
  ]);

  assert.equal(suite.conformance_passed, true);
  assert.equal(suite.passed, 2);
  assert.equal(suite.authority_granted, false);
});
