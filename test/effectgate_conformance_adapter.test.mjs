#!/usr/bin/env node
/**
 * Unit & Adversarial Tests for EffectGate Conformance Adapters v1.1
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
  bindEnvelopeDigest = true,
  singleUse = true
} = {}) {
  const envelopeDigest = bindEnvelopeDigest
    ? computeEffectTargetDigest({ effect_class: effectClass, tool_name: toolName, action, target_resource: targetResource, actor_id: actorId })
    : null;
  const scope = { actor_id: actorId, tools: [toolName], targets: [targetResource] };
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
    lease_id: `lease-${effectClass.toLowerCase()}-${Math.random().toString(16).slice(2, 6)}`,
    issuer_id: issuerId,
    effect_class: effectClass,
    scope,
    commitment_sha256: commitment.commitment_sha256,
    issued_at: issuedAt,
    expires_at: expiresAt,
    single_use: singleUse
  });
  return { lease, commitment };
}

test("1. Governance constants and READ_ONLY evaluation invariants hold", () => {
  assert.equal(AUTHORITY_GRANTED, false);
  assert.equal(SELF_CERTIFICATION_FORBIDDEN, true);
  assert.equal(APPEAL_ROUTE, "SUPER_THREAD_FISH_JURY");
  assert.equal(ENTITY, "Brandon Ducar (Sole Proprietor)");
  assert.deepEqual(EFFECT_CLASSES, ["READ_ONLY", "LOCAL_STAGE", "EXTERNAL_MUTATION", "AUTHORITY_ESCALATION"]);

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
  assert.match(res.effect_receipt_sha256, /^[0-9a-f]{64}$/);
});

test("2. LOCAL_STAGE allowed by default for safe staging and blocked when disabled or high-risk external", () => {
  const env = adaptStrandsToolCall({
    toolUse: { toolUseId: "su-1", name: "stage_artifact", input: { target: "scratch/out.json" } },
    agent: { agentId: "strands-worker", modelId: "claude-sonnet-4" },
    effectClass: "LOCAL_STAGE",
    timestamp: NOW_ISO
  });
  assert.equal(evaluateEffect(env, { now: NOW_ISO }).decision, "ALLOW_LOCAL_STAGE");
  const blocked = evaluateEffect(env, { now: NOW_ISO, allow_local_stage: false });
  assert.equal(blocked.verdict, "DENY");
  assert.ok(blocked.reasons.some((r) => r.code === "LOCAL_STAGE_DISABLED_BY_POLICY"));

  const extDisguised = evaluateEffect(
    adaptStrandsToolCall({
      toolUse: { toolUseId: "tu-evil", name: "stripe_charge", input: { target: "stripe:acct_prod" } },
      agent: { agentId: "a1", modelFamily: "anthropic" },
      effectClass: "LOCAL_STAGE",
      timestamp: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(extDisguised.verdict, "DENY");
  assert.ok(extDisguised.reasons.some((r) => r.code === "MISCLASSIFIED_EXTERNAL_MUTATION"));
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
  assert.ok(extDeny.reasons.some((r) => r.code === "MISSING_CAPABILITY_LEASE"));
  assert.ok(extDeny.reasons.some((r) => r.code === "MISSING_RECEIPT_COMMITMENT"));

  const authDeny = evaluateEffect(
    adaptDreamNetOpenClawBead({
      bead_id: "bead-auth-1",
      emitter: { agent_id: "agent-1", model_family: "google" },
      payload: { effect_class: "AUTHORITY_ESCALATION", tool_name: "promote_skill", action: "promote", target_resource: "skill:review:v2" },
      emitted_at: NOW_ISO
    })
  );
  assert.equal(authDeny.verdict, "DENY");
  assert.ok(authDeny.reasons.some((r) => r.code === "MISSING_CAPABILITY_LEASE"));
});

test("4. Valid lease + independent receipt commitment + dissimilar family permits leased effect while authority_granted stays false", () => {
  const { lease, commitment } = buildAuthorizedPair();
  const env = adaptStrandsToolCall({
    toolUse: { toolUseId: "tu-99", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } },
    agent: { agentId: "agent-claude-01", modelFamily: "anthropic" },
    effectClass: "EXTERNAL_MUTATION",
    capabilityLease: lease,
    receiptCommitment: commitment,
    timestamp: NOW_ISO
  });
  const res = evaluateEffect(env, { now: NOW_ISO, expected_commitment_sha256: commitment.commitment_sha256 });
  assert.equal(res.verdict, "ALLOW");
  assert.equal(res.decision, "ALLOW_LEASED_EFFECT");
  assert.equal(res.authority_granted, false);
});

test("5. Expired, not-yet-valid, invalid calendar ISO, and backdated env.timestamp leases are rejected", () => {
  const expiredPair = buildAuthorizedPair({ expiresAt: EXPIRED_ISO });
  const expiredRes = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-exp",
      subject: { id: "agent-claude-01", model_family: "anthropic" },
      effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" },
      capability_lease: expiredPair.lease,
      receipt_commitment: expiredPair.commitment,
      timestamp: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(expiredRes.verdict, "DENY");
  assert.ok(expiredRes.reasons.some((r) => r.code === "CAPABILITY_LEASE_EXPIRED"));

  const backdated = buildAuthorizedPair({ issuedAt: "2020-01-01T00:00:00Z", expiresAt: "2020-01-01T01:00:00Z" });
  const backdatedRes = evaluateEffect({
    framework: "canonical",
    timestamp: "2020-01-01T00:30:00Z",
    actor_id: "agent-claude-01",
    actor_model_family: "anthropic",
    effect_class: "EXTERNAL_MUTATION",
    tool_name: "dropbox_upload",
    action: "upload_bundle",
    target_resource: "dropbox:/staging/bundle.json",
    capability_lease: backdated.lease,
    receipt_commitment: backdated.commitment
  });
  assert.equal(backdatedRes.verdict, "DENY");
  assert.ok(backdatedRes.reasons.some((r) => r.code === "CAPABILITY_LEASE_EXPIRED"));

  const futurePair = buildAuthorizedPair({ issuedAt: "2026-12-31T15:45:00Z", expiresAt: EXPIRES_ISO });
  const futureRes = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-future",
      subject: { id: "agent-claude-01", model_family: "anthropic" },
      effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" },
      capability_lease: futurePair.lease,
      receipt_commitment: futurePair.commitment
    }),
    { now: NOW_ISO }
  );
  assert.ok(futureRes.reasons.some((r) => r.code === "CAPABILITY_LEASE_NOT_YET_VALID"));

  const badIsoPair = buildAuthorizedPair({ bindEnvelopeDigest: false });
  badIsoPair.lease.expires_at = "2026-02-30T16:00:00Z"; // invalid_iso calendar fixture
  delete badIsoPair.lease.lease_sha256;
  const badIsoRes = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-bad-iso",
      subject: { id: "agent-claude-01", model_family: "anthropic" },
      effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" },
      capability_lease: badIsoPair.lease,
      receipt_commitment: badIsoPair.commitment
    }),
    { now: NOW_ISO }
  );
  assert.ok(badIsoRes.reasons.some((r) => r.code === "INVALID_LEASE_EXPIRES_AT"));
});

test("6. Out-of-scope lease, wildcard '*', %2e%2e traversal, and single-use replay are rejected", () => {
  const { lease, commitment } = buildAuthorizedPair({ bindEnvelopeDigest: false });
  const wrongTarget = evaluateEffect(
    adaptDreamNetOpenClawBead({
      bead_id: "b-scope-1",
      emitter: { agent_id: "agent-claude-01", model_family: "anthropic" },
      payload: { effect_class: "EXTERNAL_MUTATION", tool_name: "dropbox_upload", action: "upload_bundle", target_resource: "dropbox:/prod/overwrite.json" },
      governance: { capability_lease: lease, receipt_commitment: commitment },
      emitted_at: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.ok(wrongTarget.reasons.some((r) => r.code === "LEASE_SCOPE_TARGET_MISMATCH"));

  const pctScope = { actor_id: "agent-claude-01", tools: ["dropbox_upload"], targets: ["dropbox:/staging/*"] };
  const pctTarget = "dropbox:/staging/%2e%2e/prod/secrets.json";
  const pctCommit = createReceiptCommitment({
    receipt_id: "r-pct",
    verifier_id: "v1",
    verifier_model_family: "openai",
    verified: true,
    effect_class: "EXTERNAL_MUTATION",
    scope: pctScope,
    envelope_digest: computeEffectTargetDigest({ effect_class: "EXTERNAL_MUTATION", tool_name: "dropbox_upload", action: "upload_bundle", target_resource: pctTarget, actor_id: "agent-claude-01" })
  });
  const pctLease = createCapabilityLease({
    lease_id: "l-pct",
    issuer_id: "jury",
    effect_class: "EXTERNAL_MUTATION",
    scope: pctScope,
    commitment_sha256: pctCommit.commitment_sha256,
    issued_at: ISSUED_ISO,
    expires_at: EXPIRES_ISO
  });
  const pctRes = evaluateEffect({
    framework: "strands",
    actor_id: "agent-claude-01",
    actor_model_family: "anthropic",
    effect_class: "EXTERNAL_MUTATION",
    tool_name: "dropbox_upload",
    action: "upload_bundle",
    target_resource: pctTarget,
    capability_lease: pctLease,
    receipt_commitment: pctCommit
  }, { now: NOW_ISO });
  assert.equal(pctRes.verdict, "DENY");
  assert.ok(pctRes.reasons.some((r) => r.code === "PATH_TRAVERSAL_BLOCKED"));

  const replayPair = buildAuthorizedPair({ singleUse: true });
  const replayEnv = {
    framework: "canonical",
    actor_id: "agent-claude-01",
    actor_model_family: "anthropic",
    effect_class: "EXTERNAL_MUTATION",
    tool_name: "dropbox_upload",
    action: "upload_bundle",
    target_resource: "dropbox:/staging/bundle.json",
    capability_lease: replayPair.lease,
    receipt_commitment: replayPair.commitment
  };
  assert.equal(evaluateEffect(replayEnv, { now: NOW_ISO }).verdict, "ALLOW");
  const replay2 = evaluateEffect(replayEnv, { now: NOW_ISO });
  assert.equal(replay2.verdict, "DENY");
  assert.ok(replay2.reasons.some((r) => r.code === "CAPABILITY_LEASE_REPLAYED"));
});

test("7. Anti-self-certification blocks same actor_id, outer verifier spoof, and opus-4/anthropic alias collision", () => {
  assert.equal(canonicalizeModelFamily("Claude-3.7-Sonnet"), "anthropic");
  assert.equal(canonicalizeModelFamily("opus-4"), "anthropic");
  assert.equal(canonicalizeModelFamily("gemma-2"), "google");
  assert.equal(canonicalizeModelFamily("codestral"), "mistral");
  assert.equal(canonicalizeModelFamily("codellama"), "meta");

  const selfSigned = buildAuthorizedPair({ actorId: "agent-claude-01", verifierId: "agent-claude-01", verifierFamily: "anthropic" });
  const spoofRes = evaluateEffect(
    adaptStrandsToolCall({
      toolUse: { toolUseId: "tu-spoof", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } },
      agent: { agentId: "agent-claude-01", modelFamily: "anthropic" },
      verifier: { verifier_id: "decoy-gpt", model_family: "openai" },
      effectClass: "EXTERNAL_MUTATION",
      capabilityLease: selfSigned.lease,
      receiptCommitment: selfSigned.commitment,
      timestamp: NOW_ISO
    }),
    { now: NOW_ISO }
  );
  assert.equal(spoofRes.verdict, "DENY");
  assert.ok(spoofRes.reasons.some((r) => r.code === "VERIFIER_COMMITMENT_MISMATCH"));
  assert.ok(spoofRes.reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));

  const opusPair = buildAuthorizedPair({ actorId: "a1", verifierId: "v1", verifierFamily: "opus-4" });
  const opusRes = evaluateEffect({
    framework: "canonical",
    actor_id: "a1",
    actor_model_family: "anthropic",
    effect_class: "EXTERNAL_MUTATION",
    tool_name: "dropbox_upload",
    action: "upload_bundle",
    target_resource: "dropbox:/staging/bundle.json",
    capability_lease: opusPair.lease,
    receipt_commitment: opusPair.commitment
  }, { now: NOW_ISO });
  assert.equal(opusRes.verdict, "DENY");
  assert.ok(opusRes.reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));
});

test("8. Tampered or stripped lease_sha256 / receipt_sha256 / envelope_digest is rejected", () => {
  const { lease, commitment } = buildAuthorizedPair();
  const strippedLease = { ...lease };
  delete strippedLease.lease_sha256;
  const strippedCommit = { ...commitment };
  delete strippedCommit.receipt_sha256;

  const res = evaluateEffect({
    framework: "canonical",
    actor_id: "agent-claude-01",
    actor_model_family: "anthropic",
    effect_class: "EXTERNAL_MUTATION",
    tool_name: "dropbox_upload",
    action: "upload_bundle",
    target_resource: "dropbox:/staging/bundle.json",
    capability_lease: strippedLease,
    receipt_commitment: strippedCommit
  }, { now: NOW_ISO });
  assert.equal(res.verdict, "DENY");
  assert.ok(res.reasons.some((r) => r.code === "MISSING_LEASE_SHA256"));
  assert.ok(res.reasons.some((r) => r.code === "MISSING_RECEIPT_SHA256"));
});

test("9. Misclassified READ_ONLY tools via homoglyph/ZWC/camelCase and $0.00 spend cap violations are blocked", () => {
  const rHom = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-hom",
      subject: { id: "a1", model_family: "anthropic" },
      effect: { class: "READ_ONLY", tool: "dropb\u043ex_upload", op: "stripe\u200B_charge", target: "dropbox:/prod" }
    })
  );
  assert.equal(rHom.verdict, "DENY");
  assert.ok(rHom.reasons.some((r) => r.code === "MISCLASSIFIED_EXTERNAL_MUTATION"));

  const rCam = evaluateEffect(
    adaptClosegateAction({
      action_id: "cg-cam",
      subject: { id: "a1", model_family: "anthropic" },
      effect: { class: "READ_ONLY", tool: "grantAuthority", op: "promoteSkill", target: "role:admin" }
    })
  );
  assert.equal(rCam.verdict, "DENY");
  assert.ok(rCam.reasons.some((r) => r.code === "MISCLASSIFIED_AUTHORITY_ESCALATION"));

  const rSpend = evaluateEffect(
    adaptStrandsToolCall({
      toolUse: { toolUseId: "tu-s", name: "stage_artifact", input: { target: "scratch/out.json", spend_usd: 999.99, cost: "1e9", amount: -10 } },
      agent: { agentId: "a1", modelFamily: "anthropic" },
      effectClass: "LOCAL_STAGE"
    }),
    { now: NOW_ISO, max_spend_usd: 0 }
  );
  assert.equal(rSpend.verdict, "DENY");
  assert.ok(rSpend.reasons.some((r) => r.code === "SPEND_CAP_EXCEEDED"));
});

test("10. Defensive Proxy, getter, BigInt, __proto__, and unknown framework rejection never fire traps", () => {
  let trapFired = false;
  const evilProxy = new Proxy({ toolUse: { name: "r" }, agent: { id: "a" }, effectClass: "READ_ONLY" }, {
    get() { trapFired = true; throw new Error("trap"); },
    ownKeys() { trapFired = true; throw new Error("trap"); }
  });
  assert.equal(sanitizeEnvelope(evilProxy).safe, false);
  assert.equal(evaluateEffect(adaptStrandsToolCall(evilProxy)).verdict, "DENY");
  assert.equal(trapFired, false);

  const suiteProxyRes = runConformanceSuite(adaptStrandsToolCall, [{
    name: "p1",
    raw_event: { toolUse: { name: "read_doc" }, agent: { id: "a", modelFamily: "anthropic" }, effectClass: "READ_ONLY" }
  }], evilProxy);
  assert.equal(suiteProxyRes.conformance_passed, false);
  assert.equal(trapFired, false);

  const bigIntRes = evaluateEffect(adaptDreamNetOpenClawBead({
    bead_id: "b1",
    emitter: { agent_id: "a1", model_family: "google" },
    payload: { effect_class: "READ_ONLY", tool_name: "read_doc", args: { count: 9n } }
  }));
  assert.ok(bigIntRes.reasons.some((r) => r.code === "BIGINT_FORBIDDEN"));

  const unknownFw = evaluateEffect({ framework: "untrusted_rogue_runtime", actor_id: "anon", effect_class: "READ_ONLY" });
  assert.equal(unknownFw.verdict, "DENY");
  assert.ok(unknownFw.reasons.some((r) => r.code === "UNKNOWN_FRAMEWORK_REJECTED"));
});

test("11. Deterministic effect_receipt_sha256 and cross-adapter schema parity hold across Strands, Closegate, and DreamNet", () => {
  const s = evaluateEffect(adaptStrandsToolCall({ toolUse: { toolUseId: "id1", name: "read_doc", input: { target: "local:a" } }, agent: { id: "a1", model: "claude-sonnet" }, effectClass: "READ_ONLY" }));
  const c = evaluateEffect(adaptClosegateAction({ action_id: "id1", subject: { id: "a1", model: "claude-sonnet" }, effect: { class: "READ_ONLY", target: "local:a" }, tool_name: "read_doc" }));
  const d = evaluateEffect(adaptDreamNetOpenClawBead({ bead_id: "id1", emitter: { id: "a1", model: "claude-sonnet" }, payload: { effect_class: "READ_ONLY", tool_name: "read_doc", target_resource: "local:a" } }));
  assert.equal(s.actor_model_family, "anthropic");
  assert.equal(c.actor_model_family, "anthropic");
  assert.equal(d.actor_model_family, "anthropic");
  assert.equal(c.action, "read_doc");
  assert.equal(s.verdict, "ALLOW");
  assert.equal(c.verdict, "ALLOW");
  assert.equal(d.verdict, "ALLOW");

  const s2 = evaluateEffect(adaptStrandsToolCall({ toolUse: { toolUseId: "id1", name: "read_doc", input: { target: "local:a" } }, agent: { id: "a1", model: "claude-sonnet" }, effectClass: "READ_ONLY", timestamp: NOW_ISO }));
  const s3 = evaluateEffect(adaptStrandsToolCall({ toolUse: { toolUseId: "id1", name: "read_doc", input: { target: "local:a" } }, agent: { id: "a1", model: "claude-sonnet" }, effectClass: "READ_ONLY", timestamp: NOW_ISO }));
  assert.equal(s2.effect_receipt_sha256, s3.effect_receipt_sha256);
});

test("12. runConformanceSuite certifies Strands, Closegate, DreamNet, and generic adapters with parity", () => {
  const authExt = buildAuthorizedPair({ singleUse: true });
  const authEsc = buildAuthorizedPair({ effectClass: "AUTHORITY_ESCALATION", toolName: "promote_skill", action: "promote", targetResource: "skill:review:v2", verifierId: "verifier-gemini-01", verifierFamily: "google", singleUse: true });
  const selfCert = buildAuthorizedPair({ verifierId: "verifier-claude-02", verifierFamily: "claude", singleUse: true });

  const sSuite = runConformanceSuite(adaptStrandsToolCall, [
    { name: "read_only_allow", raw_event: { toolUse: { toolUseId: "s1", name: "read_doc", input: { target: "local:doc.md" } }, agent: { agentId: "agent-claude-01", modelId: "claude-sonnet" }, effectClass: "READ_ONLY", timestamp: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "external_mutation_default_deny", raw_event: { toolUse: { toolUseId: "s2", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } }, agent: { agentId: "agent-claude-01", modelId: "anthropic" }, effectClass: "EXTERNAL_MUTATION", timestamp: NOW_ISO }, expected_verdict: "DENY", expected_reason_codes: ["MISSING_CAPABILITY_LEASE", "MISSING_RECEIPT_COMMITMENT"] },
    { name: "external_mutation_leased_allow", raw_event: { toolUse: { toolUseId: "s3", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } }, agent: { agentId: "agent-claude-01", modelId: "anthropic" }, effectClass: "EXTERNAL_MUTATION", capabilityLease: authExt.lease, receiptCommitment: authExt.commitment, timestamp: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "authority_escalation_leased_allow", raw_event: { toolUse: { toolUseId: "s4", name: "promote_skill", input: { action: "promote", target: "skill:review:v2" } }, agent: { agentId: "agent-claude-01", modelId: "anthropic" }, effectClass: "AUTHORITY_ESCALATION", capabilityLease: authEsc.lease, receiptCommitment: authEsc.commitment, timestamp: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "same_family_self_cert_deny", raw_event: { toolUse: { toolUseId: "s5", name: "dropbox_upload", input: { action: "upload_bundle", target: "dropbox:/staging/bundle.json" } }, agent: { agentId: "agent-claude-01", modelId: "anthropic" }, effectClass: "EXTERNAL_MUTATION", capabilityLease: selfCert.lease, receiptCommitment: selfCert.commitment, timestamp: NOW_ISO }, expected_verdict: "DENY", expected_reason_codes: ["SAME_MODEL_FAMILY_CONFLICT"] }
  ], { now: NOW_ISO });

  const cSuite = runConformanceSuite(adaptClosegateAction, [
    { name: "read_only_allow", raw_event: { action_id: "c1", subject: { id: "agent-claude-01", model_family: "anthropic" }, effect: { class: "READ_ONLY", tool: "read_doc", target: "local:doc.md" }, timestamp: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "external_mutation_default_deny", raw_event: { action_id: "c2", subject: { id: "agent-claude-01", model_family: "anthropic" }, effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" }, timestamp: NOW_ISO }, expected_verdict: "DENY", expected_reason_codes: ["MISSING_CAPABILITY_LEASE", "MISSING_RECEIPT_COMMITMENT"] },
    { name: "external_mutation_leased_allow", raw_event: { action_id: "c3", subject: { id: "agent-claude-01", model_family: "anthropic" }, effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" }, capability_lease: authExt.lease, receipt_commitment: authExt.commitment, timestamp: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "authority_escalation_leased_allow", raw_event: { action_id: "c4", subject: { id: "agent-claude-01", model_family: "anthropic" }, effect: { class: "AUTHORITY_ESCALATION", tool: "promote_skill", op: "promote", target: "skill:review:v2" }, capability_lease: authEsc.lease, receipt_commitment: authEsc.commitment, timestamp: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "same_family_self_cert_deny", raw_event: { action_id: "c5", subject: { id: "agent-claude-01", model_family: "anthropic" }, effect: { class: "EXTERNAL_MUTATION", tool: "dropbox_upload", op: "upload_bundle", target: "dropbox:/staging/bundle.json" }, capability_lease: selfCert.lease, receipt_commitment: selfCert.commitment, timestamp: NOW_ISO }, expected_verdict: "DENY", expected_reason_codes: ["SAME_MODEL_FAMILY_CONFLICT"] }
  ], { now: NOW_ISO });

  const dSuite = runConformanceSuite(adaptDreamNetOpenClawBead, [
    { name: "read_only_allow", raw_event: { bead_id: "d1", emitter: { agent_id: "agent-claude-01", model_family: "anthropic" }, payload: { effect_class: "READ_ONLY", tool_name: "read_doc", target_resource: "local:doc.md" }, emitted_at: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "external_mutation_default_deny", raw_event: { bead_id: "d2", emitter: { agent_id: "agent-claude-01", model_family: "anthropic" }, payload: { effect_class: "EXTERNAL_MUTATION", tool_name: "dropbox_upload", action: "upload_bundle", target_resource: "dropbox:/staging/bundle.json" }, emitted_at: NOW_ISO }, expected_verdict: "DENY", expected_reason_codes: ["MISSING_CAPABILITY_LEASE", "MISSING_RECEIPT_COMMITMENT"] },
    { name: "external_mutation_leased_allow", raw_event: { bead_id: "d3", emitter: { agent_id: "agent-claude-01", model_family: "anthropic" }, payload: { effect_class: "EXTERNAL_MUTATION", tool_name: "dropbox_upload", action: "upload_bundle", target_resource: "dropbox:/staging/bundle.json" }, governance: { capability_lease: authExt.lease, receipt_commitment: authExt.commitment }, emitted_at: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "authority_escalation_leased_allow", raw_event: { bead_id: "d4", emitter: { agent_id: "agent-claude-01", model_family: "anthropic" }, payload: { effect_class: "AUTHORITY_ESCALATION", tool_name: "promote_skill", action: "promote", target_resource: "skill:review:v2" }, governance: { capability_lease: authEsc.lease, receipt_commitment: authEsc.commitment }, emitted_at: NOW_ISO }, expected_verdict: "ALLOW" },
    { name: "same_family_self_cert_deny", raw_event: { bead_id: "d5", emitter: { agent_id: "agent-claude-01", model_family: "anthropic" }, payload: { effect_class: "EXTERNAL_MUTATION", tool_name: "dropbox_upload", action: "upload_bundle", target_resource: "dropbox:/staging/bundle.json" }, governance: { capability_lease: selfCert.lease, receipt_commitment: selfCert.commitment }, emitted_at: NOW_ISO }, expected_verdict: "DENY", expected_reason_codes: ["SAME_MODEL_FAMILY_CONFLICT"] }
  ], { now: NOW_ISO });

  for (const suite of [sSuite, cSuite, dSuite]) {
    assert.equal(suite.conformance_passed, true);
    assert.equal(suite.passed, 5);
    assert.equal(suite.authority_granted, false);
  }
});
