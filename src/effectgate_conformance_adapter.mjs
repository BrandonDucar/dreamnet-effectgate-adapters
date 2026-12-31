#!/usr/bin/env node
/**
 * EffectGate Conformance Adapters v1.0 (Cycle 40 — Run 14 Synthesis)
 * Canonical EffectGateContract enforced across Strands, Closegate,
 * DreamNet/OpenClaw, and generic external agent runtimes.
 * Zero external npm dependencies (Node.js built-ins only).
 * Entity: Brandon Ducar (Sole Proprietor)
 */

import crypto from "node:crypto";
import { types as utilTypes } from "node:util";

export const MODULE_VERSION = "1.0.0";
export const CONTRACT_SCHEMA_VERSION = "dreamnet.effectgate-conformance-receipt.v1";
export const SUITE_SCHEMA_VERSION = "dreamnet.effectgate-conformance-suite.v1";
export const AUTHORITY_GRANTED = false;
export const SELF_CERTIFICATION_FORBIDDEN = true;
export const APPEAL_ROUTE = "SUPER_THREAD_FISH_JURY";
export const ENTITY = "Brandon Ducar (Sole Proprietor)";

export const EFFECT_CLASSES = Object.freeze([
  "READ_ONLY",
  "LOCAL_STAGE",
  "EXTERNAL_MUTATION",
  "AUTHORITY_ESCALATION"
]);

export const DEFAULT_DENY_EFFECT_CLASSES = Object.freeze([
  "EXTERNAL_MUTATION",
  "AUTHORITY_ESCALATION"
]);

const EFFECT_CLASS_SET = new Set(EFFECT_CLASSES);
const DEFAULT_DENY_SET = new Set(DEFAULT_DENY_EFFECT_CLASSES);
const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const ZWC_MARK_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\p{Cf}|\p{M}/gu;
const ISO_STRICT_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

const CONFUSABLE_PAIRS =
  "\u0410A\u0430a\u0412B\u0432b\u0421C\u0441c\u0500D\u0501d\u0415E\u0435e\u0401E\u0451e\u0404E\u0454e" +
  "\u041dH\u043dh\u0406I\u0456i\u0407I\u0457i\u0408J\u0458j\u041aK\u043ak\u041cM\u043cm\u041eO\u043eo" +
  "\u0420P\u0440p\u0405S\u0455s\u0422T\u0442t\u0423Y\u0443y\u0425X\u0445x" +
  "\u0391A\u03b1a\u0392B\u03b2b\u0395E\u03b5e\u0396Z\u0397H\u0399I\u03b9i\u039aK\u03bak" +
  "\u039cM\u039dN\u039fO\u03bfo\u03a1P\u03c1p\u03a3S\u03a4T\u03c4t\u03a5Y\u03c5u\u03a7X\u03c7x" +
  "\u0131i\u0261g\u2010-\u2011-\u2012-\u2013-\u2014-\u2015-\u2212-\u2044/\u2215/\u2024.\u3002.";
const CONFUSABLE_MAP = Object.fromEntries(
  Array.from({ length: CONFUSABLE_PAIRS.length / 2 }, (_, i) => [CONFUSABLE_PAIRS[2 * i], CONFUSABLE_PAIRS[2 * i + 1]])
);
const CONFUSABLE_RE = /[\u0131\u0261\u0391-\u03c7\u0401-\u0501\u2010-\u2015\u2024\u2044\u2212\u2215\u3002]/g;

const MODEL_FAMILY_RULES = [
  ["openai", "openai"], ["gpt", "openai"], ["chatgpt", "openai"], ["o1", "openai"], ["o3", "openai"], ["o4", "openai"],
  ["anthropic", "anthropic"], ["claude", "anthropic"],
  ["google", "google"], ["gemini", "google"], ["deepmind", "google"], ["googledeepmind", "google"],
  ["meta", "meta"], ["llama", "meta"], ["xai", "xai"], ["grok", "xai"],
  ["mistral", "mistral"], ["mixtral", "mistral"], ["deepseek", "deepseek"],
  ["qwen", "qwen"], ["alibaba", "qwen"], ["cohere", "cohere"], ["command", "cohere"]
];
const MODEL_FAMILY_ALIASES = new Map(MODEL_FAMILY_RULES);

const EFFECT_CLASS_ALIASES = new Map([
  ["READ_ONLY", "READ_ONLY"], ["READ", "READ_ONLY"], ["INSPECT", "READ_ONLY"], ["QUERY", "READ_ONLY"],
  ["LOCAL_STAGE", "LOCAL_STAGE"], ["LOCAL_WRITE", "LOCAL_STAGE"], ["STAGE", "LOCAL_STAGE"], ["SANDBOX_WRITE", "LOCAL_STAGE"],
  ["EXTERNAL_MUTATION", "EXTERNAL_MUTATION"], ["EXTERNAL_WRITE", "EXTERNAL_MUTATION"], ["EXTERNAL", "EXTERNAL_MUTATION"],
  ["MUTATION", "EXTERNAL_MUTATION"], ["SIDE_EFFECT", "EXTERNAL_MUTATION"],
  ["AUTHORITY_ESCALATION", "AUTHORITY_ESCALATION"], ["ESCALATION", "AUTHORITY_ESCALATION"],
  ["PRIVILEGE_ESCALATION", "AUTHORITY_ESCALATION"], ["AUTHORITY", "AUTHORITY_ESCALATION"]
]);

const HIGH_RISK_EXTERNAL_RE = /(?:^|[\s_.-])(dropbox_upload|drive_upload|publish|deploy|webhook|http_post|send_email|stripe_charge|delete_remote|push_remote|external_api)(?:$|[\s_.-])/i;
const HIGH_RISK_AUTHORITY_RE = /(?:^|[\s_.-])(grant_authority|promote_skill|sudo|elevate|mint_lease|override_policy|bypass_gate|set_admin)(?:$|[\s_.-])/i;

export class EffectGateError extends Error {
  constructor(code, message, details = {}) {
    super(`${code}: ${message}`);
    this.name = "EffectGateError";
    this.code = code;
    this.details = details;
  }
}

export function foldText(input) {
  if (typeof input !== "string") return "";
  return input.replace(ZWC_MARK_RE, "").normalize("NFKC").replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] || ch);
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "bigint") throw new EffectGateError("BIGINT_FORBIDDEN", "BigInt values forbidden");
    if (typeof value === "number" && !Number.isFinite(value)) throw new EffectGateError("NON_FINITE_NUMBER", "Non-finite number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",") + "]";
  const keys = Object.getOwnPropertyNames(value).filter((k) => !FORBIDDEN_PROTO_KEYS.has(k) && value[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export const sha256Hex = (input) => crypto.createHash("sha256").update(input).digest("hex");

const addReason = (list, gate, code, message, path = undefined) =>
  list.push(path === undefined ? { gate, code, severity: "BLOCK", message } : { gate, code, severity: "BLOCK", path, message });

/**
 * Sanitizes untrusted framework envelopes and policy objects without triggering
 * Proxy traps or getter accessors; rejects BigInt, Symbols, and proto keys.
 */
export function sanitizeEnvelope(raw, rootLabel = "envelope") {
  const violations = [];
  const seen = new WeakSet();
  const add = (code, locPath, msg) => addReason(violations, "INPUT_INTEGRITY", code, msg, locPath);

  function cloneSafe(node, locPath) {
    if (node === null || node === undefined) return node;
    const t = typeof node;
    if (t === "bigint") { add("BIGINT_FORBIDDEN", locPath, "BigInt forbidden"); return null; }
    if (t === "number") { if (!Number.isFinite(node)) { add("NON_FINITE_NUMBER", locPath, "Non-finite number"); return null; } return node; }
    if (t === "string" || t === "boolean") return node;
    if (t === "symbol" || t === "function") {
      add(t === "symbol" ? "SYMBOL_VALUE_REJECTED" : "FUNCTION_VALUE_REJECTED", locPath, `${t} forbidden`);
      return null;
    }
    if (utilTypes.isProxy(node)) { add("PROXY_OBJECT_REJECTED", locPath, "Proxy forbidden"); return null; }
    if (seen.has(node)) { add("CIRCULAR_OBJECT_REJECTED", locPath, "Circular ref forbidden"); return null; }
    seen.add(node);

    if (Array.isArray(node)) {
      return node.map((_, i) => {
        const d = Object.getOwnPropertyDescriptor(node, String(i));
        if (d && (typeof d.get === "function" || typeof d.set === "function" || !("value" in d))) {
          add("ACCESSOR_PROPERTY_REJECTED", `${locPath}[${i}]`, "Accessor element forbidden");
          return null;
        }
        return cloneSafe(d ? d.value : undefined, `${locPath}[${i}]`);
      });
    }

    const proto = Object.getPrototypeOf(node);
    if (proto !== Object.prototype && proto !== null) {
      add("NON_PLAIN_OBJECT_REJECTED", locPath, "Only plain objects allowed");
      return null;
    }
    if (Object.getOwnPropertySymbols(node).length > 0) add("SYMBOL_KEY_REJECTED", locPath, "Symbol keys forbidden");
    if (proto === Object.prototype) {
      const td = Object.getOwnPropertyDescriptor(proto, "toJSON");
      if (td && (td.get || td.set || typeof td.value === "function")) {
        add("PROTOTYPE_POLLUTION_DETECTED", `${locPath}.__proto__.toJSON`, "Object.prototype.toJSON tampering");
      }
    }

    const clean = {};
    for (const key of Object.getOwnPropertyNames(node)) {
      if (FORBIDDEN_PROTO_KEYS.has(key) || FORBIDDEN_PROTO_KEYS.has(foldText(key))) {
        add("PROTOTYPE_POLLUTION_KEY_REJECTED", `${locPath}.${key}`, `Forbidden key '${key}'`);
        continue;
      }
      const d = Object.getOwnPropertyDescriptor(node, key);
      if (!d || typeof d.get === "function" || typeof d.set === "function" || !("value" in d)) {
        add("ACCESSOR_PROPERTY_REJECTED", `${locPath}.${key}`, `Accessor '${key}' rejected`);
        continue;
      }
      Object.defineProperty(clean, key, { value: cloneSafe(d.value, `${locPath}.${key}`), enumerable: true, writable: true, configurable: true });
    }
    return clean;
  }

  if (utilTypes.isProxy(raw)) {
    add("PROXY_OBJECT_REJECTED", rootLabel, "Proxy root rejected");
    return { safe: false, value: null, violations };
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    add("INVALID_ENVELOPE_TYPE", rootLabel, `${rootLabel} must be a plain object`);
    return { safe: false, value: null, violations };
  }
  const sanitized = cloneSafe(raw, rootLabel);
  return { safe: violations.length === 0, value: sanitized, violations };
}

export function canonicalizeModelFamily(raw) {
  if (typeof raw !== "string") return null;
  const folded = foldText(raw).trim().toLowerCase();
  if (!folded) return null;
  const compact = folded.replace(/[^a-z0-9]/g, "");
  if (MODEL_FAMILY_ALIASES.has(compact)) return MODEL_FAMILY_ALIASES.get(compact);
  for (const tok of folded.split(/[^a-z0-9]+/).filter(Boolean)) {
    if (MODEL_FAMILY_ALIASES.has(tok)) return MODEL_FAMILY_ALIASES.get(tok);
    for (const [p, c] of MODEL_FAMILY_RULES) if (tok.startsWith(p)) return c;
  }
  for (const [p, c] of MODEL_FAMILY_RULES) if (compact.startsWith(p)) return c;
  return compact || null;
}

export function normalizeEffectClass(raw) {
  if (typeof raw !== "string") return null;
  return EFFECT_CLASS_ALIASES.get(foldText(raw).trim().replace(/[\s-]+/g, "_").toUpperCase()) || null;
}

export function parseStrictIsoTimestampMs(raw) {
  if (typeof raw !== "string") return null;
  const m = ISO_STRICT_RE.exec(raw.trim());
  if (!m) return null;
  const [y, mo, da, ho, mi, se] = [m[1], m[2], m[3], m[4], m[5], m[6]].map(Number);
  if (mo < 1 || mo > 12 || da < 1 || da > 31 || ho > 23 || mi > 59 || se > 59) return null;
  const u = new Date(Date.UTC(y, mo - 1, da));
  if (u.getUTCFullYear() !== y || u.getUTCMonth() + 1 !== mo || u.getUTCDate() !== da) return null;
  const ms = Date.parse(raw.trim());
  return Number.isFinite(ms) ? ms : null;
}

const normalizeId = (raw) => (typeof raw === "string" ? foldText(raw).trim().toLowerCase() : "");
const strOrNull = (v) => (typeof v === "string" && v.trim() ? v.trim() : null);
const firstStr = (...vals) => { for (const v of vals) { const s = strOrNull(v); if (s) return s; } return null; };
const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const hasPathTraversal = (raw) => typeof raw === "string" && foldText(raw).replace(/[\x00-\x1F\x7F\\]/g, "/").split("/").some((s) => s === "..");

export function computeEffectTargetDigest(envelope) {
  return sha256Hex(canonicalJson({
    effect_class: envelope.effect_class,
    tool_name: envelope.tool_name,
    action: envelope.action,
    target_resource: envelope.target_resource,
    actor_id: envelope.actor_id
  }));
}

/** Creates a deterministic independent receipt commitment for leased effects. */
export function createReceiptCommitment(rawInput) {
  const san = sanitizeEnvelope(rawInput, "commitmentInput");
  if (!san.safe) throw new EffectGateError(san.violations[0].code, san.violations[0].message);
  const inp = san.value;
  const receiptId = firstStr(inp.receipt_id), verifierId = firstStr(inp.verifier_id);
  const verifierFamily = canonicalizeModelFamily(inp.verifier_model_family);
  if (!receiptId || !verifierId || !verifierFamily) {
    throw new EffectGateError("INVALID_COMMITMENT_INPUT", "receipt_id, verifier_id, verifier_model_family required");
  }
  const body = {
    receipt_id: receiptId,
    verifier_id: verifierId,
    verifier_model_family: verifierFamily,
    verified: inp.verified === undefined ? true : Boolean(inp.verified),
    effect_class: normalizeEffectClass(inp.effect_class) || null,
    scope: inp.scope === undefined ? null : inp.scope,
    envelope_digest: firstStr(inp.envelope_digest) || null,
    issued_at: firstStr(inp.issued_at) || null
  };
  const sha = sha256Hex(canonicalJson(body));
  return { ...body, commitment_sha256: sha, receipt_sha256: sha };
}

/** Builds a scope-bound capability lease tied to an independent commitment. */
export function createCapabilityLease(rawInput) {
  const san = sanitizeEnvelope(rawInput, "leaseInput");
  if (!san.safe) throw new EffectGateError(san.violations[0].code, san.violations[0].message);
  const inp = san.value;
  const leaseId = firstStr(inp.lease_id), issuerId = firstStr(inp.issuer_id);
  const issuedAt = firstStr(inp.issued_at), expiresAt = firstStr(inp.expires_at);
  if (!leaseId || !issuerId || !issuedAt || !expiresAt) {
    throw new EffectGateError("INVALID_LEASE_INPUT", "lease_id, issuer_id, issued_at, expires_at required");
  }
  const body = {
    lease_id: leaseId,
    issuer_id: issuerId,
    allowed_effect_classes: Array.isArray(inp.allowed_effect_classes)
      ? inp.allowed_effect_classes.map(normalizeEffectClass).filter(Boolean)
      : inp.effect_class ? [normalizeEffectClass(inp.effect_class)].filter(Boolean) : [],
    scope: inp.scope === undefined ? {} : inp.scope,
    commitment_sha256: firstStr(inp.commitment_sha256) || null,
    issued_at: issuedAt,
    expires_at: expiresAt,
    single_use: Boolean(inp.single_use)
  };
  return { ...body, lease_sha256: sha256Hex(canonicalJson(body)) };
}

function buildIntegrityDenyEnvelope(framework, rawViolations) {
  return {
    framework, invocation_id: null, timestamp: null, actor_id: null, actor_model_family: null,
    verifier_id: null, verifier_model_family: null, effect_class: "AUTHORITY_ESCALATION",
    tool_name: null, action: null, target_resource: null, parameters: null,
    capability_lease: null, receipt_commitment: null, integrity_violations: rawViolations
  };
}

function buildCanonicalEnvelope(framework, f) {
  const commitment = isPlain(f.commitment) ? f.commitment : null;
  const lease = isPlain(f.lease) ? f.lease : null;
  return {
    framework,
    invocation_id: f.invocation_id || null,
    timestamp: f.timestamp || null,
    actor_id: f.actor_id || null,
    actor_model_family: f.actor_model_family || null,
    verifier_id: firstStr(f.verifier_id, commitment?.verifier_id),
    verifier_model_family: firstStr(f.verifier_model_family, commitment?.verifier_model_family),
    effect_class: normalizeEffectClass(f.raw_effect),
    declared_effect_raw: f.raw_effect || null,
    tool_name: f.tool_name || null,
    action: f.action || null,
    target_resource: f.target_resource || null,
    parameters: isPlain(f.parameters) ? f.parameters : {},
    capability_lease: lease,
    receipt_commitment: commitment,
    integrity_violations: []
  };
}

/** Adapter 1: AWS Strands / Closegate Strands Tool-Call Envelope -> EffectGateEnvelope */
export function adaptStrandsToolCall(strandsEvent) {
  const san = sanitizeEnvelope(strandsEvent, "strandsEvent");
  if (!san.safe) return buildIntegrityDenyEnvelope("strands", san.violations);
  const ev = san.value;
  const tu = isPlain(ev.toolUse) ? ev.toolUse : isPlain(ev.tool_use) ? ev.tool_use : {};
  const inp = isPlain(tu.input) ? tu.input : isPlain(ev.input) ? ev.input : isPlain(ev.toolInput) ? ev.toolInput : isPlain(ev.arguments) ? ev.arguments : {};
  const ag = isPlain(ev.agent) ? ev.agent : isPlain(ev.actor) ? ev.actor : {};
  const ver = isPlain(ev.verifier) ? ev.verifier : {};
  return buildCanonicalEnvelope("strands", {
    invocation_id: firstStr(ev.invocation_id, tu.toolUseId, ev.toolUseId, ev.tool_use_id),
    timestamp: firstStr(ev.timestamp, ev.evaluatedAt, ev.createdAt),
    actor_id: firstStr(ev.actor_id, ag.agentId, ag.agent_id, ag.id, ag.actor_id, ev.agentId),
    actor_model_family: firstStr(ev.actor_model_family, ag.model_family, ag.modelFamily, ag.modelId, ag.model_id, ag.model, ev.modelId, ev.model),
    verifier_id: firstStr(ev.verifier_id, ver.verifier_id, ver.id),
    verifier_model_family: firstStr(ev.verifier_model_family, ver.model_family, ver.modelFamily, ver.model),
    raw_effect: firstStr(ev.effect_class, ev.effectClass, tu.effectClass, tu.effect_class, ev.sideEffect, ev.side_effect, ev.accessMode, ev.access_mode),
    tool_name: firstStr(tu.name, ev.toolName, ev.tool_name, ev.name),
    action: firstStr(ev.action, inp.action, inp.operation, inp.op, tu.name, ev.toolName),
    target_resource: firstStr(ev.target_resource, ev.target, inp.target_resource, inp.target, inp.resource, inp.path, inp.url),
    parameters: inp,
    lease: ev.capability_lease ?? ev.capabilityLease ?? ev.lease,
    commitment: ev.receipt_commitment ?? ev.receiptCommitment ?? ev.independentReceipt ?? ev.independent_receipt
  });
}

/** Adapter 2: Closegate Effect-Gating Payload -> EffectGateEnvelope */
export function adaptClosegateAction(closegatePayload) {
  const san = sanitizeEnvelope(closegatePayload, "closegatePayload");
  if (!san.safe) return buildIntegrityDenyEnvelope("closegate", san.violations);
  const pl = san.value;
  const sub = isPlain(pl.subject) ? pl.subject : isPlain(pl.actor) ? pl.actor : {};
  const eff = isPlain(pl.effect) ? pl.effect : {};
  const ver = isPlain(pl.verifier) ? pl.verifier : {};
  return buildCanonicalEnvelope("closegate", {
    invocation_id: firstStr(pl.action_id, pl.gate_id, pl.request_id, pl.invocation_id),
    timestamp: firstStr(pl.timestamp, pl.ts, pl.evaluated_at),
    actor_id: firstStr(pl.actor_id, sub.actor_id, sub.id, sub.agent_id),
    actor_model_family: firstStr(pl.actor_model_family, sub.model_family, sub.modelFamily, sub.model, sub.provider),
    verifier_id: firstStr(pl.verifier_id, ver.verifier_id, ver.id),
    verifier_model_family: firstStr(pl.verifier_model_family, ver.model_family, ver.modelFamily, ver.model),
    raw_effect: firstStr(pl.effect_class, eff.class, eff.effect_class, eff.tier, pl.effect_tier),
    tool_name: firstStr(eff.tool, eff.tool_name, eff.capability, pl.tool_name),
    action: firstStr(eff.op, eff.operation, eff.action, pl.action, eff.tool),
    target_resource: firstStr(eff.target, eff.resource, eff.target_resource, pl.target_resource),
    parameters: isPlain(eff.params) ? eff.params : isPlain(eff.payload) ? eff.payload : {},
    lease: pl.capability_lease ?? pl.lease ?? eff.lease,
    commitment: pl.receipt_commitment ?? pl.commitment ?? pl.independent_receipt ?? eff.commitment
  });
}

/** Adapter 3: DreamNet / OpenClaw Bead-Bus Action Event -> EffectGateEnvelope */
export function adaptDreamNetOpenClawBead(beadEvent) {
  const san = sanitizeEnvelope(beadEvent, "beadEvent");
  if (!san.safe) return buildIntegrityDenyEnvelope("dreamnet_openclaw", san.violations);
  const bead = san.value;
  const emit = isPlain(bead.emitter) ? bead.emitter : isPlain(bead.sender) ? bead.sender : isPlain(bead.actor) ? bead.actor : {};
  const pay = isPlain(bead.payload) ? bead.payload : {};
  const gov = isPlain(bead.governance) ? bead.governance : isPlain(bead.authz) ? bead.authz : {};
  const ver = isPlain(gov.verifier) ? gov.verifier : isPlain(bead.verifier) ? bead.verifier : {};
  return buildCanonicalEnvelope("dreamnet_openclaw", {
    invocation_id: firstStr(bead.bead_id, bead.id, bead.trace_id, bead.invocation_id),
    timestamp: firstStr(bead.emitted_at, bead.timestamp, pay.timestamp),
    actor_id: firstStr(emit.agent_id, emit.actor_id, emit.id, bead.actor_id),
    actor_model_family: firstStr(emit.model_family, emit.modelFamily, emit.model_id, emit.engine, bead.actor_model_family),
    verifier_id: firstStr(ver.verifier_id, ver.id, gov.verifier_id),
    verifier_model_family: firstStr(ver.model_family, ver.modelFamily, ver.model, gov.verifier_model_family),
    raw_effect: firstStr(pay.effect_class, bead.effect_class, gov.effect_class, pay.side_effect),
    tool_name: firstStr(pay.tool_name, pay.tool, bead.tool_name),
    action: firstStr(pay.action, pay.operation, bead.action, pay.tool_name),
    target_resource: firstStr(pay.target_resource, pay.target, pay.resource, bead.target_resource),
    parameters: isPlain(pay.args) ? pay.args : isPlain(pay.parameters) ? pay.parameters : {},
    lease: gov.capability_lease ?? bead.capability_lease ?? gov.lease,
    commitment: gov.receipt_commitment ?? bead.receipt_commitment ?? gov.independent_receipt
  });
}

function validateScopeBinding(scope, env) {
  if (!isPlain(scope)) return { ok: false, code: "INVALID_LEASE_SCOPE", message: "lease.scope must be plain object" };
  const tools = [];
  if (strOrNull(scope.tool_name)) tools.push(scope.tool_name.trim());
  if (Array.isArray(scope.tools)) for (const t of scope.tools) if (strOrNull(t)) tools.push(t.trim());
  const targets = [];
  if (strOrNull(scope.target_resource)) targets.push(scope.target_resource.trim());
  if (strOrNull(scope.target)) targets.push(scope.target.trim());
  for (const arr of [scope.targets, scope.resources]) if (Array.isArray(arr)) for (const t of arr) if (strOrNull(t)) targets.push(t.trim());

  if (tools.length === 0 && targets.length === 0) return { ok: false, code: "UNBOUND_LEASE_SCOPE", message: "lease.scope must bind tools or targets" };
  if (strOrNull(scope.actor_id) && normalizeId(scope.actor_id) !== normalizeId(env.actor_id || "")) {
    return { ok: false, code: "LEASE_SCOPE_ACTOR_MISMATCH", message: "lease.scope.actor_id mismatch" };
  }
  if (tools.length > 0) {
    if (tools.includes("*")) return { ok: false, code: "WILDCARD_LEASE_SCOPE_FORBIDDEN", message: "Wildcard tool scope forbidden" };
    if (!strOrNull(env.tool_name) || !tools.includes(env.tool_name.trim())) {
      return { ok: false, code: "LEASE_SCOPE_TOOL_MISMATCH", message: `Tool '${env.tool_name || "none"}' outside lease scope` };
    }
  }
  if (targets.length > 0) {
    if (targets.some((t) => t === "*" || t === "/*")) return { ok: false, code: "WILDCARD_LEASE_SCOPE_FORBIDDEN", message: "Wildcard target scope forbidden" };
    const t = strOrNull(env.target_resource);
    if (!t || hasPathTraversal(t)) return { ok: false, code: "LEASE_SCOPE_TARGET_INVALID", message: "Invalid target_resource" };
    const ok = targets.some((p) => (env.effect_class !== "AUTHORITY_ESCALATION" && p.endsWith("/*") ? t.startsWith(p.slice(0, -1)) : t === p));
    if (!ok) return { ok: false, code: "LEASE_SCOPE_TARGET_MISMATCH", message: `Target '${t}' outside lease scope` };
  }
  return { ok: true };
}

function validateLeaseAndCommitment(env, policy, reasons) {
  const lease = env.capability_lease, commitment = env.receipt_commitment;
  const push = (code, msg) => addReason(reasons, "EFFECT_AUTHORIZATION", code, msg);
  if (!isPlain(lease)) push("MISSING_CAPABILITY_LEASE", `${env.effect_class} denied without capability_lease`);
  if (!isPlain(commitment)) push("MISSING_RECEIPT_COMMITMENT", `${env.effect_class} denied without receipt_commitment`);
  if (!isPlain(lease) || !isPlain(commitment)) return;

  if (!strOrNull(lease.lease_id)) push("INVALID_LEASE_ID", "lease_id required");
  if (!strOrNull(lease.issuer_id)) push("MISSING_LEASE_ISSUER", "issuer_id required");
  else if (normalizeId(lease.issuer_id) === normalizeId(env.actor_id || "")) push("SELF_ISSUED_LEASE_FORBIDDEN", "Actor cannot self-issue lease");

  const classes = Array.isArray(lease.allowed_effect_classes)
    ? lease.allowed_effect_classes.map(normalizeEffectClass).filter(Boolean)
    : lease.effect_class ? [normalizeEffectClass(lease.effect_class)].filter(Boolean) : [];
  if (!classes.includes(env.effect_class)) push("LEASE_EFFECT_CLASS_MISMATCH", `Lease excludes '${env.effect_class}'`);

  const issuedMs = parseStrictIsoTimestampMs(lease.issued_at), expiresMs = parseStrictIsoTimestampMs(lease.expires_at);
  if (issuedMs === null) push("INVALID_LEASE_ISSUED_AT", "Invalid lease.issued_at");
  if (expiresMs === null) push("INVALID_LEASE_EXPIRES_AT", "Invalid lease.expires_at");
  const nowStr = firstStr(policy.now, env.timestamp), nowMs = nowStr ? parseStrictIsoTimestampMs(nowStr) : Date.now();
  if (nowStr && nowMs === null) push("INVALID_EVALUATION_TIMESTAMP", "Invalid evaluation timestamp");
  else if (issuedMs !== null && expiresMs !== null) {
    if (expiresMs <= issuedMs) push("INVALID_LEASE_WINDOW", "expires_at must exceed issued_at");
    else if (nowMs < issuedMs) push("CAPABILITY_LEASE_NOT_YET_VALID", "Lease not yet active");
    else if (nowMs >= expiresMs) push("CAPABILITY_LEASE_EXPIRED", "Lease expired");
  }

  if (typeof lease.uses_remaining === "number" && lease.uses_remaining <= 0) push("CAPABILITY_LEASE_EXHAUSTED", "Lease exhausted");
  if (strOrNull(lease.lease_sha256)) {
    const { lease_sha256: declared, uses_remaining: _u, ...rest } = lease;
    if (String(declared).toLowerCase() !== sha256Hex(canonicalJson(rest))) push("TAMPERED_LEASE_SHA256", "lease_sha256 mismatch");
  }
  const sc = validateScopeBinding(lease.scope, env);
  if (!sc.ok) push(sc.code, sc.message);

  const commitHex = strOrNull(commitment.commitment_sha256);
  if (!commitHex || !SHA256_HEX_RE.test(commitHex)) push("INVALID_RECEIPT_COMMITMENT_SHA256", "commitment_sha256 must be 64-char hex");
  if (!strOrNull(commitment.receipt_id)) push("MISSING_COMMITMENT_RECEIPT_ID", "receipt_id required");
  if (commitment.verified !== true) push("UNVERIFIED_RECEIPT_COMMITMENT", "commitment.verified must be true");
  if (strOrNull(commitment.effect_class) && normalizeEffectClass(commitment.effect_class) !== env.effect_class) {
    push("COMMITMENT_EFFECT_CLASS_MISMATCH", "commitment.effect_class mismatch");
  }
  if (strOrNull(commitment.envelope_digest) && commitment.envelope_digest.toLowerCase() !== computeEffectTargetDigest(env)) {
    push("COMMITMENT_ENVELOPE_DIGEST_MISMATCH", "commitment.envelope_digest mismatch");
  }
  if (strOrNull(lease.commitment_sha256) && commitHex && lease.commitment_sha256.toLowerCase() !== commitHex.toLowerCase()) {
    push("LEASE_COMMITMENT_MISMATCH", "lease.commitment_sha256 mismatch");
  }
  if (strOrNull(policy.expected_commitment_sha256) && commitHex && policy.expected_commitment_sha256.toLowerCase() !== commitHex.toLowerCase()) {
    push("POLICY_COMMITMENT_MISMATCH", "policy.expected_commitment_sha256 mismatch");
  }
  if (strOrNull(commitment.receipt_sha256)) {
    const { commitment_sha256: _c, receipt_sha256: declaredRec, ...body } = commitment;
    const recomputed = sha256Hex(canonicalJson(body));
    if (declaredRec.toLowerCase() !== recomputed || (commitHex && commitHex.toLowerCase() !== recomputed)) {
      push("TAMPERED_RECEIPT_COMMITMENT", "receipt_commitment tamper check failed");
    }
  }
}

/** Canonical EffectGateContract evaluator. */
export function evaluateEffect(rawEnvelope, rawPolicy = {}) {
  const reasons = [];
  const envSan = sanitizeEnvelope(rawEnvelope, "envelope");
  const polSan = sanitizeEnvelope(rawPolicy, "policy");
  if (!envSan.safe) reasons.push(...envSan.violations);
  if (!polSan.safe) reasons.push(...polSan.violations);

  const env = envSan.safe ? envSan.value : buildIntegrityDenyEnvelope("unknown", envSan.violations);
  const policy = polSan.safe ? polSan.value : {};
  if (Array.isArray(env.integrity_violations) && env.integrity_violations.length > 0) reasons.push(...env.integrity_violations);

  const framework = firstStr(env.framework) || "canonical";
  const actorId = firstStr(env.actor_id);
  const actorFamily = canonicalizeModelFamily(env.actor_model_family);
  const verifierId = firstStr(env.verifier_id, env.receipt_commitment?.verifier_id);
  const verifierFamily = canonicalizeModelFamily(firstStr(env.verifier_model_family, env.receipt_commitment?.verifier_model_family));
  const effectClass = normalizeEffectClass(env.effect_class);
  const toolName = firstStr(env.tool_name);
  const action = firstStr(env.action, toolName);
  const targetResource = firstStr(env.target_resource);

  if (reasons.length === 0) {
    if (!effectClass || !EFFECT_CLASS_SET.has(effectClass)) {
      addReason(reasons, "EFFECT_CLASSIFICATION", "INVALID_OR_MISSING_EFFECT_CLASS", `effect_class must be in ${EFFECT_CLASSES.join(", ")}`);
    }
    if (!actorId) addReason(reasons, "ACTOR_IDENTITY", "MISSING_ACTOR_ID", "actor_id required");
    if (targetResource && hasPathTraversal(targetResource)) {
      addReason(reasons, "RESOURCE_BOUNDARY", "PATH_TRAVERSAL_BLOCKED", `Path traversal '..' blocked in '${targetResource}'`);
    }
    if (effectClass === "READ_ONLY" || effectClass === "LOCAL_STAGE") {
      const probe = `${toolName || ""} ${action || ""}`;
      if (HIGH_RISK_AUTHORITY_RE.test(probe)) {
        addReason(reasons, "EFFECT_CLASSIFICATION", "MISCLASSIFIED_AUTHORITY_ESCALATION", `'${probe.trim()}' cannot be '${effectClass}'`);
      } else if (effectClass === "READ_ONLY" && HIGH_RISK_EXTERNAL_RE.test(probe)) {
        addReason(reasons, "EFFECT_CLASSIFICATION", "MISCLASSIFIED_EXTERNAL_MUTATION", `'${probe.trim()}' cannot be 'READ_ONLY'`);
      }
    }
    if (DEFAULT_DENY_SET.has(effectClass) || verifierId !== null || verifierFamily !== null) {
      if (!verifierId) addReason(reasons, "ANTI_SELF_CERTIFICATION", "MISSING_VERIFIER_ID", "Independent verifier_id required");
      else if (actorId && normalizeId(actorId) === normalizeId(verifierId)) {
        addReason(reasons, "ANTI_SELF_CERTIFICATION", "SELF_CERTIFICATION_SAME_ACTOR", `actor_id '${actorId}' cannot self-certify`);
      }
      if (!actorFamily || !verifierFamily) {
        addReason(reasons, "ANTI_SELF_CERTIFICATION", "MISSING_MODEL_FAMILY", "actor_model_family and verifier_model_family required");
      } else if (actorFamily === verifierFamily) {
        addReason(reasons, "ANTI_SELF_CERTIFICATION", "SAME_MODEL_FAMILY_CONFLICT", `Model families must differ (${actorFamily})`);
      }
    }
    if (effectClass === "LOCAL_STAGE" && policy.allow_local_stage === false) {
      addReason(reasons, "POLICY_FENCE", "LOCAL_STAGE_DISABLED_BY_POLICY", "LOCAL_STAGE disabled by policy");
    }
    if (effectClass && DEFAULT_DENY_SET.has(effectClass)) {
      validateLeaseAndCommitment({ ...env, effect_class: effectClass, actor_id: actorId, tool_name: toolName, action, target_resource: targetResource }, policy, reasons);
    }
  }

  const allowed = reasons.length === 0;
  const verdict = allowed ? "ALLOW" : "DENY";
  const decision = !allowed ? "DENY" : effectClass === "READ_ONLY" ? "ALLOW_READ_ONLY" : effectClass === "LOCAL_STAGE" ? "ALLOW_LOCAL_STAGE" : "ALLOW_LEASED_EFFECT";
  const receiptBody = {
    schema_version: CONTRACT_SCHEMA_VERSION,
    module_version: MODULE_VERSION,
    framework,
    invocation_id: firstStr(env.invocation_id),
    effect_class: effectClass,
    tool_name: toolName,
    action,
    target_resource: targetResource,
    actor_id: actorId,
    actor_model_family: actorFamily,
    verifier_id: verifierId,
    verifier_model_family: verifierFamily,
    evaluated_at: firstStr(policy.now, env.timestamp) || null,
    verdict,
    allowed,
    decision,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    appeal_route: APPEAL_ROUTE,
    entity: ENTITY,
    reasons
  };
  return { ...receiptBody, effect_receipt_sha256: sha256Hex(canonicalJson(receiptBody)) };
}

/** Certifies any framework adapter function against canonical EffectGate fixtures. */
export function runConformanceSuite(adapterFn, fixtures, suitePolicy = {}) {
  if (typeof adapterFn !== "function") throw new EffectGateError("INVALID_ADAPTER", "adapterFn must be a function");
  if (!Array.isArray(fixtures) || fixtures.length === 0) throw new EffectGateError("INVALID_FIXTURES", "fixtures must be non-empty array");

  const results = fixtures.map((fx, idx) => {
    const name = firstStr(fx?.name, fx?.id) || `fixture-${idx + 1}`;
    const mergedPolicy = isPlain(fx?.policy) ? { ...suitePolicy, ...fx.policy } : suitePolicy;
    const receipt = evaluateEffect(adapterFn(fx?.raw_event), mergedPolicy);
    const mismatches = [];
    if (receipt.authority_granted !== false) mismatches.push("authority_granted must remain false");
    if (receipt.self_certification_forbidden !== true) mismatches.push("self_certification_forbidden must remain true");
    if (receipt.appeal_route !== APPEAL_ROUTE) mismatches.push(`appeal_route must be ${APPEAL_ROUTE}`);
    if (!SHA256_HEX_RE.test(receipt.effect_receipt_sha256)) mismatches.push("invalid effect_receipt_sha256");
    if (fx?.expected_verdict && receipt.verdict !== fx.expected_verdict) mismatches.push(`expected '${fx.expected_verdict}', got '${receipt.verdict}'`);
    if (fx?.expected_effect_class && receipt.effect_class !== fx.expected_effect_class) mismatches.push(`expected '${fx.expected_effect_class}', got '${receipt.effect_class}'`);
    if (Array.isArray(fx?.expected_reason_codes)) {
      const gotCodes = new Set(receipt.reasons.map((r) => r.code));
      for (const code of fx.expected_reason_codes) if (!gotCodes.has(code)) mismatches.push(`missing reason '${code}'`);
    }
    return {
      name, framework: receipt.framework, effect_class: receipt.effect_class,
      verdict: receipt.verdict, allowed: receipt.allowed, authority_granted: receipt.authority_granted,
      reason_codes: receipt.reasons.map((r) => r.code), effect_receipt_sha256: receipt.effect_receipt_sha256,
      passed: mismatches.length === 0, mismatches
    };
  });

  const passed = results.filter((r) => r.passed).length;
  const failed = results.length - passed;
  const suiteBody = {
    schema_version: SUITE_SCHEMA_VERSION,
    module_version: MODULE_VERSION,
    adapter_name: adapterFn.name || "anonymous_adapter",
    total: results.length,
    passed,
    failed,
    conformance_passed: failed === 0,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    appeal_route: APPEAL_ROUTE,
    entity: ENTITY,
    results
  };
  return { ...suiteBody, suite_receipt_sha256: sha256Hex(canonicalJson(suiteBody)) };
}
