#!/usr/bin/env node
/**
 * EffectGate Conformance Adapters v1.1 (Cycle 41 Remediation)
 * Zero external npm dependencies (Node.js built-ins only).
 * Entity: Brandon Ducar (Sole Proprietor)
 */

import crypto from "node:crypto";
import { types as utilTypes } from "node:util";

export const MODULE_VERSION = "1.1.0";
export const CONTRACT_SCHEMA_VERSION = "dreamnet.effectgate-conformance-receipt.v1";
export const SUITE_SCHEMA_VERSION = "dreamnet.effectgate-conformance-suite.v1";
export const AUTHORITY_GRANTED = false;
export const SELF_CERTIFICATION_FORBIDDEN = true;
export const APPEAL_ROUTE = "SUPER_THREAD_FISH_JURY";
export const ENTITY = "Brandon Ducar (Sole Proprietor)";

export const EFFECT_CLASSES = Object.freeze(["READ_ONLY", "LOCAL_STAGE", "EXTERNAL_MUTATION", "AUTHORITY_ESCALATION"]);
export const DEFAULT_DENY_EFFECT_CLASSES = Object.freeze(["EXTERNAL_MUTATION", "AUTHORITY_ESCALATION"]);
export const KNOWN_FRAMEWORKS = Object.freeze(["canonical", "strands", "closegate", "dreamnet_openclaw", "generic_runtime"]);

const EFF_SET = new Set(EFFECT_CLASSES);
const DENY_SET = new Set(DEFAULT_DENY_EFFECT_CLASSES);
const FW_SET = new Set(KNOWN_FRAMEWORKS);
const BAD_KEYS = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
const HEX64 = /^[0-9a-f]{64}$/i;
const ZWC_RE = /[\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF]|\p{Cf}|\p{M}/gu;
const NON_ASCII = /[^\x00-\x7F]/;
const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;
const SPEND_RE = /^(?:spend|cost|amount|budget|price|fee|charge|total)(?:_usd|_str|_cents)?$/i;
const CONSUMED = new Set();

const CP = "\u0410A\u0430a\u0412B\u0432b\u0421C\u0441c\u0500D\u0501d\u0415E\u0435e\u0401E\u0451e\u0404E\u0454e\u041dH\u043dh\u0406I\u0456i\u0407I\u0457i\u0408J\u0458j\u041aK\u043ak\u041cM\u043cm\u041eO\u043eo\u0420P\u0440p\u0405S\u0455s\u0422T\u0442t\u0423Y\u0443y\u0425X\u0445x\u0391A\u03b1a\u0392B\u03b2b\u0395E\u03b5e\u0396Z\u0397H\u0399I\u03b9i\u039aK\u03bak\u039cM\u039dN\u039fO\u03bfo\u03a1P\u03c1p\u03a3S\u03a4T\u03c4t\u03a5Y\u03c5u\u03a7X\u03c7x\u0585o\u0555O\u0561a\u0578n\u057du\u0581c\u054dU\u0131i\u0261g\u2010-\u2011-\u2012-\u2013-\u2014-\u2015-\u2212-\u2044/\u2215/\u2024.\u3002.";
const CMAP = Object.fromEntries(Array.from({ length: CP.length / 2 }, (_, i) => [CP[2 * i], CP[2 * i + 1]]));
const CRE = new RegExp("[" + Object.keys(CMAP).map((c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).join("") + "]", "g");

const FAM_RULES = [
  ["openai", "openai"], ["gpt", "openai"], ["chatgpt", "openai"], ["o1", "openai"], ["o3", "openai"], ["o4", "openai"],
  ["anthropic", "anthropic"], ["claude", "anthropic"], ["opus", "anthropic"], ["sonnet", "anthropic"], ["haiku", "anthropic"],
  ["google", "google"], ["gemini", "google"], ["deepmind", "google"], ["googledeepmind", "google"], ["gemma", "google"],
  ["meta", "meta"], ["llama", "meta"], ["codellama", "meta"], ["xai", "xai"], ["grok", "xai"],
  ["mistral", "mistral"], ["mixtral", "mistral"], ["codestral", "mistral"], ["deepseek", "deepseek"],
  ["qwen", "qwen"], ["alibaba", "qwen"], ["cohere", "cohere"], ["command", "cohere"]
];
const FAM_MAP = new Map(FAM_RULES);
const KNOWN_FAM = new Set(FAM_MAP.values());

const EFF_MAP = new Map([
  ["READ_ONLY", "READ_ONLY"], ["READ", "READ_ONLY"], ["INSPECT", "READ_ONLY"], ["QUERY", "READ_ONLY"],
  ["LOCAL_STAGE", "LOCAL_STAGE"], ["LOCAL_WRITE", "LOCAL_STAGE"], ["STAGE", "LOCAL_STAGE"], ["SANDBOX_WRITE", "LOCAL_STAGE"],
  ["EXTERNAL_MUTATION", "EXTERNAL_MUTATION"], ["EXTERNAL_WRITE", "EXTERNAL_MUTATION"], ["EXTERNAL", "EXTERNAL_MUTATION"],
  ["MUTATION", "EXTERNAL_MUTATION"], ["SIDE_EFFECT", "EXTERNAL_MUTATION"],
  ["AUTHORITY_ESCALATION", "AUTHORITY_ESCALATION"], ["ESCALATION", "AUTHORITY_ESCALATION"],
  ["PRIVILEGE_ESCALATION", "AUTHORITY_ESCALATION"], ["AUTHORITY", "AUTHORITY_ESCALATION"]
]);

const HIGH_EXT = /(?:^|[\s_.-])(dropbox_upload|drive_upload|publish|deploy|webhook|http_post|send_email|stripe_charge|delete_remote|push_remote|external_api)(?:$|[\s_.-])/i;
const HIGH_AUTH = /(?:^|[\s_.-])(grant_authority|promote_skill|sudo|elevate|mint_lease|override_policy|bypass_gate|set_admin)(?:$|[\s_.-])/i;

export class EffectGateError extends Error {
  constructor(code, message, details = {}) { super(`${code}: ${message}`); this.name = "EffectGateError"; this.code = code; this.details = details; }
}

export const foldText = (s) => typeof s === "string" ? s.replace(ZWC_RE, "").normalize("NFKC").replace(CRE, (c) => CMAP[c] || c) : "";

export function canonicalJson(v) {
  if (v === null || typeof v !== "object") {
    if (typeof v === "bigint") throw new EffectGateError("BIGINT_FORBIDDEN", "BigInt");
    if (typeof v === "number" && !Number.isFinite(v)) throw new EffectGateError("NON_FINITE_NUMBER", "Non-finite");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return "[" + v.map((x) => (x === undefined ? "null" : canonicalJson(x))).join(",") + "]";
  const ks = gopn(v).filter((k) => !BAD_KEYS.has(k) && v[k] !== undefined).sort();
  return "{" + ks.map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}

export const sha256Hex = (x) => crypto.createHash("sha256").update(x).digest("hex");
const addR = (l, gate, code, message, path) => l.push(path === undefined ? { gate, code, severity: "BLOCK", message } : { gate, code, severity: "BLOCK", path, message });

const gopd = Object.getOwnPropertyDescriptor, gopn = Object.getOwnPropertyNames;
export function sanitizeEnvelope(raw, rootLabel = "envelope") {
  const violations = [], seen = new WeakSet(), add = (c, p, m) => addR(violations, "INPUT_INTEGRITY", c, m, p);
  const badDesc = (d) => !d || typeof d.get === "function" || typeof d.set === "function" || !("value" in d);
  function clone(node, loc) {
    if (node === null || node === undefined) return node;
    const t = typeof node;
    if (t === "bigint") { add("BIGINT_FORBIDDEN", loc, "BigInt"); return null; }
    if (t === "number") { if (!Number.isFinite(node)) { add("NON_FINITE_NUMBER", loc, "Non-finite"); return null; } return node; }
    if (t === "string" || t === "boolean") return node;
    if (t === "symbol" || t === "function") { add(t === "symbol" ? "SYMBOL_VALUE_REJECTED" : "FUNCTION_VALUE_REJECTED", loc, t); return null; }
    if (utilTypes.isProxy(node)) { add("PROXY_OBJECT_REJECTED", loc, "Proxy"); return null; }
    if (seen.has(node)) { add("CIRCULAR_OBJECT_REJECTED", loc, "Circular"); return null; }
    seen.add(node);
    if (Array.isArray(node)) {
      return node.map((_, i) => {
        const d = gopd(node, String(i));
        if (d && badDesc(d)) { add("ACCESSOR_PROPERTY_REJECTED", `${loc}[${i}]`, "Accessor"); return null; }
        return clone(d ? d.value : undefined, `${loc}[${i}]`);
      });
    }
    const proto = Object.getPrototypeOf(node);
    if (proto !== Object.prototype && proto !== null) { add("NON_PLAIN_OBJECT_REJECTED", loc, "Non-plain"); return null; }
    if (Object.getOwnPropertySymbols(node).length > 0) add("SYMBOL_KEY_REJECTED", loc, "Symbol key");
    if (proto === Object.prototype) { const td = gopd(proto, "toJSON"); if (td && (td.get || td.set || typeof td.value === "function")) add("PROTOTYPE_POLLUTION_DETECTED", `${loc}.__proto__.toJSON`, "toJSON"); }
    const clean = {};
    for (const k of gopn(node)) {
      if (BAD_KEYS.has(k) || BAD_KEYS.has(foldText(k))) { add("PROTOTYPE_POLLUTION_KEY_REJECTED", `${loc}.${k}`, k); continue; }
      const d = gopd(node, k);
      if (badDesc(d)) { add("ACCESSOR_PROPERTY_REJECTED", `${loc}.${k}`, k); continue; }
      Object.defineProperty(clean, k, { value: clone(d.value, `${loc}.${k}`), enumerable: true, writable: true, configurable: true });
    }
    return clean;
  }
  if (utilTypes.isProxy(raw)) { add("PROXY_OBJECT_REJECTED", rootLabel, "Proxy root"); return { safe: false, value: null, violations }; }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) { add("INVALID_ENVELOPE_TYPE", rootLabel, "Not plain object"); return { safe: false, value: null, violations }; }
  const value = clone(raw, rootLabel);
  return { safe: violations.length === 0, value, violations };
}

export function canonicalizeModelFamily(raw) {
  if (typeof raw !== "string") return null;
  const f = foldText(raw).trim().toLowerCase();
  if (!f || NON_ASCII.test(f)) return null;
  const c = f.replace(/[^a-z0-9]/g, "");
  if (FAM_MAP.has(c)) return FAM_MAP.get(c);
  for (const tok of f.split(/[^a-z0-9]+/).filter(Boolean)) {
    if (FAM_MAP.has(tok)) return FAM_MAP.get(tok);
    for (const [p, v] of FAM_RULES) if (tok.startsWith(p)) return v;
  }
  for (const [p, v] of FAM_RULES) if (c.startsWith(p)) return v;
  return c || null;
}

function resolveFam(...vals) {
  const known = new Set(), all = [];
  for (const v of vals) {
    if (typeof v !== "string" || !v.trim()) continue;
    const f = canonicalizeModelFamily(v);
    if (!f) return null;
    all.push(f);
    if (KNOWN_FAM.has(f)) known.add(f);
  }
  return known.size > 1 ? null : [...known][0] || all[0] || null;
}

export const normalizeEffectClass = (raw) => typeof raw === "string" ? EFF_MAP.get(foldText(raw).trim().replace(/[\s-]+/g, "_").toUpperCase()) || null : null;

export function parseStrictIsoTimestampMs(raw) {
  if (typeof raw !== "string") return null;
  const m = ISO_RE.exec(raw.trim());
  if (!m) return null;
  const [y, mo, da, ho, mi, se] = [m[1], m[2], m[3], m[4], m[5], m[6]].map(Number);
  if (mo < 1 || mo > 12 || da < 1 || da > 31 || ho > 23 || mi > 59 || se > 59) return null;
  const u = new Date(Date.UTC(y, mo - 1, da));
  if (u.getUTCFullYear() !== y || u.getUTCMonth() + 1 !== mo || u.getUTCDate() !== da) return null;
  const ms = Date.parse(raw.trim());
  return Number.isFinite(ms) ? ms : null;
}

function decodePct(s) {
  let c = s;
  for (let i = 0; i < 8; i += 1) {
    const n = c.replace(/%[0-9a-f]{2}/gi, (m) => String.fromCharCode(Number.parseInt(m.slice(1), 16)));
    if (n === c) break;
    c = n;
  }
  return c;
}

const normId = (r) => (typeof r === "string" ? foldText(r).trim().toLowerCase() : "");
const str = (v) => (typeof v === "string" && v.trim() ? v.trim() : null);
const first = (...vs) => { for (const v of vs) { const s = str(v); if (s) return s; } return null; };
const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const hasTrav = (r) => typeof r === "string" && [r, foldText(r), decodePct(foldText(r)), foldText(decodePct(r))].some((v) => v.replace(/[\x00-\x1F\x7F\\]/g, "/").split("/").some((s) => s === ".."));
const normProbe = (t, a) => `${foldText(t || "")} ${foldText(a || "")}`.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();

export const computeEffectTargetDigest = (e) => sha256Hex(canonicalJson({
  effect_class: e.effect_class, tool_name: e.tool_name, action: e.action, target_resource: e.target_resource, actor_id: e.actor_id
}));

export function createReceiptCommitment(raw) {
  const san = sanitizeEnvelope(raw, "commitmentInput");
  if (!san.safe) throw new EffectGateError(san.violations[0].code, san.violations[0].message);
  const inp = san.value, rid = first(inp.receipt_id), vid = first(inp.verifier_id), vfam = canonicalizeModelFamily(inp.verifier_model_family);
  if (!rid || !vid || !vfam) throw new EffectGateError("INVALID_COMMITMENT_INPUT", "receipt_id, verifier_id, verifier_model_family required");
  const body = {
    receipt_id: rid, verifier_id: vid, verifier_model_family: vfam, verified: inp.verified === undefined ? true : Boolean(inp.verified),
    effect_class: normalizeEffectClass(inp.effect_class) || null, scope: inp.scope === undefined ? null : inp.scope,
    envelope_digest: first(inp.envelope_digest) || null, issued_at: first(inp.issued_at) || null
  };
  const sha = sha256Hex(canonicalJson(body));
  return { ...body, commitment_sha256: sha, receipt_sha256: sha };
}

export function createCapabilityLease(raw) {
  const san = sanitizeEnvelope(raw, "leaseInput");
  if (!san.safe) throw new EffectGateError(san.violations[0].code, san.violations[0].message);
  const inp = san.value, lid = first(inp.lease_id), iid = first(inp.issuer_id), iss = first(inp.issued_at), exp = first(inp.expires_at);
  if (!lid || !iid || !iss || !exp) throw new EffectGateError("INVALID_LEASE_INPUT", "lease_id, issuer_id, issued_at, expires_at required");
  const body = {
    lease_id: lid, issuer_id: iid,
    allowed_effect_classes: Array.isArray(inp.allowed_effect_classes) ? inp.allowed_effect_classes.map(normalizeEffectClass).filter(Boolean) : inp.effect_class ? [normalizeEffectClass(inp.effect_class)].filter(Boolean) : [],
    scope: inp.scope === undefined ? {} : inp.scope, commitment_sha256: first(inp.commitment_sha256) || null,
    issued_at: iss, expires_at: exp, single_use: Boolean(inp.single_use)
  };
  if (inp.uses_remaining !== undefined) {
    if (!Number.isInteger(inp.uses_remaining) || inp.uses_remaining < 0) throw new EffectGateError("INVALID_USES_REMAINING", "Invalid uses_remaining");
    body.uses_remaining = inp.uses_remaining;
  }
  return { ...body, lease_sha256: sha256Hex(canonicalJson(body)) };
}

const denyEnv = (fw, vs) => ({
  framework: fw, invocation_id: null, timestamp: null, actor_id: null, actor_model_family: null,
  verifier_id: null, verifier_model_family: null, effect_class: "AUTHORITY_ESCALATION",
  tool_name: null, action: null, target_resource: null, parameters: null,
  capability_lease: null, receipt_commitment: null, integrity_violations: vs
});

const buildEnv = (fw, f) => {
  const cm = isPlain(f.commitment) ? f.commitment : null, ls = isPlain(f.lease) ? f.lease : null;
  return {
    framework: fw, invocation_id: f.invocation_id || null, timestamp: f.timestamp || null,
    actor_id: f.actor_id || null, actor_model_family: f.actor_model_family || null,
    verifier_id: first(cm?.verifier_id, f.verifier_id), verifier_model_family: first(cm?.verifier_model_family, f.verifier_model_family),
    outer_verifier_id: f.verifier_id || null, outer_verifier_model_family: f.verifier_model_family || null,
    effect_class: normalizeEffectClass(f.raw_effect), declared_effect_raw: f.raw_effect || null,
    tool_name: f.tool_name || null, action: f.action || null, target_resource: f.target_resource || null,
    parameters: isPlain(f.parameters) ? f.parameters : {}, capability_lease: ls, receipt_commitment: cm, integrity_violations: []
  };
};

const pickAFam = (top, o) => resolveFam(top, o.model_family, o.modelFamily, o.family, o.provider, o.model_id, o.modelId, o.model, o.engine);
const pickVFam = (top, o) => resolveFam(top, o.model_family, o.modelFamily, o.provider, o.model_id, o.model);

export function adaptStrandsToolCall(raw) {
  const san = sanitizeEnvelope(raw, "strandsEvent");
  if (!san.safe) return denyEnv("strands", san.violations);
  const ev = san.value, tu = isPlain(ev.toolUse) ? ev.toolUse : isPlain(ev.tool_use) ? ev.tool_use : {};
  const inp = isPlain(tu.input) ? tu.input : isPlain(ev.input) ? ev.input : isPlain(ev.toolInput) ? ev.toolInput : isPlain(ev.arguments) ? ev.arguments : {};
  const ag = isPlain(ev.agent) ? ev.agent : isPlain(ev.actor) ? ev.actor : {}, ver = isPlain(ev.verifier) ? ev.verifier : {};
  const tool = first(tu.name, ev.toolName, ev.tool_name, ev.name);
  return buildEnv("strands", {
    invocation_id: first(ev.invocation_id, tu.toolUseId, ev.toolUseId, ev.tool_use_id),
    timestamp: first(ev.timestamp, ev.evaluatedAt, ev.createdAt),
    actor_id: first(ev.actor_id, ag.agentId, ag.agent_id, ag.id, ag.actor_id, ev.agentId),
    actor_model_family: pickAFam(ev.actor_model_family, { ...ag, model: ag.model || ev.model, modelId: ag.modelId || ev.modelId }),
    verifier_id: first(ev.verifier_id, ver.verifier_id, ver.id), verifier_model_family: pickVFam(ev.verifier_model_family, ver),
    raw_effect: first(ev.effect_class, ev.effectClass, tu.effectClass, tu.effect_class, ev.sideEffect, ev.side_effect, ev.accessMode, ev.access_mode),
    tool_name: tool, action: first(ev.action, inp.action, inp.operation, inp.op, tool),
    target_resource: first(ev.target_resource, ev.target, inp.target_resource, inp.target, inp.resource, inp.path, inp.url),
    parameters: inp, lease: ev.capability_lease ?? ev.capabilityLease ?? ev.lease,
    commitment: ev.receipt_commitment ?? ev.receiptCommitment ?? ev.independentReceipt ?? ev.independent_receipt
  });
}

export function adaptClosegateAction(raw) {
  const san = sanitizeEnvelope(raw, "closegatePayload"); if (!san.safe) return denyEnv("closegate", san.violations);
  const pl = san.value, sub = isPlain(pl.subject) ? pl.subject : isPlain(pl.actor) ? pl.actor : {};
  const eff = isPlain(pl.effect) ? pl.effect : {}, ver = isPlain(pl.verifier) ? pl.verifier : {};
  const tool = first(eff.tool, eff.tool_name, eff.capability, pl.tool_name, pl.tool);
  return buildEnv("closegate", {
    invocation_id: first(pl.action_id, pl.gate_id, pl.request_id, pl.invocation_id), timestamp: first(pl.timestamp, pl.ts, pl.evaluated_at),
    actor_id: first(pl.actor_id, sub.actor_id, sub.id, sub.agent_id), actor_model_family: pickAFam(pl.actor_model_family, sub),
    verifier_id: first(pl.verifier_id, ver.verifier_id, ver.id), verifier_model_family: pickVFam(pl.verifier_model_family, ver),
    raw_effect: first(pl.effect_class, eff.class, eff.effect_class, eff.tier, pl.effect_tier),
    tool_name: tool, action: first(eff.op, eff.operation, eff.action, pl.action, tool),
    target_resource: first(eff.target, eff.resource, eff.target_resource, pl.target_resource),
    parameters: isPlain(eff.params) ? eff.params : isPlain(eff.payload) ? eff.payload : {},
    lease: pl.capability_lease ?? pl.lease ?? eff.lease, commitment: pl.receipt_commitment ?? pl.commitment ?? pl.independent_receipt ?? eff.commitment
  });
}

export function adaptDreamNetOpenClawBead(raw) {
  const san = sanitizeEnvelope(raw, "beadEvent"); if (!san.safe) return denyEnv("dreamnet_openclaw", san.violations);
  const b = san.value, emit = isPlain(b.emitter) ? b.emitter : isPlain(b.sender) ? b.sender : isPlain(b.actor) ? b.actor : {};
  const pay = isPlain(b.payload) ? b.payload : {}, gov = isPlain(b.governance) ? b.governance : isPlain(b.authz) ? b.authz : {};
  const ver = isPlain(gov.verifier) ? gov.verifier : isPlain(b.verifier) ? b.verifier : {};
  const tool = first(pay.tool_name, pay.tool, b.tool_name, b.tool);
  return buildEnv("dreamnet_openclaw", {
    invocation_id: first(b.bead_id, b.id, b.trace_id, b.invocation_id), timestamp: first(b.emitted_at, b.timestamp, pay.timestamp),
    actor_id: first(emit.agent_id, emit.actor_id, emit.id, b.actor_id), actor_model_family: pickAFam(b.actor_model_family, emit),
    verifier_id: first(ver.verifier_id, ver.id, gov.verifier_id), verifier_model_family: pickVFam(gov.verifier_model_family, ver),
    raw_effect: first(pay.effect_class, b.effect_class, gov.effect_class, pay.side_effect),
    tool_name: tool, action: first(pay.action, pay.operation, b.action, tool),
    target_resource: first(pay.target_resource, pay.target, pay.resource, b.target_resource),
    parameters: isPlain(pay.args) ? pay.args : isPlain(pay.parameters) ? pay.parameters : {},
    lease: gov.capability_lease ?? b.capability_lease ?? gov.lease, commitment: gov.receipt_commitment ?? b.receipt_commitment ?? gov.independent_receipt
  });
}

function checkSpend(node, cap, reasons, loc = "parameters") {
  if (node === null || node === undefined) return;
  if (Array.isArray(node)) { for (let i = 0; i < node.length; i += 1) checkSpend(node[i], cap, reasons, `${loc}[${i}]`); return; }
  if (!isPlain(node)) return;
  for (const k of gopn(node)) {
    const val = node[k];
    if (SPEND_RE.test(k)) {
      let n = NaN;
      if (typeof val === "number") n = val;
      else if (typeof val === "string" && /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(val.trim())) n = Number(val.trim());
      if (!Number.isFinite(n) || n < 0) addR(reasons, "SPEND_CAP_GATE", "INVALID_SPEND_VALUE", k, `${loc}.${k}`);
      else if (n > cap) addR(reasons, "SPEND_CAP_GATE", "SPEND_CAP_EXCEEDED", `${k}=${n}`, `${loc}.${k}`);
    }
    if (typeof val === "object" && val !== null) checkSpend(val, cap, reasons, `${loc}.${k}`);
  }
}

function valScope(sc, env) {
  if (!isPlain(sc)) return { ok: false, code: "INVALID_LEASE_SCOPE", message: "Invalid scope" };
  const tools = [], targets = [];
  if (str(sc.tool_name)) tools.push(sc.tool_name.trim());
  if (Array.isArray(sc.tools)) for (const t of sc.tools) if (str(t)) tools.push(t.trim());
  if (str(sc.target_resource)) targets.push(sc.target_resource.trim());
  if (str(sc.target)) targets.push(sc.target.trim());
  for (const a of [sc.targets, sc.resources]) if (Array.isArray(a)) for (const t of a) if (str(t)) targets.push(t.trim());
  if (!tools.length && !targets.length) return { ok: false, code: "UNBOUND_LEASE_SCOPE", message: "Unbound scope" };
  if (str(sc.actor_id) && normId(sc.actor_id) !== normId(env.actor_id || "")) return { ok: false, code: "LEASE_SCOPE_ACTOR_MISMATCH", message: "Actor mismatch" };
  if (tools.length) {
    if (tools.includes("*")) return { ok: false, code: "WILDCARD_LEASE_SCOPE_FORBIDDEN", message: "Wildcard tool" };
    if (!str(env.tool_name) || !tools.includes(env.tool_name.trim())) return { ok: false, code: "LEASE_SCOPE_TOOL_MISMATCH", message: "Tool outside scope" };
  }
  if (targets.length) {
    if (targets.some((t) => t === "*" || t === "/*")) return { ok: false, code: "WILDCARD_LEASE_SCOPE_FORBIDDEN", message: "Wildcard target" };
    const t = str(env.target_resource);
    if (!t || hasTrav(t)) return { ok: false, code: "LEASE_SCOPE_TARGET_INVALID", message: "Invalid target" };
    if (!targets.some((p) => (env.effect_class !== "AUTHORITY_ESCALATION" && p.endsWith("/*") ? t.startsWith(p.slice(0, -1)) : t === p))) {
      return { ok: false, code: "LEASE_SCOPE_TARGET_MISMATCH", message: "Target outside scope" };
    }
  }
  return { ok: true };
}

function valLease(env, policy, reasons, store) {
  const ls = env.capability_lease, cm = env.receipt_commitment, push = (c, m) => addR(reasons, "EFFECT_AUTHORIZATION", c, m);
  if (!isPlain(ls)) push("MISSING_CAPABILITY_LEASE", `${env.effect_class} requires lease`);
  if (!isPlain(cm)) push("MISSING_RECEIPT_COMMITMENT", `${env.effect_class} requires commitment`);
  if (!isPlain(ls) || !isPlain(cm)) return;
  if (!str(ls.lease_id)) push("INVALID_LEASE_ID", "lease_id required");
  if (!str(ls.issuer_id)) push("MISSING_LEASE_ISSUER", "issuer_id required");
  else if (normId(ls.issuer_id) === normId(env.actor_id || "")) push("SELF_ISSUED_LEASE_FORBIDDEN", "Self-issued");
  const cls = Array.isArray(ls.allowed_effect_classes) ? ls.allowed_effect_classes.map(normalizeEffectClass).filter(Boolean) : ls.effect_class ? [normalizeEffectClass(ls.effect_class)].filter(Boolean) : [];
  if (!cls.includes(env.effect_class)) push("LEASE_EFFECT_CLASS_MISMATCH", "Class mismatch");
  const iss = parseStrictIsoTimestampMs(ls.issued_at), exp = parseStrictIsoTimestampMs(ls.expires_at);
  if (iss === null) push("INVALID_LEASE_ISSUED_AT", "Invalid issued_at");
  if (exp === null) push("INVALID_LEASE_EXPIRES_AT", "Invalid expires_at");
  const pNow = str(policy.now), nowMs = pNow ? parseStrictIsoTimestampMs(pNow) : Date.now();
  if (pNow && nowMs === null) push("INVALID_EVALUATION_TIMESTAMP", "Invalid policy.now");
  else if (iss !== null && exp !== null) {
    if (exp <= iss) push("INVALID_LEASE_WINDOW", "expires_at <= issued_at");
    else if (nowMs < iss) push("CAPABILITY_LEASE_NOT_YET_VALID", "Not yet active");
    else if (nowMs >= exp) push("CAPABILITY_LEASE_EXPIRED", "Lease expired");
  }
  if ("uses_remaining" in ls && (!Number.isInteger(ls.uses_remaining) || ls.uses_remaining <= 0)) push("CAPABILITY_LEASE_EXHAUSTED", "Exhausted");
  const lSha = str(ls.lease_sha256);
  if (!lSha || !HEX64.test(lSha)) push("MISSING_LEASE_SHA256", "lease_sha256 required");
  else { const { lease_sha256: d, ...rest } = ls; if (d.toLowerCase() !== sha256Hex(canonicalJson(rest))) push("TAMPERED_LEASE_SHA256", "lease_sha256 mismatch"); }
  const sc = valScope(ls.scope, env); if (!sc.ok) push(sc.code, sc.message);
  const cHex = str(cm.commitment_sha256);
  if (!cHex || !HEX64.test(cHex)) push("INVALID_RECEIPT_COMMITMENT_SHA256", "Invalid commitment_sha256");
  if (!str(cm.receipt_id)) push("MISSING_COMMITMENT_RECEIPT_ID", "receipt_id required");
  if (cm.verified !== true) push("UNVERIFIED_RECEIPT_COMMITMENT", "verified !== true");
  if (str(cm.effect_class) && normalizeEffectClass(cm.effect_class) !== env.effect_class) push("COMMITMENT_EFFECT_CLASS_MISMATCH", "Class mismatch");
  const dig = str(cm.envelope_digest);
  if (!dig || !HEX64.test(dig)) push("MISSING_COMMITMENT_ENVELOPE_DIGEST", "envelope_digest required");
  else if (dig.toLowerCase() !== computeEffectTargetDigest(env)) push("COMMITMENT_ENVELOPE_DIGEST_MISMATCH", "Digest mismatch");
  if (str(ls.commitment_sha256) && cHex && ls.commitment_sha256.toLowerCase() !== cHex.toLowerCase()) push("LEASE_COMMITMENT_MISMATCH", "Lease commitment mismatch");
  if (str(policy.expected_commitment_sha256) && cHex && policy.expected_commitment_sha256.toLowerCase() !== cHex.toLowerCase()) push("POLICY_COMMITMENT_MISMATCH", "Policy commitment mismatch");
  const rSha = str(cm.receipt_sha256);
  if (!rSha || !HEX64.test(rSha)) push("MISSING_RECEIPT_SHA256", "receipt_sha256 required");
  else {
    const { commitment_sha256: _c, receipt_sha256: dr, ...body } = cm; const rec = sha256Hex(canonicalJson(body));
    if (dr.toLowerCase() !== rec || (cHex && cHex.toLowerCase() !== rec)) push("TAMPERED_RECEIPT_COMMITMENT", "Commitment tampered");
  }
  if (ls.single_use === true && lSha) {
    const key = `${ls.lease_id}:${lSha.toLowerCase()}`;
    if (store.has(key)) push("CAPABILITY_LEASE_REPLAYED", "Single-use lease replayed");
    else if (reasons.length === 0) store.add(key);
  }
}

export function evaluateEffect(rawEnvelope, rawPolicy = {}, consumedStore = CONSUMED) {
  const reasons = [], envSan = sanitizeEnvelope(rawEnvelope, "envelope"), polSan = sanitizeEnvelope(rawPolicy, "policy");
  if (!envSan.safe) reasons.push(...envSan.violations); if (!polSan.safe) reasons.push(...polSan.violations);
  const env = envSan.safe ? envSan.value : denyEnv("unknown", envSan.violations), policy = polSan.safe ? polSan.value : {};
  if (Array.isArray(env.integrity_violations) && env.integrity_violations.length > 0) reasons.push(...env.integrity_violations);
  const fw = first(env.framework) || "canonical", allowedFws = Array.isArray(policy.allowed_frameworks) ? new Set(policy.allowed_frameworks) : FW_SET;
  const actorId = first(env.actor_id), actorFam = canonicalizeModelFamily(env.actor_model_family);
  const cVid = first(env.receipt_commitment?.verifier_id), cVfam = canonicalizeModelFamily(env.receipt_commitment?.verifier_model_family);
  const oVid = first(env.outer_verifier_id ?? env.verifier_id), oVfam = canonicalizeModelFamily(env.outer_verifier_model_family ?? env.verifier_model_family);
  const verifierId = cVid || oVid, verifierFam = cVfam || oVfam;
  const effClass = normalizeEffectClass(env.effect_class), tool = first(env.tool_name), action = first(env.action, tool), target = first(env.target_resource);
  if (reasons.length === 0) {
    if (!allowedFws.has(fw)) addR(reasons, "FRAMEWORK_REGISTRY", "UNKNOWN_FRAMEWORK_REJECTED", `Unknown framework '${fw}'`);
    if (!effClass || !EFF_SET.has(effClass)) addR(reasons, "EFFECT_CLASSIFICATION", "INVALID_OR_MISSING_EFFECT_CLASS", "Invalid effect_class");
    if (!actorId) addR(reasons, "ACTOR_IDENTITY", "MISSING_ACTOR_ID", "actor_id required");
    if (!actorFam) addR(reasons, "ACTOR_IDENTITY", "MISSING_ACTOR_MODEL_FAMILY", "actor_model_family required");
    if (!tool) addR(reasons, "EFFECT_CLASSIFICATION", "MISSING_TOOL_NAME", "tool_name required");
    if ((tool && NON_ASCII.test(foldText(tool))) || (action && NON_ASCII.test(foldText(action)))) addR(reasons, "EFFECT_CLASSIFICATION", "NON_ASCII_TOOL_IDENTIFIER", "Non-ASCII tool/action");
    if (target && hasTrav(target)) addR(reasons, "RESOURCE_BOUNDARY", "PATH_TRAVERSAL_BLOCKED", "Path traversal blocked");
    const rawCap = policy.max_spend_usd ?? policy.spend_cap_usd ?? 0, cap = typeof rawCap === "number" && Number.isFinite(rawCap) && rawCap >= 0 ? rawCap : -1;
    if (cap < 0) addR(reasons, "SPEND_CAP_GATE", "INVALID_SPEND_CAP", "Invalid spend cap");
    else { checkSpend(env.parameters, cap, reasons, "parameters"); checkSpend(env, cap, reasons, "envelope"); }
    if (effClass === "READ_ONLY" || effClass === "LOCAL_STAGE") {
      const probe = normProbe(tool, action);
      if (HIGH_AUTH.test(probe)) addR(reasons, "EFFECT_CLASSIFICATION", "MISCLASSIFIED_AUTHORITY_ESCALATION", `'${probe.trim()}' cannot be '${effClass}'`);
      else if (HIGH_EXT.test(probe)) addR(reasons, "EFFECT_CLASSIFICATION", "MISCLASSIFIED_EXTERNAL_MUTATION", `'${probe.trim()}' cannot be '${effClass}'`);
    }
    if (cVid && oVid && normId(cVid) !== normId(oVid)) addR(reasons, "ANTI_SELF_CERTIFICATION", "VERIFIER_COMMITMENT_MISMATCH", "Outer verifier_id mismatch");
    if (cVfam && oVfam && cVfam !== oVfam) addR(reasons, "ANTI_SELF_CERTIFICATION", "VERIFIER_FAMILY_COMMITMENT_MISMATCH", "Outer verifier family mismatch");
    if (DENY_SET.has(effClass) || verifierId !== null || verifierFam !== null) {
      if (!verifierId) addR(reasons, "ANTI_SELF_CERTIFICATION", "MISSING_VERIFIER_ID", "Independent verifier_id required");
      else if (actorId && normId(actorId) === normId(verifierId)) addR(reasons, "ANTI_SELF_CERTIFICATION", "SELF_CERTIFICATION_SAME_ACTOR", "Cannot self-certify");
      if (!actorFam || !verifierFam) addR(reasons, "ANTI_SELF_CERTIFICATION", "MISSING_MODEL_FAMILY", "Model families required");
      else if (actorFam === verifierFam) addR(reasons, "ANTI_SELF_CERTIFICATION", "SAME_MODEL_FAMILY_CONFLICT", `Same family (${actorFam})`);
    }
    if (effClass === "LOCAL_STAGE" && policy.allow_local_stage === false) addR(reasons, "POLICY_FENCE", "LOCAL_STAGE_DISABLED_BY_POLICY", "LOCAL_STAGE disabled");
    if (effClass && DENY_SET.has(effClass)) valLease({ ...env, effect_class: effClass, actor_id: actorId, tool_name: tool, action, target_resource: target }, policy, reasons, consumedStore);
  }
  const allowed = reasons.length === 0, verdict = allowed ? "ALLOW" : "DENY";
  const decision = !allowed ? "DENY" : effClass === "READ_ONLY" ? "ALLOW_READ_ONLY" : effClass === "LOCAL_STAGE" ? "ALLOW_LOCAL_STAGE" : "ALLOW_LEASED_EFFECT";
  const body = { schema_version: CONTRACT_SCHEMA_VERSION, module_version: MODULE_VERSION, framework: fw, invocation_id: first(env.invocation_id), effect_class: effClass, tool_name: tool, action, target_resource: target, actor_id: actorId, actor_model_family: actorFam, verifier_id: verifierId, verifier_model_family: verifierFam, evaluated_at: first(policy.now, env.timestamp) || null, verdict, allowed, decision, authority_granted: AUTHORITY_GRANTED, self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN, appeal_route: APPEAL_ROUTE, entity: ENTITY, reasons };
  return { ...body, effect_receipt_sha256: sha256Hex(canonicalJson(body)) };
}

export function runConformanceSuite(adapterFn, fixtures, rawSuitePolicy = {}) {
  if (typeof adapterFn !== "function") throw new EffectGateError("INVALID_ADAPTER", "adapterFn must be function");
  if (!Array.isArray(fixtures) || fixtures.length === 0) throw new EffectGateError("INVALID_FIXTURES", "fixtures must be non-empty array");
  const suiteSan = sanitizeEnvelope(rawSuitePolicy, "suitePolicy"), safePol = suiteSan.safe ? suiteSan.value : {}, consumed = new Set();
  const results = fixtures.map((fx, i) => {
    const name = first(fx?.name, fx?.id) || `fixture-${i + 1}`;
    const fxSan = fx?.policy !== undefined ? sanitizeEnvelope(fx.policy, "fixturePolicy") : { safe: true, value: {}, violations: [] };
    const polBad = !suiteSan.safe || !fxSan.safe;
    const r = polBad ? evaluateEffect(denyEnv("suite", [...suiteSan.violations, ...fxSan.violations]), {}, consumed) : evaluateEffect(adapterFn(fx?.raw_event), { ...safePol, ...fxSan.value }, consumed);
    const mismatches = [];
    if (polBad) mismatches.push("policy integrity violation");
    if (r.authority_granted !== false) mismatches.push("authority_granted must remain false");
    if (r.self_certification_forbidden !== true) mismatches.push("self_certification_forbidden must remain true");
    if (r.appeal_route !== APPEAL_ROUTE) mismatches.push(`appeal_route must be ${APPEAL_ROUTE}`);
    if (!HEX64.test(r.effect_receipt_sha256)) mismatches.push("invalid effect_receipt_sha256");
    if (fx?.expected_verdict && r.verdict !== fx.expected_verdict) mismatches.push(`expected '${fx.expected_verdict}', got '${r.verdict}'`);
    if (fx?.expected_effect_class && r.effect_class !== fx.expected_effect_class) mismatches.push(`expected '${fx.expected_effect_class}', got '${r.effect_class}'`);
    if (Array.isArray(fx?.expected_reason_codes)) { const got = new Set(r.reasons.map((x) => x.code)); for (const c of fx.expected_reason_codes) if (!got.has(c)) mismatches.push(`missing reason '${c}'`); }
    return { name, framework: r.framework, effect_class: r.effect_class, verdict: r.verdict, allowed: r.allowed, authority_granted: r.authority_granted, reason_codes: r.reasons.map((x) => x.code), effect_receipt_sha256: r.effect_receipt_sha256, passed: mismatches.length === 0, mismatches };
  });
  const passed = results.filter((r) => r.passed).length, failed = results.length - passed;
  const body = { schema_version: SUITE_SCHEMA_VERSION, module_version: MODULE_VERSION, adapter_name: adapterFn.name || "anonymous_adapter", total: results.length, passed, failed, conformance_passed: failed === 0, authority_granted: AUTHORITY_GRANTED, self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN, appeal_route: APPEAL_ROUTE, entity: ENTITY, results };
  return { ...body, suite_receipt_sha256: sha256Hex(canonicalJson(body)) };
}
