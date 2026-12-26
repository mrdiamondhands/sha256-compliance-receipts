#!/usr/bin/env node
/**
 * SHA-256 hash-chained tamper-evident receipts.
 * Node.js 18+ using node:crypto only. Zero npm dependencies. Zero network calls.
 *
 * These receipts are not a SEC Rule 17a-4 compliant recordkeeping archive.
 * A documented human-review record, not legal advice or a certification.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const SCHEMA_VERSION = "1.0";
export const GENESIS_PREV_HASH = "0".repeat(64);
export const HASH_ALGORITHM = "sha256";
export const RECORDKEEPING_NOTE =
  "SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.";
export const SCOPE = "A documented human-review record, not legal advice or a certification.";
const MAX_SAFE_INT = 9007199254740991;

const RECEIPT_FIELDS = [
  "schema_version",
  "receipt_id",
  "tenant_id",
  "sequence",
  "prev_hash",
  "recorded_at",
  "event_type",
  "payload",
  "payload_sha256",
  "hash_algorithm",
  "recordkeeping_note",
  "scope",
  "receipt_hash",
];
const CHAIN_FIELDS = ["schema_version", "tenant_id", "receipt_count", "head_hash", "receipts"];

export const VECTOR_EXPECTATIONS = {
  "valid-chain.json": true,
  "tampered-field.json": false,
  "deleted-receipt.json": false,
  "reordered.json": false,
  "wrong-tenant.json": false,
};

export class ReceiptError extends Error {}

function compareCodePoints(a, b) {
  const aa = Array.from(a);
  const bb = Array.from(b);
  const n = Math.min(aa.length, bb.length);
  for (let i = 0; i < n; i++) {
    const d = aa[i].codePointAt(0) - bb[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return aa.length - bb.length;
}

function assertJsonValue(value, path) {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new ReceiptError(path + ": non-finite numbers are not allowed");
    if (!Number.isInteger(value)) {
      throw new ReceiptError(path + ": non-integer numbers are not allowed in canonical receipt JSON");
    }
    if (Math.abs(value) > MAX_SAFE_INT) {
      throw new ReceiptError(path + ": integer is outside the safe range for cross-language hashing");
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => assertJsonValue(item, path + "[" + i + "]"));
    return;
  }
  if (typeof value === "object") {
    for (const key of Object.keys(value)) assertJsonValue(value[key], path + "." + key);
    return;
  }
  throw new ReceiptError(path + ": unsupported JSON value type");
}

export function canonicalJson(value) {
  assertJsonValue(value, "$");
  return serialize(value);
}

function serialize(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(serialize).join(",") + "]";
  const keys = Object.keys(value).sort(compareCodePoints);
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + serialize(value[k])).join(",") + "}";
}

export function sha256Hex(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function payloadDigest(payload) {
  return sha256Hex(canonicalJson(payload));
}

export function receiptDigest(receipt) {
  const body = {};
  for (const key of Object.keys(receipt)) {
    if (key !== "receipt_hash") body[key] = receipt[key];
  }
  return sha256Hex(canonicalJson(body));
}

export function deriveReceiptId(tenantId, sequence, recordedAt, payloadSha256) {
  const material = canonicalJson({
    payload_sha256: payloadSha256,
    recorded_at: recordedAt,
    sequence,
    tenant_id: tenantId,
  });
  return "rcpt_" + sha256Hex(material).slice(0, 24);
}

function utcNow() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function checkRecordedAt(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) {
    throw new ReceiptError("recorded_at must match YYYY-MM-DDTHH:MM:SSZ");
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString().replace(/\.\d{3}Z$/, "Z") !== value) {
    throw new ReceiptError("recorded_at must match YYYY-MM-DDTHH:MM:SSZ");
  }
}

function checkTenant(tenantId) {
  if (typeof tenantId !== "string" || !tenantId) throw new ReceiptError("tenant_id is required");
  if (tenantId.length > 64) throw new ReceiptError("tenant_id must be 64 characters or fewer");
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(tenantId)) {
    throw new ReceiptError("tenant_id may use letters, digits, dot, underscore, and hyphen");
  }
}

export function buildReceipt({ tenantId, sequence, prevHash, recordedAt, eventType, payload, receiptId }) {
  checkTenant(tenantId);
  checkRecordedAt(recordedAt);
  if (typeof eventType !== "string" || !eventType) throw new ReceiptError("event_type is required");
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new ReceiptError("payload must be a JSON object");
  }
  const digest = payloadDigest(payload);
  const receipt = {
    schema_version: SCHEMA_VERSION,
    receipt_id: receiptId || deriveReceiptId(tenantId, sequence, recordedAt, digest),
    tenant_id: tenantId,
    sequence,
    prev_hash: prevHash,
    recorded_at: recordedAt,
    event_type: eventType,
    payload,
    payload_sha256: digest,
    hash_algorithm: HASH_ALGORITHM,
    recordkeeping_note: RECORDKEEPING_NOTE,
    scope: SCOPE,
  };
  receipt.receipt_hash = receiptDigest(receipt);
  return receipt;
}

export function buildChain(tenantId, receipts) {
  const head = receipts.length ? receipts[receipts.length - 1].receipt_hash : GENESIS_PREV_HASH;
  return {
    schema_version: SCHEMA_VERSION,
    tenant_id: tenantId,
    receipt_count: receipts.length,
    head_hash: head,
    receipts,
  };
}

function isHex64(value) {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function verifyReceiptObject(receipt, index, expectedTenant, expectedPrev) {
  const errors = [];
  const label = "receipt " + index;
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return [label + ": not a JSON object"];
  }
  const missing = RECEIPT_FIELDS.filter((field) => !(field in receipt));
  if (missing.length) {
    errors.push(label + ": missing fields: " + missing.join(", "));
    return errors;
  }
  const extra = Object.keys(receipt).filter((field) => !RECEIPT_FIELDS.includes(field));
  if (extra.length) errors.push(label + ": unexpected fields: " + extra.sort(compareCodePoints).join(", "));
  if (receipt.schema_version !== SCHEMA_VERSION) {
    errors.push(label + ': schema_version must be "' + SCHEMA_VERSION + '"');
  }
  if (receipt.hash_algorithm !== HASH_ALGORITHM) errors.push(label + ": hash_algorithm must be sha256");
  if (receipt.recordkeeping_note !== RECORDKEEPING_NOTE) {
    errors.push(label + ": recordkeeping_note does not match the v1 note");
  }
  if (receipt.scope !== SCOPE) errors.push(label + ": scope does not match the v1 scope line");
  if (expectedTenant !== null && expectedTenant !== undefined && receipt.tenant_id !== expectedTenant) {
    errors.push(
      label +
        ": tenant_id " +
        JSON.stringify(receipt.tenant_id) +
        " does not match chain tenant " +
        JSON.stringify(expectedTenant) +
        " (cross-tenant splice)"
    );
  }
  if (receipt.sequence !== index) {
    errors.push(label + ": sequence is " + JSON.stringify(receipt.sequence) + ", expected " + index);
  }
  if (!isHex64(receipt.prev_hash)) {
    errors.push(label + ": prev_hash is not a lowercase SHA-256 hex digest");
  } else if (expectedPrev !== null && expectedPrev !== undefined && receipt.prev_hash !== expectedPrev) {
    if (index === 0) errors.push(label + ": prev_hash is not the genesis value");
    else errors.push(label + ": prev_hash does not match the previous receipt_hash (broken link)");
  }
  if (!receipt.payload || typeof receipt.payload !== "object" || Array.isArray(receipt.payload)) {
    errors.push(label + ": payload must be a JSON object");
  } else {
    try {
      const expectedPayload = payloadDigest(receipt.payload);
      if (receipt.payload_sha256 !== expectedPayload) {
        errors.push(label + ": payload_sha256 does not match the payload (edited field)");
      }
    } catch (exc) {
      errors.push(label + ": payload cannot be canonicalized: " + exc.message);
    }
  }
  let expectedHash = null;
  try {
    expectedHash = receiptDigest(receipt);
  } catch (exc) {
    errors.push(label + ": receipt cannot be canonicalized: " + exc.message);
  }
  if (!isHex64(receipt.receipt_hash)) {
    errors.push(label + ": receipt_hash is not a lowercase SHA-256 hex digest");
  } else if (expectedHash !== null && receipt.receipt_hash !== expectedHash) {
    errors.push(label + ": receipt_hash does not match the recomputed SHA-256 (edited field)");
  }
  try {
    checkRecordedAt(receipt.recorded_at);
  } catch (exc) {
    errors.push(label + ": " + exc.message);
  }
  return errors;
}

function readJsonFile(path) {
  const raw = path === "-" ? readFileSync(0, "utf8") : readFileSync(path, "utf8");
  try {
    return JSON.parse(raw);
  } catch (exc) {
    throw new ReceiptError("could not read JSON: " + exc.message);
  }
}

export function extractChain(document) {
  if (Array.isArray(document)) {
    const tenant =
      document.length && document[0] && typeof document[0] === "object" ? document[0].tenant_id : null;
    return { chain: null, receipts: document, tenant: typeof tenant === "string" ? tenant : null };
  }
  if (document && typeof document === "object" && Array.isArray(document.receipts)) {
    const tenant = document.tenant_id;
    return { chain: document, receipts: document.receipts, tenant: typeof tenant === "string" ? tenant : null };
  }
  if (document && typeof document === "object" && "receipt_hash" in document) {
    const tenant = document.tenant_id;
    return { chain: null, receipts: [document], tenant: typeof tenant === "string" ? tenant : null };
  }
  throw new ReceiptError("expected a chain object, a receipt object, or an array of receipts");
}

export function verifyDocument(document) {
  const { chain, receipts, tenant } = extractChain(document);
  const errors = [];
  const rows = [];
  if (!receipts.length) errors.push("chain contains no receipts");
  if (chain) {
    const extra = Object.keys(chain).filter((field) => !CHAIN_FIELDS.includes(field));
    if (extra.length) errors.push("chain: unexpected fields: " + extra.sort(compareCodePoints).join(", "));
    if (chain.schema_version !== SCHEMA_VERSION) {
      errors.push('chain: schema_version must be "' + SCHEMA_VERSION + '"');
    }
    if (chain.receipt_count !== receipts.length) {
      errors.push(
        "chain: receipt_count is " + JSON.stringify(chain.receipt_count) + ", expected " + receipts.length
      );
    }
    if (receipts.length) {
      const last = receipts[receipts.length - 1];
      const lastHash = last && typeof last === "object" ? last.receipt_hash : null;
      if (chain.head_hash !== lastHash) errors.push("chain: head_hash does not match the last receipt_hash");
    } else if (chain.head_hash !== GENESIS_PREV_HASH) {
      errors.push("chain: empty chain head_hash must be the genesis value");
    }
  }

  let expectedPrev = GENESIS_PREV_HASH;
  for (let index = 0; index < receipts.length; index++) {
    const receipt = receipts[index];
    const receiptErrors = verifyReceiptObject(receipt, index, tenant, expectedPrev);
    errors.push(...receiptErrors);
    const stored = receipt && typeof receipt === "object" ? receipt.receipt_hash : null;
    let recomputed = null;
    if (receipt && typeof receipt === "object" && !Array.isArray(receipt)) {
      try {
        recomputed = receiptDigest(receipt);
      } catch {
        recomputed = null;
      }
    }
    rows.push({
      index,
      sequence: receipt && typeof receipt === "object" ? receipt.sequence : null,
      tenant_id: receipt && typeof receipt === "object" ? receipt.tenant_id : null,
      receipt_id: receipt && typeof receipt === "object" ? receipt.receipt_id : null,
      stored_hash: stored,
      recomputed_hash: recomputed,
      ok: receiptErrors.length === 0,
    });
    expectedPrev = typeof stored === "string" ? stored : "";
  }

  if (!chain && receipts.length === 1 && receipts[0] && typeof receipts[0] === "object") {
    if (receipts[0].sequence !== 0 && receipts[0].sequence != null && errors.length === 0) {
      errors.push(
        "receipt 0: this receipt is not first in its chain, so its prev_hash link needs the full chain"
      );
    }
  }

  const ok = errors.length === 0;
  let head = null;
  if (receipts.length && receipts[receipts.length - 1] && typeof receipts[receipts.length - 1] === "object") {
    head = receipts[receipts.length - 1].receipt_hash;
  }
  return {
    ok,
    result: ok ? "PASS" : "FAIL",
    receipt_count: receipts.length,
    tenant_id: tenant,
    head_hash: head,
    errors,
    rows,
    recordkeeping_note: RECORDKEEPING_NOTE,
    scope: SCOPE,
  };
}

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) out[key] = true;
      else {
        out[key] = next;
        i++;
      }
    } else out._.push(token);
  }
  return out;
}

function readPayload(args) {
  if (args.payload && args["payload-file"]) {
    throw new ReceiptError("use either --payload or --payload-file, not both");
  }
  let raw;
  if (args["payload-file"]) {
    raw = args["payload-file"] === "-" ? readFileSync(0, "utf8") : readFileSync(args["payload-file"], "utf8");
  } else if (typeof args.payload === "string") {
    raw = args.payload.startsWith("@") ? readFileSync(args.payload.slice(1), "utf8") : args.payload;
  } else {
    throw new ReceiptError("provide --payload or --payload-file");
  }
  let value;
  try {
    value = JSON.parse(raw);
  } catch (exc) {
    throw new ReceiptError("payload is not valid JSON: " + exc.message);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new ReceiptError("payload must be a JSON object");
  }
  return value;
}

function writeJson(path, document) {
  const text = JSON.stringify(document, null, 2) + "\n";
  if (path) writeFileSync(path, text, "utf8");
  else process.stdout.write(text);
}

function cmdCreate(args) {
  if (!args.tenant || args.tenant === true) throw new ReceiptError("--tenant is required");
  const payload = readPayload(args);
  const recordedAt = typeof args["recorded-at"] === "string" ? args["recorded-at"] : utcNow();
  const receipt = buildReceipt({
    tenantId: args.tenant,
    sequence: 0,
    prevHash: GENESIS_PREV_HASH,
    recordedAt,
    eventType: typeof args["event-type"] === "string" ? args["event-type"] : "human_review",
    payload,
    receiptId: typeof args["receipt-id"] === "string" ? args["receipt-id"] : undefined,
  });
  const chain = buildChain(args.tenant, [receipt]);
  const out = typeof args.out === "string" ? args.out : null;
  writeJson(out, chain);
  if (out) {
    console.log("created " + out);
    console.log("receipt_hash " + receipt.receipt_hash);
    console.log(RECORDKEEPING_NOTE);
  }
  return 0;
}

function cmdAppend(args) {
  if (typeof args.chain !== "string") throw new ReceiptError("--chain is required");
  const document = readJsonFile(args.chain);
  const report = verifyDocument(document);
  if (!report.ok) {
    console.error("FAIL: refusing to append to a chain that does not verify");
    for (const err of report.errors) console.error(err);
    return 1;
  }
  const extracted = extractChain(document);
  const receipts = extracted.receipts;
  const tenant = extracted.tenant;
  if (!receipts.length) throw new ReceiptError("cannot append to an empty chain; use create");
  const payload = readPayload(args);
  const recordedAt = typeof args["recorded-at"] === "string" ? args["recorded-at"] : utcNow();
  const receipt = buildReceipt({
    tenantId: String(tenant),
    sequence: receipts.length,
    prevHash: receipts[receipts.length - 1].receipt_hash,
    recordedAt,
    eventType: typeof args["event-type"] === "string" ? args["event-type"] : "human_review",
    payload,
    receiptId: typeof args["receipt-id"] === "string" ? args["receipt-id"] : undefined,
  });
  const updated = buildChain(String(tenant), receipts.concat([receipt]));
  if (args.chain === "-" && typeof args.out !== "string") {
    writeJson(null, updated);
  } else {
    const out = typeof args.out === "string" ? args.out : args.chain;
    writeJson(out, updated);
    console.log("appended " + out);
    console.log("receipt_hash " + receipt.receipt_hash);
    console.log(RECORDKEEPING_NOTE);
  }
  return 0;
}

function cmdVerify(args) {
  const path = args._[0];
  if (!path) throw new ReceiptError("verify needs a file path");
  const document = readJsonFile(path);
  const report = verifyDocument(document);
  if (typeof args["expect-head"] === "string" && report.head_hash !== args["expect-head"]) {
    report.ok = false;
    report.result = "FAIL";
    report.errors.push("head_hash does not match --expect-head");
  }
  if (typeof args["expect-count"] === "string" && report.receipt_count !== Number(args["expect-count"])) {
    report.ok = false;
    report.result = "FAIL";
    report.errors.push("receipt_count does not match --expect-count");
  }
  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(report.result);
    console.log("receipts: " + report.receipt_count);
    if (report.tenant_id) console.log("tenant_id: " + report.tenant_id);
    if (report.head_hash) console.log("head_hash: " + report.head_hash);
    for (const row of report.rows) {
      const status = row.ok ? "ok" : "FAIL";
      console.log("  [" + row.index + "] sequence=" + row.sequence + " tenant=" + row.tenant_id + " " + status);
    }
    for (const err of report.errors) console.log("  - " + err);
    console.log(RECORDKEEPING_NOTE);
    console.log(SCOPE);
  }
  return report.ok ? 0 : 1;
}

function cmdVerifyVectors(args) {
  const here = dirname(fileURLToPath(import.meta.url));
  const directory = args._[0] || join(here, "..", "vectors");
  let failures = 0;
  let checked = 0;
  for (const [name, expectPass] of Object.entries(VECTOR_EXPECTATIONS)) {
    checked++;
    const path = join(directory, name);
    let report;
    try {
      report = verifyDocument(JSON.parse(readFileSync(path, "utf8")));
    } catch (exc) {
      console.log("FAIL " + name + ": " + exc.message);
      failures++;
      continue;
    }
    const passed = Boolean(report.ok);
    if (passed === expectPass) {
      console.log("OK " + name + ": " + (expectPass ? "PASS" : "FAIL as expected"));
    } else {
      failures++;
      console.log(
        "FAIL " + name + ": expected " + (expectPass ? "PASS" : "FAIL") + ", got " + (passed ? "PASS" : "FAIL")
      );
      for (const err of report.errors) console.log("  - " + err);
    }
  }
  if (failures) {
    console.log("verify-vectors: " + (checked - failures) + "/" + checked + " expectations met");
    return 1;
  }
  console.log("verify-vectors: " + checked + "/" + checked + " expectations met");
  return 0;
}

function usage() {
  console.error("Usage: node cli/receipts.mjs <create|append|verify|verify-vectors> [options]");
}

export function main(argv) {
  const command = argv[0];
  const args = parseArgs(argv.slice(1));
  try {
    if (command === "create") return cmdCreate(args);
    if (command === "append") return cmdAppend(args);
    if (command === "verify") return cmdVerify(args);
    if (command === "verify-vectors") return cmdVerifyVectors(args);
    usage();
    return 2;
  } catch (exc) {
    if (exc instanceof ReceiptError || exc.code === "ENOENT") {
      console.error("error: " + exc.message);
      return 2;
    }
    throw exc;
  }
}

const isDirect = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isDirect) process.exit(main(process.argv.slice(2)));
