/**
 * browser/receipt-kit.js
 * SHA-256 hash-chained tamper-evident receipts.
 * Web Crypto API only: crypto.subtle.digest("SHA-256", ...).
 * No network calls. Canonical JSON matches cli/receipts.py and cli/receipts.mjs.
 *
 * These receipts are not a SEC Rule 17a-4 compliant recordkeeping archive.
 * A documented human-review record, not legal advice or a certification.
 */
(function (root) {
  "use strict";

  var SCHEMA_VERSION = "1.0";
  var GENESIS_PREV_HASH = "0".repeat(64);
  var HASH_ALGORITHM = "sha256";
  var RECORDKEEPING_NOTE =
    "SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.";
  var SCOPE = "A documented human-review record, not legal advice or a certification.";
  var MAX_SAFE_INT = 9007199254740991;

  var RECEIPT_FIELDS = [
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
  var CHAIN_FIELDS = ["schema_version", "tenant_id", "receipt_count", "head_hash", "receipts"];

  function ReceiptError(message) {
    this.name = "ReceiptError";
    this.message = message;
  }
  ReceiptError.prototype = Object.create(Error.prototype);

  function compareCodePoints(a, b) {
    var aa = Array.from(a);
    var bb = Array.from(b);
    var n = Math.min(aa.length, bb.length);
    for (var i = 0; i < n; i++) {
      var d = aa[i].codePointAt(0) - bb[i].codePointAt(0);
      if (d !== 0) return d;
    }
    return aa.length - bb.length;
  }

  function assertJsonValue(value, path) {
    if (value === null || typeof value === "string" || typeof value === "boolean") return;
    if (typeof value === "number") {
      if (!isFinite(value)) throw new ReceiptError(path + ": non-finite numbers are not allowed");
      if (Math.floor(value) !== value) {
        throw new ReceiptError(path + ": non-integer numbers are not allowed in canonical receipt JSON");
      }
      if (Math.abs(value) > MAX_SAFE_INT) {
        throw new ReceiptError(path + ": integer is outside the safe range for cross-language hashing");
      }
      return;
    }
    if (Array.isArray(value)) {
      for (var i = 0; i < value.length; i++) assertJsonValue(value[i], path + "[" + i + "]");
      return;
    }
    if (typeof value === "object") {
      var keys = Object.keys(value);
      for (var k = 0; k < keys.length; k++) assertJsonValue(value[keys[k]], path + "." + keys[k]);
      return;
    }
    throw new ReceiptError(path + ": unsupported JSON value type");
  }

  function serialize(value) {
    if (value === null || typeof value !== "object") {
      if (typeof value === "number" && value === 0) return "0";
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return "[" + value.map(serialize).join(",") + "]";
    }
    var keys = Object.keys(value).sort(compareCodePoints);
    return (
      "{" +
      keys
        .map(function (key) {
          return JSON.stringify(key) + ":" + serialize(value[key]);
        })
        .join(",") +
      "}"
    );
  }

  function canonicalJson(value) {
    assertJsonValue(value, "$");
    return serialize(value);
  }

  function bytesToHex(buffer) {
    return Array.from(new Uint8Array(buffer))
      .map(function (b) {
        return b.toString(16).padStart(2, "0");
      })
      .join("");
  }

  async function sha256Hex(text) {
    var subtle = root.crypto && root.crypto.subtle;
    if (!subtle && typeof process !== "undefined" && process.versions && process.versions.node && typeof require === "function") {
      try {
        subtle = require("node:crypto").webcrypto.subtle;
      } catch (ignore) {
        subtle = null;
      }
    }
    if (!subtle) {
      throw new ReceiptError("Web Crypto is not available in this environment.");
    }
    var digest = await subtle.digest("SHA-256", new TextEncoder().encode(text));
    return bytesToHex(digest);
  }

  async function payloadDigest(payload) {
    return sha256Hex(canonicalJson(payload));
  }

  async function receiptDigest(receipt) {
    var body = {};
    Object.keys(receipt).forEach(function (key) {
      if (key !== "receipt_hash") body[key] = receipt[key];
    });
    return sha256Hex(canonicalJson(body));
  }

  async function deriveReceiptId(tenantId, sequence, recordedAt, payloadSha256) {
    var material = canonicalJson({
      payload_sha256: payloadSha256,
      recorded_at: recordedAt,
      sequence: sequence,
      tenant_id: tenantId,
    });
    return "rcpt_" + (await sha256Hex(material)).slice(0, 24);
  }

  function checkRecordedAt(value) {
    if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) {
      throw new ReceiptError("recorded_at must match YYYY-MM-DDTHH:MM:SSZ");
    }
    var parsed = new Date(value);
    if (isNaN(parsed.getTime()) || parsed.toISOString().replace(/\.\d{3}Z$/, "Z") !== value) {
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

  function utcNow() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  }

  async function buildReceipt(opts) {
    checkTenant(opts.tenantId);
    checkRecordedAt(opts.recordedAt);
    if (typeof opts.eventType !== "string" || !opts.eventType) throw new ReceiptError("event_type is required");
    if (!opts.payload || typeof opts.payload !== "object" || Array.isArray(opts.payload)) {
      throw new ReceiptError("payload must be a JSON object");
    }
    var digest = await payloadDigest(opts.payload);
    var receipt = {
      schema_version: SCHEMA_VERSION,
      receipt_id:
        opts.receiptId || (await deriveReceiptId(opts.tenantId, opts.sequence, opts.recordedAt, digest)),
      tenant_id: opts.tenantId,
      sequence: opts.sequence,
      prev_hash: opts.prevHash,
      recorded_at: opts.recordedAt,
      event_type: opts.eventType,
      payload: opts.payload,
      payload_sha256: digest,
      hash_algorithm: HASH_ALGORITHM,
      recordkeeping_note: RECORDKEEPING_NOTE,
      scope: SCOPE,
    };
    receipt.receipt_hash = await receiptDigest(receipt);
    return receipt;
  }

  function buildChain(tenantId, receipts) {
    var head = receipts.length ? receipts[receipts.length - 1].receipt_hash : GENESIS_PREV_HASH;
    return {
      schema_version: SCHEMA_VERSION,
      tenant_id: tenantId,
      receipt_count: receipts.length,
      head_hash: head,
      receipts: receipts,
    };
  }

  async function createChain(opts) {
    var receipt = await buildReceipt({
      tenantId: opts.tenantId,
      sequence: 0,
      prevHash: GENESIS_PREV_HASH,
      recordedAt: opts.recordedAt || utcNow(),
      eventType: opts.eventType || "human_review",
      payload: opts.payload,
      receiptId: opts.receiptId,
    });
    return buildChain(opts.tenantId, [receipt]);
  }

  function isHex64(value) {
    return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
  }

  async function verifyReceiptObject(receipt, index, expectedTenant, expectedPrev) {
    var errors = [];
    var label = "receipt " + index;
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
      return [label + ": not a JSON object"];
    }
    var missing = RECEIPT_FIELDS.filter(function (field) {
      return !(field in receipt);
    });
    if (missing.length) {
      errors.push(label + ": missing fields: " + missing.join(", "));
      return errors;
    }
    var extra = Object.keys(receipt).filter(function (field) {
      return RECEIPT_FIELDS.indexOf(field) === -1;
    });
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
        var expectedPayload = await payloadDigest(receipt.payload);
        if (receipt.payload_sha256 !== expectedPayload) {
          errors.push(label + ": payload_sha256 does not match the payload (edited field)");
        }
      } catch (exc) {
        errors.push(label + ": payload cannot be canonicalized: " + exc.message);
      }
    }
    var expectedHash = null;
    try {
      expectedHash = await receiptDigest(receipt);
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

  function extractChain(document) {
    if (Array.isArray(document)) {
      var tenantA =
        document.length && document[0] && typeof document[0] === "object" ? document[0].tenant_id : null;
      return { chain: null, receipts: document, tenant: typeof tenantA === "string" ? tenantA : null };
    }
    if (document && typeof document === "object" && Array.isArray(document.receipts)) {
      var tenantB = document.tenant_id;
      return { chain: document, receipts: document.receipts, tenant: typeof tenantB === "string" ? tenantB : null };
    }
    if (document && typeof document === "object" && "receipt_hash" in document) {
      var tenantC = document.tenant_id;
      return { chain: null, receipts: [document], tenant: typeof tenantC === "string" ? tenantC : null };
    }
    throw new ReceiptError("expected a chain object, a receipt object, or an array of receipts");
  }

  function parseInput(text) {
    var t = String(text || "").trim();
    if (!t) throw new ReceiptError("Paste a receipt or chain first.");
    try {
      return JSON.parse(t);
    } catch (exc) {
      var lines = t
        .split(/\r?\n/)
        .map(function (line) {
          return line.trim();
        })
        .filter(Boolean);
      try {
        return lines.map(function (line) {
          return JSON.parse(line);
        });
      } catch (exc2) {
        throw new ReceiptError("Could not read JSON: " + exc.message);
      }
    }
  }

  async function verifyDocument(document) {
    var extracted = extractChain(document);
    var chain = extracted.chain;
    var receipts = extracted.receipts;
    var tenant = extracted.tenant;
    var errors = [];
    var rows = [];
    if (!receipts.length) errors.push("chain contains no receipts");
    if (chain) {
      var extra = Object.keys(chain).filter(function (field) {
        return CHAIN_FIELDS.indexOf(field) === -1;
      });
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
        var last = receipts[receipts.length - 1];
        var lastHash = last && typeof last === "object" ? last.receipt_hash : null;
        if (chain.head_hash !== lastHash) errors.push("chain: head_hash does not match the last receipt_hash");
      } else if (chain.head_hash !== GENESIS_PREV_HASH) {
        errors.push("chain: empty chain head_hash must be the genesis value");
      }
    }

    var expectedPrev = GENESIS_PREV_HASH;
    for (var index = 0; index < receipts.length; index++) {
      var receipt = receipts[index];
      var receiptErrors = await verifyReceiptObject(receipt, index, tenant, expectedPrev);
      for (var e = 0; e < receiptErrors.length; e++) errors.push(receiptErrors[e]);
      var stored = receipt && typeof receipt === "object" ? receipt.receipt_hash : null;
      var recomputed = null;
      if (receipt && typeof receipt === "object" && !Array.isArray(receipt)) {
        try {
          recomputed = await receiptDigest(receipt);
        } catch (ignore) {
          recomputed = null;
        }
      }
      rows.push({
        index: index,
        sequence: receipt && typeof receipt === "object" ? receipt.sequence : null,
        tenant_id: receipt && typeof receipt === "object" ? receipt.tenant_id : null,
        receipt_id: receipt && typeof receipt === "object" ? receipt.receipt_id : null,
        stored_hash: stored,
        recomputed_hash: recomputed,
        ok: receiptErrors.length === 0,
        errors: receiptErrors,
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

    var ok = errors.length === 0;
    var head = null;
    if (receipts.length && receipts[receipts.length - 1] && typeof receipts[receipts.length - 1] === "object") {
      head = receipts[receipts.length - 1].receipt_hash;
    }
    return {
      ok: ok,
      result: ok ? "PASS" : "FAIL",
      receipt_count: receipts.length,
      tenant_id: tenant,
      head_hash: head,
      errors: errors,
      rows: rows,
      recordkeeping_note: RECORDKEEPING_NOTE,
      scope: SCOPE,
    };
  }

  async function verifyText(text) {
    return verifyDocument(parseInput(text));
  }

  var api = {
    SCHEMA_VERSION: SCHEMA_VERSION,
    GENESIS_PREV_HASH: GENESIS_PREV_HASH,
    RECORDKEEPING_NOTE: RECORDKEEPING_NOTE,
    SCOPE: SCOPE,
    canonicalJson: canonicalJson,
    sha256Hex: sha256Hex,
    payloadDigest: payloadDigest,
    receiptDigest: receiptDigest,
    buildReceipt: buildReceipt,
    buildChain: buildChain,
    createChain: createChain,
    verifyDocument: verifyDocument,
    verifyText: verifyText,
    parseInput: parseInput,
    utcNow: utcNow,
  };

  root.ReceiptKit = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
