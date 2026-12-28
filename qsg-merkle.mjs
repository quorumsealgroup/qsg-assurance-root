// QSG Assurance Root v1 - shared deterministic canonical JSON + RFC 6962-style Merkle helpers.
// Pure Node.js built-ins only. Zero network access in this module.
import { createHash } from "node:crypto";

export const SCHEMA = "qsg/assurance-root/v1";

// Deterministic canonical JSON: keys sorted by UTF-16 code unit order, no whitespace,
// UTF-8 output, integers only (floats rejected so serialization can never drift).
export function canonicalJson(value) {
  return serialize(value);
}
function serialize(v) {
  if (v === null) return "null";
  const t = typeof v;
  if (t === "string" || t === "boolean") return JSON.stringify(v);
  if (t === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("canonical JSON accepts safe integers only");
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map(serialize).join(",") + "]";
  if (t === "object") {
    const keys = Object.keys(v).sort();
    return "{" + keys.map((k) => {
      if (v[k] === undefined) throw new Error("undefined value in canonical JSON");
      return JSON.stringify(k) + ":" + serialize(v[k]);
    }).join(",") + "}";
  }
  throw new Error("unsupported type in canonical JSON: " + t);
}

export function digest(alg, buf) {
  return createHash(alg).update(buf).digest();
}
export function digestHex(alg, buf) {
  return digest(alg, buf).toString("hex");
}

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

// RFC 6962 section 2.1: leaf = HASH(0x00 || data), node = HASH(0x01 || left || right).
export function leafHash(alg, data) {
  return digest(alg, Buffer.concat([LEAF_PREFIX, Buffer.from(data)]));
}
export function nodeHash(alg, left, right) {
  return digest(alg, Buffer.concat([NODE_PREFIX, left, right]));
}
function largestPowerOfTwoBelow(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}
export function merkleRoot(alg, leaves) {
  const n = leaves.length;
  if (n === 0) return digest(alg, Buffer.alloc(0));
  if (n === 1) return leaves[0];
  const k = largestPowerOfTwoBelow(n);
  return nodeHash(alg, merkleRoot(alg, leaves.slice(0, k)), merkleRoot(alg, leaves.slice(k)));
}
// Returns proof as [{ position: "left"|"right", hash: <hex> }] ordered from leaf upward.
export function inclusionProof(alg, leaves, index) {
  const n = leaves.length;
  if (n <= 1) return [];
  const k = largestPowerOfTwoBelow(n);
  if (index < k) {
    return inclusionProof(alg, leaves.slice(0, k), index).concat([
      { position: "right", hash: merkleRoot(alg, leaves.slice(k)).toString("hex") },
    ]);
  }
  return inclusionProof(alg, leaves.slice(k), index - k).concat([
    { position: "left", hash: merkleRoot(alg, leaves.slice(0, k)).toString("hex") },
  ]);
}
export function rootFromProof(alg, leaf, proof) {
  let acc = leaf;
  for (const step of proof) {
    const sib = Buffer.from(step.hash, "hex");
    if (step.position === "left") acc = nodeHash(alg, sib, acc);
    else if (step.position === "right") acc = nodeHash(alg, acc, sib);
    else throw new Error("invalid proof position");
  }
  return acc;
}

// Leaf body = the fields that are committed by the leaf hash. Proof and leaf-hash
// fields are excluded because they are derived from the body.
export const LEAF_BODY_FIELDS = [
  "artifact", "id", "kind", "public_summary", "public_url", "sha256", "sha512", "source", "title", "version",
];
export function leafBody(leaf) {
  const body = {};
  for (const f of LEAF_BODY_FIELDS) if (leaf[f] !== undefined) body[f] = leaf[f];
  return body;
}
export function leafBytes(leaf) {
  return Buffer.from(canonicalJson(leafBody(leaf)), "utf8");
}

// Strict JSON parse that rejects duplicate object keys (JSON.parse silently keeps the last).
export function parseJsonStrict(text) {
  const value = JSON.parse(text);
  let i = 0;
  const ws = () => { while (i < text.length && " \t\n\r".includes(text[i])) i++; };
  function str() {
    const start = i; i++;
    while (i < text.length) {
      if (text[i] === "\\") { i += 2; continue; }
      if (text[i] === '"') { i++; break; }
      i++;
    }
    return JSON.parse(text.slice(start, i));
  }
  function val(path) {
    ws();
    const c = text[i];
    if (c === "{") {
      i++; const seen = new Set(); ws();
      if (text[i] === "}") { i++; return; }
      for (;;) {
        ws(); const k = str();
        if (seen.has(k)) throw new Error("duplicate JSON key " + JSON.stringify(k) + " at " + path);
        seen.add(k); ws(); i++; val(path + "/" + k); ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return; }
        throw new Error("malformed JSON object");
      }
    }
    if (c === "[") {
      i++; ws(); let idx = 0;
      if (text[i] === "]") { i++; return; }
      for (;;) {
        val(path + "/" + idx++); ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return; }
        throw new Error("malformed JSON array");
      }
    }
    if (c === '"') { str(); return; }
    while (i < text.length && !",]} \t\n\r".includes(text[i])) i++;
  }
  val("");
  return value;
}
