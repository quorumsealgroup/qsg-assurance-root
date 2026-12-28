#!/usr/bin/env node
// QSG Assurance Root v1 offline/online verifier.
// Pure Node.js built-ins only. Fail-closed: any mismatch, missing pin, unvalidated
// transaction, or malformed input exits non-zero.
//
// Usage:
//   node verify-xrpl-anchor.mjs [--bundle assurance-root-v1.json] [--memo xrpl-memo-v1.json]
//        [--tx-json saved-tx.json | --tx <TX_HASH>] --issuer <rQSGAnchorAddress>
//        [--issuer-pins anchor-issuer.json]
//
// The pinned QSG Anchor issuer address comes from --issuer or from anchor-issuer.json
// ({"anchor_issuer":"r..."}). With no pin, on-chain verification fails closed.
import { readFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  SCHEMA, canonicalJson, leafHash, leafBytes, merkleRoot, rootFromProof, parseJsonStrict, LEAF_BODY_FIELDS,
} from "./qsg-merkle.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const HEX256 = /^[0-9a-f]{64}$/;
const HEX512 = /^[0-9a-f]{128}$/;
const XRPL_ADDR = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
const ALLOWED_LEAF_KEYS = new Set([...LEAF_BODY_FIELDS, "index", "leaf_sha256", "leaf_sha512", "proof_sha256", "proof_sha512"]);

class VerifyError extends Error {}
function check(cond, msg) { if (!cond) throw new VerifyError(msg); }

function sameProof(a, b) {
  return Array.isArray(a) && a.length === b.length &&
    a.every((s, i) => s && s.position === b[i].position && s.hash === b[i].hash &&
      Object.keys(s).length === 2);
}

// Recompute every leaf hash, both Merkle roots, and every inclusion proof.
export function verifyBundle(bundle) {
  check(bundle && typeof bundle === "object", "bundle is not an object");
  check(bundle.schema === SCHEMA, "unexpected bundle schema");
  check(bundle.epoch === 1, "unexpected epoch");
  check(Array.isArray(bundle.leaves) && bundle.leaves.length > 0, "bundle has no leaves");
  check(bundle.leaf_count === bundle.leaves.length, "leaf_count does not match leaves array");
  check(HEX256.test(bundle.merkle_sha256 || ""), "malformed merkle_sha256");
  check(HEX512.test(bundle.merkle_sha512 || ""), "malformed merkle_sha512");

  const ids = new Set();
  bundle.leaves.forEach((leaf, i) => {
    check(leaf && typeof leaf === "object", "leaf " + i + " is not an object");
    for (const k of Object.keys(leaf)) check(ALLOWED_LEAF_KEYS.has(k), "leaf " + i + " has unexpected field " + k);
    check(typeof leaf.id === "string" && leaf.id.length > 0, "leaf " + i + " missing id");
    check(!ids.has(leaf.id), "duplicate leaf id " + leaf.id);
    ids.add(leaf.id);
    if (i > 0) check(bundle.leaves[i - 1].id < leaf.id, "leaves are not in ascending id order at index " + i);
    check(leaf.index === i, "leaf " + leaf.id + " index mismatch");
    check(HEX256.test(leaf.sha256 || ""), "leaf " + leaf.id + " malformed sha256");
    check(HEX512.test(leaf.sha512 || ""), "leaf " + leaf.id + " malformed sha512");
  });

  const bodies = bundle.leaves.map(leafBytes);
  const l256 = bodies.map((b) => leafHash("sha256", b));
  const l512 = bodies.map((b) => leafHash("sha512", b));
  bundle.leaves.forEach((leaf, i) => {
    check(leaf.leaf_sha256 === l256[i].toString("hex"), "leaf " + leaf.id + " leaf_sha256 does not match recomputed value");
    check(leaf.leaf_sha512 === l512[i].toString("hex"), "leaf " + leaf.id + " leaf_sha512 does not match recomputed value");
  });

  const root256 = merkleRoot("sha256", l256).toString("hex");
  const root512 = merkleRoot("sha512", l512).toString("hex");
  check(root256 === bundle.merkle_sha256, "recomputed merkle_sha256 does not match bundle root");
  check(root512 === bundle.merkle_sha512, "recomputed merkle_sha512 does not match bundle root");

  bundle.leaves.forEach((leaf, i) => {
    let r256, r512;
    try {
      r256 = rootFromProof("sha256", l256[i], leaf.proof_sha256).toString("hex");
      r512 = rootFromProof("sha512", l512[i], leaf.proof_sha512).toString("hex");
    } catch (e) {
      throw new VerifyError("leaf " + leaf.id + " inclusion proof malformed: " + e.message);
    }
    check(r256 === root256, "leaf " + leaf.id + " SHA-256 inclusion proof failed");
    check(r512 === root512, "leaf " + leaf.id + " SHA-512 inclusion proof failed");
  });

  return { leaf_count: bundle.leaves.length, merkle_sha256: root256, merkle_sha512: root512,
    timestamp_utc: bundle.timestamp_utc, epoch: bundle.epoch };
}

// Check the unsigned memo template agrees with the recomputed roots.
export function verifyMemoTemplate(memo, roots) {
  check(memo && memo.TransactionType === "AccountSet", "memo template is not an AccountSet");
  check(Array.isArray(memo.Memos) && memo.Memos.length === 1 && memo.Memos[0].Memo, "memo template must carry exactly one Memo");
  const m = memo.Memos[0].Memo;
  const dec = (h, name) => {
    check(typeof h === "string" && /^([0-9A-Fa-f]{2})*$/.test(h), name + " is not valid hex");
    return Buffer.from(h, "hex").toString("utf8");
  };
  check(dec(m.MemoType, "MemoType") === SCHEMA, "MemoType is not " + SCHEMA);
  check(dec(m.MemoFormat, "MemoFormat") === "application/json", "MemoFormat is not application/json");
  const data = dec(m.MemoData, "MemoData");
  const parsed = parseJsonStrict(data);
  check(canonicalJson(parsed) === data, "MemoData is not canonical JSON");
  checkMemoMatchesRoots(parsed, roots);
  return { memo_data_bytes: Buffer.byteLength(data, "utf8"), memo_data: parsed };
}

function checkMemoMatchesRoots(parsed, roots) {
  check(parsed && typeof parsed === "object", "MemoData is not a JSON object");
  check(parsed.schema === SCHEMA, "MemoData schema mismatch");
  check(parsed.epoch === roots.epoch, "MemoData epoch mismatch");
  check(parsed.timestamp_utc === roots.timestamp_utc, "MemoData timestamp mismatch");
  check(parsed.leaf_count === roots.leaf_count, "MemoData leaf_count mismatch");
  check(parsed.merkle_sha256 === roots.merkle_sha256, "MemoData merkle_sha256 does not match recomputed root");
  check(parsed.merkle_sha512 === roots.merkle_sha512, "MemoData merkle_sha512 does not match recomputed root");
  check(parsed.bundle_url === "https://verify.qsgcyber.com/anchors/assurance-root-v1.json", "MemoData bundle_url mismatch");
}

// Normalize the common saved-tx JSON shapes (xrpl RPC v1/v2, websocket, raw tx).
function normalizeTx(doc) {
  let tx = doc;
  let validated, meta;
  if (doc && doc.result && typeof doc.result === "object") tx = doc.result;
  if (tx && tx.tx_json && typeof tx.tx_json === "object") {
    validated = tx.validated; meta = tx.meta;
    tx = { ...tx.tx_json, hash: tx.tx_json.hash || tx.hash };
  } else if (tx) {
    validated = tx.validated; meta = tx.meta;
  }
  return { tx, validated, meta };
}

export function verifyOnChain(txDoc, roots, pinnedIssuer, expectedHash) {
  check(typeof pinnedIssuer === "string" && XRPL_ADDR.test(pinnedIssuer),
    "no valid pinned QSG Anchor issuer address supplied (fail-closed)");
  const { tx, validated, meta } = normalizeTx(txDoc);
  check(tx && typeof tx === "object", "transaction JSON missing");
  check(validated === true, "transaction is not validated on a closed ledger");
  const result = meta && typeof meta === "object" ? meta.TransactionResult : undefined;
  check(result === "tesSUCCESS", "transaction result is not tesSUCCESS");
  check(tx.TransactionType === "AccountSet", "transaction is not an AccountSet");
  check(tx.Account === pinnedIssuer, "signing account does not match the pinned QSG Anchor issuer");
  if (expectedHash) check(String(tx.hash || "").toUpperCase() === expectedHash.toUpperCase(), "transaction hash mismatch");
  check(Array.isArray(tx.Memos), "transaction has no Memos");
  const matches = tx.Memos.filter((m) => m && m.Memo && typeof m.Memo.MemoType === "string" &&
    Buffer.from(m.Memo.MemoType, "hex").toString("utf8") === SCHEMA);
  check(matches.length === 1, "expected exactly one " + SCHEMA + " memo, found " + matches.length);
  const memo = matches[0].Memo;
  check(typeof memo.MemoData === "string" && /^([0-9A-Fa-f]{2})*$/.test(memo.MemoData), "MemoData is not valid hex");
  if (memo.MemoFormat !== undefined) {
    check(Buffer.from(memo.MemoFormat, "hex").toString("utf8") === "application/json", "MemoFormat is not application/json");
  }
  const data = Buffer.from(memo.MemoData, "hex").toString("utf8");
  const parsed = parseJsonStrict(data);
  checkMemoMatchesRoots(parsed, roots);
  return { tx_hash: tx.hash || null, ledger_index: tx.ledger_index ?? null, account: tx.Account, fee_drops: tx.Fee ?? null };
}

export async function fetchTx(hash, endpoint = "https://xrplcluster.com") {
  check(/^[0-9A-Fa-f]{64}$/.test(hash), "transaction hash must be 64 hex characters");
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ method: "tx", params: [{ transaction: hash.toUpperCase(), binary: false }] }),
  });
  check(res.ok, "XRPL endpoint returned HTTP " + res.status);
  return parseJsonStrict(await res.text());
}

function loadJson(path) {
  return parseJsonStrict(readFileSync(path, "utf8"));
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) throw new VerifyError("unexpected argument " + a);
    const key = a.slice(2);
    const v = argv[i + 1];
    if (v === undefined || v.startsWith("--")) throw new VerifyError("missing value for --" + key);
    out[key] = v; i++;
  }
  return out;
}

async function main() {
  try {
    const args = parseArgs(process.argv.slice(2));
    const bundlePath = args.bundle || join(HERE, "assurance-root-v1.json");
    const roots = verifyBundle(loadJson(bundlePath));
    console.log("BUNDLE OK: " + roots.leaf_count + " leaves, all leaf hashes and inclusion proofs recomputed");
    console.log("  merkle_sha256: " + roots.merkle_sha256);
    console.log("  merkle_sha512: " + roots.merkle_sha512);

    const memoPath = args.memo || join(HERE, "xrpl-memo-v1.json");
    if (existsSync(memoPath)) {
      const m = verifyMemoTemplate(loadJson(memoPath), roots);
      console.log("MEMO TEMPLATE OK: " + m.memo_data_bytes + " bytes of MemoData match the recomputed roots");
    }

    if (args["tx-json"] || args.tx) {
      let issuer = args.issuer;
      const pins = args["issuer-pins"] || join(HERE, "anchor-issuer.json");
      if (!issuer && existsSync(pins)) issuer = loadJson(pins).anchor_issuer;
      const doc = args["tx-json"] ? loadJson(args["tx-json"]) : await fetchTx(args.tx, args.endpoint);
      const r = verifyOnChain(doc, roots, issuer, args.tx);
      console.log("ON-CHAIN ANCHOR OK: signed by pinned issuer " + r.account);
      console.log("  tx_hash: " + r.tx_hash + "  ledger_index: " + r.ledger_index + "  fee_drops: " + r.fee_drops);
    } else {
      console.log("No transaction supplied: bundle-only verification complete (nothing anchored yet).");
    }
    process.exit(0);
  } catch (e) {
    console.error("VERIFY FAILED (fail-closed): " + e.message);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
