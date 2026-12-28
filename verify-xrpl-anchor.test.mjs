// Automated tests for QSG Assurance Root v1 verification. Pure Node.js built-ins.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { verifyBundle, verifyMemoTemplate, verifyOnChain } from "./verify-xrpl-anchor.mjs";
import { canonicalJson, parseJsonStrict, SCHEMA } from "./qsg-merkle.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const bundleText = readFileSync(join(HERE, "anchors", "assurance-root-v1.json"), "utf8");
const memoText = readFileSync(join(HERE, "xrpl-memo-v1.json"), "utf8");
const load = () => JSON.parse(bundleText);
const memo = () => JSON.parse(memoText);

// Synthetic test-only addresses (not real QSG wallets).
const PINNED = "rTESTANCHRPNNEDXXXXXXXXXXXXXXXXXX";
const OTHER = "rTESTTHERSGNERXXXXXXXXXXXXXXXXXXX";

function fakeTx(account, memoObj, overrides = {}) {
  const m = memoObj.Memos[0].Memo;
  return {
    result: {
      validated: true,
      hash: "A".repeat(64),
      ledger_index: 1,
      TransactionType: "AccountSet",
      Account: account,
      Fee: "12",
      Memos: [{ Memo: { MemoType: m.MemoType, MemoFormat: m.MemoFormat, MemoData: m.MemoData } }],
      meta: { TransactionResult: "tesSUCCESS" },
      ...overrides,
    },
  };
}

test("valid bundle passes and roots recompute", () => {
  const r = verifyBundle(load());
  assert.equal(r.leaf_count, load().leaves.length);
  assert.equal(r.merkle_sha256, load().merkle_sha256);
  assert.equal(r.merkle_sha512, load().merkle_sha512);
});

test("bundle file is canonical JSON", () => {
  assert.equal(canonicalJson(JSON.parse(bundleText)) + "\n", bundleText);
});

test("all 8 live release archives are present with published digests", () => {
  const want = {
    "QSG-Watchdog-v1.0.3.zip": "0bc831e6ce95309460f8adab06c949e1e96a8feb2d8935bdba98ebc2fc27fa0b",
    "QSG-SealSign-v1.0.0.zip": "96950c4c9c4a387785eae4a88c029509cf267617d2fd37ca52a0085946e54924",
    "QSG-Watchdog-Sample-Evidence-Pack.zip": "4179f2e209fecdc6aaf3dd0bb2139c095f39dff18fa31da3682a509902dc018c",
    "QSG-AgentCage-v1.0.0.zip": "0c55fea5b91178d7ebdb9108254d2b017a8d275b643bd42e288594374a85312a",
    "QSG-ModelSeal-v1.0.0.zip": "d419103cc82b6bc9eb02447e10b5a9cdcdde09e3a0c1a58e3e8bf1d47a53058d",
    "QSG-DepFreeze-v1.0.0.zip": "01279eed141950a611fa720902206900881e4097ea83ce0b7a243eba947fc398",
    "QSG-BuildGate-v1.0.0.zip": "356cbb44373ab0a10b686d0aa24e83c2c1232640b66e62a90c5e2879228da515",
    "QSG-Evidence-Vault-v1.0.0.zip": "ec3c9539c0eed1a647b6330a88ef4425422fa77f703471bea60bd385209da802",
  };
  const b = load();
  for (const [f, h] of Object.entries(want)) {
    const leaf = b.leaves.find((l) => l.artifact === f && l.kind === "release-archive");
    assert.ok(leaf, "missing " + f);
    assert.equal(leaf.sha256, h);
    assert.match(leaf.sha512, /^[0-9a-f]{128}$/);
  }
});

test("tampered leaf artifact digest fails closed", () => {
  const b = load();
  b.leaves[3].sha256 = "f" + b.leaves[3].sha256.slice(1);
  assert.throws(() => verifyBundle(b), /leaf_sha256/);
});

test("tampered leaf title fails closed", () => {
  const b = load();
  b.leaves[0].title += " (edited)";
  assert.throws(() => verifyBundle(b));
});

test("tampered leaf hash field fails closed", () => {
  const b = load();
  b.leaves[5].leaf_sha512 = "0".repeat(128);
  assert.throws(() => verifyBundle(b), /leaf_sha512/);
});

test("tampered inclusion proof fails closed", () => {
  const b = load();
  b.leaves[2].proof_sha256[0].hash = "1".repeat(64);
  assert.throws(() => verifyBundle(b), /inclusion proof/);
});

test("swapped proof side fails closed", () => {
  const b = load();
  const p = b.leaves[1].proof_sha512[0];
  p.position = p.position === "left" ? "right" : "left";
  assert.throws(() => verifyBundle(b), /inclusion proof/);
});

test("tampered SHA-256 root fails closed", () => {
  const b = load();
  b.merkle_sha256 = "0".repeat(64);
  assert.throws(() => verifyBundle(b), /merkle_sha256/);
});

test("tampered SHA-512 root fails closed", () => {
  const b = load();
  b.merkle_sha512 = "0".repeat(128);
  assert.throws(() => verifyBundle(b), /merkle_sha512/);
});

test("removed leaf fails closed", () => {
  const b = load();
  b.leaves.splice(4, 1);
  assert.throws(() => verifyBundle(b));
});

test("reordered leaves fail closed", () => {
  const b = load();
  [b.leaves[0], b.leaves[1]] = [b.leaves[1], b.leaves[0]];
  assert.throws(() => verifyBundle(b));
});

test("unexpected leaf field fails closed", () => {
  const b = load();
  b.leaves[0].internal_notes = "x";
  assert.throws(() => verifyBundle(b), /unexpected field/);
});

test("duplicate JSON keys are rejected", () => {
  assert.throws(() => parseJsonStrict('{"a":1,"a":2}'), /duplicate/);
  assert.deepEqual(parseJsonStrict('{"a":[1,{"b":"x}"}]}'), { a: [1, { b: "x}" }] });
});

test("memo template matches roots and hex round-trips", () => {
  const roots = verifyBundle(load());
  const r = verifyMemoTemplate(memo(), roots);
  const m = memo().Memos[0].Memo;
  const decoded = Buffer.from(m.MemoData, "hex").toString("utf8");
  assert.equal(Buffer.from(decoded, "utf8").toString("hex").toUpperCase(), m.MemoData);
  assert.equal(Buffer.from(m.MemoType, "hex").toString("utf8"), SCHEMA);
  assert.equal(Buffer.from(m.MemoFormat, "hex").toString("utf8"), "application/json");
  assert.equal(r.memo_data_bytes, Buffer.byteLength(decoded, "utf8"));
  assert.equal(memo().memo_data_bytes, r.memo_data_bytes);
  assert.equal(canonicalJson(JSON.parse(decoded)), decoded);
  assert.ok(r.memo_data_bytes <= 1024, "memo exceeds XRPL memo budget");
});

test("tampered memo root fails closed", () => {
  const roots = verifyBundle(load());
  const m = memo();
  const d = JSON.parse(Buffer.from(m.Memos[0].Memo.MemoData, "hex").toString("utf8"));
  d.merkle_sha256 = "0".repeat(64);
  m.Memos[0].Memo.MemoData = Buffer.from(canonicalJson(d)).toString("hex").toUpperCase();
  assert.throws(() => verifyMemoTemplate(m, roots), /merkle_sha256/);
});

test("on-chain anchor signed by pinned issuer passes", () => {
  const roots = verifyBundle(load());
  const r = verifyOnChain(fakeTx(PINNED, memo()), roots, PINNED);
  assert.equal(r.account, PINNED);
});

test("wrong signing account fails closed", () => {
  const roots = verifyBundle(load());
  assert.throws(() => verifyOnChain(fakeTx(OTHER, memo()), roots, PINNED), /pinned QSG Anchor issuer/);
});

test("missing pinned issuer fails closed", () => {
  const roots = verifyBundle(load());
  assert.throws(() => verifyOnChain(fakeTx(PINNED, memo()), roots, undefined), /pinned/);
  assert.throws(() => verifyOnChain(fakeTx(PINNED, memo()), roots, ""), /pinned/);
});

test("unvalidated transaction fails closed", () => {
  const roots = verifyBundle(load());
  assert.throws(() => verifyOnChain(fakeTx(PINNED, memo(), { validated: false }), roots, PINNED), /not validated/);
});

test("failed transaction result fails closed", () => {
  const roots = verifyBundle(load());
  assert.throws(() => verifyOnChain(fakeTx(PINNED, memo(), { meta: { TransactionResult: "tecNO_PERMISSION" } }), roots, PINNED), /tesSUCCESS/);
});

test("on-chain memo with tampered root fails closed", () => {
  const roots = verifyBundle(load());
  const m = memo();
  const d = JSON.parse(Buffer.from(m.Memos[0].Memo.MemoData, "hex").toString("utf8"));
  d.merkle_sha512 = "0".repeat(128);
  m.Memos[0].Memo.MemoData = Buffer.from(canonicalJson(d)).toString("hex").toUpperCase();
  assert.throws(() => verifyOnChain(fakeTx(PINNED, m), roots, PINNED), /merkle_sha512/);
});

test("API v2 tx_json shape is accepted", () => {
  const roots = verifyBundle(load());
  const flat = fakeTx(PINNED, memo()).result;
  const { meta, validated, ...tx } = flat;
  const v2 = { result: { validated, meta, tx_json: tx, hash: tx.hash } };
  assert.equal(verifyOnChain(v2, roots, PINNED).account, PINNED);
});

test("CLI exits 0 on valid bundle and 1 on tampered bundle or wrong signer", () => {
  const cli = join(HERE, "verify-xrpl-anchor.mjs");
  const ok = spawnSync(process.execPath, [cli, "--bundle", join(HERE, "anchors", "assurance-root-v1.json")], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);

  const dir = mkdtempSync(join(tmpdir(), "qsg-anchor-test-"));
  const bad = load();
  bad.leaves[6].sha512 = "a".repeat(128);
  const badPath = join(dir, "bad.json");
  writeFileSync(badPath, JSON.stringify(bad));
  const r1 = spawnSync(process.execPath, [cli, "--bundle", badPath], { encoding: "utf8" });
  assert.equal(r1.status, 1);

  const txPath = join(dir, "tx.json");
  writeFileSync(txPath, JSON.stringify(fakeTx(OTHER, memo())));
  const r2 = spawnSync(process.execPath, [cli, "--bundle", join(HERE, "anchors", "assurance-root-v1.json"), "--tx-json", txPath, "--issuer", PINNED], { encoding: "utf8" });
  assert.equal(r2.status, 1);
  assert.match(r2.stderr, /pinned QSG Anchor issuer/);

  const goodTx = join(dir, "good-tx.json");
  writeFileSync(goodTx, JSON.stringify(fakeTx(PINNED, memo())));
  const r3 = spawnSync(process.execPath, [cli, "--bundle", join(HERE, "anchors", "assurance-root-v1.json"), "--tx-json", goodTx, "--issuer", PINNED], { encoding: "utf8" });
  assert.equal(r3.status, 0, r3.stderr);
  const r4 = spawnSync(process.execPath, [cli, "--bundle", join(HERE, "anchors", "assurance-root-v1.json"), "--tx-json", goodTx], { encoding: "utf8" });
  assert.equal(r4.status, 1, "missing issuer pin must fail closed");
});
