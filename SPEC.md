# Open Verification Standard: qsg/assurance-root/v1

Status: published  
Organization: Quorum Seal Group  
Canonical page: https://verify.qsgcyber.com/spec/

## 1. Purpose

`qsg/assurance-root/v1` commits a sorted set of software release archives, verification manifests, and public audit artifacts to two independent Merkle roots, one SHA-256 and one SHA-512. Those roots are anchored on XRPL Mainnet in an `AccountSet` transaction memo.

Any engineer, auditor, or automated pipeline can recompute every digest and check on-chain finality without a vendor account, API key, or proprietary service.

## 2. Canonical JSON

Leaf bodies and memo payloads are serialized as UTF-8 canonical JSON:

- Object keys are sorted by UTF-16 code unit order.
- No insignificant whitespace.
- Numbers must be safe integers. Non-integer numbers are rejected.
- Duplicate object keys are rejected by the verifier.

The reference implementation is `canonicalJson` in [`qsg-merkle.mjs`](qsg-merkle.mjs).

## 3. Leaves

Each leaf commits a body made only of these fields, with absent fields omitted:

`artifact`, `id`, `kind`, `public_summary`, `public_url`, `sha256`, `sha512`, `source`, `title`, `version`

Derived fields stored beside the body, and excluded from the leaf hash, are `index`, `leaf_sha256`, `leaf_sha512`, `proof_sha256`, and `proof_sha512`.

Leaves are ordered by ascending unique `id` before the tree is built. `index` is the zero-based position in that order.

`sha256` and `sha512` are the digests of the artifact itself. The leaf hash commits the canonical body, which includes those digests and the public metadata.

## 4. RFC 6962 domain-separated dual Merkle tree

The same leaf set is hashed twice, independently, with `H = SHA-256` and with `H = SHA-512`.

Domain separation follows RFC 6962 section 2.1:

```text
leaf_hash(d)    = H(0x00 || canonical_json(leaf body))
node_hash(l, r) = H(0x01 || l || r)
```

The tree is split at the largest power of two strictly below the subtree size. An unpaired hash is not duplicated. The root of an empty list is `H` of the empty string. The root of a single leaf is that leaf hash.

An inclusion proof is an ordered list of sibling hashes from the leaf upward. Each step records whether the sibling is on the `left` or the `right`. Recomputing the path must reproduce the published root.

## 5. Bundle

The published bundle is a JSON object. Epoch 1 is [`anchors/assurance-root-v1.json`](anchors/assurance-root-v1.json).

Required checks:

- `schema` is `qsg/assurance-root/v1`
- `epoch` matches the epoch under verification (Epoch 1 is `1`)
- `leaf_count` equals the length of `leaves`
- `merkle_sha256` and `merkle_sha512` equal the recomputed roots
- every leaf hash and every inclusion proof recomputes
- leaf `id` values are unique and strictly ascending
- no leaf contains a field outside the body fields and the derived proof fields

The bundle file itself is stored as canonical JSON followed by a single trailing newline.

## 6. XRPL AccountSet memo

Each epoch is committed by an `AccountSet` transaction that carries exactly one memo of this schema. The transaction transfers 0 XRP.

| Memo field | Decoded value |
| --- | --- |
| `MemoType` | `qsg/assurance-root/v1` |
| `MemoFormat` | `application/json` |
| `MemoData` | UTF-8 canonical JSON, hex-encoded on ledger |

Decoded `MemoData` for an epoch contains:

```json
{
  "bundle_url": "https://verify.qsgcyber.com/anchors/assurance-root-v1.json",
  "epoch": 1,
  "leaf_count": 15,
  "merkle_sha256": "<64 lowercase hex characters>",
  "merkle_sha512": "<128 lowercase hex characters>",
  "schema": "qsg/assurance-root/v1",
  "timestamp_utc": "<UTC timestamp matching the bundle>"
}
```

`MemoData` must be canonical JSON. The verifier rejects a memo whose decoded bytes are not identical to the canonical serialization of the parsed object.

## 7. Fail-closed pinned issuer

The official attestation issuer is the QSG Proof Anchor account:

```text
rD55oK1pbFPtGNLDUpA8xtiNuoyNkJJwS7
```

The pin is published in [`anchor-issuer.json`](anchor-issuer.json) and may also be supplied with `--issuer`.

On-chain verification fails closed, and exits non-zero, if any of the following is true:

- no valid pinned issuer address is supplied
- the signing `Account` is not the pinned issuer
- `validated` is not `true`
- `meta.TransactionResult` is not `tesSUCCESS`
- `TransactionType` is not `AccountSet`
- the transaction does not contain exactly one `qsg/assurance-root/v1` memo
- `MemoFormat`, when present, is not `application/json`
- memo `schema`, `epoch`, `timestamp_utc`, `leaf_count`, `merkle_sha256`, `merkle_sha512`, or `bundle_url` does not match the recomputed bundle
- the transaction hash does not match the hash requested with `--tx`
- the bundle, memo, or transaction JSON is malformed, or contains duplicate keys

A mismatch is never treated as a warning.

## 8. Epoch 1 anchor

| Field | Value |
| --- | --- |
| Transaction | `4737ACE8EB81C766AF6743F7A3A15B398CA64956E293CF22929735DCBF1EAEB2` |
| Ledger | `109301382` |
| Result | `tesSUCCESS` |
| Fee | 12 drops (0.000012 XRP) |
| Value moved | 0 XRP |
| Issuer | `rD55oK1pbFPtGNLDUpA8xtiNuoyNkJJwS7` |
| merkle_sha256 | `475cf5be640d3c10346b9e542d6719bb748577a54f2757a88fe628db983bf865` |
| merkle_sha512 | `51eca8eb150bd4456f7a346f38686713268a593847b37c0211f9dbdc784a99264d4bd62ebe17a03d03275ad8065145cb9311e65641988f8d858ccc61be60de65` |

Explorer: https://livenet.xrpl.org/transactions/4737ACE8EB81C766AF6743F7A3A15B398CA64956E293CF22929735DCBF1EAEB2

## 9. Verification commands

Live, against a public XRPL RPC:

```bash
node verify-xrpl-anchor.mjs --bundle anchors/assurance-root-v1.json --tx 4737ACE8EB81C766AF6743F7A3A15B398CA64956E293CF22929735DCBF1EAEB2
```

Air-gapped, against a saved validated transaction:

```bash
node verify-xrpl-anchor.mjs --bundle anchors/assurance-root-v1.json --tx-json anchors/xrpl-anchor-v1-tx.json
```

Machine-readable registry: https://verify.qsgcyber.com/anchors.json

Automated agents may call the read-only MCP tool `qsg_get_xrpl_anchors` at https://mcp.qsgcyber.com/mcp.

## 10. Zero-telemetry guarantee

The reference verifier uses Node.js built-in modules only. It has no third-party dependencies, no analytics, and no callback to a Quorum Seal Group service.

Supplying `--tx` performs one JSON-RPC `tx` request to a public XRPL endpoint (default `https://xrplcluster.com`, overridable with `--endpoint`). Supplying `--tx-json` performs no network request. Bundle-only verification performs no network request.

## 11. Anchoring and release governance

What may be anchored, what stays off-chain, and when a new epoch is published are defined by the canonical XRPL Anchoring & Release Governance Policy (`qsg/anchoring-policy/v1`): [POLICY.md](POLICY.md), [https://verify.qsgcyber.com/policy/](https://verify.qsgcyber.com/policy/), and [https://verify.qsgcyber.com/policy.json](https://verify.qsgcyber.com/policy.json).

Epoch publication is milestone-driven, never on a timer. A low epoch count on the pinned issuer is intentional release discipline, not inactivity. Starting with Epoch 2, every `qsg/assurance-root/v1` memo and bundle includes `prev_tx_hash` pointing to the prior epoch's validated XRPL transaction hash.

## 12. License

This specification and the reference verifier are published under the MIT License. Copyright (c) 2026 Quorum Seal Group.
