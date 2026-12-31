# QSG Assurance Root

**Verify Before You Trust.**

Open specification and zero-dependency offline verifier for `qsg/assurance-root/v1`: dual SHA-256 and SHA-512 software release Merkle roots, anchored on the XRP Ledger.

This repository publishes the open verification standard, the standalone verifier, its tests, and the Epoch 1 public bundle. It contains no proprietary product code.

- Specification: [SPEC.md](SPEC.md) and [https://verify.qsgcyber.com/spec/](https://verify.qsgcyber.com/spec/)
- Anchoring policy: [POLICY.md](POLICY.md), [https://verify.qsgcyber.com/policy/](https://verify.qsgcyber.com/policy/), and [https://verify.qsgcyber.com/policy.json](https://verify.qsgcyber.com/policy.json)
- Live anchors registry: [https://verify.qsgcyber.com/anchors.json](https://verify.qsgcyber.com/anchors.json)
- Epoch 1 bundle: [anchors/assurance-root-v1.json](anchors/assurance-root-v1.json) (also [https://verify.qsgcyber.com/anchors/assurance-root-v1.json](https://verify.qsgcyber.com/anchors/assurance-root-v1.json))
- Agent query: read-only MCP tool `qsg_get_xrpl_anchors` at [https://mcp.qsgcyber.com/mcp](https://mcp.qsgcyber.com/mcp)

## Epoch 1

QSG Assurance Root v1 (Epoch 1) binds 15 public release artifacts into deterministic dual Merkle roots and commits those roots in one XRPL Mainnet `AccountSet` memo. The transaction moves 0 XRP. The network fee is 0.000012 XRP.

| Field | Value |
| --- | --- |
| Schema | `qsg/assurance-root/v1` |
| Epoch | 1 |
| Leaves | 15 |
| Pinned issuer | `rD55oK1pbFPtGNLDUpA8xtiNuoyNkJJwS7` |
| Ledger | `109301382` |
| Result | `tesSUCCESS` |
| Transaction | [`4737ACE8EB81C766AF6743F7A3A15B398CA64956E293CF22929735DCBF1EAEB2`](https://livenet.xrpl.org/transactions/4737ACE8EB81C766AF6743F7A3A15B398CA64956E293CF22929735DCBF1EAEB2) |
| merkle_sha256 | `475cf5be640d3c10346b9e542d6719bb748577a54f2757a88fe628db983bf865` |
| merkle_sha512 | `51eca8eb150bd4456f7a346f38686713268a593847b37c0211f9dbdc784a99264d4bd62ebe17a03d03275ad8065145cb9311e65641988f8d858ccc61be60de65` |
| Bundle SHA-256 | `978e489e569bd0a8bbbf2afe141cee02aed53b14d66b101d65105287d2a1af30` |

## Requirements

Node.js 18 or later. No npm install. The verifier uses Node.js built-ins only (`node:crypto`, `node:fs`, `node:path`).

## Verify in about 10 seconds

Live check against a public XRPL RPC, from a clone of this repository:

```bash
node verify-xrpl-anchor.mjs --bundle anchors/assurance-root-v1.json --tx 4737ACE8EB81C766AF6743F7A3A15B398CA64956E293CF22929735DCBF1EAEB2
```

A successful run prints `BUNDLE OK` and `ON-CHAIN ANCHOR OK`, and exits 0. The issuer pin is read from [`anchor-issuer.json`](anchor-issuer.json). If that pin is missing, on-chain verification fails closed.

Air-gapped check, using the saved validated transaction included in this repository. No network is used:

```bash
node verify-xrpl-anchor.mjs --bundle anchors/assurance-root-v1.json --tx-json anchors/xrpl-anchor-v1-tx.json
```

The same files are published for download:

```bash
curl -sSLO https://verify.qsgcyber.com/anchors/assurance-root-v1.json
curl -sSLO https://verify.qsgcyber.com/anchors/verify-xrpl-anchor.mjs
curl -sSLO https://verify.qsgcyber.com/anchors/qsg-merkle.mjs
node verify-xrpl-anchor.mjs --bundle assurance-root-v1.json --tx 4737ACE8EB81C766AF6743F7A3A15B398CA64956E293CF22929735DCBF1EAEB2 --issuer rD55oK1pbFPtGNLDUpA8xtiNuoyNkJJwS7
```

Registry lookup, no authentication:

```bash
curl -sS https://verify.qsgcyber.com/anchors.json
```

## Tests

```bash
node --test verify-xrpl-anchor.test.mjs
```

The suite recomputes both Merkle roots and every inclusion proof, and checks that tampered leaves, roots, proofs, memos, unvalidated transactions, failed results, and a signing account other than the pinned issuer all fail closed.

## What verification proves

Verification recomputes the dual roots from the published leaf records, checks every inclusion proof, and confirms that the validated XRPL transaction was signed by the pinned QSG Proof Anchor issuer and commits to those same roots, epoch, leaf count, and timestamp.

It does not replace an independent review of the software itself. It lets a buyer, auditor, or automated agent confirm that a published artifact digest is the one committed in the anchored epoch, before that artifact is trusted.

QSG publishes its release-signing public keys and download verification instructions at [quorumsealgroup.com/keys](https://quorumsealgroup.com/keys/).

## Zero telemetry

The verifier sends no analytics and contacts no Quorum Seal Group service. The only network request it can make is an optional `tx` lookup to a public XRPL RPC when `--tx` is supplied. `--tx-json` verifies a saved transaction with no network access.

## License

MIT License. Copyright (c) 2026 Quorum Seal Group. See [LICENSE](LICENSE).
