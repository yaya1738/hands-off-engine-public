# Hands-Off Engine — Public Interface

This repository is the deliberately minimal public-facing surface of Hands-Off Engine.

## Scope

- Public documentation and contribution guidance.
- Low-permission GitHub Actions workflows for repository hygiene and secret scanning.
- No production runtime, personal data, financial state, credentials, API tokens, private keys, or execution authority.

The operational engine and its private configuration are maintained separately in private repositories and controlled environments. This repository is not a deployable engine and must never be used to authorize financial or other sensitive actions.

## Development

Changes are checked by the **Public repository hygiene** workflow. A separate **Public secret scan** checks all reachable Git history on pushes and pull requests and runs weekly. Keep contributions limited to material intended for unrestricted public release.

## Security

Please do not submit secrets, personal information, wallet/account identifiers, financial records, private runtime configuration, or sensitive operational details. See [SECURITY.md](SECURITY.md).

## DASS witness bundle verification (experimental)

The public offline verifier is a **non-authorizing evidence checker**. A successful
result means only that a supplied export is internally consistent with the
separately supplied trust configuration and policy. It does not start, supervise,
or attest to a production runtime, and it cannot authorize execution.

Requirements: Python 3.12+ and the `cryptography` package.

```sh
python -m pip install cryptography
python tools/dass_offline_verifier.py --bundle witness-export.json --trust trust-policy.json
```

The bundle and trust file are separate inputs. The trust file must be obtained
through an independently controlled, authenticated channel; do not accept keys,
runtime identity, source revision, or policy copied solely from the bundle being
verified. In particular, pin `runtime_id`, the exact 40-character Git source
revision, export/anchor/producer public keys and their key IDs, and the temporal
policy. The pinned source revision must also match the witness-signed schedule
anchor. Protect and review trust-file changes independently of evidence exports.

The verifier enforces signature domains, receipt acceptance and bindings,
sequence/hash-chain continuity, schedule cadence/lateness, a non-weakenable
minimum of 15 observations spanning at least 600 seconds (trust may strengthen
this floor), evidence freshness, JSON size/depth/node bounds, and integer-only
canonical JSON. It returns a machine-readable PASS/FAIL report and
always sets `authorizes_execution` to `false`.

The unit tests use ephemeral synthetic keys and fabricated timestamps to test
the protocol implementation. **They are not real witness receipts or DASS
demonstration evidence.** DASS requires a genuinely running governed runtime,
independent witness receipts over the required sustained interval, a separately
provisioned trust file, and successful verification of the resulting real export.
