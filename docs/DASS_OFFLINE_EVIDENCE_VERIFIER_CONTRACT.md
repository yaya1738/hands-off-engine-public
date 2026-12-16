# DASS Offline Evidence Verifier Contract

**Status:** implemented experimental verifier contract; not a DASS qualification. The public verifier validates exported evidence against separately provisioned trust; it does not produce or independently witness runtime evidence.

## Purpose

Define a small, independently runnable verifier for an exported DASS witness bundle. The verifier must run offline, require no GitHub/Supabase credentials, make no network calls, and never authorize execution. It validates evidence already obtained from the witness; it does not replace the independent witness or prove that the producer was honestly governed.

## Trust inputs

The operator supplies an explicit trust file containing:

- trust protocol identifier `hands-off-engine.dass-witness.trust.v1` and policy identifier;
- expected producer source revision and runtime identity, where the qualification policy requires pinning;
- Ed25519 public keys and key IDs for exactly three independently provisioned signer roles: producer, witness, and export;
- the single pinned witness public key and key ID used for both the schedule-anchor signature and every receipt signature, with distinct protocol domain separators;
- allowed cadence, lateness, maximum inter-sample gap, minimum sample count, minimum elapsed duration, and checkpoint freshness/expiry limits.

Policy numeric fields must be actual JSON integers (booleans, numeric strings, and fractional values are rejected); policy bounds must be validated before temporal arithmetic. DASS qualification has a non-weakenable floor of at least 15 independently witnessed observations spanning at least 600 seconds. An external trust policy may require more, but cannot lower either minimum. Trust inputs must be provisioned independently of the evidence bundle. A public key or policy embedded only in the bundle is untrusted. Key rotation requires an independently authenticated trust-file update; a bundle cannot rotate its own trust root.

## Required verification order

1. **Input hygiene:** enforce bounded file size, strict UTF-8, reject duplicate JSON object keys, reject non-integer numeric values, reject non-finite values, and reject invalid Unicode scalar values.
2. **Canonicalization:** reproduce the protocol's canonical JSON byte representation exactly. Do not verify signatures over reserialized data until canonicalization has been checked against cross-language golden vectors.
3. **Export signature:** verify the export envelope's Ed25519 signature using the externally pinned export key and the protocol-specific domain separator.
4. **Digest binding:** recompute the canonical rows digest and canonical anchor digest; compare both with signed metadata.
5. **Witness anchor signature:** verify the schedule-anchor signature using the single externally pinned witness key and its anchor-specific domain separator. Verify every receipt signature using that same pinned witness key and the distinct receipt-specific domain separator. Check the witness key ID against both the anchor and export metadata bindings. Do not model anchor and receipt signing as separate signer roles or require separate witness keys. Enforce protocol, policy, cadence, lateness, runtime, observation, run, revision, and guard-generation bindings. The anchor and every signed payload must encode `guard_generation` as a nonnegative JSON integer; booleans, numeric strings, fractional values, and negative values are invalid.
6. **Row integrity:** require contiguous sequence numbers beginning at one; ensure every row, payload, and witness receipt binds to the same runtime and anchor; recompute each sample digest; verify producer signatures with the separately pinned producer key and witness receipt signatures with the pinned witness key.
7. **Chain integrity:** verify previous-sample digest linkage, sample identity, and no gaps, duplicates, or forks. Do not infer missing records from a final sequence number.
8. **Temporal policy:** use witness receipt timestamps, not producer timestamps, to calculate elapsed duration and inter-receipt gaps. Enforce the pinned schedule, allowed lateness, maximum gap, minimum count, minimum elapsed duration, and freshness limits.
9. **Result:** emit a machine-readable report with staged checks for input hygiene, trust and policy, cryptographic bindings, row and chain integrity, and temporal qualification. Each check is PASS, FAIL, or INCONCLUSIVE; after a failure, later stages remain INCONCLUSIVE. Include the evidence digest and verifier version. Overall status is PASS only if every mandatory check passes.

## Fail-closed rules

- Missing keys, missing rows, unknown key IDs, unsupported protocol versions, invalid signatures, digest mismatch, replay, duplicate sequence, fork, policy mismatch, stale evidence, or malformed input must never produce PASS.
- A verifier must distinguish cryptographic validity from policy qualification. A valid signature alone is not DASS.
- A bundle cannot establish that the producer process was autonomous, that an execution was authorized, or that the runtime remained continuously alive unless those claims are independently evidenced and checked by the policy.
- No private signing key, service-role credential, GitHub token, trading credential, or other secret belongs in the bundle or public verifier repository.

## Negative-test matrix

The implementation is incomplete until tests demonstrate rejection of:

- one-bit changes to metadata, anchor, payload, receipt, and row bytes;
- wrong key, wrong key ID, wrong domain separator, and signature substitution;
- duplicate JSON keys, invalid UTF-8, non-integer numbers, oversized input, and invalid Unicode;
- reordered, missing, duplicated, replayed, forked, and discontinuous samples;
- altered previous digest, sample ID, runtime ID, anchor ID, source revision, policy ID, or guard generation;
- producer timestamps that appear regular while independent witness receipt timestamps violate cadence;
- insufficient sample count, insufficient elapsed duration, excessive gap/lateness, and stale checkpoint;
- trust-root or policy changes supplied only by the evidence bundle.

## Reproducibility and independence

- Publish deterministic, non-sensitive golden vectors for canonical JSON, signatures, and digest calculations.
- Run the same vectors in at least two independent implementations.
- Pin verifier release/version and record the verifier source-file SHA-256 in every report.
- The verifier must work with networking disabled and a clean environment.
- A separate witness trust domain must retrieve/validate producer evidence. This offline verifier consumes the resulting signed export; it must not be presented as independent witness retrieval.

## Scope boundary

This repository is the sanitized public interface. It may contain the verifier implementation, protocol documentation, synthetic fixtures, and public CI tests. It must not contain private runtime code, personal data, operational credentials, financial state, or execution authority. Public CI validates only the public verifier and synthetic fixtures; it does not validate private producer or Edge Function source.

## DASS acceptance boundary

DASS remains unqualified until the real governed runtime has produced a sustained observation meeting the pinned policy, an independently administered witness has accepted and sealed the evidence, and this offline verifier independently validates the exported evidence. Unit tests, static source checks, successful CI, or a signed but policy-incomplete bundle are not substitutes.
