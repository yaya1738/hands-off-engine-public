# DASS v2 signed-export wire contract

**Status:** implemented by the public offline verifier; byte-for-byte interoperability with the private v2 exporter remains unproven.

This document records the existing private exporter shape. It is not permission to alter signed objects after signing, and it does not claim that any synthetic fixture is real witness evidence.

## Signer topology

There are exactly three independently provisioned Ed25519 public keys:

| Role | Signed object | Domain separator |
|---|---|---|
| Producer | Each heartbeat payload | `hands-off-engine:dass-witness:producer:v2\n` |
| Witness | Schedule anchor | `hands-off-engine:dass-witness:schedule-anchor:v2\n` |
| Witness | Each receipt | `hands-off-engine:dass-witness:receipt:v2\n` |
| Export | Export metadata | `hands-off-engine:dass-witness:export:v1\n` |

The witness uses one key identity for both anchor and receipt signatures. Domain separation prevents cross-protocol signature reuse; it does not create a fourth signer role. Trust configuration pins producer, witness, and export public keys separately. The expected witness key ID is checked against both the anchor's `witness_key_id` and export metadata's `anchor_key_id`.

## Signed export envelope

The document has exactly these top-level concepts:

- `metadata`: signed export metadata.
- `rows`: complete ordered snapshot rows.
- `signature`: export signature over the export domain separator plus canonical JSON metadata.

Metadata binds export protocol/ID/key ID, anchor ID and envelope/signature/key ID/digest, snapshot ID/time, runtime ID, observation ID, policy ID, schedule anchor, sample count, first/last sequence, first/last witness timestamps, chain head digest, and canonical rows digest. `snapshot_at` must use the verifier's canonical UTC timestamp format and must be no earlier than the latest row `accepted_at` in the exported database snapshot. This compares timestamps from the same database clock; it does not require the snapshot time to follow the client-supplied signed `witness_timestamp`, which may differ within the separately enforced 120-second acceptance window.

The private v2 metadata does **not** duplicate `source_revision` or `producer_key_id`; source revision is pinned in external trust and bound to the witness-signed anchor and every producer-signed payload. The exact metadata key set is: `export_protocol`, `export_id`, `export_key_id`, `anchor_id`, `anchor_envelope`, `anchor_signature`, `anchor_key_id`, `anchor_sha256`, `snapshot_id`, `snapshot_at`, `runtime_id`, `observation_id`, `policy_id`, `schedule_anchor`, `sample_count`, `first_sequence`, `last_sequence`, `first_witness_timestamp`, `last_witness_timestamp`, `head_sample_sha256`, and `rows_sha256`. No additional metadata fields are permitted.

## Schedule anchor

The witness-signed anchor binds: protocol, anchor ID, runtime ID, observation ID, policy ID, run ID, source revision, guard generation, schedule anchor, interval, maximum lateness, witness creation time, and witness key ID.

The verifier must check the anchor signature and independently pin its key ID, then bind all applicable anchor values to metadata and every row/payload. The current private v2 schedule policy is 45-second cadence with a 5-second maximum lateness.

## Row and receipt shape

Each row includes: `id`, `runtime_id`, `sequence`, `sample_id`, `sample_sha256`, `previous_sample_sha256`, `payload`, `producer_signature`, `receipt`, `witness_signature`, `accepted_at`, `observation_id`, `policy_id`, `schedule_anchor`, and `anchor_id`.

The producer-signed payload binds exactly `protocol`, `runtime_id`, `sequence`, `guard_generation`, `run_id`, `source_revision`, `sample_id`, `previous_sample_sha256`, `producer_timestamp`, `observation_id`, `policy_id`, `schedule_anchor`, and `anchor_id`. It does not contain `producer_key_id`. The producer ingestion contract requires `sample_id` to equal the exact string `${run_id}:${runtime_id}:${sequence}`; `run_id` is a positive decimal integer string, `runtime_id` is the pinned 32-character lowercase hexadecimal runtime identifier, and `sequence` is a positive safe integer. The exporter must preserve this producer-signed value unchanged; it must not derive, normalize, or rewrite `sample_id` after signing.

The witness-signed receipt binds exactly `accepted`, `sequence`, `sample_sha256`, `sample_id`, `runtime_id`, `witness_record_id`, `observation_id`, `policy_id`, `schedule_anchor`, `anchor_id`, and `witness_timestamp`. The witness record ID must equal the row's `id`. The receipt includes `anchor_id` and it must match the row and anchor. It does not contain a separate `run_id` or `witness_key_id`; do not synthesize either field. Do not synthesize fields. The row-level `accepted_at` is a database timestamp and must be timezone-aware and within 120 seconds of the signed `witness_timestamp` (the current private verifier's acceptance rule).

## Required independent verification

1. Strict bounded JSON parsing, duplicate-key rejection, UTF-8 and canonical integer-only domain; enforce exact top-level, metadata, anchor, row, payload, and receipt field sets.
2. Verify export signature against the separately pinned export key and expected export key ID.
3. Recompute canonical rows and anchor digests; verify the witness anchor signature.
4. Bind runtime, observation, policy, anchor, schedule, run, source revision, guard generation, and signer identities.
5. For every row, verify exact sequence continuity, `row.id == receipt.witness_record_id`, row/payload identity, predecessor chain, canonical payload digest, producer signature, exact receipt fields, witness receipt signature, and `accepted_at` proximity to `witness_timestamp` (maximum 120 seconds).
6. Enforce the pinned schedule window, strictly increasing witness timestamps, maximum cadence gap, complete snapshot count/range/head, at least 15 samples spanning at least 600 seconds, and evidence freshness.
7. Return a machine-readable verification result with execution authorization explicitly false. Witness observation qualification must remain distinct from overall Factory DASS qualification.

## Compatibility rule

A post-export adapter may not add, rename, or fabricate fields that were not covered by the original producer/witness/export signatures. The public verifier must consume the signed v2 wire shape unchanged. Any future schema change requires a new explicit protocol version and coordinated signer changes.

## Acceptance fixture

The compatibility test fixture must be generated from the private exporter implementation using ephemeral keys and fabricated runtime/observation identifiers and timestamps. The exact serialized fixture must be passed unchanged to the public verifier with separately provisioned synthetic trust. No real keys, private runtime state, user identifiers, financial records, or operational credentials may enter the public repository.
