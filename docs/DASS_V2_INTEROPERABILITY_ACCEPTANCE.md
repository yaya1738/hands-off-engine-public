# DASS v2 exporter interoperability acceptance

**Purpose:** establish whether the public offline verifier accepts the exact serialized bytes emitted by an authentic v2 exporter. This is a wire-compatibility gate only; it is not DASS qualification.

## Safety boundary

- Perform export generation only in an authorized, isolated environment.
- Use newly generated, ephemeral Ed25519 keys for producer, witness, and export roles. The witness role uses the same ephemeral key for the schedule anchor and receipts, with the protocol's distinct domain separators.
- Use fabricated runtime, observation, policy/run, sample, and record identifiers, plus fabricated timestamps. Do not use real operational evidence.
- Keep all private keys and the separate trust file outside this repository and outside the export bundle.
- Do not copy private exporter source, runtime state, credentials, real identifiers, financial records, or operational evidence into this public repository.
- Do not use private GitHub Actions or workflows. This procedure is local/offline and does not require either.

## Acceptance procedure

1. Generate a complete v2 export using the actual exporter implementation and the synthetic inputs above. The export must satisfy the documented wire contract, including the 15-sample / 600-second minimum and the pinned schedule policy.
2. Preserve the exact serialized export file as emitted. Do not parse and rewrite it, normalize whitespace, reorder keys, add fields, or patch any signed object after signing.
3. Provision a separate synthetic trust file out-of-band. Pin the corresponding public keys and key IDs, runtime identity, source revision, and policy. Confirm that the trust file is not embedded in the bundle.
4. Compute and record the SHA-256 of the raw export file before transfer. Transfer the file through an approved secure channel, then recompute the raw-file SHA-256. The hashes must match. Keep this hash in the private test record; do not publish the artifact or trust file.
5. Run the public verifier in an offline environment with the separately provisioned trust file:

   `python tools/dass_offline_verifier.py --bundle /path/to/bundle.json --trust /path/to/trust.json`

6. Retain the verifier's JSON report and the private test record. Confirm:
   - process exit code is zero and report `status` is `PASS`;
   - every mandatory staged check is `PASS`;
   - `authorizes_execution` is exactly `false`;
   - reported `sample_count` is at least 15 and `elapsed_seconds` is at least 600;
   - the report's evidence digest and rows digest are recorded, along with verifier version and source digest;
   - the raw-file transfer hashes match.

## Failure handling

Any signature, digest, field-set, identity, trust, chain, cadence, lateness, freshness, or qualification failure is a failed interoperability attempt. Preserve the failing report and error code privately. Do not weaken trust policy, rewrite signed bytes, relax the DASS minimums, or create a synthetic post-export adapter to make the artifact pass. If the actual exporter and public verifier disagree, document the exact mismatch and make a coordinated protocol-versioned correction; never silently mutate the signed wire shape.

## What a pass proves—and does not prove

A pass demonstrates that one authentic exporter-produced, synthetic-data artifact is byte-for-byte compatible with the public verifier under separately provisioned synthetic trust. It does not prove real-world key custody, independent witness administration, honest producer governance, continuously autonomous runtime operation, or overall Factory DASS.

The following remain separate mandatory gates:

1. Independent review of signer provisioning, trust-root custody, and witness administration.
2. At least 15 independently witnessed samples spanning at least 600 seconds from the governed runtime, with freshness and schedule requirements met.
3. Independent review of the sustained evidence and the verifier report.

Public CI and synthetic unit fixtures are not substitutes for any of these gates.
