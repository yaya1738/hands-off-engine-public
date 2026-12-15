# Public validation mirror: sanitized observability components

This directory slice is mirrored from the private Hands-Off Engine observability implementation solely for public, non-authorizing unit validation.

- Tests use synthetic fixtures and fake HTTP responses.
- No personal ledger, account observations, repository secrets, billing token, or runtime state is included.
- The billing collector is tested only with synthetic payloads; the workflow never configures or accesses a billing credential.
- The collectors are read-only. The CI workflow has `contents: read` and runs unit tests only.
- This public mirror is not a deployment and does not establish DASS.

Source implementation: private repository PR #669, branch `observability/universal-ledger-v1`.


## Validator hardening

The ledger validator scans the complete observation record (not only `value`) for credential-bearing field names and common credential formats, and enforces a maximum JSON nesting depth of 12, 4,096 nodes, 4,096 characters per string, and 16 KiB for the serialized value. This is defense in depth, not a guarantee that arbitrary free text can never contain a secret; collectors must continue to use explicit field allowlists and synthetic tests. The hash chain is tamper-evident against accidental edits, not authenticated against an actor able to rewrite the complete ledger.
