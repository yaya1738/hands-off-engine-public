# Public validation mirror: sanitized observability components

This directory slice is mirrored from the private Hands-Off Engine observability implementation solely for public, non-authorizing unit validation.

- Tests use synthetic fixtures and fake HTTP responses.
- No personal ledger, account observations, repository secrets, billing token, or runtime state is included.
- The billing collector is tested only with synthetic payloads; the workflow never configures or accesses a billing credential.
- The collectors are read-only. The CI workflow has `contents: read` and runs unit tests only.
- This public mirror is not a deployment and does not establish DASS.

Source implementation: private repository PR #669, branch `observability/universal-ledger-v1`.
