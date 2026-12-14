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


## Portable runtime-scope auditor

`tools/scope_audit.py` is a project-agnostic, standard-library tool for checking
whether an explicitly declared source/runtime boundary is complete and internally
consistent. It does not execute application code or modify the audited tree.

Copy `examples/scope.example.json` into the repository being audited and adjust
its relative paths. Then run:

```sh
python tools/scope_audit.py --scope path/to/scope.json
```

The command audits Git-tracked paths. It fails closed when required paths are
missing, operational files remain unclassified, active Python files import
quarantined modules, Python syntax cannot be parsed, or the configured coverage
target is not met. The report is JSON and is suitable for CI consumption.

The example manifest is illustrative only. A passing report is a static
classification/import check; it is not proof of runtime liveness, authorization,
security, or production readiness.
