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
