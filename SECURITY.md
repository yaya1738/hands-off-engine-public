# Security Policy

## Scope

This public repository contains only public-facing documentation and repository hygiene automation. It is not the production Hands-Off Engine runtime.

## Reporting

Do not open a public issue or pull request containing credentials, personal information, account identifiers, financial records, private keys, tokens, or other sensitive data.

For a suspected exposure, contact the repository owner through a private channel and include only enough information to locate the issue. Do not reproduce the secret in the report.

## Operational boundary

- No secrets or personal/financial state belong in this repository.
- No workflow in this repository may deploy to production, access private runtime data, or execute financial actions.
- Any future workflow permission expansion or external action dependency requires a separate security review.
