# Security Checklist

Use this checklist when the change touches request handling, credentials, storage, integrations, or deployment.

## Trust Boundaries

- List who can call the system and from where.
- Note each boundary crossing: browser to server, server to DB, server to third party, job runner to storage.
- Mark any new privileged component or token.

## Input and Execution Risk

- Check whether user input reaches shells, SQL, templates, regex, filesystem paths, or URL fetches.
- Check upload, archive extraction, parsing, and deserialization paths.
- Check whether error messages leak internals.

## Access Control

- Verify default deny for privileged actions.
- Confirm object-level authorization, not only route-level checks.
- Check multi-tenant or per-user data scoping.

## Data Handling

- Identify sensitive data: tokens, credentials, personal data, financial data, internal IDs.
- Verify storage, logging, telemetry, and cache behavior.
- Check retention and deletion behavior if relevant.

## Operational Controls

- Look for rate limiting, retry limits, lockouts, backoff, and abuse throttling.
- Check auditability for important security events.
- Confirm secrets come from environment or a secret manager, not source control.

## Verification

- Add or run at least one check that would fail if the most likely security regression is present.
- If no automated check exists, describe a manual reproduction path and the residual risk.
