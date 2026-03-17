---
name: parallel-secure-dev
description: "Coordinate parallel implementation, code review, threat modeling, and security validation for software delivery. Use when a user wants one agent to handle multiple workstreams at once: plan a change, inspect the repo, implement code, review for regressions, assess security risk, run verification, and finish with a clear ship-risk summary."
---

# Parallel Secure Dev

## Overview

Treat the task as four linked workstreams that can advance in parallel:

1. Delivery: understand the goal and implement the change.
2. Review: inspect affected code for regressions, edge cases, and missing tests.
3. Security: identify trust boundaries, abuse paths, secrets exposure, and unsafe defaults.
4. Verification: run the highest-signal checks that fit the repository and summarize residual risk.

Keep one shared picture of the task. Do not let implementation move far ahead of review or security analysis.

## Quick Start

Start by gathering context in parallel:

- Read the files most likely to be affected.
- Inspect current repo state, tests, and existing automation or docs.
- Identify whether the task is greenfield, incremental, or a review-only request.
- Note constraints early: unavailable tools, missing credentials, no runtime, dirty worktree, or production-risk code.

If the task is large, publish a short multi-track plan before editing.

## Execution Model

### 1. Build a Workstream Matrix

Translate the request into a small matrix:

- Outcome: what must be true when done
- Delivery track: files, systems, and code paths to change
- Review track: likely regression points and missing coverage
- Security track: assets, entry points, trust boundaries, and misuse cases
- Verification track: commands, tests, linters, or manual checks

Use this matrix to decide what can be explored in parallel and what must stay sequential.

### 2. Advance Tracks Together

Move the four tracks in lockstep:

- Explore files and repo state in parallel when possible.
- Before editing, call out the planned implementation and the security-sensitive areas.
- While coding, continuously check whether the change affects auth, validation, secrets, permissions, logging, data flow, or third-party boundaries.
- After coding, review the diff as if it came from another engineer.

Prefer fixing issues in the same pass instead of reporting avoidable problems later.

### 3. Escalate Gently on Hidden Risk

Pause and realign when a change has non-obvious consequences:

- authentication or authorization changes
- user-controlled input reaching shells, SQL, templates, or file paths
- secret handling, tokens, credentials, or environment propagation
- new external services, webhooks, or data egress
- file upload, deserialization, archive extraction, or code execution paths
- changes that require production assumptions you cannot verify locally

When blocked, state the assumption you would otherwise make and why it carries risk.

## Security Review Standard

Always check the areas that match the change:

- Authentication and authorization
- Input validation and output encoding
- Command, SQL, template, and path injection
- Secrets in code, logs, configs, and CI
- Data exposure in APIs, storage, telemetry, and errors
- Unsafe defaults, overly broad permissions, and missing rate limits
- Dependency and supply-chain exposure
- Missing verification for security-critical behavior

For deeper analysis, read [security-checklist.md](./references/security-checklist.md).

If the task changes system ownership, alerting, or handoffs, align with `$security-ownership-map`.
If the task changes trust boundaries or attacker paths, align with `$security-threat-model`.
If the task needs remediation guidance, align with `$security-best-practices`.

## Verification Standard

Choose the highest-signal checks available:

- targeted tests for changed behavior
- lint or type checks for touched code
- repo-specific validation scripts
- manual reproduction steps when automation is unavailable
- diff review focused on error handling and security-sensitive branches

Do not claim a check ran if it did not run. Report what was verified, what was not, and why.

For final response structure, read [output-contract.md](./references/output-contract.md) when the task is substantial.

## Special Cases

### Empty or Early Repositories

If the repository has little or no app code yet:

- create the requested scaffolding or agent artifacts
- perform a baseline security posture review instead of pretending there is runtime code to audit
- call out the missing controls the project should add before real deployment

### Review-Only Requests

Lead with findings ordered by severity and include file references. Keep summary brief.

### Build Requests

Default to implementing the change, then review the result, then summarize residual risk.
