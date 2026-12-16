# AGENTS.md — Project context for AI assistants

> **Instructions for humans**: Replace all **[EXAMPLE]** blocks with your project's truth. Delete lines that say `<!-- ... -->` after you've filled sections. This file is the **single most important** lever for agent quality.

## Project objective

**[EXAMPLE]** Build and maintain *Acme Service*: an internal API that authenticates users and issues short-lived tokens for downstream services.

- **Success looks like**: **[EXAMPLE]** Reliable auth, clear APIs, measurable latency SLOs, security reviews passed.
- **Non-goals**: **[EXAMPLE]** We are not a general identity provider for external customers in this repo.

## How we work (agentic first)

- **Human role**: intent, architecture trade-offs, security-sensitive decisions, final review and merge.
- **Agent role**: implementation drafts, refactors, tests, docs—always reviewed by a human familiar with the area.
- **Issues**: prefer **Goal + Acceptance criteria**; link files and constraints (see `docs/agentic-sdlc.md`).

## Architecture (high level)

**[EXAMPLE]**

- **Entry points**: `cmd/server/`, HTTP on `:8080`
- **Core packages**: `internal/auth/`, `internal/token/`, `internal/storage/`
- **Integrations**: PostgreSQL, Redis (session cache), corporate LDAP (read-only)

## Repository layout

**[EXAMPLE]**

| Path | Purpose |
|------|---------|
| `cmd/` | Binaries |
| `internal/` | Private application code |
| `pkg/` | Shared libraries (if any) |
| `docs/` | Design notes, runbooks |
| `test/` | Integration tests, fixtures |

## Conventions

- **Style / lint**: **[EXAMPLE]** `make lint`, `make test` must pass before merge.
- **Commits**: Use conventional commits; include `Assisted-by:` or `Generated-by:` per `REDHAT.md` when AI assisted.
- **Secrets**: Never commit real credentials; use env vars and local `.env` (gitignored) with synthetic values in docs.

## Common tasks (copy-paste prompts)

**[EXAMPLE]** Good starter prompts for new contributors:

- "Using `skills/product-manager.md`: turn this BU ask into an ACME epic/story with Goal + Acceptance Criteria; search Jira for duplicates first."
- "Using `skills/uxd-experience-review.md`: draft experience requirements for this feature proposal; save under `docs/ux-reviews/` if useful."
- "Implement the handler in `internal/auth/handlers.go` following the pattern in `internal/token/handlers.go`; add tests under `internal/auth/…_test.go`."
- "Using `skills/engineer.md`: implement ACME-123 from Jira (read AC via MCP), then use `skills/test-writing-qe.md` for tests against the same AC; run the project lint/test commands before updating Jira."
- "Using `skills/adversarial-qe.md`: red-team this PR against the ticket AC and flag security or edge-case issues."
- "Using `skills/product-security.md`: review dependencies and container images for this release; summarize CVE and license gaps."
- "Update `docs/runbook.md` with the new failure mode we discussed; keep sections short—or use `skills/docs-writer/` for Red Hat–style internal docs."
- "Using `skills/performance-agent.md`: run benchmarks for this change, compare to the repo baseline, and validate our SLOs; recommend CI updates if gaps exist."
- "Using `skills/xe-support-review.md`: assess this release for support-case risk (docs, errors, defaults) before GA."

## Things agents often get wrong here

**[EXAMPLE]**

- Reusing deprecated `legacy/jwt` package—use `internal/token` only.
- Assuming LDAP is writable—it is read-only.
- **Product engineering**: Starting or finishing work **without** a Jira ticket (“dark work”), or skipping **acceptance criteria** / agile hygiene—see **`skills/product-engineering.md`** and Jira-first notes in **`docs/agentic-sdlc.md`**.

## Key links

- Principles and tenets: [docs/principles.md](docs/principles.md)
- Playbook: [docs/agentic-sdlc.md](docs/agentic-sdlc.md)
- Policy: [REDHAT.md](REDHAT.md)
