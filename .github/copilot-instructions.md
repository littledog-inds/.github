# Littledog Industries — Copilot Code Review Instructions

These instructions apply to `littledog-inds/.github` and serve as the organization baseline for GitHub Actions workflows, repository automation, and issue/PR hygiene across `littledog-inds`.

## Review Focus (High Signal Only)

- Prioritize concrete security, privilege-escalation, supply-chain, data-integrity, and runtime correctness bugs.
- Skip style, formatting, or lint nitpicks already enforced by `actionlint`, `zizmor`, and unit tests (`node --test`).
- Do not suggest adding unpinned actions, broad token scopes, or third-party runtime dependencies.

## GitHub Actions Supply-Chain & Secrets

- **Immutable SHA pinning:** Every third-party Action (`uses: owner/repo@<sha>`) and every reusable workflow (`uses: littledog-inds/.github/.github/workflows/<name>.yml@<sha>`) MUST be pinned to a full 40-character commit SHA with a trailing version comment (for example, `# v7.0.1`). Flag mutable tags (`@v4`, `@main`, `@latest`) and short SHAs.
- **No `secrets: inherit`:** Forbid `secrets: inherit` on `workflow_call` callers. Pass only explicitly declared secrets to reusable workflows, and ensure callers never forward secrets to untrusted forks.
- **Pinned tool downloads:** Any binary downloaded in a `run:` step (such as `actionlint` or `zizmor`) must pin an exact version and verify its SHA-256 checksum before execution.

## Permissions, Timeouts & Checkout Hygiene

- **Least-privilege permissions:** Require minimal top-level `permissions: {}` (or `contents: read` when every job needs read-only checkout) and declare write scopes strictly on the specific job that requires them. Flag top-level `write-all` or unnecessary `write` scopes.
- **Explicit job timeouts:** Every job MUST specify `timeout-minutes` appropriate to its workload (typically `5`–`15` for lint/test/triage jobs) to prevent hung runners from consuming minutes or holding concurrency slots.
- **Checkout credentials:** Every `actions/checkout` step MUST set `persist-credentials: false` unless a subsequent step explicitly pushes with that token (in which case flag if a scoped credential helper or least-privilege token should be used instead).
- **Concurrency:** Workflows triggered by `pull_request` should define a `concurrency` group with `cancel-in-progress: ${{ github.event_name == 'pull_request' }}` (never cancel `push` to `main` or `merge_group` runs).

## Privileged Trigger Guards (`pull_request_target` / `workflow_run`)

- **No untrusted head execution:** Workflows using `pull_request_target` or `workflow_run` MUST NEVER check out untrusted PR head code, execute scripts/binaries from PR branches, or run downloaded untrusted artifacts while holding elevated tokens or secrets.
- **Same-repo / trusted-base verification:** When `pull_request_target` operates on metadata (labels, milestones, AC checkoff), verify it gates on trusted refs/base checkout only (or uses GitHub API without checkout) and validates same-repo PRs (`head.repo.full_name == github.repository`) before mutating state.
- **Script injection prevention:** Never interpolate untrusted GitHub contexts (`github.event.issue.title`, `github.event.issue.body`, `github.event.comment.body`, `github.event.pull_request.title`, `github.event.pull_request.head.ref`, etc.) directly inside `run:` blocks via `${{ ... }}`. Pass them through `env:` variables and quote them properly in shell or read `process.env` in Node.js.
- **Required static gates:** Workflow changes must pass both `actionlint` (including `shellcheck` on `run:` scripts) and `zizmor --offline` with zero unsuppressed findings. Flag new `# zizmor: ignore[...]` suppressions lacking a clear, narrow security justification.

## Organization Taxonomy & PR / Issue Hygiene

- **Universal labels (`labels.json`):** Maintain consistent label namespaces across repos:
  - `type:*` (`type: bug`, `type: feature`, `type: perf`, `type: tooling`, `type: docs`, `type: chore`)
  - `area:*` (repo-specific area labels)
  - `priority:*` (`priority: P0` through `priority: P3`)
  - `effort:*` (`effort: S`, `effort: M`, `effort: L`, `effort: XL`)
  - Lifecycle/outcome labels (`status:*`, `triage: needed`, `outcome:*`)
- **PR & issue linkage:** Non-trivial PRs should link their tracking issue with `Closes #N` (or `Part of #N` for phased work), and issues should include a `## Acceptance Criteria` checklist so org PR lifecycle gates (`pr-ac-gate-reusable.yml` / `pr-ac-checkoff-reusable.yml`) can evaluate and check them off accurately.
- **Zero external runtime dependencies in org scripts:** Automation scripts under `scripts/*.mjs` run on Node.js ESM using built-in modules only; flag added third-party packages or shell-interpolated `gh`/git invocations.
