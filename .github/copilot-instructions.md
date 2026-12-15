# Littledog Industries — Copilot Code Review Instructions

Org baseline for `littledog-inds/.github` workflows, automation scripts, and issue/PR hygiene across `littledog-inds`.

## Review Focus (High Signal Only)

- Flag concrete security, privilege-escalation, supply-chain, data-integrity, and runtime correctness bugs.
- Skip style/formatting nitpicks already enforced by `actionlint`, `zizmor`, and unit tests (`node --test`).
- Never recommend unpinned actions, broad token scopes, or external runtime dependencies.

## GitHub Actions Supply-Chain & Secrets

- **Immutable SHA pinning:** Every remote Action (`owner/repo@<sha>`) and remote reusable workflow (`owner/repo/.github/workflows/<name>.yml@<sha>`) MUST pin a full 40-char commit SHA with a version comment (`# v7.0.1`). Flag mutable tags (`@v4`, `@main`) and short SHAs. Local calls (`./.github/workflows/...`) are exempt because they inherit the caller commit.
- **No `secrets: inherit`:** Forbid `secrets: inherit` on `workflow_call` callers. Pass only explicitly declared secrets and never forward secrets to untrusted forks.
- **Pinned tool downloads:** Any binary fetched in `run:` (e.g., `actionlint`, `zizmor`) must pin an exact version and verify its SHA-256 checksum before execution.

## Permissions, Timeouts & Checkout Hygiene

- **Least privilege:** Set minimal top-level `permissions: {}` (or `contents: read` when all jobs need read-only checkout) and declare write scopes only on the specific job that needs them.
- **Explicit timeouts:** Every runner job (`runs-on:`) MUST declare `timeout-minutes` (typically `5`–`15` for lint/test/triage). Do not add `timeout-minutes` to reusable-workflow caller jobs (`jobs.<id>.uses`), which GitHub Actions rejects.
- **Checkout credentials:** Set `persist-credentials: false` on every `actions/checkout` unless a step intentionally pushes with that token.
- **Concurrency:** `pull_request` workflows should isolate PR groups from refs (e.g., `${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}`) with `cancel-in-progress: ${{ github.event_name == 'pull_request' }}` so PR runs never cancel `main` or `merge_group`.

## Privileged Triggers (`pull_request_target` / `workflow_run`)

- **No untrusted execution:** Never check out PR head code, execute PR branch scripts, or run untrusted artifacts while holding elevated tokens or secrets.
- **Trusted-base & same-repo checks:** Gate metadata mutations on trusted base refs (or API-only without checkout) and verify same-repo origin (`pull_request.head.repo.full_name == github.repository` for `pull_request_target`; originating event + `workflow_run.head_repository.full_name` for `workflow_run`).
- **No script injection:** Never interpolate untrusted GitHub contexts (`issue.title`, `issue.body`, `comment.body`, `pull_request.title`, `head.ref`, etc.) inside `run:` via `${{ ... }}`; pass via `env:` and read safely.
- **Static gates:** Workflow changes must pass `actionlint` (`shellcheck`) and `zizmor --offline`. Flag broad or unjustified `# zizmor: ignore[...]` suppressions.

## Taxonomy, PR Linkage & Org Scripts

- **Universal labels (`labels.json`):** Enforce `type:*`, `priority: P0`–`P3`, `effort: S`–`XL`, `status:*`, `triage: needed`, and `outcome:*` (plus optional repo-specific `area:*` labels synced per repo).
- **PR & issue linkage:** Non-exempt PRs must include a closing reference (`Closes #N` / `Fixes #N` / `Resolves #N`) recognized by `pr-lifecycle-ac.mjs`; use `Part of #N` only as a supplemental parent link. Issues should include `## Acceptance Criteria` checkboxes.
- **Zero-dependency org scripts:** `scripts/*.mjs` must use Node.js ESM built-ins only and avoid shell-interpolated subprocess calls.
