# littledog-inds/.github

Account-wide GitHub community health files, universal issue label taxonomy, and reusable issue triage workflow.

## What's Included

- **`.github/ISSUE_TEMPLATE/` & `.github/pull_request_template.md`** — Inherited automatically by any public repo under `littledog-inds` that does not define its own templates.
- **`.github/workflows/triage-reusable.yml`** — Reusable workflow that keeps `triage: needed` on any open issue missing a `priority: *` or `effort: *` label (or an open milestone when the repository has open milestones) and removes it once satisfied.
- **`.github/workflows/issue-hygiene-reusable.yml` & `scripts/issue-hygiene.mjs`** — Layer 1 zero-cost deterministic GitHub Action: performs non-destructive detection of personal home-directory usernames (`/Users/<user>`, `/home/<user>`, `C:\Users\<user>`) on authorized maintainer issues/comments and posts/updates a warning comment advising manual redaction (avoiding unconditional body overwrites; redact diagnostics client-side before posting whenever disclosure must be prevented), auto-moderates high-confidence malware/ClickFix spam comments from untrusted accounts (deleting comments, falling back to GraphQL `minimizeComment(classifier: SPAM)` on 403/422, and auto-locking repeated spam raids with a redacted audit note), infers existing `area:*` labels from diagnostic blocks, and flags likely duplicate open issues. Pass the immutable 40-char commit SHA as `helper_ref`.
- **`.github/workflows/ai-triage-reusable.yml` & `scripts/ai-triage.mjs`** — Layer 2 zero-secret automated AI triage via **GitHub Models** (`models: read` + `${{ github.token }}`): inspects compact repo context read-only, redacts personal paths before inference and before posting, scores ICE deterministically with higher default priority floors for `type: bug` (`P1` for `impact >= 3`, `P2` for `impact <= 2`) and `github-actions[bot]` Fuzz Monkey / QAos Monkey issues (`P0` when `is_p0` is true and `impact >= 4`, otherwise minimum `P1`, routed to the active release milestone), applies validated `type:*`, `area:*`, `priority:*`, `effort:*` labels, milestone, and owner/maintainer assignee, upserts an attributed `<!-- hm-gh-models-triage -->` comment, and removes `triage: needed` once satisfied. Supports `trigger_mode: opened`, `command` (`/triage` re-runs; callers must gate on maintainer `author_association` and pass `comment_id`), and `sweep` (bounded via `max_sweep_issues`, default `5`, clamped `1..10`) to safely triage open `triage: needed` issues authored by `OWNER`, trusted `MEMBER`, or `github-actions[bot]` without overwriting existing exclusive labels. Pass the immutable 40-char commit SHA as `helper_ref`.
- **`.github/workflows/triage-agentic-template.md`** — Layer 2 deep AI triage template for **GitHub Agentic Workflows (`github/gh-aw` + GitHub Copilot)**: inspects repo code read-only, scores ICE, posts structured root-cause analysis and suggested titles/acceptance criteria in a comment (non-destructive — never overwrites human-authored issue bodies), and explicitly attributes every automated triage comment to GitHub Actions / Copilot.
- **`.github/workflows/pr-ac-gate-reusable.yml` & `scripts/pr-lifecycle-ac.mjs`** — PR lifecycle and independent acceptance-criteria gate (`pull_request`; `contents: read`, `issues: read`, `pull-requests: write`, `models: read`). Exempts configured bot authors and maintainer same-repo release PRs, checks for a same-repo closing issue reference (`Closes`/`Fixes`/`Resolves #N`) and triage completeness (`type:*`, `priority:*`, `effort:*`, open milestone, no `triage: needed`), extracts acceptance-criteria checklist items, redacts personal paths and common secret patterns from the PR diff before inference (review diffs for non-standard credentials before enabling external evaluators on private repos), and evaluates every criterion independently via TypeSafe Jev (optional `typesafe_api_key` secret) with zero-secret GitHub Models fallback. Upserts one attributed `<!-- hm-ac-gate -->` PR comment containing the verdict table and compact SHA-256 criterion-hash metadata (`<!-- hm-ac-gate-data:{...} -->`). Supports `enforce_lifecycle` (default `true`), `enforce_ac` (default `false` for shadow calibration), and `waiver_label` (default `ac: waived`). Pass the immutable 40-char commit SHA as `helper_ref`.
- **`.github/workflows/pr-ac-checkoff-reusable.yml` & `scripts/pr-lifecycle-ac.mjs`** — Post-merge acceptance-criteria checkoff (`pull_request_target` `closed` when merged and same-repo; `actions: read`, `issues: write`, `pull-requests: read`; never checks out PR code). Atomically verifies the `<!-- hm-ac-gate -->` comment body, bot author, and last editor via GraphQL and validates the recorded `runId` against the GitHub Actions Runs API (`pr-ac-gate-reusable.yml` on `pull_request` for the exact merged `head.sha` and `base.sha`), checks off `- [x]` on each closed linked issue only for verified `PASS` criterion hashes while preserving all other markdown and skipping overwrites on concurrent edits, and posts a size-bounded attributed `<!-- hm-ac-checkoff-warning -->` comment on the issue when any criterion lacks a verified `PASS`. Pass the immutable 40-char commit SHA as `helper_ref`.
- **`.gitignore`** — Standard `littledog-inds` baseline `.gitignore` covering `.env*` (preserving `.env.example`), key/certificate files, credential filenames (`auth.json`, `oauth_creds.json`, `*credentials*.json`), OS junk, local agentic configs, and `node_modules/` / logs.
- **`labels.json`** — Universal label taxonomy (`type:`, `priority: P0..P3`, `effort: S..XL`, `status:`, `triage: needed`, `owner request`, `outcome:`).
- **`scripts/bootstrap-repo.ps1` / `scripts/bootstrap-repo.sh`** — One-command repo setup to sync universal labels, optionally prune unused/unmodified overlapping GitHub default labels by GraphQL ID (`-PruneDefaults` / `--prune-defaults` during an exclusive/new-repo setup window; skips customized labels, in-use labels, or repos with Discussions enabled), sync optional per-repo `area:*` labels, write the caller `.github/workflows/triage.yml`, and scaffold or non-destructively sync the baseline `.gitignore` (`-WriteGitignoreTo` / `--write-gitignore`, with `-ForceGitignore` / `--force-gitignore` for full replacement).

## Wire a Repository

PowerShell:

```powershell
pwsh -NoProfile -File .\scripts\bootstrap-repo.ps1 `
  -Repo littledog-inds/<repo> `
  -AreaLabels "cli,tui,core" `
  -WriteWorkflowTo ..\path\to\repo\.github\workflows\triage.yml `
  -WriteGitignoreTo ..\path\to\repo\.gitignore
```

Bash:

```bash
bash ./scripts/bootstrap-repo.sh littledog-inds/<repo> \
  --write-workflow ../path/to/repo/.github/workflows/triage.yml \
  --write-gitignore ../path/to/repo/.gitignore \
  cli tui core
```
