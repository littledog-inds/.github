# littledog-inds/.github

Account-wide GitHub community health files, universal issue label taxonomy, and reusable issue triage workflow.

## What's Included

- **`.github/ISSUE_TEMPLATE/` & `.github/pull_request_template.md`** — Inherited automatically by any public repo under `littledog-inds` that does not define its own templates.
- **`.github/workflows/triage-reusable.yml`** — Reusable workflow that keeps `triage: needed` on any open issue missing a `priority: *` or `effort: *` label (or an open milestone when the repository has open milestones) and removes it once satisfied.
- **`.github/workflows/issue-hygiene-reusable.yml` & `scripts/issue-hygiene.mjs`** — Layer 1 zero-cost deterministic GitHub Action: performs non-destructive detection of personal home-directory usernames (`/Users/<user>`, `/home/<user>`, `C:\Users\<user>`) on authorized maintainer issues/comments and posts/updates a warning comment advising manual redaction (avoiding unconditional body overwrites; redact diagnostics client-side before posting whenever disclosure must be prevented), infers existing `area:*` labels from diagnostic blocks, and flags likely duplicate open issues. Pass the immutable 40-char commit SHA as `helper_ref`.
- **`.github/workflows/triage-agentic-template.md`** — Layer 2 deep AI triage template for **GitHub Agentic Workflows (`github/gh-aw` + GitHub Copilot)**: inspects repo code read-only, scores ICE, posts structured root-cause analysis and suggested titles/acceptance criteria in a comment (non-destructive — never overwrites human-authored issue bodies), and explicitly attributes every automated triage comment to GitHub Actions / Copilot.
- **`labels.json`** — Universal label taxonomy (`type:`, `priority: P0..P3`, `effort: S..XL`, `status:`, `triage: needed`, `owner request`, `outcome:`).
- **`scripts/bootstrap-repo.ps1` / `scripts/bootstrap-repo.sh`** — One-command repo setup to sync universal labels, optional per-repo `area:*` labels, and the caller `.github/workflows/triage.yml`.

## Wire a Repository

PowerShell:

```powershell
pwsh -NoProfile -File .\scripts\bootstrap-repo.ps1 `
  -Repo littledog-inds/<repo> `
  -AreaLabels "cli,tui,core" `
  -WriteWorkflowTo ..\path\to\repo\.github\workflows\triage.yml
```

Bash:

```bash
bash ./scripts/bootstrap-repo.sh littledog-inds/<repo> \
  --write-workflow ../path/to/repo/.github/workflows/triage.yml \
  cli tui core
```
