# littledog-inds/.github

Account-wide GitHub community health defaults, universal issue label taxonomy, bootstrap tooling, and SHA-pinned reusable governance and security workflows.

## Community Health & Repo Defaults

- **`.github/ISSUE_TEMPLATE/` & `.github/pull_request_template.md`** — Inherited automatically by any public repo under `littledog-inds` that does not define its own templates (issue forms emit `### Acceptance Criteria`; PR template prefills `Closes #N`, which `pr-ac-gate-reusable.yml` enforces).
- **`.github/release.yml`** — Universal release notes categories mapped to `type:*` and `accessibility` labels.
- **`.github/copilot-instructions.md`** — Org-wide Copilot PR code review guidance (immutable SHA pinning, minimal permissions, `actionlint`/`zizmor`, universal taxonomy).
- **`SECURITY.md` & `CONTRIBUTING.md`** — Private Vulnerability Reporting and org contribution standards.
- **`.gitignore`** — Standard baseline `.gitignore` covering `.env*` (preserving `.env.example`), key/certificate files, credential filenames (`auth.json`, `oauth_creds.json`, `*credentials*.json`), OS junk, local agentic configs, and `node_modules/` / logs.
- **`labels.json`** — Universal label taxonomy (`type:`, `priority: P0..P3`, `effort: S..XL`, `status:`, `triage: needed`, `owner request`, `outcome:`).

## Reusable Workflows

Always pin callers to an immutable 40-character commit SHA of `littledog-inds/.github` (never `@main` or a moving tag), pass that same SHA as `helper_ref` where required, and never use `secrets: inherit`.

### Issue & PR Lifecycle
- **`triage-reusable.yml`** — Keeps `triage: needed` on open issues missing `priority:*` or `effort:*` (or an open milestone when the repository has open milestones) and applies `outcome:*` labels on close.
- **`issue-hygiene-reusable.yml` & `scripts/issue-hygiene.mjs`** — Layer 1 zero-cost hygiene: detects personal home-directory usernames non-destructively, moderates high-confidence spam raids, infers `area:*` labels, and flags likely duplicates.
- **`ai-triage-reusable.yml` & `scripts/ai-triage.mjs`** — Layer 2 AI triage via TypeSafe Jev, off until a repository [turns it on](#typesafe-what-is-sent-and-when): deterministic ICE scoring, bug/Fuzz Monkey priority floors, `opened`, `command` (`/triage` re-runs; callers must gate on maintainer `author_association` and pass `comment_id` for independent verification), and bounded `sweep` modes. While it is off, or when the answer is not certain enough, the run ends green, changes nothing and says so in the job summary; the issue keeps `triage: needed` for a person. GitHub Models, the former key-free provider, was retired on 2026-07-30.
- **`triage-agentic-template.md`** — Reference template for deep read-only GitHub Agentic Workflows triage.
- **`pr-ac-gate-reusable.yml` & `scripts/pr-lifecycle-ac.mjs`** — Enforces linked closing issue triage completeness and independently evaluates acceptance criteria via TypeSafe Jev (optional `typesafe_api_key`). Without a key it still enforces the lifecycle checks and reports the criteria as `NOT EVALUATED`; `enforce_ac: true` needs a key. A criterion that its words show to be about CI or tests never goes to a model: it stays `UNVERIFIED` with the note to look at the checks, is not ticked after the merge, and under `enforce_ac: true` needs the waiver label. A verdict of a model is a help for the reviewer and not a proof.
- **`pr-ac-checkoff-reusable.yml` & `scripts/pr-lifecycle-ac.mjs`** — Post-merge checkoff (`pull_request_target` `closed`, merged same-repo PRs only; never checks out PR code): verifies the `github-actions[bot]` gate comment and run provenance, checks off `- [x]` for verified `PASS` criteria with 3-attempt concurrent-edit retry, and warns on unverified criteria.
- **`pr-milestone-sync-reusable.yml` & `scripts/pr-milestone-sync.mjs`** — Copies milestone and category labels (`type:*`, `area:*`, `priority:*`, `accessibility`) from linked `Closes`/`Fixes`/`Resolves #N` issues onto PRs without overwriting manual metadata or copying lifecycle labels.
- **`pr-operational-labels-reusable.yml` & `scripts/pr-operational-labels.mjs`** — Syncs `status: blocked` and `pr: needs-rebase` on open PRs using per-PR `cancel-in-progress: true` concurrency groups to prevent trigger storms.
- **`milestone-rebalance-reusable.yml` & `scripts/milestone-rebalance.mjs`** — Daily hybrid milestone rebalancer reading per-repo `.github/milestone-budget.json` (sparse-checked out from the default branch) with digest-bound `/apply-milestones <12-char-digest>` maintainer approval.

### Text-Only Pull Requests
- **`text-only-changes-reusable.yml` & `scripts/text-only-changes.mjs`** — Gives the output `docs_only`, so that a CI workflow can skip its slow jobs when a pull request or merge group changes only text (`contents: read`; never checks out code and never writes). The script also runs by hand on a pull request number.

### Security & Hygiene
- **`secrets-reusable.yml`** — Gitleaks raw + UTF-16 blob scan on `pull_request_target` and `push: main` (never runs PR code).
- **`actionlint-reusable.yml`** — SHA-verified `actionlint` workflow linter.
- **`zizmor-reusable.yml`** — Offline workflow security analysis via `zizmor` with SARIF upload to Code Scanning (`contents: read`, `security-events: write`).
- **`zizmor-read-only-reusable.yml`** — The same analysis without the upload, for repositories without Code Scanning (`contents: read`).
- **`security-alerts-monitor-reusable.yml` & `scripts/security-alerts-monitor.mjs`** — Keeps a single deduplicated tracking issue open while readable alert sources (Code Scanning, Dependabot, and Secret Scanning when `SECURITY_ALERTS_TOKEN` with `Secret scanning alerts: read` is supplied) report open alerts.
- **`scorecard-reusable.yml`** — OpenSSF Scorecard analysis and SARIF upload.
- **`dependency-review-reusable.yml`** — Dependency advisory gate (`fail_on_severity`, default `moderate`) with optional `forbid_runtime_deps` boolean input for zero-dependency packages.
- **`link-check-reusable.yml`** — Markdown documentation link checker via Lychee.

## Skip Slow Checks on Text-Only Pull Requests

A pull request is text-only when every path that its merge changes is text, before and after. The classifier compares the present base branch with the merge commit that GitHub made for the pull request (`refs/pull/N/merge`), so renames and new commits on the base branch count too. Whatever it does not know is code.

The first rule that matches a path decides:

1. **Code, because the repository says so:** the paths in `code_files`.
2. **Always code:** everything behind a dot (`.github/`, `.vscode/`, `.npmrc`), and everything in a code folder at any depth (`src/`, `lib/`, `scripts/`, `test/`, `vendor/`, `docs/tests/` ...; the full list is at the top of the script). Symlinks, submodules, executables and names with control characters belong here too.
3. **Text, because the repository says so:** the exact paths in `extra_text_files`. They cannot free anything from rule 2, but nothing else checks them: do not name a file that a program reads.
4. **Text:** `*.md`, the names `LICENSE`, `COPYING` and `NOTICE`, and pictures under a `docs/` folder.
5. **Code:** all the rest, `*.txt` and `*.json` included.

A renamed file counts under both names, so a rename from code to text is code. The whole pull request is code when it changes nothing, when it merges into another branch than the default branch (or the input `base_branch`), when GitHub has no merge commit for the present head and base, when that merge commit is not the one that the run tests (a rerun after the base branch moved), or when anything goes wrong while judging it.

**Markdown that tests read is still text here.** The classifier sees paths, not who reads them. If a test or a build takes a Markdown file as input, take it out with `code_files`:

```yaml
extra_text_files: | # one exact path per line, no wildcards
  data/whats-new.json
code_files: | # one path per line; '**' matches any depth
  docs/api-reference.md
  prompts/**
```

A wildcard in `extra_text_files` is an error, because it could also free files that a build reads. An entry that starts with `#`, has a space at either end or holds a comma is an error in both lists. One wrong entry makes the whole list invalid, and the pull request counts as code.

### In GitHub Actions

Do not use top-level `paths:` filters: a required check whose workflow never starts stays pending. Let the workflow start every time, skip the slow jobs, and require one gate job:

```yaml
jobs:
  changes:
    permissions:
      contents: read
    uses: littledog-inds/.github/.github/workflows/text-only-changes-reusable.yml@<40-char-sha>
    with:
      helper_ref: '<40-char-sha>'

  test:
    needs: changes
    if: ${{ !cancelled() && needs.changes.outputs.docs_only != 'true' }}
    # runs-on, steps ...

  ci-gate:
    name: CI Gate
    if: always()
    needs: [changes, test]
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Check results of required jobs
        env:
          CHANGES: ${{ needs.changes.result }}
          DOCS_ONLY: ${{ needs.changes.outputs.docs_only }}
          TEST: ${{ needs.test.result }}
        run: |
          [[ "$CHANGES" == success ]] || exit 1
          [[ "$TEST" == success || ( "$TEST" == skipped && "$DOCS_ONLY" == true ) ]]
```

The verdict belongs to the run that made it, like every other check. If the base branch can change what a merge does after that run, require branches to be up to date before merging, or use a merge queue; the classifier judges `merge_group` events too.

### By hand

```bash
GH_TOKEN="$(gh auth token)" node scripts/text-only-changes.mjs \
  --repo littledog-inds/<repo> --pr <number> \
  --text data/whats-new.json --code docs/api-reference.md
```

It prints the verdict and the reason for each file, and reads only. The exit code is 0 for text only, 1 for code and 2 when there is no verdict (an error, or `--help`). GitHub does not always renew the merge commit when only the base branch moves. In that case the answer is code; update the branch and run it again.

## Bootstrap a Repository

`scripts/bootstrap-repo.ps1` and `scripts/bootstrap-repo.sh` sync universal labels, optional `area:*` labels, the baseline `.gitignore`, and the standard SHA-pinned caller workflow suite (`triage`, `issue-hygiene`, `ai-triage`, `pr-milestone-sync`, `pr-ac-gate`, `pr-ac-checkoff`, `secrets`, `actionlint`, `zizmor`) using atomic per-file writes and idempotent skip-existing defaults (supports `-DryRun` / `--dry-run`, `-PinSha` / `--pin-sha`, and `-ForceWorkflows` / `--force-workflows`).

PowerShell:

```powershell
pwsh -NoProfile -File .\scripts\bootstrap-repo.ps1 `
  -Repo littledog-inds/<repo> `
  -AreaLabels "cli,tui,core" `
  -WriteWorkflowSuiteTo ..\path\to\repo\.github\workflows `
  -PinSha <40-char-sha> `
  -WriteGitignoreTo ..\path\to\repo\.gitignore
```

Bash:

```bash
bash ./scripts/bootstrap-repo.sh littledog-inds/<repo> \
  --write-workflow-suite ../path/to/repo/.github/workflows \
  --pin-sha <40-char-sha> \
  --write-gitignore ../path/to/repo/.gitignore \
  cli tui core
```

## TypeSafe: What Is Sent, and When

Nothing goes to TypeSafe (`api.typesafe.ai`) until a repository has the secret `TYPESAFE_API_KEY`. AI triage also needs the repository variable `AI_TRIAGE_JEV_MODE`, set to `primary` (apply the answer) or `shadow` (only log it). The bootstrap callers read that variable; without it triage stays off.

- **AI triage sends** the repository name, the number, title and body of the issue, the label names, up to 120 file paths from `src/`, `bin/`, `scripts/` and `.github/`, and the first 4 KiB of up to three files that the issue text names.
- **The acceptance gate, and the checkoff job after the merge, send** the title of the pull request, the acceptance criteria (without those about CI or tests), the diff (at most 64 KiB), and the names of the changed files. They do so as soon as the key is there, but never for a pull request from a fork.

Home paths, private keys, common token formats and values after names such as `password` are redacted first. That is a safety net and no guarantee, so do not turn it on where issues or diffs can hold secrets.
