---
# Layer 2: Deep AI Issue Triage via GitHub Agentic Workflows (`github/gh-aw` + GitHub Copilot)
# Copy this file to `<repo>/.github/workflows/ai-triage.md` and compile with:
#   gh extension install github/gh-aw
#   gh aw compile
#
# Security:
# - Strictly read-only agent permissions (`contents: read`, `issues: read`);
#   write operations execute only via gh-aw's bounded `safe-outputs` job.
# - Pre-invocation workflow `if:` gate restricts execution strictly to repo OWNER
#   or explicitly configured organization owner login (`MEMBER` + login match)
#   and excludes pull-request comments.
# - Every triage comment explicitly attributes GitHub Actions / GitHub Agentic Workflows (Copilot).
on:
  issues:
    types: [opened]
  issue_comment:
    types: [created]
if: >-
  (github.event_name == 'issues' &&
   (github.event.issue.author_association == 'OWNER' ||
    (github.event.issue.author_association == 'MEMBER' && github.event.issue.user.login == 'ookla-ariel-ride'))) ||
  (github.event_name == 'issue_comment' && !github.event.issue.pull_request &&
   (github.event.comment.author_association == 'OWNER' ||
    (github.event.comment.author_association == 'MEMBER' && github.event.comment.user.login == 'ookla-ariel-ride')) &&
   (github.event.comment.body == '/triage' || startsWith(github.event.comment.body, '/triage ')))
permissions:
  contents: read
  issues: read
engine: copilot
safe-outputs:
  add-labels:
    max: 6
  add-comment:
    max: 1
---

# Automated Deep Issue Triage (GitHub Actions / Copilot)

You are triaging issue #${{ github.event.issue.number }} in `${{ github.repository }}`.

## Steps
1. **Verify Root Cause in Code:** Inspect the repository files referenced in the issue/diagnostics (e.g. `src/`, `scripts/`, `catalog/`) to confirm the real root cause rather than guessing.
2. **Redact Personal Paths:** Ensure zero personal usernames (`/Users/<name>`, `/home/<name>`, `C:\Users\<name>`) or tokens appear anywhere in your triage comment (replace with `<user>`). Never modify or overwrite the human-authored issue body in place.
3. **Draft Structured Summary for Auto-Submitted Stubs:** If the title/body is an auto-submitted diagnostic stub (`Bug: ...` or `Bug report (hm v...)`), include a suggested conventional title (`fix(scope): ...`), `## Summary`, `## Verified Root Cause`, and `## Acceptance Criteria` checkboxes directly in the triage comment for the maintainer to apply (leaving the original issue body untouched so concurrent edits are never overwritten).
4. **Score ICE & Apply Universal Taxonomy:**
   - Compute `ICE = Impact (1-5) x Confidence (1-5) x Ease (1-5)`:
     - `P0`: broken default / security flaw / data loss / crash right now
     - `P1`: `ICE >= 36` · `P2`: `18..35` · `P3`: `< 18`
   - Effort: `S` (ease 5), `M` (ease 4), `L` (ease 3), `XL` (ease 1-2).
   - Apply ONLY labels that already exist in the repository (`type:*`, `area:*`, `priority:*`, `effort:*`). Before adding any `type:*`, `priority:*`, or `effort:*` label on either initial triage or a `/triage` rerun, inspect existing labels: if a different label in that same exclusive category is already present, do NOT add a conflicting duplicate — recommend the replacement in the comment instead.
   - Recommend the target milestone (`Backlog` for non-release items, or next active release milestone for high-priority bugs / owner requests) in the triage comment (because `safe-outputs` is bounded to additive labels, issue title/body updates, and comments). Only recommend removing `triage: needed` once priority, effort, and (when the repository has an open milestone) a milestone are actually set.
5. **Post Transparent Attribution Comment:**
   Start your triage comment with:
   `**Triage (<YYYY-MM-DD> · Automated via GitHub Actions / GitHub Agentic Workflows (Copilot)):** type \`<type>\`, **<P0..P3>**, effort \`<S..XL>\`. ICE = impact <I> x confidence <C> x ease <E> = **<ICE>** (P1 >= 36, P2 18-35, P3 < 18).`
   End with:
   `_Triaged automatically by GitHub Actions (Copilot Agentic Workflow). Comment \`/triage\` to re-run or override labels directly._`
