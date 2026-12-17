#!/usr/bin/env bash
set -euo pipefail

# Sync universal triage labels, optionally prune unused overlapping GitHub defaults,
# and (optionally) sync area:* labels, SHA-pinned caller workflows, and baseline .gitignore to any GitHub repo.
# Usage: bash ./scripts/bootstrap-repo.sh <[host/]owner/repo> [--prune-defaults] [--write-workflow <path>] [--write-workflow-suite <dir>] [--pin-sha <sha>] [--force-workflows] [--write-gitignore <path>] [--force-gitignore] [--dry-run] [area1,area2 ...]

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <[host/]owner/repo> [--prune-defaults] [--write-workflow <path>] [--write-workflow-suite <dir>] [--pin-sha <sha>] [--force-workflows] [--write-gitignore <path>] [--force-gitignore] [--dry-run] [area1 area2 ...]" >&2
  exit 2
fi

REPO="$1"
shift

WORKFLOW_OUT=""
WORKFLOW_SUITE_OUT=""
PIN_SHA=""
DEFAULT_BRANCH="main"
FORCE_WORKFLOWS=0
GITIGNORE_OUT=""
FORCE_GITIGNORE=0
PRUNE_DEFAULTS=0
DRY_RUN=0
RAW_AREAS=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --prune-defaults)
      PRUNE_DEFAULTS=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --write-workflow)
      if [ "$#" -lt 2 ] || [ -z "$2" ] || [[ "$2" == -* ]]; then
        echo "Error: --write-workflow requires a file path (prefix dash-leading paths with ./, e.g. --write-workflow ./-triage.yml)." >&2
        exit 2
      fi
      WORKFLOW_OUT="$2"
      shift 2
      ;;
    --write-workflow=*)
      WORKFLOW_OUT="${1#--write-workflow=}"
      if [ -z "$WORKFLOW_OUT" ]; then
        echo "Error: --write-workflow requires a file path." >&2
        exit 2
      fi
      shift
      ;;
    --write-workflow-suite)
      if [ "$#" -lt 2 ] || [ -z "$2" ] || [[ "$2" == -* ]]; then
        echo "Error: --write-workflow-suite requires a directory path (prefix dash-leading paths with ./, e.g. --write-workflow-suite ./-workflows)." >&2
        exit 2
      fi
      WORKFLOW_SUITE_OUT="$2"
      shift 2
      ;;
    --write-workflow-suite=*)
      WORKFLOW_SUITE_OUT="${1#--write-workflow-suite=}"
      if [ -z "$WORKFLOW_SUITE_OUT" ]; then
        echo "Error: --write-workflow-suite requires a directory path." >&2
        exit 2
      fi
      shift
      ;;
    --pin-sha)
      if [ "$#" -lt 2 ] || [ -z "$2" ] || [[ "$2" == -* ]]; then
        echo "Error: --pin-sha requires a 40-character lowercase commit SHA." >&2
        exit 2
      fi
      PIN_SHA="$2"
      shift 2
      ;;
    --pin-sha=*)
      PIN_SHA="${1#--pin-sha=}"
      if [ -z "$PIN_SHA" ]; then
        echo "Error: --pin-sha requires a 40-character lowercase commit SHA." >&2
        exit 2
      fi
      shift
      ;;
    --default-branch)
      if [ "$#" -lt 2 ] || [ -z "$2" ] || [[ "$2" == -* ]]; then
        echo "Error: --default-branch requires a branch name." >&2
        exit 2
      fi
      DEFAULT_BRANCH="$2"
      shift 2
      ;;
    --default-branch=*)
      DEFAULT_BRANCH="${1#--default-branch=}"
      if [ -z "$DEFAULT_BRANCH" ]; then
        echo "Error: --default-branch requires a branch name." >&2
        exit 2
      fi
      shift
      ;;
    --force-workflows)
      FORCE_WORKFLOWS=1
      shift
      ;;
    --write-gitignore)
      if [ "$#" -lt 2 ] || [ -z "$2" ] || [[ "$2" == -* ]]; then
        echo "Error: --write-gitignore requires a file or directory path (prefix dash-leading paths with ./, e.g. --write-gitignore ./-.gitignore)." >&2
        exit 2
      fi
      GITIGNORE_OUT="$2"
      shift 2
      ;;
    --write-gitignore=*)
      GITIGNORE_OUT="${1#--write-gitignore=}"
      if [ -z "$GITIGNORE_OUT" ]; then
        echo "Error: --write-gitignore requires a file or directory path." >&2
        exit 2
      fi
      shift
      ;;
    --force-gitignore)
      FORCE_GITIGNORE=1
      shift
      ;;
    *)
      RAW_AREAS+=("$1")
      shift
      ;;
  esac
done

if [ "$FORCE_GITIGNORE" -eq 1 ] && [ -z "$GITIGNORE_OUT" ]; then
  echo "Error: --force-gitignore requires --write-gitignore <path>." >&2
  exit 2
fi
if [ "$FORCE_WORKFLOWS" -eq 1 ] && [ -z "$WORKFLOW_SUITE_OUT" ]; then
  echo "Error: --force-workflows requires --write-workflow-suite <dir>." >&2
  exit 2
fi
if [ -n "$PIN_SHA" ] && { [ "${#PIN_SHA}" -ne 40 ] || [[ ! "$PIN_SHA" =~ ^[0-9a-f]{40}$ ]]; }; then
  echo "Error: --pin-sha must be a 40-character lowercase commit SHA (got '${PIN_SHA}')." >&2
  exit 2
fi
if [ -z "$DEFAULT_BRANCH" ] || [[ "$DEFAULT_BRANCH" =~ [[:space:]\'\"\[\],#] ]] || [[ "$DEFAULT_BRANCH" == *".."* ]] || [[ "$DEFAULT_BRANCH" == /* ]]; then
  echo "Error: --default-branch must be a valid single branch name (got '${DEFAULT_BRANCH}')." >&2
  exit 2
fi

IFS='/' read -r -a REPO_PARTS <<< "$REPO"
REPO_HOST=""
REPO_OWNER=""
REPO_NAME=""
if [ "${#REPO_PARTS[@]}" -eq 2 ] && [ -n "${REPO_PARTS[0]}" ] && [ -n "${REPO_PARTS[1]}" ]; then
  REPO_OWNER="${REPO_PARTS[0]}"
  REPO_NAME="${REPO_PARTS[1]}"
elif [ "${#REPO_PARTS[@]}" -eq 3 ] && [ -n "${REPO_PARTS[0]}" ] && [ -n "${REPO_PARTS[1]}" ] && [ -n "${REPO_PARTS[2]}" ]; then
  REPO_HOST="${REPO_PARTS[0]}"
  REPO_OWNER="${REPO_PARTS[1]}"
  REPO_NAME="${REPO_PARTS[2]}"
else
  echo "Error: invalid repo '${REPO}'. Expected [HOST/]OWNER/NAME." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABELS_FILE="${SCRIPT_DIR}/../labels.json"

RESOLVED_PINNED_SHA=""
ensure_pinned_sha() {
  if [ -n "$RESOLVED_PINNED_SHA" ]; then
    return 0
  fi
  if [ -n "$PIN_SHA" ]; then
    RESOLVED_PINNED_SHA="$PIN_SHA"
    return 0
  fi
  local sha
  sha="$(gh api repos/littledog-inds/.github/git/ref/heads/main --jq '.object.sha' | tr -d '\r\n')"
  if [ "${#sha}" -ne 40 ] || [[ ! "$sha" =~ ^[0-9a-f]{40}$ ]]; then
    echo "Error: failed to resolve 40-char commit SHA for littledog-inds/.github main branch." >&2
    exit 1
  fi
  RESOLVED_PINNED_SHA="$sha"
}

render_caller_workflow() {
  local name="$1"
  local sha="$2"
  local template=""
  case "$name" in
    triage.yml)
      template="$(cat <<'EOF'
name: Triage

on:
  issues:
    types: [opened, reopened, closed, labeled, unlabeled, milestoned, demilestoned]
  schedule:
    - cron: '17 6 * * *'
  workflow_dispatch:

permissions:
  issues: write

concurrency:
  group: triage-${{ github.repository }}-${{ github.event.issue.number || github.event_name }}
  cancel-in-progress: false

jobs:
  triage:
    uses: littledog-inds/.github/.github/workflows/triage-reusable.yml@__PINNED_SHA__ # main
    with:
      issue_number: ${{ format('{0}', github.event.issue.number || '') }}
EOF
)"
      ;;
    issue-hygiene.yml)
      template="$(cat <<'EOF'
name: Issue Hygiene

on:
  issues:
    types: [opened, edited, reopened]
  issue_comment: # zizmor: ignore[dangerous-triggers] SHA-pinned helper with issues: write only; no PR code runs
    types: [created, edited]

permissions:
  issues: write

concurrency:
  group: issue-hygiene-${{ github.repository }}-${{ github.event.issue.number }}
  cancel-in-progress: false

jobs:
  hygiene:
    if: github.event.issue.pull_request == null
    uses: littledog-inds/.github/.github/workflows/issue-hygiene-reusable.yml@__PINNED_SHA__ # main
    with:
      issue_number: ${{ format('{0}', github.event.issue.number) }}
      comment_id: ${{ format('{0}', github.event.comment.id || '') }}
      helper_ref: '__PINNED_SHA__'
EOF
)"
      ;;
    ai-triage.yml)
      template="$(cat <<'EOF'
name: AI Issue Triage (GitHub Models)

on:
  issues:
    types: [opened]
  issue_comment: # zizmor: ignore[dangerous-triggers] only trusted issue commenters can request triage; no PR code runs
    types: [created]
  schedule:
    - cron: '11 */3 * * *'
  workflow_dispatch:
    inputs:
      issue_number:
        description: Number of the open issue to triage (leave empty to sweep triage:needed issues)
        type: string
        required: false
        default: ''

permissions: {}

concurrency:
  group: ai-triage-${{ github.repository }}-${{ github.event.issue.number || inputs.issue_number || 'sweep' }}
  cancel-in-progress: false

jobs:
  triage:
    permissions:
      contents: read
      issues: write
      models: read
    if: >-
      (github.event_name == 'workflow_dispatch' && inputs.issue_number != '') ||
      (github.event.issue.pull_request == null &&
       ((github.event_name == 'issues' &&
         (github.event.issue.author_association == 'OWNER' || github.event.issue.author_association == 'MEMBER')) ||
        (github.event_name == 'issue_comment' &&
         (github.event.comment.author_association == 'OWNER' || github.event.comment.author_association == 'MEMBER') &&
         (github.event.comment.body == '/triage' || startsWith(github.event.comment.body, '/triage ')))))
    uses: littledog-inds/.github/.github/workflows/ai-triage-reusable.yml@__PINNED_SHA__ # main
    with:
      issue_number: ${{ format('{0}', github.event.issue.number || inputs.issue_number) }}
      helper_ref: '__PINNED_SHA__'
      model: 'openai/gpt-4.1-mini'
      trigger_mode: ${{ github.event_name == 'issues' && 'opened' || 'command' }}
      comment_id: ${{ format('{0}', github.event.comment.id || '') }}
    secrets:
      typesafe_api_key: ${{ secrets.TYPESAFE_API_KEY }}

  sweep:
    permissions:
      contents: read
      issues: write
      models: read
    if: >-
      github.event_name == 'schedule' ||
      (github.event_name == 'workflow_dispatch' && inputs.issue_number == '')
    uses: littledog-inds/.github/.github/workflows/ai-triage-reusable.yml@__PINNED_SHA__ # main
    with:
      helper_ref: '__PINNED_SHA__'
      model: 'openai/gpt-4.1-mini'
      trigger_mode: 'sweep'
      max_sweep_issues: '5'
    secrets:
      typesafe_api_key: ${{ secrets.TYPESAFE_API_KEY }}
EOF
)"
      ;;
    pr-milestone-sync.yml)
      template="$(cat <<'EOF'
name: PR Milestone Sync

on:
  pull_request_target: # zizmor: ignore[dangerous-triggers] needs a write token; never checks out PR code
    types: [opened, edited, reopened]

permissions: {}

concurrency:
  group: pr-milestone-sync-${{ github.repository }}-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  sync-pr-milestone:
    if: github.event.pull_request.head.repo.full_name == github.repository
    permissions:
      issues: read
      pull-requests: write
    uses: littledog-inds/.github/.github/workflows/pr-milestone-sync-reusable.yml@__PINNED_SHA__ # main
    with:
      pr_number: ${{ format('{0}', github.event.pull_request.number) }}
      helper_ref: '__PINNED_SHA__'
EOF
)"
      ;;
    pr-ac-gate.yml)
      template="$(cat <<'EOF'
name: PR Lifecycle & AC Gate

on:
  pull_request:
    types: [opened, edited, reopened, synchronize, labeled, unlabeled]

permissions: {}

concurrency:
  group: pr-ac-gate-${{ github.repository }}-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  pr-ac-gate:
    permissions:
      checks: read
      contents: read
      issues: read
      pull-requests: write
      statuses: read
      models: read
    uses: littledog-inds/.github/.github/workflows/pr-ac-gate-reusable.yml@__PINNED_SHA__ # main
    with:
      pr_number: ${{ format('{0}', github.event.pull_request.number) }}
      helper_ref: '__PINNED_SHA__'
      enforce_lifecycle: true
      enforce_ac: false
    secrets:
      typesafe_api_key: ${{ secrets.TYPESAFE_API_KEY }}
EOF
)"
      ;;
    pr-ac-checkoff.yml)
      template="$(cat <<'EOF'
name: PR Merge AC Checkoff

on:
  pull_request_target: # zizmor: ignore[dangerous-triggers] SHA-pinned reusable helper; never checks out PR code
    types: [closed]

permissions: {}

concurrency:
  group: pr-ac-checkoff-${{ github.repository }}-${{ github.event.pull_request.number }}
  cancel-in-progress: false

jobs:
  pr-ac-checkoff:
    if: >-
      github.event.pull_request.merged == true &&
      github.event.pull_request.head.repo.full_name == github.repository
    permissions:
      actions: read
      checks: read
      issues: write
      pull-requests: read
    uses: littledog-inds/.github/.github/workflows/pr-ac-checkoff-reusable.yml@__PINNED_SHA__ # main
    with:
      pr_number: ${{ format('{0}', github.event.pull_request.number) }}
      helper_ref: '__PINNED_SHA__'
    secrets:
      typesafe_api_key: ${{ secrets.TYPESAFE_API_KEY }}
EOF
)"
      ;;
    secrets.yml)
      template="$(cat <<'EOF'
name: Secret Scan

on:
  push:
    branches: [__DEFAULT_BRANCH__]
  pull_request_target: # zizmor: ignore[dangerous-triggers] scans with trusted base policy; never executes PR code
    types: [opened, synchronize, reopened, edited]

permissions: {}

jobs:
  secrets:
    if: github.event_name != 'pull_request_target' || github.event.action != 'edited' || github.event.changes.base != null
    permissions:
      contents: read
    uses: littledog-inds/.github/.github/workflows/secrets-reusable.yml@__PINNED_SHA__ # main
EOF
)"
      ;;
    actionlint.yml)
      template="$(cat <<'EOF'
name: actionlint

on:
  push:
    branches: [__DEFAULT_BRANCH__]
    paths:
      - '.github/workflows/**'
      - '.github/actionlint.yaml'
  pull_request:
    paths:
      - '.github/workflows/**'
      - '.github/actionlint.yaml'

permissions: {}

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  actionlint:
    permissions:
      contents: read
    uses: littledog-inds/.github/.github/workflows/actionlint-reusable.yml@__PINNED_SHA__ # main
EOF
)"
      ;;
    zizmor.yml)
      template="$(cat <<'EOF'
name: zizmor

on:
  push:
    branches: [__DEFAULT_BRANCH__]
    paths:
      - '.github/workflows/**'
  pull_request:
    paths:
      - '.github/workflows/**'

permissions: {}

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  zizmor:
    permissions:
      contents: read
      security-events: write
    uses: littledog-inds/.github/.github/workflows/zizmor-reusable.yml@__PINNED_SHA__ # main
EOF
)"
      ;;
    *)
      echo "Error: unknown caller workflow template '${name}'." >&2
      exit 1
      ;;
  esac
  local rendered="${template//__PINNED_SHA__/$sha}"
  rendered="${rendered//__DEFAULT_BRANCH__/$DEFAULT_BRANCH}"
  printf '%s\n' "$rendered"
}

write_atomic_text() {
  local target="$1"
  local content="$2"
  local out_dir base tmp_out
  out_dir="$(dirname -- "$target")"
  base="$(basename -- "$target")"
  mkdir -p -- "$out_dir"
  tmp_out="$(mktemp "${out_dir}/.${base}.tmp.XXXXXX")"
  if ! printf '%s' "$content" > "$tmp_out" || ! mv -f -- "$tmp_out" "$target"; then
    rm -f -- "$tmp_out"
    exit 1
  fi
}

write_exclusive_text() {
  local target="$1"
  local content="$2"
  local out_dir base tmp_out
  out_dir="$(dirname -- "$target")"
  base="$(basename -- "$target")"
  mkdir -p -- "$out_dir"
  tmp_out="$(mktemp "${out_dir}/.${base}.tmp.XXXXXX")"
  if ! printf '%s' "$content" > "$tmp_out"; then
    rm -f -- "$tmp_out"
    echo "Error: failed to write temporary file for ${target}" >&2
    exit 1
  fi
  if ln -- "$tmp_out" "$target" 2>/dev/null; then
    rm -f -- "$tmp_out"
    return 0
  fi
  rm -f -- "$tmp_out"
  if [ -e "$target" ]; then
    return 1
  fi
  echo "Error: failed to create ${target}" >&2
  exit 1
}

strip_trailing_slashes() {
  local p="$1"
  while [ "${#p}" -gt 1 ] && [[ "$p" == */ ]]; do
    p="${p%/}"
  done
  printf '%s' "$p"
}

label_rows="$(jq -r '.[] | [.name, .color, .description] | @tsv' "$LABELS_FILE")"
count=0
while IFS=$'\t' read -r name color desc; do
  [ -n "$name" ] || continue
  if [ "$DRY_RUN" -eq 0 ]; then
    name="${name%$'\r'}"
    color="${color%$'\r'}"
    desc="${desc%$'\r'}"
    gh label create "$name" -R "$REPO" --color "$color" --description "$desc" --force >/dev/null
  fi
  count=$((count + 1))
done <<< "$label_rows"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] Would sync ${count} universal labels to ${REPO}."
else
  echo "Synced ${count} universal labels to ${REPO}."
fi

stock_default_spec() {
  case "$1" in
    bug)           printf '%s\t%s\n' "d73a4a" "Something isn't working" ;;
    enhancement)   printf '%s\t%s\n' "a2eeef" "New feature or request" ;;
    documentation) printf '%s\t%s\n' "0075ca" "Improvements or additions to documentation" ;;
    duplicate)     printf '%s\t%s\n' "cfd3d7" "This issue or pull request already exists" ;;
    wontfix)       printf '%s\t%s\n' "ffffff" "This will not be worked on" ;;
    invalid)       printf '%s\t%s\n' "e4e669" "This doesn't seem right" ;;
    question)      printf '%s\t%s\n' "d876e3" "Further information is requested" ;;
    *) return 1 ;;
  esac
}

if [ "$PRUNE_DEFAULTS" -eq 1 ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] Would check and prune unused overlapping GitHub default labels on ${REPO}."
  else
    GQL_QUERY='query($owner: String!, $name: String!, $label: String!) {
      repository(owner: $owner, name: $name) {
        hasDiscussionsEnabled
        label(name: $label) {
          id
          name
          isDefault
          color
          description
          issues { totalCount }
          pullRequests { totalCount }
        }
      }
    }'
    GQL_DELETE='mutation($id: ID!) {
      deleteLabel(input: { id: $id }) {
        clientMutationId
      }
    }'
    API_ARGS=(api graphql)
    if [ -n "$REPO_HOST" ]; then
      API_ARGS+=(--hostname "$REPO_HOST")
    fi

    pruned=0
    skipped=()
    for def in bug enhancement documentation duplicate wontfix invalid question; do
      payload="$(jq -nc --arg q "$GQL_QUERY" --arg o "$REPO_OWNER" --arg n "$REPO_NAME" --arg l "$def" \
        '{query: $q, variables: {owner: $o, name: $n, label: $l}}')"
      gql_out="$(printf '%s' "$payload" | gh "${API_ARGS[@]}" --input -)"

      has_disc="$(printf '%s' "$gql_out" | jq -r '.data.repository.hasDiscussionsEnabled // false' | tr -d '\r')"
      if [ "$has_disc" = "true" ]; then
        echo "Warning: skipped default-label pruning on ${REPO}: Discussions are enabled (verify label usage manually)." >&2
        break
      fi

      exists="$(printf '%s' "$gql_out" | jq -r '.data.repository.label != null' | tr -d '\r')"
      [ "$exists" = "true" ] || continue

      spec="$(stock_default_spec "$def")"
      exp_color="${spec%%	*}"
      exp_desc="${spec#*	}"

      lbl_id="$(printf '%s' "$gql_out" | jq -r '.data.repository.label.id' | tr -d '\r')"
      is_def="$(printf '%s' "$gql_out" | jq -r '.data.repository.label.isDefault' | tr -d '\r')"
      got_color="$(printf '%s' "$gql_out" | jq -r '.data.repository.label.color | ascii_downcase' | tr -d '\r')"
      got_desc="$(printf '%s' "$gql_out" | jq -r '.data.repository.label.description // ""' | tr -d '\r')"
      if [ "$is_def" != "true" ] || [ "$got_color" != "$exp_color" ] || [ "$got_desc" != "$exp_desc" ]; then
        skipped+=("${def} (customized)")
        continue
      fi

      uses="$(printf '%s' "$gql_out" | jq -r '(.data.repository.label.issues.totalCount // 0) + (.data.repository.label.pullRequests.totalCount // 0)' | tr -d '\r')"
      if [ "${uses:-0}" -gt 0 ]; then
        skipped+=("${def} (${uses} issue/PR ref(s))")
        continue
      fi

      del_payload="$(jq -nc --arg q "$GQL_DELETE" --arg id "$lbl_id" '{query: $q, variables: {id: $id}}')"
      del_out=""
      if del_out="$(printf '%s' "$del_payload" | gh "${API_ARGS[@]}" --input - 2>&1)"; then
        pruned=$((pruned + 1))
        continue
      fi
      # Treat confirmed NOT_FOUND on this exact label ID as an idempotent concurrent removal; propagate other failures.
      if printf '%s' "$del_out" | grep -Eq '"type"[[:space:]]*:[[:space:]]*"NOT_FOUND"|Could not resolve to a node with the global id'; then
        continue
      fi
      echo "Error: deleteLabel for '${def}' (${lbl_id}) on ${REPO} failed: ${del_out}" >&2
      exit 1
    done

    if [ "$pruned" -gt 0 ]; then
      echo "Pruned ${pruned} unused overlapping GitHub default label(s) from ${REPO}."
    fi
    if [ "${#skipped[@]}" -gt 0 ]; then
      echo "Warning: skipped default label(s) on ${REPO} (migrate or verify manually): ${skipped[*]}" >&2
    fi
  fi
fi

area_count=0
for raw in "${RAW_AREAS[@]:-}"; do
  [ -n "$raw" ] || continue
  IFS=',' read -r -a parts <<< "$raw"
  for part in "${parts[@]}"; do
    area="$(printf '%s' "$part" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [ -n "$area" ] || continue
    if [ "$DRY_RUN" -eq 0 ]; then
      case "$area" in
        area:*) label="$area"; desc="$area" ;;
        *) label="area: ${area}"; desc="Area: ${area}" ;;
      esac
      gh label create "$label" -R "$REPO" --color bfd4f2 --description "$desc" --force >/dev/null
    fi
    area_count=$((area_count + 1))
  done
done
if [ "$area_count" -gt 0 ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] Would sync ${area_count} area labels to ${REPO}."
  else
    echo "Synced ${area_count} area labels to ${REPO}."
  fi
fi

if [ -n "$WORKFLOW_OUT" ]; then
  ensure_pinned_sha
  pinned_sha="$RESOLVED_PINNED_SHA"
  [[ "$WORKFLOW_OUT" == -* ]] && WORKFLOW_OUT="./${WORKFLOW_OUT}"
  WORKFLOW_OUT="$(strip_trailing_slashes "$WORKFLOW_OUT")"
  if [ -L "$WORKFLOW_OUT" ]; then
    echo "Error: refusing to modify symlink target: ${WORKFLOW_OUT}" >&2
    exit 1
  fi
  if [ -d "$WORKFLOW_OUT" ]; then
    echo "Error: target path is a directory, not a regular file: ${WORKFLOW_OUT}" >&2
    exit 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] Would write SHA-pinned caller workflow (${pinned_sha}) to ${WORKFLOW_OUT}."
  else
    wf_content="$(render_caller_workflow "triage.yml" "$pinned_sha")"
    write_atomic_text "$WORKFLOW_OUT" "${wf_content}"$'\n'
    echo "Wrote SHA-pinned caller workflow (${pinned_sha}) to ${WORKFLOW_OUT}."
  fi
fi

if [ -n "$WORKFLOW_SUITE_OUT" ]; then
  ensure_pinned_sha
  pinned_sha="$RESOLVED_PINNED_SHA"
  [[ "$WORKFLOW_SUITE_OUT" == -* ]] && WORKFLOW_SUITE_OUT="./${WORKFLOW_SUITE_OUT}"
  suite_dir="$(strip_trailing_slashes "$WORKFLOW_SUITE_OUT")"
  suite_parent="$(dirname -- "$suite_dir")"
  if [ "$(basename -- "$suite_parent")" = ".github" ] && [ -L "$suite_parent" ]; then
    echo "Error: refusing to modify symlink ancestor directory: ${suite_parent}" >&2
    exit 1
  fi
  if [ -L "$suite_dir" ]; then
    echo "Error: refusing to modify symlink target directory: ${suite_dir}" >&2
    exit 1
  fi
  if [ -e "$suite_dir" ] && [ ! -d "$suite_dir" ]; then
    echo "Error: target workflow suite path is not a directory: ${suite_dir}" >&2
    exit 1
  fi
  written_count=0
  overwritten_count=0
  skipped_count=0
  unchanged_count=0

  for wf_name in \
    triage.yml \
    issue-hygiene.yml \
    ai-triage.yml \
    pr-milestone-sync.yml \
    pr-ac-gate.yml \
    pr-ac-checkoff.yml \
    secrets.yml \
    actionlint.yml \
    zizmor.yml
  do
    target_file="${suite_dir}/${wf_name}"
    if [ -L "$target_file" ]; then
      echo "Error: refusing to modify symlink target: ${target_file}" >&2
      exit 1
    fi
    if [ -d "$target_file" ]; then
      echo "Error: target path is a directory, not a regular file: ${target_file}" >&2
      exit 1
    fi
    if [ -e "$target_file" ] && [ ! -f "$target_file" ]; then
      echo "Error: target path is not a regular file: ${target_file}" >&2
      exit 1
    fi

    wf_content="$(render_caller_workflow "$wf_name" "$pinned_sha")"$'\n'
    if [ -e "$target_file" ]; then
      if [ "$FORCE_WORKFLOWS" -eq 0 ]; then
        skipped_count=$((skipped_count + 1))
        if [ "$DRY_RUN" -eq 1 ]; then
          echo "[dry-run] Would skip existing workflow: ${target_file}"
        else
          echo "Skipped existing workflow: ${target_file}"
        fi
        continue
      fi
      if printf '%s' "$wf_content" | cmp -s - "$target_file"; then
        unchanged_count=$((unchanged_count + 1))
        if [ "$DRY_RUN" -eq 1 ]; then
          echo "[dry-run] Would keep unchanged workflow: ${target_file}"
        else
          echo "Workflow already up to date: ${target_file}"
        fi
        continue
      fi
      overwritten_count=$((overwritten_count + 1))
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[dry-run] Would overwrite workflow (${pinned_sha}): ${target_file}"
      else
        write_atomic_text "$target_file" "$wf_content"
        echo "Overwrote SHA-pinned workflow (${pinned_sha}): ${target_file}"
      fi
    else
      if [ "$DRY_RUN" -eq 1 ]; then
        written_count=$((written_count + 1))
        echo "[dry-run] Would write workflow (${pinned_sha}): ${target_file}"
      elif [ "$FORCE_WORKFLOWS" -eq 1 ]; then
        write_atomic_text "$target_file" "$wf_content"
        written_count=$((written_count + 1))
        echo "Wrote SHA-pinned workflow (${pinned_sha}): ${target_file}"
      elif write_exclusive_text "$target_file" "$wf_content"; then
        written_count=$((written_count + 1))
        echo "Wrote SHA-pinned workflow (${pinned_sha}): ${target_file}"
      else
        skipped_count=$((skipped_count + 1))
        echo "Skipped existing workflow: ${target_file}"
      fi
    fi
  done

  prefix=""
  [ "$DRY_RUN" -eq 1 ] && prefix="[dry-run] "
  echo "${prefix}Workflow suite (${pinned_sha}): ${written_count} written, ${overwritten_count} overwritten, ${skipped_count} skipped, ${unchanged_count} unchanged in ${suite_dir}."
fi

if [ -n "$GITIGNORE_OUT" ]; then
  GITIGNORE_TEMPLATE="${SCRIPT_DIR}/../.gitignore"
  if [ ! -f "$GITIGNORE_TEMPLATE" ] || [ -L "$GITIGNORE_TEMPLATE" ]; then
    echo "Error: baseline .gitignore template not found at ${GITIGNORE_TEMPLATE}." >&2
    exit 1
  fi

  [[ "$GITIGNORE_OUT" == -* ]] && GITIGNORE_OUT="./${GITIGNORE_OUT}"
  if [ -L "$GITIGNORE_OUT" ]; then
    echo "Error: refusing to modify symlink target: ${GITIGNORE_OUT}" >&2
    exit 1
  fi
  if [ -d "$GITIGNORE_OUT" ]; then
    GITIGNORE_OUT="${GITIGNORE_OUT%/}/.gitignore"
    if [ -L "$GITIGNORE_OUT" ]; then
      echo "Error: refusing to modify symlink target: ${GITIGNORE_OUT}" >&2
      exit 1
    fi
  fi
  if [ -e "$GITIGNORE_OUT" ] && [ ! -f "$GITIGNORE_OUT" ]; then
    echo "Error: target path is not a regular file: ${GITIGNORE_OUT}" >&2
    exit 1
  fi

  out_dir="$(dirname -- "$GITIGNORE_OUT")"

  if [ ! -e "$GITIGNORE_OUT" ] || [ "$FORCE_GITIGNORE" -eq 1 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[dry-run] Would write baseline .gitignore to ${GITIGNORE_OUT}."
    else
      mkdir -p -- "$out_dir"
      tmp_out="$(mktemp "${out_dir}/.gitignore.tmp.XXXXXX")"
      if ! cat -- "$GITIGNORE_TEMPLATE" > "$tmp_out" || ! mv -f -- "$tmp_out" "$GITIGNORE_OUT"; then
        rm -f -- "$tmp_out"
        exit 1
      fi
      echo "Wrote baseline .gitignore to ${GITIGNORE_OUT}."
    fi
  else
    existing_norm="$(tr -d '\r' < "$GITIGNORE_OUT")"
    missing_lines=()
    added_env_glob=0
    added_vscode_glob=0
    while IFS= read -r line || [ -n "$line" ]; do
      line="${line%$'\r'}"
      case "$line" in
        ''|'#'*) continue ;;
      esac
      if ! grep -Fqx -- "$line" <<< "$existing_norm"; then
        missing_lines+=("$line")
        if [ "$line" = ".env.*" ]; then
          added_env_glob=1
        elif [ "$line" = ".vscode/*" ]; then
          added_vscode_glob=1
        fi
      else
        # Preserve companion negations if we just appended a broader glob after an earlier negation.
        if [ "$line" = "!.env.example" ] && [ "$added_env_glob" -eq 1 ]; then
          missing_lines+=("$line")
        elif [ "$line" = "!.vscode/extensions.json" ] && [ "$added_vscode_glob" -eq 1 ]; then
          missing_lines+=("$line")
        fi
      fi
    done < "$GITIGNORE_TEMPLATE"

    if [ "${#missing_lines[@]}" -eq 0 ]; then
      echo "Baseline .gitignore entries already present in ${GITIGNORE_OUT} (unchanged)."
    elif [ "$DRY_RUN" -eq 1 ]; then
      echo "[dry-run] Would append ${#missing_lines[@]} missing baseline .gitignore pattern(s) to ${GITIGNORE_OUT} (non-destructive)."
    else
      mkdir -p -- "$out_dir"
      tmp_out="$(mktemp "${out_dir}/.gitignore.tmp.XXXXXX")"
      if ! {
        cat -- "$GITIGNORE_OUT"
        if [ -s "$GITIGNORE_OUT" ]; then
          if [ -n "$(tail -c 1 "$GITIGNORE_OUT")" ]; then
            printf '\n'
          fi
          printf '\n'
        fi
        printf '# Added by littledog-inds/.github baseline .gitignore\n'
        printf '%s\n' "${missing_lines[@]}"
      } > "$tmp_out" || ! mv -f -- "$tmp_out" "$GITIGNORE_OUT"; then
        rm -f -- "$tmp_out"
        exit 1
      fi
      echo "Appended ${#missing_lines[@]} missing baseline .gitignore pattern(s) to ${GITIGNORE_OUT} (non-destructive)."
    fi
  fi
fi
