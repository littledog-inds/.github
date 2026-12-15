#!/usr/bin/env bash
set -euo pipefail

# Sync universal triage labels, optionally prune unused overlapping GitHub defaults,
# and (optionally) sync area:* labels, caller workflow, and baseline .gitignore to any GitHub repo.
# Usage: bash ./scripts/bootstrap-repo.sh <[host/]owner/repo> [--prune-defaults] [--write-workflow <path>] [--write-gitignore <path>] [--force-gitignore] [area1,area2 ...]

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <[host/]owner/repo> [--prune-defaults] [--write-workflow <path>] [--write-gitignore <path>] [--force-gitignore] [area1 area2 ...]" >&2
  exit 2
fi

REPO="$1"
shift

WORKFLOW_OUT=""
GITIGNORE_OUT=""
FORCE_GITIGNORE=0
PRUNE_DEFAULTS=0
RAW_AREAS=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --prune-defaults)
      PRUNE_DEFAULTS=1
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

label_rows="$(jq -c '.[]' "$LABELS_FILE")"
count=0
while IFS= read -r row; do
  [ -n "$row" ] || continue
  name="$(printf '%s' "$row" | jq -r '.name' | tr -d '\r')"
  color="$(printf '%s' "$row" | jq -r '.color' | tr -d '\r')"
  desc="$(printf '%s' "$row" | jq -r '.description' | tr -d '\r')"
  gh label create "$name" -R "$REPO" --color "$color" --description "$desc" --force >/dev/null
  count=$((count + 1))
done <<< "$label_rows"
echo "Synced ${count} universal labels to ${REPO}."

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

area_count=0
for raw in "${RAW_AREAS[@]:-}"; do
  [ -n "$raw" ] || continue
  IFS=',' read -r -a parts <<< "$raw"
  for part in "${parts[@]}"; do
    area="$(printf '%s' "$part" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [ -n "$area" ] || continue
    case "$area" in
      area:*) label="$area"; desc="$area" ;;
      *) label="area: ${area}"; desc="Area: ${area}" ;;
    esac
    gh label create "$label" -R "$REPO" --color bfd4f2 --description "$desc" --force >/dev/null
    area_count=$((area_count + 1))
  done
done
if [ "$area_count" -gt 0 ]; then
  echo "Synced ${area_count} area labels to ${REPO}."
fi

if [ -n "$WORKFLOW_OUT" ]; then
  pinned_sha="$(gh api repos/littledog-inds/.github/git/ref/heads/main --jq '.object.sha' | tr -d '\r\n')"
  if ! printf '%s' "$pinned_sha" | grep -Eq '^[0-9a-f]{40}$'; then
    echo "Error: failed to resolve 40-char commit SHA for littledog-inds/.github main branch." >&2
    exit 1
  fi
  [[ "$WORKFLOW_OUT" == -* ]] && WORKFLOW_OUT="./${WORKFLOW_OUT}"
  mkdir -p -- "$(dirname -- "$WORKFLOW_OUT")"
  cat > "$WORKFLOW_OUT" <<EOF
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
  group: triage-\${{ github.repository }}-\${{ github.event.issue.number || github.event_name }}
  cancel-in-progress: false

jobs:
  triage:
    uses: littledog-inds/.github/.github/workflows/triage-reusable.yml@${pinned_sha} # main
    with:
      issue_number: \${{ format('{0}', github.event.issue.number || '') }}
EOF
  echo "Wrote SHA-pinned caller workflow (${pinned_sha}) to ${WORKFLOW_OUT}."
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
  mkdir -p -- "$out_dir"

  if [ ! -e "$GITIGNORE_OUT" ] || [ "$FORCE_GITIGNORE" -eq 1 ]; then
    tmp_out="$(mktemp "${out_dir}/.gitignore.tmp.XXXXXX")"
    if ! cat -- "$GITIGNORE_TEMPLATE" > "$tmp_out" || ! mv -f -- "$tmp_out" "$GITIGNORE_OUT"; then
      rm -f -- "$tmp_out"
      exit 1
    fi
    echo "Wrote baseline .gitignore to ${GITIGNORE_OUT}."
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
    else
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
