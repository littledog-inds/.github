#!/usr/bin/env bash
set -euo pipefail

# Sync universal triage labels (and optional area:* labels / caller workflow) to any GitHub repo.
# Usage: bash ./scripts/bootstrap-repo.sh <owner/repo> [--write-workflow <path>] [area1,area2 ...]

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <owner/repo> [--write-workflow <path>] [area1 area2 ...]" >&2
  exit 2
fi

REPO="$1"
shift

WORKFLOW_OUT=""
RAW_AREAS=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --write-workflow)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "Error: --write-workflow requires a file path." >&2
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
    *)
      RAW_AREAS+=("$1")
      shift
      ;;
  esac
done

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
  mkdir -p "$(dirname "$WORKFLOW_OUT")"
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
