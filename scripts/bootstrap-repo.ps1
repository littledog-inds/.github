<#
.SYNOPSIS
  Sync universal triage labels and (optionally) write the caller triage workflow for any GitHub repository.
.EXAMPLE
  pwsh -NoProfile -File .\scripts\bootstrap-repo.ps1 -Repo littledog-inds/harness-manager -AreaLabels "tui,cli,scanner" -WriteWorkflowTo ..\harness-manager\.github\workflows\triage.yml
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Repo,
  [string[]]$AreaLabels = @(),
  [string]$WriteWorkflowTo
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-GhChecked {
  param([Parameter(Mandatory)][string[]]$ArgsList)
  & gh @ArgsList
  if ($LASTEXITCODE -ne 0) {
    throw "gh $($ArgsList -join ' ') failed with exit code $LASTEXITCODE"
  }
}

$labelsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'labels.json'
$labels = Get-Content -LiteralPath $labelsPath -Raw | ConvertFrom-Json

foreach ($l in $labels) {
  Invoke-GhChecked -ArgsList @('label', 'create', $l.name, '-R', $Repo, '--color', $l.color, '--description', $l.description, '--force')
}
Write-Host "Synced $($labels.Count) universal labels to $Repo."

$parsedAreas = @(
  $AreaLabels |
    ForEach-Object { $_ -split ',' } |
    ForEach-Object { $_.Trim() } |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
    Select-Object -Unique
)

foreach ($area in $parsedAreas) {
  $name = if ($area -like 'area:*') { $area } else { "area: $area" }
  $desc = if ($area -like 'area:*') { $area } else { "Area: $area" }
  Invoke-GhChecked -ArgsList @('label', 'create', $name, '-R', $Repo, '--color', 'bfd4f2', '--description', $desc, '--force')
}
if ($parsedAreas.Count -gt 0) {
  Write-Host "Synced $($parsedAreas.Count) area labels to $Repo."
}

if ($WriteWorkflowTo) {
  $pinnedSha = (& gh api repos/littledog-inds/.github/git/ref/heads/main --jq '.object.sha').Trim()
  if ($LASTEXITCODE -ne 0 -or $pinnedSha -notmatch '^[0-9a-f]{40}$') {
    throw "Failed to resolve 40-char commit SHA for littledog-inds/.github main branch."
  }
  $caller = @"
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
  group: triage-`${{ github.repository }}-`${{ github.event.issue.number || github.event_name }}
  cancel-in-progress: false

jobs:
  triage:
    uses: littledog-inds/.github/.github/workflows/triage-reusable.yml@$pinnedSha # main
    with:
      issue_number: `${{ format('{0}', github.event.issue.number || '') }}
"@
  $parent = Split-Path -Parent $WriteWorkflowTo
  if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
  }
  Set-Content -LiteralPath $WriteWorkflowTo -Value $caller -Encoding UTF8 -NoNewline
  Write-Host "Wrote SHA-pinned caller workflow ($pinnedSha) to $WriteWorkflowTo."
}
