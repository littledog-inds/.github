<#
.SYNOPSIS
  Sync universal triage labels, optionally prune unused overlapping GitHub defaults, and (optionally) write the caller triage workflow for any GitHub repository.
.EXAMPLE
  pwsh -NoProfile -File .\scripts\bootstrap-repo.ps1 -Repo littledog-inds/harness-mgr -PruneDefaults -AreaLabels "tui,cli,scanner" -WriteWorkflowTo ..\harness-manager\.github\workflows\triage.yml
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Repo,
  [string[]]$AreaLabels = @(),
  [string]$WriteWorkflowTo,
  [switch]$PruneDefaults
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

function Parse-RepoSpec {
  param([Parameter(Mandatory)][string]$Spec)
  $parts = @($Spec -split '/')
  if ($parts.Count -eq 2 -and $parts[0] -and $parts[1]) {
    return @{ Host = $null; Owner = $parts[0]; Name = $parts[1] }
  }
  if ($parts.Count -eq 3 -and $parts[0] -and $parts[1] -and $parts[2]) {
    return @{ Host = $parts[0]; Owner = $parts[1]; Name = $parts[2] }
  }
  throw "Invalid -Repo '$Spec'. Expected [HOST/]OWNER/NAME."
}

$repoSpec = Parse-RepoSpec -Spec $Repo

$labelsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'labels.json'
$labels = Get-Content -LiteralPath $labelsPath -Raw | ConvertFrom-Json

foreach ($l in $labels) {
  Invoke-GhChecked -ArgsList @('label', 'create', $l.name, '-R', $Repo, '--color', $l.color, '--description', $l.description, '--force')
}
Write-Host "Synced $($labels.Count) universal labels to $Repo."

if ($PruneDefaults) {
  # Stock GitHub default labels that overlap our universal type:/outcome: taxonomy (color + description verified before deletion).
  $stockDefaults = [ordered]@{
    'bug'           = @{ color = 'd73a4a'; desc = "Something isn't working" }
    'enhancement'   = @{ color = 'a2eeef'; desc = 'New feature or request' }
    'documentation' = @{ color = '0075ca'; desc = 'Improvements or additions to documentation' }
    'duplicate'     = @{ color = 'cfd3d7'; desc = 'This issue or pull request already exists' }
    'wontfix'       = @{ color = 'ffffff'; desc = 'This will not be worked on' }
    'invalid'       = @{ color = 'e4e669'; desc = "This doesn't seem right" }
    'question'      = @{ color = 'd876e3'; desc = 'Further information is requested' }
  }

  $singleQuery = @'
query($owner: String!, $name: String!, $label: String!) {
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
}
'@

  $deleteMutation = @'
mutation($id: ID!) {
  deleteLabel(input: { id: $id }) {
    clientMutationId
  }
}
'@

  $apiArgs = @('api', 'graphql')
  if ($repoSpec.Host) { $apiArgs += @('--hostname', $repoSpec.Host) }
  $pruned = 0
  $skipped = @()

  foreach ($def in $stockDefaults.Keys) {
    $payload = @{
      query     = $singleQuery
      variables = @{ owner = [string]$repoSpec.Owner; name = [string]$repoSpec.Name; label = [string]$def }
    } | ConvertTo-Json -Depth 4 -Compress

    $gqlRaw = $payload | & gh @apiArgs --input -
    if ($LASTEXITCODE -ne 0) {
      throw "gh api graphql label lookup for $Repo ($def) failed with exit code $LASTEXITCODE"
    }
    $repoNode = ($gqlRaw | ConvertFrom-Json).data.repository
    if ($repoNode.hasDiscussionsEnabled) {
      Write-Warning "Skipped default-label pruning on ${Repo}: Discussions are enabled (verify label usage manually)."
      break
    }
    $lbl = $repoNode.label
    if ($null -eq $lbl) { continue }

    $expected = $stockDefaults[$def]
    $colorMatch = ([string]$lbl.color).ToLowerInvariant() -eq $expected.color
    $descMatch = ([string]$lbl.description) -ceq $expected.desc
    if (-not $lbl.isDefault -or -not $colorMatch -or -not $descMatch) {
      $skipped += "$def (customized)"
      continue
    }
    $uses = [int]$lbl.issues.totalCount + [int]$lbl.pullRequests.totalCount
    if ($uses -gt 0) {
      $skipped += "$def ($uses issue/PR ref(s))"
      continue
    }

    $delPayload = @{
      query     = $deleteMutation
      variables = @{ id = [string]$lbl.id }
    } | ConvertTo-Json -Depth 4 -Compress

    $prevNativeErr = $null
    if (Test-Path Variable:PSNativeCommandUseErrorActionPreference) {
      $prevNativeErr = $PSNativeCommandUseErrorActionPreference
      $PSNativeCommandUseErrorActionPreference = $false
    }
    try {
      $delOut = ($delPayload | & gh @apiArgs --input - 2>&1) | Out-String
      $delExit = $LASTEXITCODE
    } finally {
      if ($null -ne $prevNativeErr) { $PSNativeCommandUseErrorActionPreference = $prevNativeErr }
    }

    if ($delExit -eq 0) {
      $pruned++
      continue
    }
    # Treat confirmed NOT_FOUND on this exact label ID as an idempotent concurrent removal; propagate other failures.
    if ($delOut -match '"type"\s*:\s*"NOT_FOUND"' -or $delOut -match 'Could not resolve to a node with the global id') {
      continue
    }
    throw "deleteLabel for $def ($($lbl.id)) on $Repo failed: $delOut"
  }

  if ($pruned -gt 0) {
    Write-Host "Pruned $pruned unused overlapping GitHub default label(s) from $Repo."
  }
  if ($skipped.Count -gt 0) {
    Write-Warning "Skipped default label(s) on $Repo (migrate or verify manually): $($skipped -join '; ')"
  }
}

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
