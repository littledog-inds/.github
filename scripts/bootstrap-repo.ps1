<#
.SYNOPSIS
  Sync universal triage labels, optionally prune unused overlapping GitHub defaults, and (optionally) write SHA-pinned caller workflows and baseline .gitignore for any GitHub repository.
.EXAMPLE
  pwsh -NoProfile -File .\scripts\bootstrap-repo.ps1 -Repo littledog-inds/harness-mgr -PruneDefaults -AreaLabels "tui,cli,scanner" -WriteWorkflowSuiteTo ..\harness-manager\.github\workflows -WriteGitignoreTo ..\harness-manager\.gitignore
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Repo,
  [string[]]$AreaLabels = @(),
  [string]$WriteWorkflowTo,
  [string]$WriteWorkflowSuiteTo,
  [string]$PinSha,
  [string]$DefaultBranch = 'main',
  [switch]$ForceWorkflows,
  [string]$WriteGitignoreTo,
  [switch]$ForceGitignore,
  [switch]$PruneDefaults,
  [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ForceGitignore -and -not $WriteGitignoreTo) {
  throw 'Error: -ForceGitignore requires -WriteGitignoreTo <path>.'
}
if ($ForceWorkflows -and -not $WriteWorkflowSuiteTo) {
  throw 'Error: -ForceWorkflows requires -WriteWorkflowSuiteTo <dir>.'
}
if ($PinSha -and $PinSha -cnotmatch '\A[0-9a-f]{40}\z') {
  throw "Error: -PinSha must be a 40-character lowercase commit SHA (got '$PinSha')."
}
if (-not $DefaultBranch -or $DefaultBranch -match '[\r\n\s''"\[\],#]' -or $DefaultBranch.Contains('..') -or $DefaultBranch.StartsWith('/')) {
  throw "Error: -DefaultBranch must be a valid single branch name (got '$DefaultBranch')."
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:resolvedPinnedSha = $null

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

function Resolve-PinnedSha {
  if ($script:resolvedPinnedSha) {
    return $script:resolvedPinnedSha
  }
  if ($PinSha) {
    $script:resolvedPinnedSha = $PinSha
    return $script:resolvedPinnedSha
  }
  $sha = (& gh api repos/littledog-inds/.github/git/ref/heads/main --jq '.object.sha').Trim()
  if ($LASTEXITCODE -ne 0 -or $sha -cnotmatch '\A[0-9a-f]{40}\z') {
    throw "Failed to resolve 40-char commit SHA for littledog-inds/.github main branch."
  }
  $script:resolvedPinnedSha = $sha
  return $script:resolvedPinnedSha
}

function Write-FileAtomicNoBom {
  param(
    [Parameter(Mandatory)][string]$TargetPath,
    [Parameter(Mandatory)][string]$Content
  )
  $parentDir = Split-Path -Parent $TargetPath
  if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
  }
  $baseName = Split-Path -Leaf $TargetPath
  $tmpPath = Join-Path $parentDir (".$baseName.tmp.$([System.Guid]::NewGuid().ToString('N'))")
  try {
    [System.IO.File]::WriteAllText($tmpPath, $Content, $utf8NoBom)
    Move-Item -LiteralPath $tmpPath -Destination $TargetPath -Force
  } catch {
    if (Test-Path -LiteralPath $tmpPath) { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue }
    throw
  }
}

function Write-FileExclusiveNoBom {
  param(
    [Parameter(Mandatory)][string]$TargetPath,
    [Parameter(Mandatory)][string]$Content
  )
  $parentDir = Split-Path -Parent $TargetPath
  if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
  }
  $bytes = $utf8NoBom.GetBytes($Content)
  $fs = $null
  try {
    $fs = [System.IO.File]::Open($TargetPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  } catch [System.IO.IOException] {
    if (Test-Path -LiteralPath $TargetPath) {
      return $false
    }
    throw
  }
  try {
    $fs.Write($bytes, 0, $bytes.Length)
    $fs.Flush()
    return $true
  } catch {
    $fs.Dispose()
    $fs = $null
    Remove-Item -LiteralPath $TargetPath -Force -ErrorAction SilentlyContinue
    throw
  } finally {
    if ($null -ne $fs) { $fs.Dispose() }
  }
}

function Test-ByteArrayEqual {
  param(
    [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Left,
    [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Right
  )
  if ($Left.Length -ne $Right.Length) { return $false }
  for ($i = 0; $i -lt $Left.Length; $i++) {
    if ($Left[$i] -ne $Right[$i]) { return $false }
  }
  return $true
}

function Format-WorkflowTemplate {
  param(
    [Parameter(Mandatory)][string]$Template,
    [Parameter(Mandatory)][string]$Sha,
    [string]$Branch = 'main'
  )
  $normalized = ($Template -replace "`r`n", "`n").Replace('__PINNED_SHA__', $Sha).Replace('__DEFAULT_BRANCH__', $Branch)
  if (-not $normalized.EndsWith("`n")) {
    $normalized += "`n"
  }
  return $normalized
}

function Get-CallerWorkflowSuite {
  param(
    [Parameter(Mandatory)][string]$Sha,
    [string]$Branch = 'main'
  )

  $triageTemplate = @'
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
'@

  $issueHygieneTemplate = @'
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
'@

  $aiTriageTemplate = @'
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
'@

  $prMilestoneSyncTemplate = @'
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
'@

  $prAcGateTemplate = @'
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
'@

  $prAcCheckoffTemplate = @'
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
'@

  $secretsTemplate = @'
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
'@

  $actionlintTemplate = @'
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
'@

  $zizmorTemplate = @'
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
'@

  return [ordered]@{
    'triage.yml'            = Format-WorkflowTemplate -Template $triageTemplate -Sha $Sha -Branch $Branch
    'issue-hygiene.yml'     = Format-WorkflowTemplate -Template $issueHygieneTemplate -Sha $Sha -Branch $Branch
    'ai-triage.yml'         = Format-WorkflowTemplate -Template $aiTriageTemplate -Sha $Sha -Branch $Branch
    'pr-milestone-sync.yml' = Format-WorkflowTemplate -Template $prMilestoneSyncTemplate -Sha $Sha -Branch $Branch
    'pr-ac-gate.yml'        = Format-WorkflowTemplate -Template $prAcGateTemplate -Sha $Sha -Branch $Branch
    'pr-ac-checkoff.yml'    = Format-WorkflowTemplate -Template $prAcCheckoffTemplate -Sha $Sha -Branch $Branch
    'secrets.yml'           = Format-WorkflowTemplate -Template $secretsTemplate -Sha $Sha -Branch $Branch
    'actionlint.yml'        = Format-WorkflowTemplate -Template $actionlintTemplate -Sha $Sha -Branch $Branch
    'zizmor.yml'            = Format-WorkflowTemplate -Template $zizmorTemplate -Sha $Sha -Branch $Branch
  }
}

$repoSpec = Parse-RepoSpec -Spec $Repo

$labelsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'labels.json'
$labels = Get-Content -LiteralPath $labelsPath -Raw | ConvertFrom-Json

if ($DryRun) {
  Write-Host "[dry-run] Would sync $($labels.Count) universal labels to $Repo."
} else {
  foreach ($l in $labels) {
    Invoke-GhChecked -ArgsList @('label', 'create', $l.name, '-R', $Repo, '--color', $l.color, '--description', $l.description, '--force')
  }
  Write-Host "Synced $($labels.Count) universal labels to $Repo."
}

if ($PruneDefaults) {
  if ($DryRun) {
    Write-Host "[dry-run] Would check and prune unused overlapping GitHub default labels on $Repo."
  } else {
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
}

$parsedAreas = @(
  $AreaLabels |
    ForEach-Object { $_ -split ',' } |
    ForEach-Object { $_.Trim() } |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
    Select-Object -Unique
)

if ($parsedAreas.Count -gt 0) {
  if ($DryRun) {
    Write-Host "[dry-run] Would sync $($parsedAreas.Count) area labels to $Repo."
  } else {
    foreach ($area in $parsedAreas) {
      $name = if ($area -like 'area:*') { $area } else { "area: $area" }
      $desc = if ($area -like 'area:*') { $area } else { "Area: $area" }
      Invoke-GhChecked -ArgsList @('label', 'create', $name, '-R', $Repo, '--color', 'bfd4f2', '--description', $desc, '--force')
    }
    Write-Host "Synced $($parsedAreas.Count) area labels to $Repo."
  }
}

if ($WriteWorkflowTo) {
  $pinnedSha = Resolve-PinnedSha
  $targetWf = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WriteWorkflowTo)
  $existingWf = Get-Item -LiteralPath $targetWf -Force -ErrorAction SilentlyContinue
  if ($null -ne $existingWf) {
    if ($existingWf.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
      throw "Refusing to modify symlink/reparse point target: $targetWf"
    }
    if ($existingWf.PSIsContainer) {
      throw "Target path is a directory, not a regular file: $targetWf"
    }
  }
  $suite = Get-CallerWorkflowSuite -Sha $pinnedSha
  if ($DryRun) {
    Write-Host "[dry-run] Would write SHA-pinned caller workflow ($pinnedSha) to $targetWf."
  } else {
    Write-FileAtomicNoBom -TargetPath $targetWf -Content $suite['triage.yml']
    Write-Host "Wrote SHA-pinned caller workflow ($pinnedSha) to $targetWf."
  }
}

if ($WriteWorkflowSuiteTo) {
  $pinnedSha = Resolve-PinnedSha
  $suiteDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WriteWorkflowSuiteTo).TrimEnd('\', '/')
  if (-not $suiteDir) { $suiteDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WriteWorkflowSuiteTo) }
  $suiteParent = Split-Path -Parent $suiteDir
  if ($suiteParent -and (Split-Path -Leaf $suiteParent) -eq '.github') {
    $parentItem = Get-Item -LiteralPath $suiteParent -Force -ErrorAction SilentlyContinue
    if ($null -ne $parentItem -and ($parentItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
      throw "Refusing to modify symlink/reparse point ancestor directory: $suiteParent"
    }
  }
  $existingDir = Get-Item -LiteralPath $suiteDir -Force -ErrorAction SilentlyContinue
  if ($null -ne $existingDir) {
    if ($existingDir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
      throw "Refusing to modify symlink/reparse point target directory: $suiteDir"
    }
    if (-not $existingDir.PSIsContainer) {
      throw "Target workflow suite path is not a directory: $suiteDir"
    }
  }

  $suite = Get-CallerWorkflowSuite -Sha $pinnedSha -Branch $DefaultBranch
  $writtenCount = 0
  $overwrittenCount = 0
  $skippedCount = 0
  $unchangedCount = 0

  foreach ($wfName in $suite.Keys) {
    $targetFile = Join-Path $suiteDir $wfName
    $content = $suite[$wfName]
    $expectedBytes = $utf8NoBom.GetBytes($content)
    $existingItem = Get-Item -LiteralPath $targetFile -Force -ErrorAction SilentlyContinue

    if ($null -ne $existingItem) {
      if ($existingItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to modify symlink/reparse point target: $targetFile"
      }
      if ($existingItem.PSIsContainer) {
        throw "Target path is a directory, not a regular file: $targetFile"
      }
      if (-not $ForceWorkflows) {
        $skippedCount++
        if ($DryRun) {
          Write-Host "[dry-run] Would skip existing workflow: $targetFile"
        } else {
          Write-Host "Skipped existing workflow: $targetFile"
        }
        continue
      }
      $currentBytes = [System.IO.File]::ReadAllBytes($targetFile)
      if (Test-ByteArrayEqual -Left $currentBytes -Right $expectedBytes) {
        $unchangedCount++
        if ($DryRun) {
          Write-Host "[dry-run] Would keep unchanged workflow: $targetFile"
        } else {
          Write-Host "Workflow already up to date: $targetFile"
        }
        continue
      }
      $overwrittenCount++
      if ($DryRun) {
        Write-Host "[dry-run] Would overwrite workflow ($pinnedSha): $targetFile"
      } else {
        Write-FileAtomicNoBom -TargetPath $targetFile -Content $content
        Write-Host "Overwrote SHA-pinned workflow ($pinnedSha): $targetFile"
      }
    } else {
      if ($DryRun) {
        $writtenCount++
        Write-Host "[dry-run] Would write workflow ($pinnedSha): $targetFile"
      } else {
        if ($ForceWorkflows) {
          Write-FileAtomicNoBom -TargetPath $targetFile -Content $content
          $writtenCount++
          Write-Host "Wrote SHA-pinned workflow ($pinnedSha): $targetFile"
        } elseif (Write-FileExclusiveNoBom -TargetPath $targetFile -Content $content) {
          $writtenCount++
          Write-Host "Wrote SHA-pinned workflow ($pinnedSha): $targetFile"
        } else {
          $skippedCount++
          Write-Host "Skipped existing workflow: $targetFile"
        }
      }
    }
  }

  $prefix = if ($DryRun) { '[dry-run] ' } else { '' }
  Write-Host "${prefix}Workflow suite ($pinnedSha): $writtenCount written, $overwrittenCount overwritten, $skippedCount skipped, $unchangedCount unchanged in $suiteDir."
}

if ($WriteGitignoreTo) {
  $gitignoreTemplatePath = Join-Path (Split-Path -Parent $PSScriptRoot) '.gitignore'
  if (-not (Test-Path -LiteralPath $gitignoreTemplatePath -PathType Leaf)) {
    throw "Baseline .gitignore template not found at $gitignoreTemplatePath."
  }
  $templateItem = Get-Item -LiteralPath $gitignoreTemplatePath -Force
  if ($templateItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw "Refusing to read symlink/reparse point template: $gitignoreTemplatePath"
  }

  $targetPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WriteGitignoreTo)
  $existingItem = Get-Item -LiteralPath $targetPath -Force -ErrorAction SilentlyContinue
  if ($null -ne $existingItem) {
    if ($existingItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
      throw "Refusing to modify symlink/reparse point target: $targetPath"
    }
    if ($existingItem.PSIsContainer) {
      $targetPath = Join-Path $targetPath '.gitignore'
      $childItem = Get-Item -LiteralPath $targetPath -Force -ErrorAction SilentlyContinue
      if ($null -ne $childItem) {
        if ($childItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
          throw "Refusing to modify symlink/reparse point target: $targetPath"
        }
        if ($childItem.PSIsContainer) {
          throw "Target path is a directory, not a regular file: $targetPath"
        }
      }
    }
  }

  $templateContent = [System.IO.File]::ReadAllText($gitignoreTemplatePath, $utf8NoBom)

  if (-not (Test-Path -LiteralPath $targetPath) -or $ForceGitignore) {
    if ($DryRun) {
      Write-Host "[dry-run] Would write baseline .gitignore to $targetPath."
    } else {
      Write-FileAtomicNoBom -TargetPath $targetPath -Content $templateContent
      Write-Host "Wrote baseline .gitignore to $targetPath."
    }
  } else {
    $existingContent = [System.IO.File]::ReadAllText($targetPath, $utf8NoBom)
    $existingSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($existingLine in ($existingContent -split "`r?`n")) {
      [void]$existingSet.Add($existingLine)
    }

    $missing = New-Object 'System.Collections.Generic.List[string]'
    $addedEnvGlob = $false
    $addedVscodeGlob = $false
    foreach ($rawLine in ($templateContent -split "`r?`n")) {
      $line = $rawLine.TrimEnd("`r")
      if ([string]::IsNullOrEmpty($line) -or $line.StartsWith('#')) { continue }
      if (-not $existingSet.Contains($line)) {
        [void]$missing.Add($line)
        if ($line -eq '.env.*') { $addedEnvGlob = $true }
        elseif ($line -eq '.vscode/*') { $addedVscodeGlob = $true }
      } else {
        if ($line -eq '!.env.example' -and $addedEnvGlob) {
          [void]$missing.Add($line)
        } elseif ($line -eq '!.vscode/extensions.json' -and $addedVscodeGlob) {
          [void]$missing.Add($line)
        }
      }
    }

    if ($missing.Count -eq 0) {
      Write-Host "Baseline .gitignore entries already present in $targetPath (unchanged)."
    } elseif ($DryRun) {
      Write-Host "[dry-run] Would append $($missing.Count) missing baseline .gitignore pattern(s) to $targetPath (non-destructive)."
    } else {
      $sb = New-Object System.Text.StringBuilder
      [void]$sb.Append($existingContent)
      if ($existingContent.Length -gt 0) {
        if (-not $existingContent.EndsWith("`n")) {
          [void]$sb.Append("`n")
        }
        [void]$sb.Append("`n")
      }
      [void]$sb.Append("# Added by littledog-inds/.github baseline .gitignore`n")
      foreach ($m in $missing) {
        [void]$sb.Append($m)
        [void]$sb.Append("`n")
      }
      Write-FileAtomicNoBom -TargetPath $targetPath -Content $sb.ToString()
      Write-Host "Appended $($missing.Count) missing baseline .gitignore pattern(s) to $targetPath (non-destructive)."
    }
  }
}
