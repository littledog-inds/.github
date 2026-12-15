#!/usr/bin/env node
/**
 * Org-wide PR Milestone & Category Label Sync.
 *
 * Syncs milestone and safe category labels (`type:*`, `area:*`, `priority: P0..P3`,
 * `accessibility`) onto a same-repo PR from its linked `Closes #N` / `Fixes #N` /
 * `Resolves #N` issues:
 * - Never checks out PR code.
 * - Skips fork PRs (live `pr.head.repo.full_name` must match `REPO`).
 * - Never overwrites a manually assigned milestone, `type:*`, or `priority:*` label.
 * - Never copies lifecycle, operational, effort, status, triage, or outcome labels.
 *
 * Zero external dependencies, zero shell interpolation.
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractClosingIssueRefs, stripNonProse } from './pr-lifecycle-ac.mjs';
export { stripNonProse };

const __filename = fileURLToPath(import.meta.url);
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const REQUEST_TIMEOUT_MS = 15_000;
const MAX_CLOSING_ISSUES = 10;

/**
 * Extract same-repo closing issue numbers from PR body prose.
 *
 * @param {string} body
 * @param {string} repo
 * @param {number} prNumber
 * @param {number} [maxIssues=10]
 * @returns {number[]}
 */
export function extractClosingIssueNumbers(body, repo, prNumber, maxIssues = MAX_CLOSING_ISSUES) {
  return extractClosingIssueRefs(body, repo, prNumber, maxIssues).issueNumbers;
}

/**
 * Normalize label arrays (strings or GitHub label objects).
 *
 * @param {unknown} rawLabels
 * @returns {string[]}
 */
export function extractLabelNames(rawLabels) {
  return (Array.isArray(rawLabels) ? rawLabels : [])
    .map((l) => (typeof l === 'string' ? l : l?.name || '').trim())
    .filter(Boolean);
}

/**
 * Verify an issue object belongs to the expected repository (guards against transferred issues).
 *
 * @param {Record<string, any>} issue
 * @param {string} repo
 * @returns {boolean}
 */
export function isSameRepoIssue(issue, repo) {
  if (!issue || typeof issue !== 'object') return false;
  const repoUrl = typeof issue.repository_url === 'string' ? issue.repository_url.trim().toLowerCase() : '';
  if (!repoUrl) return true;
  return repoUrl.endsWith(`/repos/${String(repo || '').trim().toLowerCase()}`);
}

/**
 * Compute deterministic milestone and category label additions for a PR from its linked issues.
 * Never overwrites an existing milestone, `type:*`, or `priority:*` label on the PR, and
 * never copies lifecycle/status/effort/triage/outcome labels.
 *
 * @param {Record<string, any>} livePr
 * @param {Array<Record<string, any>>} linkedIssues
 */
export function computePrMilestoneSyncPlan(livePr, linkedIssues) {
  const hasLiveMilestone = livePr?.milestone != null;
  const existingLabels = extractLabelNames(livePr?.labels);
  const existingLower = new Set(existingLabels.map((l) => l.toLowerCase()));
  const prHasType = [...existingLower].some((l) => l.startsWith('type:'));
  const prHasPriority = [...existingLower].some((l) => l.startsWith('priority:'));

  let targetMilestone = null;
  let sourceMilestoneIssue = null;
  const typeLabels = new Map();
  const areaLabels = new Map();
  let accessibilityLabel = null;
  let bestPriority = null;
  let bestPriorityRank = Number.POSITIVE_INFINITY;

  for (const issue of linkedIssues || []) {
    if (!issue || issue.pull_request) continue;

    const ms = issue.milestone;
    const msOpen = ms && (!ms.state || String(ms.state).toLowerCase() === 'open');
    if (!hasLiveMilestone && !targetMilestone && msOpen && Number.isInteger(ms.number)) {
      targetMilestone = ms;
      sourceMilestoneIssue = issue.number ?? null;
    }

    for (const label of extractLabelNames(issue.labels)) {
      const lower = label.toLowerCase();
      if (/^type:\s*\S/.test(lower)) {
        if (!typeLabels.has(lower)) typeLabels.set(lower, label);
      } else if (/^area:\s*\S/.test(lower)) {
        if (!areaLabels.has(lower)) areaLabels.set(lower, label);
      } else if (lower === 'accessibility') {
        accessibilityLabel ??= label;
      } else {
        const prioMatch = lower.match(/^priority:\s*p([0-3])$/);
        if (prioMatch) {
          const rank = Number(prioMatch[1]);
          if (rank < bestPriorityRank) {
            bestPriorityRank = rank;
            bestPriority = label;
          }
        }
      }
    }
  }

  const labelsToAdd = [];
  const queuedLower = new Set(existingLower);
  const queueLabel = (label) => {
    if (!label) return;
    const lower = label.toLowerCase();
    if (queuedLower.has(lower)) return;
    queuedLower.add(lower);
    labelsToAdd.push(label);
  };

  if (!prHasType) {
    for (const label of typeLabels.values()) queueLabel(label);
  }
  if (!prHasPriority && bestPriority) {
    queueLabel(bestPriority);
  }
  for (const label of areaLabels.values()) queueLabel(label);
  if (accessibilityLabel) queueLabel(accessibilityLabel);

  return {
    targetMilestone,
    sourceMilestoneIssue,
    labelsToAdd,
  };
}

/**
 * Fetch live PR and linked same-repo issues, then apply milestone & category labels.
 *
 * @param {{
 *   token: string,
 *   repo: string,
 *   prNumber: number,
 *   apiBase?: string,
 *   fetchImpl?: typeof fetch,
 *   log?: (msg: string) => void,
 * }} opts
 */
export async function syncPrMilestone({
  token,
  repo,
  prNumber,
  apiBase = 'https://api.github.com',
  fetchImpl = fetch,
  log = (msg) => console.log(msg),
}) {
  const cleanRepo = String(repo || '').trim();
  if (!token || !REPO_RE.test(cleanRepo)) {
    throw new Error('GITHUB_TOKEN and valid REPO ("owner/repo") are required.');
  }
  if (!Number.isSafeInteger(prNumber) || prNumber <= 0) {
    throw new Error(`Invalid PR number: ${String(prNumber)}`);
  }

  const cleanApi = String(apiBase || 'https://api.github.com').replace(/\/+$/, '');
  const baseUrl = new URL(`${cleanApi}/`);
  const expectedOrigin = baseUrl.origin;

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'littledog-pr-milestone-sync',
  };

  const apiFetch = async (urlPath, init = {}) => {
    const relativePath = String(urlPath).replace(/^\/+/, '');
    const target = new URL(relativePath, baseUrl);
    if (target.origin !== expectedOrigin || !target.pathname.startsWith(baseUrl.pathname)) {
      throw new Error(`Refusing to send token to unexpected endpoint: ${target.origin}${target.pathname}`);
    }
    return fetchImpl(target.href, {
      ...init,
      headers: { ...headers, ...(init.headers || {}) },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  };

  const livePrRes = await apiFetch(`/repos/${cleanRepo}/pulls/${prNumber}`);
  if (!livePrRes.ok) {
    throw new Error(`Failed to fetch PR #${prNumber}: HTTP ${livePrRes.status}`);
  }
  const livePr = await livePrRes.json();

  if ((livePr?.head?.repo?.full_name || '').toLowerCase() !== cleanRepo.toLowerCase()) {
    log(`PR #${prNumber} is from a fork; skipping.`);
    return { skipped: true, reason: 'fork', prNumber, issueNumbers: [], assignedMilestone: null, addedLabels: [] };
  }

  const issueNumbers = extractClosingIssueNumbers(livePr?.body || '', cleanRepo, prNumber);
  if (issueNumbers.length === 0) {
    log(`PR #${prNumber} has no same-repo closing issue references; skipping.`);
    return { skipped: true, reason: 'no-linked-issues', prNumber, issueNumbers: [], assignedMilestone: null, addedLabels: [] };
  }

  const linkedIssues = [];
  for (const num of issueNumbers) {
    const res = await apiFetch(`/repos/${cleanRepo}/issues/${num}`);
    if (res.status === 404 || res.status === 410) continue;
    if (!res.ok) {
      throw new Error(`Failed to fetch issue #${num}: HTTP ${res.status}`);
    }
    const issue = await res.json();
    if (issue?.pull_request) continue;
    if (!isSameRepoIssue(issue, cleanRepo)) continue;
    linkedIssues.push(issue);
  }

  // Re-fetch live PR right before planning writes so concurrent manual edits are never overwritten.
  const freshPrRes = await apiFetch(`/repos/${cleanRepo}/pulls/${prNumber}`);
  if (!freshPrRes.ok) {
    throw new Error(`Failed to re-fetch PR #${prNumber}: HTTP ${freshPrRes.status}`);
  }
  const freshPr = await freshPrRes.json();
  if ((freshPr?.head?.repo?.full_name || '').toLowerCase() !== cleanRepo.toLowerCase()) {
    log(`PR #${prNumber} is from a fork; skipping.`);
    return { skipped: true, reason: 'fork', prNumber, issueNumbers: [], assignedMilestone: null, addedLabels: [] };
  }
  const freshIssueNumbers = extractClosingIssueNumbers(freshPr?.body || '', cleanRepo, prNumber);
  if (freshIssueNumbers.join(',') !== issueNumbers.join(',')) {
    log(`PR #${prNumber} closing issue references changed mid-run; skipping stale write.`);
    return { skipped: true, reason: 'pr-changed', prNumber, issueNumbers: freshIssueNumbers, assignedMilestone: null, addedLabels: [] };
  }

  const plan = computePrMilestoneSyncPlan(freshPr, linkedIssues);

  let assignedMilestone = null;
  if (plan.targetMilestone) {
    const patchRes = await apiFetch(`/repos/${cleanRepo}/issues/${prNumber}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ milestone: plan.targetMilestone.number }),
    });
    if (!patchRes.ok) {
      throw new Error(`Failed to set milestone on PR #${prNumber}: HTTP ${patchRes.status}`);
    }
    assignedMilestone = plan.targetMilestone;
    log(
      `Assigned milestone "${plan.targetMilestone.title || plan.targetMilestone.number}" to PR #${prNumber} from issue #${plan.sourceMilestoneIssue}.`,
    );
  }

  let labelsToAdd = plan.labelsToAdd;
  if (assignedMilestone && labelsToAdd.length > 0) {
    // Re-read PR after milestone PATCH so concurrent manual type/priority labels or body edits are never conflicted.
    const postPatchPrRes = await apiFetch(`/repos/${cleanRepo}/pulls/${prNumber}`);
    if (!postPatchPrRes.ok) {
      log(`PR #${prNumber} post-milestone refresh failed (HTTP ${postPatchPrRes.status}); deferring label writes.`);
      labelsToAdd = [];
    } else {
      const postPatchPr = await postPatchPrRes.json();
      const postRefs = extractClosingIssueNumbers(postPatchPr?.body || '', cleanRepo, prNumber);
      if (postRefs.join(',') !== issueNumbers.join(',')) {
        log(`PR #${prNumber} closing issue references changed after milestone write; skipping stale label writes.`);
        labelsToAdd = [];
      } else {
        labelsToAdd = computePrMilestoneSyncPlan(postPatchPr, linkedIssues).labelsToAdd;
      }
    }
  }

  if (labelsToAdd.length > 0) {
    const labelsRes = await apiFetch(`/repos/${cleanRepo}/issues/${prNumber}/labels`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ labels: labelsToAdd }),
    });
    if (!labelsRes.ok) {
      throw new Error(`Failed to add labels on PR #${prNumber}: HTTP ${labelsRes.status}`);
    }
    log(`Added labels [${labelsToAdd.join(', ')}] to PR #${prNumber}.`);
  } else if (!assignedMilestone) {
    log(`PR #${prNumber} already up to date; no milestone or label changes needed.`);
  }

  return {
    skipped: false,
    reason: null,
    prNumber,
    issueNumbers,
    assignedMilestone,
    sourceMilestoneIssue: plan.sourceMilestoneIssue,
    addedLabels: labelsToAdd,
  };
}

async function main() {
  const token = (process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '').trim();
  const repo = (process.env.REPO || process.env.GITHUB_REPOSITORY || '').trim();
  const prRaw = String(process.env.PR_NUMBER || '').trim();
  const prNumber = /^[1-9][0-9]*$/.test(prRaw) ? Number(prRaw) : 0;
  const apiBase = process.env.GITHUB_API_URL || 'https://api.github.com';

  await syncPrMilestone({ token, repo, prNumber, apiBase });
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isEntrypoint) {
  main().catch((err) => {
    console.error(`[pr-milestone-sync] ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
