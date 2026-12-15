import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  stripNonProse,
  extractClosingIssueNumbers,
  computePrMilestoneSyncPlan,
  syncPrMilestone,
} from '../scripts/pr-milestone-sync.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO = 'littledog-inds/demo';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('extractClosingIssueNumbers parses same-repo keywords and ignores fences, inline code, comments, and cross-repo refs', () => {
  const body = [
    'Summary of change.',
    'Closes #12, fixes: #34 and resolves littledog-inds/demo#56.',
    'Also fixed #12 (duplicate) and closes #99 (self PR).',
    'Closes other-org/other-repo#77',
    '```md',
    'Closes #101',
    '```',
    '~~~',
    'Fixes #102',
    '~~~',
    '`Resolves #103`',
    '``Closes #105``',
    '<!-- Closes #104 -->',
    "Unmatched backtick ` still lets Closes #88 parse.",
  ].join('\n');

  assert.deepEqual(extractClosingIssueNumbers(body, REPO, 99), [12, 34, 56, 88]);
  assert.equal(stripNonProse('a `b` ``c`` <!-- d --> e').replace(/\s+/g, ' ').trim(), 'a e');
});

test('computePrMilestoneSyncPlan copies milestone and category labels without overwriting manual metadata or copying lifecycle labels', () => {
  const prEmpty = { number: 50, milestone: null, labels: [{ name: 'pr: hold' }] };
  const issues = [
    {
      number: 10,
      milestone: { number: 7, title: 'v2.15.0', state: 'open' },
      labels: [
        { name: 'type: bug' },
        { name: 'area: cli' },
        { name: 'priority: P2' },
        { name: 'effort: M' },
        { name: 'status: in progress' },
        { name: 'triage: needed' },
        { name: 'outcome: shipped' },
        { name: 'milestone: pinned' },
      ],
    },
    {
      number: 11,
      milestone: { number: 8, title: 'v2.16.0', state: 'open' },
      labels: [
        { name: 'type: perf' },
        { name: 'area: tui' },
        { name: 'priority: P1' },
        { name: 'accessibility' },
      ],
    },
  ];

  const plan = computePrMilestoneSyncPlan(prEmpty, issues);
  assert.equal(plan.targetMilestone.number, 7);
  assert.equal(plan.sourceMilestoneIssue, 10);
  assert.deepEqual(plan.labelsToAdd, ['type: bug', 'type: perf', 'priority: P1', 'area: cli', 'area: tui', 'accessibility']);

  // Existing manual milestone, type:*, and priority:* are preserved; area:* and accessibility still added.
  const prManual = {
    number: 50,
    milestone: { number: 99, title: 'v3.0.0' },
    labels: [{ name: 'type: chore' }, { name: 'priority: P0' }, { name: 'area: cli' }],
  };
  const manualPlan = computePrMilestoneSyncPlan(prManual, issues);
  assert.equal(manualPlan.targetMilestone, null);
  assert.deepEqual(manualPlan.labelsToAdd, ['area: tui', 'accessibility']);

  // Closed issue milestones are not copied.
  const closedMsPlan = computePrMilestoneSyncPlan(prEmpty, [
    { number: 12, milestone: { number: 3, title: 'v1.0.0', state: 'closed' }, labels: [{ name: 'type: docs' }] },
  ]);
  assert.equal(closedMsPlan.targetMilestone, null);
  assert.deepEqual(closedMsPlan.labelsToAdd, ['type: docs']);
});

test('syncPrMilestone skips fork PRs without writing and ignores PRs/transferred issues', async () => {
  const writes = [];
  const forkFetch = async (url, init = {}) => {
    if ((init.method || 'GET') !== 'GET') writes.push({ url, init });
    return jsonResponse({
      number: 50,
      body: 'Closes #10',
      head: { repo: { full_name: 'attacker/demo' } },
      milestone: null,
      labels: [],
    });
  };
  const forkRes = await syncPrMilestone({ token: 'ghs_test', repo: REPO, prNumber: 50, fetchImpl: forkFetch, log: () => {} });
  assert.equal(forkRes.skipped, true);
  assert.equal(forkRes.reason, 'fork');
  assert.equal(writes.length, 0);

  const sameRepoWrites = [];
  const sameRepoFetch = async (url, init = {}) => {
    const method = (init.method || 'GET').toUpperCase();
    if (method !== 'GET') {
      sameRepoWrites.push({ method, url, body: JSON.parse(init.body) });
      return jsonResponse({});
    }
    if (url.endsWith('/pulls/50')) {
      return jsonResponse({
        number: 50,
        body: 'Closes #10\nFixes #11\nResolves #12',
        head: { repo: { full_name: REPO } },
        milestone: null,
        labels: [],
      });
    }
    if (url.endsWith('/issues/10')) {
      // Transferred issue from another repo must be ignored
      return jsonResponse({
        number: 10,
        repository_url: 'https://api.github.com/repos/other-org/other-repo',
        milestone: { number: 9, title: 'wrong', state: 'open' },
        labels: [{ name: 'type: bug' }],
      });
    }
    if (url.endsWith('/issues/11')) {
      // PR reference must be ignored
      return jsonResponse({ number: 11, pull_request: {}, milestone: { number: 8, state: 'open' }, labels: [{ name: 'type: perf' }] });
    }
    if (url.endsWith('/issues/12')) {
      return jsonResponse({
        number: 12,
        repository_url: `https://api.github.com/repos/${REPO}`,
        milestone: { number: 4, title: 'v2.15.0', state: 'open' },
        labels: [{ name: 'type: feature' }, { name: 'area: core' }, { name: 'priority: P1' }, { name: 'status: blocked' }],
      });
    }
    return jsonResponse({ message: 'Not Found' }, 404);
  };

  const res = await syncPrMilestone({ token: 'ghs_test', repo: REPO, prNumber: 50, fetchImpl: sameRepoFetch, log: () => {} });
  assert.equal(res.skipped, false);
  assert.equal(res.assignedMilestone.number, 4);
  assert.deepEqual(res.addedLabels, ['type: feature', 'priority: P1', 'area: core']);
  assert.equal(sameRepoWrites.length, 2);
  assert.deepEqual(sameRepoWrites[0].body, { milestone: 4 });
  assert.deepEqual(sameRepoWrites[1].body, { labels: ['type: feature', 'priority: P1', 'area: core'] });
});

test('syncPrMilestone preserves GHES API path prefix and re-fetches PR before writing to avoid overwriting manual edits', async () => {
  let prReads = 0;
  const seenUrls = [];
  const writes = [];
  const fetchImpl = async (url, init = {}) => {
    seenUrls.push(url);
    const method = (init.method || 'GET').toUpperCase();
    if (method !== 'GET') {
      writes.push({ method, url, body: JSON.parse(init.body) });
      return jsonResponse({});
    }
    if (url.endsWith('/pulls/50')) {
      prReads += 1;
      // Second read sees a maintainer manually set milestone + priority while issues were fetched
      return jsonResponse({
        number: 50,
        body: 'Closes #12',
        head: { repo: { full_name: REPO } },
        milestone: prReads === 1 ? null : { number: 77, title: 'v9.0.0' },
        labels: prReads === 1 ? [] : [{ name: 'priority: P0' }],
      });
    }
    if (url.endsWith('/issues/12')) {
      return jsonResponse({
        number: 12,
        repository_url: `https://ghe.example.com/api/v3/repos/${REPO}`,
        milestone: { number: 4, title: 'v2.15.0', state: 'open' },
        labels: [{ name: 'type: bug' }, { name: 'priority: P2' }],
      });
    }
    return jsonResponse({ message: 'Not Found' }, 404);
  };

  const res = await syncPrMilestone({
    token: 'ghs_test',
    repo: REPO,
    prNumber: 50,
    apiBase: 'https://ghe.example.com/api/v3',
    fetchImpl,
    log: () => {},
  });
  assert.ok(seenUrls.every((u) => u.startsWith('https://ghe.example.com/api/v3/repos/')));
  assert.equal(res.assignedMilestone, null);
  assert.deepEqual(res.addedLabels, ['type: bug']);
  assert.equal(writes.length, 1);
});

test('pr-milestone-sync-reusable.yml enforces SHA pinning, least-privilege permissions, and never checks out PR code', () => {
  const yml = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'pr-milestone-sync-reusable.yml'), 'utf8');
  assert.match(yml, /^permissions:\s*\{\}/m);
  assert.match(yml, /issues:\s*read/);
  assert.match(yml, /pull-requests:\s*write/);
  assert.doesNotMatch(yml, /contents:\s*write/);
  assert.doesNotMatch(yml, /secrets:\s*inherit/);
  assert.match(yml, /timeout-minutes:\s*\d+/);
  assert.match(yml, /cancel-in-progress:\s*true/);
  assert.match(yml, /repository:\s*littledog-inds\/\.github/);
  assert.match(yml, /actions\/checkout@[0-9a-f]{40}/);
  assert.match(yml, /actions\/setup-node@[0-9a-f]{40}/);
  assert.match(yml, /persist-credentials:\s*false/);
  const jobsSection = yml.slice(yml.indexOf('\njobs:'));
  assert.doesNotMatch(jobsSection, /github\.event\.pull_request\.head/);
  assert.equal((jobsSection.match(/actions\/checkout@/g) || []).length, 1);
});
