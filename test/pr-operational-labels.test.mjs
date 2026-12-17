import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  BLOCKED_LABEL,
  REBASE_LABEL,
  labelDiff,
  syncOperationalLabels,
} from '../scripts/pr-operational-labels.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO = 'example/project';
const MANUAL = ['pr: hold', 'status: needs owner'];

const pr = (fields = {}, names = MANUAL) => ({
  number: 42,
  state: 'open',
  base: { ref: 'main' },
  head: { sha: 'a'.repeat(40) },
  draft: false,
  mergeable: true,
  mergeable_state: 'clean',
  labels: names.map((name) => ({ name })),
  ...fields,
});

const tool = { tool: 'CodeQL', alerts_threshold: 'errors_and_warnings', security_alerts_threshold: 'medium_or_higher' };
const alert = (severity, security_severity_level = null) => ({ rule: { severity, security_severity_level } });

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function fixture({
  prs = [pr()],
  pages = [prs],
  alerts = [[]],
  tools = [tool],
  rulesStatus = 200,
  checks = [[]],
  sha = 'a'.repeat(40),
  failWriteOnPr = null,
} = {}) {
  const calls = [];
  const writes = [];
  const warnings = [];

  const fetchImpl = async (url, init = {}) => {
    const method = (init.method || 'GET').toUpperCase();
    const parsed = new URL(url);
    calls.push({ method, pathname: parsed.pathname, search: parsed.search });

    if (method === 'POST' && parsed.pathname.endsWith('/graphql')) {
      const { query, variables } = JSON.parse(init.body);
      assert.match(query, /commits\s*\(\s*last:\s*1\s*\)/, 'must query Commit.statusCheckRollup via commits(last: 1)');
      const pageIdx = Number(variables.cursor || 0);
      return jsonResponse({
        data: {
          repository: {
            pullRequest: {
              headRefOid: sha,
              commits: {
                nodes: [
                  {
                    commit: {
                      oid: sha,
                      statusCheckRollup: {
                        contexts: {
                          nodes: checks[pageIdx] || [],
                          pageInfo: {
                            hasNextPage: pageIdx + 1 < checks.length,
                            endCursor: String(pageIdx + 1),
                          },
                        },
                      },
                    },
                  },
                ],
              },
            },
          },
        },
      });
    }

    if (method === 'GET' && parsed.pathname.includes('/rules/branches/')) {
      if (rulesStatus !== 200) return jsonResponse({ message: 'err' }, rulesStatus);
      return jsonResponse([{ type: 'code_scanning', parameters: { code_scanning_tools: tools } }]);
    }

    if (method === 'GET' && parsed.pathname.endsWith('/code-scanning/alerts')) {
      const pageIdx = Number(parsed.searchParams.get('page') || 1) - 1;
      const item = alerts[pageIdx];
      if (item instanceof Error) throw item;
      const headers = {};
      if (pageIdx + 1 < alerts.length) {
        const next = new URL(url);
        next.searchParams.set('page', String(pageIdx + 2));
        headers.link = `<${next.href}>; rel="next"`;
      }
      return jsonResponse(item || [], 200, headers);
    }

    if (method === 'GET' && /\/commits\/[0-9a-fA-F]{40}\/pulls$/.test(parsed.pathname)) {
      return jsonResponse(prs);
    }

    if (method === 'GET' && /\/pulls\/(\d+)$/.test(parsed.pathname)) {
      const num = Number(/\/pulls\/(\d+)$/.exec(parsed.pathname)[1]);
      const found = prs.find((p) => p.number === num);
      return found ? jsonResponse(found) : jsonResponse({ message: 'Not Found' }, 404);
    }

    if (method === 'GET' && parsed.pathname.endsWith('/pulls')) {
      const pageIdx = Number(parsed.searchParams.get('page') || 1) - 1;
      const item = pages[pageIdx];
      if (item instanceof Error) throw item;
      const headers = {};
      if (pageIdx + 1 < pages.length) {
        const next = new URL(url);
        next.searchParams.set('page', String(pageIdx + 2));
        headers.link = `<${next.href}>; rel="next"`;
      }
      return jsonResponse(item || [], 200, headers);
    }

    if (method === 'POST' && /\/issues\/(\d+)\/labels$/.test(parsed.pathname)) {
      const num = Number(/\/issues\/(\d+)\/labels$/.exec(parsed.pathname)[1]);
      if (failWriteOnPr === num) throw new Error('private response');
      const body = JSON.parse(init.body);
      writes.push({ method, issue_number: num, labels: body.labels });
      return jsonResponse([]);
    }

    if (method === 'DELETE' && /\/issues\/(\d+)\/labels\/(.+)$/.test(parsed.pathname)) {
      const match = /\/issues\/(\d+)\/labels\/(.+)$/.exec(parsed.pathname);
      const num = Number(match[1]);
      const name = decodeURIComponent(match[2]);
      writes.push({ method, issue_number: num, name });
      return jsonResponse({}, 200);
    }

    return jsonResponse({ message: `Unhandled ${method} ${url}` }, 404);
  };

  const run = (opts = {}) =>
    syncOperationalLabels({
      token: 'ghs_test',
      repo: REPO,
      prNumber: 42,
      fetchImpl,
      warn: (w) => warnings.push(w),
      ...opts,
    });

  return { run, calls, writes, warnings };
}

test('labelDiff adds and removes only changed operational labels and preserves unknown mergeability', () => {
  assert.deepEqual(labelDiff(pr({ mergeable_state: 'blocked' }), false), [{ name: BLOCKED_LABEL, add: true }]);
  assert.deepEqual(labelDiff(pr({ mergeable_state: 'blocked' }, [...MANUAL, BLOCKED_LABEL]), false), []);
  assert.deepEqual(labelDiff(pr({}, [...MANUAL, BLOCKED_LABEL, REBASE_LABEL]), false), [
    { name: BLOCKED_LABEL, add: false },
    { name: REBASE_LABEL, add: false },
  ]);
  assert.deepEqual(labelDiff(pr({ draft: true, mergeable_state: 'dirty', mergeable: null }, [BLOCKED_LABEL]), true), [
    { name: BLOCKED_LABEL, add: false },
    { name: REBASE_LABEL, add: true },
  ]);

  for (const names of [MANUAL, [...MANUAL, BLOCKED_LABEL, REBASE_LABEL]]) {
    assert.deepEqual(labelDiff(pr({ mergeable: null, mergeable_state: 'unknown' }, names), null), []);
  }
  assert.deepEqual(labelDiff(pr({ mergeable: false, mergeable_state: 'unknown' }), false), [{ name: REBASE_LABEL, add: true }]);
  assert.deepEqual(labelDiff(pr({ mergeable: true, mergeable_state: 'unknown' }, [BLOCKED_LABEL, REBASE_LABEL]), null), [
    { name: REBASE_LABEL, add: false },
  ]);
});

test('open code-scanning alert at active base ruleset threshold blocks a green PR across pages', async () => {
  const f = fixture({ alerts: [[alert('error', 'low'), alert('note')], [alert('warning', 'medium')]] });
  await f.run();
  assert.deepEqual(f.warnings, []);
  assert.deepEqual(f.writes, [{ method: 'POST', issue_number: 42, labels: [BLOCKED_LABEL] }]);
  const alertCalls = f.calls.filter((c) => c.pathname.endsWith('/code-scanning/alerts'));
  assert.equal(alertCalls.length, 2);
  assert.ok(f.calls.some((c) => c.pathname.endsWith('/rules/branches/main')));
});

test('security and alert thresholds act independently and handle 404 branch rulesets gracefully', async () => {
  for (const [config, finding, expected] of [
    [tool, alert('warning'), true],
    [tool, alert('note'), false],
    [tool, alert('error', 'low'), false],
    [{ ...tool, security_alerts_threshold: 'critical' }, alert('error', 'high'), false],
    [{ ...tool, alerts_threshold: 'errors' }, alert('warning'), false],
    [{ ...tool, alerts_threshold: 'none', security_alerts_threshold: 'all' }, alert('warning', 'low'), true],
    [{ ...tool, alerts_threshold: 'all', security_alerts_threshold: 'none' }, alert('note'), true],
    [{ ...tool, alerts_threshold: 'none', security_alerts_threshold: 'none' }, alert('error', 'critical'), false],
  ]) {
    const f = fixture({ tools: [config], alerts: [[finding]] });
    await f.run();
    assert.deepEqual(f.warnings, []);
    assert.equal(f.writes.length, Number(expected));
  }

  // Repo with no rulesets (404) still clears stale blocked label on clean PR
  const noRules = fixture({ prs: [pr({}, [BLOCKED_LABEL])], rulesStatus: 404 });
  await noRules.run();
  assert.deepEqual(noRules.warnings, []);
  assert.deepEqual(noRules.writes, [{ method: 'DELETE', issue_number: 42, name: BLOCKED_LABEL }]);
});

test('native ruleset block or draft needs no alert or check queries', async () => {
  for (const draft of [false, true]) {
    const f = fixture({ prs: [pr({ mergeable_state: 'blocked', draft }, draft ? [BLOCKED_LABEL] : [])] });
    await f.run();
    const getCalls = f.calls.filter((c) => c.method === 'GET');
    assert.ok(getCalls.every((c) => c.pathname === `/repos/${REPO}/pulls/42`));
    assert.deepEqual(f.writes, [
      draft
        ? { method: 'DELETE', issue_number: 42, name: BLOCKED_LABEL }
        : { method: 'POST', issue_number: 42, labels: [BLOCKED_LABEL] },
    ]);
  }
});

test('required pending/failing checks block; optional failures and neutral/skipped clear stale labels', async () => {
  const check = { isRequired: true, status: 'COMPLETED' };
  for (const [context, fails] of [
    [{ ...check, conclusion: 'FAILURE' }, true],
    [{ isRequired: true, state: 'PENDING' }, true],
    [{ isRequired: true, status: 'IN_PROGRESS' }, true],
    [{ ...check, conclusion: 'SKIPPED' }, false],
    [{ ...check, conclusion: 'NEUTRAL' }, false],
    [{ isRequired: false, state: 'FAILURE' }, false],
  ]) {
    const f = fixture({
      prs: [pr({ mergeable_state: 'unstable' }, fails ? [] : [BLOCKED_LABEL])],
      checks: [[{ ...check, conclusion: 'SUCCESS' }], [context]],
    });
    await f.run();
    assert.deepEqual(f.warnings, []);
    assert.deepEqual(f.writes, [
      fails
        ? { method: 'POST', issue_number: 42, labels: [BLOCKED_LABEL] }
        : { method: 'DELETE', issue_number: 42, name: BLOCKED_LABEL },
    ]);
  }
});

test('push bounds scan to page 1; sweep visits all pages; headSha resolves fork workflow_run PRs', async () => {
  const prs = [
    pr({ number: 1, state: 'closed' }),
    pr({ number: 2, base: { ref: 'release' } }),
    pr({ number: 3, mergeable_state: 'dirty', mergeable: false }),
  ];

  const pushRun = fixture({ prs, pages: [prs.slice(0, 2), prs.slice(2)] });
  await pushRun.run({ prNumber: null, mode: 'push' });
  assert.deepEqual(pushRun.writes, []);

  const sweepRun = fixture({ prs, pages: [prs.slice(0, 2), prs.slice(2)] });
  await sweepRun.run({ prNumber: null, mode: 'sweep' });
  assert.deepEqual(sweepRun.writes, [{ method: 'POST', issue_number: 3, labels: [REBASE_LABEL] }]);

  const sha = 'b'.repeat(40);
  const forkRun = fixture({ prs: [pr({ number: 7, mergeable_state: 'blocked', head: { sha } })], sha });
  await forkRun.run({ prNumber: null, headSha: sha, mode: 'auto' });
  assert.ok(forkRun.calls.some((c) => c.pathname.endsWith(`/commits/${sha}/pulls`)));
  assert.deepEqual(forkRun.writes, [{ method: 'POST', issue_number: 7, labels: [BLOCKED_LABEL] }]);
});

test('partial reads preserve blocked, update known mergeability, redact errors, and keep sweeping after write error', async () => {
  const f = fixture({ prs: [pr({}, [BLOCKED_LABEL, REBASE_LABEL])], alerts: [[], new Error('private response')] });
  await f.run();
  assert.deepEqual(f.writes, [{ method: 'DELETE', issue_number: 42, name: REBASE_LABEL }]);
  assert.deepEqual(f.warnings, ['PR #42: check state unavailable; deferring the blocked label.']);

  const changed = fixture({ prs: [pr({ mergeable_state: 'unstable' }, [BLOCKED_LABEL])], sha: 'c'.repeat(40) });
  await changed.run();
  assert.deepEqual(changed.writes, []);
  assert.equal(changed.warnings.length, 1);

  const prs = [pr({ number: 1, mergeable_state: 'blocked' }), pr({ number: 2, mergeable_state: 'blocked' })];
  const sweep = fixture({ prs, pages: [prs, new Error('private response')], failWriteOnPr: 1 });
  await sweep.run({ prNumber: null, mode: 'sweep' });
  assert.deepEqual(sweep.writes, [{ method: 'POST', issue_number: 2, labels: [BLOCKED_LABEL] }]);
  assert.deepEqual(sweep.warnings, [
    'PR #1: label sync incomplete; the next sweep will retry.',
    'PR list unavailable; the next sweep will retry.',
  ]);
});

test('pr-operational-labels-reusable.yml enforces storm-safe concurrency, SHA pinning, and least privilege', () => {
  const yml = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'pr-operational-labels-reusable.yml'), 'utf8');
  assert.match(yml, /^permissions:\s*\{\}/m);
  assert.match(yml, /cancel-in-progress:\s*true/);
  assert.doesNotMatch(yml, /queue:\s*max/);
  assert.doesNotMatch(yml, /secrets:\s*inherit/);
  assert.match(yml, /timeout-minutes:/);
  assert.doesNotMatch(yml, /actions\/checkout@/);
  assert.match(yml, /actions\/setup-node@[0-9a-f]{40}/);
  assert.match(yml, /\$\{GITHUB_SERVER_URL%\/\}\/littledog-inds\/\.github\/archive\/\$\{HELPER_REF\}\.tar\.gz/);
  assert.match(yml, /--no-same-owner --no-same-permissions/);
  assert.match(yml, /Omit `CodeQL - Code Quality`/);
  assert.match(yml, /Omit `auto_merge_enabled`/);
  assert.match(yml, /inputs\.mode == 'push' && 'push' \|\| 'sweep'/);
});

test('uses derived /api/graphql on GitHub Enterprise Server when graphqlUrl is omitted', async () => {
  const seen = [];
  const fetchImpl = async (url, init = {}) => {
    seen.push(url);
    const method = (init.method || 'GET').toUpperCase();
    if (method === 'POST' && url === 'https://ghe.example.com/api/graphql') {
      return jsonResponse({
        data: {
          repository: {
            pullRequest: {
              headRefOid: 'a'.repeat(40),
              commits: {
                nodes: [
                  {
                    commit: {
                      oid: 'a'.repeat(40),
                      statusCheckRollup: { contexts: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } } },
                    },
                  },
                ],
              },
            },
          },
        },
      });
    }
    if (url.includes('/rules/branches/')) return jsonResponse([], 404);
    if (url.endsWith('/pulls/42')) return jsonResponse(pr({ mergeable_state: 'unstable' }, [BLOCKED_LABEL]));
    if (method === 'DELETE') return jsonResponse({}, 200);
    return jsonResponse({ message: 'Not Found' }, 404);
  };
  await syncOperationalLabels({
    token: 'ghs_test',
    repo: REPO,
    prNumber: 42,
    apiBase: 'https://ghe.example.com/api/v3',
    fetchImpl,
    warn: () => {},
  });
  assert.ok(seen.some((u) => u === 'https://ghe.example.com/api/graphql'));
});
