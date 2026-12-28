import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { ISSUE_MARKER, runMonitor } from '../scripts/security-alerts-monitor.mjs';
import {
  GENERIC_SECRET_SCANNING_TYPES,
  GENERIC_SECRET_SCANNING_TYPES_QUERY,
} from '../scripts/lib/secret-scanning-types.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const API = 'https://api.github.test';
const REPO = 'octo/repo';

const codeAlert = (level, severity = 'warning') => ({
  rule: { security_severity_level: level, severity, id: 'js/secret-rule' },
});
const depAlert = (severity) => ({ security_advisory: { severity } });
const secretAlert = (number = 1, extra = {}) => ({
  number,
  secret: 'hunter2-raw-value',
  secret_type_display_name: 'Example Token',
  ...extra,
});
const botIssue = (number, body, extra = {}) => ({
  number,
  node_id: `I_${number}`,
  body,
  user: { login: 'github-actions[bot]' },
  ...extra,
});

function json(body, { status = 200, headers = {} } = {}) {
  return new Response(JSON.stringify(body), { status, headers });
}

function fakeGitHub({
  code = [],
  dependabot = [],
  secrets = [],
  genericSecrets = [],
  issues = [],
  pinFails = false,
} = {}) {
  const calls = [];
  const sources = {
    'code-scanning/alerts': code,
    'dependabot/alerts': dependabot,
    'secret-scanning/alerts': secrets,
  };
  async function fetchImpl(input, init = {}) {
    const url = new URL(input);
    const method = init.method || 'GET';
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ method, url, body, auth: init.headers?.authorization });
    if (url.pathname === '/graphql') {
      return pinFails ? json({ errors: [{ message: 'no' }] }) : json({ data: {} });
    }
    const tail = url.pathname.replace(`/repos/${REPO}/`, '');
    if (method === 'GET' && tail in sources) {
      const source = sources[tail];
      if (typeof source === 'function') return source(url);
      if (tail === 'secret-scanning/alerts' && url.searchParams.has('secret_type')) {
        return json(genericSecrets);
      }
      return json(source);
    }
    if (method === 'GET' && tail === 'issues') return json(issues);
    if (method === 'POST' && tail === 'issues') return json({ number: 900, node_id: 'I_900' }, { status: 201 });
    return json({});
  }
  const writes = () => calls.filter((c) => c.method !== 'GET' && c.url.pathname !== '/graphql');
  return { fetchImpl, calls, writes };
}

const run = (gh, env = {}) =>
  runMonitor({
    env: { GITHUB_TOKEN: 'job-token', GITHUB_REPOSITORY: REPO, GITHUB_API_URL: API, ...env },
    fetchImpl: gh.fetchImpl,
    log: () => {},
  });

test('no alerts and no tracking issue writes nothing', async () => {
  const gh = fakeGitHub();
  const result = await run(gh);
  assert.equal(result.action, 'none');
  assert.deepEqual(gh.writes(), []);
});

test('queries open alerts with code scanning scoped to default branch and secrets hidden', async () => {
  const gh = fakeGitHub();
  await run(gh, { DEFAULT_BRANCH: 'main' });
  const get = (tail) => gh.calls.find((c) => c.url.pathname.endsWith(tail)).url.searchParams;
  assert.equal(get('code-scanning/alerts').get('ref'), 'refs/heads/main');
  for (const tail of ['code-scanning/alerts', 'dependabot/alerts', 'secret-scanning/alerts']) {
    assert.equal(get(tail).get('state'), 'open', tail);
  }
  assert.equal(get('secret-scanning/alerts').get('hide_secret'), 'true');
  assert.equal(get('dependabot/alerts').get('severity'), 'medium,high,critical');
});

test('medium+ alerts create one labeled, assigned issue with counts only and supports custom labels/assignees/branch', async () => {
  const gh = fakeGitHub({
    code: [codeAlert('high'), codeAlert('low'), codeAlert(null, 'error'), codeAlert(null, 'note')],
    dependabot: [depAlert('medium')],
    secrets: [secretAlert()],
  });
  const result = await run(gh, {
    DEFAULT_BRANCH: 'trunk',
    ISSUE_LABELS: 'type: chore, priority: P1, area: cli',
    ISSUE_ASSIGNEES: 'alice, bob',
  });
  assert.equal(result.action, 'created');
  const [create, ...rest] = gh.writes();
  assert.deepEqual(rest, []);
  assert.equal(create.url.pathname, `/repos/${REPO}/issues`);
  assert.equal(create.body.title, 'chore(security): open security alerts on trunk');
  assert.deepEqual(create.body.labels, ['type: chore', 'priority: P1', 'area: cli']);
  assert.deepEqual(create.body.assignees, ['alice', 'bob']);
  assert.ok(create.body.body.startsWith(ISSUE_MARKER));
  assert.match(create.body.body, /\| Code scanning \(medium or higher, `trunk`\) \| 2 \|/);
  assert.match(create.body.body, /\| Dependabot[^|]*\| 1 \|/);
  assert.match(create.body.body, /\| Secret scanning[^|]*\| 1 \|/);
  assert.doesNotMatch(create.body.body, /hunter2|Example Token|js\/secret-rule/);
  assert.ok(gh.calls.some((c) => c.url.pathname === '/graphql' && c.body.query.includes('pinIssue')));
});

test('empty ISSUE_ASSIGNEES omits assignees on issue creation', async () => {
  const gh = fakeGitHub({ dependabot: [depAlert('high')] });
  await run(gh, { ISSUE_ASSIGNEES: '' });
  const [create] = gh.writes();
  assert.equal('assignees' in create.body, false);
  assert.deepEqual(create.body.labels, ['type: chore', 'priority: P1']);
});

test('only low or note severity alerts do not open an issue', async () => {
  const gh = fakeGitHub({ code: [codeAlert('low'), codeAlert(null, 'note')] });
  assert.equal((await run(gh)).action, 'none');
});

test('a failed pin does not fail the run', async () => {
  const gh = fakeGitHub({ secrets: [secretAlert()], pinFails: true });
  assert.equal((await run(gh)).action, 'created');
});

test('an existing bot-authored tracking issue is updated, not duplicated', async () => {
  const gh = fakeGitHub({
    dependabot: [depAlert('critical')],
    issues: [botIssue(12, 'unrelated'), botIssue(41, `${ISSUE_MARKER}\nold`), botIssue(30, `${ISSUE_MARKER}\nold`)],
  });
  const result = await run(gh);
  assert.equal(result.action, 'updated');
  assert.deepEqual(
    gh.writes().map((c) => [c.method, c.url.pathname]),
    [['PATCH', `/repos/${REPO}/issues/30`]]
  );
});

test('the marker in a user-authored issue or a pull request is ignored', async () => {
  const gh = fakeGitHub({
    secrets: [secretAlert()],
    issues: [
      botIssue(5, ISSUE_MARKER, { user: { login: 'someone-else' } }),
      botIssue(6, ISSUE_MARKER, { pull_request: {} }),
    ],
  });
  assert.equal((await run(gh)).action, 'created');
});

test('zero alerts closes the tracking issue with a summary comment', async () => {
  const gh = fakeGitHub({ issues: [botIssue(30, `${ISSUE_MARKER}\nold`)] });
  assert.equal((await run(gh)).action, 'closed');
  const [comment, close] = gh.writes();
  assert.equal(comment.url.pathname, `/repos/${REPO}/issues/30/comments`);
  assert.match(comment.body.body, /no open/i);
  assert.deepEqual([close.method, close.body], ['PATCH', { state: 'closed', state_reason: 'completed' }]);
});

test('secret scanning uses optional token while other calls use job token', async () => {
  const gh = fakeGitHub({ secrets: [secretAlert()] });
  await run(gh, { SECURITY_ALERTS_TOKEN: 'pat-token' });
  for (const call of gh.calls) {
    const expected = call.url.pathname.endsWith('secret-scanning/alerts') ? 'Bearer pat-token' : 'Bearer job-token';
    assert.equal(call.auth, expected, call.url.pathname);
  }
});

test('unreadable source keeps prior alert state and prevents premature close', async () => {
  const first = fakeGitHub({ secrets: [secretAlert()] });
  await run(first);
  let body = first.writes()[0].body.body;

  for (let i = 0; i < 2; i++) {
    const gh = fakeGitHub({ secrets: () => json({}, { status: 403 }), issues: [botIssue(30, body)] });
    assert.equal((await run(gh)).action, 'updated', `run ${i + 1}`);
    body = gh.writes()[0].body.body;
    assert.match(body, /cannot check whether all alerts are closed/);
    assert.match(body, /1 at last check/);
  }
});

test('rate limits, server errors, and all-denied fail without writes', async () => {
  for (const response of [
    () => json({}, { status: 500 }),
    () => json({}, { status: 401 }),
    () => json({}, { status: 403, headers: { 'x-ratelimit-remaining': '0' } }),
    () => json({}, { status: 403, headers: { 'retry-after': '60' } }),
    () => json({}, { status: 429 }),
    () => json({ message: 'You have exceeded a secondary rate limit.' }, { status: 403 }),
  ]) {
    const gh = fakeGitHub({ code: response, issues: [botIssue(30, ISSUE_MARKER)] });
    await assert.rejects(run(gh), /HTTP \d{3}/);
    assert.deepEqual(gh.writes(), []);
  }

  const denied = () => json({}, { status: 403 });
  const allDenied = fakeGitHub({ code: denied, dependabot: denied, secrets: denied });
  await assert.rejects(run(allDenied), /no alert source/i);
});

test('follows Link pagination and refuses to send the token to another origin', async () => {
  const gh = fakeGitHub({
    dependabot: (url) =>
      url.searchParams.get('after')
        ? json([depAlert('high')])
        : json([depAlert('high')], {
            headers: { link: `<${API}/repos/${REPO}/dependabot/alerts?after=abc>; rel="next"` },
          }),
  });
  assert.equal((await run(gh)).counts.dependabot, 2);

  const evil = fakeGitHub({
    dependabot: () => json([], { headers: { link: '<https://evil.test/next>; rel="next"' } }),
  });
  await assert.rejects(run(evil), /origin/);
  assert.ok(evil.calls.every((c) => c.url.origin === API));
});

test('queries both default provider and generic secret-scanning alerts and deduplicates by alert number', async () => {
  const gh = fakeGitHub({
    secrets: [secretAlert(1), secretAlert(2)],
    genericSecrets: [secretAlert(2), secretAlert(3, { secret_type: 'rsa_private_key' })],
  });
  const result = await run(gh);
  assert.equal(result.action, 'created');
  assert.equal(result.counts.secretScanning, 3);

  const secretCalls = gh.calls.filter((c) => c.url.pathname.endsWith('secret-scanning/alerts'));
  assert.equal(secretCalls.length, 2);
  assert.equal(secretCalls[0].url.searchParams.get('secret_type'), null);
  assert.deepEqual((secretCalls[1].url.searchParams.get('secret_type') || '').split(','), [
    ...GENERIC_SECRET_SCANNING_TYPES,
  ]);

  const partialGeneric = fakeGitHub({
    secrets: (url) =>
      url.searchParams.has('secret_type')
        ? json({}, { status: 403 })
        : json([secretAlert(1), secretAlert(2)]),
  });
  const partialRes = await run(partialGeneric);
  assert.equal(partialRes.counts.secretScanning, 2);
  assert.match(partialGeneric.writes()[0].body.body, /at least 2 \(partial, HTTP 403\)/);
  assert.equal(GENERIC_SECRET_SCANNING_TYPES_QUERY.includes('rsa_private_key'), true);
});

test('preserves already-fetched alerts when a subsequent page returns 403/404 and respects GITHUB_GRAPHQL_URL', async () => {
  const gh = fakeGitHub({
    dependabot: (url) =>
      url.searchParams.get('after')
        ? json({}, { status: 403 })
        : json([depAlert('high')], {
            headers: { link: `<${API}/repos/${REPO}/dependabot/alerts?after=p2>; rel="next"` },
          }),
  });
  const res = await run(gh, { GITHUB_GRAPHQL_URL: `${API}/api/graphql` });
  assert.equal(res.action, 'created');
  assert.equal(res.counts.dependabot, 1);
  assert.match(gh.writes()[0].body.body, /\| Dependabot[^|]*\| at least 1 \(partial, HTTP 403\) \|/);
  assert.ok(gh.calls.some((c) => c.url.pathname === '/api/graphql' && c.body.query.includes('pinIssue')));
});

test('reusable security and hygiene workflows enforce SHA pinning, minimal permissions, explicit timeouts, and zero secrets: inherit', () => {
  const reusableFiles = [
    'secrets-reusable.yml',
    'actionlint-reusable.yml',
    'zizmor-reusable.yml',
    'zizmor-read-only-reusable.yml',
    'security-alerts-monitor-reusable.yml',
    'scorecard-reusable.yml',
    'dependency-review-reusable.yml',
    'link-check-reusable.yml',
  ];

  for (const name of reusableFiles) {
    const yml = fs
      .readFileSync(path.join(REPO_ROOT, '.github', 'workflows', name), 'utf8')
      .replace(/\r\n/g, '\n');
    assert.match(yml, /\non:\n {2}workflow_call:/, `${name} must trigger on workflow_call`);
    assert.match(yml, /\npermissions: \{\}\n/, `${name} must declare top-level permissions: {}`);
    assert.match(yml, /\n {4}permissions:\n(?: {6}[a-z-]+: (?:read|write)\n)+/, `${name} must cap the rights of its job`);
    assert.match(yml, /\n {4}timeout-minutes: \d+\n/, `${name} must declare explicit timeout-minutes`);
    assert.match(yml, /\n {4}concurrency:\n/, `${name} must declare explicit concurrency`);
    assert.doesNotMatch(yml, /secrets:\s*inherit/, `${name} must not use secrets: inherit`);
    if (yml.includes('actions/checkout@')) {
      assert.ok(yml.includes('persist-credentials: false'), `${name} must disable checkout credential persistence`);
    } else {
      assert.match(
        yml,
        /\$\{GITHUB_SERVER_URL%\/\}\/littledog-inds\/\.github\/archive\/\$\{HELPER_REF\}\.tar\.gz/,
        `${name} must fetch SHA-pinned helper archive without persisted credentials`
      );
    }

    const usesMatches = [...yml.matchAll(/^\s+uses:\s+([^\s#]+)/gm)].map((m) => m[1]);
    assert.ok(usesMatches.length > 0, `${name} must use at least one action`);
    for (const ref of usesMatches) {
      assert.match(ref, /@[0-9a-f]{40}$/, `${name}: action "${ref}" must be pinned to a 40-char commit SHA`);
    }
  }

  const depReview = fs.readFileSync(
    path.join(REPO_ROOT, '.github', 'workflows', 'dependency-review-reusable.yml'),
    'utf8'
  );
  assert.match(depReview, /forbid_runtime_deps:\s*\n[\s\S]*?type:\s*boolean[\s\S]*?default:\s*false/);

  const [zizmor, zizmorReadOnly] = ['zizmor-reusable.yml', 'zizmor-read-only-reusable.yml'].map((name) =>
    fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', name), 'utf8')
  );
  const rights = (yml) => yml.match(/\n {4}permissions:\n((?: {6}[a-z-]+: \w+\n)+)/)[1].trim().split(/\n\s+/);
  assert.deepEqual(rights(zizmor), ['contents: read', 'security-events: write']);
  assert.deepEqual(rights(zizmorReadOnly), ['contents: read']);
  assert.doesNotMatch(zizmorReadOnly, /advanced-security: true/, 'the read-only entry point must not upload');
  const versions = (yml) => [...new Set([...yml.matchAll(/ {10}version: (\S+)|zizmor-action@(\S+)/g)].map((m) => m[1] || m[2]))].sort();
  assert.deepEqual(versions(zizmorReadOnly), versions(zizmor), 'both entry points must run the same zizmor');

  const secMonitor = fs.readFileSync(
    path.join(REPO_ROOT, '.github', 'workflows', 'security-alerts-monitor-reusable.yml'),
    'utf8'
  );
  assert.match(secMonitor, /description: 'Optional fine-grained PAT with "Secret scanning alerts: read"/);
  assert.doesNotMatch(secMonitor, /^ {6}contents:/m, 'the monitor reads no repository contents');
});
