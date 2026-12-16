import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AC_GATE_MARKER,
  AC_CHECKOFF_WARNING_MARKER,
  TRUSTED_GATE_WORKFLOW_PREFIX,
  parseBoolEnv,
  parseExemptAuthors,
  isExemptPr,
  extractClosingIssueRefs,
  extractClosingIssueNumbers,
  checkIssueTriageCompleteness,
  extractAcceptanceCriteria,
  computeCriterionHash,
  applyVerifiedCheckoffs,
  redactForInference,
  buildBoundedPrDiff,
  isCiVerificationCriterion,
  isSelfCheckName,
  summarizeCiEvidence,
  fetchCommitCiEvidence,
  sanitizeCellText,
  evaluateWithJev,
  evaluateWithGitHubModels,
  evaluateCriteria,
  parseAcGateComment,
  fetchVerifiedBotGateComment,
  verifyTrustedGateWorkflowRun,
  formatGateComment,
  formatCheckoffWarningComment,
  runGate,
  runCheckoff,
} from '../scripts/pr-lifecycle-ac.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SHA_BASE = '0'.repeat(40);
const SHA_BASE_2 = '1'.repeat(40);
const SHA_A = 'a'.repeat(40);
const SHA_B = 'b'.repeat(40);

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function actionsJobRun(
  id,
  name,
  { status = 'completed', conclusion = 'success', repo = 'littledog-inds/harness-mgr', runId = 100, ...rest } = {}
) {
  return {
    id,
    name,
    status,
    conclusion,
    app: { slug: 'github-actions' },
    html_url: `https://github.com/${repo}/actions/runs/${runId}/job/${id}`,
    ...rest,
  };
}

function trustedRunPayload(repo, prNumber, headSha) {
  return {
    id: 9001,
    event: 'pull_request',
    head_sha: headSha,
    repository: { full_name: repo },
    pull_requests: [{ number: prNumber }],
    referenced_workflows: [{ path: `${TRUSTED_GATE_WORKFLOW_PREFIX}${SHA_A}` }],
  };
}

function trustedJobsPayload() {
  return {
    total_count: 1,
    jobs: [
      {
        id: 1,
        name: 'pr-ac-gate / pr-ac-gate',
        started_at: '2026-12-14T10:00:00Z',
        completed_at: '2026-12-14T10:01:00Z',
        steps: [{ name: 'Run PR lifecycle and independent AC gate', conclusion: 'success' }],
      },
    ],
  };
}

test('parseBoolEnv, parseExemptAuthors, and isExemptPr require trusted provenance and honor empty lists', () => {
  assert.equal(parseBoolEnv('true', false), true);
  assert.equal(parseBoolEnv('false', true), false);
  assert.equal(parseBoolEnv('', true), true);
  assert.equal(parseExemptAuthors('').size, 0);

  const repo = 'littledog-inds/harness-mgr';
  const exempt = parseExemptAuthors('dependabot[bot],renovate[bot],github-actions[bot]');
  assert.equal(isExemptPr({ user: { login: 'Dependabot[bot]' } }, exempt, repo).exempt, true);
  assert.equal(isExemptPr({ user: { login: 'Dependabot[bot]' } }, parseExemptAuthors(''), repo).exempt, false);

  assert.equal(
    isExemptPr(
      {
        user: { login: 'ariel-ookla-ride' },
        author_association: 'OWNER',
        head: { ref: 'release/v2.15.0', repo: { full_name: repo } },
      },
      exempt,
      repo
    ).exempt,
    true
  );

  // Fork or untrusted contributor CANNOT spoof release branch or release title
  assert.equal(
    isExemptPr(
      {
        user: { login: 'external-user' },
        author_association: 'NONE',
        head: { ref: 'release/v2.15.0', repo: { full_name: 'external/harness-mgr' } },
        title: 'chore(release): v2.15.0',
      },
      exempt,
      repo
    ).exempt,
    false
  );
  assert.equal(
    isExemptPr(
      {
        user: { login: 'contributor' },
        author_association: 'CONTRIBUTOR',
        head: { ref: 'release/v2.15.0', repo: { full_name: repo } },
        title: 'chore(release): v2.15.0',
      },
      exempt,
      repo
    ).exempt,
    false
  );
});

test('extractClosingIssueRefs ignores fences, indented code, comments, multiline code spans, and surfaces overflow', () => {
  const body = [
    '```markdown',
    'Closes #11',
    '```',
    '~~~',
    'Fixes #12',
    '~~~',
    '<!-- Resolves #13 -->',
    '',
    '    Closes #16',
    '',
    'Multiline inline code `example',
    'Closes #18',
    'end` should be ignored.',
    'Inline ``Closes #14`` and cross-repo Closes other/repo#15 and self Closes #99.',
    'Closes #42, fixes: littledog-inds/harness-mgr#43',
    'Resolves https://github.com/littledog-inds/harness-mgr/issues/44',
    'Duplicate Closes #42',
    '```',
    'Closes #17 in unclosed fence',
  ].join('\n');

  assert.deepEqual(extractClosingIssueNumbers(body, 'littledog-inds/harness-mgr', 99), [42, 43, 44]);

  const many = Array.from({ length: 12 }, (_, i) => `Closes #${i + 1}`).join(', ');
  const overflow = extractClosingIssueRefs(many, 'littledog-inds/harness-mgr', 999);
  assert.equal(overflow.issueNumbers.length, 10);
  assert.equal(overflow.overflowCount, 2);
});

test('checkIssueTriageCompleteness enforces type, priority, effort, open milestone, and absence of triage: needed', () => {
  const complete = {
    number: 42,
    labels: [{ name: 'type: tooling' }, { name: 'priority: P1' }, { name: 'effort: M' }],
    milestone: { number: 18, title: 'v2.16.0', state: 'open' },
  };
  assert.deepEqual(checkIssueTriageCompleteness(complete, { hasOpenMilestones: true }), {
    issueNumber: 42,
    ok: true,
    missing: [],
  });

  const incomplete = {
    number: 43,
    labels: [{ name: 'type: bug' }, { name: 'triage: needed' }],
    milestone: { number: 1, title: 'v1.0.0', state: 'closed' },
  };
  const check = checkIssueTriageCompleteness(incomplete, { hasOpenMilestones: true });
  assert.equal(check.ok, false);
  assert.deepEqual(check.missing, [
    '`priority:*` label',
    '`effort:*` label',
    'remove `triage: needed` label',
    'open milestone',
  ]);
});

test('extractAcceptanceCriteria captures indented and lazy unindented continuation lines and falls back cleanly', () => {
  const withSection = [
    '## Context',
    '- [ ] Not an AC item',
    '## Acceptance Criteria',
    '- [ ] Adds unit tests',
    '  covering indented continuation',
    '  - nested requirement bullet',
    'and lazy unindented continuation',
    '1. [ ] Ordered numbered criterion',
    '- [x] Already checked by author',
    '',
    'Example syntax:',
    '',
    '    - [ ] Four-space indented code block example',
    '',
    '```md',
    '- [ ] Fenced example',
    '```',
    '<!--',
    '- [ ] Commented out',
    '-->',
    '## Notes',
    '- [ ] Post-section checklist',
  ].join('\n');

  const extracted = extractAcceptanceCriteria(withSection);
  assert.deepEqual(
    extracted.map((x) => ({ text: x.text, checked: x.checked })),
    [
      {
        text: 'Adds unit tests covering indented continuation - nested requirement bullet and lazy unindented continuation',
        checked: false,
      },
      { text: 'Ordered numbered criterion', checked: false },
      { text: 'Already checked by author', checked: true },
    ]
  );

  // Mutating nested requirement bullet or lazy continuation changes criterion hash
  const hashBefore = computeCriterionHash(42, extracted[0].text);
  const mutated = withSection.replace('nested requirement bullet', 'different nested requirement');
  const hashAfter = computeCriterionHash(42, extractAcceptanceCriteria(mutated)[0].text);
  assert.notEqual(hashBefore, hashAfter);

  // Blank-line indented continuation + literal HTML markers inside backticks
  const blankCont = [
    '## Acceptance Criteria',
    '- [ ] Preserve fields',
    '',
    '  - Include the ID',
    '- [ ] Keep `<!-- marker-a -->` literal',
    '- [ ] Keep `<!-- marker-b -->` literal',
  ].join('\n');
  const bcItems = extractAcceptanceCriteria(blankCont);
  assert.equal(bcItems[0].text, 'Preserve fields - Include the ID');
  assert.notEqual(computeCriterionHash(42, bcItems[1].text), computeCriterionHash(42, bcItems[2].text));

  // Ordered criterion checkoff works and leaves indented code example byte-for-byte intact
  const orderedHash = computeCriterionHash(42, 'Ordered numbered criterion');
  const checkedOrdered = applyVerifiedCheckoffs(withSection, 42, [orderedHash]);
  assert.equal(checkedOrdered.body.includes('1. [x] Ordered numbered criterion'), true);
  assert.equal(checkedOrdered.body.includes('    - [ ] Four-space indented code block example'), true);

  const withoutSection = ['Summary:', '- [ ] First fallback', '* [x] Second fallback'].join('\n');
  assert.deepEqual(
    extractAcceptanceCriteria(withoutSection).map((x) => ({ text: x.text, checked: x.checked })),
    [
      { text: 'First fallback', checked: false },
      { text: 'Second fallback', checked: true },
    ]
  );
});

test('applyVerifiedCheckoffs uses unambiguous SHA-256 hashes, rejects duplicates, and preserves CRLF markdown', () => {
  const original = [
    '## Acceptance Criteria',
    '- [ ] Path C:\\Users\\alice\\project works',
    '- [ ] Path C:\\Users\\bob\\project works',
    '- [ ] Duplicate item',
    '- [ ] Duplicate item',
    '- [x] Already checked',
    '',
    'Footer text.',
  ].join('\r\n');

  const hAlice = computeCriterionHash(42, 'Path C:\\Users\\alice\\project works');
  const hBob = computeCriterionHash(42, 'Path C:\\Users\\bob\\project works');
  const hDup = computeCriterionHash(42, 'Duplicate item');
  assert.notEqual(hAlice, hBob);

  const res = applyVerifiedCheckoffs(original, 42, [hAlice, hDup]);
  assert.equal(res.changed, true);
  assert.equal(res.checkedCount, 1);
  assert.equal(
    res.body,
    [
      '## Acceptance Criteria',
      '- [x] Path C:\\Users\\alice\\project works',
      '- [ ] Path C:\\Users\\bob\\project works',
      '- [ ] Duplicate item',
      '- [ ] Duplicate item',
      '- [x] Already checked',
      '',
      'Footer text.',
    ].join('\r\n')
  );
});

test('redactForInference and buildBoundedPrDiff scrub paths and credentials in diffs AND filenames', () => {
  const fakeGhPat = 'ghp_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz012345';
  const fakeAws = 'AKIA' + '1234567890ABCDEF';
  const files = [
    { filename: 'package-lock.json', status: 'modified', additions: 500, deletions: 100, patch: '+lock '.repeat(200) },
    {
      filename: `fixtures/${fakeGhPat}/gate.mjs`,
      status: 'modified',
      additions: 10,
      deletions: 2,
      patch: [
        `-const oldPat = "${fakeGhPat}";`,
        `+const p = "C:\\\\Users\\\\secretuser\\\\app";`,
        `+const aws = "${fakeAws}";`,
        '+const k = "super-secret-token-12345";',
      ].join('\n'),
    },
    {
      filename: `test/${fakeAws}/gate.test.mjs`,
      status: 'added',
      additions: 20,
      deletions: 0,
      patch: '+test("works", () => {});',
    },
  ];

  const built = buildBoundedPrDiff(files, { maxBytes: 1000, extraTokens: ['super-secret-token-12345'] });
  assert.equal(built.changedFiles.some((f) => f.includes(fakeGhPat) || f.includes(fakeAws)), false);
  assert.equal(built.changedTests.some((f) => f.includes(fakeAws)), false);
  assert.equal(built.diff.includes('secretuser'), false);
  assert.equal(built.diff.includes(fakeGhPat), false);
  assert.equal(built.diff.includes(fakeAws), false);
  assert.equal(built.diff.includes('super-secret-token-12345'), false);
  assert.equal(built.truncated, true);
  const fakeBearerPrefix = ['Authorization:', 'Bearer'].join(' ');
  const fakeJwtHead = ['eyJhbGci', 'OiJIUzI1NiIsInR5cCI6IkpXVCJ9'].join('');
  assert.equal(redactForInference(`${fakeBearerPrefix} ${fakeJwtHead}`).includes('eyJhbGci'), false);
  // Quoted JSON properties & passwords with punctuation on both added and deleted lines are redacted
  const jsonDiff =
    '-  "client_secret": "plainUnprefixedSecretValue12345"\n' +
    '+  "api_key": "anotherUnprefixedSecret67890"\n' +
    '-  "password": "p@ss!word!123"\n' +
    "+  password = 'short!pw'";
  const scrubbedJson = redactForInference(jsonDiff);
  assert.equal(scrubbedJson.includes('plainUnprefixedSecretValue12345'), false);
  assert.equal(scrubbedJson.includes('anotherUnprefixedSecret67890'), false);
  assert.equal(scrubbedJson.includes('p@ss!word!123'), false);
  assert.equal(scrubbedJson.includes('short!pw'), false);
  // sanitizeCellText also redacts embedded credentials
  assert.equal(sanitizeCellText(`Check ${fakeGhPat} and "client_secret": "plainUnprefixedSecretValue12345"`).includes(fakeGhPat), false);
  assert.equal(sanitizeCellText(`"client_secret": "plainUnprefixedSecretValue12345"`).includes('plainUnprefixedSecretValue12345'), false);
});

test('evaluateCriteria handles Jev primary, GitHub Models fallback, boolean confidence & duplicate ID rejection, overflow (>25), and >1000-char criteria', async () => {
  const criteria = [
    { issue: 10, text: 'Adds new CLI flag' },
    { issue: 10, text: 'Updates documentation' },
    { issue: 10, text: 'Duplicate row test' },
    { issue: 10, text: 'L'.repeat(1050) },
  ];

  const jevFetch = async (url, init) => {
    const body = JSON.parse(init.body);
    assert.deepEqual(Object.keys(body.questions), ['ac1', 'ac2', 'ac3']);
    return jsonResponse({
      answers: {
        ac1: { type: 'noul', noul: 0.91 },
        ac2: { type: 'noul', noul: 0.18 },
        ac3: { type: 'noul', noul: 0.77 },
      },
    });
  };
  const jevOut = await evaluateCriteria({
    criteria,
    prTitle: 'feat: add flag',
    diff: '+flag',
    changedFiles: ['src/cli.js'],
    changedTests: ['test/cli.test.js'],
    typesafeApiKey: 'ts-key-123456',
    githubToken: 'gh-tok',
    fetchImpl: jevFetch,
  });
  assert.equal(jevOut.evaluator, 'jev');
  assert.equal(jevOut.results.length, 4);
  assert.equal(jevOut.results[0].verdict, 'PASS');
  assert.equal(jevOut.results[1].verdict, 'FAIL');
  assert.equal(jevOut.results[2].verdict, 'PASS');
  assert.equal(jevOut.results[3].verdict, 'UNVERIFIED');

  // GitHub Models: boolean confidence `true` and duplicate IDs MUST be marked UNVERIFIED
  const fallbackFetch = async (url) => {
    if (url.includes('typesafe.ai')) return new Response('unavailable', { status: 503 });
    return jsonResponse({
      choices: [
        {
          message: {
            content: JSON.stringify({
              results: [
                { id: 'ac1', verdict: 'PASS', confidence: 0.88, evidence: 'Added flag in src/cli.js | @everyone <script>' },
                { id: 'ac2', verdict: 'PASS', confidence: true, evidence: 'coerced bool should fail' },
                { id: 'ac3', verdict: 'FAIL', confidence: 0.2, evidence: 'first' },
                { id: 'ac3', verdict: 'PASS', confidence: 0.99, evidence: 'conflicting duplicate' },
              ],
            }),
          },
        },
      ],
    });
  };
  const ghOut = await evaluateCriteria({
    criteria: criteria.slice(0, 3),
    prTitle: 'feat: add flag',
    diff: '+flag',
    changedFiles: ['src/cli.js'],
    changedTests: [],
    typesafeApiKey: 'ts-key-123456',
    githubToken: 'gh-tok',
    fetchImpl: fallbackFetch,
  });
  assert.equal(ghOut.evaluator, 'github-models');
  assert.equal(ghOut.results[0].verdict, 'PASS');
  assert.equal(ghOut.results[0].evidence.includes('<script>'), false);
  assert.equal(ghOut.results[0].evidence.includes('@\u200beveryone'), true);
  assert.equal(ghOut.results[1].verdict, 'UNVERIFIED');
  assert.equal(ghOut.results[2].verdict, 'UNVERIFIED');

  // 26 criteria -> 26th explicitly UNVERIFIED
  const many = Array.from({ length: 26 }, (_, i) => ({ issue: 10, text: `Criterion ${i + 1}` }));
  const answers = Object.fromEntries(Array.from({ length: 25 }, (_, i) => [`ac${i + 1}`, { type: 'noul', noul: 0.9 }]));
  const capOut = await evaluateWithJev({
    criteria: many,
    apiKey: 'ts-key-123456',
    fetchImpl: async () => jsonResponse({ answers }),
  });
  assert.equal(capOut.results.length, 26);
  assert.equal(capOut.results[25].verdict, 'UNVERIFIED');
  assert.equal(capOut.results[25].overflow, true);
});

test('atomic GraphQL comment verification, workflow-run provenance, and 1,000-item comment size bounds work securely', async () => {
  const repo = 'littledog-inds/harness-mgr';
  const hash = computeCriterionHash(12, 'Handles --> and <tag> cleanly in C:\\Users\\bob\\repo');
  const commentBody = formatGateComment({
    prNumber: 77,
    headSha: SHA_A,
    baseSha: SHA_BASE,
    runId: 9001,
    lifecyclePassed: true,
    linkedIssues: [12],
    triageChecks: [{ issueNumber: 12, ok: true, missing: [] }],
    criteriaResults: [
      {
        issue: 12,
        hash,
        text: 'Handles --> and <tag> cleanly in C:\\Users\\bob\\repo',
        verdict: 'PASS',
        confidence: 0.94,
        evidence: 'Verified in diff',
      },
    ],
    evaluator: 'jev',
    model: 'jev-1.14.0',
    dateStr: '2026-12-14',
  });

  assert.equal(commentBody.includes('bob'), false);
  assert.equal(parseAcGateComment({ user: { login: 'attacker' }, body: commentBody }), null);

  // Atomic GraphQL verification returns parsed verdict ONLY from GraphQL body and rejects non-bot editors
  const verified = await fetchVerifiedBotGateComment(
    { id: 1, node_id: 'IC_ok', user: { login: 'github-actions[bot]' }, body: `${AC_GATE_MARKER}\nold rest body` },
    {
      token: 't',
      fetchImpl: async () =>
        jsonResponse({
          data: {
            node: {
              body: commentBody,
              author: { login: 'github-actions' },
              lastEditedAt: '2026-12-14T10:05:00Z',
              editor: { login: 'github-actions' },
            },
          },
        }),
    }
  );
  assert.ok(verified);
  assert.equal(verified.headSha, SHA_A);
  assert.equal(verified.baseSha, SHA_BASE);
  assert.equal(verified.runId, 9001);

  const tampered = await fetchVerifiedBotGateComment(
    { id: 1, node_id: 'IC_bad', user: { login: 'github-actions[bot]' }, body: commentBody },
    {
      token: 't',
      fetchImpl: async () =>
        jsonResponse({
          data: {
            node: {
              body: commentBody,
              author: { login: 'github-actions' },
              lastEditedAt: '2026-12-14T10:05:00Z',
              editor: { login: 'collaborator' },
            },
          },
        }),
    }
  );
  assert.equal(tampered, null);

  // Trusted workflow run + sole job provenance check: accepts pr-ac-gate-reusable.yml, rejects sibling jobs & transient 503 throws
  assert.equal(
    await verifyTrustedGateWorkflowRun({
      token: 't',
      repo,
      prNumber: 77,
      headSha: SHA_A,
      runId: 9001,
      commentTimestamp: '2026-12-14T10:00:30Z',
      fetchImpl: async (url) =>
        url.endsWith('/jobs?per_page=100') ? jsonResponse(trustedJobsPayload()) : jsonResponse(trustedRunPayload(repo, 77, SHA_A)),
    }),
    true
  );
  assert.equal(
    await verifyTrustedGateWorkflowRun({
      token: 't',
      repo,
      prNumber: 77,
      headSha: SHA_A,
      runId: 9002,
      fetchImpl: async (url) =>
        url.endsWith('/jobs?per_page=100')
          ? jsonResponse({ total_count: 2, jobs: [...trustedJobsPayload().jobs, { id: 2, name: 'rogue-job', steps: [] }] })
          : jsonResponse(trustedRunPayload(repo, 77, SHA_A)),
    }),
    false
  );
  await assert.rejects(
    verifyTrustedGateWorkflowRun({
      token: 't',
      repo,
      prNumber: 77,
      headSha: SHA_A,
      runId: 9003,
      fetchImpl: async () => new Response('service unavailable', { status: 503 }),
    })
  );

  // 1,000 criteria -> BOTH gate comment (with bounded metadata <= 25) AND checkoff warning stay < 65,536 chars
  const thousand = Array.from({ length: 1000 }, (_, i) => ({
    issue: 12,
    hash: computeCriterionHash(12, `Criterion ${i} ${'x'.repeat(80)}`),
    text: `Criterion ${i} ${'x'.repeat(80)}`,
    verdict: i < 25 ? 'PASS' : 'UNVERIFIED',
    confidence: i < 25 ? 0.9 : 0,
    evidence: 'e'.repeat(120),
    overflow: i >= 25,
  }));
  const hugeGate = formatGateComment({
    prNumber: 77,
    headSha: SHA_A,
    baseSha: SHA_BASE,
    runId: 9001,
    lifecyclePassed: true,
    linkedIssues: [12],
    triageChecks: [{ issueNumber: 12, ok: true, missing: [] }],
    criteriaResults: thousand,
    evaluator: 'jev',
    dateStr: '2026-12-14',
  });
  assert.ok(hugeGate.length < 65536, `gate comment length ${hugeGate.length} must be < 65536`);
  const parsedHuge = parseAcGateComment({ user: { login: 'github-actions[bot]' }, body: hugeGate });
  assert.equal(parsedHuge?.criteria.length, 25);
  assert.equal(parsedHuge?.overflowCount, 975);

  const hugeWarning = formatCheckoffWarningComment({
    prNumber: 77,
    headSha: SHA_A,
    missingGateVerdict: false,
    unverifiedCriteria: thousand.map((x) => ({ text: x.text, checked: false, verdict: 'UNVERIFIED' })),
    dateStr: '2026-12-14',
  });
  assert.ok(hugeWarning.length < 65536, `warning comment length ${hugeWarning.length} must be < 65536`);
  assert.match(hugeWarning, /additional unverified criterion item\(s\) omitted/);
});

test('runGate end-to-end: validates base/head/closing-ref stability, detects incomplete inventory, enforces lifecycle/AC, respects waiver', async () => {
  const repo = 'littledog-inds/harness-mgr';
  let postedComments = [];
  let patchedComments = [];

  const makeFetch = ({
    pr,
    livePrAfter = pr,
    issues,
    milestones,
    files,
    comments = [],
    checkRuns = [],
    commitStatus = { state: 'pending', statuses: [] },
    jevAnswers,
  }) => {
    let prReads = 0;
    return async (url, init = {}) => {
      const method = init.method || 'GET';
      if (url.includes('typesafe.ai')) {
        return jsonResponse({ answers: jevAnswers, usage: { input_tokens: 50, output_tokens: 5 } });
      }
      const u = new URL(url);
      if (u.pathname === `/repos/${repo}/pulls/${pr.number}`) {
        prReads += 1;
        return jsonResponse(prReads === 1 ? pr : livePrAfter);
      }
      if (u.pathname === `/repos/${repo}/milestones`) return jsonResponse(milestones);
      if (u.pathname === `/repos/${repo}/compare/${pr.base.sha}...${pr.head.sha}`) {
        return jsonResponse({ files });
      }
      if (u.pathname === `/repos/${repo}/pulls/${pr.number}/files`) return jsonResponse(files);
      if (u.pathname === `/repos/${repo}/commits/${pr.head.sha}/check-runs`) {
        return jsonResponse({ total_count: checkRuns.length, check_runs: checkRuns });
      }
      if (u.pathname === `/repos/${repo}/commits/${pr.head.sha}/status`) {
        return jsonResponse(commitStatus);
      }
      if (u.pathname === `/repos/${repo}/issues/${pr.number}/comments` && method === 'GET') {
        return jsonResponse(comments);
      }
      if (u.pathname === `/repos/${repo}/issues/${pr.number}/comments` && method === 'POST') {
        const payload = JSON.parse(init.body);
        postedComments.push(payload.body);
        return jsonResponse({ id: 500, body: payload.body });
      }
      if (u.pathname.startsWith(`/repos/${repo}/issues/comments/`) && method === 'PATCH') {
        const payload = JSON.parse(init.body);
        patchedComments.push(payload.body);
        return jsonResponse({ id: 500, body: payload.body });
      }
      const issueMatch = /^\/repos\/littledog-inds\/harness-mgr\/issues\/(\d+)$/.exec(u.pathname);
      if (issueMatch) {
        const issue = issues[Number(issueMatch[1])];
        return issue ? jsonResponse(issue) : jsonResponse({ message: 'Not Found' }, 404);
      }
      throw new Error(`Unexpected request: ${method} ${url}`);
    };
  };

  const pr2 = {
    number: 2,
    title: 'feat: wire gate',
    user: { login: 'ariel-ookla-ride' },
    author_association: 'OWNER',
    labels: [],
    changed_files: 1,
    base: { sha: SHA_BASE, repo: { full_name: repo } },
    head: { sha: SHA_A, ref: 'feat/gate', repo: { full_name: repo } },
    body: 'Closes #100',
  };
  const issue100 = {
    number: 100,
    url: `https://api.github.com/repos/${repo}/issues/100`,
    repository_url: `https://api.github.com/repos/${repo}`,
    labels: [{ name: 'type: tooling' }, { name: 'priority: P1' }, { name: 'effort: M' }],
    milestone: { number: 18, title: 'v2.16.0', state: 'open' },
    body: '## Acceptance Criteria\n- [ ] Adds workflow\n- [ ] Updates docs/ci.md',
  };

  // 1. Shadow mode passes & upserts comment with runId/baseSha
  const shadowRes = await runGate({
    token: 'tok',
    repo,
    prNumber: 2,
    runId: 9001,
    typesafeApiKey: 'ts-key-999999',
    enforceLifecycle: true,
    enforceAc: false,
    fetchImpl: makeFetch({
      pr: pr2,
      issues: { 100: issue100 },
      milestones: [{ number: 18, title: 'v2.16.0', state: 'open' }],
      files: [{ filename: '.github/workflows/pr-ac-gate.yml', status: 'added', additions: 10, deletions: 0, patch: '+name: Gate' }],
      jevAnswers: { ac1: { type: 'noul', noul: 0.92 }, ac2: { type: 'noul', noul: 0.15 } },
    }),
  });
  assert.equal(shadowRes.lifecyclePassed, true);
  assert.equal(shadowRes.acPassed, false);
  assert.equal(shadowRes.passed, true);
  assert.equal(postedComments.length, 1);

  // 2. Retargeted base SHA or edited closing refs mid-run discards stale verdict
  const staleBase = await runGate({
    token: 'tok',
    repo,
    prNumber: 2,
    runId: 9001,
    typesafeApiKey: 'ts-key-999999',
    fetchImpl: makeFetch({
      pr: pr2,
      livePrAfter: { ...pr2, base: { ...pr2.base, sha: SHA_BASE_2 } },
      issues: { 100: issue100 },
      milestones: [{ number: 18, title: 'v2.16.0', state: 'open' }],
      files: [{ filename: '.github/workflows/pr-ac-gate.yml', status: 'added', additions: 10, deletions: 0, patch: '+name: Gate' }],
      jevAnswers: { ac1: { type: 'noul', noul: 0.92 }, ac2: { type: 'noul', noul: 0.92 } },
    }),
  });
  assert.equal(staleBase.skipped, true);
  assert.equal(staleBase.reason, 'stale-pr-state');

  const staleRefs = await runGate({
    token: 'tok',
    repo,
    prNumber: 2,
    runId: 9001,
    typesafeApiKey: 'ts-key-999999',
    fetchImpl: makeFetch({
      pr: pr2,
      livePrAfter: { ...pr2, body: 'Closes #101' },
      issues: { 100: issue100 },
      milestones: [{ number: 18, title: 'v2.16.0', state: 'open' }],
      files: [{ filename: '.github/workflows/pr-ac-gate.yml', status: 'added', additions: 10, deletions: 0, patch: '+name: Gate' }],
      jevAnswers: { ac1: { type: 'noul', noul: 0.92 }, ac2: { type: 'noul', noul: 0.92 } },
    }),
  });
  assert.equal(staleRefs.skipped, true);
  assert.equal(staleRefs.reason, 'stale-pr-state');

  // 3. Incomplete PR file inventory (pr.changed_files > fetched) marks criteria UNVERIFIED and fails enforced AC
  const incompleteRes = await runGate({
    token: 'tok',
    repo,
    prNumber: 2,
    runId: 9001,
    enforceLifecycle: true,
    enforceAc: true,
    fetchImpl: makeFetch({
      pr: { ...pr2, changed_files: 350 },
      issues: { 100: issue100 },
      milestones: [{ number: 18, title: 'v2.16.0', state: 'open' }],
      files: [{ filename: 'a.js', status: 'modified', additions: 1, deletions: 0, patch: '+x' }],
    }),
  });
  assert.equal(incompleteRes.acPassed, false);
  assert.equal(incompleteRes.passed, false);
  assert.equal(incompleteRes.results.every((r) => r.verdict === 'UNVERIFIED'), true);

  // 4. Enforced AC passes when waived and updates existing bot comment via PATCH
  const waivedPass = await runGate({
    token: 'tok',
    repo,
    prNumber: 2,
    runId: 9001,
    typesafeApiKey: 'ts-key-999999',
    enforceLifecycle: true,
    enforceAc: true,
    fetchImpl: makeFetch({
      pr: { ...pr2, labels: [{ name: 'ac: waived' }] },
      issues: { 100: issue100 },
      milestones: [{ number: 18, title: 'v2.16.0', state: 'open' }],
      files: [{ filename: '.github/workflows/pr-ac-gate.yml', status: 'added', additions: 10, deletions: 0, patch: '+name: Gate' }],
      comments: [{ id: 500, user: { login: 'github-actions[bot]' }, body: postedComments[0] }],
      jevAnswers: { ac1: { type: 'noul', noul: 0.92 }, ac2: { type: 'noul', noul: 0.15 } },
    }),
  });
  assert.equal(waivedPass.waived, true);
  assert.equal(waivedPass.passed, true);
  assert.equal(patchedComments.length, 1);
});

test('runCheckoff verifies GraphQL provenance, trusted workflow run, closed state, concurrent edits, and rejects collaborator tampering', async () => {
  const repo = 'littledog-inds/harness-mgr';

  // Case 1: Authentic bot comment + trusted pr-ac-gate-reusable run -> checks off PASS, warns on FAIL & author-checked UNVERIFIED
  const patchedIssues = [];
  const warningComments = [];
  const botGateBody = formatGateComment({
    prNumber: 55,
    headSha: SHA_A,
    baseSha: SHA_BASE,
    runId: 9001,
    lifecyclePassed: true,
    linkedIssues: [200],
    triageChecks: [{ issueNumber: 200, ok: true, missing: [] }],
    criteriaResults: [
      { issue: 200, hash: computeCriterionHash(200, 'First criterion'), text: 'First criterion', verdict: 'PASS', confidence: 0.95, evidence: 'ok' },
      { issue: 200, hash: computeCriterionHash(200, 'Second criterion'), text: 'Second criterion', verdict: 'FAIL', confidence: 0.12, evidence: 'missing' },
    ],
    evaluator: 'jev',
    dateStr: '2026-12-14',
  });

  const issue200Body = '## Acceptance Criteria\n- [ ] First criterion\n- [ ] Second criterion\n- [x] Author-added checked criterion\n';
  const mixedFetch = async (url, init = {}) => {
    const method = init.method || 'GET';
    const u = new URL(url);
    if (u.pathname === '/graphql') {
      return jsonResponse({
        data: {
          node: {
            body: botGateBody,
            createdAt: '2026-12-14T10:00:30Z',
            author: { login: 'github-actions' },
            lastEditedAt: null,
            editor: null,
          },
        },
      });
    }
    if (u.pathname === `/repos/${repo}/actions/runs/9001`) {
      return jsonResponse(trustedRunPayload(repo, 55, SHA_A));
    }
    if (u.pathname === `/repos/${repo}/actions/runs/9001/attempts/1/jobs`) {
      return jsonResponse(trustedJobsPayload());
    }
    if (u.pathname === `/repos/${repo}/pulls/55`) {
      return jsonResponse({
        number: 55,
        merged: true,
        base: { sha: SHA_BASE, repo: { full_name: repo } },
        head: { sha: SHA_A, repo: { full_name: repo } },
        body: 'Closes #200',
      });
    }
    if (u.pathname === `/repos/${repo}/issues/55/comments`) {
      return jsonResponse([{ id: 1, node_id: 'IC_55', user: { login: 'github-actions[bot]' }, body: botGateBody }]);
    }
    if (u.pathname === `/repos/${repo}/issues/200` && method === 'GET') {
      return jsonResponse({
        number: 200,
        state: 'closed',
        updated_at: '2026-12-14T10:01:00Z',
        url: `https://api.github.com/repos/${repo}/issues/200`,
        repository_url: `https://api.github.com/repos/${repo}`,
        body: issue200Body,
      });
    }
    if (u.pathname === `/repos/${repo}/issues/200` && method === 'PATCH') {
      const payload = JSON.parse(init.body);
      patchedIssues.push(payload.body);
      return jsonResponse({ number: 200, body: payload.body });
    }
    if (u.pathname === `/repos/${repo}/issues/200/comments` && method === 'GET') return jsonResponse([]);
    if (u.pathname === `/repos/${repo}/issues/200/comments` && method === 'POST') {
      const payload = JSON.parse(init.body);
      warningComments.push(payload.body);
      return jsonResponse({ id: 9, body: payload.body });
    }
    throw new Error(`Unexpected request: ${method} ${url}`);
  };

  const mixedRes = await runCheckoff({ token: 'tok', repo, prNumber: 55, fetchImpl: mixedFetch, closeRetryDelayMs: 0 });
  assert.equal(mixedRes.hasGateVerdict, true);
  assert.equal(patchedIssues.length, 1);
  assert.equal(
    patchedIssues[0],
    '## Acceptance Criteria\n- [x] First criterion\n- [ ] Second criterion\n- [x] Author-added checked criterion\n'
  );
  assert.equal(warningComments.length, 1);
  assert.match(warningComments[0], /Second criterion/);
  assert.match(warningComments[0], /Author-added checked criterion \(author-checked, UNVERIFIED\)/);

  // Case 2: Tampered bot comment WITH matching PR #56 / issue #201 / SHA -> MUST reach GraphQL editor check and reject!
  const tamperGateBody = formatGateComment({
    prNumber: 56,
    headSha: SHA_A,
    baseSha: SHA_BASE,
    runId: 9056,
    lifecyclePassed: true,
    linkedIssues: [201],
    triageChecks: [{ issueNumber: 201, ok: true, missing: [] }],
    criteriaResults: [
      { issue: 201, hash: computeCriterionHash(201, 'First criterion'), text: 'First criterion', verdict: 'PASS', confidence: 0.99, evidence: 'spoofed' },
    ],
    evaluator: 'jev',
    dateStr: '2026-12-14',
  });
  let graphqlCalled = false;
  const tamperPatched = [];
  const tamperWarnings = [];
  const tamperFetch = async (url, init = {}) => {
    const method = init.method || 'GET';
    const u = new URL(url);
    if (u.pathname === '/graphql') {
      graphqlCalled = true;
      return jsonResponse({
        data: {
          node: {
            body: tamperGateBody,
            author: { login: 'github-actions' },
            lastEditedAt: '2026-12-14T10:05:00Z',
            editor: { login: 'evil-collab' },
          },
        },
      });
    }
    if (u.pathname === `/repos/${repo}/pulls/56`) {
      return jsonResponse({
        number: 56,
        merged: true,
        base: { sha: SHA_BASE, repo: { full_name: repo } },
        head: { sha: SHA_A, repo: { full_name: repo } },
        body: 'Closes #201',
      });
    }
    if (u.pathname === `/repos/${repo}/issues/56/comments`) {
      return jsonResponse([{ id: 2, node_id: 'IC_56', user: { login: 'github-actions[bot]' }, body: tamperGateBody }]);
    }
    if (u.pathname === `/repos/${repo}/issues/201` && method === 'GET') {
      return jsonResponse({
        number: 201,
        state: 'closed',
        url: `https://api.github.com/repos/${repo}/issues/201`,
        repository_url: `https://api.github.com/repos/${repo}`,
        body: '## Acceptance Criteria\n- [ ] First criterion\n',
      });
    }
    if (u.pathname === `/repos/${repo}/issues/201` && method === 'PATCH') {
      tamperPatched.push(init.body);
      return jsonResponse({ number: 201 });
    }
    if (u.pathname === `/repos/${repo}/issues/201/comments` && method === 'GET') return jsonResponse([]);
    if (u.pathname === `/repos/${repo}/issues/201/comments` && method === 'POST') {
      tamperWarnings.push(JSON.parse(init.body).body);
      return jsonResponse({ id: 10 });
    }
    throw new Error(`Unexpected request: ${method} ${url}`);
  };
  const tamperRes = await runCheckoff({ token: 'tok', repo, prNumber: 56, fetchImpl: tamperFetch, closeRetryDelayMs: 0 });
  assert.equal(graphqlCalled, true, 'tamper integration test must execute GraphQL editor provenance check');
  assert.equal(tamperRes.hasGateVerdict, false);
  assert.equal(tamperPatched.length, 0);
  assert.equal(tamperWarnings.length, 1);

  // Case 3: Persistent concurrent edits across all 3 attempts -> skips PATCH and posts warning
  const concurrentPatched = [];
  const concurrentWarnings = [];
  let issueReads = 0;
  const concurrentFetch = async (url, init = {}) => {
    const method = init.method || 'GET';
    const u = new URL(url);
    if (u.pathname === '/graphql') {
      return jsonResponse({
        data: {
          node: {
            body: botGateBody,
            createdAt: '2026-12-14T10:00:30Z',
            author: { login: 'github-actions' },
            lastEditedAt: null,
            editor: null,
          },
        },
      });
    }
    if (u.pathname === `/repos/${repo}/actions/runs/9001`) return jsonResponse(trustedRunPayload(repo, 55, SHA_A));
    if (u.pathname === `/repos/${repo}/actions/runs/9001/attempts/1/jobs`) return jsonResponse(trustedJobsPayload());
    if (u.pathname === `/repos/${repo}/pulls/55`) {
      return jsonResponse({
        number: 55,
        merged: true,
        base: { sha: SHA_BASE, repo: { full_name: repo } },
        head: { sha: SHA_A, repo: { full_name: repo } },
        body: 'Closes #200',
      });
    }
    if (u.pathname === `/repos/${repo}/issues/55/comments`) {
      return jsonResponse([{ id: 1, node_id: 'IC_55', user: { login: 'github-actions[bot]' }, body: botGateBody }]);
    }
    if (u.pathname === `/repos/${repo}/issues/200` && method === 'GET') {
      issueReads += 1;
      return jsonResponse({
        number: 200,
        state: 'closed',
        updated_at: `2026-12-14T10:0${issueReads}:00Z`,
        url: `https://api.github.com/repos/${repo}/issues/200`,
        repository_url: `https://api.github.com/repos/${repo}`,
        body: `## Acceptance Criteria\n- [ ] First criterion\n\n## Notes\nHuman note revision ${issueReads}.\n`,
      });
    }
    if (u.pathname === `/repos/${repo}/issues/200` && method === 'PATCH') {
      concurrentPatched.push(init.body);
      return jsonResponse({ number: 200 });
    }
    if (u.pathname === `/repos/${repo}/issues/200/comments` && method === 'GET') return jsonResponse([]);
    if (u.pathname === `/repos/${repo}/issues/200/comments` && method === 'POST') {
      concurrentWarnings.push(JSON.parse(init.body).body);
      return jsonResponse({ id: 12 });
    }
    throw new Error(`Unexpected request: ${method} ${url}`);
  };
  const concurrentRes = await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 55,
    fetchImpl: concurrentFetch,
    closeRetryDelayMs: 0,
    concurrentEditRetryDelayMs: 0,
  });
  assert.equal(issueReads, 4); // 1 initial GET + 3 retry pre-PATCH GETs
  assert.equal(concurrentPatched.length, 0);
  assert.equal(concurrentWarnings.length, 1);
  assert.equal(concurrentRes.warnedIssues[0].concurrentEditDetected, true);

  // Case 4: Unmerged, fork, and still-open linked issues skipped cleanly
  const unmerged = await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 57,
    fetchImpl: async () => jsonResponse({ number: 57, merged: false, head: { sha: SHA_A, repo: { full_name: repo } } }),
  });
  assert.equal(unmerged.skipped, true);

  const fork = await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 58,
    fetchImpl: async () =>
      jsonResponse({ number: 58, merged: true, head: { sha: SHA_A, repo: { full_name: 'fork/harness-mgr' } } }),
  });
  assert.equal(fork.skipped, true);
});

test('reusable workflows maintain least-privilege permissions, SHA pinning, and no expression injection', () => {
  const gateYml = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/pr-ac-gate-reusable.yml'), 'utf8');
  const checkoffYml = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/pr-ac-checkoff-reusable.yml'), 'utf8');

  for (const [name, yml] of [
    ['pr-ac-gate-reusable.yml', gateYml],
    ['pr-ac-checkoff-reusable.yml', checkoffYml],
  ]) {
    assert.match(yml, /actions\/checkout@[0-9a-f]{40}/, `${name} must SHA-pin checkout`);
    assert.match(yml, /actions\/setup-node@[0-9a-f]{40}/, `${name} must SHA-pin setup-node`);
    assert.match(yml, /persist-credentials:\s*false/, `${name} must disable persist-credentials`);
    assert.match(yml, /repository:\s*littledog-inds\/\.github/, `${name} must check out only littledog-inds/.github`);
    for (const m of yml.matchAll(/run:\s*\|?([\s\S]*?)(?=\n\s{6}- name:|\n\s{2}[a-z]|$)/g)) {
      assert.equal(m[1].includes('${{'), false, `${name} run block must not interpolate GitHub expressions`);
    }
  }

  assert.match(gateYml, /^permissions:\s*\{\}/m);
  assert.match(gateYml, /timeout-minutes:\s*\d+/);
  assert.match(gateYml, /checks:\s*read/);
  assert.match(gateYml, /statuses:\s*read/);
  assert.equal(gateYml.includes('secrets: inherit'), false, 'gate workflow must not use secrets: inherit');

  assert.match(checkoffYml, /^permissions:\s*\{\}/m);
  assert.match(checkoffYml, /timeout-minutes:\s*\d+/);
  assert.match(checkoffYml, /actions:\s*read/);
  assert.match(checkoffYml, /issues:\s*write/);
  assert.match(checkoffYml, /pull-requests:\s*read/);
  assert.match(checkoffYml, /group:\s*reusable-pr-ac-checkoff-\$\{\{\s*github\.repository\s*\}\}-\$\{\{\s*inputs\.pr_number\s*\}\}/);
  assert.equal(checkoffYml.includes('contents:'), false, 'checkoff workflow should not request contents permission');
  assert.equal(checkoffYml.includes('models:'), false, 'checkoff workflow should not request models permission');
  assert.equal(checkoffYml.includes('secrets: inherit'), false, 'checkoff workflow must not use secrets: inherit');

  // Verify bootstrap-repo.{sh,ps1} caller templates grant every permission requested by both reusable workflows
  const extractJobPerms = (yml) => {
    const out = new Map();
    const block = yml.match(/^    permissions:\r?\n((?:      [a-z-]+:\s*(?:read|write|none)\r?\n?)+)/m);
    if (!block) return out;
    for (const m of block[1].matchAll(/^      ([a-z-]+):\s*(read|write|none)/gm)) {
      out.set(m[1], m[2]);
    }
    return out;
  };
  const permRank = { none: 0, read: 1, write: 2 };
  const gateReqPerms = extractJobPerms(gateYml);
  const checkoffReqPerms = extractJobPerms(checkoffYml);

  for (const scriptFile of ['scripts/bootstrap-repo.sh', 'scripts/bootstrap-repo.ps1']) {
    const scriptText = fs.readFileSync(path.join(REPO_ROOT, scriptFile), 'utf8');
    for (const [reusable, required] of [
      ['pr-ac-gate-reusable.yml', gateReqPerms],
      ['pr-ac-checkoff-reusable.yml', checkoffReqPerms],
    ]) {
      const idx = scriptText.indexOf(reusable);
      assert.ok(idx > 0, `${scriptFile} must reference ${reusable}`);
      const snippet = scriptText.slice(Math.max(0, idx - 350), idx);
      const callerPerms = extractJobPerms(snippet);
      for (const [scope, level] of required.entries()) {
        assert.ok(
          (permRank[callerPerms.get(scope)] ?? 0) >= (permRank[level] ?? 0),
          `${scriptFile} caller for ${reusable} must grant ${scope}: ${level}`
        );
      }
    }
  }
});

test('evaluateWithJev, evaluateWithGitHubModels, formatCheckoffWarningComment, and sanitizeCellText cover edge cases', async () => {
  assert.equal(
    sanitizeCellText('a | b `code` @user [link](https://example.com) <b>hi</b>'),
    'a &#124; b code @\u200buser link hi'
  );
  const warn = formatCheckoffWarningComment({
    prNumber: 9,
    headSha: SHA_A,
    missingGateVerdict: false,
    unverifiedCriteria: [{ text: 'Path /Users/jdoe/file fails', checked: false, verdict: 'FAIL' }],
    dateStr: '2026-12-14',
  });
  assert.equal(warn.includes('jdoe'), false);
  assert.match(warn, /&lt;user&gt;/);

  const emptyJev = await evaluateWithJev({ criteria: [], apiKey: 'k' });
  assert.deepEqual(emptyJev.results, []);
  const emptyGh = await evaluateWithGitHubModels({ criteria: [], token: 't' });
  assert.deepEqual(emptyGh.results, []);
});

test('runGate writes accurate static step summaries for passing verdicts, enforcement modes, and release-title exemptions', async () => {
  const repo = 'littledog-inds/harness-mgr';
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ac-summary-'));
  const summaryFile = path.join(tmpDir, 'summary.md');
  const prevSummary = process.env.GITHUB_STEP_SUMMARY;
  process.env.GITHUB_STEP_SUMMARY = summaryFile;
  try {
    // 1. Release-title exemption writes static 'maintainer release PR title' label
    await runGate({
      token: 'tok',
      repo,
      prNumber: 201,
      fetchImpl: async () =>
        jsonResponse({
          number: 201,
          title: 'chore(release): v2.15.0',
          user: { login: 'maintainer1' },
          author_association: 'OWNER',
          head: { ref: 'prep-215', sha: SHA_A, repo: { full_name: repo } },
          base: { ref: 'main', sha: SHA_BASE, repo: { full_name: repo } },
        }),
    });
    const exemptSummary = fs.readFileSync(summaryFile, 'utf8');
    assert.match(exemptSummary, /Skipped PR #201: maintainer release PR title\./);

    // 2. Non-exempt PR counts r.verdict === 'PASS' and includes static enforce/shadow labels
    fs.writeFileSync(summaryFile, '', 'utf8');
    await runGate({
      token: 'tok',
      repo,
      prNumber: 202,
      typesafeApiKey: 'ts-key',
      enforceLifecycle: true,
      enforceAc: false,
      fetchImpl: async (url) => {
        if (url.includes('typesafe.ai')) {
          return jsonResponse({
            answers: {
              ac1: { type: 'noul', noul: 0.92 },
              ac2: { type: 'noul', noul: 0.88 },
            },
          });
        }
        if (url.endsWith(`/repos/${repo}/pulls/202`)) {
          return jsonResponse({
            number: 202,
            title: 'feat: test summary',
            body: 'Closes #10',
            changed_files: 1,
            labels: [],
            user: { login: 'dev1' },
            author_association: 'MEMBER',
            head: { ref: 'feat/test', sha: SHA_A, repo: { full_name: repo } },
            base: { ref: 'main', sha: SHA_BASE, repo: { full_name: repo } },
          });
        }
        if (url.includes('/milestones?')) return jsonResponse([{ number: 1, title: 'v2.16.0' }]);
        if (url.endsWith(`/repos/${repo}/issues/10`)) {
          return jsonResponse({
            number: 10,
            repository_url: `https://api.github.com/repos/${repo}`,
            type: { name: 'Feature' },
            milestone: { title: 'v2.16.0' },
            labels: [{ name: 'type: feature' }, { name: 'priority: p1' }, { name: 'effort: s' }],
            body: '## Acceptance Criteria\n- [ ] Criterion one\n- [ ] Criterion two\n',
          });
        }
        if (url.includes(`/compare/${SHA_BASE}...${SHA_A}`)) {
          return jsonResponse({ files: [{ filename: 'src/a.js', status: 'modified', patch: '+ok' }] });
        }
        if (url.includes('/issues/202/comments')) return jsonResponse([]);
        return jsonResponse({ id: 1 });
      },
    });
    const gateSummary = fs.readFileSync(summaryFile, 'utf8');
    assert.match(gateSummary, /- Lifecycle \(enforce\): PASS/);
    assert.match(gateSummary, /- Acceptance Criteria \(shadow\): PASS \(2\/2 passed via jev\)/);
  } finally {
    if (prevSummary === undefined) delete process.env.GITHUB_STEP_SUMMARY;
    else process.env.GITHUB_STEP_SUMMARY = prevSummary;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('summarizeCiEvidence and fetchCommitCiEvidence handle passing, failing, pending, self-check exclusion, deduplication, and 403 fallback', async () => {
  assert.equal(isSelfCheckName('PR Lifecycle & AC Gate'), true);
  assert.equal(isSelfCheckName('PR Lifecycle & AC Gate / pr-ac-gate'), true);
  assert.equal(isSelfCheckName('pr-ac-gate / pr-ac-gate'), true);
  assert.equal(isSelfCheckName('Reusable PR Lifecycle & Independent AC Gate / pr-ac-gate'), true);
  assert.equal(isSelfCheckName('pr-ac-gate integration tests'), false);
  assert.equal(isSelfCheckName('Workflow lint (actionlint)'), false);
  assert.equal(isSelfCheckName('Test scripts'), false);

  // 1. All pass + self check excluded + duplicate paginated check-run id deduplicated + commit status merged
  const allPass = summarizeCiEvidence(
    [
      { id: 20, name: 'Test scripts', check_suite: { id: 500 }, app: { id: 1 }, status: 'completed', conclusion: 'success' },
      { id: 20, name: 'Test scripts', check_suite: { id: 500 }, app: { id: 1 }, status: 'completed', conclusion: 'success' },
      { id: 21, name: 'Workflow lint (actionlint)', check_suite: { id: 500 }, status: 'completed', conclusion: 'success' },
      { id: 22, name: 'Workflow security analysis (zizmor)', check_suite: { id: 500 }, status: 'completed', conclusion: 'success' },
      { id: 23, name: 'PR Lifecycle & AC Gate / pr-ac-gate', check_suite: { id: 501 }, status: 'in_progress', conclusion: null },
      { id: 24, name: 'optional-docs-job', check_suite: { id: 500 }, status: 'completed', conclusion: 'skipped' },
    ],
    {
      state: 'success',
      statuses: [{ context: 'ci/lint', state: 'success' }],
    }
  );
  assert.equal(allPass.available, true);
  assert.equal(allPass.incomplete, false);
  assert.equal(allPass.total, 5);
  assert.deepEqual(allPass.counts, { passed: 4, failed: 0, pending: 0, skipped: 1 });
  assert.equal(allPass.allCompletedPassed, false);
  assert.equal(
    summarizeCiEvidence([{ id: 30, name: 'Test scripts', status: 'completed', conclusion: 'success' }]).allCompletedPassed,
    true
  );
  assert.deepEqual(allPass.passed, [
    'Test scripts',
    'Workflow lint (actionlint)',
    'Workflow security analysis (zizmor)',
    'ci/lint',
  ]);
  assert.equal(allPass.passed.some((n) => /ac gate/i.test(n)), false);
  assert.match(allPass.summaryText, /4 passed, 0 failed, 0 pending/);

  // 1b. Same-named jobs with distinct run IDs (independent workflows OR matrix jobs in same suite) stay separate
  const crossSuiteConflict = summarizeCiEvidence([
    { id: 10, name: 'test', check_suite: { id: 600 }, status: 'completed', conclusion: 'failure' },
    { id: 20, name: 'test', check_suite: { id: 600 }, status: 'completed', conclusion: 'success' },
  ]);
  assert.equal(crossSuiteConflict.allCompletedPassed, false);
  assert.deepEqual(crossSuiteConflict.counts, { passed: 1, failed: 1, pending: 0, skipped: 0 });

  // 1c. Combined commit status state === 'failure' with empty statuses still blocks allCompletedPassed
  const combinedFail = summarizeCiEvidence(
    [{ id: 1, name: 'Test scripts', status: 'completed', conclusion: 'success' }],
    { state: 'failure', statuses: [] }
  );
  assert.equal(combinedFail.allCompletedPassed, false);
  assert.equal(combinedFail.counts.failed, 1);

  // 1d. selfRunId excludes custom-named AC gate job by run URL provenance WITHOUT excluding sibling test jobs in same run
  const selfByRunId = summarizeCiEvidence(
    [
      { id: 1, name: 'Test scripts', details_url: 'https://github.com/org/repo/actions/runs/9088/job/1', status: 'completed', conclusion: 'success' },
      { id: 2, name: 'policy / pr-ac-gate', details_url: 'https://github.com/org/repo/actions/runs/9088/job/2', status: 'in_progress', conclusion: null },
    ],
    null,
    { selfRunId: 9088 }
  );
  assert.equal(selfByRunId.allCompletedPassed, true);
  assert.equal(selfByRunId.total, 1);

  const siblingFailSameRun = summarizeCiEvidence(
    [
      { id: 1, name: 'Test scripts', details_url: 'https://github.com/org/repo/actions/runs/9088/job/1', status: 'completed', conclusion: 'failure' },
      { id: 2, name: 'policy / pr-ac-gate', details_url: 'https://github.com/org/repo/actions/runs/9088/job/2', status: 'in_progress', conclusion: null },
    ],
    null,
    { selfRunId: 9088 }
  );
  assert.equal(siblingFailSameRun.allCompletedPassed, false);
  assert.equal(siblingFailSameRun.counts.failed, 1);

  // Both a foreign Actions run AND a third-party GitHub App sharing the display name are retained (not silently discarded)
  const foreignSameName = summarizeCiEvidence(
    [
      { id: 1, name: 'Test scripts', details_url: 'https://github.com/org/repo/actions/runs/7777/job/1', status: 'completed', conclusion: 'success' },
      { id: 2, name: 'PR Lifecycle & AC Gate', details_url: 'https://github.com/org/repo/actions/runs/8888/job/2', status: 'completed', conclusion: 'failure' },
      { id: 3, name: 'pr-ac-gate', app: { slug: 'third-party-ci' }, details_url: 'https://ci.example/1', status: 'completed', conclusion: 'failure' },
    ],
    null,
    { selfRunId: 9088 }
  );
  assert.equal(foreignSameName.allCompletedPassed, false);
  assert.equal(foreignSameName.counts.failed, 2);

  // 2. Failing check-run or commit status (even with same name as a passing check-run) -> allCompletedPassed === false
  const withFailure = summarizeCiEvidence(
    [
      { id: 1, name: 'lint', status: 'completed', conclusion: 'success' },
      { id: 2, name: 'unit-tests', status: 'completed', conclusion: 'failure' },
    ],
    {
      state: 'failure',
      statuses: [
        { context: 'external/e2e', state: 'error' },
        { context: 'lint', state: 'failure' },
      ],
    }
  );
  assert.equal(withFailure.allCompletedPassed, false);
  assert.deepEqual(withFailure.counts, { passed: 1, failed: 3, pending: 0, skipped: 0 });
  assert.deepEqual(withFailure.failed, ['unit-tests', 'external/e2e', 'lint']);

  // 3. Pending check-run -> allCompletedPassed === false
  const withPending = summarizeCiEvidence(
    [
      { id: 1, name: 'lint', status: 'completed', conclusion: 'success' },
      { id: 2, name: 'unit-tests', status: 'in_progress', conclusion: null },
    ],
    { state: 'pending', statuses: [] }
  );
  assert.equal(withPending.allCompletedPassed, false);
  assert.deepEqual(withPending.counts, { passed: 1, failed: 0, pending: 1, skipped: 0 });
  assert.deepEqual(withPending.pending, ['unit-tests']);

  // 4. Only skipped/empty checks -> allCompletedPassed === false
  assert.equal(
    summarizeCiEvidence([{ id: 1, name: 'docs-only', status: 'completed', conclusion: 'skipped' }], null).allCompletedPassed,
    false
  );
  assert.equal(summarizeCiEvidence([], null).allCompletedPassed, false);

  // 5. fetchCommitCiEvidence gracefully handles 403 on both endpoints without throwing
  const repo = 'littledog-inds/harness-mgr';
  const forbiddenRes = await fetchCommitCiEvidence({
    token: 'tok',
    repo,
    sha: SHA_A,
    fetchImpl: async () => new Response(JSON.stringify({ message: 'Resource not accessible by integration' }), { status: 403 }),
  });
  assert.equal(forbiddenRes.available, false);
  assert.equal(forbiddenRes.allCompletedPassed, false);
  assert.equal(forbiddenRes.total, 0);

  // 6. Partial 403 (check-runs succeeds, commit status returns 403) preserves observed runs for display
  //    but marks inventory incomplete and prohibits allCompletedPassed
  const partialRes = await fetchCommitCiEvidence({
    token: 'tok',
    repo,
    sha: SHA_A,
    fetchImpl: async (url) => {
      if (url.includes('/check-runs')) {
        return jsonResponse({
          total_count: 2,
          check_runs: [
            { id: 1, name: 'Test scripts', status: 'completed', conclusion: 'success' },
            { id: 2, name: 'PR Lifecycle & AC Gate', status: 'in_progress', conclusion: null },
          ],
        });
      }
      return new Response(JSON.stringify({ message: 'Forbidden' }), { status: 403 });
    },
  });
  assert.equal(partialRes.available, true);
  assert.equal(partialRes.incomplete, true);
  assert.equal(partialRes.allCompletedPassed, false);
  assert.deepEqual(partialRes.passed, ['Test scripts']);

  // 7. Unread pagination pages mark inventory incomplete and prohibit allCompletedPassed
  const paginatedRes = await fetchCommitCiEvidence({
    token: 'tok',
    repo,
    sha: SHA_A,
    fetchImpl: async (url) => {
      if (url.includes('/check-runs')) {
        return jsonResponse(
          { total_count: 600, check_runs: [{ id: Math.floor(Math.random() * 1e6), name: 'Test scripts', status: 'completed', conclusion: 'success' }] },
          200,
          { Link: `<https://api.github.com/repos/${repo}/commits/${SHA_A}/check-runs?per_page=100&page=99>; rel="next"` }
        );
      }
      return jsonResponse({ state: 'pending', statuses: [] });
    },
  });
  assert.equal(paginatedRes.available, true);
  assert.equal(paginatedRes.incomplete, true);
  assert.equal(paginatedRes.allCompletedPassed, false);

  // 8. If page 1 of combined commit status reports failure and page 2 errors out, observed failure is preserved
  let statusPage = 0;
  const page2FailRes = await fetchCommitCiEvidence({
    token: 'tok',
    repo,
    sha: SHA_A,
    fetchImpl: async (url) => {
      if (url.includes('/check-runs')) {
        return jsonResponse({
          total_count: 1,
          check_runs: [{ id: 1, name: 'Test scripts', status: 'completed', conclusion: 'success' }],
        });
      }
      statusPage += 1;
      if (statusPage === 1) {
        return jsonResponse(
          { state: 'failure', statuses: [{ context: 'external/check', state: 'failure' }] },
          200,
          { Link: `<https://api.github.com/repos/${repo}/commits/${SHA_A}/status?per_page=100&page=2>; rel="next"` }
        );
      }
      return new Response('timeout', { status: 504 });
    },
  });
  assert.equal(page2FailRes.available, true);
  assert.equal(page2FailRes.incomplete, true);
  assert.equal(page2FailRes.counts.failed, 1);
  assert.equal(page2FailRes.allCompletedPassed, false);
});

test('evaluateWithJev and evaluateWithGitHubModels receive bounded CI check-run evidence', async () => {
  const ciEvidence = summarizeCiEvidence(
    [
      { id: 1, name: 'npm test', status: 'completed', conclusion: 'success' },
      { id: 2, name: 'Workflow lint (actionlint)', status: 'completed', conclusion: 'success' },
      { id: 3, name: 'Workflow security analysis (zizmor)', status: 'completed', conclusion: 'success' },
      { id: 4, name: 'PR Lifecycle & AC Gate', status: 'in_progress', conclusion: null },
    ],
    { state: 'success', statuses: [{ context: 'ci/typecheck', state: 'success' }] }
  );

  let capturedJevBody = null;
  const jevOut = await evaluateWithJev({
    criteria: [{ issue: 10, text: 'npm run lint / typecheck / npm test pass' }],
    prTitle: 'feat: add CI evidence',
    diff: '+ok',
    changedFiles: ['scripts/pr-lifecycle-ac.mjs'],
    changedTests: ['test/pr-lifecycle-ac.test.mjs'],
    ciEvidence,
    apiKey: 'ts-key-123456',
    fetchImpl: async (_url, init) => {
      capturedJevBody = JSON.parse(init.body);
      return jsonResponse({ answers: { ac1: { type: 'noul', noul: 0.94 } } });
    },
  });
  assert.equal(jevOut.results[0].verdict, 'PASS');
  assert.equal(capturedJevBody.state.ci_checks.available, true);
  assert.equal(capturedJevBody.state.ci_checks.all_passed, true);
  assert.equal(capturedJevBody.state.ci_checks.passed_count, 4);
  assert.deepEqual(capturedJevBody.state.ci_checks.passed, [
    'npm test',
    'Workflow lint (actionlint)',
    'Workflow security analysis (zizmor)',
    'ci/typecheck',
  ]);
  assert.match(capturedJevBody.questions.ac1.instructions, /state\.ci_checks/);
  assert.match(jevOut.results[0].evidence, /CI 4\/4 passed/);

  let capturedModelsBody = null;
  const modelsOut = await evaluateWithGitHubModels({
    criteria: [{ issue: 10, text: 'actionlint / zizmor pass' }],
    prTitle: 'feat: add CI evidence',
    diff: '+ok',
    changedFiles: ['.github/workflows/pr-ac-gate-reusable.yml'],
    changedTests: [],
    ciEvidence,
    token: 'gh-tok-123456',
    fetchImpl: async (_url, init) => {
      capturedModelsBody = JSON.parse(init.body);
      return jsonResponse({
        choices: [
          {
            message: {
              content: JSON.stringify({
                results: [
                  {
                    id: 'ac1',
                    verdict: 'PASS',
                    confidence: 0.95,
                    evidence: 'actionlint and zizmor check-runs concluded with success.',
                  },
                ],
              }),
            },
          },
        ],
      });
    },
  });
  assert.equal(modelsOut.results[0].verdict, 'PASS');
  assert.match(capturedModelsBody.messages[0].content, /GitHub CI check-run results/);
  assert.match(capturedModelsBody.messages[1].content, /### GitHub CI Check Results/);
  assert.match(capturedModelsBody.messages[1].content, /Workflow lint \(actionlint\)/);
  assert.match(capturedModelsBody.messages[1].content, /Workflow security analysis \(zizmor\)/);
  assert.equal(capturedModelsBody.messages[1].content.includes('PR Lifecycle & AC Gate'), false);

  // Unavailable CI evidence explicitly indicates unavailability
  let unavailableModelsBody = null;
  await evaluateCriteria({
    criteria: [{ issue: 10, text: 'All tests pass' }],
    diff: '+ok',
    ciEvidence: summarizeCiEvidence([], null, { available: false }),
    githubToken: 'gh-tok-123456',
    fetchImpl: async (_url, init) => {
      unavailableModelsBody = JSON.parse(init.body);
      return jsonResponse({
        choices: [
          {
            message: {
              content: JSON.stringify({
                results: [{ id: 'ac1', verdict: 'FAIL', confidence: 0.2, evidence: 'CI status unavailable' }],
              }),
            },
          },
        ],
      });
    },
  });
  assert.match(unavailableModelsBody.messages[1].content, /Unavailable \(check-run or commit status data not available/);

  // Skipped checks keep all_passed false in both evaluators
  const skippedEvidence = summarizeCiEvidence([
    actionsJobRun(1, 'CI / lint'),
    actionsJobRun(2, 'Integration tests', { conclusion: 'skipped' }),
  ]);
  assert.equal(skippedEvidence.allCompletedPassed, false);
  let skippedJevBody = null;
  await evaluateWithJev({
    criteria: [{ issue: 10, text: 'All tests pass' }],
    diff: '+ok',
    ciEvidence: skippedEvidence,
    apiKey: 'ts-key-123456',
    fetchImpl: async (_url, init) => {
      skippedJevBody = JSON.parse(init.body);
      return jsonResponse({ answers: { ac1: { type: 'noul', noul: 0.2 } } });
    },
  });
  assert.equal(skippedJevBody.state.ci_checks.all_passed, false);
  assert.equal(skippedJevBody.state.ci_checks.skipped_count, 1);
});

test('runGate forwards CI check-run evidence to evaluator and gracefully tolerates 403 permissions', async () => {
  const repo = 'littledog-inds/harness-mgr';
  const pr = {
    number: 88,
    title: 'feat: ci evidence',
    user: { login: 'dev1' },
    author_association: 'MEMBER',
    labels: [],
    changed_files: 1,
    base: { sha: SHA_BASE, repo: { full_name: repo } },
    head: { sha: SHA_A, ref: 'feat/ci-evidence', repo: { full_name: repo } },
    body: 'Closes #300',
  };
  const issue300 = {
    number: 300,
    url: `https://api.github.com/repos/${repo}/issues/300`,
    repository_url: `https://api.github.com/repos/${repo}`,
    labels: [{ name: 'type: feature' }, { name: 'priority: P1' }, { name: 'effort: S' }],
    milestone: { number: 1, title: 'v2.16.0', state: 'open' },
    body: '## Acceptance Criteria\n- [ ] unit tests pass\n',
  };

  let jevPayloadWithCi = null;
  let postedWithCi = '';
  const passGate = await runGate({
    token: 'tok',
    repo,
    prNumber: 88,
    runId: 9088,
    typesafeApiKey: 'ts-key-123456',
    enforceLifecycle: true,
    enforceAc: true,
    fetchImpl: async (url, init = {}) => {
      const method = init.method || 'GET';
      if (url.includes('typesafe.ai')) {
        jevPayloadWithCi = JSON.parse(init.body);
        return jsonResponse({ answers: { ac1: { type: 'noul', noul: 0.96 } } });
      }
      const u = new URL(url);
      if (u.pathname === `/repos/${repo}/pulls/88`) return jsonResponse(pr);
      if (u.pathname === `/repos/${repo}/milestones`) return jsonResponse([{ number: 1, state: 'open' }]);
      if (u.pathname === `/repos/${repo}/issues/300`) return jsonResponse(issue300);
      if (u.pathname === `/repos/${repo}/compare/${SHA_BASE}...${SHA_A}`) {
        return jsonResponse({ files: [{ filename: 'test/a.test.mjs', status: 'modified', patch: '+ok' }] });
      }
      if (u.pathname === `/repos/${repo}/commits/${SHA_A}/check-runs`) {
        return jsonResponse({
          total_count: 2,
          check_runs: [
            actionsJobRun(1, 'Test scripts', { repo }),
            actionsJobRun(2, 'PR Lifecycle & AC Gate', { repo, runId: 9088, status: 'in_progress', conclusion: null }),
          ],
        });
      }
      if (u.pathname === `/repos/${repo}/commits/${SHA_A}/status`) {
        return jsonResponse({ state: 'pending', statuses: [] });
      }
      if (u.pathname === `/repos/${repo}/issues/88/comments` && method === 'GET') return jsonResponse([]);
      if (u.pathname === `/repos/${repo}/issues/88/comments` && method === 'POST') {
        postedWithCi = JSON.parse(init.body).body;
        return jsonResponse({ id: 700 });
      }
      throw new Error(`Unexpected request: ${method} ${url}`);
    },
  });
  assert.equal(passGate.passed, true);
  assert.equal(jevPayloadWithCi.state.ci_checks.available, true);
  assert.deepEqual(jevPayloadWithCi.state.ci_checks.passed, ['Test scripts']);
  assert.match(postedWithCi, /\*\*CI checks observed:\*\* 1 passed, 0 failed, 0 pending/);

  // 403 on check-runs & status must NOT crash runGate and passes available:false into evaluator
  let jevPayload403 = null;
  const fallbackGate = await runGate({
    token: 'tok',
    repo,
    prNumber: 88,
    runId: 9089,
    typesafeApiKey: 'ts-key-123456',
    enforceLifecycle: true,
    enforceAc: false,
    fetchImpl: async (url, init = {}) => {
      const method = init.method || 'GET';
      if (url.includes('typesafe.ai')) {
        jevPayload403 = JSON.parse(init.body);
        return jsonResponse({ answers: { ac1: { type: 'noul', noul: 0.2 } } });
      }
      const u = new URL(url);
      if (u.pathname === `/repos/${repo}/pulls/88`) return jsonResponse(pr);
      if (u.pathname === `/repos/${repo}/milestones`) return jsonResponse([{ number: 1, state: 'open' }]);
      if (u.pathname === `/repos/${repo}/issues/300`) return jsonResponse(issue300);
      if (u.pathname === `/repos/${repo}/compare/${SHA_BASE}...${SHA_A}`) {
        return jsonResponse({ files: [{ filename: 'test/a.test.mjs', status: 'modified', patch: '+ok' }] });
      }
      if (u.pathname === `/repos/${repo}/commits/${SHA_A}/check-runs`) {
        return new Response(JSON.stringify({ message: 'Resource not accessible by integration' }), { status: 403 });
      }
      if (u.pathname === `/repos/${repo}/commits/${SHA_A}/status`) {
        return new Response(JSON.stringify({ message: 'Resource not accessible by integration' }), { status: 403 });
      }
      if (u.pathname === `/repos/${repo}/issues/88/comments` && method === 'GET') return jsonResponse([]);
      if (u.pathname === `/repos/${repo}/issues/88/comments` && method === 'POST') return jsonResponse({ id: 701 });
      throw new Error(`Unexpected request: ${method} ${url}`);
    },
  });
  assert.equal(fallbackGate.passed, true);
  assert.equal(fallbackGate.acPassed, false);
  assert.equal(fallbackGate.results[0].verdict, 'FAIL');
  assert.equal(jevPayload403.state.ci_checks.available, false);

  // Bounded pending-CI poll waits for in-progress checks to finish before evaluating
  let ciPolls = 0;
  let polledJevPayload = null;
  const polledGate = await runGate({
    token: 'tok',
    repo,
    prNumber: 88,
    runId: 9091,
    typesafeApiKey: 'ts-key-123456',
    enforceLifecycle: true,
    enforceAc: true,
    ciWaitMaxMs: 500,
    ciPollIntervalMs: 5,
    fetchImpl: async (url, init = {}) => {
      const method = init.method || 'GET';
      if (url.includes('typesafe.ai')) {
        polledJevPayload = JSON.parse(init.body);
        return jsonResponse({ answers: { ac1: { type: 'noul', noul: 0.96 } } });
      }
      const u = new URL(url);
      if (u.pathname === `/repos/${repo}/pulls/88`) return jsonResponse(pr);
      if (u.pathname === `/repos/${repo}/milestones`) return jsonResponse([{ number: 1, state: 'open' }]);
      if (u.pathname === `/repos/${repo}/issues/300`) return jsonResponse(issue300);
      if (u.pathname === `/repos/${repo}/compare/${SHA_BASE}...${SHA_A}`) {
        return jsonResponse({ files: [{ filename: 'test/a.test.mjs', status: 'modified', patch: '+ok' }] });
      }
      if (u.pathname === `/repos/${repo}/commits/${SHA_A}/check-runs`) {
        ciPolls += 1;
        return jsonResponse({
          total_count: 1,
          check_runs: [
            actionsJobRun(1, 'Test scripts', {
              repo,
              status: ciPolls === 1 ? 'in_progress' : 'completed',
              conclusion: ciPolls === 1 ? null : 'success',
            }),
          ],
        });
      }
      if (u.pathname === `/repos/${repo}/commits/${SHA_A}/status`) {
        return jsonResponse({ state: 'pending', statuses: [] });
      }
      if (u.pathname === `/repos/${repo}/issues/88/comments` && method === 'GET') return jsonResponse([]);
      if (u.pathname === `/repos/${repo}/issues/88/comments` && method === 'POST') return jsonResponse({ id: 703 });
      throw new Error(`Unexpected request: ${method} ${url}`);
    },
  });
  assert.equal(ciPolls, 2); // poll 1 (in_progress), poll 2 (completed)
  assert.equal(polledJevPayload.state.ci_checks.passed_count, 1);
  assert.equal(polledGate.acPassed, true);
  assert.equal(polledGate.passed, true);
});

test('runCheckoff retries concurrent edits up to 3 attempts without clobbering concurrent body edits', async () => {
  const repo = 'littledog-inds/harness-mgr';
  const gateBody = formatGateComment({
    prNumber: 61,
    headSha: SHA_A,
    baseSha: SHA_BASE,
    runId: 9001,
    lifecyclePassed: true,
    linkedIssues: [210],
    triageChecks: [{ issueNumber: 210, ok: true, missing: [] }],
    criteriaResults: [
      { issue: 210, hash: computeCriterionHash(210, 'First criterion'), text: 'First criterion', verdict: 'PASS', confidence: 0.95, evidence: 'ok' },
    ],
    evaluator: 'jev',
    dateStr: '2026-12-14',
  });

  const makeRetryScenario = ({ snapshots }) => {
    let reads = 0;
    const patchedBodies = [];
    const postedWarnings = [];
    const fetchImpl = async (url, init = {}) => {
      const method = init.method || 'GET';
      const u = new URL(url);
      if (u.pathname === '/graphql') {
        return jsonResponse({
          data: {
            node: {
              body: gateBody,
              createdAt: '2026-12-14T10:00:30Z',
              author: { login: 'github-actions' },
              lastEditedAt: null,
              editor: null,
            },
          },
        });
      }
      if (u.pathname === `/repos/${repo}/actions/runs/9001`) return jsonResponse(trustedRunPayload(repo, 61, SHA_A));
      if (u.pathname === `/repos/${repo}/actions/runs/9001/attempts/1/jobs`) return jsonResponse(trustedJobsPayload());
      if (u.pathname === `/repos/${repo}/pulls/61`) {
        return jsonResponse({
          number: 61,
          merged: true,
          base: { sha: SHA_BASE, repo: { full_name: repo } },
          head: { sha: SHA_A, repo: { full_name: repo } },
          body: 'Closes #210',
        });
      }
      if (u.pathname === `/repos/${repo}/issues/61/comments`) {
        return jsonResponse([{ id: 1, node_id: 'IC_61', user: { login: 'github-actions[bot]' }, body: gateBody }]);
      }
      if (u.pathname === `/repos/${repo}/issues/210` && method === 'GET') {
        const snap = snapshots[Math.min(reads, snapshots.length - 1)];
        reads += 1;
        return jsonResponse({
          number: 210,
          state: 'closed',
          url: `https://api.github.com/repos/${repo}/issues/210`,
          repository_url: `https://api.github.com/repos/${repo}`,
          ...snap,
        });
      }
      if (u.pathname === `/repos/${repo}/issues/210` && method === 'PATCH') {
        patchedBodies.push(JSON.parse(init.body).body);
        return jsonResponse({ number: 210 });
      }
      if (u.pathname === `/repos/${repo}/issues/210/comments` && method === 'GET') return jsonResponse([]);
      if (u.pathname === `/repos/${repo}/issues/210/comments` && method === 'POST') {
        postedWarnings.push(JSON.parse(init.body).body);
        return jsonResponse({ id: 99 });
      }
      throw new Error(`Unexpected request: ${method} ${url}`);
    };
    return { fetchImpl, patchedBodies, postedWarnings, getReads: () => reads };
  };

  // Attempt 2 succeeds after 1 concurrent human edit, preserving the concurrent edit!
  const retry2 = makeRetryScenario({
    snapshots: [
      {
        updated_at: '2026-12-14T10:01:00Z',
        body: '## Acceptance Criteria\n- [ ] First criterion\n',
      },
      {
        updated_at: '2026-12-14T10:01:05Z',
        body: '## Acceptance Criteria\n- [ ] First criterion\n\n## Notes\nHuman added note 1.\n',
      },
      {
        updated_at: '2026-12-14T10:01:05Z',
        body: '## Acceptance Criteria\n- [ ] First criterion\n\n## Notes\nHuman added note 1.\n',
      },
    ],
  });
  const res2 = await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 61,
    fetchImpl: retry2.fetchImpl,
    closeRetryDelayMs: 0,
    concurrentEditRetryDelayMs: 0,
  });
  assert.equal(retry2.getReads(), 3);
  assert.equal(retry2.patchedBodies.length, 1);
  assert.equal(
    retry2.patchedBodies[0],
    '## Acceptance Criteria\n- [x] First criterion\n\n## Notes\nHuman added note 1.\n'
  );
  assert.equal(retry2.postedWarnings.length, 0);
  assert.equal(res2.updatedIssues.length, 1);
  assert.equal(res2.warnedIssues.length, 0);

  // Attempt 3 succeeds after 2 consecutive concurrent edits, preserving both!
  const retry3 = makeRetryScenario({
    snapshots: [
      { updated_at: '2026-12-14T10:01:00Z', body: '## Acceptance Criteria\n- [ ] First criterion\n' },
      { updated_at: '2026-12-14T10:01:05Z', body: '## Acceptance Criteria\n- [ ] First criterion\n\n## Notes\nEdit A.\n' },
      { updated_at: '2026-12-14T10:01:10Z', body: '## Acceptance Criteria\n- [ ] First criterion\n\n## Notes\nEdit A.\nEdit B.\n' },
      { updated_at: '2026-12-14T10:01:10Z', body: '## Acceptance Criteria\n- [ ] First criterion\n\n## Notes\nEdit A.\nEdit B.\n' },
    ],
  });
  const res3 = await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 61,
    fetchImpl: retry3.fetchImpl,
    closeRetryDelayMs: 0,
    concurrentEditRetryDelayMs: 0,
  });
  assert.equal(retry3.getReads(), 4);
  assert.equal(retry3.patchedBodies.length, 1);
  assert.equal(
    retry3.patchedBodies[0],
    '## Acceptance Criteria\n- [x] First criterion\n\n## Notes\nEdit A.\nEdit B.\n'
  );
  assert.equal(retry3.postedWarnings.length, 0);
  assert.equal(res3.warnedIssues.length, 0);

  // If concurrent edit already checked off the criterion, skip PATCH cleanly with 0 warnings
  const alreadyChecked = makeRetryScenario({
    snapshots: [
      { updated_at: '2026-12-14T10:01:00Z', body: '## Acceptance Criteria\n- [ ] First criterion\n' },
      { updated_at: '2026-12-14T10:01:05Z', body: '## Acceptance Criteria\n- [x] First criterion\n\n## Notes\nChecked manually.\n' },
    ],
  });
  const resChecked = await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 61,
    fetchImpl: alreadyChecked.fetchImpl,
    closeRetryDelayMs: 0,
    concurrentEditRetryDelayMs: 0,
  });
  assert.equal(alreadyChecked.patchedBodies.length, 0);
  assert.equal(alreadyChecked.postedWarnings.length, 0);
  assert.equal(resChecked.warnedIssues.length, 0);

  // Human unchecks an already-checked criterion during concurrent edit -> retry preserves human uncheck
  const uncheckGateBody = formatGateComment({
    prNumber: 62,
    headSha: SHA_A,
    baseSha: SHA_BASE,
    runId: 9001,
    lifecyclePassed: true,
    linkedIssues: [210],
    triageChecks: [{ issueNumber: 210, ok: true, missing: [] }],
    criteriaResults: [
      { issue: 210, hash: computeCriterionHash(210, 'First criterion'), text: 'First criterion', verdict: 'PASS', confidence: 0.95, evidence: 'ok' },
      { issue: 210, hash: computeCriterionHash(210, 'Second criterion'), text: 'Second criterion', verdict: 'PASS', confidence: 0.95, evidence: 'ok' },
    ],
    evaluator: 'jev',
    dateStr: '2026-12-14',
  });
  let uncheckReads = 0;
  const uncheckPatched = [];
  const uncheckSnapshots = [
    { updated_at: '2026-12-14T10:01:00Z', body: '## Acceptance Criteria\n- [x] First criterion\n- [ ] Second criterion\n' },
    { updated_at: '2026-12-14T10:01:05Z', body: '## Acceptance Criteria\n- [ ] First criterion\n- [ ] Second criterion\n' },
    { updated_at: '2026-12-14T10:01:05Z', body: '## Acceptance Criteria\n- [ ] First criterion\n- [ ] Second criterion\n' },
  ];
  await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 62,
    closeRetryDelayMs: 0,
    concurrentEditRetryDelayMs: 0,
    fetchImpl: async (url, init = {}) => {
      const method = init.method || 'GET';
      const u = new URL(url);
      if (u.pathname === '/graphql') {
        return jsonResponse({
          data: {
            node: {
              body: uncheckGateBody,
              createdAt: '2026-12-14T10:00:30Z',
              author: { login: 'github-actions' },
              lastEditedAt: null,
              editor: null,
            },
          },
        });
      }
      if (u.pathname === `/repos/${repo}/actions/runs/9001`) return jsonResponse(trustedRunPayload(repo, 62, SHA_A));
      if (u.pathname === `/repos/${repo}/actions/runs/9001/attempts/1/jobs`) return jsonResponse(trustedJobsPayload());
      if (u.pathname === `/repos/${repo}/pulls/62`) {
        return jsonResponse({
          number: 62,
          merged: true,
          base: { sha: SHA_BASE, repo: { full_name: repo } },
          head: { sha: SHA_A, repo: { full_name: repo } },
          body: 'Closes #210',
        });
      }
      if (u.pathname === `/repos/${repo}/issues/62/comments`) {
        return jsonResponse([{ id: 1, node_id: 'IC_62', user: { login: 'github-actions[bot]' }, body: uncheckGateBody }]);
      }
      if (u.pathname === `/repos/${repo}/issues/210` && method === 'GET') {
        const snap = uncheckSnapshots[Math.min(uncheckReads++, uncheckSnapshots.length - 1)];
        return jsonResponse({
          number: 210,
          state: 'closed',
          url: `https://api.github.com/repos/${repo}/issues/210`,
          repository_url: `https://api.github.com/repos/${repo}`,
          ...snap,
        });
      }
      if (u.pathname === `/repos/${repo}/issues/210` && method === 'PATCH') {
        uncheckPatched.push(JSON.parse(init.body).body);
        return jsonResponse({ number: 210 });
      }
      if (u.pathname === `/repos/${repo}/issues/210/comments` && method === 'GET') return jsonResponse([]);
      if (u.pathname === `/repos/${repo}/issues/210/comments` && method === 'POST') return jsonResponse({ id: 99 });
      throw new Error(`Unexpected request: ${method} ${url}`);
    },
  });
  assert.equal(uncheckPatched.length, 1);
  assert.equal(uncheckPatched[0], '## Acceptance Criteria\n- [ ] First criterion\n- [x] Second criterion\n');

  // Intermediate check -> subsequent human uncheck across retries also retires the target hash
  let interReads = 0;
  const interPatched = [];
  const interSnapshots = [
    { updated_at: '2026-12-14T10:01:00Z', body: '## Acceptance Criteria\n- [ ] First criterion\n- [ ] Second criterion\n' },
    { updated_at: '2026-12-14T10:01:05Z', body: '## Acceptance Criteria\n- [x] First criterion\n- [ ] Second criterion\n' },
    { updated_at: '2026-12-14T10:01:10Z', body: '## Acceptance Criteria\n- [ ] First criterion\n- [ ] Second criterion\n' },
    { updated_at: '2026-12-14T10:01:10Z', body: '## Acceptance Criteria\n- [ ] First criterion\n- [ ] Second criterion\n' },
  ];
  await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 62,
    closeRetryDelayMs: 0,
    concurrentEditRetryDelayMs: 0,
    fetchImpl: async (url, init = {}) => {
      const method = init.method || 'GET';
      const u = new URL(url);
      if (u.pathname === '/graphql') {
        return jsonResponse({
          data: {
            node: {
              body: uncheckGateBody,
              createdAt: '2026-12-14T10:00:30Z',
              author: { login: 'github-actions' },
              lastEditedAt: null,
              editor: null,
            },
          },
        });
      }
      if (u.pathname === `/repos/${repo}/actions/runs/9001`) return jsonResponse(trustedRunPayload(repo, 62, SHA_A));
      if (u.pathname === `/repos/${repo}/actions/runs/9001/attempts/1/jobs`) return jsonResponse(trustedJobsPayload());
      if (u.pathname === `/repos/${repo}/pulls/62`) {
        return jsonResponse({
          number: 62,
          merged: true,
          base: { sha: SHA_BASE, repo: { full_name: repo } },
          head: { sha: SHA_A, repo: { full_name: repo } },
          body: 'Closes #210',
        });
      }
      if (u.pathname === `/repos/${repo}/issues/62/comments`) {
        return jsonResponse([{ id: 1, node_id: 'IC_62', user: { login: 'github-actions[bot]' }, body: uncheckGateBody }]);
      }
      if (u.pathname === `/repos/${repo}/issues/210` && method === 'GET') {
        const snap = interSnapshots[Math.min(interReads++, interSnapshots.length - 1)];
        return jsonResponse({
          number: 210,
          state: 'closed',
          url: `https://api.github.com/repos/${repo}/issues/210`,
          repository_url: `https://api.github.com/repos/${repo}`,
          ...snap,
        });
      }
      if (u.pathname === `/repos/${repo}/issues/210` && method === 'PATCH') {
        interPatched.push(JSON.parse(init.body).body);
        return jsonResponse({ number: 210 });
      }
      if (u.pathname === `/repos/${repo}/issues/210/comments` && method === 'GET') return jsonResponse([]);
      if (u.pathname === `/repos/${repo}/issues/210/comments` && method === 'POST') return jsonResponse({ id: 100 });
      throw new Error(`Unexpected request: ${method} ${url}`);
    },
  });
  assert.equal(interPatched.length, 1);
  assert.equal(interPatched[0], '## Acceptance Criteria\n- [ ] First criterion\n- [x] Second criterion\n');
});

test('buildBoundedPrDiff prioritizes code/tests over large docs and preserves late-alphabet files via fair compaction', () => {
  const bigDocPatch = `+${'doc line '.repeat(4000)}\n`;
  const tuiPatch = '+export function renderTimeMachine() { return "ok"; }\n';
  const testPatch = '+test("time machine", () => assert.ok(true));\n';
  const built = buildBoundedPrDiff(
    [
      { filename: 'docs/trust-index.md', status: 'modified', additions: 500, deletions: 0, patch: bigDocPatch },
      { filename: 'man/hm.1', status: 'modified', additions: 500, deletions: 0, patch: bigDocPatch },
      { filename: 'src/tui/backup-explorer.js', status: 'added', additions: 1, deletions: 0, patch: tuiPatch },
      { filename: 'test/backup-time-machine.test.js', status: 'added', additions: 1, deletions: 0, patch: testPatch },
    ],
    { maxBytes: 8192 }
  );
  assert.equal(built.truncated, true);
  assert.match(built.diff, /src\/tui\/backup-explorer\.js/);
  assert.match(built.diff, /renderTimeMachine/);
  assert.match(built.diff, /test\/backup-time-machine\.test\.js/);
});

test('evaluateWithJev isolates functional criteria from pending CI and runCheckoff re-evaluates stale pending verdicts post-merge', async () => {
  assert.equal(isCiVerificationCriterion('msg and title never appear in output.'), false);
  assert.equal(isCiVerificationCriterion('npm run lint, npm run typecheck, and npm test pass cleanly.'), true);

  let capturedJev = null;
  await evaluateWithJev({
    criteria: [
      { issue: 1078, text: 'msg and title never appear in output.' },
      { issue: 1078, text: 'npm run lint and npm test pass cleanly.' },
    ],
    prTitle: 'feat(mux): agent state',
    diff: '+const safe = true;',
    changedFiles: ['src/mux/rex.js', 'test/mux.test.js'],
    changedTests: ['test/mux.test.js'],
    ciEvidence: {
      available: true,
      incomplete: false,
      total: 20,
      counts: { passed: 10, failed: 0, pending: 10, skipped: 0 },
      passed: ['Static analysis'],
      failed: [],
      pending: ['windows-latest / Node 26'],
      skipped: [],
      allCompletedPassed: false,
      summaryText: 'CI checks (20 total: 10 passed, 0 failed, 10 pending)',
    },
    apiKey: 'ts-key-123456',
    fetchImpl: async (_url, init) => {
      capturedJev = JSON.parse(init.body);
      return jsonResponse({
        answers: {
          ac1: { type: 'noul', noul: 0.92 },
          ac2: { type: 'noul', noul: 0.85 },
        },
      });
    },
  });
  assert.match(capturedJev.questions.ac1.instructions, /do not penalize this criterion for in-progress CI checks/i);
  assert.match(capturedJev.questions.ac2.instructions, /no failing, pending, or unavailable checks/i);

  // Post-merge checkoff re-evaluates when stored PR-time gate verdict had FAIL due to pending CI
  const repo = 'littledog-inds/demo';
  const staleFailHash = computeCriterionHash(500, 'Implement feature X cleanly');
  const staleGateBody = [
    AC_GATE_MARKER,
    'stale pending gate',
    `<!-- hm-ac-gate-data:${JSON.stringify({
      v: 1,
      headSha: SHA_A,
      baseSha: SHA_BASE,
      prNumber: 95,
      runId: 9095,
      runAttempt: 1,
      lifecyclePassed: true,
      evaluator: 'jev',
      overflowCount: 0,
      criteria: [{ issue: 500, hash: staleFailHash, verdict: 'FAIL', confidence: 0.12 }],
    })} -->`,
  ].join('\n');

  const patchedBodies = [];
  let reevalCalled = false;
  const res = await runCheckoff({
    token: 'tok',
    repo,
    prNumber: 95,
    typesafeApiKey: 'ts-key-123456',
    closeRetryDelayMs: 0,
    fetchImpl: async (url, init = {}) => {
      const method = init.method || 'GET';
      if (url.includes('typesafe.ai')) {
        reevalCalled = true;
        return jsonResponse({ answers: { ac1: { type: 'noul', noul: 0.94 } } });
      }
      const u = new URL(url);
      if (u.pathname === '/graphql') {
        return jsonResponse({
          data: {
            node: {
              body: staleGateBody,
              createdAt: '2026-12-16T10:00:30Z',
              author: { login: 'github-actions' },
              lastEditedAt: null,
              editor: null,
            },
          },
        });
      }
      if (u.pathname === `/repos/${repo}/actions/runs/9095`) return jsonResponse(trustedRunPayload(repo, 95, SHA_A));
      if (u.pathname === `/repos/${repo}/actions/runs/9095/attempts/1/jobs`) return jsonResponse(trustedJobsPayload());
      if (u.pathname === `/repos/${repo}/pulls/95`) {
        return jsonResponse({
          number: 95,
          title: 'feat: feature X',
          merged: true,
          base: { sha: SHA_BASE, repo: { full_name: repo } },
          head: { sha: SHA_A, repo: { full_name: repo } },
          body: 'Closes #500',
        });
      }
      if (u.pathname === `/repos/${repo}/issues/95/comments`) {
        return jsonResponse([{ id: 1, node_id: 'IC_95', user: { login: 'github-actions[bot]' }, body: staleGateBody }]);
      }
      if (u.pathname === `/repos/${repo}/pulls/95/files`) {
        return jsonResponse([{ filename: 'src/x.js', status: 'added', additions: 10, deletions: 0, patch: '+export const x = 1;' }]);
      }
      if (u.pathname === `/repos/${repo}/commits/${SHA_A}/check-runs`) {
        return jsonResponse({ total_count: 1, check_runs: [actionsJobRun(1, 'CI Gate', { repo })] });
      }
      if (u.pathname === `/repos/${repo}/commits/${SHA_A}/status`) {
        return jsonResponse({ state: 'success', statuses: [] });
      }
      if (u.pathname === `/repos/${repo}/issues/500` && method === 'GET') {
        return jsonResponse({
          number: 500,
          state: 'closed',
          updated_at: '2026-12-16T10:01:00Z',
          url: `https://api.github.com/repos/${repo}/issues/500`,
          repository_url: `https://api.github.com/repos/${repo}`,
          body: '## Acceptance Criteria\n- [ ] Implement feature X cleanly\n',
        });
      }
      if (u.pathname === `/repos/${repo}/issues/500` && method === 'PATCH') {
        patchedBodies.push(JSON.parse(init.body).body);
        return jsonResponse({ number: 500 });
      }
      if (u.pathname === `/repos/${repo}/issues/500/comments` && method === 'GET') return jsonResponse([]);
      throw new Error(`Unexpected request: ${method} ${url}`);
    },
  });

  assert.equal(reevalCalled, true);
  assert.equal(res.postMergeReeval, true);
  assert.equal(res.updatedIssues.length, 1);
  assert.equal(res.warnedIssues.length, 0);
  assert.equal(patchedBodies[0], '## Acceptance Criteria\n- [x] Implement feature X cleanly\n');
});
