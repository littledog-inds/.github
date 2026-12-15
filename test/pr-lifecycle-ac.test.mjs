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
        user: { login: 'ookla-ariel-ride' },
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

  const makeFetch = ({ pr, livePrAfter = pr, issues, milestones, files, comments = [], jevAnswers }) => {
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
    user: { login: 'ookla-ariel-ride' },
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

  // Case 3: Concurrent edit between GET and PATCH -> skips PATCH and posts warning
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
        updated_at: issueReads === 1 ? '2026-12-14T10:01:00Z' : '2026-12-14T10:02:00Z',
        url: `https://api.github.com/repos/${repo}/issues/200`,
        repository_url: `https://api.github.com/repos/${repo}`,
        body: issueReads === 1 ? '## Acceptance Criteria\n- [ ] First criterion\n' : '## Acceptance Criteria\n- [ ] First criterion\nHuman note.\n',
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
  });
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

  assert.match(checkoffYml, /actions:\s*read/);
  assert.match(checkoffYml, /issues:\s*write/);
  assert.match(checkoffYml, /pull-requests:\s*read/);
  assert.match(checkoffYml, /group:\s*reusable-pr-ac-checkoff-\$\{\{\s*github\.repository\s*\}\}-\$\{\{\s*inputs\.pr_number\s*\}\}/);
  assert.equal(checkoffYml.includes('contents:'), false, 'checkoff workflow should not request contents permission');
  assert.equal(checkoffYml.includes('models:'), false, 'checkoff workflow should not request models permission');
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
