import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  classifyChanges,
  diffTrees,
  judgePath,
  parsePatterns,
  runByHand,
  runInActions,
} from '../scripts/text-only-changes.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'text-only-changes.mjs');
const oid = (char) => char.repeat(40);
const HEAD = oid('a');
const TIP = oid('b');
const MERGE = oid('c');
const GROUP_BASE = oid('d');
const file = (sha = oid('1'), mode = '100644') => ({ mode, sha });
const isText = (p, rules) => judgePath(p, rules).text;

const BASE_FILES = { 'README.md': file(), 'src/main.js': file(oid('2')), 'docs/old.md': file(oid('3')) };
const TEXT_CHANGE = { ...BASE_FILES, 'README.md': file(oid('4')) };
const CODE_CHANGE = { ...TEXT_CHANGE, 'src/main.js': file(oid('5')) };

/**
 * Fake GitHub API for pull request 7 of o/r. `mergedFiles` is the tree of the merge commit (or of the
 * merge group). `overrides` replaces the answer for a path that ends with the given text; a number is
 * an HTTP error status, a function is called for each request.
 */
function fakeGitHub({ mergedFiles = BASE_FILES, baseFiles = BASE_FILES, pr = {}, overrides = {} } = {}) {
  const calls = [];
  const treeOf = (files) => ({
    truncated: false,
    tree: [
      { path: 'src', mode: '040000', type: 'tree', sha: oid('9') },
      ...Object.entries(files).map(([p, f]) => ({
        path: p,
        mode: f.mode,
        type: f.mode === '160000' ? 'commit' : 'blob',
        sha: f.sha,
      })),
    ],
  });
  const answers = {
    '/repos/o/r/git/ref/heads/main': { object: { sha: TIP } },
    '/repos/o/r/git/ref/pull/7/merge': { object: { sha: MERGE } },
    [`/repos/o/r/git/commits/${MERGE}`]: { parents: [{ sha: TIP }, { sha: HEAD }] },
    [`/repos/o/r/git/trees/${MERGE}`]: treeOf(mergedFiles),
    [`/repos/o/r/git/trees/${TIP}`]: treeOf(baseFiles),
    [`/repos/o/r/git/trees/${GROUP_BASE}`]: treeOf(baseFiles),
    [`/repos/o/r/git/trees/${HEAD}`]: treeOf(mergedFiles),
    '/repos/o/r/pulls/7': {
      state: 'open',
      mergeable: true,
      head: { sha: HEAD },
      base: { ref: 'main', repo: { default_branch: 'main' } },
      ...pr,
    },
  };
  const fetchImpl = async (url, { method = 'GET', headers = {} } = {}) => {
    const { pathname } = new URL(url);
    calls.push(pathname);
    assert.equal(method, 'GET', 'the classifier must never write');
    assert.equal(headers.Authorization, 'Bearer t');
    const override = Object.entries(overrides).find(([part]) => pathname.endsWith(part));
    let answer = override ? override[1] : answers[pathname];
    if (typeof answer === 'function') answer = answer();
    if (answer instanceof Error) throw answer;
    if (typeof answer === 'number' || answer === undefined) return new Response('no', { status: answer ?? 404 });
    return new Response(JSON.stringify(answer), { status: 200 });
  };
  return { fetchImpl, calls };
}

const ACTIONS_ENV = {
  GITHUB_TOKEN: 't',
  GITHUB_API_URL: 'https://api.test',
  REPO: 'o/r',
  EVENT_NAME: 'pull_request',
  PR_NUMBER: '7',
  BASE_BRANCH: 'main',
  BASE_REF: 'main',
  HEAD_SHA: HEAD,
  GITHUB_SHA: MERGE,
};

async function captureLog(run) {
  const original = { log: console.log, error: console.error };
  const lines = [];
  console.log = (...args) => lines.push(args.join(' '));
  console.error = (...args) => lines.push(args.join(' '));
  try {
    return { result: await run(), lines };
  } finally {
    Object.assign(console, original);
  }
}

const classify = async (github, env = {}) => {
  const gh = fakeGitHub(github);
  const { result, lines } = await captureLog(() => runInActions({ ...ACTIONS_ENV, ...env }, gh.fetchImpl));
  return { ...result, lines, calls: gh.calls };
};

test('judgePath knows a few kinds of text and treats everything else as code', () => {
  const text = [
    'README.md',
    'guide/CHANGELOG.MD',
    'LICENSE',
    'LICENSE-MIT',
    'licence',
    'COPYING',
    'packages/x/NOTICE',
    'docs/screens/main.png',
    'docs/logo.svg',
    'site/docs/a.webp',
    'docs/über uns.md',
  ];
  const code = [
    '',
    'src/main.js',
    'src/README.md',
    'SRC/README.md',
    'src/docs/shot.png',
    'docs/scripts/build.md',
    'vendor/x/README.md',
    'packages/x/test/expected.md',
    '.github/workflows/ci.yml',
    '.github/workflows/agent.md',
    '.github/pull_request_template.md',
    '.claude/skills/x/SKILL.md',
    '.hidden.md',
    'docs/page.mdx',
    'LICENSE.txt',
    'LICENSE.py',
    'license-check',
    'logo.png',
    'README',
    'a\nb.md',
    'a\u0085b.md',
    'a\u2028.md',
    'docs/a\u2029b.md',
    'a\u202eb.md',
    'a\\b.md',
    'docs//a.md',
    undefined,
    // Files that a build, a package manager or a tool reads. No rule names them: they are just not text.
    ...['notes.txt', 'conanfile.txt', 'requirements.txt', 'CMakeLists.txt', 'vendor/modules.txt', 'runtime.txt'],
    ...['host.json', 'function.json', 'jsr.json', 'package.json', 'vcpkg.json', 'CMakePresets.json', 'data/news.json'],
    ...['go.mod', 'go.work', 'poetry.lock', 'pyproject.toml', 'compose.yml', 'pom.xml', 'Makefile', 'Dockerfile', 'CODEOWNERS'],
    ...['docs/conf.py', 'docs/_config.yml', 'docs/example-code.cxx', 'docs/requirements.txt', 'docs/data.csv'],
  ];
  for (const p of text) assert.equal(isText(p), true, `${p} must be text`);
  for (const p of code) assert.equal(isText(p), false, `${JSON.stringify(p)} must be code`);
});

test('extra_text_files takes exact paths only and cannot free a dot folder or a code folder', () => {
  const list = (raw) => ({ extraText: parsePatterns(raw, { name: 'extra_text_files' }) });
  const rules = list('data/whats-new.json\r\n\nwords +old+.csv');
  assert.equal(rules.extraText.length, 2);
  for (const p of ['data/whats-new.json', 'words +old+.csv']) {
    assert.deepEqual(judgePath(p, rules), { text: true, why: 'listed as text by the repository' });
    assert.equal(isText(p), false, `${p} is code without the list`);
  }
  for (const p of ['data/whats-newxjson', 'x/data/whats-new.json', 'data/whats-new.json.bak', 'data/Whats-new.json', 'words old.csv']) {
    assert.equal(isText(p, rules), false, p);
  }
  for (const p of ['.github/labeler.yml', '.github/notes.md', 'src/words.csv', 'docs/tests/a.csv', 'x/vendor/modules.txt']) {
    assert.equal(isText(p, list(p)), false, `${p} must stay code`);
  }

  const wildcards = ['*', '*.json', 'go.*', 'data/*', 'data/*.json', 'docs/example-*', '**/x.json', 'data/**', 'data/a**b.json'];
  const malformed = ['/abs.json', '../x.json', 'a//b', 'a/', 'a/./b', 'x$(id).json', 'data/notes,package.json', 'a\u2028b.json'];
  const ambiguous = ['# release notes', '#input.txt', ' input.txt', 'input.txt ', ' ', '\tinput.txt'];
  for (const bad of [...wildcards, ...malformed, ...ambiguous]) {
    assert.throws(() => list(bad), /extra_text_files holds an invalid path/, JSON.stringify(bad));
    assert.throws(() => list(`data/ok.json\n${bad}`), /invalid path/, 'one bad entry refuses the whole list');
  }
  assert.throws(() => list(Array(51).fill('a.json').join('\n')), /more than 50/);
  assert.deepEqual(list(undefined).extraText, []);
});

test('code_files takes a text file out again and wins over everything', () => {
  const codeFiles = parsePatterns('README.md\n**/AGENTS.md\nhandbook/**\ndocs/*.md', { name: 'code_files', wildcards: true });
  const rules = { codeFiles, extraText: parsePatterns('handbook/data.csv', { name: 'extra_text_files' }) };
  for (const p of ['README.md', 'AGENTS.md', 'a/b/AGENTS.md', 'handbook/x.md', 'handbook/a/b.md', 'handbook/data.csv', 'docs/a.md']) {
    assert.equal(isText(p, rules), false, p);
  }
  for (const p of ['guide/README.md', 'xAGENTS.md', 'docs/deep/a.md', 'CHANGELOG.md']) assert.equal(isText(p, rules), true, p);
  assert.equal(codeFiles[2].test('handbook/a\u2028.md'), true, 'the recursive wildcard matches every character');
  for (const bad of ['../x', 'docs/a.md,docs/b.md', '#input.txt', ' input.txt', 'input.txt ']) {
    assert.throws(() => parsePatterns(bad, { name: 'code_files', wildcards: true }), /code_files holds an invalid path/, bad);
  }
});

test('a rename from code to text, a symlink, a submodule and an executable count as code', () => {
  const judge = (after, before = BASE_FILES) =>
    classifyChanges(diffTrees(new Map(Object.entries(before)), new Map(Object.entries(after))));

  assert.deepEqual(judge(TEXT_CHANGE), {
    docsOnly: true,
    reason: 'all 1 changed file(s) are text',
    files: [{ path: 'README.md', text: true, why: 'text file' }],
  });
  const { 'docs/old.md': moved, ...withoutOld } = BASE_FILES;
  assert.equal(judge({ ...withoutOld, 'docs/new.md': moved }).docsOnly, true, 'text to text rename');
  assert.equal(judge(withoutOld).docsOnly, true, 'deleted text');

  const { 'src/main.js': main, ...withoutMain } = BASE_FILES;
  const renamed = judge({ ...withoutMain, 'docs/main.md': main });
  assert.equal(renamed.docsOnly, false, 'code to text rename');
  assert.deepEqual(renamed.files.filter((f) => !f.text).map((f) => f.path), ['src/main.js']);

  const modeCases = {
    'text becomes symlink': [{ ...BASE_FILES, 'README.md': file(oid('4'), '120000') }],
    'new symlink': [{ ...BASE_FILES, 'docs/link.md': file(oid('4'), '120000') }],
    'symlink becomes text': [BASE_FILES, { ...BASE_FILES, 'README.md': file(oid('4'), '120000') }],
    'one file changes only its mode': [{ ...TEXT_CHANGE, 'docs/old.md': file(oid('3'), '100755') }],
    submodule: [{ ...BASE_FILES, 'docs/theme.md': file(oid('4'), '160000') }],
  };
  for (const [label, args] of Object.entries(modeCases)) {
    const verdict = judge(...args);
    assert.equal(verdict.docsOnly, false, label);
    assert.ok(verdict.files.some((f) => f.why === 'symlink, submodule or executable'), label);
  }

  assert.equal(judge(CODE_CHANGE).reason, '1 of 2 changed file(s) are code or unknown');
  assert.deepEqual(judge(BASE_FILES), { docsOnly: false, reason: 'no changed files found', files: [] });
});

test('a pull request is judged by what its merge commit changes on the present base branch', async () => {
  assert.equal((await classify({ mergedFiles: TEXT_CHANGE })).docsOnly, true);
  assert.equal((await classify({ mergedFiles: CODE_CHANGE })).docsOnly, false);

  // The pull request edits docs/old.md, main has renamed it to src/old.md: the merge edits source code
  const { 'docs/old.md': old, ...rest } = BASE_FILES;
  const renamedOnBase = await classify({
    baseFiles: { ...rest, 'src/old.md': old },
    mergedFiles: { ...rest, 'src/old.md': file(oid('6')) },
  });
  assert.equal(renamedOnBase.docsOnly, false, 'a rename on the base branch must count');

  // The head reverted a commit that main has since taken over: the merge takes the code back out
  const revertsNewBase = await classify({ baseFiles: CODE_CHANGE, mergedFiles: { ...CODE_CHANGE, 'src/main.js': file(oid('2')) } });
  assert.equal(revertsNewBase.docsOnly, false, 'a new commit on the base branch must count');

  const parents = (...shas) => ({ [`/git/commits/${MERGE}`]: { parents: shas.map((sha) => ({ sha })) } });
  const stale = {
    'conflict, no merge commit': { '/git/ref/pull/7/merge': 404 },
    'base branch moved on': parents(oid('e'), HEAD),
    'head moved on': parents(TIP, oid('e')),
    'parents in the wrong order': parents(HEAD, TIP),
    'not a merge': parents(TIP),
    'octopus merge': parents(TIP, HEAD, oid('e')),
    'commit without parents': { [`/git/commits/${MERGE}`]: {} },
  };
  for (const [label, overrides] of Object.entries(stale)) {
    const verdict = await classify({ mergedFiles: TEXT_CHANGE, overrides });
    assert.equal(verdict.docsOnly, false, label);
    assert.equal(verdict.reason, 'no merge commit for the present head and base branch, or not the one under test', label);
  }

  // A rerun keeps its commit. That commit changed code; main has taken the code over since, so the
  // merge commit of today changes only text and says nothing about the run.
  const rerun = await classify({ mergedFiles: TEXT_CHANGE }, { GITHUB_SHA: oid('f') });
  assert.equal(rerun.docsOnly, false, 'a rerun must not be judged by a newer merge commit');
  assert.match(rerun.reason, /not the one under test/);
  assert.equal((await classify({ mergedFiles: TEXT_CHANGE }, { GITHUB_SHA: '' })).docsOnly, false, 'no tested commit known');

  const stacked = await classify({ mergedFiles: TEXT_CHANGE }, { BASE_REF: 'feature' });
  assert.equal(stacked.reason, 'does not merge into the base branch');
  assert.equal(stacked.docsOnly, false);
});

test('merge groups are judged and every other event runs everything', async () => {
  const group = { EVENT_NAME: 'merge_group', PR_NUMBER: '', BASE_REF: 'refs/heads/main', BASE_SHA: GROUP_BASE };
  assert.equal((await classify({ mergedFiles: TEXT_CHANGE }, group)).docsOnly, true);
  assert.equal((await classify({ mergedFiles: CODE_CHANGE }, group)).docsOnly, false);
  for (const eventName of ['push', 'schedule', 'workflow_dispatch', 'pull_request_target', '']) {
    const other = await classify({ mergedFiles: TEXT_CHANGE }, { EVENT_NAME: eventName });
    assert.equal(other.docsOnly, false, eventName);
    assert.equal(other.reason, 'not a pull request or merge group', eventName);
    assert.equal(other.calls.length, 0);
  }
});

test('in GitHub Actions every error ends as docs_only=false', async () => {
  const cases = {
    'branch tip unreadable': { overrides: { '/heads/main': 500 } },
    'merge ref unreadable': { overrides: { '/pull/7/merge': 500 } },
    'merge commit unreadable': { overrides: { [`/git/commits/${MERGE}`]: 502 } },
    'tree fails': { overrides: { [`/git/trees/${MERGE}`]: 502 } },
    'tree truncated': { overrides: { [`/git/trees/${MERGE}`]: { truncated: true, tree: [] } } },
    'tree without flag': { overrides: { [`/git/trees/${MERGE}`]: { tree: [] } } },
    'tree entry broken': { overrides: { [`/git/trees/${MERGE}`]: { truncated: false, tree: [{ path: 'README.md', type: 'blob' }] } } },
    'network down': { overrides: { '/heads/main': new Error('socket hang up') } },
    'wildcard in the text list': { env: { EXTRA_TEXT_FILES: 'data/*.json' } },
    'comma list': { env: { CODE_FILES: 'README.md,docs/a.md' } },
    'bad head': { env: { HEAD_SHA: 'main' } },
    'bad number': { env: { PR_NUMBER: '7/../8' } },
    'no token': { env: { GITHUB_TOKEN: '' } },
    'no base branch': { env: { BASE_BRANCH: '' } },
    'bad base branch': { env: { BASE_BRANCH: '../x' } },
    'merge group without base': { env: { EVENT_NAME: 'merge_group', BASE_SHA: '' } },
  };
  for (const [label, { env, overrides }] of Object.entries(cases)) {
    const verdict = await classify({ mergedFiles: TEXT_CHANGE, overrides }, env);
    assert.equal(verdict.docsOnly, false, label);
    assert.equal(verdict.reason, 'could not classify the changes', label);
    assert.ok(verdict.lines[0].startsWith('::warning title=Text-only check failed::'), label);
  }
});

test('outputs and summary carry the verdict but no file names, and the log defuses crafted names', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'text-only-'));
  try {
    const env = { GITHUB_OUTPUT: path.join(dir, 'output'), GITHUB_STEP_SUMMARY: path.join(dir, 'summary') };
    await classify({ mergedFiles: TEXT_CHANGE }, env);
    assert.equal(fs.readFileSync(env.GITHUB_OUTPUT, 'utf8'), 'docs_only=true\nreason=all 1 changed file(s) are text\n');
    assert.match(fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8'), /Text only: all 1 changed file\(s\) are text\./);

    const crafted = { ...TEXT_CHANGE, 'x\n::error::boo\u202e\u2028.md': file(oid('7')) };
    const { lines, docsOnly } = await classify({ mergedFiles: crafted }, env);
    assert.equal(docsOnly, false);
    assert.equal(lines.join('\n').split('\n').some((l) => l.startsWith('::error::')), false);

    const legacy = await classify({ mergedFiles: { ...TEXT_CHANGE, 'a ##[error]boo ##[group].py': file(oid('7')) } }, env);
    assert.equal(legacy.lines.join('\n').includes('##['), false, 'the runner obeys ##[...] anywhere in a line');
    assert.ok(legacy.lines.join('\n').includes('code  "a ##\\u{5b}error]boo ##\\u{5b}group].py": not a known text file'));
    const badList = await classify({ mergedFiles: TEXT_CHANGE }, { ...env, CODE_FILES: '#x ##[error]boo' });
    assert.equal(badList.docsOnly, false);
    assert.equal(badList.lines.join('\n').includes('##['), false);
    assert.ok(lines.join('\n').includes('code  "x\\n::error::boo\\u{202e}\\u{2028}.md": unusual character in the name'));
    assert.doesNotMatch(fs.readFileSync(env.GITHUB_OUTPUT, 'utf8') + fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8'), /boo|README/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('by hand it prints the verdict and a reason for each file, and the exit code says the same', async () => {
  const env = { GH_TOKEN: 't', GITHUB_API_URL: 'https://api.test' };
  const run = async (argv, github) => {
    const gh = fakeGitHub(github);
    const { result, lines } = await captureLog(() => runByHand(argv, env, gh.fetchImpl, { retryDelayMs: 0 }));
    return { code: result, lines, calls: gh.calls };
  };
  const target = ['--repo', 'o/r', '--pr', '7'];
  const mergedFiles = { ...TEXT_CHANGE, 'data/news.json': file(oid('8')) };

  const code = await run(target, { mergedFiles });
  assert.equal(code.code, 1);
  assert.deepEqual(code.lines, [
    'CODE: 1 of 2 changed file(s) are code or unknown',
    `o/r#7, head commit ${HEAD}`,
    '  code  "data/news.json": not a known text file',
    '  text  "README.md": text file',
  ]);

  const text = await run([...target, '--text', 'data/news.json'], { mergedFiles });
  assert.equal(text.code, 0);
  assert.equal(text.lines[0], 'TEXT ONLY: all 2 changed file(s) are text');
  assert.equal((await run([...target, '--text', 'data/news.json', '--code', 'README.md'], { mergedFiles })).code, 1);
  assert.equal((await run(target, { mergedFiles: TEXT_CHANGE, pr: { base: { ref: 'next', repo: { default_branch: 'main' } } } })).code, 1);

  // Right after a push GitHub still works on the merge commit: wait for it. A settled stale one is code at once.
  let reads = 0;
  const late = { '/pull/7/merge': () => (++reads < 3 ? 404 : { object: { sha: MERGE } }) };
  assert.equal((await run(target, { mergedFiles: TEXT_CHANGE, pr: { mergeable: null }, overrides: late })).code, 0);
  assert.equal(reads, 3);
  const settled = await run(target, { mergedFiles: TEXT_CHANGE, overrides: { '/pull/7/merge': 404 } });
  assert.equal(settled.code, 1);
  assert.equal(settled.calls.filter((c) => c.endsWith('/pulls/7')).length, 1);
  assert.match(settled.lines.at(-1), /update the branch from its base branch/);
  const never = await run(target, { mergedFiles: TEXT_CHANGE, pr: { mergeable: null }, overrides: { '/pull/7/merge': 404 } });
  assert.equal(never.code, 1);
  assert.equal(never.calls.filter((c) => c.endsWith('/pulls/7')).length, 5);

  await assert.rejects(run([...target, '--code', '#input.txt'], { mergedFiles: { ...BASE_FILES, '#input.txt': file() } }), /code_files holds an invalid path/);
  await assert.rejects(run([...target, '--text', 'data/*.json'], { mergedFiles }), /extra_text_files holds an invalid path/);
  await assert.rejects(run(target, { pr: { state: 'closed' } }), /#7 is not open/);
  await assert.rejects(run(['--repo', 'o/r', '--pr', 'x']), /--pr must be a pull request number/);
  await assert.rejects(run(['--pr', '7']), /repository must be/);
  await assert.rejects(run([...target, '--write']), /Unknown option/);

  assert.equal((await run(['--help'])).code, 2, 'help is no verdict');
});

test('the command judges or fails, also when it is started through a symlink', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'text-only-cli-'));
  try {
    const fileLink = path.join(dir, 'classify.mjs');
    const folderLink = path.join(dir, 'kit');
    fs.symlinkSync(SCRIPT, fileLink);
    fs.symlinkSync(REPO_ROOT, folderLink);
    const start = (args, env = {}) => spawnSync(process.execPath, args, { encoding: 'utf8', env: { PATH: process.env.PATH, ...env } });
    for (const script of [SCRIPT, fileLink, path.join(folderLink, 'scripts', 'text-only-changes.mjs')]) {
      for (const argv of [[], ['--repo', 'o/r', '--pr', 'x'], ['--help']]) {
        const { status, stdout, stderr } = start([script, ...argv]);
        assert.equal(status, 2, `${script} ${argv.join(' ')}`);
        assert.notEqual(stdout + stderr, '', 'a run must say why it has no verdict');
      }
    }

    // In Actions an error ends green, because the output says docs_only=false. Without that output it fails.
    const GITHUB_OUTPUT = path.join(dir, 'output');
    assert.equal(start([fileLink], { EVENT_NAME: 'pull_request' }).status, 2);
    assert.equal(start([fileLink], { EVENT_NAME: 'pull_request', GITHUB_OUTPUT }).status, 0);
    assert.match(fs.readFileSync(GITHUB_OUTPUT, 'utf8'), /^docs_only=false\n/);

    // Importing the module starts nothing, whatever the first argument is
    const imported = start(['-e', `import(${JSON.stringify(pathToFileURL(SCRIPT).href)})`, 'no-such-file']);
    assert.deepEqual([imported.status, imported.stdout, imported.stderr], [0, '', '']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('the reusable workflow only reads, pins everything and never checks out code', () => {
  const yml = fs
    .readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'text-only-changes-reusable.yml'), 'utf8')
    .replace(/\r\n/g, '\n');
  assert.match(yml, /\non:\n {2}workflow_call:/);
  assert.match(yml, /\npermissions: \{\}\n/);
  assert.match(yml, /\n {4}permissions:\n {6}contents: read\n {4}\S/, 'contents: read must be the only right');
  assert.match(yml, /\n {4}timeout-minutes: 5\n/);
  assert.doesNotMatch(yml, /actions\/checkout|git (?:fetch|clone|checkout)|secrets[.:]|: write/);
  for (const [, ref] of yml.matchAll(/^\s+uses:\s+([^\s#]+)/gm)) assert.match(ref, /@[0-9a-f]{40}$/);
  const scripts = [...yml.matchAll(/\n {8}run: ([\s\S]*?)(?=\n {6}- |\n$|$)/g)];
  assert.equal(scripts.length, 2);
  for (const [, script] of scripts) assert.doesNotMatch(script, /\$\{\{/, 'no expression inside run');

  const source = fs.readFileSync(SCRIPT, 'utf8');
  assert.doesNotMatch(source, /method: '(?:POST|PATCH|PUT|DELETE)'|\/statuses\//, 'the classifier must stay read-only');
});
