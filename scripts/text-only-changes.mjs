#!/usr/bin/env node
/**
 * Org-wide text-only change classifier for pull requests and merge groups. It reads and never writes.
 *
 * Two ways to run it:
 * - In GitHub Actions (called from `text-only-changes-reusable.yml`, settings in env vars): writes the
 *   outputs `docs_only` and `reason`. Every error ends as `docs_only=false`, so the caller runs its
 *   full checks.
 * - By hand (`--repo <owner/name> --pr <number>`): prints the verdict and the reason for each file.
 *
 * How it decides:
 * 1. For a pull request it compares the present tree of the base branch with the tree of the merge
 *    commit that GitHub made (`refs/pull/N/merge`). That is what the merge will change: a rename or a
 *    new commit on the base branch counts too. The merge commit must have the present base tip and the
 *    judged head commit as its parents; a missing or stale one is code. In GitHub Actions it must also
 *    be the commit that the run tests (`GITHUB_SHA`): a rerun keeps its old commit while the merge
 *    commit moves on. For a merge group it compares the base commit with the group's commit.
 * 2. A tree names every path with its mode and object ID, so symlinks, submodules and executables are
 *    visible and a rename counts as one deleted and one added path. A truncated tree is an error.
 * 3. Text-only means: at least one path changed, and every changed path is text before and after.
 *    Text is a short list of allowed names, and a path that no rule knows is code. So nobody has to
 *    list the files that some build, package manager or tool reads.
 *
 * Uses the GitHub API only and never checks out or runs PR code.
 * Zero external dependencies, zero shell interpolation.
 */

import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_RE = /^[0-9a-f]{40}$/;
const PR_NUMBER_RE = /^[1-9][0-9]{0,9}$/;
const BRANCH_RE = /^[A-Za-z0-9._/-]{1,128}$/;
const PATTERN_RE = /^[A-Za-z0-9._@+*/ -]{1,200}$/;
// Control and format characters, line and paragraph separators (U+2028, U+2029), backslash.
const UNUSUAL_NAME_RE = /[\p{C}\p{Zl}\p{Zp}\\]/u;
const REQUEST_TIMEOUT_MS = 20_000;
const MAX_PATTERNS = 50;
const MAX_LOGGED_FILES = 50;
const MERGE_COMMIT_ATTEMPTS = 5;
const REGULAR_FILE_MODE = '100644';

const USAGE = `Usage: node scripts/text-only-changes.mjs --repo <owner/name> --pr <number> [options]

Prints whether an open pull request changes only text, and the reason for each file. Reads only.

  --text <path>         one more file that counts as text, as an exact path (repeat for more)
  --code <path>         a text file that counts as code (repeat for more; '**' matches any depth)
  --base-branch <name>  branch that a text-only change must merge into (default: the default branch)

Needs a token that can read the repository in GITHUB_TOKEN or GH_TOKEN.
Exit code: 0 text only, 1 code, 2 no verdict (an error, or this help).
`;

// Text in these folders is often input of a program or a test.
const CODE_FOLDERS = new Set([
  '__tests__',
  'app',
  'apps',
  'bin',
  'cmd',
  'fixtures',
  'internal',
  'lib',
  'libs',
  'migrations',
  'pkg',
  'script',
  'scripts',
  'spec',
  'specs',
  'sql',
  'src',
  'test',
  'testdata',
  'tests',
  'tools',
  'vendor',
]);
const TEXT_RE = /\.md$|^(?:licen[cs]e(?:-(?:mit|apache|bsd))?|copying|notice)$/i;
const PICTURE_RE = /\.(?:png|jpe?g|gif|svg|webp|avif|ico)$/i;

/**
 * Parse a list of paths, one per line. An entry that could be meant in two ways makes the whole list
 * invalid instead of being dropped: a leading `#` (comment or file name), a space at either end, a comma
 * (separator or file name).
 *
 * Only a list with `wildcards` can use `*` (stays inside one folder) and `**` (any depth). That is for
 * `code_files`: there a wildcard that matches too much only costs time.
 *
 * @param {unknown} raw
 * @param {{ name: string, wildcards?: boolean }} options
 * @returns {RegExp[]}
 */
export function parsePatterns(raw, { name, wildcards = false }) {
  const entries = String(raw ?? '')
    .split(/\r?\n/)
    .filter((entry) => entry !== '');
  if (entries.length > MAX_PATTERNS) throw new Error(`${name} holds more than ${MAX_PATTERNS} paths`);

  return entries.map((entry) => {
    const segments = entry.split('/');
    if (
      !PATTERN_RE.test(entry) ||
      entry !== entry.trim() ||
      (entry.includes('*') && !wildcards) ||
      segments.some((s) => !s || s === '.' || s === '..' || (s !== '**' && s.includes('**')))
    ) {
      throw new Error(`${name} holds an invalid path: ${JSON.stringify(entry)}`);
    }
    const source = segments
      .map((s, i) => {
        const last = i === segments.length - 1;
        if (s === '**') return last ? '.+' : '(?:[^/]+/)*';
        const escaped = s
          .split('*')
          .map((literal) => literal.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&'))
          .join('[^/]*');
        return last ? escaped : `${escaped}/`;
      })
      .join('');
    return new RegExp(`^${source}$`, 's');
  });
}

/**
 * Judge one path. The first rule that matches wins; no match means code.
 *
 * @param {string} filePath
 * @param {{ extraText?: RegExp[], codeFiles?: RegExp[] }} [rules]
 * @returns {{ text: boolean, why: string }}
 */
export function judgePath(filePath, { extraText = [], codeFiles = [] } = {}) {
  const code = (why) => ({ text: false, why });
  const text = (why) => ({ text: true, why });
  if (typeof filePath !== 'string' || !filePath || UNUSUAL_NAME_RE.test(filePath)) {
    return code('unusual character in the name');
  }
  const segments = filePath.split('/');
  const folders = segments.slice(0, -1).map((s) => s.toLowerCase());
  const base = segments.at(-1);

  if (codeFiles.some((re) => re.test(filePath))) return code('listed as code by the repository');
  // Workflows and settings live behind a dot: `.github/`, `.vscode/`, `.npmrc`.
  if (segments.some((s) => !s || s.startsWith('.'))) return code('workflow, setting or other dot file');
  const codeFolder = folders.find((name) => CODE_FOLDERS.has(name));
  if (codeFolder) return code(`in the code folder ${codeFolder}/`);

  if (extraText.some((re) => re.test(filePath))) return text('listed as text by the repository');
  if (TEXT_RE.test(base)) return text('text file');
  if (PICTURE_RE.test(base) && folders.includes('docs')) return text('picture under docs/');
  return code('not a known text file');
}

/**
 * List the paths that differ between two trees, with their modes on both sides.
 *
 * @param {Map<string, { mode: string, sha: string }>} before
 * @param {Map<string, { mode: string, sha: string }>} after
 * @returns {Array<{ path: string, modes: string[] }>}
 */
export function diffTrees(before, after) {
  const changes = [];
  for (const filePath of new Set([...before.keys(), ...after.keys()])) {
    const a = before.get(filePath);
    const b = after.get(filePath);
    if (a && b && a.mode === b.mode && a.sha === b.sha) continue;
    changes.push({ path: filePath, modes: [a, b].filter(Boolean).map((entry) => entry.mode) });
  }
  return changes;
}

const NO_MERGE_COMMIT = 'no merge commit for the present head and base branch';
const codeVerdict = (reason) => ({ docsOnly: false, reason, files: [] });

/**
 * @param {Array<{ path: string, modes: string[] }>} changes
 * @param {{ extraText?: RegExp[], codeFiles?: RegExp[] }} [rules]
 * @returns {{ docsOnly: boolean, reason: string, files: Array<{ path: string, text: boolean, why: string }> }}
 */
export function classifyChanges(changes, rules = {}) {
  if (!Array.isArray(changes) || changes.length === 0) return codeVerdict('no changed files found');
  const files = changes.map(({ path: p, modes }) => ({
    path: p,
    ...(modes.some((mode) => mode !== REGULAR_FILE_MODE)
      ? { text: false, why: 'symlink, submodule or executable' }
      : judgePath(p, rules)),
  }));
  const codeCount = files.filter((f) => !f.text).length;
  return codeCount === 0
    ? { docsOnly: true, reason: `all ${files.length} changed file(s) are text`, files }
    : { docsOnly: false, reason: `${codeCount} of ${files.length} changed file(s) are code or unknown`, files };
}

function createGitHubReader({ apiBase, token, fetchImpl = fetch }) {
  const base = String(apiBase || 'https://api.github.com').replace(/\/+$/, '');
  return async function read(apiPath) {
    const res = await fetchImpl(`${base}${apiPath}`, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'littledog-text-only-changes',
      },
    });
    if (!res.ok) {
      const err = new Error(`GitHub API GET ${apiPath} failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return res.json();
  };
}

function requireSha(value, label) {
  if (typeof value !== 'string' || !SHA_RE.test(value)) throw new Error(`${label} is not a full commit SHA`);
  return value;
}

async function readRef(read, repo, ref) {
  const found = await read(`/repos/${repo}/git/ref/${ref.split('/').map(encodeURIComponent).join('/')}`);
  return requireSha(found?.object?.sha, ref);
}

async function readTree(read, repo, sha) {
  const listing = await read(`/repos/${repo}/git/trees/${sha}?recursive=1`);
  if (listing?.truncated !== false || !Array.isArray(listing.tree)) {
    throw new Error(`file list of ${sha} is incomplete`);
  }
  const files = new Map();
  for (const entry of listing.tree) {
    if (entry?.type === 'tree') continue;
    if (typeof entry?.path !== 'string' || typeof entry.mode !== 'string' || !SHA_RE.test(String(entry.sha))) {
      throw new Error(`file list of ${sha} holds an unreadable entry`);
    }
    files.set(entry.path, { mode: entry.mode, sha: entry.sha });
  }
  return files;
}

async function compareTrees({ read, repo, before, after, rules }) {
  const [old, merged] = await Promise.all([readTree(read, repo, before), readTree(read, repo, after)]);
  return classifyChanges(diffTrees(old, merged), rules);
}

/**
 * The merge commit of a pull request, or null when GitHub has none for this head and this base tip, or
 * when it is not `testedSha`. By hand there is no tested commit (`null`).
 */
async function readCurrentMerge({ read, repo, prNumber, headSha, baseBranch, testedSha }) {
  const baseTip = await readRef(read, repo, `heads/${baseBranch}`);
  let mergeSha;
  try {
    mergeSha = await readRef(read, repo, `pull/${prNumber}/merge`);
  } catch (err) {
    if (err?.status === 404) return null;
    throw err;
  }
  const commit = await read(`/repos/${repo}/git/commits/${mergeSha}`);
  const parents = Array.isArray(commit?.parents) ? commit.parents.map((p) => p?.sha) : [];
  const isCurrent = parents.length === 2 && parents[0] === baseTip && parents[1] === headSha;
  return isCurrent && (testedSha === null || testedSha === mergeSha) ? { baseTip, mergeSha } : null;
}

/**
 * Classify a `pull_request` or `merge_group` event. Any other event runs everything.
 */
export async function classifyEvent({
  read,
  repo,
  eventName,
  baseBranch,
  baseRef,
  baseSha = '',
  headSha,
  prNumber = '',
  testedSha = null,
  rules = {},
}) {
  if (eventName !== 'pull_request' && eventName !== 'merge_group') {
    return codeVerdict('not a pull request or merge group');
  }
  if (String(baseRef || '').replace(/^refs\/heads\//, '') !== baseBranch) {
    return codeVerdict('does not merge into the base branch');
  }
  requireSha(headSha, 'head commit');
  if (eventName === 'merge_group') {
    return compareTrees({ read, repo, before: requireSha(baseSha, 'base commit'), after: headSha, rules });
  }
  if (!PR_NUMBER_RE.test(String(prNumber))) throw new Error('pull request number must be a positive integer');
  const merge = await readCurrentMerge({ read, repo, prNumber, headSha, baseBranch, testedSha });
  if (!merge) return { ...codeVerdict(testedSha === null ? NO_MERGE_COMMIT : `${NO_MERGE_COMMIT}, or not the one under test`), stale: true };
  return compareTrees({ read, repo, before: merge.baseTip, after: merge.mergeSha, rules });
}

/**
 * Quote text for the log. A crafted name must not start a workflow command or reorder its line. The
 * runner reads `::name::` at the start of a line only, but the older `##[name]` anywhere in it.
 */
function printable(text) {
  const escape = (chars) => [...chars].map((c) => `\\u{${c.codePointAt(0).toString(16)}}`).join('');
  return JSON.stringify(String(text))
    .replace(/[\p{C}\p{Zl}\p{Zp}]/gu, escape)
    .replace(/##\[/g, (chars) => `##${escape(chars.slice(2))}`);
}

function describeFiles(files) {
  const ordered = [...files].sort((a, b) => Number(a.text) - Number(b.text) || (a.path < b.path ? -1 : 1));
  return ordered.map((f) => `  ${f.text ? 'text' : 'code'}  ${printable(f.path)}: ${f.why}`);
}

function readSettings({ token, repo, baseBranch, extraText, codeFiles, apiBase, fetchImpl }) {
  if (!token) throw new Error('no token in GITHUB_TOKEN or GH_TOKEN');
  if (!REPO_RE.test(repo)) throw new Error('repository must be <owner/name>');
  if (baseBranch && (!BRANCH_RE.test(baseBranch) || baseBranch.includes('..'))) {
    throw new Error('base branch is not a valid branch name');
  }
  return {
    read: createGitHubReader({ apiBase, token, fetchImpl }),
    repo,
    baseBranch,
    rules: {
      extraText: parsePatterns(extraText, { name: 'extra_text_files' }),
      codeFiles: parsePatterns(codeFiles, { name: 'code_files', wildcards: true }),
    },
  };
}

/** GitHub Actions: never throws, because an error has to end as `docs_only=false`. */
export async function runInActions(env = process.env, fetchImpl = fetch) {
  const get = (name) => String(env[name] || '').trim();
  let verdict;
  try {
    if (!get('BASE_BRANCH')) throw new Error('no base branch given');
    verdict = await classifyEvent({
      ...readSettings({
        token: get('GITHUB_TOKEN'),
        repo: get('REPO'),
        baseBranch: get('BASE_BRANCH'),
        extraText: env.EXTRA_TEXT_FILES,
        codeFiles: env.CODE_FILES,
        apiBase: get('GITHUB_API_URL'),
        fetchImpl,
      }),
      eventName: get('EVENT_NAME'),
      baseRef: get('BASE_REF'),
      baseSha: get('BASE_SHA'),
      headSha: get('HEAD_SHA'),
      prNumber: get('PR_NUMBER'),
      testedSha: get('GITHUB_SHA'),
    });
  } catch (err) {
    console.log(`::warning title=Text-only check failed::${printable(err?.message || err)}`);
    verdict = codeVerdict('could not classify the changes');
  }

  const lines = describeFiles(verdict.files);
  console.log([`[text-only-changes] docs_only=${verdict.docsOnly} (${verdict.reason}).`, ...lines.slice(0, MAX_LOGGED_FILES)].join('\n'));
  if (lines.length > MAX_LOGGED_FILES) console.log(`  ... and ${lines.length - MAX_LOGGED_FILES} more`);
  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, `docs_only=${verdict.docsOnly}\nreason=${verdict.reason}\n`, 'utf8');
  }
  if (env.GITHUB_STEP_SUMMARY) {
    const title = verdict.docsOnly ? 'Text only' : 'Full checks';
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `### Text-only changes\n\n${title}: ${verdict.reason}.\n`, 'utf8');
  }
  return verdict;
}

/** By hand: returns the exit code (0 text only, 1 code, 2 help) and throws when it cannot judge. */
export async function runByHand(argv, env = process.env, fetchImpl = fetch, { retryDelayMs = 2000 } = {}) {
  const { values } = parseArgs({
    args: argv,
    options: {
      repo: { type: 'string', default: '' },
      pr: { type: 'string', default: '' },
      text: { type: 'string', multiple: true, default: [] },
      code: { type: 'string', multiple: true, default: [] },
      'base-branch': { type: 'string', default: '' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (values.help) {
    console.log(USAGE);
    return 2;
  }
  const settings = readSettings({
    token: String(env.GITHUB_TOKEN || env.GH_TOKEN || '').trim(),
    repo: values.repo,
    baseBranch: values['base-branch'],
    extraText: values.text.join('\n'),
    codeFiles: values.code.join('\n'),
    apiBase: env.GITHUB_API_URL,
    fetchImpl,
  });
  if (!PR_NUMBER_RE.test(values.pr)) throw new Error('--pr must be a pull request number');

  for (let attempt = 1; ; attempt++) {
    const pr = await settings.read(`/repos/${settings.repo}/pulls/${values.pr}`);
    if (pr?.state !== 'open') throw new Error(`pull request #${values.pr} is not open`);
    const headSha = requireSha(pr.head?.sha, 'head commit');
    const verdict = await classifyEvent({
      ...settings,
      baseBranch: settings.baseBranch || String(pr.base?.repo?.default_branch || ''),
      eventName: 'pull_request',
      baseRef: pr.base?.ref,
      headSha,
      prNumber: values.pr,
    });
    // null means that GitHub is still working on the merge commit, for example right after a push.
    if (verdict.stale && pr.mergeable === null && attempt < MERGE_COMMIT_ATTEMPTS) {
      console.error(`Waiting for GitHub's merge commit (${attempt} of ${MERGE_COMMIT_ATTEMPTS - 1}) ...`);
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
      continue;
    }
    console.log(`${verdict.docsOnly ? 'TEXT ONLY' : 'CODE'}: ${verdict.reason}`);
    console.log(`${settings.repo}#${values.pr}, head commit ${headSha}`);
    for (const line of describeFiles(verdict.files)) console.log(line);
    if (verdict.stale) console.log('Solve conflicts or update the branch from its base branch, and run this again.');
    return verdict.docsOnly ? 0 : 1;
  }
}

// Node gives the real path of this module, but the path as typed in argv: `/tmp` is a symlink on macOS.
function isEntryPoint() {
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  const argv = process.argv.slice(2);
  // The Actions run ends with 0 also after an error. Its verdict is the output, so it needs a place for it.
  if (process.env.EVENT_NAME && process.env.GITHUB_OUTPUT && argv.length === 0) {
    await runInActions();
  } else {
    try {
      process.exitCode = await runByHand(argv);
    } catch (err) {
      console.error(`[text-only-changes] ${err instanceof Error ? err.message : String(err)}`);
      console.error('Run with --help for usage.');
      process.exitCode = 2;
    }
  }
}
