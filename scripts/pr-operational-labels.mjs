#!/usr/bin/env node
/**
 * Org-wide PR Operational Labels Sync (`status: blocked` and `pr: needs-rebase`).
 *
 * - Owns ONLY `status: blocked` and `pr: needs-rebase`; a null decision preserves the live label.
 * - Evaluates draft state, mergeability (`mergeable`, `mergeable_state`), base-branch code-scanning
 *   ruleset thresholds, and GraphQL required status checks / check runs.
 * - Supports single-PR (`PR_NUMBER`), commit-SHA lookup (`HEAD_SHA` for fork `workflow_run`),
 *   bounded push sweep (`MODE=push`, first 100 open PRs), and full sweep (`MODE=sweep`).
 * - Redacts raw API errors in warnings and never checks out PR code.
 *
 * Zero external dependencies, zero shell interpolation.
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_RE = /^[0-9a-fA-F]{40}$/;
const REQUEST_TIMEOUT_MS = 15_000;
const MAX_PAGES = 50;

export const BLOCKED_LABEL = 'status: blocked';
export const REBASE_LABEL = 'pr: needs-rebase';

const ALERT_LEVELS = ['note', 'warning', 'error'];
const SECURITY_LEVELS = ['low', 'medium', 'high', 'critical'];
const ALERT_MINIMUM = { all: 'note', errors_and_warnings: 'warning', errors: 'error' };
const SECURITY_MINIMUM = { all: 'low', medium_or_higher: 'medium', high_or_higher: 'high', critical: 'critical' };

/**
 * Compute diff of operational labels (`status: blocked` and `pr: needs-rebase`).
 * A null decision preserves the live label.
 *
 * @param {Record<string, any>} pr
 * @param {boolean | null} checksBlocked
 * @returns {Array<{ name: string, add: boolean }>}
 */
export function labelDiff(pr, checksBlocked) {
  const state = pr.mergeable_state;
  let blocked = null;
  if (pr.draft) blocked = false;
  else if (state === 'blocked' || checksBlocked === true) blocked = true;
  // UNSTABLE means mergeable with non-passing checks (which may be optional).
  else if (['clean', 'has_hooks', 'unstable'].includes(state) && checksBlocked === false) blocked = false;

  const rebase = state === 'dirty' || pr.mergeable === false ? true : pr.mergeable === true ? false : null;
  const currentByLower = new Map();
  for (const l of pr.labels || []) {
    const raw = (typeof l === 'string' ? l : l?.name || '').trim();
    if (raw) currentByLower.set(raw.toLowerCase(), raw);
  }
  const diff = [];
  for (const [name, wanted] of [
    [BLOCKED_LABEL, wantedOrNull(blocked)],
    [REBASE_LABEL, wantedOrNull(rebase)],
  ]) {
    if (wanted === null) continue;
    const existingName = currentByLower.get(name.toLowerCase());
    if (wanted && !existingName) diff.push({ name, add: true });
    else if (!wanted && existingName) diff.push({ name: existingName, add: false });
  }
  return diff;
}

function wantedOrNull(value) {
  return value === true || value === false ? value : null;
}

function meetsThreshold(levels, value, minimum) {
  return levels.includes(minimum) && levels.indexOf(value) >= levels.indexOf(minimum);
}

/**
 * Check whether a code-scanning alert rule meets a configured ruleset tool threshold.
 *
 * @param {{ severity?: string, security_severity_level?: string | null }} rule
 * @param {{ alerts_threshold?: string, security_alerts_threshold?: string }} tool
 * @returns {boolean}
 */
export function blocksScan(rule, tool) {
  return rule?.security_severity_level
    ? meetsThreshold(SECURITY_LEVELS, rule.security_severity_level, SECURITY_MINIMUM[tool.security_alerts_threshold])
    : meetsThreshold(ALERT_LEVELS, rule?.severity, ALERT_MINIMUM[tool.alerts_threshold]);
}

function resolveGraphqlUrl(apiBase, graphqlUrl) {
  if (graphqlUrl && String(graphqlUrl).trim()) {
    return String(graphqlUrl).trim().replace(/\/+$/, '');
  }
  const cleanApi = String(apiBase || 'https://api.github.com').replace(/\/+$/, '');
  const parsed = new URL(cleanApi);
  if (parsed.pathname.endsWith('/api/v3')) {
    return `${parsed.origin}${parsed.pathname.slice(0, -3)}/graphql`;
  }
  return `${cleanApi}/graphql`;
}

function createGitHubClient({ apiBase, graphqlUrl, token, fetchImpl }) {
  const cleanApi = String(apiBase || 'https://api.github.com').replace(/\/+$/, '');
  const cleanGraphql = resolveGraphqlUrl(cleanApi, graphqlUrl);
  const expectedOrigin = new URL(cleanApi).origin;
  const graphqlOrigin = new URL(cleanGraphql).origin;

  async function request(url, { method = 'GET', body, allowGraphqlOrigin = false } = {}) {
    const target = new URL(url, `${cleanApi}/`);
    const allowedOrigin = allowGraphqlOrigin ? graphqlOrigin : expectedOrigin;
    if (target.origin !== allowedOrigin) {
      throw new Error(`Refusing to send token to unexpected origin: ${target.origin}`);
    }
    const headers = {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'littledog-pr-operational-labels',
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    return fetchImpl(target.href, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  }

  async function json(url, options) {
    const res = await request(url, options);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  async function* paginate(url) {
    let next = url;
    for (let page = 0; next; page++) {
      if (page >= MAX_PAGES) throw new Error(`Exceeded ${MAX_PAGES} pages`);
      const res = await request(next);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      yield Array.isArray(data) ? data : [];
      const link = res.headers.get('link') || '';
      const nextMatch = /<([^>]+)>;\s*rel="next"/.exec(link);
      next = nextMatch ? nextMatch[1] : null;
    }
  }

  async function graphql(query, variables) {
    const payload = await json(cleanGraphql, {
      method: 'POST',
      body: { query, variables },
      allowGraphqlOrigin: true,
    });
    if (Array.isArray(payload?.errors) && payload.errors.length > 0) {
      throw new Error('GraphQL error');
    }
    return payload?.data;
  }

  return { request, json, paginate, graphql, cleanApi };
}

async function* targetNumbers(gh, { repo, prNumber, headSha, mode, baseBranch }) {
  if (Number.isSafeInteger(prNumber) && prNumber > 0) {
    yield prNumber;
    return;
  }

  const repoApi = `${gh.cleanApi}/repos/${repo}`;
  if (headSha && SHA_RE.test(headSha)) {
    const seen = new Set();
    for await (const page of gh.paginate(`${repoApi}/commits/${headSha}/pulls?per_page=100`)) {
      for (const pr of page) {
        if (pr?.state === 'open' && pr?.base?.ref === baseBranch && !seen.has(pr.number)) {
          seen.add(pr.number);
          yield pr.number;
        }
      }
    }
    return;
  }

  if (mode === 'pr') return;

  // Bound each push to page 1 (100 oldest open PRs); scheduled/manual sweeps visit every page.
  const baseParam = encodeURIComponent(baseBranch);
  for await (const page of gh.paginate(
    `${repoApi}/pulls?state=open&base=${baseParam}&sort=created&direction=asc&per_page=100`,
  )) {
    for (const pr of page) yield pr.number;
    if (mode === 'push') return;
  }
}

async function fetchScanningTools(gh, repo, baseBranch) {
  const url = `${gh.cleanApi}/repos/${repo}/rules/branches/${encodeURIComponent(baseBranch)}?per_page=100`;
  const rules = [];
  let next = url;
  for (let page = 0; next; page++) {
    if (page >= MAX_PAGES) throw new Error(`Exceeded ${MAX_PAGES} pages`);
    const res = await gh.request(next);
    if (res.status === 404) return [];
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (Array.isArray(data)) rules.push(...data);
    const link = res.headers.get('link') || '';
    const nextMatch = /<([^>]+)>;\s*rel="next"/.exec(link);
    next = nextMatch ? nextMatch[1] : null;
  }
  return rules
    .filter(({ type }) => type === 'code_scanning')
    .flatMap(({ parameters }) => (Array.isArray(parameters?.code_scanning_tools) ? parameters.code_scanning_tools : []));
}

async function scanningBlocks(gh, repo, number, tools) {
  const repoApi = `${gh.cleanApi}/repos/${repo}`;
  for (const tool of tools) {
    if (tool.alerts_threshold === 'none' && tool.security_alerts_threshold === 'none') continue;
    const toolParam = encodeURIComponent(tool.tool);
    const url = `${repoApi}/code-scanning/alerts?pr=${number}&state=open&tool_name=${toolParam}&per_page=100`;
    for await (const data of gh.paginate(url)) {
      if (data.some(({ rule }) => blocksScan(rule, tool))) return true;
    }
  }
  return false;
}

// A conflict or a failing optional check can mask a required failure in the aggregate state.
async function requiredCheckBlocks(gh, repo, pr) {
  const [owner, name] = repo.split('/');
  const query = `query($owner: String!, $repo: String!, $number: Int!, $cursor: String) {
    repository(owner: $owner, name: $repo) {
      pullRequest(number: $number) {
        headRefOid
        commits(last: 1) {
          nodes {
            commit {
              oid
              statusCheckRollup {
                contexts(first: 100, after: $cursor) {
                  nodes {
                    ... on CheckRun { isRequired(pullRequestNumber: $number) status conclusion }
                    ... on StatusContext { isRequired(pullRequestNumber: $number) state }
                  }
                  pageInfo { hasNextPage endCursor }
                }
              }
            }
          }
        }
      }
    }
  }`;
  let cursor = null;
  do {
    const data = await gh.graphql(query, { owner, repo: name, number: pr.number, cursor });
    const current = data?.repository?.pullRequest;
    const headCommit = current?.commits?.nodes?.[0]?.commit;
    if (!current || !headCommit || current.headRefOid !== pr.head?.sha || headCommit.oid !== pr.head?.sha) {
      throw new Error('PR head changed');
    }
    const contexts = headCommit.statusCheckRollup?.contexts;
    if (!contexts) return false;
    if (
      contexts.nodes.some(
        (check) =>
          check?.isRequired &&
          (check.state
            ? check.state !== 'SUCCESS'
            : check.status !== 'COMPLETED' || !['SUCCESS', 'NEUTRAL', 'SKIPPED'].includes(check.conclusion)),
      )
    ) {
      return true;
    }
    cursor = contexts.pageInfo?.hasNextPage ? contexts.pageInfo.endCursor : null;
  } while (cursor);
  return false;
}

/**
 * Sync operational labels (`status: blocked` and `pr: needs-rebase`) for targeted PRs.
 *
 * @param {{
 *   token: string,
 *   repo: string,
 *   prNumber?: number | null,
 *   headSha?: string,
 *   mode?: 'auto' | 'pr' | 'push' | 'sweep',
 *   baseBranch?: string,
 *   apiBase?: string,
 *   fetchImpl?: typeof fetch,
 *   warn?: (msg: string) => void,
 * }} opts
 */
export async function syncOperationalLabels({
  token,
  repo,
  prNumber = null,
  headSha = '',
  mode = 'auto',
  baseBranch = 'main',
  apiBase = 'https://api.github.com',
  graphqlUrl = '',
  fetchImpl = fetch,
  warn = (msg) => console.warn(`::warning::${msg}`),
}) {
  const cleanRepo = String(repo || '').trim();
  if (!token || !REPO_RE.test(cleanRepo)) {
    throw new Error('GITHUB_TOKEN and valid REPO ("owner/repo") are required.');
  }

  const gh = createGitHubClient({ apiBase, graphqlUrl, token, fetchImpl });
  const repoApi = `${gh.cleanApi}/repos/${cleanRepo}`;
  let scanningTools;
  const processed = [];

  try {
    for await (const number of targetNumbers(gh, { repo: cleanRepo, prNumber, headSha, mode, baseBranch })) {
      if (!Number.isSafeInteger(number) || number <= 0) continue;
      try {
        const pr = await gh.json(`${repoApi}/pulls/${number}`);
        if (pr?.state !== 'open' || pr?.base?.ref !== baseBranch) continue;

        let checksBlocked = null;
        if (!pr.draft && pr.mergeable_state !== 'blocked') {
          try {
            // Use the active base rules, including inherited rules, rather than hard-coded severities.
            scanningTools ??= await fetchScanningTools(gh, cleanRepo, baseBranch);
            checksBlocked =
              (await scanningBlocks(gh, cleanRepo, number, scanningTools)) ||
              (!['clean', 'has_hooks'].includes(pr.mergeable_state) && (await requiredCheckBlocks(gh, cleanRepo, pr)));
          } catch {
            warn(`PR #${number}: check state unavailable; deferring the blocked label.`);
          }
        }

        const initialChanges = labelDiff(pr, checksBlocked);
        if (initialChanges.length === 0) {
          processed.push({ number, changes: [] });
          continue;
        }
        // Re-verify live PR head/state/labels right before mutating so a slower sweep never overwrites a newer run.
        const latestPr = await gh.json(`${repoApi}/pulls/${number}`);
        if (
          latestPr?.state !== 'open' ||
          latestPr?.base?.ref !== baseBranch ||
          latestPr?.head?.sha !== pr.head?.sha ||
          latestPr?.draft !== pr.draft ||
          latestPr?.mergeable_state !== pr.mergeable_state
        ) {
          continue;
        }
        const changes = labelDiff(latestPr, checksBlocked);
        for (const { name, add } of changes) {
          if (add) {
            await gh.json(`${repoApi}/issues/${number}/labels`, {
              method: 'POST',
              body: { labels: [name] },
            });
          } else {
            const delRes = await gh.request(
              `${repoApi}/issues/${number}/labels/${encodeURIComponent(name)}`,
              { method: 'DELETE' },
            );
            if (!delRes.ok && delRes.status !== 404) {
              throw new Error(`HTTP ${delRes.status}`);
            }
          }
        }
        processed.push({ number, changes });
      } catch {
        warn(`PR #${number}: label sync incomplete; the next sweep will retry.`);
      }
    }
  } catch {
    warn('PR list unavailable; the next sweep will retry.');
  }

  return { processed };
}

async function main() {
  const token = (process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '').trim();
  const repo = (process.env.REPO || process.env.GITHUB_REPOSITORY || '').trim();
  const prRaw = String(process.env.PR_NUMBER || '').trim();
  let prNumber = null;
  if (prRaw) {
    const parsed = /^[1-9][0-9]*$/.test(prRaw) ? Number(prRaw) : NaN;
    if (!Number.isSafeInteger(parsed) || parsed <= 0) {
      throw new Error(`Invalid PR_NUMBER "${prRaw}": must be a safe positive integer.`);
    }
    prNumber = parsed;
  }
  const headSha = String(process.env.HEAD_SHA || '').trim();
  if (headSha && !SHA_RE.test(headSha)) {
    throw new Error(`Invalid HEAD_SHA "${headSha}": must be a 40-character hex commit SHA.`);
  }
  const mode = String(process.env.MODE || 'auto').trim() || 'auto';
  const baseBranch = String(process.env.BASE_BRANCH || 'main').trim() || 'main';
  const apiBase = process.env.GITHUB_API_URL || 'https://api.github.com';
  const graphqlUrl = process.env.GITHUB_GRAPHQL_URL || '';

  await syncOperationalLabels({ token, repo, prNumber, headSha, mode, baseBranch, apiBase, graphqlUrl });
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isEntrypoint) {
  main().catch((err) => {
    console.error(`[pr-operational-labels] ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
