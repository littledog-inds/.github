#!/usr/bin/env node
// Weekly security-alerts drift monitor: keeps one tracking issue while Code Scanning,
// Dependabot, or Secret Scanning alerts are open. Public repositories must never leak alert
// details into issues, so the tracking issue carries counts and Security-tab links only.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  GENERIC_SECRET_SCANNING_TYPES_QUERY,
  dedupeSecretScanningAlerts,
} from './lib/secret-scanning-types.mjs';

export const ISSUE_MARKER = '<!-- security-alerts-monitor -->';
const STATE_RE = /<!-- security-alerts-state: (\{[^\n]*?\}) -->/;
const DEFAULT_LABELS = ['type: chore', 'priority: P1'];
const DEFAULT_ASSIGNEES = ['ariel-ookla-ride'];
const BOT_LOGIN = 'github-actions[bot]';
const TRACKED_SEVERITIES = new Set(['medium', 'high', 'critical']);
const REQUEST_TIMEOUT_MS = 30_000;
const MAX_PAGES = 50;

function parseCsvList(raw, fallback) {
  if (raw === undefined || raw === null) return [...fallback];
  return String(raw)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function buildSources(defaultBranch) {
  const refParam = encodeURIComponent(`refs/heads/${defaultBranch}`);
  return [
    {
      key: 'codeScanning',
      title: 'Code scanning',
      scope: `medium or higher, \`${defaultBranch}\``,
      path: `code-scanning/alerts?state=open&ref=${refParam}&per_page=100`,
      link: 'security/code-scanning',
      // Quality rules carry no security severity: count their `warning` and `error` levels.
      tracked: ({ rule }) =>
        rule?.security_severity_level
          ? TRACKED_SEVERITIES.has(rule.security_severity_level)
          : !['note', 'none'].includes(rule?.severity),
    },
    {
      key: 'dependabot',
      title: 'Dependabot',
      scope: 'medium or higher',
      // GitHub filters on the affected package's severity.
      path: 'dependabot/alerts?state=open&severity=medium,high,critical&per_page=100',
      link: 'security/dependabot',
      tracked: () => true,
    },
    {
      key: 'secretScanning',
      title: 'Secret scanning',
      scope: 'all',
      // Query both default provider patterns and explicit generic/non-provider patterns.
      paths: [
        'secret-scanning/alerts?state=open&hide_secret=true&per_page=100',
        `secret-scanning/alerts?state=open&hide_secret=true&secret_type=${GENERIC_SECRET_SCANNING_TYPES_QUERY}&per_page=100`,
      ],
      link: 'security/secret-scanning',
      tracked: () => true,
      dedupe: dedupeSecretScanningAlerts,
      tokenEnv: 'SECURITY_ALERTS_TOKEN',
    },
  ];
}

/** A 403 can be a rate limit; secondary limits may only say so in the body. */
async function isRateLimited(res) {
  if (res.headers.get('x-ratelimit-remaining') === '0' || res.headers.has('retry-after')) return true;
  return /rate limit|abuse detection/i.test(await res.clone().text());
}

function createClient({ apiUrl, fetchImpl }) {
  const origin = new URL(apiUrl).origin;

  async function request(token, url, { method = 'GET', body } = {}) {
    const target = new URL(url, `${apiUrl}/`);
    if (target.origin !== origin) {
      throw new Error(`Refusing to send the token to another origin: ${target.origin}`);
    }
    return fetchImpl(target.href, {
      method,
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${token}`,
        'user-agent': 'security-alerts-monitor',
        'x-github-api-version': '2022-11-28',
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  }

  async function send(token, url, options) {
    const res = await request(token, url, options);
    if (!res.ok) throw new Error(`${options?.method || 'GET'} ${url} failed: HTTP ${res.status}`);
    return res.json();
  }

  /** Fetch every page. `denied` lists statuses returned to the caller instead of thrown. */
  async function list(token, url, denied = []) {
    const items = [];
    let next = url;
    for (let page = 0; next; page++) {
      if (page >= MAX_PAGES) throw new Error(`GET ${url} exceeded ${MAX_PAGES} pages`);
      const res = await request(token, next);
      if (denied.includes(res.status) && !(await isRateLimited(res))) {
        return { items: items.length > 0 ? items : undefined, status: res.status };
      }
      if (!res.ok) throw new Error(`GET ${url} failed: HTTP ${res.status}`);
      items.push(...(await res.json()));
      next = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get('link') || '')?.[1];
    }
    return { items };
  }

  return { send, list };
}

function readState(body) {
  try {
    return JSON.parse(STATE_RE.exec(body || '')?.[1] ?? '{}');
  } catch {
    return {};
  }
}

function formatIssueBody(results, repoUrl) {
  const state = Object.fromEntries(results.map((r) => [r.key, r.count ?? r.carried]));
  const rows = results.map((r) => {
    let last = '';
    if (r.carried === null) last = ', last count unknown';
    else if (r.carried) last = `, ${r.carried} at last check`;
    const cell =
      r.count === null
        ? `not checked (HTTP ${r.status})${last}`
        : r.status !== undefined
          ? `at least ${r.count} (partial, HTTP ${r.status})`
          : r.count;
    return `| ${r.title} (${r.scope}) | ${cell} | [view](${repoUrl}/${r.link}) |`;
  });
  return [
    ISSUE_MARKER,
    `<!-- security-alerts-state: ${JSON.stringify(state)} -->`,
    results.some((r) => r.count > 0)
      ? 'Security alerts are open. Fix or dismiss them in the Security tab.'
      : 'The monitor cannot check whether all alerts are closed. Keep this issue open unless you can check every source in the Security tab and find no tracked alert.',
    '',
    '| Source | Open alerts | Details |',
    '| --- | --- | --- |',
    ...rows,
    '',
    'The weekly `security-alerts-monitor.yml` workflow updates this issue and closes it when no tracked alert is open.',
  ].join('\n');
}

export async function runMonitor({ env = process.env, fetchImpl = fetch, log = console.log } = {}) {
  const token = env.GITHUB_TOKEN;
  const repo = env.GITHUB_REPOSITORY;
  if (!token || !repo) throw new Error('GITHUB_TOKEN and GITHUB_REPOSITORY are required');
  const defaultBranch = (env.DEFAULT_BRANCH || 'main').trim() || 'main';
  const issueTitle = (env.ISSUE_TITLE || '').trim() || `chore(security): open security alerts on ${defaultBranch}`;
  const issueLabels = parseCsvList(env.ISSUE_LABELS, DEFAULT_LABELS);
  const issueAssignees = parseCsvList(env.ISSUE_ASSIGNEES, DEFAULT_ASSIGNEES);
  const apiUrl = env.GITHUB_API_URL || 'https://api.github.com';
  const graphqlUrl = env.GITHUB_GRAPHQL_URL || `${apiUrl}/graphql`;
  const repoUrl = `${env.GITHUB_SERVER_URL || 'https://github.com'}/${repo}`;
  const { send, list } = createClient({ apiUrl, fetchImpl });
  const api = `${apiUrl}/repos/${repo}`;
  const sources = buildSources(defaultBranch);

  const results = [];
  for (const source of sources) {
    const sourceToken = (source.tokenEnv && env[source.tokenEnv]) || token;
    const sourcePaths = source.paths ?? [source.path];
    const collected = [];
    let deniedStatus;
    for (const relPath of sourcePaths) {
      // 403: the token lacks the scope. 404: the feature is off or has no analysis yet.
      const { items, status } = await list(sourceToken, `${api}/${relPath}`, [403, 404]);
      if (items) collected.push(...items);
      if (status !== undefined) {
        deniedStatus = status;
        break;
      }
    }
    const merged = source.dedupe ? source.dedupe(collected) : collected;
    const trackedCount = merged.filter(source.tracked).length;
    const count = deniedStatus !== undefined ? (trackedCount > 0 ? trackedCount : null) : trackedCount;
    const statusLabel =
      count === null
        ? `not checked (HTTP ${deniedStatus})`
        : deniedStatus !== undefined
          ? `at least ${count} (partial, HTTP ${deniedStatus})`
          : count;
    log(`[security-alerts] ${source.title}: ${statusLabel}`);
    results.push({ ...source, count, status: deniedStatus });
  }
  if (results.every((r) => r.count === null)) {
    throw new Error('No alert source could be read; check the workflow token permissions');
  }

  // Only issues this workflow's token created count: anyone can paste the marker into an issue.
  const { items: botIssues } = await list(
    token,
    `${api}/issues?state=open&creator=${encodeURIComponent(BOT_LOGIN)}&per_page=100`
  );
  const tracking = botIssues
    .filter((i) => !i.pull_request && i.user?.login === BOT_LOGIN && i.body?.includes(ISSUE_MARKER))
    .sort((a, b) => a.number - b.number)[0];

  // An unreadable source keeps its last recorded count, so lost access never closes the issue.
  // `null` means an issue exists but its saved count is gone, which also keeps it open.
  const previous = readState(tracking?.body);
  for (const r of results) {
    if (r.count !== null) r.carried = 0;
    else if (!tracking) r.carried = 0;
    else {
      const saved = previous[r.key];
      r.carried = Number.isSafeInteger(saved) && saved >= 0 ? saved : null;
    }
  }
  const total = results.reduce((sum, r) => sum + (r.count ?? r.carried ?? 1), 0);
  const counts = Object.fromEntries(results.map((r) => [r.key, r.count]));

  const graphql = async (mutation, issueId) => {
    // Pinning is cosmetic (the repository allows 3 pins), so a failure only logs.
    try {
      const query = `mutation($id: ID!) { ${mutation}(input: { issueId: $id }) { clientMutationId } }`;
      const reply = await send(token, graphqlUrl, {
        method: 'POST',
        body: { query, variables: { id: issueId } },
      });
      if (reply.errors) throw new Error(reply.errors[0]?.message);
    } catch (err) {
      log(`[security-alerts] ${mutation} skipped: ${err.message}`);
    }
  };

  if (total > 0) {
    const body = formatIssueBody(results, repoUrl);
    if (tracking) {
      await send(token, `${api}/issues/${tracking.number}`, { method: 'PATCH', body: { body } });
      log(`[security-alerts] Updated issue #${tracking.number}`);
      return { action: 'updated', counts };
    }
    const createBody = { title: issueTitle, body, labels: issueLabels };
    if (issueAssignees.length > 0) createBody.assignees = issueAssignees;
    const created = await send(token, `${api}/issues`, { method: 'POST', body: createBody });
    await graphql('pinIssue', created.node_id);
    log(`[security-alerts] Created issue #${created.number}`);
    return { action: 'created', counts };
  }

  if (!tracking) return { action: 'none', counts };

  const skipped = results.filter((r) => r.count === null).map((r) => r.title);
  const comment =
    'Closing: there are no open tracked alerts (code scanning and Dependabot medium or higher, secret scanning all).' +
    (skipped.length ? `\n\nNot checked: ${skipped.join(', ')} (the workflow token cannot read it).` : '');
  await send(token, `${api}/issues/${tracking.number}/comments`, { method: 'POST', body: { body: comment } });
  await send(token, `${api}/issues/${tracking.number}`, {
    method: 'PATCH',
    body: { state: 'closed', state_reason: 'completed' },
  });
  await graphql('unpinIssue', tracking.node_id);
  log(`[security-alerts] Closed issue #${tracking.number}`);
  return { action: 'closed', counts };
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  runMonitor().catch((err) => {
    console.error(`[security-alerts] ${err.message}`);
    process.exitCode = 1;
  });
}
