#!/usr/bin/env node
/**
 * Layer 2: Automated AI issue triage via TypeSafe Jev, the only provider since GitHub Models was
 * retired on 2026-07-30.
 *
 * Runs via `ai-triage-reusable.yml` with `${{ github.token }}` (`issues: write`, `contents: read`) and the
 * repository's optional TypeSafe key:
 * 1. Verifies issue is OPEN, not a PR, and authorized (`opened` requires OWNER or trusted MEMBER;
 *    `command` `/triage` relies on caller workflow authorization while still verifying open non-PR issue;
 *    `sweep` scans open `triage: needed` issues authored by OWNER, trusted MEMBER, or `github-actions[bot]`).
 * 2. Redacts personal OS home-directory paths BEFORE sending issue text to TypeSafe and BEFORE posting.
 * 3. Collects compact, traversal-safe repository context (source file tree + up to 3 mentioned files <= 4 KiB each).
 * 4. Asks TypeSafe Jev typed questions and accepts only answers above the confidence threshold.
 * 5. Deterministically computes ICE priority/effort, validates all labels/milestones strictly against repo metadata,
 *    assigns owner/maintainer if unassigned, removes `triage: needed` once requirements are met, and upserts a
 *    single attributed `<!-- hm-gh-models-triage -->` comment (the marker keeps its old name so that
 *    existing comments are still found).
 *
 * Without a provider, a usable answer or enough confidence the run changes nothing, says so in the job
 * summary and ends green: the issue keeps its labels and waits for a person. Nothing is guessed.
 *
 * Zero external dependencies, zero shell interpolation.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactPersonalPaths, parseOptionalCommentId, detectMaliciousSpamComment } from './issue-hygiene.mjs';
import { redactForInference } from './lib/redact-secrets.mjs';

export const GITHUB_API_BASE = 'https://api.github.com';
export const JEV_API_ENDPOINT = 'https://api.typesafe.ai/v1/systemone';
export const AI_TRIAGE_MARKER = '<!-- hm-gh-models-triage -->';
export const DEFAULT_JEV_MODEL = 'jev-1.14.0';
export const DEFAULT_JEV_MODE = 'off';
export const DEFAULT_JEV_CONFIDENCE_THRESHOLD = 0.75;
export const DEFAULT_JEV_BORDERLINE_LOW = 0.3;
export const DEFAULT_JEV_AREA_THRESHOLD = 0.7;
export const DEFAULT_JEV_TIMEOUT_MS = 10_000;

const JEV_MODEL_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const JEV_MODES = new Set(['off', 'shadow', 'primary']);
const MAX_JEV_REQUEST_BYTES = 96 * 1024;
const MAX_EXCERPT_READ_BYTES = 256 * 1024;
const MAX_JEV_RESPONSE_BYTES = 64 * 1024;
const JEV_TYPE_DESCRIPTIONS = Object.freeze({
  'type: bug': 'Broken behavior, crash, regression, test failure, or incorrect output in existing functionality',
  'type: feature': 'New user-facing capability, command, UI view, workflow option, or enhancement request',
  'type: chore': 'Routine maintenance, refactoring, dependency update, cleanup, or internal hygiene with no new user feature',
  'type: docs': 'Documentation, README, changelog, comments, or usage guide updates only',
  'type: perf': 'Latency, throughput, memory, startup speed, or resource-usage optimization',
  'type: security': 'Security vulnerability, hardening, auth/permission boundary, secret protection, or supply-chain defense',
  'type: tooling': 'CI workflow, linter, test harness, release automation, or developer/agent tooling change',
});
const JEV_SCORE_CRITERIA = Object.freeze({
  impact: Object.freeze([
    'Minimal impact: minor polish, typo, or tiny internal tweak with negligible user effect',
    'Low impact: niche edge case, cosmetic issue, or small quality-of-life improvement',
    'Moderate impact: affects a meaningful subset of users or workflows, with a workaround',
    'High impact: major broken feature, frequent pain point, or high-value capability for most users',
    'Critical impact: widespread crash, data loss, security vulnerability, or completely broken default workflow',
  ]),
  confidence: Object.freeze([
    'Very unclear: vague request with missing context, reproduction steps, or design direction',
    'Low clarity: general goal is known, but root cause or implementation approach is uncertain',
    'Moderate clarity: problem and direction are understandable, with some open details to investigate',
    'High clarity: problem, affected files or scope, and expected behavior are clearly described',
    'Certain: exact root cause, reproduction, or concrete specification and acceptance criteria are given',
  ]),
  ease: Object.freeze([
    'Major redesign or multi-day architecture overhaul touching many subsystems (XL)',
    'Large multi-module effort taking more than 8 hours with significant risk or coordination (XL)',
    'Medium-large work taking 3 to 8 hours across several files and test suites (L)',
    'Small-medium change taking 1 to 3 hours in a bounded area with focused unit tests (M)',
    'Quick isolated fix or tweak taking under 1 hour in one or two files (S)',
  ]),
});
const CONTEXT_ROOTS = ['src', 'bin', 'scripts', '.github'];
const IGNORED_DIRS = new Set(['.git', 'node_modules', '.triage-kit']);
const EXCLUSIVE_PREFIXES = ['type: ', 'priority: ', 'effort: '];
const PRIORITY_RANK = { P0: 0, P1: 1, P2: 2, P3: 3 };
const FLOOR_REASON_NOTES = {
  'fuzz-monkey': ' — lifted by Fuzz Monkey floor',
  'bug-default': ' — lifted by bug default',
};
const FUZZ_MONKEY_TITLE_RE = /^(?:qaos|fuzz)\s+monkey\b/i;
const FILE_MENTION_RE =
  /(?:^|[\s(`"'[;,])((?:\.\.?[\\/]|[A-Za-z0-9_.-]+[\\/])[A-Za-z0-9_./\\-]{1,180}(?::\d+(?::\d+)?)?)/g;

/**
 * Parse a comma-separated list of trusted GitHub logins (lowercase).
 * Accepts a string, Set, or array of strings.
 */
export function parseTrustedLogins(raw) {
  if (!raw) return new Set();
  const parts =
    raw instanceof Set
      ? [...raw]
      : Array.isArray(raw)
        ? raw
        : typeof raw === 'string'
          ? raw.split(',')
          : [];
  const out = new Set();
  for (const part of parts) {
    const login = String(part || '').trim().toLowerCase();
    if (/^[a-z0-9](?:[a-z0-9-]{0,38})$/.test(login)) out.add(login);
  }
  return out;
}

/**
 * Validate a TypeSafe Jev model identifier (e.g. `jev-1.14.0`).
 * Throws an Error when empty or malformed.
 */
export function validateJevModelId(model) {
  if (typeof model !== 'string') {
    throw new Error(`Invalid Jev model ID: "${String(model)}"`);
  }
  const trimmed = model.trim();
  if (!trimmed || trimmed.includes('..') || !JEV_MODEL_ID_RE.test(trimmed)) {
    throw new Error(`Invalid Jev model ID: "${trimmed}"`);
  }
  return trimmed;
}

/**
 * Parse `AI_TRIAGE_JEV_MODE` (`off`, `shadow`, or `primary`; empty defaults to `off`).
 */
export function parseJevMode(raw) {
  const trimmed = String(raw ?? '').trim().toLowerCase();
  if (!trimmed) return DEFAULT_JEV_MODE;
  if (!JEV_MODES.has(trimmed)) {
    throw new Error(`Invalid AI_TRIAGE_JEV_MODE: "${trimmed}" (expected "off", "shadow", or "primary")`);
  }
  return trimmed;
}

function isGithubActionsBot(resource) {
  if (!resource || typeof resource !== 'object') return false;
  return String(resource.user?.login || '').toLowerCase() === 'github-actions[bot]';
}

/**
 * Returns true ONLY when an issue was authored by `github-actions[bot]` AND matches
 * Fuzz Monkey / QAos Monkey chaos-runner markers or title prefix.
 */
export function isFuzzMonkeyIssue(issue) {
  if (!isGithubActionsBot(issue)) return false;
  const body = String(issue.body || '');
  if (body.includes('<!-- hm-chaos-family:') || body.includes('<!-- hm-chaos-fingerprint:')) {
    return true;
  }
  const title = String(issue.title || '').trimStart();
  return FUZZ_MONKEY_TITLE_RE.test(title);
}

/**
 * Parse `MAX_SWEEP_ISSUES` (default 5, clamped to integer 1..10).
 */
export function parseMaxSweepIssues(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return 5;
  const n = Number(trimmed);
  if (!Number.isFinite(n)) return 5;
  return Math.min(10, Math.max(1, Math.round(n)));
}

/**
 * Verify that a fetched issue payload belongs to `repo` (and `expectedNumber` when provided),
 * rejecting transferred issues that redirected to another repository.
 */
export function isMatchingRepoIssue(issue, repo, expectedNumber = null) {
  if (!issue || typeof issue !== 'object') return false;
  const num = Number(issue.number);
  if (!Number.isInteger(num) || num <= 0) return false;
  if (expectedNumber !== null && num !== Number(expectedNumber)) return false;

  const repoLower = String(repo || '').trim().toLowerCase();
  if (!repoLower) return false;

  if (issue.url) {
    const expectedUrl = `${GITHUB_API_BASE}/repos/${repoLower}/issues/${num}`;
    if (String(issue.url).trim().toLowerCase() !== expectedUrl) return false;
  }
  if (issue.repository_url) {
    const expectedRepoUrl = `${GITHUB_API_BASE}/repos/${repoLower}`;
    if (String(issue.repository_url).trim().toLowerCase() !== expectedRepoUrl) return false;
  }
  return true;
}

function isAuthorizedActor(resource, trustedLogins) {
  if (!resource || typeof resource !== 'object') return false;
  if (resource.author_association === 'OWNER') return true;
  // Repo-scoped GITHUB_TOKEN reports private-membership org maintainers as COLLABORATOR instead of MEMBER.
  if (resource.author_association === 'MEMBER' || resource.author_association === 'COLLABORATOR') {
    const trusted = parseTrustedLogins(trustedLogins);
    const login = String(resource.user?.login || '').trim().toLowerCase();
    return Boolean(login && trusted.has(login));
  }
  return false;
}

/**
 * Verify that the issue is OPEN, not a PR, and authorized for the trigger mode.
 * - `opened`: requires issue author to be `OWNER` or `MEMBER` listed in `trustedLogins`.
 * - `command`: verifies issue is open and not a PR; when `triggerComment` is supplied (via `COMMENT_ID`),
 *   also verifies the comment belongs to the issue and the commenter is `OWNER` or trusted `MEMBER`.
 * - `sweep`: allows open non-PR issues authored by `OWNER`, trusted `MEMBER`, or `github-actions[bot]`.
 */
export function isExemptBotMetaIssue(issue) {
  if (!issue || typeof issue !== 'object') return false;
  if (!isGithubActionsBot(issue)) return false;
  const labels = (Array.isArray(issue.labels) ? issue.labels : []).map((l) =>
    (typeof l === 'string' ? l : String(l?.name || '')).trim().toLowerCase()
  );
  if (labels.includes('chore: milestone-rebalance')) return true;
  if (String(issue.body || '').includes('<!-- hm-milestone-rebalance -->')) return true;
  return false;
}

export function isAuthorizedTrigger({
  issue,
  triggerMode = 'opened',
  trustedLogins = new Set(),
  triggerComment = null,
} = {}) {
  if (!issue || typeof issue !== 'object') return false;
  if (issue.pull_request) return false;
  if (String(issue.state || '').toLowerCase() !== 'open') return false;

  const mode = String(triggerMode || 'opened').trim().toLowerCase();
  if (mode === 'command') {
    if (triggerComment) {
      if (triggerComment.issue_url && issue.url && triggerComment.issue_url !== issue.url) {
        return false;
      }
      return isAuthorizedActor(triggerComment, trustedLogins);
    }
    return true;
  }
  if (mode === 'sweep') {
    if (isExemptBotMetaIssue(issue)) return false;
    return isAuthorizedActor(issue, trustedLogins) || isGithubActionsBot(issue);
  }
  if (mode !== 'opened') return false;

  return isAuthorizedActor(issue, trustedLogins);
}

function clampIceScore(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return 3;
  return Math.min(5, Math.max(1, Math.round(n)));
}

/**
 * Deterministically clamp ICE scores to integers 1..5 and derive priority & effort labels.
 * - Default (non-bug, non-Fuzz-Monkey): `priority: P0` only when `isP0 === true && impact === 5`;
 *   otherwise `P1` (>= 36), `P2` (18..35), `P3` (< 18).
 * - Fuzz Monkey (`isFuzzMonkey === true`): `P0` when `isP0 === true && impact >= 4`; otherwise minimum `P1`
 *   (`priorityFloorReason = 'fuzz-monkey'` when lifted above raw ICE).
 * - Non-Fuzz-Monkey bugs (`typeLabel === 'type: bug'`): `P0` when `isP0 === true && impact === 5`;
 *   otherwise minimum `P1` when `impact >= 3`, minimum `P2` when `impact <= 2`
 *   (`priorityFloorReason = 'bug-default'` when lifted above raw ICE).
 * - Effort mapped from ease: 5 -> S, 4 -> M, 3 -> L, 1..2 -> XL
 */
export function computeIcePriority({
  impact,
  confidence,
  ease,
  isP0 = false,
  typeLabel = '',
  isFuzzMonkey = false,
} = {}) {
  const imp = clampIceScore(impact);
  const conf = clampIceScore(confidence);
  const ez = clampIceScore(ease);
  const ice = imp * conf * ez;

  const rawP0 = isP0 === true && imp === 5;
  let rawPriorityShort = 'P3';
  if (rawP0) {
    rawPriorityShort = 'P0';
  } else if (ice >= 36) {
    rawPriorityShort = 'P1';
  } else if (ice >= 18) {
    rawPriorityShort = 'P2';
  }

  const normalizedType = typeof typeLabel === 'string' ? typeLabel.trim() : '';
  const fuzzMonkey = isFuzzMonkey === true;

  let effectiveP0 = rawP0;
  let priorityShort = rawPriorityShort;
  let priorityFloorReason = null;

  if (fuzzMonkey) {
    effectiveP0 = isP0 === true && imp >= 4;
    if (effectiveP0) {
      priorityShort = 'P0';
    } else if (PRIORITY_RANK[priorityShort] > PRIORITY_RANK.P1) {
      priorityShort = 'P1';
    }
    if (PRIORITY_RANK[priorityShort] < PRIORITY_RANK[rawPriorityShort]) {
      priorityFloorReason = 'fuzz-monkey';
    }
  } else if (normalizedType === 'type: bug') {
    effectiveP0 = isP0 === true && imp === 5;
    if (!effectiveP0) {
      const floor = imp >= 3 ? 'P1' : 'P2';
      if (PRIORITY_RANK[priorityShort] > PRIORITY_RANK[floor]) {
        priorityShort = floor;
        priorityFloorReason = 'bug-default';
      }
    }
  }

  let effortShort = 'XL';
  if (ez === 5) effortShort = 'S';
  else if (ez === 4) effortShort = 'M';
  else if (ez === 3) effortShort = 'L';

  return {
    impact: imp,
    confidence: conf,
    ease: ez,
    ice,
    isP0: effectiveP0,
    priority: `priority: ${priorityShort}`,
    priorityShort,
    priorityFloorReason,
    effort: `effort: ${effortShort}`,
    effortShort,
  };
}

/**
 * Compute label additions & removals validated strictly against `repoLabels`.
 * - Never adds conflicting exclusive labels (`type: `, `priority: `, `effort: `) if already present in `opened`/`sweep` mode.
 * - In `command` (`/triage`) mode, replaces stale exclusive labels with the newly proposed ones.
 */
export function selectLabelsToApply({
  existingLabels = [],
  repoLabels = [],
  proposedType = '',
  proposedAreas = [],
  priorityLabel = '',
  effortLabel = '',
  triggerMode = 'opened',
} = {}) {
  const mode = String(triggerMode || 'opened').trim().toLowerCase();
  const repoSet = new Set(repoLabels || []);
  const existing = [...new Set((existingLabels || []).filter((l) => typeof l === 'string' && l))];
  const existingSet = new Set(existing);

  const toAdd = [];
  const toRemove = [];

  const exclusiveTargets = [
    { prefix: 'type: ', proposed: typeof proposedType === 'string' ? proposedType.trim() : '' },
    { prefix: 'priority: ', proposed: typeof priorityLabel === 'string' ? priorityLabel.trim() : '' },
    { prefix: 'effort: ', proposed: typeof effortLabel === 'string' ? effortLabel.trim() : '' },
  ];

  for (const { prefix, proposed } of exclusiveTargets) {
    const validTarget = proposed && proposed.startsWith(prefix) && repoSet.has(proposed) ? proposed : '';
    const existingForPrefix = existing.filter((l) => l.startsWith(prefix));

    if (mode === 'command') {
      if (!validTarget) continue;
      for (const oldLabel of existingForPrefix) {
        if (oldLabel !== validTarget) toRemove.push(oldLabel);
      }
      if (!existingSet.has(validTarget) && !toAdd.includes(validTarget)) {
        toAdd.push(validTarget);
      }
    } else {
      // `opened` / `sweep` mode: never overwrite or duplicate existing exclusive labels
      if (existingForPrefix.length > 0) continue;
      if (validTarget && !existingSet.has(validTarget) && !toAdd.includes(validTarget)) {
        toAdd.push(validTarget);
      }
    }
  }

  // Optional `area: *` labels validated strictly against `repoLabels` (capped at 3)
  let addedAreas = 0;
  for (const rawArea of Array.isArray(proposedAreas) ? proposedAreas : []) {
    if (addedAreas >= 3) break;
    const area = typeof rawArea === 'string' ? rawArea.trim() : '';
    if (!area.startsWith('area: ') || !repoSet.has(area)) continue;
    if (!existingSet.has(area) && !toAdd.includes(area)) {
      toAdd.push(area);
      addedAreas += 1;
    }
  }

  const removeSet = new Set(toRemove);
  const finalLabels = [...new Set([...existing.filter((l) => !removeSet.has(l)), ...toAdd])];

  return { toAdd, toRemove, finalLabels };
}

/**
 * Select a milestone strictly from actual open milestones when the issue does not yet have an open milestone.
 * - Prefers active release milestone (non-`Backlog` open milestone) for Fuzz Monkey issues and `P0`/`P1` bugs.
 * - Prefers `Backlog` for features, chores, docs, tooling, perf, or P2/P3 issues.
 * - Falls back to the first open milestone if `Backlog` does not exist.
 */
export function selectMilestone({
  currentMilestone = null,
  openMilestones = [],
  typeLabel = '',
  priorityLabel = '',
  isFuzzMonkey = false,
} = {}) {
  if (
    currentMilestone &&
    typeof currentMilestone === 'object' &&
    String(currentMilestone.state || 'open').toLowerCase() === 'open'
  ) {
    return null;
  }

  const open = (openMilestones || []).filter(
    (m) => m && Number.isInteger(Number(m.number)) && String(m.state || 'open').toLowerCase() === 'open'
  );
  if (open.length === 0) return null;

  const backlog = open.find((m) => String(m.title || '').trim().toLowerCase() === 'backlog') || null;
  const releaseCandidates = open
    .filter((m) => String(m.title || '').trim().toLowerCase() !== 'backlog')
    .sort((a, b) => {
      const aParsed = a.due_on ? Date.parse(a.due_on) : Number.POSITIVE_INFINITY;
      const bParsed = b.due_on ? Date.parse(b.due_on) : Number.POSITIVE_INFINITY;
      const aDue = Number.isFinite(aParsed) ? aParsed : Number.POSITIVE_INFINITY;
      const bDue = Number.isFinite(bParsed) ? bParsed : Number.POSITIVE_INFINITY;
      if (aDue !== bDue) return aDue - bDue;
      return Number(a.number) - Number(b.number);
    });
  const activeRelease = releaseCandidates[0] || null;

  const isUrgentBug =
    isFuzzMonkey === true ||
    (typeLabel === 'type: bug' && (priorityLabel === 'priority: P0' || priorityLabel === 'priority: P1'));

  const chosen = isUrgentBug ? activeRelease || backlog : backlog || activeRelease;
  if (!chosen) return null;
  return { number: Number(chosen.number), title: String(chosen.title || '') };
}

function isInsideRoot(rootDir, targetPath) {
  const rel = path.relative(rootDir, targetPath);
  return Boolean(rel && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

function readCappedUtf8File(filePath, maxBytes) {
  const fd = fs.openSync(filePath, 'r');
  try {
    const stat = fs.fstatSync(fd);
    const toRead = Math.min(stat.size, maxBytes);
    const buf = Buffer.alloc(toRead);
    const bytesRead = toRead > 0 ? fs.readSync(fd, buf, 0, toRead, 0) : 0;
    const slice = buf.subarray(0, bytesRead);
    // Skip binary files containing NUL bytes
    if (slice.includes(0)) return null;
    return {
      content: slice.toString('utf8'),
      truncated: stat.size > maxBytes,
    };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Collect compact, path-traversal-safe repository context from `repoDir`:
 * - File paths under `src/`, `bin/`, `scripts/`, `.github/` (capped at 120 paths)
 * - The first 4 KiB of up to 3 files explicitly mentioned in `issueBody`, redacted
 */
export function buildRepoContext(repoDir, issueBody = '', options = {}) {
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles > 0 ? options.maxFiles : 120;
  const maxMentionedFiles =
    Number.isInteger(options.maxMentionedFiles) && options.maxMentionedFiles > 0 ? options.maxMentionedFiles : 3;
  const maxFileBytes =
    Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0 ? options.maxFileBytes : 4096;

  if (!repoDir || typeof repoDir !== 'string') return { files: [], excerpts: [] };

  let rootDir;
  let realRoot;
  try {
    rootDir = path.resolve(repoDir);
    realRoot = fs.realpathSync(rootDir);
  } catch {
    return { files: [], excerpts: [] };
  }

  const files = [];
  function walk(dirAbs) {
    if (files.length >= maxFiles) return;
    let entries;
    try {
      entries = fs.readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (files.length >= maxFiles) break;
      if (IGNORED_DIRS.has(entry.name)) continue;
      const full = path.join(dirAbs, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        try {
          const realFull = fs.realpathSync(full);
          if (!isInsideRoot(realRoot, realFull)) continue;
        } catch {
          continue;
        }
        files.push(toPosixPath(path.relative(rootDir, full)));
      }
    }
  }

  for (const sub of CONTEXT_ROOTS) {
    if (files.length >= maxFiles) break;
    const subAbs = path.join(rootDir, sub);
    try {
      const st = fs.lstatSync(subAbs);
      if (!st.isDirectory() || st.isSymbolicLink()) continue;
      const realSub = fs.realpathSync(subAbs);
      if (!isInsideRoot(realRoot, realSub)) continue;
      walk(subAbs);
    } catch {
      // Directory does not exist in caller repo
    }
  }

  // Extract explicitly mentioned repo-relative file paths from issue body (strictly rejecting traversal)
  const excerpts = [];
  const seenExcerpts = new Set();
  const bodyStr = String(issueBody || '');
  FILE_MENTION_RE.lastIndex = 0;
  let match;
  while ((match = FILE_MENTION_RE.exec(bodyStr)) !== null && excerpts.length < maxMentionedFiles) {
    let rawToken = match[1].replace(/[.,;:!?)\]}'"`]+$/, '');
    rawToken = rawToken.replace(/:\d+(?::\d+)?$/, '');
    if (!rawToken || rawToken.includes('\0')) continue;
    // Reject absolute paths, Windows drive letters, URLs, and explicit parent traversal segments
    if (/^(?:\/|\\|[A-Za-z]:|https?:\/\/)/i.test(rawToken)) continue;
    const normalized = rawToken.replace(/\\/g, '/').replace(/^\.\//, '');
    if (normalized.split('/').includes('..')) continue;

    const absCandidate = path.resolve(rootDir, normalized);
    if (!isInsideRoot(rootDir, absCandidate)) continue;

    const relPosix = toPosixPath(path.relative(rootDir, absCandidate));
    const topSegment = relPosix.split('/')[0];
    if (IGNORED_DIRS.has(topSegment) || seenExcerpts.has(relPosix)) continue;

    try {
      const st = fs.statSync(absCandidate);
      if (!st.isFile()) continue;
      const realCandidate = fs.realpathSync(absCandidate);
      if (!isInsideRoot(realRoot, realCandidate)) continue;
      const read = readCappedUtf8File(realCandidate, MAX_EXCERPT_READ_BYTES);
      if (!read) continue;
      const bytes = Buffer.from(read.content, 'utf8');
      const whole = redactForInference(read.content);
      const start = redactForInference(bytes.subarray(0, maxFileBytes).toString('utf8'));
      // The part that both agree on: nothing from behind the first 4 KiB, and no secret that the cut hides
      let end = 0;
      while (end < start.length && start[end] === whole[end]) end += 1;
      if (end === 0) continue;
      seenExcerpts.add(relPosix);
      excerpts.push({ path: relPosix, content: start.slice(0, end), truncated: bytes.length > maxFileBytes });
    } catch {
      // File does not exist or cannot be read
    }
  }

  return { files, excerpts };
}

/**
 * Sanitize untrusted model-generated free text before publishing as `github-actions[bot]`:
 * - Drops any field matching `detectMaliciousSpamComment` (prompt-injection lure defense)
 * - Strips Markdown images/links, bare HTTP(S) URLs, HTML tags, and backticks
 * - Defuses `@mentions` with a zero-width space (`@\u200b`) so the bot cannot ping users/teams
 */
function cleanShortText(val, maxLen = 500) {
  if (typeof val !== 'string') return '';
  const collapsed = val.replace(/\s+/g, ' ').trim();
  if (!collapsed) return '';
  if (detectMaliciousSpamComment(collapsed)) return '';
  let sanitized = collapsed
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/https?:\/\/\S+/gi, '[url removed]');
  for (let prev = ''; sanitized !== prev; ) {
    prev = sanitized;
    sanitized = sanitized.replace(/<\/?[a-z][^>]*>/gi, '');
  }
  sanitized = sanitized
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/`+/g, '')
    .replace(/(^|[\s([{"'])@([a-z0-9])/gi, '$1@\u200b$2')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
  if (detectMaliciousSpamComment(sanitized)) return '';
  return sanitized;
}

/**
 * Format the concise, attributed AI triage comment and redact any leaked personal home paths.
 */
export function formatTriageComment({
  model = DEFAULT_JEV_MODEL,
  triage,
  effectiveType = '',
  effectivePriority = '',
  effectiveEffort = '',
  milestone = null,
  dateStr = '',
} = {}) {
  const safeModel = validateJevModelId(model);
  const date = dateStr || new Date().toISOString().slice(0, 10);
  const typeDisplay = effectiveType || triage?.type || 'unclassified';

  const floorNote = FLOOR_REASON_NOTES[triage?.priorityFloorReason] || '';

  const appliedPriorityShort =
    typeof effectivePriority === 'string' && effectivePriority.startsWith('priority: ')
      ? effectivePriority.slice('priority: '.length).trim()
      : triage.priorityShort;
  const appliedEffortShort =
    typeof effectiveEffort === 'string' && effectiveEffort.startsWith('effort: ')
      ? effectiveEffort.slice('effort: '.length).trim()
      : triage.effortShort;

  const priorityPreserved = appliedPriorityShort !== triage.priorityShort;
  const effortPreserved = appliedEffortShort !== triage.effortShort;

  const priorityDisplay = priorityPreserved
    ? `**${appliedPriorityShort}** (preserved; recommended **${triage.priorityShort}**${floorNote})`
    : `**${triage.priorityShort}**`;
  const effortDisplay = effortPreserved
    ? `\`${appliedEffortShort}\` (preserved; recommended \`${triage.effortShort}\`)`
    : `\`${triage.effortShort}\``;
  const trailingFloorNote = priorityPreserved ? '' : floorNote;

  const lines = [
    AI_TRIAGE_MARKER,
    `**Triage (${date} · Automated via GitHub Actions / TypeSafe Jev (\`${safeModel}\`)):** type \`${typeDisplay}\`, ${priorityDisplay}, effort ${effortDisplay}. ICE = impact ${triage.impact} × confidence ${triage.confidence} × ease ${triage.ease} = **${triage.ice}** (P1 >= 36, P2 18-35, P3 < 18)${trailingFloorNote}.`,
  ];

  if (triage.summary) {
    const safeSummary = cleanShortText(triage.summary, 500);
    if (safeSummary) lines.push('', `**Summary:** ${safeSummary}`);
  }
  if (triage.rootCauseHint) {
    const safeHint = cleanShortText(triage.rootCauseHint, 500);
    if (safeHint) lines.push('', `**Root-cause hint:** ${safeHint}`);
  }
  if (Array.isArray(triage.acceptanceCriteria) && triage.acceptanceCriteria.length > 0) {
    const safeCriteria = triage.acceptanceCriteria
      .map((criterion) => cleanShortText(criterion, 240))
      .filter(Boolean);
    if (safeCriteria.length > 0) {
      lines.push('', '**Suggested acceptance criteria:**');
      for (const criterion of safeCriteria) {
        lines.push(`- [ ] ${criterion}`);
      }
    }
  }
  if (milestone && milestone.title) {
    lines.push('', `**Milestone:** \`${milestone.title}\``);
  }

  lines.push(
    '',
    `_Triaged automatically by GitHub Actions (TypeSafe Jev). Comment \`/triage\` to re-run or override labels directly._`
  );

  return redactPersonalPaths(lines.join('\n')).text;
}

/**
 * Returns true only when a comment was authored by `github-actions[bot]` and starts with `AI_TRIAGE_MARKER`.
 */
export function isAuthenticAiTriageComment(comment) {
  if (!comment || typeof comment !== 'object') return false;
  const login = String(comment.user?.login || '').toLowerCase();
  if (login !== 'github-actions[bot]') return false;
  return String(comment.body || '').trimStart().startsWith(AI_TRIAGE_MARKER);
}

function isRateLimitResponse(res, errText) {
  if (res.status === 429) return true;
  if (res.status !== 403) return false;
  if (res.headers.get('x-ratelimit-remaining') === '0') return true;
  if (res.headers.get('retry-after')) return true;
  return /\b(?:secondary\s+)?rate\s+limit\b/i.test(errText);
}

export async function parseJsonResponseSafe(res, label, { allowPlainOk = false } = {}) {
  if (res.status === 204) return null;
  const rawText = await res.text().catch(() => '');
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return null;
  if (allowPlainOk && /^ok$/i.test(trimmed)) return {};
  try {
    return JSON.parse(trimmed);
  } catch {
    const err = new Error(`${label} returned non-JSON response (${res.status}): ${trimmed.slice(0, 120)}`);
    err.status = res.status;
    throw err;
  }
}

async function ghFetchWithHeaders(token, apiPathOrUrl, opts = {}) {
  const url = apiPathOrUrl.startsWith('https://') ? apiPathOrUrl : `${GITHUB_API_BASE}${apiPathOrUrl}`;
  const method = String(opts.method || 'GET').toUpperCase();
  const res = await fetch(url, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      ...(opts.body ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(opts.body ? { body: JSON.stringify(opts.body) } : {}),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    const err = new Error(`GitHub API ${method} ${url} failed (${res.status}): ${errText.slice(0, 300)}`);
    err.status = res.status;
    err.isRateLimited = isRateLimitResponse(res, errText);
    throw err;
  }
  if (res.status === 204) return { data: null, nextUrl: null };
  const link = res.headers.get('link') || '';
  const nextMatch = /<([^>]+)>;\s*rel="next"/.exec(link);
  const nextUrl = nextMatch && nextMatch[1].startsWith(`${GITHUB_API_BASE}/`) ? nextMatch[1] : null;
  const data = await parseJsonResponseSafe(res, `GitHub API ${method} ${url}`, { allowPlainOk: method !== 'GET' });
  return { data, nextUrl };
}

async function ghFetch(token, apiPath, opts = {}) {
  const { data } = await ghFetchWithHeaders(token, apiPath, opts);
  return data;
}

async function ghFetchPaginated(token, apiPath, maxPages = 20) {
  const items = [];
  let next = apiPath;
  for (let page = 0; page < maxPages && next; page++) {
    const { data, nextUrl } = await ghFetchWithHeaders(token, next);
    if (Array.isArray(data)) items.push(...data);
    next = nextUrl;
  }
  return { items, truncated: Boolean(next) };
}

function roundCalibrated(n) {
  if (!Number.isFinite(n)) return 0;
  return Math.round(Math.min(1, Math.max(0, n)) * 1000) / 1000;
}

function isValidProbability(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1;
}

/**
 * Build a batched TypeSafe System One (`jev-1.14.0`) triage request for `POST /v1/systemone`.
 * All question wording, criteria, and thresholds live here for easy auditing.
 */
export function buildJevTriageRequest({
  repo = '',
  issueNumber = 0,
  redactedTitle = '',
  redactedBody = '',
  repoLabels = [],
  repoContext = { files: [], excerpts: [] },
  model = DEFAULT_JEV_MODEL,
  apiKey = '',
} = {}) {
  const safeModel = validateJevModelId(model);
  const extraTokens = apiKey ? [apiKey] : [];
  const typeLabels = [...new Set((repoLabels || []).filter((l) => typeof l === 'string' && l.startsWith('type: ')))].sort();
  const areaLabels = [...new Set((repoLabels || []).filter((l) => typeof l === 'string' && l.startsWith('area: ')))].sort();

  const questions = {};
  if (typeLabels.length >= 2) {
    const typeCriteria = {};
    for (const label of typeLabels) {
      const slug = label.slice('type: '.length).trim();
      typeCriteria[label] = JEV_TYPE_DESCRIPTIONS[label] || `Issue categorized as "${slug}"`;
    }
    questions.type = {
      type: 'choice',
      instructions: 'Which repository type label best classifies the issue in `title` and `body`?',
      criteria: typeCriteria,
    };
    questions.has_type = {
      type: 'noul',
      instructions: 'Does the issue in `title` and `body` clearly belong to one of the repository type categories?',
      criteria: {
        true: 'The issue describes a recognizable bug, feature, chore, docs, performance, security, or tooling item',
        false: 'The issue is empty, gibberish, spam, or unclassifiable into any repository type category',
      },
    };
  } else if (typeLabels.length === 1) {
    const onlyType = typeLabels[0];
    questions.type_single = {
      type: 'noul',
      instructions: `Does the issue in \`title\` and \`body\` belong to the "${onlyType}" category?`,
      criteria: {
        true: JEV_TYPE_DESCRIPTIONS[onlyType] || `The issue fits "${onlyType}"`,
        false: `The issue does not fit "${onlyType}"`,
      },
    };
  }

  const areaMap = [];
  for (let i = 0; i < areaLabels.length; i++) {
    const label = areaLabels[i];
    const areaName = label.slice('area: '.length).trim();
    const id = `area__${i}`;
    areaMap.push({ id, label });
    questions[id] = {
      type: 'noul',
      instructions: `Does the issue in \`title\` and \`body\` primarily affect the "${areaName}" subsystem or area of the repository?`,
      criteria: {
        true: `The issue directly concerns code, behavior, UX, or workflows in the "${areaName}" area`,
        false: `The issue is primarily about other areas and only mentions "${areaName}" incidentally or not at all`,
      },
    };
  }

  questions.impact = {
    type: 'score',
    instructions: 'How high is the user or system impact of the issue in `title` and `body`?',
    criteria: [...JEV_SCORE_CRITERIA.impact],
  };
  questions.confidence = {
    type: 'score',
    instructions: 'How clear and well-specified are the problem and expected solution in `title` and `body`?',
    criteria: [...JEV_SCORE_CRITERIA.confidence],
  };
  questions.ease = {
    type: 'score',
    instructions: 'How small and easy to implement is the change described in `title`, `body`, and `files`?',
    criteria: [...JEV_SCORE_CRITERIA.ease],
  };
  questions.is_p0 = {
    type: 'noul',
    instructions: 'Is the issue in `title` and `body` an urgent P0 emergency requiring immediate stop-the-line action?',
    criteria: {
      true: 'Active security vulnerability, data loss, immediate crash on normal startup, or completely broken default workflow',
      false: 'Regular bug, feature request, chore, optimization, or issue with an acceptable workaround',
    },
  };

  const safeTitle = redactForInference(redactedTitle, extraTokens).slice(0, 300);
  let safeBody = redactForInference(redactedBody, extraTokens).slice(0, 6000);
  const safeFiles = (Array.isArray(repoContext?.files) ? repoContext.files : [])
    .slice(0, 120)
    .map((f) => redactForInference(f, extraTokens));
  let safeExcerpts = (Array.isArray(repoContext?.excerpts) ? repoContext.excerpts : []).map((ex) => ({
    path: redactForInference(ex?.path || '', extraTokens),
    content: redactForInference(ex?.content || '', extraTokens),
    truncated: Boolean(ex?.truncated),
  }));

  const buildBody = (bodyText, excerptsList) => ({
    model: safeModel,
    state: {
      repository: String(repo || ''),
      issue_number: Number(issueNumber) || 0,
      title: safeTitle,
      body: bodyText || '(empty)',
      ...(safeFiles.length > 0 ? { files: safeFiles } : {}),
      ...(excerptsList.length > 0 ? { excerpts: excerptsList } : {}),
    },
    questions,
  });

  let requestBody = buildBody(safeBody, safeExcerpts);
  let payload = JSON.stringify(requestBody);
  if (Buffer.byteLength(payload, 'utf8') > MAX_JEV_REQUEST_BYTES) {
    // Drop excerpts first, then trim body if still oversized
    safeExcerpts = [];
    requestBody = buildBody(safeBody, safeExcerpts);
    payload = JSON.stringify(requestBody);
  }
  if (Buffer.byteLength(payload, 'utf8') > MAX_JEV_REQUEST_BYTES) {
    const overhead = Buffer.byteLength(JSON.stringify(buildBody('', [])), 'utf8');
    const budget = Math.max(0, MAX_JEV_REQUEST_BYTES - overhead - 64);
    safeBody = Buffer.from(safeBody, 'utf8').subarray(0, budget).toString('utf8');
    requestBody = buildBody(safeBody, []);
    payload = JSON.stringify(requestBody);
  }
  if (Buffer.byteLength(payload, 'utf8') > MAX_JEV_REQUEST_BYTES) {
    throw new Error('Jev request payload exceeds size limit');
  }

  return {
    model: safeModel,
    requestBody,
    payload,
    typeLabels,
    areaMap,
  };
}

function parseScoreAnswer(answer, name) {
  if (!answer || answer.type !== 'score' || typeof answer.score !== 'number' || !Number.isFinite(answer.score)) {
    throw new Error(`Invalid Jev score answer for "${name}"`);
  }
  if (answer.score < 0 || answer.score > 4) {
    throw new Error(`Jev score out of range [0..4] for "${name}": ${answer.score}`);
  }
  const levelIdx = Math.min(4, Math.max(0, Math.round(answer.score)));
  const probs = answer.probabilities && typeof answer.probabilities === 'object' ? answer.probabilities : null;
  let selectedProb = null;
  if (probs && isValidProbability(probs[String(levelIdx)])) {
    selectedProb = probs[String(levelIdx)];
  } else if (isValidProbability(answer.confidence)) {
    selectedProb = answer.confidence;
  } else {
    throw new Error(`Jev score answer for "${name}" missing valid probability/confidence`);
  }
  return {
    value: levelIdx + 1,
    rawScore: answer.score,
    confidence: selectedProb,
  };
}

/**
 * Parse and validate a TypeSafe System One response into the normalized triage shape,
 * applying deterministic ICE & bug/Fuzz Monkey priority floors and computing whether the calibrated
 * confidence is high enough to act on (`confidenceThreshold`).
 */
export function parseJevTriageResponse(
  parsed,
  repoLabels = [],
  {
    typeLabels = null,
    areaMap = [],
    isFuzzMonkey = false,
    existingType = '',
    keepsType = false,
    triggerMode = 'opened',
    confidenceThreshold = DEFAULT_JEV_CONFIDENCE_THRESHOLD,
    borderlineLow = DEFAULT_JEV_BORDERLINE_LOW,
    areaThreshold = DEFAULT_JEV_AREA_THRESHOLD,
  } = {}
) {
  const answers = parsed?.answers;
  if (!answers || typeof answers !== 'object' || Array.isArray(answers)) {
    throw new Error('Jev response missing answers object');
  }

  const labelSet = new Set(repoLabels || []);
  const resolvedTypeLabels = Array.isArray(typeLabels)
    ? typeLabels
    : [...new Set((repoLabels || []).filter((l) => typeof l === 'string' && l.startsWith('type: ')))].sort();

  const dimensions = {};
  let type = '';
  let typeConfidence = 1;
  let typeBorderline = false;

  if (resolvedTypeLabels.length >= 2) {
    const typeAns = answers.type;
    if (!typeAns || typeAns.type !== 'choice' || typeof typeAns.choice !== 'string') {
      throw new Error('Invalid Jev choice answer for "type"');
    }
    const chosen = typeAns.choice.trim();
    const probs = typeAns.probabilities && typeof typeAns.probabilities === 'object' ? typeAns.probabilities : null;
    const rawProb =
      probs && isValidProbability(probs[chosen])
        ? probs[chosen]
        : isValidProbability(typeAns.confidence)
          ? typeAns.confidence
          : null;
    if (rawProb === null) {
      throw new Error('Jev choice answer for "type" missing valid probability/confidence');
    }
    type = chosen.startsWith('type: ') && labelSet.has(chosen) ? chosen : '';
    typeConfidence = rawProb;
    dimensions.type = roundCalibrated(typeConfidence);

    const hasTypeAns = answers.has_type;
    if (!hasTypeAns || hasTypeAns.type !== 'noul' || !isValidProbability(hasTypeAns.noul)) {
      throw new Error('Invalid Jev noul answer for "has_type"');
    }
    dimensions.hasType = roundCalibrated(hasTypeAns.noul);
    if (hasTypeAns.noul < confidenceThreshold) {
      typeBorderline = true;
    }
    if (!type) {
      typeBorderline = true;
    }
  } else if (resolvedTypeLabels.length === 1) {
    const singleAns = answers.type_single;
    if (!singleAns || singleAns.type !== 'noul' || !isValidProbability(singleAns.noul)) {
      throw new Error('Invalid Jev noul answer for "type_single"');
    }
    type = singleAns.noul >= confidenceThreshold ? resolvedTypeLabels[0] : '';
    typeConfidence = Math.max(singleAns.noul, 1 - singleAns.noul);
    dimensions.type = roundCalibrated(typeConfidence);
    if (singleAns.noul > borderlineLow && singleAns.noul < confidenceThreshold) {
      typeBorderline = true;
    }
  }

  const impactParsed = parseScoreAnswer(answers.impact, 'impact');
  const confidenceParsed = parseScoreAnswer(answers.confidence, 'confidence');
  const easeParsed = parseScoreAnswer(answers.ease, 'ease');
  dimensions.impact = roundCalibrated(impactParsed.confidence);
  dimensions.confidence = roundCalibrated(confidenceParsed.confidence);
  dimensions.ease = roundCalibrated(easeParsed.confidence);

  const p0Ans = answers.is_p0;
  if (!p0Ans || p0Ans.type !== 'noul' || !isValidProbability(p0Ans.noul)) {
    throw new Error('Invalid Jev noul answer for "is_p0"');
  }
  const isP0Borderline = p0Ans.noul > borderlineLow && p0Ans.noul < confidenceThreshold;
  const isP0 = p0Ans.noul >= confidenceThreshold;
  const isP0Certainty = isP0 ? p0Ans.noul : p0Ans.noul <= borderlineLow ? 1 - p0Ans.noul : Math.max(p0Ans.noul, 1 - p0Ans.noul);
  dimensions.isP0 = roundCalibrated(isP0Certainty);

  const matchedAreas = [];
  for (const entry of Array.isArray(areaMap) ? areaMap : []) {
    const ans = answers[entry.id];
    if (!ans) continue;
    if (ans.type !== 'noul' || !isValidProbability(ans.noul)) {
      throw new Error(`Invalid Jev noul answer for "${entry.id}"`);
    }
    if (ans.noul >= areaThreshold && entry.label.startsWith('area: ') && labelSet.has(entry.label)) {
      matchedAreas.push({ label: entry.label, prob: ans.noul });
    }
  }
  matchedAreas.sort((a, b) => b.prob - a.prob || a.label.localeCompare(b.label));
  const areas = matchedAreas.slice(0, 3).map((m) => m.label);

  const normalizedExistingType =
    typeof existingType === 'string' && existingType.trim().startsWith('type: ') ? existingType.trim() : '';
  const mode = String(triggerMode || 'opened').trim().toLowerCase();
  // The floor follows the type that stays on the issue. `keepsType`: a person decided it, even if it is none.
  let effectiveTypeForFloor = normalizedExistingType || type;
  if (keepsType) effectiveTypeForFloor = normalizedExistingType;
  else if (mode === 'command') effectiveTypeForFloor = type || normalizedExistingType;

  const ice = computeIcePriority({
    impact: impactParsed.value,
    confidence: confidenceParsed.value,
    ease: easeParsed.value,
    isP0,
    typeLabel: effectiveTypeForFloor,
    isFuzzMonkey: isFuzzMonkey === true,
  });

  const coreConfidences = [
    typeConfidence,
    impactParsed.confidence,
    confidenceParsed.confidence,
    easeParsed.confidence,
    isP0Certainty,
  ];
  if (resolvedTypeLabels.length >= 2) {
    coreConfidences.push(answers.has_type.noul);
  }
  const rawMinConfidence = Math.min(...coreConfidences);
  const calibratedConfidence = roundCalibrated(rawMinConfidence);
  const isBorderline =
    typeBorderline ||
    isP0Borderline ||
    (rawMinConfidence >= borderlineLow && rawMinConfidence < confidenceThreshold);
  const accepted = !typeBorderline && !isP0Borderline && rawMinConfidence >= confidenceThreshold;

  let rejectionReason = null;
  if (!accepted) {
    if (typeBorderline && !type) rejectionReason = 'unmatched-type';
    else if (isP0Borderline) rejectionReason = `borderline-is_p0 (${roundCalibrated(p0Ans.noul)})`;
    else if (rawMinConfidence < borderlineLow) rejectionReason = `low-confidence (${calibratedConfidence})`;
    else rejectionReason = `borderline-confidence (${calibratedConfidence} < ${confidenceThreshold})`;
  }

  return {
    triage: {
      type,
      areas,
      ...ice,
      summary: '',
      rootCauseHint: '',
      acceptanceCriteria: [],
    },
    calibratedConfidence,
    isBorderline,
    accepted,
    rejectionReason,
    dimensions,
  };
}

/**
 * Call TypeSafe Jev System One API (`POST https://api.typesafe.ai/v1/systemone`)
 * with strict redirect refusal, 10s timeout, and bounded streaming response reading.
 */
export async function callJevTriage({
  apiKey = '',
  payload = '',
  endpoint = JEV_API_ENDPOINT,
  timeoutMs = DEFAULT_JEV_TIMEOUT_MS,
  fetchImpl = fetch,
} = {}) {
  if (!apiKey) throw new Error('Missing TYPESAFE_API_KEY');
  if (typeof payload !== 'string' || !payload.trim()) throw new Error('Missing Jev request payload');
  if (Buffer.byteLength(payload, 'utf8') > MAX_JEV_REQUEST_BYTES) {
    throw new Error('Jev request payload exceeds size limit');
  }

  const startedAt = Date.now();
  const response = await fetchImpl(endpoint, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: payload,
  });

  if (!response.ok) {
    await response.body?.cancel?.();
    const err = new Error(`Jev API failed (${response.status})`);
    err.status = response.status;
    throw err;
  }

  let rawText = '';
  if (response.body && typeof response.body[Symbol.asyncIterator] === 'function') {
    const chunks = [];
    let bytes = 0;
    for await (const chunk of response.body) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytes += buf.length;
      if (bytes > MAX_JEV_RESPONSE_BYTES) {
        throw new Error('Jev response exceeds size limit');
      }
      chunks.push(buf);
    }
    rawText = Buffer.concat(chunks).toString('utf8');
  } else {
    rawText = await response.text();
    if (Buffer.byteLength(rawText, 'utf8') > MAX_JEV_RESPONSE_BYTES) {
      throw new Error('Jev response exceeds size limit');
    }
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Failed to parse Jev JSON response: ${err.message}`);
  }

  return {
    parsed,
    latencyMs: Math.max(0, Date.now() - startedAt),
  };
}

function appendStepSummary(markdown) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  try {
    fs.appendFileSync(summaryPath, `${markdown}\n`, 'utf8');
  } catch {
    // Best-effort step summary only
  }
}

/**
 * Say in the job summary and as an annotation that nothing was triaged, and why. `reason` is fixed
 * text; `detail` can hold text from the provider and goes to the log only, never into a file.
 * `warn` is for a provider that is set up but does not work, so that a dead key does not look like a
 * healthy run.
 */
function reportNoTriage(reason, { issueNumber = 0, detail = '', warn = false } = {}) {
  const subject = Number(issueNumber) > 0 ? `issue #${Number(issueNumber)}` : 'this sweep';
  const text = `No automatic triage for ${subject}: ${reason}`;
  appendStepSummary(
    `### AI triage\n\n${text}.\n\nNothing was changed. An issue with \`triage: needed\` keeps that label until a person sets priority and effort.`
  );
  const safeDetail = String(detail || '').replace(/\s+/g, ' ').trim().slice(0, 200);
  console.log(`::${warn ? 'warning' : 'notice'} title=AI triage::${text}${safeDetail ? ` (${safeDetail})` : ''}.`);
}

async function triageSingleIssue({
  token,
  repo,
  repoOwner,
  expectedIssueNumber,
  issue,
  jevMode = DEFAULT_JEV_MODE,
  jevModel = DEFAULT_JEV_MODEL,
  typesafeApiKey = '',
  jevTimeoutMs = DEFAULT_JEV_TIMEOUT_MS,
  jevConfidenceThreshold = DEFAULT_JEV_CONFIDENCE_THRESHOLD,
  triggerMode,
  labelMode,
  trustedLogins,
  repoDir,
  repoLabels,
  openMilestonesRaw,
  allComments,
  commentsTruncated,
}) {
  const issueNumber = Number(expectedIssueNumber ?? issue?.number);
  if (!isMatchingRepoIssue(issue, repo, issueNumber)) {
    console.log(
      `[ai-triage] Issue #${issueNumber} does not belong to ${repo} (transferred or mismatched); aborting updates.`
    );
    return false;
  }

  const issuePath = `/repos/${repo}/issues/${issueNumber}`;
  const redactedTitle = redactPersonalPaths(String(issue.title || '')).text;
  const redactedBody = redactPersonalPaths(String(issue.body || '')).text;
  const repoContext = buildRepoContext(repoDir, redactedBody);

  // A person who sets or removes one of these labels while the question is out has decided: leave it alone
  const labelsOf = (snapshot, prefix) =>
    (snapshot.labels || []).map((l) => (typeof l === 'string' ? l : l.name)).filter((l) => l.startsWith(prefix)).sort();
  const isDecided = (prefix, snapshot) => labelsOf(issue, prefix).join('\n') !== labelsOf(snapshot, prefix).join('\n');

  const evaluate = (answer, snapshot) =>
    parseJevTriageResponse(answer.parsed, repoLabels, {
      typeLabels: answer.jevReq.typeLabels,
      areaMap: answer.jevReq.areaMap,
      isFuzzMonkey: isFuzzMonkeyIssue(snapshot),
      existingType: labelsOf(snapshot, 'type: ')[0] || '',
      keepsType: isDecided('type: ', snapshot),
      triggerMode: labelMode,
      confidenceThreshold: jevConfidenceThreshold,
    });

  const startedAt = Date.now();
  let answer;
  let result;
  try {
    const jevReq = buildJevTriageRequest({
      repo,
      issueNumber,
      redactedTitle,
      redactedBody,
      repoLabels,
      repoContext,
      model: jevModel,
      apiKey: typesafeApiKey,
    });
    const { parsed, latencyMs } = await callJevTriage({
      apiKey: typesafeApiKey,
      payload: jevReq.payload,
      timeoutMs: jevTimeoutMs,
    });
    answer = { parsed, jevReq, latencyMs };
    result = evaluate(answer, issue);
  } catch (err) {
    const reason = err?.message || String(err);
    console.log(
      `[ai-triage][jev-${jevMode}] ${JSON.stringify({ issueNumber, accepted: false, reason, latencyMs: Date.now() - startedAt })}`
    );
    reportNoTriage('TypeSafe gave no usable answer; the job log says why', { issueNumber, detail: reason, warn: true });
    return false;
  }

  const logResult = () =>
    console.log(
      `[ai-triage][jev-${jevMode}] ${JSON.stringify({
        issueNumber,
        accepted: result.accepted,
        reason: result.rejectionReason,
        calibratedConfidence: result.calibratedConfidence,
        latencyMs: answer.latencyMs,
        type: result.triage.type,
        areas: result.triage.areas,
        priority: result.triage.priority,
        effort: result.triage.effort,
        ice: result.triage.ice,
      })}`
    );
  if (!result.accepted || jevMode === 'shadow') {
    logResult();
    reportNoTriage(
      result.accepted
        ? 'shadow mode only logs what TypeSafe would set'
        : 'the TypeSafe answer is not certain enough; the job log has the numbers',
      { issueNumber, detail: result.rejectionReason }
    );
    return false;
  }

  // Re-fetch issue snapshot before mutations so label/milestone/assignee changes stay accurate
  const freshIssue = await ghFetch(token, issuePath);
  if (!isMatchingRepoIssue(freshIssue, repo, issueNumber)) {
    console.log(
      `[ai-triage] Refetched issue #${issueNumber} no longer belongs to ${repo} (transferred); aborting updates.`
    );
    return false;
  }
  if (freshIssue.pull_request || String(freshIssue.state || '').toLowerCase() !== 'open') {
    console.log(`[ai-triage] Issue #${issueNumber} is no longer open; aborting updates.`);
    return false;
  }

  const isSameText = ['title', 'body'].every((key) => String(freshIssue[key] || '') === String(issue[key] || ''));
  if (!isSameText) {
    reportNoTriage('its title or body changed while TypeSafe judged the old text', { issueNumber });
    return false;
  }

  const existingLabels = (freshIssue.labels || []).map((l) => (typeof l === 'string' ? l : l.name));
  if (triggerMode === 'sweep' && !existingLabels.includes('triage: needed')) {
    console.log(`[ai-triage] Issue #${issueNumber} no longer has "triage: needed"; skipping sweep update.`);
    return false;
  }

  const fuzzMonkey = isFuzzMonkeyIssue(freshIssue);

  // Re-evaluate deterministic priority floors against the fresh issue snapshot
  result = evaluate(answer, freshIssue);
  logResult();
  const { triage } = result;

  const { toAdd, toRemove, finalLabels } = selectLabelsToApply({
    existingLabels,
    repoLabels,
    proposedType: isDecided('type: ', freshIssue) ? '' : triage.type,
    proposedAreas: triage.areas,
    priorityLabel: isDecided('priority: ', freshIssue) ? '' : triage.priority,
    effortLabel: isDecided('effort: ', freshIssue) ? '' : triage.effort,
    triggerMode: labelMode,
  });

  // Add new labels before removing stale ones so a transient POST failure never strips exclusive labels
  if (toAdd.length > 0) {
    await ghFetch(token, `${issuePath}/labels`, {
      method: 'POST',
      body: { labels: toAdd },
    });
  }

  for (const oldLabel of toRemove) {
    try {
      await ghFetch(token, `${issuePath}/labels/${encodeURIComponent(oldLabel)}`, { method: 'DELETE' });
    } catch (err) {
      if (err?.status !== 404) throw err;
    }
  }

  const effectiveType = finalLabels.find((l) => l.startsWith('type: ')) || (isDecided('type: ', freshIssue) ? 'none' : triage.type);
  const effectivePriority = finalLabels.find((l) => l.startsWith('priority: ')) || (isDecided('priority: ', freshIssue) ? 'priority: none' : triage.priority);
  const effectiveEffort = finalLabels.find((l) => l.startsWith('effort: ')) || (isDecided('effort: ', freshIssue) ? 'effort: none' : triage.effort);

  const chosenMilestone = selectMilestone({
    currentMilestone: freshIssue.milestone,
    openMilestones: openMilestonesRaw,
    typeLabel: effectiveType,
    priorityLabel: effectivePriority,
    isFuzzMonkey: fuzzMonkey,
  });

  if (chosenMilestone) {
    await ghFetch(token, issuePath, {
      method: 'PATCH',
      body: { milestone: chosenMilestone.number },
    });
  }

  // Assign issue to repo owner (or first TRUSTED_LOGINS entry for org repos) if unassigned
  if (Array.isArray(freshIssue.assignees) && freshIssue.assignees.length === 0) {
    const firstTrusted = [...trustedLogins][0] || '';
    const assigneeTarget =
      freshIssue.author_association === 'OWNER' &&
      String(freshIssue.user?.login || '').toLowerCase() === String(repoOwner || '').toLowerCase()
        ? repoOwner
        : firstTrusted || repoOwner;
    if (assigneeTarget) {
      try {
        await ghFetch(token, `${issuePath}/assignees`, {
          method: 'POST',
          body: { assignees: [assigneeTarget] },
        });
      } catch (err) {
        if (err?.status === 422) {
          console.log(`[ai-triage] Could not assign "${assigneeTarget}" on #${issueNumber} (422); skipped.`);
        } else {
          throw err;
        }
      }
    }
  }

  // Upsert attributed AI triage comment BEFORE removing `triage: needed` so failed comment writes remain retryable
  const commentBody = formatTriageComment({
    model: answer.jevReq.model,
    triage,
    effectiveType,
    effectivePriority,
    effectiveEffort,
    milestone: chosenMilestone || freshIssue.milestone || null,
  });

  const existingBotComment = allComments.find((c) => isAuthenticAiTriageComment(c)) || null;
  if (existingBotComment && existingBotComment.id) {
    if (String(existingBotComment.body || '').trim() !== commentBody.trim()) {
      await ghFetch(token, `/repos/${repo}/issues/comments/${existingBotComment.id}`, {
        method: 'PATCH',
        body: { body: commentBody },
      });
    }
  } else if (commentsTruncated) {
    console.log(`[ai-triage] Comment pagination reached limit on #${issueNumber}; skipping new comment to avoid duplicates.`);
  } else {
    await ghFetch(token, `/repos/${repo}/issues/${issueNumber}/comments`, {
      method: 'POST',
      body: { body: commentBody },
    });
  }

  // Remove `triage: needed` once priority + effort + (open milestone if repo has any) are satisfied
  const hasPriority = finalLabels.some((l) => l.startsWith('priority: '));
  const hasEffort = finalLabels.some((l) => l.startsWith('effort: '));
  const hasOpenMilestone = Boolean(
    chosenMilestone ||
      (freshIssue.milestone && String(freshIssue.milestone.state || 'open').toLowerCase() === 'open')
  );
  const milestoneSatisfied = openMilestonesRaw.length === 0 || hasOpenMilestone;

  if (hasPriority && hasEffort && milestoneSatisfied && finalLabels.includes('triage: needed')) {
    try {
      await ghFetch(token, `${issuePath}/labels/${encodeURIComponent('triage: needed')}`, { method: 'DELETE' });
    } catch (err) {
      if (err?.status !== 404) throw err;
    }
  }

  console.log(
    `[ai-triage] Triaged #${issueNumber}: type=${effectiveType || 'none'}, ${effectivePriority}, ${effectiveEffort}, ICE=${triage.ice}${triage.priorityFloorReason ? `, floor=${triage.priorityFloorReason}` : ''}.`
  );
  return true;
}

const isRateLimitError = (err) => Boolean(err?.isRateLimited || err?.status === 429);

/**
 * List every open `triage: needed` issue that a sweep may handle. An answer below the threshold
 * leaves no comment, so its issue comes up again in the next sweep. A random start keeps a few such
 * issues at the front from blocking all others. `limitError` is set when a rate limit cut the list off.
 */
async function listSweepCandidates({ token, repo, trustedLogins }) {
  const candidates = [];
  let limitError = null;
  let nextUrl = `/repos/${repo}/issues?state=open&labels=${encodeURIComponent('triage: needed')}&sort=created&direction=asc&per_page=100`;
  for (let page = 0; page < 50 && nextUrl; page++) {
    let result;
    try {
      result = await ghFetchWithHeaders(token, nextUrl);
    } catch (err) {
      if (!isRateLimitError(err)) throw err;
      limitError = err;
      break;
    }
    nextUrl = result.nextUrl;
    if (!Array.isArray(result.data)) continue;
    candidates.push(
      ...result.data.filter(
        (candidate) =>
          isMatchingRepoIssue(candidate, repo, candidate?.number) &&
          isAuthorizedTrigger({ issue: candidate, triggerMode: 'sweep', trustedLogins })
      )
    );
  }
  const start = Math.floor(Math.random() * candidates.length);
  return { candidates: [...candidates.slice(start), ...candidates.slice(0, start)], limitError };
}

function writeGithubOutputs(pairs) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const lines = Object.entries(pairs).map(([k, v]) => `${k}=${v}`);
  fs.appendFileSync(outPath, `${lines.join('\n')}\n`, 'utf8');
}

export async function runCli() {
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '';
  const repo = process.env.REPO || process.env.GITHUB_REPOSITORY || '';
  const rawIssueNumber = String(process.env.ISSUE_NUMBER || '').trim();
  const issueNumber = rawIssueNumber ? Number(rawIssueNumber) : 0;
  const jevMode = parseJevMode(process.env.AI_TRIAGE_JEV_MODE);
  const jevModel = validateJevModelId(process.env.JEV_MODEL || DEFAULT_JEV_MODEL);
  const typesafeApiKey = String(process.env.TYPESAFE_API_KEY || '').trim();
  const triggerMode = String(process.env.TRIGGER_MODE || 'opened').trim().toLowerCase();
  const commentId = parseOptionalCommentId(process.env.COMMENT_ID);
  const trustedLogins = parseTrustedLogins(process.env.TRUSTED_LOGINS || '');
  const repoDir = process.env.REPO_DIR || process.cwd();
  const sweepDiscoverOnly = String(process.env.SWEEP_DISCOVER_ONLY || '').trim() === '1';

  if (triggerMode !== 'opened' && triggerMode !== 'command' && triggerMode !== 'sweep') {
    throw new Error(`Invalid TRIGGER_MODE: "${triggerMode}" (expected "opened", "command", or "sweep")`);
  }
  if (!token || !repo || (triggerMode !== 'sweep' && (!Number.isInteger(issueNumber) || issueNumber <= 0))) {
    throw new Error(
      triggerMode === 'sweep'
        ? 'Missing required env vars: GITHUB_TOKEN, REPO'
        : 'Missing required env vars: GITHUB_TOKEN, REPO, ISSUE_NUMBER'
    );
  }
  if (triggerMode === 'sweep' && rawIssueNumber && (!Number.isInteger(issueNumber) || issueNumber < 0)) {
    throw new Error(`Invalid ISSUE_NUMBER for TRIGGER_MODE="sweep": "${rawIssueNumber}"`);
  }

  const [repoOwner] = repo.split('/');

  // The discovery job learns only whether a key exists, never the key itself.
  const hasTypesafeKey =
    Boolean(typesafeApiKey) || (sweepDiscoverOnly && process.env.TYPESAFE_KEY_PRESENT === 'true');
  if (jevMode === 'off' || !hasTypesafeKey) {
    if (sweepDiscoverOnly) writeGithubOutputs({ issues: '[]', has_issues: 'false' });
    reportNoTriage(
      `no model provider is set up (${jevMode === 'off' ? "`jev_mode` is 'off'" : 'the secret `typesafe_api_key` is empty'})`,
      { issueNumber }
    );
    return;
  }

  if (triggerMode === 'sweep' && issueNumber === 0) {
    const maxSweepIssues = parseMaxSweepIssues(process.env.MAX_SWEEP_ISSUES);
    if (sweepDiscoverOnly) {
      const { candidates, limitError: listError } = await listSweepCandidates({ token, repo, trustedLogins });
      let limitError = listError;
      const discovered = [];
      let checkedCount = 0;
      for (const candidate of candidates) {
        if (discovered.length >= maxSweepIssues) break;
        try {
          const { items: allComments, truncated: commentsTruncated } = await ghFetchPaginated(
            token,
            `/repos/${repo}/issues/${candidate.number}/comments?per_page=100`
          );
          checkedCount += 1;
          if (allComments.some((c) => isAuthenticAiTriageComment(c)) || commentsTruncated) continue;
          discovered.push(Number(candidate.number));
        } catch (err) {
          if (isRateLimitError(err)) {
            limitError = err;
            break;
          }
          if (err?.status !== 404) throw err;
          checkedCount += 1;
        }
      }
      if (limitError) {
        if (checkedCount === 0) {
          throw new Error(`Sweep discovery checked no issue because of a rate limit: ${limitError?.message || limitError}`);
        }
        const text = `A rate limit cut the sweep discovery off after ${checkedCount} checked issue(s); the next sweep covers the rest`;
        appendStepSummary(`### AI triage\n\n${text}.`);
        console.log(`::warning title=AI triage::${text}.`);
      }

      writeGithubOutputs({
        issues: JSON.stringify(discovered),
        has_issues: discovered.length > 0 ? 'true' : 'false',
      });
      console.log(
        `[ai-triage] Sweep discovery complete: discovered=${JSON.stringify(discovered)}, skipped=${checkedCount - discovered.length}, max=${maxSweepIssues}.`
      );
      return;
    }

    const [{ items: labelsRaw }, { items: openMilestonesRaw }] = await Promise.all([
      ghFetchPaginated(token, `/repos/${repo}/labels?per_page=100`),
      ghFetchPaginated(token, `/repos/${repo}/milestones?state=open&per_page=100`),
    ]);
    const repoLabels = labelsRaw.map((l) => l.name);

    let attemptedCount = 0;
    let triagedCount = 0;
    let skippedCount = 0;
    const failures = [];

    const { candidates, limitError } = await listSweepCandidates({ token, repo, trustedLogins });
    if (limitError) {
      failures.push(`list: ${limitError?.message || limitError}`);
      console.error('[ai-triage] Rate limited while listing sweep candidates; stopping.');
    }

    for (const candidate of candidates) {
      if (attemptedCount >= maxSweepIssues || limitError) break;
      const candidateNum = Number(candidate.number);
      try {
        const { items: allComments, truncated: commentsTruncated } = await ghFetchPaginated(
          token,
          `/repos/${repo}/issues/${candidateNum}/comments?per_page=100`
        );
        if (allComments.some((c) => isAuthenticAiTriageComment(c))) {
          skippedCount += 1;
          console.log(`[ai-triage] Sweep skipping #${candidateNum} (already has authentic AI triage comment).`);
          continue;
        }
        if (commentsTruncated) {
          skippedCount += 1;
          console.log(`[ai-triage] Sweep skipping #${candidateNum} (comment pagination reached limit).`);
          continue;
        }

        // Refresh issue immediately before inference so stale titles/bodies or removed `triage: needed` are not sent
        const currentIssue = await ghFetch(token, `/repos/${repo}/issues/${candidateNum}`);
        if (
          !isMatchingRepoIssue(currentIssue, repo, candidateNum) ||
          !isAuthorizedTrigger({ issue: currentIssue, triggerMode: 'sweep', trustedLogins })
        ) {
          skippedCount += 1;
          console.log(`[ai-triage] Sweep skipping #${candidateNum} (no longer eligible after refresh).`);
          continue;
        }
        const currentLabels = (currentIssue.labels || []).map((l) => (typeof l === 'string' ? l : l.name));
        if (!currentLabels.includes('triage: needed')) {
          skippedCount += 1;
          console.log(`[ai-triage] Sweep skipping #${candidateNum} ("triage: needed" already removed).`);
          continue;
        }

        // Count every inference attempt against maxSweepIssues so repeated failures cannot exceed quota
        attemptedCount += 1;
        const triaged = await triageSingleIssue({
          token,
          repo,
          repoOwner,
          expectedIssueNumber: candidateNum,
          issue: currentIssue,
          jevMode,
          jevModel,
          typesafeApiKey,
          triggerMode: 'sweep',
          labelMode: 'opened',
          trustedLogins,
          repoDir,
          repoLabels,
          openMilestonesRaw,
          allComments,
          commentsTruncated,
        });
        if (triaged) triagedCount += 1;
        else skippedCount += 1;
      } catch (err) {
        failures.push(`#${candidateNum}: ${err?.message || err}`);
        console.error(`[ai-triage] Sweep failed on #${candidateNum}: ${err?.message || err}`);
        if (isRateLimitError(err)) {
          console.error('[ai-triage] Rate limited; stopping remaining sweep candidates.');
          break;
        }
      }
    }

    console.log(
      `[ai-triage] Sweep complete: attempted=${attemptedCount}, triaged=${triagedCount}, skipped=${skippedCount}, failed=${failures.length}, max=${maxSweepIssues}.`
    );
    if (failures.length > 0) {
      throw new Error(`Sweep encountered ${failures.length} failure(s): ${failures.join('; ')}`);
    }
    return;
  }

  const issuePath = `/repos/${repo}/issues/${issueNumber}`;
  const issue = await ghFetch(token, issuePath);
  if (!isMatchingRepoIssue(issue, repo, issueNumber)) {
    console.log(`[ai-triage] Issue #${issueNumber} does not belong to ${repo} (transferred); skipping.`);
    return;
  }

  let triggerComment = null;
  if (triggerMode === 'command' && commentId !== null) {
    try {
      triggerComment = await ghFetch(token, `/repos/${repo}/issues/comments/${commentId}`);
    } catch (err) {
      if (err?.status === 404) {
        console.log(`[ai-triage] Trigger comment ${commentId} not found (404); skipping.`);
        return;
      }
      throw err;
    }
  }

  if (!isAuthorizedTrigger({ issue, triggerMode, trustedLogins, triggerComment })) {
    console.log(
      `[ai-triage] Skipping #${issueNumber} (state=${issue.state}, pr=${Boolean(issue.pull_request)}, mode=${triggerMode}, assoc=${issue.author_association}).`
    );
    return;
  }

  if (triggerMode === 'sweep') {
    const issueLabels = (issue.labels || []).map((l) => (typeof l === 'string' ? l : l.name));
    if (!issueLabels.includes('triage: needed')) {
      console.log(`[ai-triage] Sweep skipping #${issueNumber} ("triage: needed" already removed).`);
      return;
    }
  }

  const [{ items: labelsRaw }, { items: openMilestonesRaw }, { items: allComments, truncated: commentsTruncated }] =
    await Promise.all([
      ghFetchPaginated(token, `/repos/${repo}/labels?per_page=100`),
      ghFetchPaginated(token, `/repos/${repo}/milestones?state=open&per_page=100`),
      ghFetchPaginated(token, `/repos/${repo}/issues/${issueNumber}/comments?per_page=100`),
    ]);

  if (triggerMode === 'sweep') {
    if (allComments.some((c) => isAuthenticAiTriageComment(c))) {
      console.log(`[ai-triage] Sweep skipping #${issueNumber} (already has authentic AI triage comment).`);
      return;
    }
    if (commentsTruncated) {
      console.log(`[ai-triage] Sweep skipping #${issueNumber} (comment pagination reached limit).`);
      return;
    }
  }

  const repoLabels = labelsRaw.map((l) => l.name);
  await triageSingleIssue({
    token,
    repo,
    repoOwner,
    expectedIssueNumber: issueNumber,
    issue,
    jevMode,
    jevModel,
    typesafeApiKey,
    triggerMode,
    labelMode: triggerMode === 'sweep' ? 'opened' : triggerMode,
    trustedLogins,
    repoDir,
    repoLabels,
    openMilestonesRaw,
    allComments,
    commentsTruncated,
  });
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isDirectRun) {
  runCli().catch((err) => {
    console.error(`[ai-triage] Error: ${err?.stack || err?.message || err}`);
    process.exit(1);
  });
}
