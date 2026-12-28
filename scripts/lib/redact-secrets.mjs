/**
 * The one redactor for everything that leaves for a model provider, used by `ai-triage.mjs` and
 * `pr-lifecycle-ac.mjs`. It is a safety net for common formats and no guarantee.
 */

import { redactPersonalPaths } from '../issue-hygiene.mjs';

const SECRET_REDACTION_PATTERNS = [
  // A block without its end is redacted up to the end of the text, one without its start from the beginning.
  // OpenPGP writes `PRIVATE KEY BLOCK`.
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/g,
  /^[\s\S]*-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bsk-(?:proj-|ant-[a-z0-9-]+-)?[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi,
  // A closed quoted value ends at its quote. Any other value can hold every character, so its whole line goes.
  /((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|secret[_-]?key)["']?\s*[:=]\s*)(?:(?:\[REDACTED\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*')(?=[\s,;)}\]]|$)|[^\r\n]+)/gi,
];

/**
 * Redact personal OS home paths, the given workflow tokens, and common secret and credential patterns.
 *
 * @param {unknown} text
 * @param {readonly unknown[]} [extraTokens]
 * @returns {string}
 */
export function redactForInference(text, extraTokens = []) {
  let out = redactPersonalPaths(String(text || '')).text;
  for (const token of extraTokens) {
    if (typeof token === 'string' && token.length >= 6) out = out.split(token).join('[REDACTED]');
  }
  for (const re of SECRET_REDACTION_PATTERNS) {
    out = out.replace(re, (match, prefix) => (typeof prefix === 'string' ? `${prefix}[REDACTED]` : '[REDACTED]'));
  }
  return out;
}
