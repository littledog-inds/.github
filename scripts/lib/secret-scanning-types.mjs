// Shared GitHub Secret Scanning generic/non-provider pattern catalog and alert deduplication (#1006).
// GitHub's GET /repos/{owner}/{repo}/secret-scanning/alerts omits generic (non-provider) and
// AI-detected password patterns unless `secret_type` is queried explicitly.
// Keep aligned with:
// https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns

/** @type {readonly string[]} */
export const GENERIC_SECRET_SCANNING_TYPES = Object.freeze([
  'ec_private_key',
  'generic_private_key',
  'http_basic_authentication_header',
  'http_bearer_authentication_header',
  'mongodb_connection_string',
  'mysql_connection_url',
  'openssh_private_key',
  'pgp_private_key',
  'postgres_connection_string',
  'rsa_private_key',
  'password',
]);

export const GENERIC_SECRET_SCANNING_TYPES_QUERY = GENERIC_SECRET_SCANNING_TYPES.join(',');

/**
 * Deduplicate secret-scanning alerts merged from default provider and explicit generic queries.
 * Deduplicates by alert `number` (primary GitHub key), falling back to `url`/`html_url` if
 * `number` is absent, and preserving unkeyed alerts fail-closed so none are silently dropped.
 *
 * @template T
 * @param {readonly T[]} alerts
 * @returns {T[]}
 */
export function dedupeSecretScanningAlerts(alerts) {
  if (!Array.isArray(alerts) || alerts.length === 0) return [];
  const seen = new Set();
  const deduped = [];
  for (const alert of alerts) {
    if (!alert || typeof alert !== 'object') {
      deduped.push(alert);
      continue;
    }
    const record = /** @type {{ number?: unknown, url?: unknown, html_url?: unknown }} */ (alert);
    let key = null;
    if (typeof record.number === 'number' && Number.isFinite(record.number)) {
      key = `num:${record.number}`;
    } else if (typeof record.number === 'string' && record.number.trim() !== '') {
      const trimmed = record.number.trim();
      key = /^\d+$/.test(trimmed) ? `num:${Number(trimmed)}` : `num:${trimmed}`;
    } else {
      const rawUrl = record.url || record.html_url;
      if (typeof rawUrl === 'string' && rawUrl.trim() !== '') {
        key = `url:${rawUrl.trim()}`;
      }
    }
    if (key !== null) {
      if (seen.has(key)) continue;
      seen.add(key);
    }
    deduped.push(alert);
  }
  return deduped;
}
