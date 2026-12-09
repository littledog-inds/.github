import test from 'node:test';
import assert from 'node:assert/strict';
import {
  HYGIENE_MARKER,
  redactPersonalPaths,
  isAutoSubmittedBugReport,
  inferAreaLabelsFromDiagnostics,
  findLikelyDuplicateIssues,
  parseOptionalCommentId,
  isAuthenticBotHygieneComment,
  parseTrustedLogins,
  isAuthorizedMaintainer,
} from '../scripts/issue-hygiene.mjs';

test('redactPersonalPaths redacts Unicode/spaced Windows profiles, macOS, Linux/WSL, and preserves URLs, backticks, and shared dirs', () => {
  const input = [
    'macOS: `/Users/alice/.local/bin/hm`',
    'Linux: /home/bob/.config/harness-mgr/config.json',
    'WSL mount: /mnt/c/Users/carol/AppData/Roaming/npm',
    'Windows space: C:\\Users\\Jane Smith\\logs\\hm.log',
    'Windows Unicode: C:\\Users\\Renée\\AppData\\Local\\opencode2',
    'Slash Win: C:/Users/eve/.claude/settings.json and "C:/Users/Jane Smith/AppData/Local" and C:\\Users\\O\'Brien\\logs\\a.txt',
    'Extended Win: \\\\?\\C:\\Users\\alice\\AppData\\file',
    'Shell cmd: cd C:\\Users\\amy && node scripts/repro.mjs',
    'Backtick cmd: `/home/alice && npm test` and `C:/Users/amy && node scripts/repro.mjs`',
    'Prose Win: Expected C:/Users/amy but src/file failed.',
    'POSIX apostrophe: /home/o\'brien/app',
    'File URLs: at file:///home/alice/project/index.mjs:1:1 and file:///C:/Users/Alice/app.mjs:2:3',
    'Quoted POSIX: "/home/Jane Smith/log" and "/Users/Jane Smith/bin"',
    'Quoted error msg: Error: "/home/alice does not exist or is not writable"',
    'Quoted Win ampersand: "C:\\Users\\Alex & Sam\\logs"',
    'Markdown bold: **/Users/alice/app** and **C:\\Users\\bob\\bin**',
    'Quoted Win root: "C:/Users/Jane Smith" and "/mnt/c/Users/Jane Smith"',
    'Prose with slash: copied C:/Users/amy to /tmp/out and /mnt/c/Users/dan to /var/log',
    'URL preserved: https://example.com/home/alice/guide, http://[::1]/?next=/home/alice/dashboard, https://example.com/search?tags[]=1&path=/home/alice/log, https://example.org/O\'Brien?next=/home/alice, https://en.wikipedia.org/wiki/Foo_(bar)/Users/bob',
    'Shared preserved: `/Users/<user>/bin` /Users/Shared/tool C:\\Users\\Public\\docs C:/Users/Public/docs C:/Users/All Users/Documents C:\\Users\\Default User\\AppData /mnt/c/Users/All Users/Documents',
    'Non-exempt prefix: C:\\Users\\Default User Smith\\log',
  ].join('\n');

  const res = redactPersonalPaths(input);
  assert.equal(res.changed, true);
  assert.doesNotMatch(res.text, /Jane Smith|Alex & Sam|C:\\Users\\O'Brien|o'brien|Renée|carol|eve|\/amy\b|\\amy\b|\/dan\b|file:\/\/\/home\/alice|file:\/\/\/C:\/Users\/Alice|\\\\\?\\C:\\Users\\alice|Default User Smith|\*\*\/Users\/alice/);
  assert.match(res.text, /`\/Users\/<user>\/\.local\/bin\/hm`/);
  assert.match(res.text, /\/home\/<user>\/\.config\/harness-mgr\/config\.json/);
  assert.match(res.text, /\/mnt\/c\/Users\/<user>\/AppData\/Roaming\/npm/);
  assert.match(res.text, /C:\\Users\\<user>\\logs\\hm\.log/);
  assert.match(res.text, /C:\\Users\\<user>\\AppData\\Local\\opencode2/);
  assert.match(res.text, /C:\/Users\/<user>\/\.claude\/settings\.json and "C:\/Users\/<user>\/AppData\/Local" and C:\\Users\\<user>\\logs\\a\.txt/);
  assert.match(res.text, /\\\\\?\\C:\\Users\\<user>\\AppData\\file/);
  assert.match(res.text, /cd C:\\Users\\<user> && node scripts\/repro\.mjs/);
  assert.match(res.text, /`\/home\/<user> && npm test` and `C:\/Users\/<user> && node scripts\/repro\.mjs`/);
  assert.match(res.text, /Expected C:\/Users\/<user> but src\/file failed\./);
  assert.match(res.text, /POSIX apostrophe: \/home\/<user>\/app/);
  assert.match(res.text, /at file:\/\/\/home\/<user>\/project\/index\.mjs:1:1 and file:\/\/\/C:\/Users\/<user>\/app\.mjs:2:3/);
  assert.match(res.text, /"\/home\/<user>\/log" and "\/Users\/<user>\/bin"/);
  assert.match(res.text, /Error: "\/home\/<user> does not exist or is not writable"/);
  assert.match(res.text, /"C:\\Users\\<user>\\logs"/);
  assert.match(res.text, /\*\*\/Users\/<user>\/app\*\* and \*\*C:\\Users\\<user>\\bin\*\*/);
  assert.match(res.text, /"C:\/Users\/<user>" and "\/mnt\/c\/Users\/<user>"/);
  assert.match(res.text, /copied C:\/Users\/<user> to \/tmp\/out and \/mnt\/c\/Users\/<user> to \/var\/log/);
  assert.match(res.text, /C:\\Users\\<user>\\log/);
  assert.match(res.text, /https:\/\/example\.com\/home\/alice\/guide/);
  assert.match(res.text, /http:\/\/\[::1\]\/\?next=\/home\/alice\/dashboard/);
  assert.match(res.text, /https:\/\/example\.com\/search\?tags\[\]=1&path=\/home\/alice\/log/);
  assert.match(res.text, /https:\/\/example\.org\/O'Brien\?next=\/home\/alice/);
  assert.match(res.text, /https:\/\/en\.wikipedia\.org\/wiki\/Foo_\(bar\)\/Users\/bob/);
  assert.match(res.text, /\/Users\/Shared\/tool/);
  assert.match(res.text, /C:\\Users\\Public\\docs/);
  assert.match(res.text, /C:\/Users\/Public\/docs/);
  assert.match(res.text, /C:\/Users\/All Users\/Documents/);
  assert.match(res.text, /C:\\Users\\Default User\\AppData/);
  assert.match(res.text, /\/mnt\/c\/Users\/All Users\/Documents/);

  // Idempotent on second pass
  const again = redactPersonalPaths(res.text);
  assert.equal(again.changed, false);
});

test('isAutoSubmittedBugReport detects hm bug-report stubs and ignores normal feature issues', () => {
  assert.equal(isAutoSubmittedBugReport('Bug report (hm v2.9.1)', ''), true);
  assert.equal(isAutoSubmittedBugReport('Bug: Updating OpenCode (succeeded (exit code 0))', ''), true);
  assert.equal(
    isAutoSubmittedBugReport('Custom title', '### Diagnostic Snapshot\n- **Environment GUID:** `abc`'),
    true
  );
  assert.equal(isAutoSubmittedBugReport('feat(cli): add quiet mode', 'Normal feature description'), false);
});

test('inferAreaLabelsFromDiagnostics maps OS, standalone CLI flags, and domain signals strictly to existing repo labels', () => {
  const repoLabels = ['area: macos', 'area: windows', 'area: wsl', 'area: installer', 'area: cli', 'area: tui'];
  const macLabels = inferAreaLabelsFromDiagnostics({
    title: 'Bug report (hm v2.9.1)',
    body: '- **OS / Platform:** darwin (arm64) - macOS 27.2.0',
    commentsText: 'npm install -g harness-mgr -> npm error code EEXIST',
    repoLabels,
  });
  assert.deepEqual(macLabels, ['area: macos', 'area: installer']);

  const cliFlagLabels = inferAreaLabelsFromDiagnostics({
    title: 'Flag output broken',
    body: 'Ran hm status --json and --ascii',
    repoLabels,
  });
  assert.deepEqual(cliFlagLabels, ['area: cli']);
});

test('findLikelyDuplicateIssues returns issue numbers only without republishing untrusted titles', () => {
  const dupes = findLikelyDuplicateIssues({
    issueNumber: 370,
    title: 'npm install fails with EEXIST on macOS ~/.local/bin/hm',
    body: 'Global npm prefix collides with standalone hm launcher on macOS.',
    openIssues: [
      { number: 370, title: 'npm install fails with EEXIST on macOS ~/.local/bin/hm' },
      { number: 367, title: 'fix(installer,macos): handle EEXIST when npm global prefix collides with standalone hm install' },
      { number: 368, title: 'PR copy of EEXIST macOS', pull_request: {} },
      { number: 200, title: 'feat(tui): add rainbow theme' },
    ],
  });
  assert.equal(dupes.length, 1);
  assert.equal(dupes[0].number, 367);
  assert.equal('title' in dupes[0], false);
});

test('parseOptionalCommentId and isAuthenticBotHygieneComment enforce strict validation & bot identity', () => {
  assert.equal(parseOptionalCommentId(''), null);
  assert.equal(parseOptionalCommentId(undefined), null);
  assert.equal(parseOptionalCommentId('123456'), 123456);
  assert.throws(() => parseOptionalCommentId('abc'), /Invalid COMMENT_ID/);
  assert.throws(() => parseOptionalCommentId('0'), /Invalid COMMENT_ID/);
  assert.throws(() => parseOptionalCommentId('-5'), /Invalid COMMENT_ID/);

  assert.equal(
    isAuthenticBotHygieneComment({ user: { login: 'github-actions[bot]' }, body: `${HYGIENE_MARKER}\n**Automated**` }),
    true
  );
  assert.equal(
    isAuthenticBotHygieneComment({ user: { login: 'random-user' }, body: `${HYGIENE_MARKER}\nspoofed` }),
    false
  );
  assert.equal(
    isAuthenticBotHygieneComment({ user: { login: 'github-actions[bot]' }, body: `quoted:\n> ${HYGIENE_MARKER}` }),
    false
  );
});

test('parseTrustedLogins and isAuthorizedMaintainer recognize OWNER and configured org MEMBER admins only', () => {
  const trusted = parseTrustedLogins('Ookla-Ariel-Ride, invalid login!, second-admin');
  assert.deepEqual([...trusted], ['ookla-ariel-ride', 'second-admin']);
  assert.equal(isAuthorizedMaintainer({ author_association: 'OWNER', user: { login: 'anyone' } }, new Set()), true);
  assert.equal(
    isAuthorizedMaintainer({ author_association: 'MEMBER', user: { login: 'ookla-ariel-ride' } }, trusted),
    true
  );
  assert.equal(
    isAuthorizedMaintainer({ author_association: 'MEMBER', user: { login: 'untrusted-member' } }, trusted),
    false
  );
  assert.equal(
    isAuthorizedMaintainer({ author_association: 'CONTRIBUTOR', user: { login: 'ookla-ariel-ride' } }, trusted),
    false
  );
});
