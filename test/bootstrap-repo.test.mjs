import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BASELINE_GITIGNORE = path.join(REPO_ROOT, '.gitignore');
const BOOTSTRAP_SH = path.join(REPO_ROOT, 'scripts', 'bootstrap-repo.sh');
const BOOTSTRAP_PS1 = path.join(REPO_ROOT, 'scripts', 'bootstrap-repo.ps1');

const DEFAULT_FAKE_SHA = '0123456789abcdef0123456789abcdef01234567';
const ALT_PIN_SHA = 'fedcba9876543210fedcba9876543210fedcba98';
const EXPECTED_WORKFLOW_SUITE = [
  { file: 'triage.yml', reusable: 'triage-reusable.yml', needsHelperRef: false },
  { file: 'issue-hygiene.yml', reusable: 'issue-hygiene-reusable.yml', needsHelperRef: true },
  { file: 'ai-triage.yml', reusable: 'ai-triage-reusable.yml', needsHelperRef: true },
  { file: 'pr-milestone-sync.yml', reusable: 'pr-milestone-sync-reusable.yml', needsHelperRef: true },
  { file: 'pr-ac-gate.yml', reusable: 'pr-ac-gate-reusable.yml', needsHelperRef: true },
  { file: 'pr-ac-checkoff.yml', reusable: 'pr-ac-checkoff-reusable.yml', needsHelperRef: true },
  { file: 'secrets.yml', reusable: 'secrets-reusable.yml', needsHelperRef: false },
  { file: 'actionlint.yml', reusable: 'actionlint-reusable.yml', needsHelperRef: false },
  { file: 'zizmor.yml', reusable: 'zizmor-reusable.yml', needsHelperRef: false },
];

function gitEnv(emptyConfigPath) {
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: emptyConfigPath,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_TERMINAL_PROMPT: '0',
  };
  delete env.GIT_DIR;
  delete env.GIT_WORK_TREE;
  delete env.GIT_INDEX_FILE;
  delete env.GIT_COMMON_DIR;
  return env;
}

function runRepoGit(cwd, args, input) {
  return spawnSync('git', args, {
    cwd,
    input,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
}

function runGit(cwd, args, emptyConfigPath, input) {
  return spawnSync('git', ['-c', 'core.excludesfile=', ...args], {
    cwd,
    input,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    env: gitEnv(emptyConfigPath),
  });
}

function resolveBashPath() {
  if (process.platform === 'win32') {
    const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
    if (fs.existsSync(gitBash)) return gitBash;
  }
  return 'bash';
}

function hasSystemJq(bashPath) {
  const probe = spawnSync(bashPath, ['-c', 'command -v jq'], {
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
  });
  return probe.status === 0;
}

function createFakeGhDir() {
  const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'org-bootstrap-gh-'));
  const ghLog = path.join(binDir, 'gh.log');
  const ghSh = path.join(binDir, 'gh');
  fs.writeFileSync(
    ghSh,
    [
      '#!/bin/sh',
      'if [ -n "${FAKE_GH_LOG:-}" ]; then printf "%s\\n" "$*" >> "$FAKE_GH_LOG"; fi',
      'if [ "$1" = "api" ]; then',
      `  printf "%s\\n" "${DEFAULT_FAKE_SHA}"`,
      '  exit 0',
      'fi',
      'exit 0',
      '',
    ].join('\n'),
    { mode: 0o755 }
  );
  if (process.platform === 'win32') {
    fs.writeFileSync(
      path.join(binDir, 'gh.cmd'),
      `@echo off\r\nif defined FAKE_GH_LOG echo %*>>"%FAKE_GH_LOG%"\r\nif "%1"=="api" (echo ${DEFAULT_FAKE_SHA} & exit /b 0)\r\nexit /b 0\r\n`,
      'utf8'
    );
  }

  const bashPath = resolveBashPath();
  if (!hasSystemJq(bashPath)) {
    // Minimal jq shim for Windows Git Bash environments without jq installed.
    const jqJs = path.join(binDir, 'jq-shim.mjs');
    fs.writeFileSync(
      jqJs,
      [
        'import fs from "node:fs";',
        'const args = process.argv.slice(2);',
        'let raw = false, compact = false;',
        'const rest = [];',
        'for (const a of args) {',
        '  if (a === "-r") raw = true;',
        '  else if (a === "-c") compact = true;',
        '  else rest.push(a);',
        '}',
        'const expr = rest[0] || ".";',
        'const file = rest[1];',
        'const text = file ? fs.readFileSync(file, "utf8") : fs.readFileSync(0, "utf8");',
        'const data = JSON.parse(text);',
        'if (expr === ".[]") {',
        '  for (const item of data) console.log(JSON.stringify(item));',
        '} else if (expr === ".[] | [.name, .color, .description] | @tsv") {',
        '  for (const item of data) console.log([item.name, item.color, item.description].join("\\t"));',
        '} else if (/^\\.([A-Za-z0-9_]+)$/.test(expr)) {',
        '  const key = expr.slice(1);',
        '  const val = data[key];',
        '  console.log(raw ? String(val ?? "") : JSON.stringify(val));',
        '} else {',
        '  process.exit(2);',
        '}',
        '',
      ].join('\n'),
      'utf8'
    );
    const nodePosix = process.execPath.replace(/\\/g, '/');
    const jqJsPosix = jqJs.replace(/\\/g, '/');
    fs.writeFileSync(
      path.join(binDir, 'jq'),
      `#!/bin/sh\nexec "${nodePosix}" "${jqJsPosix}" "$@"\n`,
      { mode: 0o755 }
    );
  }

  return { binDir, ghLog };
}

function runBootstrapSh(args, fakeBinDir, extraEnv = {}) {
  const bashPath = resolveBashPath();
  return spawnSync(bashPath, [BOOTSTRAP_SH, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    env: {
      ...process.env,
      PATH: `${fakeBinDir}${path.delimiter}${process.env.PATH || ''}`,
      ...extraEnv,
    },
  });
}

function hasPwsh() {
  const probe = spawnSync('pwsh', ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.ToString()'], {
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
  });
  return probe.status === 0;
}

function runBootstrapPs1(args, fakeBinDir, extraEnv = {}) {
  return spawnSync('pwsh', ['-NoProfile', '-File', BOOTSTRAP_PS1, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    env: {
      ...process.env,
      PATH: `${fakeBinDir}${path.delimiter}${process.env.PATH || ''}`,
      ...extraEnv,
    },
  });
}

function readOptionalUtf8(filePath) {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    if (err?.code === 'ENOENT') return '';
    throw err;
  }
}

function assertValidCallerSuite(suiteDir, expectedSha) {
  const actualFiles = fs.readdirSync(suiteDir).sort();
  assert.deepEqual(
    actualFiles,
    EXPECTED_WORKFLOW_SUITE.map((w) => w.file).sort(),
    'scaffolded directory must contain the exact standard caller workflow suite'
  );

  for (const spec of EXPECTED_WORKFLOW_SUITE) {
    const filePath = path.join(suiteDir, spec.file);
    const bytes = fs.readFileSync(filePath);
    assert.ok(!(bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf), `${spec.file}: must not have UTF-8 BOM`);
    const text = bytes.toString('utf8');
    assert.equal(text.includes('\r'), false, `${spec.file}: must use LF line endings`);
    assert.ok(text.endsWith('\n'), `${spec.file}: must end with trailing newline`);
    assert.ok(!text.includes('__PINNED_SHA__'), `${spec.file}: must substitute pinned SHA placeholder`);
    assert.doesNotMatch(text, /secrets:\s*inherit/, `${spec.file}: must never use secrets: inherit`);
    assert.ok(
      text.includes(`uses: littledog-inds/.github/.github/workflows/${spec.reusable}@${expectedSha} # main`),
      `${spec.file}: must call SHA-pinned ${spec.reusable}@${expectedSha}`
    );
    if (spec.needsHelperRef) {
      assert.ok(text.includes(`helper_ref: '${expectedSha}'`), `${spec.file}: must pass pinned helper_ref`);
    }
    if (spec.file === 'secrets.yml') {
      assert.doesNotMatch(text, /^concurrency:/m, 'secrets.yml caller must rely on reusable job-level concurrency after base-change filter');
    }
    if (spec.file === 'zizmor.yml') {
      assert.match(text, /security-events:\s*write/, `${spec.file}: must grant the right that the default SARIF upload needs`);
    }
    if (spec.file === 'ai-triage.yml') {
      const modes = [...text.matchAll(/^ {6}jev_mode: (.*)$/gm)].map((m) => m[1]);
      const byVariable = "${{ vars.AI_TRIAGE_JEV_MODE || 'off' }}";
      assert.deepEqual(modes, [byVariable, byVariable], `${spec.file}: TypeSafe must stay off until the repository turns it on`);
    }
    if (spec.file === 'pr-ac-gate.yml') {
      assert.doesNotMatch(text, /^ {6}(?:checks|statuses):/m, `${spec.file}: must not grant rights that the gate no longer uses`);
    }
    // Verify EVERY calling job's effective permissions (job-level override OR workflow-level default)
    // grant the max permission level required across all jobs in the local reusable workflow.
    const reusablePath = path.join(REPO_ROOT, '.github', 'workflows', spec.reusable);
    assert.equal(fs.existsSync(reusablePath), true, `${spec.file}: referenced reusable workflow ${spec.reusable} must exist`);
    {
      const reusableText = fs.readFileSync(reusablePath, 'utf8');
      const permRank = { none: 0, read: 1, write: 2 };
      const parsePermMap = (body) => {
        const map = new Map();
        for (const m of body.matchAll(/^[ \t]+([a-z-]+):\s*(read|write|none)/gm)) {
          map.set(m[1], m[2]);
        }
        return map;
      };
      const extractWorkflowPerms = (yml) => {
        const block = yml.match(/^permissions:\r?\n((?:  [a-z-]+:\s*(?:read|write|none)\r?\n?)+)/m);
        return block ? parsePermMap(block[1]) : new Map();
      };
      const extractJobBlocks = (yml) => {
        const jobsIdx = yml.search(/^jobs:\r?\n/m);
        if (jobsIdx === -1) return [];
        const jobsBody = yml.slice(jobsIdx).replace(/^jobs:\r?\n/, '');
        const starts = [...jobsBody.matchAll(/^  ([a-z0-9_-]+):\r?\n/gim)];
        return starts.map((m, i) => {
          const start = m.index;
          const end = i + 1 < starts.length ? starts[i + 1].index : jobsBody.length;
          return jobsBody.slice(start, end);
        });
      };
      const extractEffectiveJobPerms = (yml) => {
        const wfDefault = extractWorkflowPerms(yml);
        return extractJobBlocks(yml).map((jobText) => {
          if (/^    permissions:\s*\{\s*\}/m.test(jobText)) return new Map();
          const jobBlock = jobText.match(/^    permissions:\r?\n((?:      [a-z-]+:\s*(?:read|write|none)\r?\n?)+)/m);
          return jobBlock ? parsePermMap(jobBlock[1]) : wfDefault;
        });
      };
      const maxRequired = new Map();
      for (const perms of extractEffectiveJobPerms(reusableText)) {
        for (const [scope, level] of perms.entries()) {
          if ((permRank[level] ?? 0) > (permRank[maxRequired.get(scope)] ?? 0)) {
            maxRequired.set(scope, level);
          }
        }
      }
      const callerJobs = extractEffectiveJobPerms(text);
      assert.ok(callerJobs.length > 0, `${spec.file}: must contain at least one calling job`);
      for (const callerPerms of callerJobs) {
        for (const [scope, level] of maxRequired.entries()) {
          assert.ok(
            (permRank[callerPerms.get(scope)] ?? 0) >= (permRank[level] ?? 0),
            `${spec.file}: every caller job's effective permissions must grant ${scope}: ${level} required by ${spec.reusable}`
          );
        }
      }
    }
  }
}

test('baseline .gitignore ignores secrets, OS junk, agentic configs, and logs with zero tracked-file regressions', () => {
  const content = fs.readFileSync(BASELINE_GITIGNORE, 'utf8');
  assert.ok(content.length > 0, 'baseline .gitignore must be non-empty');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'org-gitignore-check-'));
  const tmpRepo = path.join(tmpDir, 'repo');
  const emptyGitConfig = path.join(tmpDir, 'empty.gitconfig');
  fs.mkdirSync(tmpRepo, { recursive: true });
  fs.writeFileSync(emptyGitConfig, '', 'utf8');
  try {
    assert.equal(runGit(tmpRepo, ['init', '-q', '--template='], emptyGitConfig).status, 0);
    fs.writeFileSync(path.join(tmpRepo, '.gitignore'), content, 'utf8');

    const mustIgnore = [
      '.env',
      '.env.local',
      'secret.pem',
      'private.key',
      'cert.p12',
      'cert.pfx',
      'auth.json',
      'nested/auth.json',
      'oauth_creds.json',
      'credentials.json',
      'google-credentials.json',
      '.DS_Store',
      '.metadata_never_index',
      'Thumbs.db',
      'desktop.ini',
      'download.Zone.Identifier',
      'AGENTS.md',
      'CLAUDE.md',
      'GEMINI.md',
      '.hermes.md',
      'notes.local.md',
      'AGENTS.override.md',
      'CLAUDE.override.md',
      '.claude/settings.json',
      '.codex/config.toml',
      '.gemini/settings.json',
      '.tokenade/cache.db',
      '.gitignore.tokenade-original',
      'memory-bank/activeContext.md',
      'node_modules/pkg/index.js',
      'debug.log',
    ];

    for (const rel of mustIgnore) {
      const res = runGit(tmpRepo, ['check-ignore', '--no-index', '-q', '--', rel], emptyGitConfig);
      assert.equal(res.status, 0, `expected "${rel}" to be ignored by baseline .gitignore`);
    }

    const mustKeep = [
      '.env.example',
      '.vscode/extensions.json',
      'README.md',
      'labels.json',
      'default.json',
      'scripts/bootstrap-repo.sh',
      'scripts/bootstrap-repo.ps1',
    ];
    for (const rel of mustKeep) {
      const res = runGit(tmpRepo, ['check-ignore', '--no-index', '-q', '--', rel], emptyGitConfig);
      assert.equal(res.status, 1, `expected "${rel}" NOT to be ignored by baseline .gitignore`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Zero tracked-file regressions in this repository
  const ignoredTracked = runRepoGit(REPO_ROOT, ['ls-files', '-i', '-c', '--exclude-from=.gitignore']);
  assert.equal(ignoredTracked.status, 0, ignoredTracked.stderr || ignoredTracked.stdout);
  assert.equal(ignoredTracked.stdout.trim(), '', `unexpected tracked files ignored: ${ignoredTracked.stdout}`);
});

test('bootstrap-repo.sh scaffolds fresh .gitignore, syncs non-destructively, is idempotent, supports --force-gitignore, and guards symlinks', () => {
  const { binDir: fakeBin } = createFakeGhDir();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'org-bootstrap-sh-'));
  const baselineText = fs.readFileSync(BASELINE_GITIGNORE, 'utf8');

  try {
    // 1. Fresh repo file path (creates missing parent dirs)
    const freshTarget = path.join(workDir, 'new-repo', '.gitignore');
    const freshRes = runBootstrapSh(['littledog-inds/example', '--write-gitignore', freshTarget], fakeBin);
    assert.equal(freshRes.status, 0, freshRes.stderr || freshRes.stdout);
    assert.match(freshRes.stdout, /Wrote baseline \.gitignore to/);
    assert.equal(fs.readFileSync(freshTarget, 'utf8'), baselineText);

    // 2. Existing directory path targets <dir>/.gitignore
    const dirTarget = path.join(workDir, 'dir-repo');
    fs.mkdirSync(dirTarget, { recursive: true });
    const dirRes = runBootstrapSh(['littledog-inds/example', `--write-gitignore=${dirTarget}`], fakeBin);
    assert.equal(dirRes.status, 0, dirRes.stderr || dirRes.stdout);
    assert.equal(fs.readFileSync(path.join(dirTarget, '.gitignore'), 'utf8'), baselineText);

    // 3. Non-destructive merge onto existing .gitignore (CRLF + no trailing newline + prior negation)
    const existingTarget = path.join(workDir, 'existing-repo', '.gitignore');
    fs.mkdirSync(path.dirname(existingTarget), { recursive: true });
    const customInitial = '# Repo custom rules\r\nbuild/\r\n!.env.example\r\n.env';
    fs.writeFileSync(existingTarget, customInitial, 'utf8');

    const mergeRes = runBootstrapSh(['littledog-inds/example', '--write-gitignore', existingTarget], fakeBin);
    assert.equal(mergeRes.status, 0, mergeRes.stderr || mergeRes.stdout);
    assert.match(mergeRes.stdout, /Appended \d+ missing baseline \.gitignore pattern\(s\).*\(non-destructive\)/);
    const mergedText = fs.readFileSync(existingTarget, 'utf8');
    assert.ok(mergedText.startsWith(customInitial), 'existing .gitignore content must be preserved verbatim');
    assert.ok(mergedText.includes('# Added by littledog-inds/.github baseline .gitignore'));
    assert.ok(mergedText.includes('.hermes.md'));
    assert.ok(mergedText.includes('*credentials*.json'));
    // Ensure !.env.example appears after the appended .env.* so it stays unignored
    assert.ok(
      mergedText.lastIndexOf('!.env.example') > mergedText.indexOf('.env.*'),
      '!.env.example must remain active after appended .env.*'
    );

    // 4. Idempotent second run leaves file unchanged
    const secondRes = runBootstrapSh(['littledog-inds/example', '--write-gitignore', existingTarget], fakeBin);
    assert.equal(secondRes.status, 0, secondRes.stderr || secondRes.stdout);
    assert.match(secondRes.stdout, /already present.*\(unchanged\)/);
    assert.equal(fs.readFileSync(existingTarget, 'utf8'), mergedText);

    // 5. --force-gitignore overwrites completely with canonical baseline
    const forceRes = runBootstrapSh(
      ['littledog-inds/example', '--write-gitignore', existingTarget, '--force-gitignore'],
      fakeBin
    );
    assert.equal(forceRes.status, 0, forceRes.stderr || forceRes.stdout);
    assert.match(forceRes.stdout, /Wrote baseline \.gitignore to/);
    assert.equal(fs.readFileSync(existingTarget, 'utf8'), baselineText);

    // 6. Error handling: --force-gitignore without --write-gitignore
    const badForce = runBootstrapSh(['littledog-inds/example', '--force-gitignore'], fakeBin);
    assert.equal(badForce.status, 2);
    assert.match(badForce.stderr, /--force-gitignore requires --write-gitignore/);

    // 7. Error handling: dash-leading arg without ./
    const badArg = runBootstrapSh(['littledog-inds/example', '--write-gitignore', '--prune-defaults'], fakeBin);
    assert.equal(badArg.status, 2);
    assert.match(badArg.stderr, /--write-gitignore requires/);

    // 8. Symlink protection (file symlink & dangling symlink)
    const realSecret = path.join(workDir, 'outside.txt');
    fs.writeFileSync(realSecret, 'do-not-touch\n', 'utf8');
    const symTarget = path.join(workDir, 'sym-gitignore');
    fs.symlinkSync(realSecret, symTarget);
    const symRes = runBootstrapSh(['littledog-inds/example', '--write-gitignore', symTarget], fakeBin);
    assert.notEqual(symRes.status, 0);
    assert.match(symRes.stderr, /symlink/i);
    assert.equal(fs.readFileSync(realSecret, 'utf8'), 'do-not-touch\n');

    const danglingSym = path.join(workDir, 'dangling-gitignore');
    fs.symlinkSync(path.join(workDir, 'nonexistent-target'), danglingSym);
    const danglingRes = runBootstrapSh(['littledog-inds/example', '--write-gitignore', danglingSym], fakeBin);
    assert.notEqual(danglingRes.status, 0);
    assert.match(danglingRes.stderr, /symlink/i);
  } finally {
    fs.rmSync(fakeBin, { recursive: true, force: true });
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test('bootstrap-repo.sh scaffolds the standard caller workflow suite with dry-run, skip-existing idempotency, pin-sha, force-workflows, and symlink guards', () => {
  const { binDir: fakeBin, ghLog } = createFakeGhDir();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'org-bootstrap-suite-sh-'));

  try {
    const suiteDir = path.join(workDir, 'repo', '.github', 'workflows');

    // 1. Dry-run previews everything without touching GitHub labels or writing files
    const dryRes = runBootstrapSh(
      ['littledog-inds/example', '--prune-defaults', '--dry-run', '--write-workflow-suite', suiteDir, 'cli,tui'],
      fakeBin,
      { FAKE_GH_LOG: ghLog }
    );
    assert.equal(dryRes.status, 0, dryRes.stderr || dryRes.stdout);
    assert.match(dryRes.stdout, /\[dry-run\] Would sync \d+ universal labels/);
    assert.match(dryRes.stdout, /\[dry-run\] Would check and prune unused overlapping GitHub default labels/);
    assert.match(dryRes.stdout, /\[dry-run\] Would sync 2 area labels/);
    assert.match(
      dryRes.stdout,
      new RegExp(`\\[dry-run\\] Workflow suite \\(${DEFAULT_FAKE_SHA}\\): 9 written, 0 overwritten, 0 skipped, 0 unchanged`)
    );
    assert.equal(fs.existsSync(suiteDir), false, 'dry-run must not create directories or files');
    const dryGhCalls = readOptionalUtf8(ghLog).trim().split('\n').filter(Boolean);
    assert.ok(
      dryGhCalls.every((line) => line.startsWith('api ')),
      `dry-run must only invoke read-only gh api, got: ${dryGhCalls.join('; ')}`
    );

    // 2. Real run creates all 9 caller workflows pinned to resolved SHA
    const createRes = runBootstrapSh(['littledog-inds/example', '--write-workflow-suite', suiteDir], fakeBin);
    assert.equal(createRes.status, 0, createRes.stderr || createRes.stdout);
    assert.match(
      createRes.stdout,
      new RegExp(`Workflow suite \\(${DEFAULT_FAKE_SHA}\\): 9 written, 0 overwritten, 0 skipped, 0 unchanged`)
    );
    assertValidCallerSuite(suiteDir, DEFAULT_FAKE_SHA);

    // 3. Idempotent re-run skips all existing workflows and preserves custom edits
    const customSecrets = '# Custom repo secrets workflow\nname: Custom\n';
    fs.writeFileSync(path.join(suiteDir, 'secrets.yml'), customSecrets, 'utf8');
    const skipRes = runBootstrapSh(
      ['littledog-inds/example', `--write-workflow-suite=${suiteDir}`, `--pin-sha=${ALT_PIN_SHA}`],
      fakeBin
    );
    assert.equal(skipRes.status, 0, skipRes.stderr || skipRes.stdout);
    assert.match(
      skipRes.stdout,
      new RegExp(`Workflow suite \\(${ALT_PIN_SHA}\\): 0 written, 0 overwritten, 9 skipped, 0 unchanged`)
    );
    assert.equal(fs.readFileSync(path.join(suiteDir, 'secrets.yml'), 'utf8'), customSecrets);

    // 4. --dry-run with --force-workflows previews overwrites without modifying disk or calling gh api when --pin-sha is set
    const dryForceGhLog = path.join(fakeBin, 'gh-dry-force.log');
    const dryForceRes = runBootstrapSh(
      [
        'littledog-inds/example',
        '--dry-run',
        '--write-workflow-suite',
        suiteDir,
        '--pin-sha',
        ALT_PIN_SHA,
        '--force-workflows',
      ],
      fakeBin,
      { FAKE_GH_LOG: dryForceGhLog }
    );
    assert.equal(dryForceRes.status, 0, dryForceRes.stderr || dryForceRes.stdout);
    assert.match(
      dryForceRes.stdout,
      new RegExp(`\\[dry-run\\] Workflow suite \\(${ALT_PIN_SHA}\\): 0 written, 9 overwritten, 0 skipped, 0 unchanged`)
    );
    assert.equal(fs.readFileSync(path.join(suiteDir, 'secrets.yml'), 'utf8'), customSecrets);
    assert.equal(readOptionalUtf8(dryForceGhLog).trim(), '', '--dry-run + --pin-sha must make zero gh calls');

    // 5. --force-workflows with --pin-sha updates all 9 workflows cleanly, then second force run is unchanged
    const forceRes = runBootstrapSh(
      ['littledog-inds/example', '--write-workflow-suite', suiteDir, '--pin-sha', ALT_PIN_SHA, '--force-workflows'],
      fakeBin
    );
    assert.equal(forceRes.status, 0, forceRes.stderr || forceRes.stdout);
    assert.match(
      forceRes.stdout,
      new RegExp(`Workflow suite \\(${ALT_PIN_SHA}\\): 0 written, 9 overwritten, 0 skipped, 0 unchanged`)
    );
    assertValidCallerSuite(suiteDir, ALT_PIN_SHA);

    const forceAgainRes = runBootstrapSh(
      ['littledog-inds/example', '--write-workflow-suite', suiteDir, '--pin-sha', ALT_PIN_SHA, '--force-workflows'],
      fakeBin
    );
    assert.equal(forceAgainRes.status, 0, forceAgainRes.stderr || forceAgainRes.stdout);
    assert.match(
      forceAgainRes.stdout,
      new RegExp(`Workflow suite \\(${ALT_PIN_SHA}\\): 0 written, 0 overwritten, 0 skipped, 9 unchanged`)
    );

    // 6. Error handling: invalid or multiline --pin-sha and --force-workflows without --write-workflow-suite
    const badSha = runBootstrapSh(['littledog-inds/example', '--pin-sha', 'not-a-sha'], fakeBin);
    assert.equal(badSha.status, 2);
    assert.match(badSha.stderr, /40-character lowercase commit SHA/);

    const multilineWrapper = path.join(workDir, 'run-multiline-sha.sh');
    fs.writeFileSync(
      multilineWrapper,
      'exec bash "$1" littledog-inds/example --pin-sha "$(printf \'%s\\n%s\' "$2" extra)"\n',
      'utf8'
    );
    const multilineSha = spawnSync(resolveBashPath(), [multilineWrapper, BOOTSTRAP_SH, ALT_PIN_SHA], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      shell: false,
      windowsHide: true,
      env: { ...process.env, PATH: `${fakeBin}${path.delimiter}${process.env.PATH || ''}` },
    });
    assert.equal(multilineSha.status, 2);
    assert.match(multilineSha.stderr, /40-character lowercase commit SHA/);

    // Custom --default-branch flows into push branch filters
    const trunkSuiteDir = path.join(workDir, 'trunk-repo', '.github', 'workflows');
    const trunkRes = runBootstrapSh(
      ['littledog-inds/example', '--pin-sha', ALT_PIN_SHA, '--default-branch', 'trunk', '--write-workflow-suite', trunkSuiteDir],
      fakeBin
    );
    assert.equal(trunkRes.status, 0, trunkRes.stderr || trunkRes.stdout);
    assert.match(fs.readFileSync(path.join(trunkSuiteDir, 'secrets.yml'), 'utf8'), /branches: \[trunk\]/);
    assert.match(fs.readFileSync(path.join(trunkSuiteDir, 'actionlint.yml'), 'utf8'), /branches: \[trunk\]/);
    assert.match(fs.readFileSync(path.join(trunkSuiteDir, 'zizmor.yml'), 'utf8'), /branches: \[trunk\]/);

    const badForce = runBootstrapSh(['littledog-inds/example', '--force-workflows'], fakeBin);
    assert.equal(badForce.status, 2);
    assert.match(badForce.stderr, /--force-workflows requires --write-workflow-suite/);

    // 7. Symlink guards on suite directory (including trailing slash) and individual workflow file
    const outside = path.join(workDir, 'outside-wf.yml');
    fs.writeFileSync(outside, 'safe-outside\n', 'utf8');
    const symSuiteDir = path.join(workDir, 'sym-suite-dir');
    fs.symlinkSync(suiteDir, symSuiteDir);
    const symDirRes = runBootstrapSh(
      ['littledog-inds/example', '--write-workflow-suite', `${symSuiteDir}/`, '--pin-sha', ALT_PIN_SHA],
      fakeBin
    );
    assert.notEqual(symDirRes.status, 0);
    assert.match(symDirRes.stderr, /symlink/i);

    const fileSymDir = path.join(workDir, 'file-sym-suite');
    fs.mkdirSync(fileSymDir, { recursive: true });
    fs.symlinkSync(outside, path.join(fileSymDir, 'zizmor.yml'));
    const symFileRes = runBootstrapSh(
      ['littledog-inds/example', '--write-workflow-suite', fileSymDir, '--pin-sha', ALT_PIN_SHA],
      fakeBin
    );
    assert.notEqual(symFileRes.status, 0);
    assert.match(symFileRes.stderr, /symlink/i);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'safe-outside\n');
  } finally {
    fs.rmSync(fakeBin, { recursive: true, force: true });
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test('bootstrap-repo.ps1 has full flag and byte-for-byte workflow suite parity and passes end-to-end tests when pwsh is available', (t) => {
  const ps1Source = fs.readFileSync(BOOTSTRAP_PS1, 'utf8');
  assert.match(ps1Source, /\[string\]\$WriteGitignoreTo/);
  assert.match(ps1Source, /\[switch\]\$ForceGitignore/);
  assert.match(ps1Source, /\[string\]\$WriteWorkflowSuiteTo/);
  assert.match(ps1Source, /\[string\]\$PinSha/);
  assert.match(ps1Source, /\[switch\]\$ForceWorkflows/);
  assert.match(ps1Source, /\[switch\]\$DryRun/);
  assert.match(ps1Source, /ReparsePoint/);
  assert.match(ps1Source, /UTF8Encoding\(\$false\)/);
  assert.match(ps1Source, /Added by littledog-inds\/\.github baseline \.gitignore/);

  if (!hasPwsh()) {
    t.diagnostic('pwsh not installed locally; static parity verified (full pwsh runtime tests run on CI)');
    return;
  }

  const { binDir: fakeBin, ghLog } = createFakeGhDir();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'org-bootstrap-ps1-'));
  const baselineText = fs.readFileSync(BASELINE_GITIGNORE, 'utf8');

  try {
    // 1. Fresh repo .gitignore scaffold
    const freshTarget = path.join(workDir, 'ps-new', '.gitignore');
    const freshRes = runBootstrapPs1(['-Repo', 'littledog-inds/example', '-WriteGitignoreTo', freshTarget], fakeBin);
    assert.equal(freshRes.status, 0, freshRes.stderr || freshRes.stdout);
    const freshBytes = fs.readFileSync(freshTarget);
    assert.ok(!(freshBytes[0] === 0xef && freshBytes[1] === 0xbb && freshBytes[2] === 0xbf), 'must write BOM-free UTF-8');
    assert.equal(freshBytes.toString('utf8'), baselineText);

    // 2. Non-destructive .gitignore append + idempotency
    const existingTarget = path.join(workDir, 'ps-existing', '.gitignore');
    fs.mkdirSync(path.dirname(existingTarget), { recursive: true });
    const customInitial = '# Custom\nbuild/\n!.env.example\n.env';
    fs.writeFileSync(existingTarget, customInitial, 'utf8');

    const mergeRes = runBootstrapPs1(
      ['-Repo', 'littledog-inds/example', '-WriteGitignoreTo', existingTarget],
      fakeBin
    );
    assert.equal(mergeRes.status, 0, mergeRes.stderr || mergeRes.stdout);
    const mergedText = fs.readFileSync(existingTarget, 'utf8');
    assert.ok(mergedText.startsWith(customInitial));
    assert.ok(mergedText.includes('.hermes.md'));
    assert.ok(mergedText.lastIndexOf('!.env.example') > mergedText.indexOf('.env.*'));

    const secondRes = runBootstrapPs1(
      ['-Repo', 'littledog-inds/example', '-WriteGitignoreTo', existingTarget],
      fakeBin
    );
    assert.equal(secondRes.status, 0, secondRes.stderr || secondRes.stdout);
    assert.equal(fs.readFileSync(existingTarget, 'utf8'), mergedText);

    // 3. -ForceGitignore overwrite
    const forceRes = runBootstrapPs1(
      ['-Repo', 'littledog-inds/example', '-WriteGitignoreTo', existingTarget, '-ForceGitignore'],
      fakeBin
    );
    assert.equal(forceRes.status, 0, forceRes.stderr || forceRes.stdout);
    assert.equal(fs.readFileSync(existingTarget, 'utf8'), baselineText);

    // 4. Error handling for missing parent flags and invalid/multiline -PinSha
    assert.notEqual(runBootstrapPs1(['-Repo', 'littledog-inds/example', '-ForceGitignore'], fakeBin).status, 0);
    assert.notEqual(runBootstrapPs1(['-Repo', 'littledog-inds/example', '-ForceWorkflows'], fakeBin).status, 0);
    assert.notEqual(runBootstrapPs1(['-Repo', 'littledog-inds/example', '-PinSha', 'BADSHA'], fakeBin).status, 0);
    assert.notEqual(
      runBootstrapPs1(['-Repo', 'littledog-inds/example', '-PinSha', `${ALT_PIN_SHA}\n`], fakeBin).status,
      0
    );

    // 5. Dry-run workflow suite creates nothing and makes zero gh calls when -PinSha is provided
    const psSuiteDir = path.join(workDir, 'ps-repo', '.github', 'workflows');
    fs.writeFileSync(ghLog, '', 'utf8');
    const dryRes = runBootstrapPs1(
      [
        '-Repo',
        'littledog-inds/example',
        '-PruneDefaults',
        '-DryRun',
        '-PinSha',
        ALT_PIN_SHA,
        '-WriteWorkflowSuiteTo',
        psSuiteDir,
      ],
      fakeBin,
      { FAKE_GH_LOG: ghLog }
    );
    assert.equal(dryRes.status, 0, dryRes.stderr || dryRes.stdout);
    assert.match(
      dryRes.stdout,
      new RegExp(`\\[dry-run\\] Workflow suite \\(${ALT_PIN_SHA}\\): 9 written, 0 overwritten, 0 skipped, 0 unchanged`)
    );
    assert.equal(fs.existsSync(psSuiteDir), false);
    assert.equal(fs.readFileSync(ghLog, 'utf8').trim(), '');

    // 6. Real workflow suite scaffold + skip-existing idempotency + -ForceWorkflows + byte-for-byte parity with .sh
    const writeSuiteRes = runBootstrapPs1(
      ['-Repo', 'littledog-inds/example', '-PinSha', ALT_PIN_SHA, '-WriteWorkflowSuiteTo', psSuiteDir],
      fakeBin
    );
    assert.equal(writeSuiteRes.status, 0, writeSuiteRes.stderr || writeSuiteRes.stdout);
    assertValidCallerSuite(psSuiteDir, ALT_PIN_SHA);

    const shSuiteDir = path.join(workDir, 'sh-parity', '.github', 'workflows');
    const shParityRes = runBootstrapSh(
      ['littledog-inds/example', '--pin-sha', ALT_PIN_SHA, '--write-workflow-suite', shSuiteDir],
      fakeBin
    );
    assert.equal(shParityRes.status, 0, shParityRes.stderr || shParityRes.stdout);
    for (const spec of EXPECTED_WORKFLOW_SUITE) {
      assert.deepEqual(
        fs.readFileSync(path.join(psSuiteDir, spec.file)),
        fs.readFileSync(path.join(shSuiteDir, spec.file)),
        `${spec.file}: bootstrap-repo.ps1 and bootstrap-repo.sh must produce byte-for-byte identical output`
      );
    }

    const customWf = '# Custom PowerShell test\n';
    fs.writeFileSync(path.join(psSuiteDir, 'actionlint.yml'), customWf, 'utf8');
    const skipSuiteRes = runBootstrapPs1(
      ['-Repo', 'littledog-inds/example', '-PinSha', DEFAULT_FAKE_SHA, '-WriteWorkflowSuiteTo', psSuiteDir],
      fakeBin
    );
    assert.equal(skipSuiteRes.status, 0, skipSuiteRes.stderr || skipSuiteRes.stdout);
    assert.match(
      skipSuiteRes.stdout,
      new RegExp(`Workflow suite \\(${DEFAULT_FAKE_SHA}\\): 0 written, 0 overwritten, 9 skipped, 0 unchanged`)
    );
    assert.equal(fs.readFileSync(path.join(psSuiteDir, 'actionlint.yml'), 'utf8'), customWf);

    const forceSuiteRes = runBootstrapPs1(
      [
        '-Repo',
        'littledog-inds/example',
        '-PinSha',
        ALT_PIN_SHA,
        '-WriteWorkflowSuiteTo',
        psSuiteDir,
        '-ForceWorkflows',
      ],
      fakeBin
    );
    assert.equal(forceSuiteRes.status, 0, forceSuiteRes.stderr || forceSuiteRes.stdout);
    assert.match(
      forceSuiteRes.stdout,
      new RegExp(`Workflow suite \\(${ALT_PIN_SHA}\\): 0 written, 1 overwritten, 0 skipped, 8 unchanged`)
    );
    assertValidCallerSuite(psSuiteDir, ALT_PIN_SHA);

    // Byte-level comparison catches BOM and 0-byte empty file differences under -ForceWorkflows
    const zizmorPath = path.join(psSuiteDir, 'zizmor.yml');
    const bomBytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), fs.readFileSync(zizmorPath)]);
    fs.writeFileSync(zizmorPath, bomBytes);
    fs.writeFileSync(path.join(psSuiteDir, 'secrets.yml'), '');
    const bomFixRes = runBootstrapPs1(
      ['-Repo', 'littledog-inds/example', '-PinSha', ALT_PIN_SHA, '-WriteWorkflowSuiteTo', psSuiteDir, '-ForceWorkflows'],
      fakeBin
    );
    assert.equal(bomFixRes.status, 0, bomFixRes.stderr || bomFixRes.stdout);
    assert.match(
      bomFixRes.stdout,
      new RegExp(`Workflow suite \\(${ALT_PIN_SHA}\\): 0 written, 2 overwritten, 0 skipped, 7 unchanged`)
    );
    assertValidCallerSuite(psSuiteDir, ALT_PIN_SHA);

    // 7. Symlink protection (.gitignore and workflow file)
    const outside = path.join(workDir, 'outside.txt');
    fs.writeFileSync(outside, 'safe\n', 'utf8');
    const symTarget = path.join(workDir, 'sym-ps-gitignore');
    fs.symlinkSync(outside, symTarget);
    const symRes = runBootstrapPs1(['-Repo', 'littledog-inds/example', '-WriteGitignoreTo', symTarget], fakeBin);
    assert.notEqual(symRes.status, 0);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'safe\n');

    const symWfDir = path.join(workDir, 'ps-sym-wf');
    fs.mkdirSync(symWfDir, { recursive: true });
    fs.symlinkSync(outside, path.join(symWfDir, 'secrets.yml'));
    const symWfRes = runBootstrapPs1(
      ['-Repo', 'littledog-inds/example', '-PinSha', ALT_PIN_SHA, '-WriteWorkflowSuiteTo', symWfDir],
      fakeBin
    );
    assert.notEqual(symWfRes.status, 0);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'safe\n');
  } finally {
    fs.rmSync(fakeBin, { recursive: true, force: true });
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
