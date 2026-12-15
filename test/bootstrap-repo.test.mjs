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

function gitEnv() {
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: os.devNull,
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

function runGit(cwd, args, input) {
  return spawnSync('git', ['-c', 'core.excludesfile=', ...args], {
    cwd,
    input,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    env: gitEnv(),
  });
}

function createFakeGhDir() {
  const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'org-bootstrap-gh-'));
  const ghSh = path.join(binDir, 'gh');
  fs.writeFileSync(
    ghSh,
    [
      '#!/bin/sh',
      'if [ "$1" = "api" ]; then',
      '  printf "%s\\n" "0123456789abcdef0123456789abcdef01234567"',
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
      '@echo off\r\nif "%1"=="api" (echo 0123456789abcdef0123456789abcdef01234567 & exit /b 0)\r\nexit /b 0\r\n',
      'utf8'
    );
  }
  return binDir;
}

function runBootstrapSh(args, fakeBinDir) {
  return spawnSync('bash', [BOOTSTRAP_SH, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    env: {
      ...process.env,
      PATH: `${fakeBinDir}${path.delimiter}${process.env.PATH || ''}`,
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

function runBootstrapPs1(args, fakeBinDir) {
  return spawnSync('pwsh', ['-NoProfile', '-File', BOOTSTRAP_PS1, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    env: {
      ...process.env,
      PATH: `${fakeBinDir}${path.delimiter}${process.env.PATH || ''}`,
    },
  });
}

test('baseline .gitignore ignores secrets, OS junk, agentic configs, and logs with zero tracked-file regressions', () => {
  const content = fs.readFileSync(BASELINE_GITIGNORE, 'utf8');
  assert.ok(content.length > 0, 'baseline .gitignore must be non-empty');

  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'org-gitignore-check-'));
  try {
    assert.equal(runGit(tmpRepo, ['init', '-q', '--template=']).status, 0);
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
      const res = runGit(tmpRepo, ['check-ignore', '--no-index', '-q', '--', rel]);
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
      const res = runGit(tmpRepo, ['check-ignore', '--no-index', '-q', '--', rel]);
      assert.equal(res.status, 1, `expected "${rel}" NOT to be ignored by baseline .gitignore`);
    }
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }

  // Zero tracked-file regressions in this repository
  const ignoredTracked = runRepoGit(REPO_ROOT, ['ls-files', '-i', '-c', '--exclude-from=.gitignore']);
  assert.equal(ignoredTracked.status, 0, ignoredTracked.stderr || ignoredTracked.stdout);
  assert.equal(ignoredTracked.stdout.trim(), '', `unexpected tracked files ignored: ${ignoredTracked.stdout}`);
});

test('bootstrap-repo.sh scaffolds fresh .gitignore, syncs non-destructively, is idempotent, supports --force-gitignore, and guards symlinks', () => {
  const fakeBin = createFakeGhDir();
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

test('bootstrap-repo.ps1 has full flag parity and passes end-to-end tests when pwsh is available', (t) => {
  const ps1Source = fs.readFileSync(BOOTSTRAP_PS1, 'utf8');
  assert.match(ps1Source, /\[string\]\$WriteGitignoreTo/);
  assert.match(ps1Source, /\[switch\]\$ForceGitignore/);
  assert.match(ps1Source, /ReparsePoint/);
  assert.match(ps1Source, /UTF8Encoding\(\$false\)/);
  assert.match(ps1Source, /Added by littledog-inds\/\.github baseline \.gitignore/);

  if (!hasPwsh()) {
    t.diagnostic('pwsh not installed locally; static parity verified (full pwsh runtime tests run on CI)');
    return;
  }

  const fakeBin = createFakeGhDir();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'org-bootstrap-ps1-'));
  const baselineText = fs.readFileSync(BASELINE_GITIGNORE, 'utf8');

  try {
    // 1. Fresh repo scaffold
    const freshTarget = path.join(workDir, 'ps-new', '.gitignore');
    const freshRes = runBootstrapPs1(['-Repo', 'littledog-inds/example', '-WriteGitignoreTo', freshTarget], fakeBin);
    assert.equal(freshRes.status, 0, freshRes.stderr || freshRes.stdout);
    const freshBytes = fs.readFileSync(freshTarget);
    // Must not start with UTF-8 BOM (EF BB BF)
    assert.ok(!(freshBytes[0] === 0xef && freshBytes[1] === 0xbb && freshBytes[2] === 0xbf), 'must write BOM-free UTF-8');
    assert.equal(freshBytes.toString('utf8'), baselineText);

    // 2. Non-destructive append + idempotency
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

    // 4. -ForceGitignore without -WriteGitignoreTo fails
    const badForce = runBootstrapPs1(['-Repo', 'littledog-inds/example', '-ForceGitignore'], fakeBin);
    assert.notEqual(badForce.status, 0);

    // 5. Symlink protection
    const outside = path.join(workDir, 'outside.txt');
    fs.writeFileSync(outside, 'safe\n', 'utf8');
    const symTarget = path.join(workDir, 'sym-ps-gitignore');
    fs.symlinkSync(outside, symTarget);
    const symRes = runBootstrapPs1(['-Repo', 'littledog-inds/example', '-WriteGitignoreTo', symTarget], fakeBin);
    assert.notEqual(symRes.status, 0);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'safe\n');
  } finally {
    fs.rmSync(fakeBin, { recursive: true, force: true });
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
