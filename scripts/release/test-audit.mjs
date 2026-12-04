#!/usr/bin/env node
/** Negative controls for the public-release audit. Run: node --test scripts/release/test-audit.mjs */

import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  buildSbom,
  checkWorkflowText,
  expandIncludes,
  isSafeRepoRelativePath,
  licenseInventoryIssues,
  parsePins,
  pathEscapesRoot,
  scanText,
  validateManifest,
} from './audit-public-release.mjs';

const pinned = '11bd71901bbe5b1630ceea73d27597364c9af683';

test('content scan rejects host paths, personal identifiers and tokens', () => {
  const hostPath = ['', 'Users', 'alice', 'private.sql'].join('/');
  const homePath = ['', 'home', 'bob', 'notes.md'].join('/');
  const windowsPath = ['C:', 'Users', 'carol'].join('\\');
  const token = `gh${'p'}_${'A'.repeat(36)}`;
  const email = `alice${'@'}example.invalid`;
  const privateTmp = ['', 'private', 'tmp', 'x'].join('/');
  for (const sample of [hostPath, homePath, windowsPath, token, email, privateTmp]) {
    assert.ok(scanText(sample).length > 0, `expected finding for ${sample}`);
  }
  assert.equal(scanText('plain documentation with no private paths').length, 0);
});

test('workflow check rejects unpinned actions and write permissions', () => {
  const unpinned = [
    'name: x',
    'on: [push]',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  t:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
  ].join('\n');
  const codes = checkWorkflowText(unpinned, 'x.yml').map((i) => i.code);
  assert.ok(codes.includes('UNPINNED_ACTION'));

  const writable = [
    'name: x',
    'on: [push]',
    'permissions: write-all',
    'jobs:',
    '  t:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - uses: actions/checkout@${pinned}`,
  ].join('\n');
  const writeCodes = checkWorkflowText(writable, 'x.yml').map((i) => i.code);
  assert.ok(writeCodes.includes('WRITE_PERMISSION'));
  assert.ok(writeCodes.includes('MISSING_CONTENTS_READ'));
});

test('workflow check rejects publication commands and secret references', () => {
  const text = [
    'name: x',
    'on: [push]',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  t:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - uses: actions/checkout@${pinned}`,
    '      - run: npm publish',
    '      - run: echo ${{ secrets.TOKEN }}',
  ].join('\n');
  const codes = checkWorkflowText(text, 'x.yml').map((i) => i.code);
  assert.ok(codes.includes('PUBLICATION_COMMAND'));
  assert.ok(codes.includes('SECRET_REFERENCE'));
});

test('pinned read-only workflow passes', () => {
  const text = [
    'name: x',
    'on: [push]',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  t:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - uses: actions/checkout@${pinned} # v4.2.2`,
    '      - run: echo ok',
  ].join('\n');
  assert.deepEqual(checkWorkflowText(text, 'x.yml'), []);
});

test('manifest rejects include/exclude overlap', () => {
  const errors = validateManifest({
    include: ['engine'],
    exclude: [{ path: 'engine/tests', reason: 'x' }],
  });
  assert.ok(errors.some((e) => e.includes('overlap')));
  assert.deepEqual(validateManifest({ include: ['engine'], exclude: [] }), []);
});

test('manifest rejects path traversal and empty segments', () => {
  assert.equal(isSafeRepoRelativePath('engine'), true);
  assert.equal(isSafeRepoRelativePath('../etc/passwd'), false);
  assert.equal(isSafeRepoRelativePath('foo/../bar'), false);
  assert.equal(isSafeRepoRelativePath('/abs'), false);
  const errors = validateManifest({
    include: ['../etc/passwd', 'engine/./secret'],
    exclude: [{ path: 'foo/../../outside', reason: 'x' }],
  });
  assert.ok(errors.some((e) => e.includes('../etc/passwd')));
  assert.ok(errors.some((e) => e.includes('engine/./secret')));
  assert.ok(errors.some((e) => e.includes('foo/../../outside')));
});

test('expandIncludes refuses symlink roots and escaped paths', () => {
  const root = mkdtempSync(join(tmpdir(), 'lk-include-'));
  const outside = mkdtempSync(join(tmpdir(), 'lk-outside-'));
  writeFileSync(join(outside, 'secret.txt'), 'leak\n');
  mkdirSync(join(root, 'engine'), { recursive: true });
  writeFileSync(join(root, 'engine', 'ok.txt'), 'ok\n');
  symlinkSync(outside, join(root, 'leak'));
  assert.equal(pathEscapesRoot(root, '../x'), true);
  const result = expandIncludes(root, ['engine', 'leak', '../etc/passwd']);
  assert.deepEqual(result.symlinkRoots, ['leak']);
  assert.ok(result.escaped.includes('../etc/passwd'));
  assert.ok(result.files.some((f) => f.path === 'engine/ok.txt'));
  assert.ok(!result.files.some((f) => f.path.includes('secret.txt')));
});

test('lock parsing ignores comments and recursive includes', () => {
  const pins = parsePins('# comment\n-r requirements.lock\nfastapi==0.165.0\nsqlglot==30.35.0\n');
  assert.deepEqual(pins, [
    { name: 'fastapi', version: '0.165.0' },
    { name: 'sqlglot', version: '30.35.0' },
  ]);
});

test('license audit fails on missing lockfiles', () => {
  const issues = licenseInventoryIssues('/nonexistent-lineagekit-root', {
    components: [],
    policy: { allowed: ['MIT'] },
    lockfiles: {},
  });
  assert.ok(issues.some((i) => i.includes('engine/requirements.lock')));
});

test('SBOM generator emits deterministic licensed components', () => {
  const inventory = {
    components: [
      { ecosystem: 'pypi', name: 'fastapi', version: '0.165.0', scope: 'runtime', license: 'MIT', allowed: true },
      { ecosystem: 'npm', name: '@scope/pkg', version: '1.2.3', scope: 'sdk-dev', license: 'Apache-2.0 OR MIT', allowed: true },
    ],
  };
  const sbom = buildSbom('/nonexistent-lineagekit-root', inventory, 'deadbeef');
  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.components.length, 2);
  const fastapi = sbom.components.find((c) => c.name === 'fastapi');
  const scoped = sbom.components.find((c) => c.name === '@scope/pkg');
  assert.equal(fastapi.licenses[0].license.id, 'MIT');
  assert.equal(scoped.licenses[0].expression, 'Apache-2.0 OR MIT');
  assert.deepEqual(sbom.dependencies[0].dependsOn, ['pkg:pypi/fastapi@0.165.0']);
});
