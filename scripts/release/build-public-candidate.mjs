#!/usr/bin/env node
/**
 * Export a deterministic public-release candidate tarball from the committed HEAD.
 * The include/exclude set comes from scripts/release/public-release-manifest.json.
 *
 * Outputs:
 *   <out>/sqlward-public-<shortsha>.tar.gz
 *   <out>/candidate-receipt.json   (commit, manifest digest, tarball digest, file inventory)
 *
 * The export uses `git archive` so only committed content is considered; gzip is
 * written without timestamps so identical commits export to identical bytes.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import {
  isSafeRepoRelativePath,
  pathEscapesRoot,
  validateManifest,
} from './audit-public-release.mjs';

function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

function git(args, opts = {}) {
  const r = spawnSync('git', args, { encoding: opts.binary ? 'buffer' : 'utf8', maxBuffer: 512 * 1024 * 1024 });
  if (r.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${(r.stderr || '').toString().trim()}`);
  }
  return r.stdout;
}

function parseArgs(argv) {
  const args = { out: null, root: '.', manifest: null, exclusions: null };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out') args.out = argv[++i];
    else if (argv[i] === '--root') args.root = argv[++i];
    else if (argv[i] === '--manifest') args.manifest = argv[++i];
    else if (argv[i] === '--exclusions') args.exclusions = argv[++i];
    else if (argv[i] === '--help' || argv[i] === '-h') {
      console.log('usage: build-public-candidate.mjs --out DIR [--root REPO] [--manifest FILE] [--exclusions FILE]');
      process.exit(0);
    } else throw new Error(`unknown argument: ${argv[i]}`);
  }
  if (!args.out) throw new Error('--out is required');
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const root = resolve(args.root);
  const manifestPath = args.manifest
    ? resolve(args.manifest)
    : join(root, 'scripts/release/public-release-manifest.json');
  const manifestRaw = readFileSync(manifestPath);
  const manifest = JSON.parse(manifestRaw.toString('utf8'));
  let exclusions = manifest.exclude || [];
  if (args.exclusions) {
    const parsed = JSON.parse(readFileSync(resolve(args.exclusions), 'utf8'));
    exclusions = Array.isArray(parsed) ? parsed : parsed.exclude || [];
  }
  const problems = validateManifest(manifest, exclusions);
  if (problems.length) throw new Error(`manifest invalid: ${problems.join('; ')}`);

  const head = git(['-C', root, 'rev-parse', 'HEAD']).trim();
  const status = git(['-C', root, 'status', '--porcelain']);
  if (status.trim()) {
    throw new Error('working tree is dirty; commit the implementation before exporting the candidate');
  }

  const required = new Set(manifest.requiredBeforePublication || []);
  const include = manifest.include.filter((p) => {
    if (!isSafeRepoRelativePath(p) || pathEscapesRoot(root, p)) {
      throw new Error(`include root escapes repository: ${p}`);
    }
    if (!existsSync(join(root, p))) {
      if (!required.has(p)) throw new Error(`include root missing: ${p}`);
      return false;
    }
    return true;
  });

  const treeFiles = git(['-C', root, 'ls-tree', '-r', '--name-only', 'HEAD'])
    .split('\n')
    .filter(Boolean)
    .filter((p) => include.some((inc) => p === inc || p.startsWith(`${inc}/`)))
    .sort();
  const missingFromGit = include.filter((p) => !treeFiles.some((f) => f === p || f.startsWith(`${p}/`)));
  if (missingFromGit.length) throw new Error(`include roots untracked in HEAD: ${missingFromGit.join(', ')}`);

  const archive = git(['-C', root, 'archive', '--format=tar', 'HEAD', '--', ...include], { binary: true });
  const tarball = gzipSync(archive, { level: 9 });
  const short = head.slice(0, 7);
  const outDir = resolve(args.out);
  mkdirSync(outDir, { recursive: true });
  const tarName = `sqlward-public-${short}.tar.gz`;
  const tarPath = join(outDir, tarName);
  writeFileSync(tarPath, tarball);

  const receipt = {
    schemaVersion: '1.0.0',
    stage: 'M4',
    product: manifest.product || 'SqlWard',
    commit: head,
    manifestSha256: sha256(manifestRaw),
    tarball: {
      name: tarName,
      sha256: sha256(tarball),
      bytes: tarball.length,
    },
    fileCount: treeFiles.length,
    files: treeFiles,
    excluded: exclusions.map((e) => e.path),
    requiredBeforePublication: [...required],
  };
  const receiptPath = join(outDir, 'candidate-receipt.json');
  writeFileSync(receiptPath, `${JSON.stringify(receipt, null, 2)}\n`);
  console.log(`candidate ${tarPath}`);
  console.log(`sha256 ${receipt.tarball.sha256}`);
  console.log(`files ${treeFiles.length}`);
  console.log(`receipt ${receiptPath}`);
}

try {
  main();
} catch (error) {
  console.error(`export failed: ${error.message}`);
  process.exit(1);
}
