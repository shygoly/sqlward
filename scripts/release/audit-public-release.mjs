#!/usr/bin/env node
/**
 * Deterministic M4 public-release audit for LineageKit.
 *
 * Two modes:
 *   --root <repo>              audit the declared public surface inside the private repo
 *   --root <exported-candidate> --require-exact
 *                              audit an exported candidate tree and reject any extra file
 *
 * The audit is intentionally dependency-free (Node >= 20, stdlib only). It checks:
 *   - exact candidate file set / forbidden internal paths / symlinks / build artifacts
 *   - host paths, private registry hosts, personal identifiers and high-signal secret patterns
 *   - dependency license inventory vs. pinned lockfiles
 *   - deterministic CycloneDX source SBOM generation
 *   - GitHub Actions pinning, permissions and publication guards
 *   - package publication guards and public README language
 *   - required public documents and owner-decision blockers
 *
 * Exit code: 0 when there is no FAIL (BLOCKED is expected before owner approval), 1 on FAIL.
 */

import { createHash } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_MANIFEST = join(__dirname, 'public-release-manifest.json');

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  '.venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  'dist',
  'build',
]);
const SKIP_SUFFIXES = ['.egg-info'];

const BANNED_BASENAMES = new Set([
  '.env',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.git-credentials',
  'id_rsa',
  'id_dsa',
  'id_ecdsa',
  'id_ed25519',
  '.DS_Store',
  'Thumbs.db',
]);
const BANNED_SUFFIXES = ['.pem', '.key', '.p12', '.pfx', '.keystore', '.jks', '.pyc'];

const TEXT_SUFFIXES = new Set([
  '', '.md', '.txt', '.json', '.yaml', '.yml', '.toml', '.py', '.mjs', '.js', '.ts',
  '.tsx', '.jsx', '.sh', '.bash', '.cfg', '.ini', '.lock', '.sql', '.html', '.css',
  '.gitignore', '.dockerignore',
]);

const CONTENT_PATTERNS = [
  { id: 'absolute-users-path', re: /\/Users\/[A-Za-z0-9._-]+/g },
  { id: 'absolute-home-path', re: /\/home\/[A-Za-z0-9._-]+/g },
  { id: 'absolute-private-var', re: /\/private\/(?:var|tmp)\//g },
  { id: 'absolute-tmp-path', re: /\/tmp\/[A-Za-z0-9._-]+/g },
  { id: 'windows-user-path', re: /[A-Za-z]:\\Users\\[A-Za-z0-9._-]+/g },
  { id: 'private-npm-auth-config', re: new RegExp(`always${'-'}auth`, 'gi') },
  { id: 'npm-auth-token', re: /_authToken\s*=/g },
  { id: 'email-address', re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g },
  { id: 'local-hostname', re: /[A-Za-z0-9-]+\.local\b/gi },
  { id: 'github-token', re: /gh[pousr]_[A-Za-z0-9]{20,}/g },
  { id: 'github-pat', re: /github_pat_[A-Za-z0-9_]{20,}/g },
  { id: 'aws-access-key', re: /AKIA[0-9A-Z]{16}/g },
  { id: 'private-key-block', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { id: 'slack-token', re: /xox[baprs]-[A-Za-z0-9-]{10,}/g },
  { id: 'openai-style-key', re: /sk-[A-Za-z0-9]{32,}/g },
];

function posix(p) {
  return p.split(sep).join('/');
}

function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

function isSkippedDir(name) {
  return SKIP_DIRS.has(name) || SKIP_SUFFIXES.some((s) => name.endsWith(s));
}

function isTextFile(name) {
  return TEXT_SUFFIXES.has(extname(name).toLowerCase()) || TEXT_SUFFIXES.has(name.toLowerCase());
}

export function walkFiles(root, prefix = '') {
  const out = [];
  const dir = prefix ? join(root, prefix) : root;
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
    if (ent.isDirectory()) {
      if (isSkippedDir(ent.name)) continue;
      out.push(...walkFiles(root, rel));
    } else if (ent.isSymbolicLink()) {
      out.push({ path: rel, symlink: true });
    } else if (ent.isFile()) {
      out.push({ path: rel, symlink: false });
    }
  }
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

export function scanText(text) {
  const findings = [];
  for (const { id, re } of CONTENT_PATTERNS) {
    re.lastIndex = 0;
    let match;
    while ((match = re.exec(text)) !== null) {
      const line = text.slice(0, match.index).split('\n').length;
      findings.push({ pattern: id, line, preview: '<redacted>' });
      if (match.index === re.lastIndex) re.lastIndex += 1;
    }
  }
  return findings;
}

function readText(root, rel) {
  const buf = readFileSync(join(root, rel));
  if (buf.includes(0)) return null;
  return buf.toString('utf8');
}

function norm(p) {
  return p.replace(/\/+$/, '').replace(/^\.\//, '');
}

function under(path, parent) {
  return path === parent || path.startsWith(`${parent}/`);
}

/** Reject absolute paths, empty segments, `.` / `..`, and NUL bytes. */
export function isSafeRepoRelativePath(entry) {
  if (typeof entry !== 'string' || !entry) return false;
  if (isAbsolute(entry)) return false;
  const normalized = entry.replace(/\\/g, '/');
  if (normalized.includes('\0')) return false;
  const parts = normalized.split('/');
  for (const part of parts) {
    if (part === '' || part === '.' || part === '..') return false;
  }
  return true;
}

/** True when resolve(root, rel) would leave the repository root. */
export function pathEscapesRoot(root, rel) {
  const base = resolve(root);
  const abs = resolve(base, rel);
  const relToRoot = relative(base, abs);
  return relToRoot.startsWith('..') || isAbsolute(relToRoot);
}

export function validateManifest(manifest, exclusions = manifest.exclude || []) {
  const errors = [];
  if (!Array.isArray(manifest.include) || manifest.include.length === 0) {
    errors.push('manifest.include must be a non-empty array');
  }
  if (!Array.isArray(exclusions)) errors.push('exclusions must be an array');
  for (const entry of manifest.include || []) {
    if (!isSafeRepoRelativePath(entry)) {
      errors.push(`invalid include entry: ${JSON.stringify(entry)}`);
    }
  }
  for (const entry of exclusions) {
    const p = typeof entry === 'string' ? entry : entry?.path;
    if (!isSafeRepoRelativePath(p)) errors.push(`invalid exclude entry: ${JSON.stringify(entry)}`);
  }
  for (const inc of manifest.include || []) {
    if (!isSafeRepoRelativePath(inc)) continue;
    for (const ex of exclusions) {
      const epRaw = typeof ex === 'string' ? ex : ex?.path;
      if (!isSafeRepoRelativePath(epRaw)) continue;
      const ep = norm(epRaw);
      if (under(norm(inc), ep) || under(ep, norm(inc))) {
        errors.push(`include/exclude overlap: ${inc} <-> ${ep}`);
      }
    }
  }
  return errors;
}

export function expandIncludes(root, include) {
  const base = resolve(root);
  const files = [];
  const missing = [];
  const escaped = [];
  const symlinkRoots = [];
  for (const entry of include) {
    const p = norm(entry);
    if (!isSafeRepoRelativePath(p) || pathEscapesRoot(base, p)) {
      escaped.push(p || String(entry));
      continue;
    }
    const abs = join(base, p);
    if (!existsSync(abs)) {
      missing.push(p);
      continue;
    }
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) {
      symlinkRoots.push(p);
      continue;
    }
    if (st.isDirectory()) {
      for (const f of walkFiles(base, p)) files.push(f);
    } else if (st.isFile()) {
      files.push({ path: p, symlink: false });
    }
  }
  const seen = new Map();
  for (const f of files) seen.set(f.path, f);
  return {
    files: [...seen.values()].sort((a, b) => (a.path < b.path ? -1 : 1)),
    missing,
    escaped,
    symlinkRoots,
  };
}

export function checkWorkflowText(text, file, options = {}) {
  const allowReleaseWorkflow = Boolean(options.allowReleaseWorkflow) && file === '.github/workflows/release.yml';
  const issues = [];
  const lines = text.split('\n');
  for (const [i, line] of lines.entries()) {
    const trimmed = line.trim();
    const uses = trimmed.match(/^(?:-\s*)?uses:\s*(\S+)/);
    if (uses) {
      const ref = uses[1];
      if (!/@[0-9a-f]{40}$/.test(ref)) {
        issues.push({ line: i + 1, code: 'UNPINNED_ACTION', detail: ref });
      }
    }
    if (trimmed.includes('pull_request_target')) {
      issues.push({ line: i + 1, code: 'PULL_REQUEST_TARGET', detail: trimmed });
    }
    if (!allowReleaseWorkflow) {
      if (/\bsecrets\./.test(trimmed)) {
        issues.push({ line: i + 1, code: 'SECRET_REFERENCE', detail: trimmed });
      }
      if (/(twine\s+upload|npm\s+publish|docker\s+push|gh\s+release\s+create)/.test(trimmed)) {
        issues.push({ line: i + 1, code: 'PUBLICATION_COMMAND', detail: trimmed });
      }
      if (/^\s*[A-Za-z_-]+:\s*write(-all)?\s*$/.test(line)) {
        issues.push({ line: i + 1, code: 'WRITE_PERMISSION', detail: trimmed });
      }
    }
  }
  if (!/^\s*permissions:/m.test(text)) {
    issues.push({ line: 0, code: 'MISSING_PERMISSIONS', detail: file });
  }
  if (!/^\s*contents:\s*read\s*$/m.test(text)) {
    issues.push({ line: 0, code: 'MISSING_CONTENTS_READ', detail: file });
  }
  return issues;
}

export function parsePins(text) {
  const pins = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || !line.includes('==')) continue;
    const [name, version] = line.split('==', 2);
    pins.push({ name: name.trim().toLowerCase(), version: version.trim() });
  }
  return pins;
}

function loadLicenseInventory(root) {
  const path = join(root, 'scripts/release/dependency-licenses.json');
  if (!existsSync(path)) return { error: 'scripts/release/dependency-licenses.json missing' };
  return { data: JSON.parse(readFileSync(path, 'utf8')), hash: sha256(readFileSync(path)) };
}

export function licenseInventoryIssues(root, inventory) {
  const issues = [];
  if (!inventory || !Array.isArray(inventory.components)) {
    return ['dependency-licenses.json has no components array'];
  }
  const expected = new Map();
  for (const [file, scope] of [
    ['engine/requirements.lock', 'runtime'],
    ['engine/requirements-dev.lock', 'dev'],
  ]) {
    const abs = join(root, file);
    if (!existsSync(abs)) {
      issues.push(`missing lockfile: ${file}`);
      continue;
    }
    const text = readFileSync(abs, 'utf8');
    const declaredHash = inventory.lockfiles?.[file];
    if (declaredHash !== sha256(readFileSync(abs))) {
      issues.push(`lockfile hash mismatch in license inventory: ${file}`);
    }
    for (const pin of parsePins(text)) {
      const key = `pypi:${pin.name}@${pin.version}`;
      expected.set(key, { ecosystem: 'pypi', name: pin.name, version: pin.version, scope });
    }
  }
  const npmLock = join(root, 'engine/sdk-ts/package-lock.json');
  if (existsSync(npmLock)) {
    const raw = readFileSync(npmLock);
    if (inventory.lockfiles?.['engine/sdk-ts/package-lock.json'] !== sha256(raw)) {
      issues.push('lockfile hash mismatch in license inventory: engine/sdk-ts/package-lock.json');
    }
    const lock = JSON.parse(raw.toString('utf8'));
    for (const [key, value] of Object.entries(lock.packages || {})) {
      if (!key) continue;
      const name = key.split('node_modules/').pop();
      expected.set(`npm:${name}@${value.version}`, {
        ecosystem: 'npm', name, version: value.version, scope: 'sdk-dev',
      });
    }
  }
  const actual = new Map(
    inventory.components.map((c) => [
      `${c.ecosystem}:${String(c.name).toLowerCase()}@${c.version}`,
      c,
    ]),
  );
  for (const [key, want] of expected) {
    if (!actual.has(key)) {
      issues.push(`license inventory missing component: ${key}`);
      continue;
    }
    const component = actual.get(key);
    if (component.scope !== want.scope) {
      issues.push(`scope mismatch for ${key}: ${component.scope} != ${want.scope}`);
    }
    if (component.allowed !== true) issues.push(`disallowed license for ${key}: ${component.license}`);
    const allowed = new Set(inventory.policy?.allowed || []);
    const expr = String(component.license || '');
    const parts = expr.split(/\s+OR\s+/);
    if (!parts.every((p) => allowed.has(p))) {
      issues.push(`license expression outside policy for ${key}: ${expr}`);
    }
  }
  for (const key of actual.keys()) {
    if (!expected.has(key)) issues.push(`license inventory has unexpected component: ${key}`);
  }
  return issues;
}

export function buildSbom(root, inventory, sourceCommit) {
  const pyproject = join(root, 'engine/pyproject.toml');
  let version = '0.0.0';
  if (existsSync(pyproject)) {
    const match = readFileSync(pyproject, 'utf8').match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (match) version = match[1];
  }
  const components = [...inventory.components]
    .sort((a, b) => `${a.ecosystem}:${a.name}`.localeCompare(`${b.ecosystem}:${b.name}`))
    .map((c) => {
      const purl = c.ecosystem === 'pypi'
        ? `pkg:pypi/${c.name.replace(/_/g, '-')}@${c.version}`
        : `pkg:npm/${c.name}@${c.version}`;
      const license = String(c.license || 'UNKNOWN');
      const entry = {
        type: 'library',
        'bom-ref': purl,
        name: c.name,
        version: c.version,
        purl,
        scope: c.scope === 'runtime' ? 'required' : 'optional',
      };
      if (license.includes(' OR ') || license.includes(' AND ')) {
        entry.licenses = [{ expression: license }];
      } else {
        entry.licenses = [{ license: { id: license } }];
      }
      return entry;
    });
  const runtimeRefs = components
    .filter((c) => c.scope === 'required')
    .map((c) => c['bom-ref']);
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      component: {
        type: 'application',
        'bom-ref': 'sqlward-source',
        name: 'sqlward',
        version,
        description: 'SqlWard offline SQL lineage and security engine source tree',
        properties: [
          { name: 'sqlward:sourceCommit', value: sourceCommit || 'WORKTREE' },
          { name: 'sqlward:license', value: 'Apache-2.0' },
        ],
      },
    },
    components,
    dependencies: [{ ref: 'sqlward-source', dependsOn: runtimeRefs }],
  };
}

function validateSbom(sbom) {
  const issues = [];
  if (sbom.bomFormat !== 'CycloneDX') issues.push('bomFormat must be CycloneDX');
  if (sbom.specVersion !== '1.5') issues.push('specVersion must be 1.5');
  if (!Array.isArray(sbom.components) || sbom.components.length === 0) {
    issues.push('SBOM components missing');
  }
  for (const c of sbom.components || []) {
    if (!c['bom-ref'] || !c.name || !c.version || !c.purl) {
      issues.push(`SBOM component incomplete: ${JSON.stringify(c)}`);
    }
    if (!Array.isArray(c.licenses) || c.licenses.length === 0) {
      issues.push(`SBOM component has no license: ${c.name}`);
    }
  }
  return issues;
}

function publicReadmeIssues(root) {
  const issues = [];
  const readme = join(root, 'README.md');
  if (!existsSync(readme)) return ['README.md missing'];
  const text = readFileSync(readme, 'utf8');
  for (const phrase of [
    'Do not publish this repository',
    'Private design baseline',
    'not a released product',
  ]) {
    if (text.includes(phrase)) {
      issues.push({ code: 'PRIVATE_README', phrase });
    }
  }
  return issues;
}

function packageGuardIssues(root, manifest = null) {
  const blocking = [];
  const failures = [];
  const unlocked = Boolean(manifest?.ownerSignoff?.packageReleaseUnlocked) && existsSync(join(root, 'LICENSE'));
  const pyproject = join(root, 'engine/pyproject.toml');
  if (existsSync(pyproject)) {
    const text = readFileSync(pyproject, 'utf8');
    if (unlocked) {
      if (!/^\s*license\s*=\s*["']Apache-2\.0["']/m.test(text)) {
        failures.push('engine/pyproject.toml missing PEP 639 license = "Apache-2.0" after owner license sign-off');
      }
    } else if (!text.includes('Private :: Do Not Upload')) {
      blocking.push('engine/pyproject.toml lost the private upload classifier before owner release approval');
    }
  } else {
    failures.push('engine/pyproject.toml missing');
  }
  const sdk = join(root, 'engine/sdk-ts/package.json');
  if (existsSync(sdk)) {
    const pkg = JSON.parse(readFileSync(sdk, 'utf8'));
    if (unlocked) {
      if (pkg.license !== 'Apache-2.0') {
        failures.push('SDK package.json must declare license Apache-2.0 after owner license sign-off');
      }
    } else if (pkg.private !== true) {
      blocking.push('SDK package.json must remain private=true before owner release approval');
    }
    if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
      failures.push('SDK must remain runtime dependency-free');
    }
    if (pkg.publishConfig && !manifest?.ownerSignoff?.registryUploadAuthorized) {
      blocking.push('SDK package.json must not declare publishConfig before registry upload authorization');
    }
  } else {
    failures.push('engine/sdk-ts/package.json missing');
  }
  return { blocking, failures };
}

function requiredDocIssues(root) {
  const required = [
    'README.md',
    'SECURITY.md',
    'THIRD_PARTY_NOTICES.md',
    'docs/architecture/9p6a5.md',
    'docs/architecture/adr-001-package-naming-and-versioning.md',
    'docs/architecture/adr-002-public-package-naming.md',
  ];
  return required.filter((p) => !existsSync(join(root, p)));
}

function thirdPartyNoticesIssues(root, inventory) {
  const path = join(root, 'THIRD_PARTY_NOTICES.md');
  if (!existsSync(path)) return ['THIRD_PARTY_NOTICES.md missing'];
  const text = readFileSync(path, 'utf8');
  const issues = [];
  for (const c of inventory.components || []) {
    if (!text.includes(c.name) || !text.includes(c.version)) {
      issues.push(`THIRD_PARTY_NOTICES.md missing ${c.name} ${c.version}`);
    }
  }
  return issues;
}

export function runAudit({
  root,
  requireExact = false,
  out = null,
  sbomOut = null,
  commit = null,
  manifestPath = null,
  exclusionsPath = null,
}) {
  root = resolve(root);
  const manifestFile = manifestPath ? resolve(manifestPath) : join(root, 'scripts/release/public-release-manifest.json');
  const checks = [];
  const add = (id, status, summary, details = null) => checks.push({ id, status, summary, details });

  if (!existsSync(manifestFile)) {
    throw new Error(`manifest not found: ${manifestFile}`);
  }
  const manifestRaw = readFileSync(manifestFile);
  const manifest = JSON.parse(manifestRaw.toString('utf8'));
  let exclusions = manifest.exclude || [];
  let exclusionsRaw = null;
  if (exclusionsPath) {
    const exclusionsFile = resolve(exclusionsPath);
    if (!existsSync(exclusionsFile)) throw new Error(`exclusions not found: ${exclusionsFile}`);
    exclusionsRaw = readFileSync(exclusionsFile);
    const parsed = JSON.parse(exclusionsRaw.toString('utf8'));
    exclusions = Array.isArray(parsed) ? parsed : parsed.exclude || [];
  }
  const activeExclusions = exclusions;
  const manifestIssues = validateManifest(manifest, activeExclusions);
  add('manifest', manifestIssues.length ? 'FAIL' : 'PASS',
    manifestIssues.length ? 'manifest configuration invalid' : `${manifest.include.length} include roots, ${activeExclusions.length} exclusions`,
    manifestIssues);

  const included = expandIncludes(root, manifest.include);
  if (included.escaped.length || included.symlinkRoots.length) {
    add('include-safety', 'FAIL', 'include roots escape the repository or are symlinks', {
      escaped: included.escaped,
      symlinkRoots: included.symlinkRoots,
    });
  } else {
    add('include-safety', 'PASS', 'include roots stay within the repository and are not symlinks');
  }
  const required = new Set(manifest.requiredBeforePublication || []);
  const missingRequired = included.missing.filter((p) => required.has(p));
  const missingUnexpected = included.missing.filter((p) => !required.has(p));
  if (missingUnexpected.length) {
    add('include-presence', 'FAIL', 'declared include roots missing', missingUnexpected);
  } else {
    add('include-presence', 'PASS',
      missingRequired.length
        ? `${manifest.include.length - missingRequired.length} of ${manifest.include.length} include roots present; ${missingRequired.join(', ')} gated`
        : `all ${manifest.include.length} include roots present`);
  }

  // Build artifacts and symlinks must never be exported.
  const inventoryFiles = walkFiles(root);
  const artifactDirs = [];
  (function findArtifactDirs(prefix = '') {
    const dir = prefix ? join(root, prefix) : root;
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
      if (SKIP_DIRS.has(ent.name) || SKIP_SUFFIXES.some((s) => ent.name.endsWith(s))) {
        artifactDirs.push(rel);
      } else {
        findArtifactDirs(rel);
      }
    }
  })();
  if (requireExact && artifactDirs.length) {
    add('build-artifacts', 'FAIL', 'candidate contains build/VCS directories', artifactDirs);
  } else {
    add('build-artifacts', 'PASS', requireExact ? 'no build/VCS directories in candidate' : 'build directories ignored in repo mode');
  }

  const symlinks = inventoryFiles.filter((f) => f.symlink).map((f) => f.path);
  add('symlinks', symlinks.length ? 'FAIL' : 'PASS', symlinks.length ? 'symlinks are not allowed' : 'no symlinks', symlinks);

  const banned = [];
  for (const f of inventoryFiles) {
    const base = f.path.split('/').pop();
    const lower = base.toLowerCase();
    if (
      BANNED_BASENAMES.has(base) ||
      BANNED_BASENAMES.has(lower) ||
      BANNED_SUFFIXES.some((s) => lower.endsWith(s)) ||
      lower.startsWith('credentials') ||
      lower.endsWith('.log') && !f.path.startsWith('evidence/')
    ) {
      banned.push(f.path);
    }
  }
  add('banned-files', banned.length ? 'FAIL' : 'PASS', banned.length ? 'credential-like files present' : 'no credential-like files', banned);

  if (requireExact) {
    const expected = new Set(included.files.map((f) => f.path));
    const actual = new Set(inventoryFiles.map((f) => f.path));
    const extra = [...actual].filter((p) => !expected.has(p));
    const missing = [...expected].filter((p) => !actual.has(p));
    add('candidate-file-set', extra.length || missing.length ? 'FAIL' : 'PASS',
      extra.length || missing.length ? 'candidate file set differs from manifest' : `${actual.size} files match the declared public surface`,
      { extra, missing });
    const excludedPresent = [];
    for (const entry of activeExclusions) {
      const p = norm(typeof entry === 'string' ? entry : entry.path);
      if (existsSync(join(root, p))) excludedPresent.push(p);
    }
    add('excluded-paths', excludedPresent.length ? 'FAIL' : 'PASS',
      excludedPresent.length ? 'excluded paths present in candidate' : 'no excluded path present', excludedPresent);
  } else {
    const internal = new Set();
    for (const entry of activeExclusions) {
      const p = norm(typeof entry === 'string' ? entry : entry.path);
      if (existsSync(join(root, p))) internal.add(p);
    }
    add('excluded-paths', 'PASS', `${internal.size} internal paths remain outside the public surface`, [...internal]);
  }

  const contentFindings = [];
  const includedPaths = requireExact
    ? inventoryFiles.map((f) => f.path)
    : included.files.map((f) => f.path);
  for (const rel of includedPaths) {
    const abs = join(root, rel);
    if (!existsSync(abs) || statSync(abs).isDirectory()) continue;
    if (!isTextFile(rel)) continue;
    const text = readText(root, rel);
    if (text === null) continue;
    for (const finding of scanText(text)) contentFindings.push({ file: rel, ...finding });
  }
  add('content-exposure', contentFindings.length ? 'FAIL' : 'PASS',
    contentFindings.length ? `${contentFindings.length} private/host/secret pattern matches` : `${includedPaths.length} files scanned, 0 matches`,
    contentFindings.slice(0, 50));

  const license = loadLicenseInventory(root);
  if (license.error) {
    add('licenses', 'FAIL', license.error);
  } else {
    const issues = licenseInventoryIssues(root, license.data);
    add('licenses', issues.length ? 'FAIL' : 'PASS',
      issues.length ? 'dependency license inventory inconsistent' : `${license.data.components.length} components, all within policy`,
      issues);
    const noticeIssues = thirdPartyNoticesIssues(root, license.data);
    add('third-party-notices', noticeIssues.length ? 'FAIL' : 'PASS',
      noticeIssues.length ? 'third-party notices incomplete' : 'all components listed', noticeIssues);
    const sbom = buildSbom(root, license.data, commit);
    const sbomIssues = validateSbom(sbom);
    add('sbom', sbomIssues.length ? 'FAIL' : 'PASS',
      sbomIssues.length ? 'generated SBOM invalid' : `${sbom.components.length} components, deterministic CycloneDX 1.5`,
      sbomIssues);
    if (!sbomIssues.length && sbomOut) {
      mkdirSync(dirname(resolve(sbomOut)), { recursive: true });
      writeFileSync(resolve(sbomOut), `${JSON.stringify(sbom, null, 2)}\n`);
    }
  }

  const workflowPaths = includedPaths.filter((p) => p.startsWith('.github/workflows/'));
  if (!workflowPaths.length) {
    add('ci-workflows', 'FAIL', 'no public CI workflow included');
  } else {
    const workflowIssues = [];
    const allowReleaseWorkflow = Boolean(manifest?.ownerSignoff?.registryUploadAuthorized);
    for (const rel of workflowPaths) {
      const text = readText(root, rel);
      if (text === null) continue;
      for (const issue of checkWorkflowText(text, rel, { allowReleaseWorkflow })) workflowIssues.push({ file: rel, ...issue });
    }
    add('ci-workflows', workflowIssues.length ? 'FAIL' : 'PASS',
      workflowIssues.length ? 'workflow policy violations' : `${workflowPaths.length} workflow(s) pinned and read-only`,
      workflowIssues);
  }

  const packages = packageGuardIssues(root, manifest);
  add('package-guards', packages.failures.length ? 'FAIL' : packages.blocking.length ? 'BLOCKED' : 'PASS',
    packages.failures.length ? 'package metadata invalid' : packages.blocking.length ? 'publication guard requires owner approval' : 'package guards intact',
    [...packages.failures, ...packages.blocking]);

  const readmeIssues = publicReadmeIssues(root);
  add('public-readme', readmeIssues.length ? 'BLOCKED' : 'PASS',
    readmeIssues.length ? 'README still contains private-publication language' : 'README is public-safe', readmeIssues);

  const docIssues = requiredDocIssues(root);
  add('required-docs', docIssues.length ? 'FAIL' : 'PASS',
    docIssues.length ? 'required public documents missing' : 'all required public documents present', docIssues);

  const licenseFile = existsSync(join(root, 'LICENSE'));
  add('license-file', licenseFile ? 'PASS' : 'BLOCKED',
    licenseFile ? 'LICENSE present' : 'LICENSE absent: owner/legal decision required',
    licenseFile ? null : ['license-selection']);

  const ownerDecisions = manifest.ownerDecisions || [];
  const pendingDecisions = ownerDecisions.filter((d) => d.status !== 'approved');
  add('owner-decisions', pendingDecisions.length ? 'BLOCKED' : 'PASS',
    pendingDecisions.length ? `${pendingDecisions.length} owner decisions remain open` : 'no owner decisions pending',
    pendingDecisions.map((d) => `${d.id}:${d.status}`));

  const failures = checks.filter((c) => c.status === 'FAIL');
  const blocked = checks.filter((c) => c.status === 'BLOCKED');
  const overallStatus = failures.length ? 'FAIL' : blocked.length ? 'BLOCKED' : 'PASS';
  const report = {
    schemaVersion: '1.0.0',
    stage: 'M4',
    mode: requireExact ? 'candidate' : 'repository',
    root,
    sourceCommit: commit,
    manifestSha256: sha256(manifestRaw),
    exclusionsSha256: exclusionsRaw ? sha256(exclusionsRaw) : null,
    exclusionCount: activeExclusions.length,
    fileCount: inventoryFiles.length,
    includedFileCount: includedPaths.length,
    overallStatus,
    releaseReady: overallStatus === 'PASS',
    checks,
    ownerDecisions,
  };
  if (out) {
    mkdirSync(dirname(resolve(out)), { recursive: true });
    writeFileSync(resolve(out), `${JSON.stringify(report, null, 2)}\n`);
  }
  return report;
}

function parseArgs(argv) {
  const args = { root: '.', requireExact: false, out: null, sbomOut: null, commit: null, manifest: null, exclusions: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--root') args.root = argv[++i];
    else if (arg === '--require-exact') args.requireExact = true;
    else if (arg === '--out') args.out = argv[++i];
    else if (arg === '--sbom') args.sbomOut = argv[++i];
    else if (arg === '--commit') args.commit = argv[++i];
    else if (arg === '--manifest') args.manifest = argv[++i];
    else if (arg === '--exclusions') args.exclusions = argv[++i];
    else if (arg === '--help' || arg === '-h') {
      console.log('usage: audit-public-release.mjs [--root DIR] [--require-exact] [--out FILE] [--sbom FILE] [--commit SHA] [--manifest FILE] [--exclusions FILE]');
      process.exit(0);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return args;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  try {
    const args = parseArgs(process.argv.slice(2));
    const report = runAudit({
      root: args.root,
      requireExact: args.requireExact,
      out: args.out,
      sbomOut: args.sbomOut,
      commit: args.commit,
      manifestPath: args.manifest,
      exclusionsPath: args.exclusions,
    });
    console.log(`M4 audit: ${report.overallStatus} (${report.checks.filter((c) => c.status === 'FAIL').length} fail, ${report.checks.filter((c) => c.status === 'BLOCKED').length} blocked)`);
    for (const c of report.checks) {
      if (c.status !== 'PASS') console.log(`  ${c.status.padEnd(7)} ${c.id}: ${c.summary}`);
    }
    process.exit(report.overallStatus === 'FAIL' ? 1 : 0);
  } catch (error) {
    console.error(`audit error: ${error.message}`);
    process.exit(2);
  }
}
