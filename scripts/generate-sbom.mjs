#!/usr/bin/env node
/**
 * Deterministic, zero-dependency CycloneDX 1.5 SBOM generator for SqlWard
 * from native/Cargo.lock (100% pure Node.js, zero Python required).
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const WORKSPACE_CRATES = new Set([
  "sqlward-ir",
  "sqlward-binding",
  "sqlward-lineage",
  "sqlward-adapter-polyglot",
  "sqlward-policy",
  "sqlward-adapters",
  "sqlward-semantic-core",
  "sqlward-semantic",
  "sqlward-worker",
  "sqlward-cli",
  "sqlward-wasm",
]);

function parseCargoLockPackages(tomlText) {
  const packages = [];
  const blocks = tomlText.split(/\r?\n\[\[package\]\]\r?\n/).slice(1);
  for (const block of blocks) {
    const get = (key) => {
      const m = block.match(new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, "m"));
      return m ? m[1] : "";
    };
    const name = get("name");
    const version = get("version");
    const source = get("source");
    const checksum = get("checksum");
    if (name && version) {
      packages.push({ name, version, source, checksum });
    }
  }
  return packages;
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = resolve(process.argv[2] || join(root, "dist", "sbom"));
const releaseVersion = JSON.parse(
  readFileSync(join(root, "packages", "wasm", "package.json"), "utf8"),
).version;
if (!releaseVersion || typeof releaseVersion !== "string") {
  throw new Error("Unable to read version from packages/wasm/package.json");
}
const lockPath = join(root, "native", "Cargo.lock");
const lockBuf = readFileSync(lockPath);
const lockSha = createHash("sha256").update(lockBuf).digest("hex");
const packages = parseCargoLockPackages(lockBuf.toString("utf8"));

const seen = new Set();
const components = [];
for (const pkg of packages.sort((a, b) =>
  a.name === b.name ? a.version.localeCompare(b.version) : a.name.localeCompare(b.name),
)) {
  if (WORKSPACE_CRATES.has(pkg.name)) continue;
  const purl = `pkg:cargo/${pkg.name}@${pkg.version}`;
  if (seen.has(purl)) continue;
  seen.add(purl);
  const entry = {
    type: "library",
    "bom-ref": purl,
    name: pkg.name,
    version: pkg.version,
    purl,
    scope: "required",
  };
  if (pkg.checksum && pkg.checksum.length === 64) {
    entry.hashes = [{ alg: "SHA-256", content: pkg.checksum }];
  }
  if (pkg.source) {
    entry.properties = [{ name: "cargo:source", value: pkg.source }];
  }
  components.push(entry);
}

const sbom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    component: {
      type: "application",
      "bom-ref": "sqlward-workspace",
      name: "sqlward",
      version: releaseVersion,
      licenses: [{ license: { id: "Apache-2.0" } }],
      properties: [
        { name: "sqlward:cargoLockSha256", value: lockSha },
        { name: "sqlward:pythonRequiredAtRuntime", value: "false" },
      ],
    },
  },
  components,
  dependencies: [
    {
      ref: "sqlward-workspace",
      dependsOn: components.map((c) => c["bom-ref"]),
    },
  ],
};

mkdirSync(outDir, { recursive: true });
const sbomPath = join(outDir, `sqlward-${releaseVersion}.cdx.json`);
const sbomText = JSON.stringify(sbom, null, 2) + "\n";
writeFileSync(sbomPath, sbomText, "utf8");
const sbomSha = createHash("sha256").update(sbomText).digest("hex");

console.log(
  JSON.stringify(
    {
      sbomPath,
      sbomSha256: sbomSha,
      cargoLockSha256: lockSha,
      thirdPartyCrateCount: components.length,
    },
    null,
    2,
  ),
);
