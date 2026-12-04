## 1. Baseline
- [ ] Pin source SHA and inspect existing interfaces and fixtures.
## 2. Implementation
- [ ] Build static playground with five synthetic examples using actual WASM APIs; test offline after assets load and no external data transmission; verify npm wasm/sdk/glue packaging, SBOM and platform binaries; validate official registry metadata and OIDC publishing in dry run; owner approves actual release.
## 3. Verification
- [ ] Browser tests against real WASM; package install smoke tests; CI and secret scans pass; registry identity verified; no release or credential changes without owner approval.
- [ ] Run existing Rust, WASM, Node and zero-Python/secret-scan CI gates.
- [ ] Run strict OpenSpec validation and record commands, SHA and actual outcomes.
- [ ] Obtain independent review; owner approval required for release.
