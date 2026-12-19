## 1. Baseline
- [ ] Pin source SHA and inspect existing interfaces and fixtures.
## 2. Implementation
- [ ] Inspect native Cargo profiles; compare existing and optimized profiles with locked dependencies; compare PostgreSQL syntax acceptance against pinned libpg_query on licensed synthetic fixtures, separating syntax acceptance from policy authorization.
## 3. Verification
- [ ] Record clean build time, peak RSS, raw/gzip WASM bytes, warm/cold P50/P95/P99 and correctness disagreements; reject unexplained regressions; retain rollback profile.
- [ ] Run existing Rust, WASM, Node and zero-Python/secret-scan CI gates.
- [ ] Run strict OpenSpec validation and record commands, SHA and actual outcomes.
- [ ] Obtain independent review; owner approval required for release.
