## 1. Baseline
- [ ] Pin source SHA and inspect existing interfaces and fixtures.
## 2. Implementation
- [ ] Audit pinned parser support per dialect; add explicit capability matrix and dialect-specific binding, lineage and policy fixtures; reject unsupported constructs; promote each dialect independently only after review.
## 3. Verification
- [ ] Native/WASM parity and negative fixtures; no silent fallback; unsupported syntax fails closed; optional release scope.
- [ ] Run existing Rust, WASM, Node and zero-Python/secret-scan CI gates.
- [ ] Run strict OpenSpec validation and record commands, SHA and actual outcomes.
- [ ] Obtain independent review; owner approval required for release.
