## 1. Baseline
- [ ] Pin source SHA and inspect existing interfaces and fixtures.
## 2. Implementation
- [ ] Audit public interfaces; distinguish column lineage from relation-level policy; move vertical adapter detail into docs/adapters; add contributing, issue/PR templates, llms.txt and tested MCP examples; distinguish planned from shipped features.
## 3. Verification
- [ ] Every advertised command runs against pinned release; no unsupported ACL claims or private references; independent documentation review.
- [ ] Run existing Rust, WASM, Node and zero-Python/secret-scan CI gates.
- [ ] Run strict OpenSpec validation and record commands, SHA and actual outcomes.
- [ ] Obtain independent review; owner approval required for release.
