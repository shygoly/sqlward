## 1. Baseline
- [ ] Pin source SHA and inspect existing interfaces and fixtures.
## 2. Implementation
- [ ] Version catalog and policy contracts; resolve direct and indirect dependencies including predicates, joins, grouping, ordering, views and wildcards; bind trusted principal and catalog digest; deny forbidden dependencies and return NEED_CONTEXT for unresolved dependencies; preserve existing relation rules and receipts; never execute SQL.
## 3. Verification
- [ ] Synthetic allow/deny/unknown fixtures including aliases, CTEs, nested queries and missing catalog; native/WASM parity; no false allow on frozen high-risk fixtures; independent review; no claim of row-level enforcement.
- [ ] Run existing Rust, WASM, Node and zero-Python/secret-scan CI gates.
- [ ] Run strict OpenSpec validation and record commands, SHA and actual outcomes.
- [ ] Obtain independent review; owner approval required for release.
