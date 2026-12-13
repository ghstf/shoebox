## [shoebox_did-v0.4.0] - 2026-12-13

### Features

- Support P-256 public JWKs in DID docs
## [shoebox_did-v0.3.0] - 2026-12-11

### Features

- Add JSON encoding for DID docs

### Bug Fixes

- Reject duplicate key IDs and find embedded assertion keys

### Miscellaneous Tasks

- Prepare shoebox_did v0.3.0
## [shoebox_did-v0.2.0] - 2026-12-10

### Features

- Add assertion method lookup

### Documentation

- Add hex version badges to READMEs
- Add examples to all public functions

### Refactor

- Separate document decoding from validation

### Miscellaneous Tasks

- Prepare shoebox_did v0.2.0
## [shoebox_did-v0.1.0] - 2026-12-10

### Features

- Add bare DID parsing
- Parse fragment-only DID URLs
- Support DID URLs without fragments
- Parse query components in DID URLs
- Parse and validate DID URL paths
- Render absolute DID URLs
- Resolve relative DID URL references
- Parse minimal DID docs from JSON
- Parse DID doc controllers
- Parse verif method metadata in DID docs
- Parse Ed25519 public JWKs in DID docs
- Parse authentication references in DID docs
- Parse all verification relationships in DID docs
- Parse alsoKnownAs aliases
- Parse DID doc services

### Documentation

- Explain parser invariants
- Add package READMEs

### Miscellaneous Tasks

- Prepare shoebox_did v0.1.0
