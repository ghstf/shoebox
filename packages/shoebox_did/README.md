# Shoebox DID

_Decentralized identifiers for Gleam._

Parse bare DIDs, DID URLs, and JSON DID documents. Document support includes
controllers, aliases, verification relationships, Ed25519 and P-256 public JWKs, and
services.

[DID Core 1.0](https://www.w3.org/TR/did-1.0/)

## Installation

Add this entry to your `gleam.toml`.

```toml
[dependencies]
shoebox_did = { git = "https://github.com/ghstf/shoebox.git", ref = "shoebox_did-v0.4.0", path = "packages/shoebox_did" }
```

Check the [GitHub tags](https://github.com/ghstf/shoebox/tags) for newer `shoebox_did-v…` releases.

## Usage

```gleam
import shoebox_did as did

pub fn main() {
  let assert Ok(identifier) = did.parse("did:example:alice")

  assert did.method(identifier) == "example"
}
```
