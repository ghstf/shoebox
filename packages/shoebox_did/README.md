# Shoebox DID

_Decentralized identifiers for Gleam._

Parse bare DIDs, DID URLs, and JSON DID documents. Document support includes
controllers, aliases, verification relationships, Ed25519 and P-256 public JWKs, and
services.

[DID Core 1.0](https://www.w3.org/TR/did-1.0/)

## Installation

See the [Shoebox installation guide](https://github.com/ghstf/shoebox#installation) for the latest release tag and Git dependency syntax.

## Usage

```gleam
import shoebox_did as did

pub fn main() {
  let assert Ok(identifier) = did.parse("did:example:alice")

  assert did.method(identifier) == "example"
}
```
