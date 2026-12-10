# Shoebox DID

_Decentralized identifiers for Gleam._

![Hex.pm Version](https://img.shields.io/hexpm/v/shoebox_did?style=for-the-badge&color=%23ffaff3)

Parse bare DIDs, DID URLs, and JSON DID documents. Document support includes
controllers, aliases, verification relationships, Ed25519 public JWKs, and
services.

[DID Core 1.0](https://www.w3.org/TR/did-1.0/)

## Installation

```sh
gleam add shoebox_did
```

## Usage

```gleam
import shoebox_did as did

pub fn main() {
  let assert Ok(identifier) = did.parse("did:example:alice")

  assert did.method(identifier) == "example"
}
```
