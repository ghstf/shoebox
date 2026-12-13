# Shoebox DID Key

_Ed25519 and P-256 did:key resolution for Gleam._

Resolve base58btc Ed25519 and P-256 `did:key` identifiers offline. The resulting DID
document exposes the public key as a JWK for signing relationships.

[did:key Method 0.9](https://w3c-ccg.github.io/did-key-spec/)

## Installation

See the [Shoebox installation guide](https://github.com/ghstf/shoebox#installation) for the latest release tag and Git dependency syntax.

## Usage

Parse a `did:key` identifier and resolve it to a DID document.

```gleam
import shoebox_did as did
import shoebox_did/methods/key

pub fn main() {
  let identifier = "did:key:zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv"
  let assert Ok(subject) = did.parse(identifier)
  let assert Ok(document) = key.resolve(subject)

  assert document.id == subject
}
```
