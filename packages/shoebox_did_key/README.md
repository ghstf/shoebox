# Shoebox DID Key

_Ed25519 and P-256 did:key resolution for Gleam._

Resolve base58btc Ed25519 and P-256 `did:key` identifiers offline. The resulting DID
document exposes the public key as a JWK for signing relationships.

[did:key Method 0.9](https://w3c-ccg.github.io/did-key-spec/)

## Installation

Add this entry to your `gleam.toml`.

```toml
[dependencies]
shoebox_did_key = { git = "https://github.com/ghstf/shoebox.git", ref = "shoebox_did_key-v0.3.0", path = "packages/shoebox_did_key" }
```

Check the [GitHub tags](https://github.com/ghstf/shoebox/tags) for newer `shoebox_did_key-v…` releases.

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
