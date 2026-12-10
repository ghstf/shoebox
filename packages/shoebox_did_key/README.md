# Shoebox DID Key

_Ed25519 did:key resolution for Gleam._

![Hex.pm Version](https://img.shields.io/hexpm/v/shoebox_did_key?style=for-the-badge&color=%23ffaff3)

Resolve base58btc Ed25519 `did:key` identifiers offline. The resulting DID
document exposes the public key as a JWK for signing relationships.

[did:key Method 0.9](https://w3c-ccg.github.io/did-key-spec/)

## Installation

```sh
gleam add shoebox_did shoebox_did_key
```

## Usage

Parse a `did:key` identifier and resolve it to a DID document.

```gleam
import shoebox_did as did
import shoebox_did/methods/key

pub fn main() {
  let identifier = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
  let assert Ok(subject) = did.parse(identifier)
  let assert Ok(document) = key.resolve(subject)

  assert document.id == subject
}
```
