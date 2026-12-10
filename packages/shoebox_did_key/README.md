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

```gleam
import shoebox_did as did
import shoebox_did/document
import shoebox_did/methods/key
import shoebox_did/url

pub fn main() {
  let fingerprint = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
  let identifier = "did:key:" <> fingerprint
  let assert Ok(subject) = did.parse(identifier)
  let assert Ok(doc) = key.resolve(subject)
  let assert Ok(id) = url.parse(identifier <> "#" <> fingerprint)
  let assert Ok(method) = document.find_assertion_method(doc, id)

  assert method.controller == subject
}
```
