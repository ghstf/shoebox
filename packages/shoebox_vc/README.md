# Shoebox VC

_Verifiable Credentials Data Model 1.1 and 2.0 for Gleam._

Create, parse, encode, and structurally validate credentials with a string
issuer and one subject. Custom claims and extension fields are preserved.

- `shoebox_vc/vc_1` implements a subset of [W3C Verifiable Credentials Data Model v1.1](https://www.w3.org/TR/vc-data-model-1.1/). It requires `issuanceDate` and supports optional `expirationDate`.
- `shoebox_vc/vc_2` implements a subset of [W3C Verifiable Credentials Data Model v2.0](https://www.w3.org/TR/vc-data-model-2.0/). It supports optional `validFrom` and `validUntil`.

## Installation

Add this entry to your `gleam.toml`.

```toml
[dependencies]
shoebox_vc = { git = "https://github.com/ghstf/shoebox.git", ref = "shoebox_vc-v0.2.0", path = "packages/shoebox_vc" }
```

Check the [GitHub tags](https://github.com/ghstf/shoebox/tags) for newer `shoebox_vc-v…` releases.

## Usage

Create a VCDM 2.0 credential, encode it as JSON, then parse and validate it.

```gleam
import gleam/dict
import gleam/dynamic
import gleam/json
import gleam/option.{Some}
import shoebox_vc/subject.{CredentialSubject}
import shoebox_vc/vc_2 as vc

pub fn main() {
  let subject =
    CredentialSubject(
      id: Some("did:example:alice"),
      claims: dict.from_list([#("name", dynamic.string("Alice"))]),
    )
  let credential = vc.new("https://example.org/community", subject)
  let assert Ok(encoded) = vc.to_json(credential)
  let assert Ok(decoded) = vc.parse(json.to_string(encoded))

  assert vc.validate(decoded) == Ok(Nil)
}
```

For VCDM 1.1, pass the issuance date when creating the credential.

```gleam
import gleam/dict
import gleam/dynamic
import gleam/option.{Some}
import shoebox_vc/subject.{CredentialSubject}
import shoebox_vc/vc_1

pub fn main() {
  let subject =
    CredentialSubject(
      id: Some("did:example:alice"),
      claims: dict.from_list([#("name", dynamic.string("Alice"))]),
    )
  let credential =
    vc_1.new("https://example.org/community", subject, "2026-01-01T00:00:00Z")

  assert vc_1.validate(credential) == Ok(Nil)
}
```
