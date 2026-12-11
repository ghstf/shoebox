# Shoebox VC

_Verifiable Credentials Data Model 2.0 for Gleam._

[![Hex.pm Version](https://img.shields.io/hexpm/v/shoebox_vc?style=for-the-badge&color=%23ffaff3)](https://hex.pm/packages/shoebox_vc)

Create, parse, encode, and structurally validate credentials with a string
issuer and one subject object. Supports URL contexts, optional IDs and
validity bounds, and preserves custom claims and top-level extension fields.
Validation checks the base context, credential type, issuer URI scheme, and
presence of a subject claim. Validity bounds are carried as strings.

[W3C Verifiable Credentials Data Model v2.0](https://www.w3.org/TR/vc-data-model-2.0/)

## Installation

```sh
gleam add shoebox_vc gleam_stdlib gleam_json
```

## Usage

Create a credential, encode it as JSON, then parse and validate it.

```gleam
import gleam/dict
import gleam/dynamic
import gleam/json
import gleam/option.{Some}
import shoebox_vc as vc

pub fn main() {
  let subject =
    vc.CredentialSubject(
      id: Some("did:example:alice"),
      claims: dict.from_list([#("name", dynamic.string("Alice"))]),
    )
  let credential = vc.new("https://example.org/community", subject)
  let assert Ok(encoded) = vc.to_json(credential)
  let assert Ok(decoded) = vc.parse(json.to_string(encoded))

  assert vc.validate(decoded) == Ok(Nil)
}
```
