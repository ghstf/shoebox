# Shoebox VC JOSE

_JOSE signatures for W3C Verifiable Credentials in Gleam._

[![Hex.pm Version](https://img.shields.io/hexpm/v/shoebox_vc_jose?style=for-the-badge&color=%23ffaff3)](https://hex.pm/packages/shoebox_vc_jose)

Sign and verify compact `vc+jwt` credentials with ES256 (P-256). Verification
checks the signature, credential structure, and expected issuer.

[W3C Verifiable Credentials using JOSE](https://www.w3.org/TR/vc-jose-cose/#with-jose)

## Installation

```sh
gleam add shoebox_vc_jose shoebox_vc gose gleam_stdlib
```

## Usage

Create a credential, sign it with the issuer's private key, then verify the
token with the corresponding public key.

```gleam
import gleam/dict
import gleam/dynamic
import gleam/option.{Some}
import gose
import gose/jose/jwk
import shoebox_vc as vc
import shoebox_vc_jose/jwt

pub fn main() {
  let issuer = "https://example.org/community"
  let subject =
    vc.CredentialSubject(
      id: Some("did:example:alice"),
      claims: dict.from_list([#("name", dynamic.string("Alice"))]),
    )
  let credential = vc.new(issuer, subject)

  // Synthetic key for this example.
  let assert Ok(signing_key) =
    jwk.from_json(
      "{
        \"kty\": \"EC\",
        \"crv\": \"P-256\",
        \"x\": \"2eMivLwf6Bw5r8WOkOem_GvmPLUeeCVALzh0vnjAPwM\",
        \"y\": \"at5vPIX0qG7J4mQe1vuB7WEu21MZM7JC_G5lTn5mDrI\",
        \"d\": \"6R7Z7SEf_cX21RaOWWucKgsALe5J1HkTAsIqfLepR0w\"
      }",
    )
  let assert Ok(token) = jwt.sign(credential, signing_key)

  let assert Ok(public_key) = gose.public_key(signing_key)
  let assert Ok(verified) = jwt.verify(token, public_key, issuer)

  assert verified == credential
}
```
