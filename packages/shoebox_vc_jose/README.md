# Shoebox VC JOSE

_JOSE signatures for W3C Verifiable Credentials in Gleam._

Sign and verify compact credential JWTs with ES256 (P-256).

- `shoebox_vc_jose/jwt_1` implements the [VCDM 1.1 JWT encoding](https://www.w3.org/TR/vc-data-model-1.1/#jwt-encoding) used by `jwt_vc_json`. Verification takes a timestamp to check issuance and expiration.
- `shoebox_vc_jose/jwt_2` implements [VCDM 2.0 `vc+jwt`](https://www.w3.org/TR/vc-jose-cose/#with-jose).

## Installation

Add this entry to your `gleam.toml`.

```toml
[dependencies]
shoebox_vc_jose = { git = "https://github.com/ghstf/shoebox.git", ref = "shoebox_vc_jose-v0.2.0", path = "packages/shoebox_vc_jose" }
```

Check the [GitHub tags](https://github.com/ghstf/shoebox/tags) for newer `shoebox_vc_jose-v…` releases.

## Usage

Create a VCDM 2.0 credential, sign it with the issuer's private key, then
verify the token with the corresponding public key.

```gleam
import gleam/dict
import gleam/dynamic
import gleam/option.{Some}
import gose
import gose/jose/jwk
import shoebox_vc/subject.{CredentialSubject}
import shoebox_vc/vc_2 as vc
import shoebox_vc_jose/jwt_2

pub fn main() {
  let issuer = "https://example.org/community"
  let subject =
    CredentialSubject(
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
  let assert Ok(token) = jwt_2.sign(credential, signing_key)

  let assert Ok(public_key) = gose.public_key(signing_key)
  let assert Ok(verified) = jwt_2.verify(token, public_key, issuer)

  assert verified == credential
}
```
