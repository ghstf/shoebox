import gleam/bit_array
import gleam/dict
import gleam/dynamic
import gleam/json
import gleam/option.{Some}
import gleam/string
import gleedoc
import gleeunit
import gose
import gose/jose/jwk
import gose/jose/jws
import shoebox_vc as vc
import shoebox_vc_jose/jwt_2

// Synthetic P-256 private key for tests.
const signing_jwk =
  "{
  \"kty\": \"EC\",
  \"crv\": \"P-256\",
  \"x\": \"2eMivLwf6Bw5r8WOkOem_GvmPLUeeCVALzh0vnjAPwM\",
  \"y\": \"at5vPIX0qG7J4mQe1vuB7WEu21MZM7JC_G5lTn5mDrI\",
  \"d\": \"6R7Z7SEf_cX21RaOWWucKgsALe5J1HkTAsIqfLepR0w\"
}"

const issuer = "https://example.org/issuer"

const es256 = gose.DigitalSignature(gose.Ecdsa(gose.EcdsaP256))

pub fn main() {
  gleedoc.default()
  |> gleedoc.run_with(gleeunit.main)
}

pub fn signs_a_compact_vc_jwt_test() {
  let credential = example_credential()
  let assert Ok(signing_key) = jwk.from_json(signing_jwk)
  let assert Ok(public_key) = gose.public_key(signing_key)
  let assert Ok(verifier) = jws.verifier(es256, keys: [public_key])

  let assert Ok(token) = jwt_2.sign(credential, signing_key)
  let assert Ok(parsed) = jws.parse_compact(token)
  let assert Ok(Nil) = jws.verify(verifier, parsed)

  assert jws.typ(parsed) == Ok("vc+jwt")
  let assert Ok(payload) = parsed |> jws.payload |> bit_array.to_string
  assert vc.parse(payload) == Ok(credential)
}

pub fn verifies_a_compact_vc_jwt_test() {
  let #(credential, token, public_key) = signed_credential()

  assert jwt_2.verify(token, public_key, issuer) == Ok(credential)
}

pub fn rejects_a_different_issuer_test() {
  let #(_, token, public_key) = signed_credential()

  let assert Error(jwt_2.IssuerMismatch) =
    jwt_2.verify(token, public_key, "https://example.org/other")
}

pub fn rejects_a_tampered_payload_test() {
  let #(credential, token, public_key) = signed_credential()
  let assert Ok(key) = jwk.from_json(signing_jwk)

  let altered = vc.Credential(..credential, issuer: "https://example.org/other")
  let assert Ok(altered_token) = jwt_2.sign(altered, key)

  let assert [header, _, signature] = string.split(token, ".")
  let assert [_, altered_payload, _] = string.split(altered_token, ".")
  let tampered = string.join([header, altered_payload, signature], ".")

  let assert Error(jwt_2.VerificationFailed(_)) =
    jwt_2.verify(tampered, public_key, altered.issuer)
}

pub fn rejects_the_wrong_key_test() {
  let #(_, token, _) = signed_credential()
  let assert Ok(wrong_key) =
    jwk.from_json(
      "{
    \"kty\": \"EC\",
    \"crv\": \"P-256\",
    \"x\": \"lqUxy-SPTBJlVrAlm0W9ekBvO3gyzcg_WMmwYN2eS3s\",
    \"y\": \"BzLLBJ8YXZ5Ta-ImtdSrc-olPRkQiZz1yb_4ITX1DEY\"
  }",
    )

  let assert Error(jwt_2.VerificationFailed(_)) =
    jwt_2.verify(token, wrong_key, issuer)
}

pub fn accepts_an_absent_typ_header_test() {
  let credential = example_credential()
  let #(token, public_key) = sign_with_header(credential, jws.new(es256))

  assert jwt_2.verify(token, public_key, issuer) == Ok(credential)
}

pub fn rejects_a_different_typ_header_test() {
  let #(token, public_key) =
    sign_with_header(
      example_credential(),
      jws.new(es256) |> jws.with_typ("vp+jwt"),
    )

  assert jwt_2.verify(token, public_key, issuer)
    == Error(jwt_2.UnexpectedType("vp+jwt"))
}

pub fn rejects_reserved_claim_names_test() {
  let credential = example_credential()
  let credential =
    vc.Credential(
      ..credential,
      extensions: dict.from_list([#("vc", dynamic.string("legacy"))]),
    )
  let #(token, public_key) = sign_with_header(credential, jws.new(es256))

  assert jwt_2.verify(token, public_key, issuer)
    == Error(jwt_2.ReservedClaim("vc"))
}

pub fn rejects_an_invalid_credential_test() {
  let credential = vc.Credential(..example_credential(), types: [])
  let #(token, public_key) = sign_with_header(credential, jws.new(es256))

  let assert Error(jwt_2.InvalidCredential(vc.MissingVerifiableCredentialType)) =
    jwt_2.verify(token, public_key, issuer)
}

fn example_credential() {
  let subject =
    vc.CredentialSubject(
      id: Some("did:example:alice"),
      claims: dict.from_list([#("name", dynamic.string("Alice"))]),
    )

  vc.new(issuer, subject)
}

fn signed_credential() {
  let credential = example_credential()
  let assert Ok(key) = jwk.from_json(signing_jwk)
  let assert Ok(public_key) = gose.public_key(key)
  let assert Ok(token) = jwt_2.sign(credential, key)

  #(credential, token, public_key)
}

fn sign_with_header(
  credential: vc.Credential,
  header: jws.Jws(jws.Unsigned, jws.Built),
) {
  let assert Ok(key) = jwk.from_json(signing_jwk)
  let assert Ok(public_key) = gose.public_key(key)

  let assert Ok(encoded) = vc.to_json(credential)
  let payload = encoded |> json.to_string |> bit_array.from_string
  let assert Ok(signed) = jws.sign(header, key, payload)
  let assert Ok(token) = jws.serialize_compact(signed)

  #(token, public_key)
}
