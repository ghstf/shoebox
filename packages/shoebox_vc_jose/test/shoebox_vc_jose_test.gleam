import gleam/bit_array
import gleam/dict
import gleam/dynamic
import gleam/option.{Some}
import gleedoc
import gleeunit
import gose
import gose/jose/jwk
import gose/jose/jws
import shoebox_vc as vc
import shoebox_vc_jose/jwt

// Synthetic P-256 private key for tests.
const signing_jwk =
  "{
  \"kty\": \"EC\",
  \"crv\": \"P-256\",
  \"x\": \"2eMivLwf6Bw5r8WOkOem_GvmPLUeeCVALzh0vnjAPwM\",
  \"y\": \"at5vPIX0qG7J4mQe1vuB7WEu21MZM7JC_G5lTn5mDrI\",
  \"d\": \"6R7Z7SEf_cX21RaOWWucKgsALe5J1HkTAsIqfLepR0w\"
}"

pub fn main() {
  gleedoc.default()
  |> gleedoc.run_with(gleeunit.main)
}

pub fn signs_a_compact_vc_jwt_test() {
  let subject =
    vc.CredentialSubject(
      id: Some("did:example:alice"),
      claims: dict.from_list([#("name", dynamic.string("Alice"))]),
    )
  let credential = vc.new("https://example.org/issuer", subject)
  let assert Ok(signing_key) = jwk.from_json(signing_jwk)
  let assert Ok(public_key) = gose.public_key(signing_key)
  let algorithm = gose.DigitalSignature(gose.Ecdsa(gose.EcdsaP256))
  let assert Ok(verifier) = jws.verifier(algorithm, keys: [public_key])

  let assert Ok(token) = jwt.sign(credential, signing_key)
  let assert Ok(parsed) = jws.parse_compact(token)
  let assert Ok(Nil) = jws.verify(verifier, parsed)

  assert jws.typ(parsed) == Ok("vc+jwt")
  let assert Ok(payload) = parsed |> jws.payload |> bit_array.to_string
  assert vc.parse(payload) == Ok(credential)
}
