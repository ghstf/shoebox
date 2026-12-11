//// Compact JWS for W3C Verifiable Credentials (`vc+jwt`).

import gleam/bit_array
import gleam/json
import gleam/result
import gose
import gose/jose/jws
import shoebox_vc as vc

/// An error while encoding a credential or producing a compact JWS.
pub type SignError {
  /// The credential could not be encoded as JSON.
  CredentialEncodingFailed(vc.EncodeError)
  /// Signing or compact serialization failed, for example with an incompatible key.
  JwsFailed(gose.GoseError)
}

/// Signs a credential as a compact ES256 VC JWT using a P-256 private key.
///
/// The credential JSON is the JWS payload, and the protected `typ` header
/// is `vc+jwt`. Call `shoebox_vc.validate` first if you want to check the
/// credential's structure before signing.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{Some}
/// import gose/jose/jwk
/// import shoebox_vc
/// import shoebox_vc_jose/jwt
///
/// // Synthetic key for this example. Use your issuer's private key in practice.
/// let assert Ok(key) =
///   jwk.from_json("{
///     \"kty\": \"EC\",
///     \"crv\": \"P-256\",
///     \"x\": \"2eMivLwf6Bw5r8WOkOem_GvmPLUeeCVALzh0vnjAPwM\",
///     \"y\": \"at5vPIX0qG7J4mQe1vuB7WEu21MZM7JC_G5lTn5mDrI\",
///     \"d\": \"6R7Z7SEf_cX21RaOWWucKgsALe5J1HkTAsIqfLepR0w\"
///   }")
/// let subject =
///   shoebox_vc.CredentialSubject(
///     id: Some("did:example:alice"),
///     claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///   )
/// let credential = shoebox_vc.new("https://example.org/issuer", subject)
/// assert shoebox_vc.validate(credential) == Ok(Nil)
/// let assert Ok(_token) = jwt.sign(credential, key)
/// ```
pub fn sign(
  credential: vc.Credential,
  key: gose.Key(String),
) -> Result(String, SignError) {
  use encoded <- result.try(
    credential
    |> vc.to_json
    |> result.map_error(CredentialEncodingFailed),
  )

  let payload = encoded |> json.to_string |> bit_array.from_string
  let algo = gose.DigitalSignature(gose.Ecdsa(gose.EcdsaP256))

  use signed <- result.try(
    jws.new(algo)
    |> jws.with_typ("vc+jwt")
    |> jws.sign(key, payload)
    |> result.map_error(JwsFailed),
  )

  jws.serialize_compact(signed) |> result.map_error(JwsFailed)
}
