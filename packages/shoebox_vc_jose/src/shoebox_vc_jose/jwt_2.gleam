//// Compact JWS for W3C Verifiable Credentials (`vc+jwt`).

import gleam/bit_array
import gleam/dict
import gleam/json
import gleam/result
import gleam/string
import gose
import gose/jose/jws
import shoebox_vc/vc_2 as vc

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
/// is `vc+jwt`. Call `vc_2.validate` first if you want to check the
/// credential's structure before signing.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{Some}
/// import gose/jose/jwk
/// import shoebox_vc/subject.{CredentialSubject}
/// import shoebox_vc/vc_2
/// import shoebox_vc_jose/jwt_2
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
///   CredentialSubject(
///     id: Some("did:example:alice"),
///     claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///   )
/// let credential = vc_2.new("https://example.org/issuer", subject)
/// assert vc_2.validate(credential) == Ok(Nil)
/// let assert Ok(_token) = jwt_2.sign(credential, key)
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
  let es256 = gose.DigitalSignature(gose.Ecdsa(gose.EcdsaP256))

  use signed <- result.try(
    jws.new(es256)
    |> jws.with_typ("vc+jwt")
    |> jws.sign(key, payload)
    |> result.map_error(JwsFailed),
  )

  jws.serialize_compact(signed) |> result.map_error(JwsFailed)
}

/// An error while verifying a compact VC JWT.
pub type VerifyError {
  /// The token could not be parsed as a compact JWS.
  InvalidToken(gose.GoseError)
  /// The configured key or signature failed ES256 verification.
  VerificationFailed(gose.GoseError)
  /// The payload is detached or unencoded.
  UnsupportedPayload
  /// The protected type identifies a different format.
  UnexpectedType(String)
  /// The payload is not valid UTF-8.
  InvalidPayloadEncoding
  /// The payload could not be decoded as a credential.
  InvalidCredentialJson(json.DecodeError)
  /// The credential contains a top-level `vc` or `vp` claim.
  ReservedClaim(String)
  /// The decoded credential failed structural validation.
  InvalidCredential(vc.ValidationError)
  /// The credential's issuer differs from the expected issuer.
  IssuerMismatch
}

/// Verifies a compact ES256 VC JWT with an authorized P-256 public key.
///
/// Checks credential structure and matches the issuer against `expected_issuer`.
/// The protected `typ` is optional.
pub fn verify(
  token: String,
  key: gose.Key(String),
  expected_issuer: String,
) -> Result(vc.Credential, VerifyError) {
  use parsed <- result.try(
    jws.parse_compact(token) |> result.map_error(InvalidToken),
  )

  use Nil <- result.try(
    case jws.is_detached(parsed) || jws.has_unencoded_payload(parsed) {
      True -> Error(UnsupportedPayload)
      False -> Ok(Nil)
    },
  )

  let es256 = gose.DigitalSignature(gose.Ecdsa(gose.EcdsaP256))
  use verifier <- result.try(
    jws.verifier(es256, keys: [key])
    |> result.map_error(VerificationFailed),
  )
  use Nil <- result.try(
    jws.verify(verifier, parsed) |> result.map_error(VerificationFailed),
  )

  use Nil <- result.try(case jws.typ(parsed) {
    Error(Nil) -> Ok(Nil)
    Ok(typ) ->
      case string.lowercase(typ) {
        "vc+jwt" | "application/vc+jwt" -> Ok(Nil)
        _ -> Error(UnexpectedType(typ))
      }
  })

  use payload <- result.try(
    parsed
    |> jws.payload
    |> bit_array.to_string
    |> result.replace_error(InvalidPayloadEncoding),
  )
  use credential <- result.try(
    vc.parse(payload) |> result.map_error(InvalidCredentialJson),
  )

  use Nil <- result.try(
    case
      dict.has_key(credential.extensions, "vc"),
      dict.has_key(credential.extensions, "vp")
    {
      True, _ -> Error(ReservedClaim("vc"))
      False, True -> Error(ReservedClaim("vp"))
      False, False -> Ok(Nil)
    },
  )
  use Nil <- result.try(
    vc.validate(credential) |> result.map_error(InvalidCredential),
  )

  case credential.issuer == expected_issuer {
    True -> Ok(credential)
    False -> Error(IssuerMismatch)
  }
}
