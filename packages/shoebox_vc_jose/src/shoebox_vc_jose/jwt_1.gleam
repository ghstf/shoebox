//// Compact JWS for W3C Verifiable Credentials Data Model 1.1.

import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/float
import gleam/int
import gleam/json
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/time/calendar
import gleam/time/timestamp.{type Timestamp}
import gose
import gose/jose/jws
import shoebox_vc/vc_1 as vc

const es256 = gose.DigitalSignature(gose.Ecdsa(gose.EcdsaP256))

/// An error while encoding or signing a credential JWT.
pub type SignError {
  /// The credential failed structural validation.
  InvalidCredentialForSigning(vc.ValidationError)
  /// The credential could not be encoded as JSON.
  CredentialEncodingFailed(vc.EncodeError)
  /// The issuance date is invalid RFC 3339 or outside the supported UTC years.
  InvalidIssuanceDate
  /// The expiration date is invalid RFC 3339 or outside the supported UTC years.
  InvalidExpirationDate
  /// JWS signing or compact serialization failed.
  JwsFailed(gose.GoseError)
}

/// Signs a VC 1.1 credential as a compact ES256 JWT.
/// Dates must be RFC 3339 strings. The JWT includes the credential in `vc`
/// and its registered JWT claims alongside it.
///
/// ## Example
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{Some}
/// import gleam/time/timestamp
/// import gose
/// import gose/jose/jwk
/// import shoebox_vc/subject.{CredentialSubject}
/// import shoebox_vc/vc_1
/// import shoebox_vc_jose/jwt_1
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
/// let issuer = "https://example.org/issuer"
/// let credential = vc_1.new(issuer, subject, "2026-01-01T00:00:00Z")
/// let assert Ok(token) = jwt_1.sign(credential, key)
///
/// let assert Ok(public_key) = gose.public_key(key)
/// let assert Ok(now) = timestamp.parse_rfc3339("2026-02-01T00:00:00Z")
/// assert jwt_1.verify(token, public_key, issuer, now) == Ok(credential)
/// ```
pub fn sign(
  credential: vc.Credential,
  key: gose.Key(String),
) -> Result(String, SignError) {
  use Nil <- result.try(
    vc.validate(credential) |> result.map_error(InvalidCredentialForSigning),
  )
  use issuance <- result.try(
    parse_credential_date(credential.issuance_date)
    |> result.replace_error(InvalidIssuanceDate),
  )
  use expiration <- result.try(case credential.expiration_date {
    None -> Ok(None)
    Some(date) ->
      parse_credential_date(date)
      |> result.map(Some)
      |> result.replace_error(InvalidExpirationDate)
  })
  use encoded <- result.try(
    vc.to_json(credential) |> result.map_error(CredentialEncodingFailed),
  )

  let fields =
    [
      #("iss", json.string(credential.issuer)),
      #("nbf", numeric_date(issuance)),
      #("vc", encoded),
    ]
    |> optional_claim("jti", credential.id, json.string)
    |> optional_claim("sub", credential.subject.id, json.string)
    |> optional_claim("exp", expiration, numeric_date)

  let header = jws.new(es256) |> jws.with_typ("JWT")
  let header = case gose.kid(key) {
    Ok(kid) -> jws.with_kid(header, kid)
    Error(Nil) -> header
  }
  let payload = fields |> json.object |> json.to_string |> bit_array.from_string

  use signed <- result.try(
    jws.sign(header, key, payload) |> result.map_error(JwsFailed),
  )

  jws.serialize_compact(signed) |> result.map_error(JwsFailed)
}

fn optional_claim(
  fields: List(#(String, json.Json)),
  name: String,
  value: Option(a),
  encode: fn(a) -> json.Json,
) -> List(#(String, json.Json)) {
  case value {
    Some(value) -> [#(name, encode(value)), ..fields]
    None -> fields
  }
}

fn numeric_date(value: Timestamp) -> json.Json {
  case timestamp.to_unix_seconds_and_nanoseconds(value) {
    #(seconds, 0) -> json.int(seconds)
    _ -> json.float(timestamp.to_unix_seconds(value))
  }
}

/// An error while verifying a credential JWT.
pub type VerifyError {
  /// The token could not be parsed as a compact JWS.
  InvalidToken(gose.GoseError)
  /// The configured key or signature failed ES256 verification.
  VerificationFailed(gose.GoseError)
  /// The payload is detached or unencoded.
  UnsupportedPayload
  /// The protected type differs from the expected JWT type.
  UnexpectedType(String)
  /// The JWT payload or reconstructed credential could not be decoded.
  InvalidCredentialJson(json.DecodeError)
  /// The token contains a top-level `vp` claim.
  UnexpectedPresentation
  /// The NumericDate is outside the supported RFC 3339 range.
  InvalidNumericDate(String)
  /// A mapped field disagrees with its JWT claim, or the claim is missing.
  ConflictingClaim(String)
  /// The decoded credential failed structural validation.
  InvalidCredential(vc.ValidationError)
  /// The credential's issuer differs from the expected issuer.
  IssuerMismatch
  /// The verification time is before `nbf`.
  NotYetValid
  /// The verification time is at or after `exp`.
  Expired
}

/// Verifies an ES256 credential JWT against the issuer's public key and clock.
/// Mapped JWT claims must agree with any copies in the credential object.
pub fn verify(
  token: String,
  key: gose.Key(String),
  expected_issuer: String,
  now: Timestamp,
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
  use verifier <- result.try(
    jws.verifier(es256, keys: [key]) |> result.map_error(VerificationFailed),
  )
  use Nil <- result.try(
    jws.verify(verifier, parsed) |> result.map_error(VerificationFailed),
  )
  use Nil <- result.try(case jws.typ(parsed) {
    Ok("JWT") | Error(Nil) -> Ok(Nil)
    Ok(other) -> Error(UnexpectedType(other))
  })
  use claims <- result.try(
    json.parse_bits(jws.payload(parsed), claims_decoder())
    |> result.map_error(InvalidCredentialJson),
  )
  use Nil <- result.try(case claims.has_presentation {
    True -> Error(UnexpectedPresentation)
    False -> Ok(Nil)
  })
  use Nil <- result.try(case claims.issuer == expected_issuer {
    True -> Ok(Nil)
    False -> Error(IssuerMismatch)
  })
  use Nil <- result.try(check_validity(claims, now))
  use credential <- result.try(restore_credential(claims))

  use Nil <- result.try(
    vc.validate(credential) |> result.map_error(InvalidCredential),
  )

  Ok(credential)
}

type Claims {
  Claims(
    issuer: String,
    not_before: Float,
    expiration: Option(Float),
    id: Option(String),
    subject_id: Option(String),
    credential: Dict(String, json.Json),
    subject: Dict(String, json.Json),
    has_presentation: Bool,
  )
}

fn claims_decoder() -> decode.Decoder(Claims) {
  let object = decode.dict(decode.string, json_value_decoder())
  let numeric =
    decode.one_of(decode.float, [decode.map(decode.int, int.to_float)])
  let optional_string = decode.map(decode.string, Some)

  use issuer <- decode.field("iss", decode.string)
  use not_before <- decode.field("nbf", numeric)
  use expiration <- decode.optional_field(
    "exp",
    None,
    decode.map(numeric, Some),
  )
  use id <- decode.optional_field("jti", None, optional_string)
  use subject_id <- decode.optional_field("sub", None, optional_string)
  use credential <- decode.field("vc", object)
  use subject <- decode.then(decode.at(["vc", "credentialSubject"], object))
  use has_presentation <- decode.optional_field(
    "vp",
    False,
    decode.map(decode.dynamic, fn(_) { True }),
  )
  decode.success(Claims(
    issuer:,
    not_before:,
    expiration:,
    id:,
    subject_id:,
    credential:,
    subject:,
    has_presentation:,
  ))
}

fn restore_credential(claims: Claims) -> Result(vc.Credential, VerifyError) {
  use fields <- result.try(merge_claim(
    claims.credential,
    "issuer",
    Some(claims.issuer),
    decode.string,
    json.string,
  ))
  use fields <- result.try(merge_claim(
    fields,
    "id",
    claims.id,
    decode.string,
    json.string,
  ))
  use fields <- result.try(merge_claim(
    fields,
    "issuanceDate",
    Some(claims.not_before),
    date_decoder(),
    credential_date,
  ))
  use fields <- result.try(merge_claim(
    fields,
    "expirationDate",
    claims.expiration,
    date_decoder(),
    credential_date,
  ))
  use subject <- result.try(merge_claim(
    claims.subject,
    "id",
    claims.subject_id,
    decode.string,
    json.string,
  ))

  fields
  |> dict.insert("credentialSubject", json.object(dict.to_list(subject)))
  |> dict.to_list
  |> json.object
  |> json.to_string
  |> vc.parse
  |> result.map_error(InvalidCredentialJson)
}

fn merge_claim(
  fields: Dict(String, json.Json),
  name: String,
  claim: Option(a),
  decoder: decode.Decoder(a),
  encode: fn(a) -> json.Json,
) -> Result(Dict(String, json.Json), VerifyError) {
  case dict.get(fields, name), claim {
    Error(Nil), None -> Ok(fields)
    Error(Nil), Some(value) -> Ok(dict.insert(fields, name, encode(value)))
    Ok(_), None -> Error(ConflictingClaim(name))
    Ok(existing), Some(value) ->
      case json.parse(json.to_string(existing), decoder) {
        Ok(actual) if actual == value -> Ok(fields)
        _ -> Error(ConflictingClaim(name))
      }
  }
}

fn check_validity(claims: Claims, now: Timestamp) -> Result(Nil, VerifyError) {
  use Nil <- result.try(check_calendar_year(claims.not_before, "nbf"))
  use Nil <- result.try(case claims.expiration {
    Some(exp) -> check_calendar_year(exp, "exp")
    None -> Ok(Nil)
  })

  let now = timestamp.to_unix_seconds(now)
  case claims.not_before, claims.expiration {
    nbf, _ if now <. nbf -> Error(NotYetValid)
    _, Some(exp) if now >=. exp -> Error(Expired)
    _, _ -> Ok(Nil)
  }
}

fn check_calendar_year(
  value: Float,
  claim: String,
) -> Result(Nil, VerifyError) {
  case supports_numeric_date(value) {
    True -> Ok(Nil)
    False -> Error(InvalidNumericDate(claim))
  }
}

fn parse_credential_date(value: String) -> Result(Timestamp, Nil) {
  use parsed <- result.try(timestamp.parse_rfc3339(value))
  case supports_numeric_date(timestamp.to_unix_seconds(parsed)) {
    True -> Ok(parsed)
    False -> Error(Nil)
  }
}

fn supports_numeric_date(value: Float) -> Bool {
  let #(date, _) =
    timestamp.to_calendar(numeric_date_timestamp(value), calendar.utc_offset)
  date.year >= 0 && date.year <= 9999
}

fn date_decoder() -> decode.Decoder(Float) {
  use date <- decode.then(decode.string)
  case timestamp.parse_rfc3339(date) {
    Ok(date) -> decode.success(timestamp.to_unix_seconds(date))
    Error(Nil) -> decode.failure(0.0, "RFC 3339 date")
  }
}

fn credential_date(value: Float) -> json.Json {
  value
  |> numeric_date_timestamp
  |> timestamp.to_rfc3339(calendar.utc_offset)
  |> json.string
}

fn numeric_date_timestamp(value: Float) -> Timestamp {
  let seconds = float.floor(value)
  let nanoseconds = float.round({ value -. seconds } *. 1_000_000_000.0)
  timestamp.from_unix_seconds_and_nanoseconds(
    float.truncate(seconds),
    nanoseconds,
  )
}

fn json_value_decoder() -> decode.Decoder(json.Json) {
  use <- decode.recursive
  decode.one_of(decode.map(decode.string, json.string), or: [
    decode.map(decode.bool, json.bool),
    decode.map(decode.int, json.int),
    decode.map(decode.float, json.float),
    decode.map(decode.list(json_value_decoder()), json.preprocessed_array),
    decode.map(decode.dict(decode.string, json_value_decoder()), fn(fields) {
      json.object(dict.to_list(fields))
    }),
  ])
  |> decode.optional
  |> decode.map(option.unwrap(_, json.null()))
}
