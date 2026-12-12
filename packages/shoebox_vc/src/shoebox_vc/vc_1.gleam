//// Verifiable Credentials Data Model 1.1 for Gleam.

import gleam/dict.{type Dict, delete}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/uri
import shoebox_vc/internal/json_fields.{encode_fields}
import shoebox_vc/subject.{type CredentialSubject, CredentialSubject}

const credential_keys = [
  "id", "@context", "type", "issuer", "credentialSubject", "issuanceDate",
  "expirationDate",
]

/// A VCDM 1.1 credential with one subject and optional extensions.
pub type Credential {
  Credential(
    id: Option(String),
    contexts: List(String),
    types: List(String),
    issuer: String,
    subject: CredentialSubject,
    issuance_date: String,
    expiration_date: Option(String),
    extensions: Dict(String, Dynamic),
  )
}

/// An error from checking a credential against the supported VC rules.
pub type ValidationError {
  /// The first context must be the VC 1.1 base context.
  InvalidBaseContext
  /// The type list does not include `VerifiableCredential`.
  MissingVerifiableCredentialType
  /// The issuer string could not be parsed as a URI with a scheme.
  InvalidIssuer
  /// The subject has no claims.
  MissingSubjectClaims
}

/// Creates a credential with the VC 1.1 base context and
/// `VerifiableCredential` type.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{Some}
/// import shoebox_vc/subject.{type CredentialSubject, CredentialSubject}
/// import shoebox_vc/vc_1
///
/// let subject: CredentialSubject =
///   CredentialSubject(
///     id: Some("did:example:alice"),
///     claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///   )
/// let credential = vc_1.new("https://example.org/community", subject, "2026-01-01T00:00:00Z")
/// assert credential.types == ["VerifiableCredential"]
/// assert vc_1.validate(credential) == Ok(Nil)
/// ```
pub fn new(
  issuer: String,
  subject: CredentialSubject,
  issuance_date: String,
) -> Credential {
  Credential(
    id: None,
    contexts: ["https://www.w3.org/2018/credentials/v1"],
    types: ["VerifiableCredential"],
    issuer: issuer,
    subject: subject,
    issuance_date: issuance_date,
    expiration_date: None,
    extensions: dict.new(),
  )
}

/// Decodes a credential with a string issuer, one subject object, and a
/// required `issuanceDate`. Preserves additional top-level fields.
/// Use [validate](#validate) to check the decoded credential.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{Some}
/// import shoebox_vc/vc_1
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/2018/credentials/v1\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"issuanceDate\": \"2026-01-01T00:00:00Z\",
///   \"credentialSubject\": {\"id\": \"did:example:alice\", \"active\": true}
/// }"
/// let assert Ok(credential) = vc_1.parse(input)
/// assert credential.issuer == "https://example.org/community"
/// assert credential.issuance_date == "2026-01-01T00:00:00Z"
/// assert credential.subject.id == Some("did:example:alice")
/// assert dict.get(credential.subject.claims, "active") == Ok(dynamic.bool(True))
/// ```
///
/// A credential without an issuance date cannot be decoded:
///
/// ```gleam
/// import gleam/json
/// import shoebox_vc/vc_1
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/2018/credentials/v1\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Error(json.UnableToDecode([error])) = vc_1.parse(input)
/// assert error.path == ["issuanceDate"]
/// ```
pub fn parse(input: String) -> Result(Credential, json.DecodeError) {
  let decoder = {
    use id <- decode.optional_field("id", None, decode.map(decode.string, Some))
    use contexts <- decode.field("@context", decode.list(decode.string))
    use types <- decode.field("type", decode.list(decode.string))
    use issuer <- decode.field("issuer", decode.string)
    use subject <- decode.field(
      "credentialSubject",
      credential_subject_decoder(),
    )
    use issuance_date <- decode.field("issuanceDate", decode.string)
    use expiration_date <- decode.optional_field(
      "expirationDate",
      None,
      decode.map(decode.string, Some),
    )
    use fields <- decode.then(decode.dict(decode.string, decode.dynamic))

    decode.success(Credential(
      id,
      contexts,
      types,
      issuer,
      subject,
      issuance_date,
      expiration_date,
      dict.drop(fields, credential_keys),
    ))
  }

  json.parse(input, decoder)
}

fn credential_subject_decoder() -> decode.Decoder(CredentialSubject) {
  use id <- decode.optional_field("id", None, decode.map(decode.string, Some))
  use claims <- decode.then(decode.dict(decode.string, decode.dynamic))

  decode.success(CredentialSubject(id, delete(claims, "id")))
}

/// An error from encoding a credential as JSON.
pub type EncodeError {
  /// A subject claim contains a value that cannot be represented in JSON.
  InvalidSubjectClaim(property: String)
  /// A top-level extension contains a value that cannot be represented in JSON.
  InvalidCredentialExtension(property: String)
}

/// Encodes a credential as JSON and omits absent optional fields.
/// Modeled fields take precedence over extension fields.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/json
/// import gleam/option.{None}
/// import shoebox_vc/subject.{type CredentialSubject, CredentialSubject}
/// import shoebox_vc/vc_1
///
/// let credential =
///   vc_1.new(
///     "https://example.org/community",
///     CredentialSubject(
///       id: None,
///       claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///     ),
///     "2026-01-01T00:00:00Z",
///   )
/// let assert Ok(encoded) = vc_1.to_json(credential)
/// assert vc_1.parse(json.to_string(encoded)) == Ok(credential)
/// ```
pub fn to_json(credential: Credential) -> Result(json.Json, EncodeError) {
  use subject <- result.try(subject_to_json(credential.subject))
  use extensions <- result.try(
    credential.extensions
    |> dict.drop(credential_keys)
    |> encode_fields(InvalidCredentialExtension),
  )

  let fields = [
    #("@context", json.array(credential.contexts, json.string)),
    #("type", json.array(credential.types, json.string)),
    #("issuer", json.string(credential.issuer)),
    #("credentialSubject", subject),
    #("issuanceDate", json.string(credential.issuance_date)),
    ..extensions
  ]
  let fields = case credential.id {
    Some(id) -> [#("id", json.string(id)), ..fields]
    None -> fields
  }
  let fields = case credential.expiration_date {
    Some(expiration_date) -> [
      #("expirationDate", json.string(expiration_date)),
      ..fields
    ]
    None -> fields
  }

  Ok(json.object(fields))
}

fn subject_to_json(
  subject: CredentialSubject,
) -> Result(json.Json, EncodeError) {
  use fields <- result.try(
    subject.claims
    |> delete("id")
    |> encode_fields(InvalidSubjectClaim),
  )

  let fields = case subject.id {
    Some(id) -> [#("id", json.string(id)), ..fields]
    None -> fields
  }

  Ok(json.object(fields))
}

/// Checks the base context, credential type, issuer URI scheme, and subject
/// claims. Date strings are left unchecked.
///
/// ## Example
/// ```gleam
/// import shoebox_vc/vc_1
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/2018/credentials/v1\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"issuanceDate\": \"2026-01-01T00:00:00Z\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = vc_1.parse(input)
/// assert vc_1.validate(credential) == Ok(Nil)
/// ```
pub fn validate(credential: Credential) -> Result(Nil, ValidationError) {
  use Nil <- result.try(case credential.contexts {
    ["https://www.w3.org/2018/credentials/v1", ..] -> Ok(Nil)
    _ -> Error(InvalidBaseContext)
  })

  use Nil <- result.try(
    case list.contains(credential.types, "VerifiableCredential") {
      True -> Ok(Nil)
      False -> Error(MissingVerifiableCredentialType)
    },
  )

  use Nil <- result.try(case uri.parse(credential.issuer) {
    Ok(uri.Uri(scheme: Some(_), ..)) -> Ok(Nil)
    _ -> Error(InvalidIssuer)
  })

  case credential.subject.claims |> delete("id") |> dict.is_empty {
    True -> Error(MissingSubjectClaims)
    False -> Ok(Nil)
  }
}
