//// Verifiable Credentials Data Model 2.0 for Gleam.

import gleam/dict.{type Dict, delete}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/uri

const credential_keys = [
  "id", "@context", "type", "issuer", "credentialSubject", "validFrom",
  "validUntil",
]

/// The core fields of a credential with a string issuer and one subject.
/// The context and type lists preserve their order from the JSON input.
/// Other top-level fields are stored in `extensions`.
pub type Credential {
  Credential(
    id: Option(String),
    contexts: List(String),
    types: List(String),
    issuer: String,
    subject: CredentialSubject,
    valid_from: Option(String),
    valid_until: Option(String),
    extensions: Dict(String, Dynamic),
  )
}

/// The subject's optional identifier and its claims.
/// Claims are the properties of the subject object other than `id`.
/// A subject needs at least one claim to pass [validate](#validate).
pub type CredentialSubject {
  CredentialSubject(id: Option(String), claims: Dict(String, Dynamic))
}

/// An error from checking a credential against the supported VC rules.
pub type ValidationError {
  /// The context list is empty or starts with a value other than the VC 2.0 base context.
  InvalidBaseContext
  /// The type list does not include `VerifiableCredential`.
  MissingVerifiableCredentialType
  /// The issuer string could not be parsed as a URI with a scheme.
  InvalidIssuer
  /// The subject has no claims.
  MissingSubjectClaims
}

/// Creates a credential with the VC 2.0 base context and the
/// `VerifiableCredential` type, using the supplied issuer and subject.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{Some}
/// import shoebox_vc
///
/// let subject =
///   shoebox_vc.CredentialSubject(
///     id: Some("did:example:alice"),
///     claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///   )
/// let credential = shoebox_vc.new("https://example.org/community", subject)
/// assert credential.types == ["VerifiableCredential"]
/// assert shoebox_vc.validate(credential) == Ok(Nil)
/// ```
pub fn new(issuer: String, subject: CredentialSubject) -> Credential {
  Credential(
    id: None,
    contexts: ["https://www.w3.org/ns/credentials/v2"],
    types: ["VerifiableCredential"],
    issuer: issuer,
    subject: subject,
    valid_from: None,
    valid_until: None,
    extensions: dict.new(),
  )
}

/// Decodes JSON with string arrays for `@context` and `type`,
/// a string `issuer`, and one `credentialSubject` object.
/// Other top-level fields are preserved in the extension dictionary.
///
/// The decoder checks the shape of these fields. Use [validate](#validate)
/// to check the base context, required credential type, issuer, and subject claims.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{Some}
/// import shoebox_vc
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"id\": \"did:example:alice\", \"active\": true}
/// }"
/// let assert Ok(credential) = shoebox_vc.parse(input)
/// assert credential.issuer == "https://example.org/community"
/// assert credential.subject.id == Some("did:example:alice")
/// assert dict.get(credential.subject.claims, "active") == Ok(dynamic.bool(True))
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
    use valid_from <- decode.optional_field(
      "validFrom",
      None,
      decode.map(decode.string, Some),
    )
    use valid_until <- decode.optional_field(
      "validUntil",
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
      valid_from,
      valid_until,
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

/// Encodes a credential as JSON. The credential ID, subject ID, and each
/// validity bound are included only when present.
/// Keys for modeled fields are ignored in the extension dictionary.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/json
/// import gleam/option.{None}
/// import shoebox_vc
///
/// let credential =
///   shoebox_vc.new(
///     "https://example.org/community",
///     shoebox_vc.CredentialSubject(
///       id: None,
///       claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///     ),
///   )
/// let assert Ok(encoded) = shoebox_vc.to_json(credential)
/// assert shoebox_vc.parse(json.to_string(encoded)) == Ok(credential)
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
    ..extensions
  ]
  let fields = case credential.id {
    Some(id) -> [#("id", json.string(id)), ..fields]
    None -> fields
  }
  let fields = case credential.valid_from {
    Some(valid_from) -> [#("validFrom", json.string(valid_from)), ..fields]
    None -> fields
  }
  let fields = case credential.valid_until {
    Some(valid_until) -> [#("validUntil", json.string(valid_until)), ..fields]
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

fn encode_fields(
  fields: Dict(String, Dynamic),
  invalid_value: fn(String) -> EncodeError,
) -> Result(List(#(String, json.Json)), EncodeError) {
  fields
  |> dict.to_list
  |> list.try_map(fn(entry) {
    let #(property, value) = entry
    decode.run(value, json_value_decoder())
    |> result.map(fn(value) { #(property, value) })
    |> result.replace_error(invalid_value(property))
  })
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

/// Checks that the VC 2.0 base context comes first in the context list and
/// that `VerifiableCredential` appears anywhere in the type list.
/// The issuer string must parse as a URI with a scheme. The check applies to
/// HTTPS URLs and DIDs alike and performs no scheme-specific validation.
/// The subject must have at least one claim. Its identifier is optional.
///
/// ## Example
///
/// ```gleam
/// import shoebox_vc
///
/// let input = "{
///   \"@context\": [\"https://example.org/contexts/membership/v1\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"id\": \"did:example:alice\"}
/// }"
/// let assert Ok(credential) = shoebox_vc.parse(input)
/// let result = shoebox_vc.validate(credential)
/// assert result == Error(shoebox_vc.InvalidBaseContext)
/// ```
///
/// A subject ID by itself is insufficient:
///
/// ```gleam
/// import gleam/dict
/// import gleam/option.{Some}
/// import shoebox_vc
///
/// let subject =
///   shoebox_vc.CredentialSubject(
///     id: Some("did:example:alice"),
///     claims: dict.new(),
///   )
/// let credential = shoebox_vc.new("https://example.org/community", subject)
/// assert shoebox_vc.validate(credential) == Error(shoebox_vc.MissingSubjectClaims)
/// ```
pub fn validate(credential: Credential) -> Result(Nil, ValidationError) {
  use Nil <- result.try(case credential.contexts {
    ["https://www.w3.org/ns/credentials/v2", ..] -> Ok(Nil)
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
