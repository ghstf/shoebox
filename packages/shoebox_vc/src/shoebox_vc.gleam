//// Verifiable Credentials Data Model 2.0 for Gleam.

import gleam/dict.{type Dict, delete}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result

/// The core fields of a credential with a string issuer and one subject.
/// The context and type lists preserve their order from the JSON input.
pub type Credential {
  Credential(
    contexts: List(String),
    types: List(String),
    issuer: String,
    subject: CredentialSubject,
  )
}

/// The subject's optional identifier and its claims.
/// Claims are the properties of the subject object other than `id`.
pub type CredentialSubject {
  CredentialSubject(id: Option(String), claims: Dict(String, Dynamic))
}

/// An error from checking a credential against the supported VC rules.
pub type ValidationError {
  /// The context list is empty or starts with a value other than the VC 2.0 base context.
  InvalidBaseContext
  /// The type list does not include `VerifiableCredential`.
  MissingVerifiableCredentialType
}

/// Decodes JSON with string arrays for `@context` and `type`,
/// a string `issuer`, and one `credentialSubject` object.
///
/// The decoder checks the shape of these fields. Use [validate](#validate)
/// to check the base context and required credential type after decoding.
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
/// let assert Ok(credential) = shoebox_vc.decode_credential(input)
/// assert credential.issuer == "https://example.org/community"
/// assert credential.subject.id == Some("did:example:alice")
/// assert dict.get(credential.subject.claims, "active") == Ok(dynamic.bool(True))
/// ```
pub fn decode_credential(
  input: String,
) -> Result(Credential, json.DecodeError) {
  let decoder = {
    use contexts <- decode.field("@context", decode.list(decode.string))
    use types <- decode.field("type", decode.list(decode.string))
    use issuer <- decode.field("issuer", decode.string)
    use subject <- decode.field(
      "credentialSubject",
      credential_subject_decoder(),
    )

    decode.success(Credential(contexts, types, issuer, subject))
  }

  json.parse(input, decoder)
}

fn credential_subject_decoder() -> decode.Decoder(CredentialSubject) {
  use id <- decode.optional_field("id", None, decode.map(decode.string, Some))
  use claims <- decode.then(decode.dict(decode.string, decode.dynamic))

  decode.success(CredentialSubject(id, delete(claims, "id")))
}

/// Checks that the VC 2.0 base context comes first in the context list and
/// that `VerifiableCredential` appears anywhere in the type list.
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
/// let assert Ok(credential) = shoebox_vc.decode_credential(input)
/// let result = shoebox_vc.validate(credential)
/// assert result == Error(shoebox_vc.InvalidBaseContext)
/// ```
pub fn validate(credential: Credential) -> Result(Nil, ValidationError) {
  use Nil <- result.try(case credential.contexts {
    ["https://www.w3.org/ns/credentials/v2", ..] -> Ok(Nil)
    _ -> Error(InvalidBaseContext)
  })

  case list.contains(credential.types, "VerifiableCredential") {
    True -> Ok(Nil)
    False -> Error(MissingVerifiableCredentialType)
  }
}
