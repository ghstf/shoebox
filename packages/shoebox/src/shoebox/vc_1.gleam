//// Creating, parsing, encoding, and validating VC Data Model 1.1 credentials.
//// Import `CredentialSubject` from `shoebox_vc/subject`.
//// Credential and error constructors are available from `shoebox_vc/vc_1`.

import gleam/json
import shoebox_vc/subject
import shoebox_vc/vc_1

/// A credential with a string issuer, one subject, and optional extensions.
pub type Credential =
  vc_1.Credential

/// The credential subject's optional identifier and claims.
pub type CredentialSubject =
  subject.CredentialSubject

/// An error from encoding a credential as JSON.
pub type EncodeError =
  vc_1.EncodeError

/// An error from checking a credential against the supported VC rules.
pub type ValidationError =
  vc_1.ValidationError

/// Creates a credential with the VC 1.1 base context and the
/// `VerifiableCredential` type.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{None}
/// import shoebox/vc_1.{new, validate}
/// import shoebox_vc/subject.{CredentialSubject}
///
/// let subject =
///   CredentialSubject(
///     id: None,
///     claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///   )
/// let credential =
///   new("https://example.org/community", subject, "2026-01-01T00:00:00Z")
/// assert validate(credential) == Ok(Nil)
/// ```
pub fn new(
  issuer: String,
  subject: CredentialSubject,
  issuance_date: String,
) -> Credential {
  vc_1.new(issuer, subject, issuance_date)
}

/// Parses JSON with string context and type arrays, a string issuer, and a
/// single subject object, and a required issuance date.
///
/// ## Example
///
/// ```gleam
/// import shoebox/vc_1.{parse}
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/2018/credentials/v1\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"issuanceDate\": \"2026-01-01T00:00:00Z\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = parse(input)
/// assert credential.issuer == "https://example.org/community"
/// ```
pub fn parse(input: String) -> Result(Credential, json.DecodeError) {
  vc_1.parse(input)
}

/// Encodes a credential as JSON, omitting absent IDs and expiration date.
/// Typed credential fields take precedence over matching extension keys.
///
/// ## Example
///
/// ```gleam
/// import gleam/json
/// import shoebox/vc_1.{parse, to_json}
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/2018/credentials/v1\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"issuanceDate\": \"2026-01-01T00:00:00Z\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = parse(input)
/// let assert Ok(encoded) = to_json(credential)
/// assert parse(json.to_string(encoded)) == Ok(credential)
/// ```
pub fn to_json(credential: Credential) -> Result(json.Json, EncodeError) {
  vc_1.to_json(credential)
}

/// Checks the base context, required credential type, issuer URI scheme,
/// and presence of a subject claim.
///
/// ## Example
///
/// ```gleam
/// import shoebox/vc_1.{parse, validate}
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/2018/credentials/v1\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"issuanceDate\": \"2026-01-01T00:00:00Z\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = parse(input)
/// assert validate(credential) == Ok(Nil)
/// ```
pub fn validate(credential: Credential) -> Result(Nil, ValidationError) {
  vc_1.validate(credential)
}
