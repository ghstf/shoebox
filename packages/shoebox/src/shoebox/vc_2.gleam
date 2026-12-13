//// Creating, parsing, encoding, and validating VC Data Model 2.0 credentials.
//// Import `CredentialSubject` from `shoebox_vc/subject`.
//// Credential and error constructors are available from `shoebox_vc/vc_2`.

import gleam/json
import shoebox_vc/subject
import shoebox_vc/vc_2

/// A credential with a string issuer, one subject, and optional extensions.
pub type Credential =
  vc_2.Credential

/// The credential subject's optional identifier and claims.
pub type CredentialSubject =
  subject.CredentialSubject

/// An error from encoding a credential as JSON.
pub type EncodeError =
  vc_2.EncodeError

/// An error from checking a credential against the supported VC rules.
pub type ValidationError =
  vc_2.ValidationError

/// Creates a credential with the VC 2.0 base context and the
/// `VerifiableCredential` type.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{None}
/// import shoebox/vc_2.{new, validate}
/// import shoebox_vc/subject.{CredentialSubject}
///
/// let subject =
///   CredentialSubject(
///     id: None,
///     claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///   )
/// let credential = new("https://example.org/community", subject)
/// assert validate(credential) == Ok(Nil)
/// ```
pub fn new(issuer: String, subject: CredentialSubject) -> Credential {
  vc_2.new(issuer, subject)
}

/// Parses JSON with string context and type arrays, a string issuer, and a
/// single subject object. Unmodeled top-level fields are preserved.
///
/// ## Example
///
/// ```gleam
/// import shoebox/vc_2.{parse}
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = parse(input)
/// assert credential.issuer == "https://example.org/community"
/// ```
pub fn parse(input: String) -> Result(Credential, json.DecodeError) {
  vc_2.parse(input)
}

/// Encodes a credential as JSON, omitting absent IDs and validity bounds.
/// Typed credential fields take precedence over matching extension keys.
///
/// ## Example
///
/// ```gleam
/// import gleam/json
/// import shoebox/vc_2.{parse, to_json}
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = parse(input)
/// let assert Ok(encoded) = to_json(credential)
/// assert parse(json.to_string(encoded)) == Ok(credential)
/// ```
pub fn to_json(credential: Credential) -> Result(json.Json, EncodeError) {
  vc_2.to_json(credential)
}

/// Checks the base context, required credential type, issuer URI scheme,
/// and presence of a subject claim.
///
/// ## Example
///
/// ```gleam
/// import shoebox/vc_2.{parse, validate}
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = parse(input)
/// assert validate(credential) == Ok(Nil)
/// ```
pub fn validate(credential: Credential) -> Result(Nil, ValidationError) {
  vc_2.validate(credential)
}
