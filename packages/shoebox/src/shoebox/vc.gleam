//// Creating, parsing, encoding, and validating VC Data Model 2.0 credentials.
//// The types are aliases for `shoebox_vc` types. Record and error constructors
//// are available from the `shoebox_vc` module.

import gleam/json
import shoebox_vc

/// A credential with a string issuer, one subject, and optional extensions.
pub type Credential =
  shoebox_vc.Credential

/// The credential subject's optional identifier and claims.
pub type CredentialSubject =
  shoebox_vc.CredentialSubject

/// An error from encoding a credential as JSON.
pub type EncodeError =
  shoebox_vc.EncodeError

/// An error from checking a credential against the supported VC rules.
pub type ValidationError =
  shoebox_vc.ValidationError

/// Creates a credential with the VC 2.0 base context and the
/// `VerifiableCredential` type.
///
/// ## Example
///
/// ```gleam
/// import gleam/dict
/// import gleam/dynamic
/// import gleam/option.{None}
/// import shoebox/vc
/// import shoebox_vc.{CredentialSubject}
///
/// let subject =
///   CredentialSubject(
///     id: None,
///     claims: dict.from_list([#("name", dynamic.string("Alice"))]),
///   )
/// let credential = vc.new("https://example.org/community", subject)
/// assert vc.validate(credential) == Ok(Nil)
/// ```
pub fn new(issuer: String, subject: CredentialSubject) -> Credential {
  shoebox_vc.new(issuer, subject)
}

/// Parses JSON with string context and type arrays, a string issuer, and a
/// single subject object. Unmodeled top-level fields are preserved.
///
/// ## Example
///
/// ```gleam
/// import shoebox/vc
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = vc.parse(input)
/// assert credential.issuer == "https://example.org/community"
/// ```
pub fn parse(input: String) -> Result(Credential, json.DecodeError) {
  shoebox_vc.parse(input)
}

/// Encodes a credential as JSON, omitting absent IDs and validity bounds.
/// Typed credential fields take precedence over matching extension keys.
///
/// ## Example
///
/// ```gleam
/// import gleam/json
/// import shoebox/vc
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"name\": \"Alice\"}
/// }"
/// let assert Ok(credential) = vc.parse(input)
/// let assert Ok(encoded) = vc.to_json(credential)
/// assert vc.parse(json.to_string(encoded)) == Ok(credential)
/// ```
pub fn to_json(credential: Credential) -> Result(json.Json, EncodeError) {
  shoebox_vc.to_json(credential)
}

/// Checks the base context, required credential type, issuer URI scheme,
/// and presence of a subject claim.
///
/// ## Example
///
/// ```gleam
/// import shoebox/vc
/// import shoebox_vc.{MissingSubjectClaims}
///
/// let input = "{
///   \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
///   \"type\": [\"VerifiableCredential\"],
///   \"issuer\": \"https://example.org/community\",
///   \"credentialSubject\": {\"id\": \"did:example:alice\"}
/// }"
/// let assert Ok(credential) = vc.parse(input)
/// assert vc.validate(credential) == Error(MissingSubjectClaims)
/// ```
pub fn validate(credential: Credential) -> Result(Nil, ValidationError) {
  shoebox_vc.validate(credential)
}
