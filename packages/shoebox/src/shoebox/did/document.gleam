//// Parsing minimal DID documents from JSON.

import shoebox_did/document

pub type Document =
  document.Document

pub type VerificationMethod =
  document.VerificationMethod

pub type VerificationMaterial =
  document.VerificationMaterial

pub type VerificationRelationship =
  document.VerificationRelationship

pub type Service =
  document.Service

pub type ServiceEndpoint =
  document.ServiceEndpoint

pub type ParseError =
  document.ParseError

/// Parses a JSON DID document, including references and embedded methods.
/// Verification methods require an Ed25519 public JWK.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did
/// import shoebox/did/document.{parse}
///
/// let assert Ok(parsed) = parse("{\"id\":\"did:example:alice\"}")
/// assert did.to_string(parsed.id) == "did:example:alice"
/// ```
pub fn parse(input: String) -> Result(Document, ParseError) {
  document.parse(input)
}
