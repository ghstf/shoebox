//// Parsing minimal DID documents from JSON.

import shoebox/did/url.{type DidUrl}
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

/// Finds an assertion method by its DID URL within the document.
/// Returns `Error(Nil)` if the ID is absent from `assertionMethod` or
/// its reference has no matching entry in `verificationMethod`.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did/document.{find_assertion_method, parse}
/// import shoebox/did/url
///
/// let assert Ok(doc) = parse("{\"id\":\"did:example:alice\"}")
/// let assert Ok(id) = url.parse("did:example:alice#key-1")
/// assert find_assertion_method(doc, id) == Error(Nil)
/// ```
pub fn find_assertion_method(
  parsed: Document,
  id: DidUrl,
) -> Result(VerificationMethod, Nil) {
  document.find_assertion_method(parsed, id)
}
