//// Parsing minimal DID documents from JSON.

import shoebox_did/document

pub type Document =
  document.Document

pub type VerificationMethod =
  document.VerificationMethod

pub type VerificationMaterial =
  document.VerificationMaterial

pub type ParseError =
  document.ParseError

/// Parses the subject, controllers, and verification methods of a JSON DID document.
/// Verification methods require an Ed25519 public JWK.
pub fn parse(input: String) -> Result(Document, ParseError) {
  document.parse(input)
}
