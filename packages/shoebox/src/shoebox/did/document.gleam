//// Parsing minimal DID documents from JSON.

import shoebox_did/document

pub type Document =
  document.Document

pub type ParseError =
  document.ParseError

/// Parses a JSON document with a required bare DID in `id`.
pub fn parse(input: String) -> Result(Document, ParseError) {
  document.parse(input)
}
