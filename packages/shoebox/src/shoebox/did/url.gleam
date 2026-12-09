//// Parsing absolute DID URLs.

import gleam/option.{type Option}
import shoebox/did.{type Did}
import shoebox_did/url as did_url

pub type DidUrl =
  did_url.DidUrl

pub type ParseError =
  did_url.ParseError

/// Parses an absolute DID URL.
pub fn parse(input: String) -> Result(DidUrl, ParseError) {
  did_url.parse(input)
}

/// Returns the base DID.
pub fn base(reference: DidUrl) -> Did {
  did_url.base(reference)
}

/// Returns the fragment if present, preserving any percent escapes.
pub fn fragment(reference: DidUrl) -> Option(String) {
  did_url.fragment(reference)
}

/// Returns the query if present, preserving any percent escapes.
pub fn query(reference: DidUrl) -> Option(String) {
  did_url.query(reference)
}

/// Returns the path if present, preserving any percent escapes.
pub fn path(reference: DidUrl) -> Option(String) {
  did_url.path(reference)
}

/// Renders the DID URL with its original spelling.
pub fn to_string(reference: DidUrl) -> String {
  did_url.to_string(reference)
}

/// Resolves a relative path, query, or fragment against a DID URL.
/// Authority and scheme references return `InvalidPath`.
pub fn resolve_relative(
  base: DidUrl,
  reference: String,
) -> Result(DidUrl, ParseError) {
  did_url.resolve_relative(base, reference)
}
