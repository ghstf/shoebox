//// Parsing DID URLs with an optional fragment.

import gleam/option.{type Option}
import shoebox/did.{type Did}
import shoebox_did/url as did_url

pub type DidUrl =
  did_url.DidUrl

pub type ParseError =
  did_url.ParseError

/// Parses a DID with or without a fragment.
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
