//// Parsing DID URLs that consist of a bare DID and a fragment.

import shoebox/did.{type Did}
import shoebox_did/url as did_url

pub type FragmentReference =
  did_url.FragmentReference

pub type ParseError =
  did_url.ParseError

/// Parses a reference such as `did:example:abc#key-1`.
pub fn parse(input: String) -> Result(FragmentReference, ParseError) {
  did_url.parse(input)
}

/// Returns the bare DID before the `#` separator.
pub fn base(reference: FragmentReference) -> Did {
  did_url.base(reference)
}

/// Returns the fragment after `#`, preserving any percent escapes.
pub fn fragment(reference: FragmentReference) -> String {
  did_url.fragment(reference)
}
