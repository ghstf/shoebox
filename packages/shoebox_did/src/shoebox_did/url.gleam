//// Parsing DID URLs with an optional fragment.

import shoebox_did.{type Did} as did

import gleam/option.{type Option, None, Some}
import gleam/regexp
import gleam/string

/// A bare DID with an optional fragment.
pub opaque type DidUrl {
  DidUrl(base: Did, fragment: Option(String))
}

/// Returns the base DID.
pub fn base(url: DidUrl) -> Did {
  url.base
}

/// Returns the fragment if present, preserving any percent escapes.
pub fn fragment(url: DidUrl) -> Option(String) {
  url.fragment
}

/// A syntax error encountered while parsing a DID URL.
pub type ParseError {
  /// The base is an invalid bare DID.
  InvalidBaseDid(did.ParseError)
  /// The fragment contains invalid syntax.
  InvalidFragment
}

/// Parses a DID with or without a fragment.
pub fn parse(input: String) -> Result(DidUrl, ParseError) {
  case string.split_once(input, on: "#") {
    Ok(#(base, fragment)) ->
      case did.parse(base), valid_fragment(fragment) {
        Ok(base), True -> Ok(DidUrl(base: base, fragment: Some(fragment)))
        Ok(_), False -> Error(InvalidFragment)
        Error(error), _ -> Error(InvalidBaseDid(error))
      }
    Error(_) ->
      case did.parse(input) {
        Ok(base) -> Ok(DidUrl(base: base, fragment: None))
        Error(error) -> Error(InvalidBaseDid(error))
      }
  }
}

fn valid_fragment(fragment: String) -> Bool {
  // A percent escape counts as one fragment character.
  let assert Ok(pattern) =
    regexp.from_string(
      "^(?:[a-zA-Z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*(?![\\s\\S])",
    )

  regexp.check(pattern, fragment)
}
