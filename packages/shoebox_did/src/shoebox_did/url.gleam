//// Parsing DID URLs that consist of a bare DID and a fragment.

import shoebox_did.{type Did} as did

import gleam/regexp
import gleam/string

/// A bare DID paired with a fragment, which may be empty.
pub opaque type FragmentReference {
  FragmentReference(base: Did, fragment: String)
}

/// Returns the bare DID before the `#` separator.
pub fn base(reference: FragmentReference) -> Did {
  reference.base
}

/// Returns the fragment after `#`, preserving any percent escapes.
pub fn fragment(reference: FragmentReference) -> String {
  reference.fragment
}

/// A syntax error encountered while parsing a fragment reference.
pub type ParseError {
  /// The `#` separator is missing.
  MissingFragment
  /// The part before `#` is an invalid bare DID.
  InvalidBaseDid(did.ParseError)
  /// The fragment contains invalid syntax.
  InvalidFragment
}

/// Parses a reference such as `did:example:abc#key-1`.
pub fn parse(input: String) -> Result(FragmentReference, ParseError) {
  case string.split_once(input, on: "#") {
    Ok(#(base, fragment)) ->
      case did.parse(base), valid_fragment(fragment) {
        Ok(base), True -> Ok(FragmentReference(base: base, fragment: fragment))
        Ok(_), False -> Error(InvalidFragment)
        Error(error), _ -> Error(InvalidBaseDid(error))
      }
    Error(_) -> Error(MissingFragment)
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
