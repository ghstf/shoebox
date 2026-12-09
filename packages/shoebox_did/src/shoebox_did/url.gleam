//// Parsing DID URLs with an optional query and fragment.

import shoebox_did.{type Did} as did

import gleam/option.{type Option, None, Some}
import gleam/regexp
import gleam/string

/// A bare DID with an optional query and fragment.
pub opaque type DidUrl {
  DidUrl(base: Did, fragment: Option(String), query: Option(String))
}

/// Returns the base DID.
pub fn base(url: DidUrl) -> Did {
  url.base
}

/// Returns the fragment if present, preserving any percent escapes.
pub fn fragment(url: DidUrl) -> Option(String) {
  url.fragment
}

/// Returns the query if present, preserving any percent escapes.
pub fn query(url: DidUrl) -> Option(String) {
  url.query
}

/// A syntax error encountered while parsing a DID URL.
pub type ParseError {
  /// The base is an invalid bare DID.
  InvalidBaseDid(did.ParseError)
  /// The query contains invalid syntax.
  InvalidQuery
  /// The fragment contains invalid syntax.
  InvalidFragment
}

/// Parses a DID with an optional query and fragment.
pub fn parse(input: String) -> Result(DidUrl, ParseError) {
  let #(rest, fragment) = case string.split_once(input, on: "#") {
    Ok(#(rest, fragment)) -> #(rest, Some(fragment))
    Error(_) -> #(input, None)
  }

  let #(base, query) = split_query(rest)

  let fragment_is_valid = case fragment {
    Some(value) -> valid_query_or_fragment(value)
    None -> True
  }

  let query_is_valid = case query {
    Some(value) -> valid_query_or_fragment(value)
    None -> True
  }

  case did.parse(base), query_is_valid, fragment_is_valid {
    Ok(base), True, True ->
      Ok(DidUrl(base: base, fragment: fragment, query: query))
    Ok(_), False, _ -> Error(InvalidQuery)
    Ok(_), True, False -> Error(InvalidFragment)
    Error(error), _, _ -> Error(InvalidBaseDid(error))
  }
}

fn valid_query_or_fragment(fragment: String) -> Bool {
  // A percent escape counts as one query or fragment character.
  let assert Ok(pattern) =
    regexp.from_string(
      "^(?:[a-zA-Z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*(?![\\s\\S])",
    )

  regexp.check(pattern, fragment)
}

fn split_query(input: String) -> #(String, Option(String)) {
  case string.split_once(input, on: "?") {
    Ok(#(base, query)) -> #(base, Some(query))
    Error(_) -> #(input, None)
  }
}
