//// Parsing absolute DID URLs.

import shoebox_did.{type Did} as did

import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/regexp
import gleam/result
import gleam/string

/// A DID with an optional path, query, and fragment.
pub opaque type DidUrl {
  DidUrl(
    base: Did,
    fragment: Option(String),
    query: Option(String),
    path: Option(String),
  )
}

/// Returns the base DID.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did
/// import shoebox_did/url
///
/// let assert Ok(reference) = url.parse("did:example:alice#key-1")
/// assert shoebox_did.to_string(url.base(reference)) == "did:example:alice"
/// ```
pub fn base(url: DidUrl) -> Did {
  url.base
}

/// Returns the fragment if present, preserving any percent escapes.
///
/// ## Example
///
/// ```gleam
/// import gleam/option.{Some}
/// import shoebox_did/url
///
/// let assert Ok(reference) = url.parse("did:example:alice#key%2D1")
/// assert url.fragment(reference) == Some("key%2D1")
/// ```
pub fn fragment(url: DidUrl) -> Option(String) {
  url.fragment
}

/// Returns the query if present, preserving any percent escapes.
///
/// ## Example
///
/// ```gleam
/// import gleam/option.{Some}
/// import shoebox_did/url
///
/// let assert Ok(reference) = url.parse("did:example:alice?version=1")
/// assert url.query(reference) == Some("version=1")
/// ```
pub fn query(url: DidUrl) -> Option(String) {
  url.query
}

/// Returns the path if present, preserving any percent escapes.
///
/// ## Example
///
/// ```gleam
/// import gleam/option.{Some}
/// import shoebox_did/url
///
/// let assert Ok(reference) = url.parse("did:example:alice/keys")
/// assert url.path(reference) == Some("/keys")
/// ```
pub fn path(url: DidUrl) -> Option(String) {
  url.path
}

/// Renders the DID URL with its original spelling.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did/url
///
/// let assert Ok(reference) = url.parse("did:example:alice#key%2D1")
/// assert url.to_string(reference) == "did:example:alice#key%2D1"
/// ```
pub fn to_string(url: DidUrl) -> String {
  let base = did.to_string(url.base)

  let path = case url.path {
    None -> ""
    Some(value) -> value
  }

  let query = case url.query {
    None -> ""
    Some(value) -> "?" <> value
  }

  let fragment = case url.fragment {
    None -> ""
    Some(value) -> "#" <> value
  }

  base <> path <> query <> fragment
}

/// A syntax error encountered while parsing a DID URL.
pub type ParseError {
  /// The base is an invalid bare DID.
  InvalidBaseDid(did.ParseError)
  /// The path contains invalid syntax.
  InvalidPath
  /// The query contains invalid syntax.
  InvalidQuery
  /// The fragment contains invalid syntax.
  InvalidFragment
}

/// Parses an absolute DID URL.
///
/// ## Example
///
/// ```gleam
/// import gleam/option.{Some}
/// import shoebox_did/url
///
/// let assert Ok(reference) = url.parse("did:example:alice#key-1")
/// assert url.fragment(reference) == Some("key-1")
/// ```
pub fn parse(input: String) -> Result(DidUrl, ParseError) {
  // Split off the fragment first because it can contain literal '?' and '/'.
  let #(rest, fragment) = case string.split_once(input, on: "#") {
    Ok(#(rest, fragment)) -> #(rest, Some(fragment))
    Error(_) -> #(input, None)
  }

  let #(base, query) = split_query(rest)
  let #(base, path) = split_path(base)

  let path_pattern = "^/(?:" <> pchar <> "|/)*(?![\\s\\S])"
  let query_or_fragment_pattern = "^(?:" <> pchar <> "|[/?])*(?![\\s\\S])"
  let path_is_valid = valid_component(path, path_pattern)
  let query_is_valid = valid_component(query, query_or_fragment_pattern)
  let fragment_is_valid = valid_component(fragment, query_or_fragment_pattern)

  case did.parse(base), path_is_valid, query_is_valid, fragment_is_valid {
    Ok(base), True, True, True ->
      Ok(DidUrl(base: base, fragment: fragment, query: query, path: path))
    Error(error), _, _, _ -> Error(InvalidBaseDid(error))
    Ok(_), False, _, _ -> Error(InvalidPath)
    Ok(_), True, False, _ -> Error(InvalidQuery)
    Ok(_), True, True, False -> Error(InvalidFragment)
  }
}

fn split_query(input: String) -> #(String, Option(String)) {
  case string.split_once(input, on: "?") {
    Ok(#(base, query)) -> #(base, Some(query))
    Error(_) -> #(input, None)
  }
}

const pchar = "[a-zA-Z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2}"

fn split_path(input: String) -> #(String, Option(String)) {
  case string.split_once(input, on: "/") {
    Ok(#(base, path)) -> #(base, Some("/" <> path))
    Error(_) -> #(input, None)
  }
}

fn valid_component(component: Option(String), pattern: String) -> Bool {
  case component {
    None -> True
    Some(value) -> {
      let assert Ok(pattern) = regexp.from_string(pattern)

      regexp.check(pattern, value)
    }
  }
}

/// Resolves a relative path, query, or fragment against a DID URL.
/// Authority and scheme references return `InvalidPath`.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did/url
///
/// let assert Ok(base_url) = url.parse("did:example:alice/keys")
/// let assert Ok(resolved) = url.resolve_relative(base_url, "#key-1")
/// assert url.to_string(resolved) == "did:example:alice/keys#key-1"
/// ```
pub fn resolve_relative(
  base: DidUrl,
  reference: String,
) -> Result(DidUrl, ParseError) {
  let base_did = did.to_string(base.base)
  let assert Ok(colon_in_first_segment) = regexp.from_string("^[^/?#]*:")
  use input <- result.try(case reference {
    "//" <> _ -> Error(InvalidPath)
    "" | "?" <> _ | "#" <> _ | "/" <> _ -> Ok(base_did <> reference)
    _ ->
      case regexp.check(colon_in_first_segment, reference) {
        True -> Error(InvalidPath)
        False -> Ok(base_did <> "/" <> reference)
      }
  })

  case parse(input) {
    Error(error) -> Error(error)
    // A pathless reference inherits the base query if it supplies none.
    Ok(DidUrl(path: None, query: query, fragment: fragment, ..)) ->
      Ok(
        DidUrl(..base, query: option.or(query, base.query), fragment: fragment),
      )
    Ok(DidUrl(path: Some(path), ..) as relative) -> {
      let merged = case reference {
        "/" <> _ -> path
        _ -> path_directory(base.path) <> path
      }

      let segments = string.split(string.drop_start(merged, 1), on: "/")
      let normalized = "/" <> string.join(normalize_segments(segments, []), "/")

      Ok(DidUrl(..relative, path: Some(normalized)))
    }
  }
}

fn path_directory(path: Option(String)) -> String {
  case path {
    None -> ""
    Some(path) ->
      string.split(path, on: "/")
      |> list.reverse
      |> list.drop(1)
      |> list.reverse
      |> string.join("/")
  }
}

fn normalize_segments(
  remaining: List(String),
  reversed: List(String),
) -> List(String) {
  case remaining {
    [] -> list.reverse(reversed)
    // A final dot segment leaves a trailing slash after normalization.
    ["."] -> list.reverse(["", ..reversed])
    [".."] -> list.reverse(["", ..list.drop(reversed, 1)])
    [".", ..rest] -> normalize_segments(rest, reversed)
    ["..", ..rest] -> normalize_segments(rest, list.drop(reversed, 1))
    [segment, ..rest] -> normalize_segments(rest, [segment, ..reversed])
  }
}
