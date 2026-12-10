//// Parsing and rendering bare decentralized identifiers (DIDs).

import gleam/regexp
import gleam/string

/// A syntactically valid bare DID.
pub opaque type Did {
  Did(method: String, method_id: String)
}

/// Returns the DID method name, such as `web` or `key`.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did
///
/// let assert Ok(identifier) = shoebox_did.parse("did:web:example.com")
/// assert shoebox_did.method(identifier) == "web"
/// ```
pub fn method(identifier: Did) -> String {
  identifier.method
}

/// Returns the method-specific identifier, including any percent escapes.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did
///
/// let assert Ok(identifier) = shoebox_did.parse("did:web:example.com%3A8443")
/// assert shoebox_did.method_id(identifier) == "example.com%3A8443"
/// ```
pub fn method_id(identifier: Did) -> String {
  identifier.method_id
}

/// Renders the DID with its original spelling.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did
///
/// let assert Ok(identifier) = shoebox_did.parse("did:web:example.com%3A8443")
/// assert shoebox_did.to_string(identifier) == "did:web:example.com%3A8443"
/// ```
pub fn to_string(identifier: Did) -> String {
  "did:" <> identifier.method <> ":" <> identifier.method_id
}

/// A syntax error encountered while parsing a bare DID.
pub type ParseError {
  /// The `did:` prefix or the separator after the method is missing.
  InvalidShape
  /// The method name is empty or contains a disallowed character.
  InvalidMethod
  /// The method-specific identifier violates the DID Core grammar.
  InvalidMethodId
}

/// Parses a bare DID according to DID Core 1.0 syntax.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did
///
/// let assert Ok(identifier) = shoebox_did.parse("did:web:example.com")
/// assert shoebox_did.method(identifier) == "web"
/// ```
pub fn parse(input: String) -> Result(Did, ParseError) {
  case split_did(input) {
    Ok(#(method, method_id)) ->
      case valid_method(method), valid_method_id(method_id) {
        False, _ -> Error(InvalidMethod)
        True, False -> Error(InvalidMethodId)
        True, True -> Ok(Did(method: method, method_id: method_id))
      }
    Error(_) -> Error(InvalidShape)
  }
}

fn split_did(input: String) -> Result(#(String, String), Nil) {
  case input {
    "did:" <> rest -> string.split_once(rest, on: ":")
    _ -> Error(Nil)
  }
}

fn valid_method(name: String) -> Bool {
  let assert Ok(pattern) = regexp.from_string("^[a-z0-9]+(?![\\s\\S])")

  regexp.check(pattern, name)
}

fn valid_method_id(method_id: String) -> Bool {
  // Colons can separate empty segments, but the final segment must be nonempty.
  let id_char = "(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})"
  let assert Ok(pattern) =
    regexp.from_string("^(?:" <> id_char <> "|:)*" <> id_char <> "(?![\\s\\S])")

  regexp.check(pattern, method_id)
}
