//// Parsing absolute DID URLs.

import gleam/option.{type Option}
import shoebox/did.{type Did}
import shoebox_did/url as did_url

pub type DidUrl =
  did_url.DidUrl

pub type ParseError =
  did_url.ParseError

/// Parses an absolute DID URL.
///
/// ## Example
///
/// ```gleam
/// import gleam/option.{Some}
/// import shoebox/did/url.{fragment, parse}
///
/// let assert Ok(reference) = parse("did:example:alice#key-1")
/// assert fragment(reference) == Some("key-1")
/// ```
pub fn parse(input: String) -> Result(DidUrl, ParseError) {
  did_url.parse(input)
}

/// Returns the base DID.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did
/// import shoebox/did/url.{base, parse}
///
/// let assert Ok(reference) = parse("did:example:alice#key-1")
/// assert did.to_string(base(reference)) == "did:example:alice"
/// ```
pub fn base(reference: DidUrl) -> Did {
  did_url.base(reference)
}

/// Returns the fragment if present, preserving any percent escapes.
///
/// ## Example
///
/// ```gleam
/// import gleam/option.{Some}
/// import shoebox/did/url.{fragment, parse}
///
/// let assert Ok(reference) = parse("did:example:alice#key%2D1")
/// assert fragment(reference) == Some("key%2D1")
/// ```
pub fn fragment(reference: DidUrl) -> Option(String) {
  did_url.fragment(reference)
}

/// Returns the query if present, preserving any percent escapes.
///
/// ## Example
///
/// ```gleam
/// import gleam/option.{Some}
/// import shoebox/did/url.{parse, query}
///
/// let assert Ok(reference) = parse("did:example:alice?version=1")
/// assert query(reference) == Some("version=1")
/// ```
pub fn query(reference: DidUrl) -> Option(String) {
  did_url.query(reference)
}

/// Returns the path if present, preserving any percent escapes.
///
/// ## Example
///
/// ```gleam
/// import gleam/option.{Some}
/// import shoebox/did/url.{parse, path}
///
/// let assert Ok(reference) = parse("did:example:alice/keys")
/// assert path(reference) == Some("/keys")
/// ```
pub fn path(reference: DidUrl) -> Option(String) {
  did_url.path(reference)
}

/// Renders the DID URL with its original spelling.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did/url.{parse, to_string}
///
/// let assert Ok(reference) = parse("did:example:alice#key%2D1")
/// assert to_string(reference) == "did:example:alice#key%2D1"
/// ```
pub fn to_string(reference: DidUrl) -> String {
  did_url.to_string(reference)
}

/// Resolves a relative path, query, or fragment against a DID URL.
/// Authority and scheme references return `InvalidPath`.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did/url.{parse, resolve_relative, to_string}
///
/// let assert Ok(base) = parse("did:example:alice/keys")
/// let assert Ok(resolved) = resolve_relative(base, "#key-1")
/// assert to_string(resolved) == "did:example:alice/keys#key-1"
/// ```
pub fn resolve_relative(
  base: DidUrl,
  reference: String,
) -> Result(DidUrl, ParseError) {
  did_url.resolve_relative(base, reference)
}
