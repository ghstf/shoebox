//// Parsing and rendering bare decentralized identifiers.

import shoebox_did

pub type Did =
  shoebox_did.Did

pub type ParseError =
  shoebox_did.ParseError

/// Parses a bare DID.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did
///
/// let assert Ok(identifier) = did.parse("did:web:example.com")
/// assert did.method(identifier) == "web"
/// ```
pub fn parse(input: String) -> Result(Did, ParseError) {
  shoebox_did.parse(input)
}

/// Returns the DID method name.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did
///
/// let assert Ok(identifier) = did.parse("did:web:example.com")
/// assert did.method(identifier) == "web"
/// ```
pub fn method(identifier: Did) -> String {
  shoebox_did.method(identifier)
}

/// Returns the method-specific identifier.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did
///
/// let assert Ok(identifier) = did.parse("did:web:example.com%3A8443")
/// assert did.method_id(identifier) == "example.com%3A8443"
/// ```
pub fn method_id(identifier: Did) -> String {
  shoebox_did.method_id(identifier)
}

/// Renders the DID with its original spelling.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did
///
/// let assert Ok(identifier) = did.parse("did:web:example.com%3A8443")
/// assert did.to_string(identifier) == "did:web:example.com%3A8443"
/// ```
pub fn to_string(identifier: Did) -> String {
  shoebox_did.to_string(identifier)
}
