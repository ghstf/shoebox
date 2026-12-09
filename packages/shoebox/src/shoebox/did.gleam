//// Parsing and rendering bare decentralized identifiers.

import shoebox_did

pub type Did =
  shoebox_did.Did

pub type ParseError =
  shoebox_did.ParseError

/// Parses a bare DID.
pub fn parse(input: String) -> Result(Did, ParseError) {
  shoebox_did.parse(input)
}

/// Returns the DID method name.
pub fn method(identifier: Did) -> String {
  shoebox_did.method(identifier)
}

/// Returns the method-specific identifier.
pub fn method_id(identifier: Did) -> String {
  shoebox_did.method_id(identifier)
}

/// Renders the DID with its original spelling.
pub fn to_string(identifier: Did) -> String {
  shoebox_did.to_string(identifier)
}
