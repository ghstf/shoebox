//// Parsing minimal DID documents from JSON.

import shoebox_did.{type Did} as did

import gleam/dynamic/decode
import gleam/json

/// A DID document containing its subject identifier.
pub type Document {
  Document(id: Did)
}

/// An error encountered while parsing a DID document.
pub type ParseError {
  /// The JSON is malformed or lacks a string `id` field.
  InvalidJson(json.DecodeError)
  /// The `id` field is an invalid bare DID.
  InvalidId(did.ParseError)
}

/// Parses a JSON document with a required bare DID in `id`.
pub fn parse(input: String) -> Result(Document, ParseError) {
  let id_decoder = {
    use id <- decode.field("id", decode.string)

    decode.success(id)
  }

  case json.parse(input, id_decoder) {
    Ok(id) ->
      case did.parse(id) {
        Ok(id) -> Ok(Document(id: id))
        Error(error) -> Error(InvalidId(error))
      }
    Error(error) -> Error(InvalidJson(error))
  }
}
