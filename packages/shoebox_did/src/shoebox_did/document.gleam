//// Parsing minimal DID documents from JSON.

import shoebox_did.{type Did} as did

import gleam/dynamic/decode
import gleam/json
import gleam/list

/// A DID document with a subject and any declared controllers.
pub type Document {
  Document(id: Did, controller: List(Did))
}

/// An error encountered while parsing a DID document.
pub type ParseError {
  /// The JSON is malformed or a document field has the wrong shape.
  InvalidJson(json.DecodeError)
  /// The `id` field is an invalid bare DID.
  InvalidId(did.ParseError)
  /// A controller is an invalid bare DID.
  InvalidController(did.ParseError)
}

/// Parses a JSON document with a required subject and optional controllers.
pub fn parse(input: String) -> Result(Document, ParseError) {
  let controller_decoder =
    decode.one_of(decode.map(decode.string, fn(value) { [value] }), or: [
      decode.list(decode.string),
    ])

  let document_decoder = {
    use id <- decode.field("id", decode.string)
    use controllers <- decode.optional_field(
      "controller",
      [],
      controller_decoder,
    )

    decode.success(#(id, controllers))
  }

  case json.parse(input, document_decoder) {
    Ok(#(id, controllers)) ->
      case did.parse(id), list.try_map(controllers, did.parse) {
        Ok(id), Ok(controllers) -> Ok(Document(id: id, controller: controllers))
        Error(error), _ -> Error(InvalidId(error))
        Ok(_), Error(error) -> Error(InvalidController(error))
      }
    Error(error) -> Error(InvalidJson(error))
  }
}
