//// Parsing DID documents from JSON.

import shoebox_did.{type Did} as did
import shoebox_did/url.{type DidUrl}

import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/result

/// A DID document with its subject, controllers, and verification methods.
pub type Document {
  Document(
    id: Did,
    controller: List(Did),
    verification_methods: List(VerificationMethod),
  )
}

/// An error encountered while parsing a DID document.
pub type ParseError {
  /// The JSON is malformed or a document field has the wrong shape.
  InvalidJson(json.DecodeError)
  /// The `id` field is an invalid bare DID.
  InvalidId(did.ParseError)
  /// A controller is an invalid bare DID.
  InvalidController(did.ParseError)
  /// A verification method identifier is an invalid DID URL.
  InvalidVerificationMethodId(url.ParseError)
}

/// Parses the subject, controllers, and verification methods of a JSON DID document.
pub fn parse(input: String) -> Result(Document, ParseError) {
  let controller_decoder =
    decode.one_of(decode.map(decode.string, fn(value) { [value] }), or: [
      decode.list(decode.string),
    ])

  let verification_method_decoder = {
    use id <- decode.field("id", decode.string)
    use kind <- decode.field("type", decode.string)
    use controller <- decode.field("controller", decode.string)

    decode.success(#(id, kind, controller))
  }

  let document_decoder = {
    use id <- decode.field("id", decode.string)
    use controllers <- decode.optional_field(
      "controller",
      [],
      controller_decoder,
    )
    use verification_methods <- decode.optional_field(
      "verificationMethod",
      [],
      decode.list(verification_method_decoder),
    )

    decode.success(#(id, controllers, verification_methods))
  }

  use #(id, controllers, verification_methods) <- result.try(
    json.parse(input, document_decoder) |> result.map_error(InvalidJson),
  )
  use id <- result.try(did.parse(id) |> result.map_error(InvalidId))
  use controllers <- result.try(
    list.try_map(controllers, did.parse) |> result.map_error(InvalidController),
  )
  // A validated bare DID is also a valid absolute DID URL.
  let assert Ok(base) = url.parse(did.to_string(id))
  use verification_methods <- result.try(
    list.try_map(verification_methods, parse_verification_method(base, _)),
  )
  Ok(Document(
    id: id,
    controller: controllers,
    verification_methods: verification_methods,
  ))
}

/// A verification method's identifier, type, and controller.
pub type VerificationMethod {
  VerificationMethod(id: DidUrl, kind: String, controller: Did)
}

fn parse_verification_method(
  base: DidUrl,
  fields: #(String, String, String),
) -> Result(VerificationMethod, ParseError) {
  let #(id, kind, controller) = fields

  let parsed_id = case id {
    "did:" <> _ -> url.parse(id)
    _ -> url.resolve_relative(base, id)
  }

  case parsed_id, did.parse(controller) {
    Ok(id), Ok(controller) ->
      Ok(VerificationMethod(id: id, kind: kind, controller: controller))
    Ok(_), Error(error) -> Error(InvalidController(error))
    Error(error), _ -> Error(InvalidVerificationMethodId(error))
  }
}
