//// Parsing DID documents from JSON.

import shoebox_did.{type Did} as did
import shoebox_did/url.{type DidUrl}

import gleam/bit_array
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/result

/// A DID document with its subject, controllers, keys, and authentication references.
pub type Document {
  Document(
    id: Did,
    controller: List(Did),
    verification_methods: List(VerificationMethod),
    authentication: List(DidUrl),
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
  /// The public JWK is not an Ed25519 key.
  UnsupportedJwk(key_type: String, curve: String)
  /// The public key is not an unpadded base64url encoding of 32 bytes.
  InvalidPublicKey(key: String)
  /// A public JWK contains the private `d` field.
  PrivateJwkMaterial
  /// An authentication reference is an invalid DID URL.
  InvalidAuthenticationReference(url.ParseError)
}

/// Parses a JSON DID document, including string authentication references.
/// Verification methods require an Ed25519 public JWK.
pub fn parse(input: String) -> Result(Document, ParseError) {
  let controller_decoder =
    decode.one_of(decode.map(decode.string, fn(value) { [value] }), or: [
      decode.list(decode.string),
    ])

  let jwk_decoder = {
    use key_type <- decode.field("kty", decode.string)
    use curve <- decode.field("crv", decode.string)
    use x <- decode.field("x", decode.string)
    use has_private_key <- decode.optional_field(
      "d",
      False,
      decode.map(decode.dynamic, fn(_) { True }),
    )

    decode.success(#(key_type, curve, x, has_private_key))
  }
  let verification_method_decoder = {
    use id <- decode.field("id", decode.string)
    use kind <- decode.field("type", decode.string)
    use controller <- decode.field("controller", decode.string)

    use jwk <- decode.field("publicKeyJwk", jwk_decoder)

    decode.success(#(id, kind, controller, jwk))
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

    use authentication <- decode.optional_field(
      "authentication",
      [],
      decode.list(decode.string),
    )

    decode.success(#(id, controllers, verification_methods, authentication))
  }

  use #(id, controllers, verification_methods, authentication) <- result.try(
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
  use authentication <- result.try(
    list.try_map(authentication, parse_did_reference(base, _))
    |> result.map_error(InvalidAuthenticationReference),
  )
  Ok(Document(
    id: id,
    controller: controllers,
    verification_methods: verification_methods,
    authentication: authentication,
  ))
}

/// A verification method and its public key material.
pub type VerificationMethod {
  VerificationMethod(
    id: DidUrl,
    kind: String,
    controller: Did,
    material: VerificationMaterial,
  )
}

/// Public key material supported by the document parser.
pub type VerificationMaterial {
  Ed25519Jwk(x: String)
}

fn parse_verification_method(
  base: DidUrl,
  fields: #(String, String, String, #(String, String, String, Bool)),
) -> Result(VerificationMethod, ParseError) {
  let #(id, kind, controller, jwk) = fields

  case parse_did_reference(base, id), did.parse(controller), jwk {
    Ok(_), Ok(_), #(_, _, _, True) -> Error(PrivateJwkMaterial)
    Ok(id), Ok(controller), #("OKP", "Ed25519", x, False) ->
      case valid_ed25519_public_key(x) {
        True ->
          Ok(VerificationMethod(
            id: id,
            kind: kind,
            controller: controller,
            material: Ed25519Jwk(x: x),
          ))
        False -> Error(InvalidPublicKey(x))
      }
    Ok(_), Error(error), _ -> Error(InvalidController(error))
    Ok(_), Ok(_), #(key_type, curve, _, False) ->
      Error(UnsupportedJwk(key_type, curve))
    Error(error), _, _ -> Error(InvalidVerificationMethodId(error))
  }
}

fn valid_ed25519_public_key(encoded: String) -> Bool {
  case bit_array.base64_url_decode(encoded) {
    Ok(bytes) ->
      bit_array.byte_size(bytes) == 32
      && bit_array.base64_url_encode(bytes, False) == encoded
    Error(_) -> False
  }
}

fn parse_did_reference(
  base: DidUrl,
  reference: String,
) -> Result(DidUrl, url.ParseError) {
  case reference {
    "did:" <> _ -> url.parse(reference)
    _ -> url.resolve_relative(base, reference)
  }
}
