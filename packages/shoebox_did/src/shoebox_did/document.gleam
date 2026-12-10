//// Parsing DID documents from JSON.

import shoebox_did.{type Did} as did
import shoebox_did/url.{type DidUrl}

import gleam/bit_array
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/regexp
import gleam/result
import gleam/uri

/// A DID document with its subject, controllers, and verification relationships.
pub type Document {
  Document(
    id: Did,
    controller: List(Did),
    also_known_as: List(String),
    verification_methods: List(VerificationMethod),
    authentication: List(VerificationRelationship),
    assertion_method: List(VerificationRelationship),
    key_agreement: List(VerificationRelationship),
    capability_invocation: List(VerificationRelationship),
    capability_delegation: List(VerificationRelationship),
  )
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

type DecodedVerificationMethod =
  #(String, String, String, #(String, String, String, Bool))

/// Public key material supported by the document parser.
pub type VerificationMaterial {
  Ed25519Jwk(x: String)
}

/// An entry in a verification relationship.
pub type VerificationRelationship {
  Reference(DidUrl)
  Embedded(VerificationMethod)
}

type DecodedVerificationRelationship {
  DecodedReference(String)
  DecodedEmbedded(DecodedVerificationMethod)
}

/// An error encountered while parsing a DID document.
pub type ParseError {
  /// The JSON is malformed or a document field has the wrong shape.
  InvalidJson(json.DecodeError)
  /// The `id` field is an invalid bare DID.
  InvalidId(did.ParseError)
  /// A controller is an invalid bare DID.
  InvalidController(did.ParseError)
  /// An `alsoKnownAs` entry is not an absolute URI.
  InvalidAlsoKnownAs(value: String)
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
  /// A reference in the named relationship is an invalid DID URL.
  InvalidVerificationRelationshipReference(
    property: String,
    error: url.ParseError,
  )
  /// The named verification relationship is present but empty.
  EmptyVerificationRelationship(property: String)
}

/// Parses a JSON DID document, including references and embedded methods.
pub fn parse(input: String) -> Result(Document, ParseError) {
  let controller_decoder =
    decode.one_of(decode.map(decode.string, fn(value) { [value] }), or: [
      decode.list(decode.string),
    ])

  let jwk_decoder = {
    use key_type <- decode.field("kty", decode.string)
    use curve <- decode.field("crv", decode.string)
    use x <- decode.field("x", decode.string)
    // The presence of private key material is invalid, even if its value is null.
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

  let relationship_entry_decoder =
    decode.one_of(decode.map(decode.string, DecodedReference), or: [
      decode.map(verification_method_decoder, DecodedEmbedded),
    ])
  let relationship_decoder =
    decode.map(decode.list(relationship_entry_decoder), Some)

  let document_decoder = {
    use id <- decode.field("id", decode.string)
    use controllers <- decode.optional_field(
      "controller",
      [],
      controller_decoder,
    )
    use also_known_as <- decode.optional_field(
      "alsoKnownAs",
      [],
      decode.list(decode.string),
    )
    use verification_methods <- decode.optional_field(
      "verificationMethod",
      [],
      decode.list(verification_method_decoder),
    )
    use authentication <- decode.optional_field(
      "authentication",
      None,
      relationship_decoder,
    )
    use assertion_method <- decode.optional_field(
      "assertionMethod",
      None,
      relationship_decoder,
    )
    use key_agreement <- decode.optional_field(
      "keyAgreement",
      None,
      relationship_decoder,
    )
    use capability_invocation <- decode.optional_field(
      "capabilityInvocation",
      None,
      relationship_decoder,
    )
    use capability_delegation <- decode.optional_field(
      "capabilityDelegation",
      None,
      relationship_decoder,
    )

    decode.success(#(
      id,
      controllers,
      also_known_as,
      verification_methods,
      authentication,
      assertion_method,
      key_agreement,
      capability_invocation,
      capability_delegation,
    ))
  }

  use
    #(
      id,
      controllers,
      also_known_as,
      verification_methods,
      authentication,
      assertion_method,
      key_agreement,
      capability_invocation,
      capability_delegation,
    )
  <- result.try(
    json.parse(input, document_decoder) |> result.map_error(InvalidJson),
  )
  use id <- result.try(did.parse(id) |> result.map_error(InvalidId))
  // Every validated bare DID is also a valid absolute DID URL.
  let assert Ok(base) = url.parse(did.to_string(id))

  use controllers <- result.try(
    list.try_map(controllers, did.parse) |> result.map_error(InvalidController),
  )
  use also_known_as <- result.try(list.try_map(also_known_as, parse_alias))
  use verification_methods <- result.try(
    list.try_map(verification_methods, parse_verification_method(base, _)),
  )
  use authentication <- result.try(parse_relationship(
    base,
    "authentication",
    authentication,
  ))
  use assertion_method <- result.try(parse_relationship(
    base,
    "assertionMethod",
    assertion_method,
  ))
  use key_agreement <- result.try(parse_relationship(
    base,
    "keyAgreement",
    key_agreement,
  ))
  use capability_invocation <- result.try(parse_relationship(
    base,
    "capabilityInvocation",
    capability_invocation,
  ))
  use capability_delegation <- result.try(parse_relationship(
    base,
    "capabilityDelegation",
    capability_delegation,
  ))

  Ok(Document(
    id: id,
    controller: controllers,
    also_known_as: also_known_as,
    verification_methods: verification_methods,
    authentication: authentication,
    assertion_method: assertion_method,
    key_agreement: key_agreement,
    capability_invocation: capability_invocation,
    capability_delegation: capability_delegation,
  ))
}

fn parse_alias(value: String) -> Result(String, ParseError) {
  // The URI parser accepts relative references and malformed percent escapes.
  let assert Ok(invalid_escape) = regexp.from_string("%(?![0-9A-Fa-f]{2})")
  case uri.parse(value), regexp.check(invalid_escape, value) {
    Ok(uri.Uri(scheme: Some(_), ..)), False -> Ok(value)
    _, _ -> Error(InvalidAlsoKnownAs(value))
  }
}

fn parse_relationship(
  base: DidUrl,
  property: String,
  entries: Option(List(DecodedVerificationRelationship)),
) -> Result(List(VerificationRelationship), ParseError) {
  case entries {
    None -> Ok([])
    Some([]) -> Error(EmptyVerificationRelationship(property))
    Some(entries) ->
      list.try_map(entries, fn(entry) {
        case entry {
          DecodedReference(reference) ->
            parse_did_reference(base, reference)
            |> result.map(Reference)
            |> result.map_error(fn(error) {
              case property {
                "authentication" -> InvalidAuthenticationReference(error)
                _ -> InvalidVerificationRelationshipReference(property, error)
              }
            })
          DecodedEmbedded(fields) ->
            parse_verification_method(base, fields) |> result.map(Embedded)
        }
      })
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

fn parse_verification_method(
  base: DidUrl,
  fields: DecodedVerificationMethod,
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
      // Re-encoding enforces the unpadded base64url spelling.
      bit_array.byte_size(bytes) == 32
      && bit_array.base64_url_encode(bytes, False) == encoded
    Error(_) -> False
  }
}
