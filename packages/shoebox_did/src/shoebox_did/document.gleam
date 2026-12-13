//// Parsing DID documents from JSON.

import shoebox_did.{type Did} as did
import shoebox_did/url.{type DidUrl}

import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/regexp
import gleam/result
import gleam/set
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
    services: List(Service),
  )
}

/// A service advertised by the DID document.
pub type Service {
  Service(id: String, types: List(String), endpoints: List(ServiceEndpoint))
}

/// A service endpoint URI or a service-specific JSON object.
pub type ServiceEndpoint {
  EndpointUri(String)
  EndpointObject(Dict(String, Dynamic))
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
  #(String, String, String, DecodedJwk)

type DecodedJwk {
  DecodedJwk(
    key_type: String,
    curve: String,
    x: String,
    y: Option(String),
    has_private_key: Bool,
  )
}

/// Public key material supported by the document parser.
pub type VerificationMaterial {
  Ed25519Jwk(x: String)
  P256Jwk(x: String, y: String)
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

type DecodedDocument {
  DecodedDocument(
    id: String,
    controllers: List(String),
    also_known_as: List(String),
    verification_methods: List(DecodedVerificationMethod),
    authentication: Option(List(DecodedVerificationRelationship)),
    assertion_method: Option(List(DecodedVerificationRelationship)),
    key_agreement: Option(List(DecodedVerificationRelationship)),
    capability_invocation: Option(List(DecodedVerificationRelationship)),
    capability_delegation: Option(List(DecodedVerificationRelationship)),
    services: List(Service),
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
  /// An `alsoKnownAs` entry is not an absolute URI.
  InvalidAlsoKnownAs(value: String)
  /// A verification method identifier is an invalid DID URL.
  InvalidVerificationMethodId(url.ParseError)
  /// More than one verification method defines the same resolved identifier.
  DuplicateVerificationMethodId(DidUrl)
  /// The public JWK uses an unsupported key type and curve.
  UnsupportedJwk(key_type: String, curve: String)
  /// A public key value is not an unpadded base64url encoding of 32 bytes.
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
  /// A service identifier is not a supported URI reference.
  InvalidServiceId(value: String)
  /// More than one service has the same resolved identifier.
  DuplicateServiceId(id: String)
  /// A string service endpoint is not an absolute URI.
  InvalidServiceEndpoint(value: String)
  /// A service endpoint array contains no entries.
  EmptyServiceEndpoints(id: String)
}

/// Parses a JSON DID document, including references and embedded methods.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did
/// import shoebox_did/document
///
/// let assert Ok(parsed) = document.parse("{\"id\":\"did:example:alice\"}")
/// assert shoebox_did.to_string(parsed.id) == "did:example:alice"
/// ```
pub fn parse(input: String) -> Result(Document, ParseError) {
  use decoded <- result.try(
    json.parse(input, document_decoder()) |> result.map_error(InvalidJson),
  )

  validate_document(decoded)
}

/// An error encoding a DID document.
pub type EncodeError {
  /// An object endpoint contains a property that cannot be encoded as JSON.
  InvalidServiceEndpointValue(service_id: String, property: String)
}

/// Encodes the document as DID Core JSON. Empty optional lists are omitted.
/// The result represents the typed document, including resolved references.
///
/// Use `json.to_string` to serialize the resulting JSON value.
///
/// ```gleam
/// import gleam/json
/// import shoebox_did/document
///
/// let assert Ok(doc) = document.parse("{\"id\":\"did:example:alice\"}")
/// let assert Ok(value) = document.to_json(doc)
/// assert json.to_string(value) == "{\"id\":\"did:example:alice\"}"
/// ```
pub fn to_json(doc: Document) -> Result(json.Json, EncodeError) {
  use services <- result.try(list.try_map(doc.services, service_json))
  let optional_fields =
    list.flatten([
      list_field("controller", doc.controller, did_json),
      list_field("alsoKnownAs", doc.also_known_as, json.string),
      list_field(
        "verificationMethod",
        doc.verification_methods,
        verification_method_to_json,
      ),
      list_field("authentication", doc.authentication, relationship_json),
      list_field("assertionMethod", doc.assertion_method, relationship_json),
      list_field("keyAgreement", doc.key_agreement, relationship_json),
      list_field(
        "capabilityInvocation",
        doc.capability_invocation,
        relationship_json,
      ),
      list_field(
        "capabilityDelegation",
        doc.capability_delegation,
        relationship_json,
      ),
      list_field("service", services, fn(service) { service }),
    ])

  Ok(json.object([#("id", did_json(doc.id)), ..optional_fields]))
}

/// Encodes a verification method, such as one returned by
/// `find_assertion_method`.
pub fn verification_method_to_json(method: VerificationMethod) -> json.Json {
  let jwk = case method.material {
    Ed25519Jwk(x) ->
      json.object([
        #("kty", json.string("OKP")),
        #("crv", json.string("Ed25519")),
        #("x", json.string(x)),
      ])
    P256Jwk(x, y) ->
      json.object([
        #("kty", json.string("EC")),
        #("crv", json.string("P-256")),
        #("x", json.string(x)),
        #("y", json.string(y)),
      ])
  }

  json.object([
    #("id", json.string(url.to_string(method.id))),
    #("type", json.string(method.kind)),
    #("controller", did_json(method.controller)),
    #("publicKeyJwk", jwk),
  ])
}

fn did_json(identifier: Did) -> json.Json {
  identifier |> did.to_string |> json.string
}

fn list_field(
  name: String,
  items: List(a),
  encode: fn(a) -> json.Json,
) -> List(#(String, json.Json)) {
  case items {
    [] -> []
    [_, ..] -> [#(name, json.array(items, encode))]
  }
}

fn relationship_json(relationship: VerificationRelationship) -> json.Json {
  case relationship {
    Reference(id) -> json.string(url.to_string(id))
    Embedded(method) -> verification_method_to_json(method)
  }
}

fn service_json(service: Service) -> Result(json.Json, EncodeError) {
  use endpoints <- result.try(
    list.try_map(service.endpoints, endpoint_json(service.id, _)),
  )
  Ok(
    json.object([
      #("id", json.string(service.id)),
      #("type", json.array(service.types, json.string)),
      #("serviceEndpoint", json.preprocessed_array(endpoints)),
    ]),
  )
}

fn endpoint_json(
  service_id: String,
  endpoint: ServiceEndpoint,
) -> Result(json.Json, EncodeError) {
  case endpoint {
    EndpointUri(uri) -> Ok(json.string(uri))
    EndpointObject(properties) -> {
      use fields <- result.try(
        properties
        |> dict.to_list
        |> list.try_map(fn(entry) {
          let #(property, value) = entry
          decode.run(value, json_value_decoder())
          |> result.map(fn(value) { #(property, value) })
          |> result.replace_error(InvalidServiceEndpointValue(
            service_id,
            property,
          ))
        }),
      )
      Ok(json.object(fields))
    }
  }
}

fn json_value_decoder() -> decode.Decoder(json.Json) {
  use <- decode.recursive
  decode.one_of(decode.map(decode.string, json.string), or: [
    decode.map(decode.bool, json.bool),
    decode.map(decode.int, json.int),
    decode.map(decode.float, json.float),
    decode.map(decode.list(json_value_decoder()), json.preprocessed_array),
    decode.map(decode.dict(decode.string, json_value_decoder()), fn(fields) {
      json.object(dict.to_list(fields))
    }),
  ])
  |> decode.optional
  |> decode.map(option.unwrap(_, json.null()))
}

fn document_decoder() -> decode.Decoder(DecodedDocument) {
  use id <- decode.field("id", decode.string)
  use controllers <- decode.optional_field(
    "controller",
    [],
    one_or_many(decode.string),
  )
  use also_known_as <- decode.optional_field(
    "alsoKnownAs",
    [],
    decode.list(decode.string),
  )
  use verification_methods <- decode.optional_field(
    "verificationMethod",
    [],
    decode.list(verification_method_decoder()),
  )
  use authentication <- relationship_field("authentication")
  use assertion_method <- relationship_field("assertionMethod")
  use key_agreement <- relationship_field("keyAgreement")
  use capability_invocation <- relationship_field("capabilityInvocation")
  use capability_delegation <- relationship_field("capabilityDelegation")
  use services <- decode.optional_field(
    "service",
    [],
    decode.list(service_decoder()),
  )

  decode.success(DecodedDocument(
    id: id,
    controllers: controllers,
    also_known_as: also_known_as,
    verification_methods: verification_methods,
    authentication: authentication,
    assertion_method: assertion_method,
    key_agreement: key_agreement,
    capability_invocation: capability_invocation,
    capability_delegation: capability_delegation,
    services: services,
  ))
}

fn validate_document(decoded: DecodedDocument) -> Result(Document, ParseError) {
  use id <- result.try(did.parse(decoded.id) |> result.map_error(InvalidId))
  // Every validated bare DID is also a valid absolute DID URL.
  let assert Ok(base) = url.parse(did.to_string(id))

  use controllers <- result.try(
    list.try_map(decoded.controllers, did.parse)
    |> result.map_error(InvalidController),
  )
  use also_known_as <- result.try(list.try_map(
    decoded.also_known_as,
    parse_alias,
  ))
  use verification_methods <- result.try(
    list.try_map(decoded.verification_methods, parse_verification_method(
      base,
      _,
    )),
  )
  use authentication <- result.try(parse_relationship(
    base,
    "authentication",
    decoded.authentication,
  ))
  use assertion_method <- result.try(parse_relationship(
    base,
    "assertionMethod",
    decoded.assertion_method,
  ))
  use key_agreement <- result.try(parse_relationship(
    base,
    "keyAgreement",
    decoded.key_agreement,
  ))
  use capability_invocation <- result.try(parse_relationship(
    base,
    "capabilityInvocation",
    decoded.capability_invocation,
  ))
  use capability_delegation <- result.try(parse_relationship(
    base,
    "capabilityDelegation",
    decoded.capability_delegation,
  ))
  use services <- result.try(parse_services(base, decoded.services))

  let document =
    Document(
      id: id,
      controller: controllers,
      also_known_as: also_known_as,
      verification_methods: verification_methods,
      authentication: authentication,
      assertion_method: assertion_method,
      key_agreement: key_agreement,
      capability_invocation: capability_invocation,
      capability_delegation: capability_delegation,
      services: services,
    )

  use _ <- result.try(
    list.try_fold(
      defined_verification_methods(document),
      set.new(),
      fn(seen, method) {
        case set.contains(seen, method.id) {
          True -> Error(DuplicateVerificationMethodId(method.id))
          False -> Ok(set.insert(seen, method.id))
        }
      },
    ),
  )

  Ok(document)
}

fn relationship_field(
  name: String,
  next: fn(Option(List(DecodedVerificationRelationship))) -> decode.Decoder(a),
) -> decode.Decoder(a) {
  let entry =
    decode.one_of(decode.map(decode.string, DecodedReference), or: [
      decode.map(verification_method_decoder(), DecodedEmbedded),
    ])
  decode.optional_field(name, None, decode.map(decode.list(entry), Some), next)
}

fn verification_method_decoder() -> decode.Decoder(DecodedVerificationMethod) {
  let jwk_decoder = {
    use key_type <- decode.field("kty", decode.string)
    use curve <- decode.field("crv", decode.string)
    use x <- decode.field("x", decode.string)
    use y <- decode.then(case key_type, curve {
      "EC", "P-256" ->
        decode.field("y", decode.map(decode.string, Some), decode.success)
      _, _ -> decode.success(None)
    })
    // The presence of private key material is invalid, even if its value is null.
    use has_private_key <- decode.optional_field(
      "d",
      False,
      decode.map(decode.dynamic, fn(_) { True }),
    )

    decode.success(DecodedJwk(key_type:, curve:, x:, y:, has_private_key:))
  }

  use id <- decode.field("id", decode.string)
  use kind <- decode.field("type", decode.string)
  use controller <- decode.field("controller", decode.string)
  use jwk <- decode.field("publicKeyJwk", jwk_decoder)

  decode.success(#(id, kind, controller, jwk))
}

fn parse_alias(value: String) -> Result(String, ParseError) {
  case is_absolute_uri(value) {
    True -> Ok(value)
    False -> Error(InvalidAlsoKnownAs(value))
  }
}

fn service_decoder() -> decode.Decoder(Service) {
  let endpoint =
    decode.one_of(decode.map(decode.string, EndpointUri), or: [
      decode.map(decode.dict(decode.string, decode.dynamic), EndpointObject),
    ])
  use id <- decode.field("id", decode.string)
  use types <- decode.field("type", one_or_many(decode.string))
  use endpoints <- decode.field("serviceEndpoint", one_or_many(endpoint))

  decode.success(Service(id: id, types: types, endpoints: endpoints))
}

fn one_or_many(item: decode.Decoder(a)) -> decode.Decoder(List(a)) {
  decode.one_of(decode.map(item, fn(value) { [value] }), or: [
    decode.list(item),
  ])
}

fn parse_services(
  base: DidUrl,
  services: List(Service),
) -> Result(List(Service), ParseError) {
  use #(services, _) <- result.try(
    list.try_fold(services, #([], set.new()), fn(acc, service) {
      let #(parsed, seen) = acc
      use id <- result.try(parse_service_id(base, service.id))

      case set.contains(seen, id), service.endpoints {
        True, _ -> Error(DuplicateServiceId(id))
        False, [] -> Error(EmptyServiceEndpoints(id))
        False, endpoints -> {
          use _ <- result.try(list.try_each(
            endpoints,
            validate_service_endpoint,
          ))
          Ok(#([Service(..service, id: id), ..parsed], set.insert(seen, id)))
        }
      }
    }),
  )

  Ok(list.reverse(services))
}

fn parse_service_id(base: DidUrl, id: String) -> Result(String, ParseError) {
  case id, is_absolute_uri(id) {
    "", _ -> Error(InvalidServiceId(id))
    _, True -> Ok(id)
    _, False ->
      parse_did_reference(base, id)
      |> result.map(url.to_string)
      |> result.map_error(fn(_) { InvalidServiceId(id) })
  }
}

fn validate_service_endpoint(
  endpoint: ServiceEndpoint,
) -> Result(Nil, ParseError) {
  case endpoint {
    EndpointObject(_) -> Ok(Nil)
    EndpointUri(value) ->
      case is_absolute_uri(value) {
        True -> Ok(Nil)
        False -> Error(InvalidServiceEndpoint(value))
      }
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

fn parse_verification_method(
  base: DidUrl,
  fields: DecodedVerificationMethod,
) -> Result(VerificationMethod, ParseError) {
  let #(id, kind, controller, jwk) = fields

  use id <- result.try(
    parse_did_reference(base, id)
    |> result.map_error(InvalidVerificationMethodId),
  )
  use controller <- result.try(
    did.parse(controller) |> result.map_error(InvalidController),
  )
  use material <- result.try(parse_verification_material(jwk))

  Ok(VerificationMethod(id:, kind:, controller:, material:))
}

fn parse_verification_material(
  jwk: DecodedJwk,
) -> Result(VerificationMaterial, ParseError) {
  case jwk {
    DecodedJwk(has_private_key: True, ..) -> Error(PrivateJwkMaterial)
    DecodedJwk(key_type: "OKP", curve: "Ed25519", x:, ..) ->
      case valid_public_key_bytes(x) {
        True -> Ok(Ed25519Jwk(x:))
        False -> Error(InvalidPublicKey(x))
      }
    DecodedJwk(key_type: "EC", curve: "P-256", x:, y: Some(y), ..) ->
      case valid_public_key_bytes(x), valid_public_key_bytes(y) {
        False, _ -> Error(InvalidPublicKey(x))
        True, False -> Error(InvalidPublicKey(y))
        True, True -> Ok(P256Jwk(x:, y:))
      }
    DecodedJwk(key_type:, curve:, ..) -> Error(UnsupportedJwk(key_type, curve))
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

fn is_absolute_uri(value: String) -> Bool {
  // URI parsing can accept incomplete or non-hex percent escapes.
  let assert Ok(invalid_escape) = regexp.from_string("%(?![0-9A-Fa-f]{2})")
  has_uri_scheme(value) && !regexp.check(invalid_escape, value)
}

fn has_uri_scheme(value: String) -> Bool {
  // The URI parser also accepts relative references, which have no scheme.
  case uri.parse(value) {
    Ok(uri.Uri(scheme: Some(_), ..)) -> True
    _ -> False
  }
}

fn valid_public_key_bytes(encoded: String) -> Bool {
  case bit_array.base64_url_decode(encoded) {
    Ok(bytes) ->
      // Re-encoding enforces the unpadded base64url spelling.
      bit_array.byte_size(bytes) == 32
      && bit_array.base64_url_encode(bytes, False) == encoded
    Error(_) -> False
  }
}

fn defined_verification_methods(
  document: Document,
) -> List(VerificationMethod) {
  let relationships =
    list.flatten([
      document.authentication,
      document.assertion_method,
      document.key_agreement,
      document.capability_invocation,
      document.capability_delegation,
    ])
  let embedded =
    list.filter_map(relationships, fn(entry) {
      case entry {
        Embedded(method) -> Ok(method)
        Reference(_) -> Error(Nil)
      }
    })

  list.append(document.verification_methods, embedded)
}

/// Finds a uniquely defined verification method authorized by `assertionMethod`.
/// The definition can be top-level or embedded in a verification relationship.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did/document
/// import shoebox_did/url
///
/// let assert Ok(doc) = document.parse("{\"id\":\"did:example:alice\"}")
/// let assert Ok(id) = url.parse("did:example:alice#key-1")
/// assert document.find_assertion_method(doc, id) == Error(Nil)
/// ```
pub fn find_assertion_method(
  document: Document,
  id: DidUrl,
) -> Result(VerificationMethod, Nil) {
  use _ <- result.try(
    list.find(document.assertion_method, fn(entry) {
      case entry {
        Embedded(method) -> method.id == id
        Reference(reference) -> reference == id
      }
    }),
  )

  case
    list.filter(defined_verification_methods(document), fn(method) {
      method.id == id
    })
  {
    [method] -> Ok(method)
    _ -> Error(Nil)
  }
}
