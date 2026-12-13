//// Parsing and encoding minimal DID documents.

import gleam/json
import shoebox/did/url.{type DidUrl}
import shoebox_did/document

pub type Document =
  document.Document

pub type VerificationMethod =
  document.VerificationMethod

pub type VerificationMaterial =
  document.VerificationMaterial

pub type VerificationRelationship =
  document.VerificationRelationship

pub type Service =
  document.Service

pub type ServiceEndpoint =
  document.ServiceEndpoint

pub type ParseError =
  document.ParseError

/// An error encoding a DID document.
pub type EncodeError =
  document.EncodeError

/// Parses a JSON DID document, including references and embedded methods.
/// Verification methods support Ed25519 and P-256 public JWKs.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did
/// import shoebox/did/document.{parse}
///
/// let assert Ok(parsed) = parse("{\"id\":\"did:example:alice\"}")
/// assert did.to_string(parsed.id) == "did:example:alice"
/// ```
pub fn parse(input: String) -> Result(Document, ParseError) {
  document.parse(input)
}

/// Encodes the document as DID Core JSON. Empty optional lists are omitted.
/// Use `json.to_string` to serialize the resulting JSON value.
///
/// ## Example
/// ```gleam
/// import gleam/json
/// import shoebox/did/document.{parse, to_json}
///
/// let assert Ok(doc) = parse("{\"id\":\"did:example:alice\"}")
/// let assert Ok(value) = to_json(doc)
/// assert json.to_string(value) == "{\"id\":\"did:example:alice\"}"
/// ```
pub fn to_json(doc: Document) -> Result(json.Json, EncodeError) {
  document.to_json(doc)
}

/// Encodes a verification method as DID Core JSON.
///
/// ## Example
/// ```gleam
/// import gleam/json
/// import gleam/string
/// import shoebox/did/document.{parse, verification_method_to_json}
///
/// let assert Ok(doc) = parse("{
///   \"id\": \"did:example:alice\",
///   \"verificationMethod\": [{
///     \"id\": \"did:example:alice#key-1\",
///     \"type\": \"JsonWebKey2020\",
///     \"controller\": \"did:example:alice\",
///     \"publicKeyJwk\": {
///       \"kty\": \"OKP\",
///       \"crv\": \"Ed25519\",
///       \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"
///     }
///   }]
/// }")
/// let assert [method] = doc.verification_methods
/// let encoded = json.to_string(verification_method_to_json(method))
/// assert string.contains(encoded, "did:example:alice#key-1")
/// ```
pub fn verification_method_to_json(method: VerificationMethod) -> json.Json {
  document.verification_method_to_json(method)
}

/// Finds an assertion method by its DID URL within the document.
/// Returns `Error(Nil)` if the ID is absent from `assertionMethod` or
/// its reference has no matching entry in `verificationMethod`.
///
/// ## Example
///
/// ```gleam
/// import shoebox/did/document.{find_assertion_method, parse}
/// import shoebox/did/url
///
/// let assert Ok(doc) = parse("{\"id\":\"did:example:alice\"}")
/// let assert Ok(id) = url.parse("did:example:alice#key-1")
/// assert find_assertion_method(doc, id) == Error(Nil)
/// ```
pub fn find_assertion_method(
  parsed: Document,
  id: DidUrl,
) -> Result(VerificationMethod, Nil) {
  document.find_assertion_method(parsed, id)
}
