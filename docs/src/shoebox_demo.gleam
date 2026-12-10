// Adapt Shoebox's Ed25519 signing documents for the docs website.

import gleam/json
import gleam/option
import gleam/result
import gleam/string
import shoebox_did as did
import shoebox_did/document
import shoebox_did/methods/key
import shoebox_did/url

pub fn resolve(input: String) -> Result(String, String) {
  use doc <- result.try(resolve_document(input))
  document.to_json(doc)
  |> result.map(json.to_string)
  |> result.replace_error("The DID document could not be encoded as JSON.")
}

pub fn find_assertion_method(
  input: String,
  reference: String,
) -> Result(String, String) {
  use doc <- result.try(resolve_document(input))
  use id <- result.try(parse_reference(doc.id, reference))
  use method <- result.try(
    document.find_assertion_method(doc, id)
    |> result.replace_error("No assertion method matches this reference."),
  )
  Ok(document.verification_method_to_json(method) |> json.to_string)
}

pub fn inspect_url(input: String, reference: String) -> Result(String, String) {
  use subject <- result.try(parse_did(input))
  use id <- result.try(parse_reference(subject, reference))

  Ok(
    json.object([
      #("did", json.string(did.to_string(url.base(id)))),
      #("path", optional_string(url.path(id))),
      #("query", optional_string(url.query(id))),
      #("fragment", optional_string(url.fragment(id))),
    ])
    |> json.to_string,
  )
}

fn resolve_document(input: String) -> Result(document.Document, String) {
  use subject <- result.try(parse_did(input))
  key.resolve(subject) |> result.map_error(resolve_error)
}

fn parse_did(input: String) -> Result(did.Did, String) {
  did.parse(string.trim(input)) |> result.replace_error("Enter a valid DID.")
}

fn parse_reference(
  subject: did.Did,
  reference: String,
) -> Result(url.DidUrl, String) {
  case string.trim(reference) {
    "" -> Error("Enter a DID URL or a relative reference.")
    "did:" <> _ as absolute ->
      url.parse(absolute) |> result.replace_error("Enter a valid DID URL.")
    relative -> {
      use base <- result.try(
        url.parse(did.to_string(subject))
        |> result.replace_error("Enter a valid base DID."),
      )
      url.resolve_relative(base, relative)
      |> result.replace_error("Enter a valid DID URL or relative reference.")
    }
  }
}

fn optional_string(value: option.Option(String)) -> json.Json {
  case value {
    option.Some(value) -> json.string(value)
    option.None -> json.null()
  }
}

fn resolve_error(error: key.ResolveError) -> String {
  case error {
    key.UnsupportedDidMethod -> "Enter a did:key identifier."
    key.InvalidFingerprint -> "Enter a valid base58btc fingerprint."
    key.UnsupportedKeyType -> "This demo supports Ed25519 did:key identifiers."
    key.InvalidPublicKeyLength -> "An Ed25519 public key must be 32 bytes."
  }
}
