//// Offline resolution of base58btc Ed25519 signing keys.

import gleam/bit_array
import gleam/result
import gleam/string
import shoebox_did.{type Did} as did
import shoebox_did/document.{
  type Document, Document, Ed25519Jwk, Reference, VerificationMethod,
}
import shoebox_did/url
import yabase/base58/bitcoin

/// An error resolving a DID to an Ed25519 signing document.
pub type ResolveError {
  /// The DID uses a method other than `key`.
  UnsupportedDidMethod
  /// The identifier does not contain a supported base58btc fingerprint.
  InvalidFingerprint
  /// The fingerprint does not have the Ed25519 public-key multicodec prefix.
  UnsupportedKeyType
  /// The decoded Ed25519 public key is the wrong length.
  InvalidPublicKeyLength
}

/// Expands a base58btc Ed25519 DID into a Shoebox signing document.
/// Checks the encoding and key length. Key agreement is omitted.
///
/// ## Example
///
/// ```gleam
/// import shoebox_did
/// import shoebox_did/document
/// import shoebox_did/methods/key
/// import shoebox_did/url
///
/// let fingerprint = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
/// let identifier = "did:key:" <> fingerprint
/// let assert Ok(subject) = shoebox_did.parse(identifier)
/// let assert Ok(doc) = key.resolve(subject)
/// let assert Ok(id) = url.parse(identifier <> "#" <> fingerprint)
/// let assert Ok(method) = document.find_assertion_method(doc, id)
/// assert method.controller == subject
/// ```
pub fn resolve(subject: Did) -> Result(Document, ResolveError) {
  case did.method(subject) {
    "key" -> resolve_key(subject)
    _ -> Error(UnsupportedDidMethod)
  }
}

fn resolve_key(subject: Did) -> Result(Document, ResolveError) {
  let fingerprint = did.method_id(subject)
  use public_key <- result.try(decode_fingerprint(fingerprint))
  use id <- result.try(
    url.parse(did.to_string(subject) <> "#" <> fingerprint)
    |> result.replace_error(InvalidFingerprint),
  )
  let method =
    VerificationMethod(
      id: id,
      kind: "JsonWebKey",
      controller: subject,
      material: Ed25519Jwk(bit_array.base64_url_encode(public_key, False)),
    )
  let relationship = [Reference(id)]

  Ok(
    Document(
      id: subject,
      controller: [],
      also_known_as: [],
      verification_methods: [method],
      authentication: relationship,
      assertion_method: relationship,
      key_agreement: [],
      capability_invocation: relationship,
      capability_delegation: relationship,
      services: [],
    ),
  )
}

fn decode_fingerprint(fingerprint: String) -> Result(BitArray, ResolveError) {
  // A 34-byte Ed25519 multikey needs at most 47 base58 digits.
  let size = string.code_unit_size(fingerprint)
  case fingerprint {
    "z" <> encoded if size <= 48 -> {
      use decoded <- result.try(
        bitcoin.decode(encoded) |> result.replace_error(InvalidFingerprint),
      )
      // ed25519-pub (0xed) is encoded as the unsigned varint ed 01.
      case decoded {
        <<0xED, 0x01, key:bytes-size(32)>> -> Ok(key)
        <<0xED, 0x01, _:bytes>> -> Error(InvalidPublicKeyLength)
        _ -> Error(UnsupportedKeyType)
      }
    }
    _ -> Error(InvalidFingerprint)
  }
}
