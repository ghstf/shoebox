//// Offline resolution of base58btc Ed25519 and P-256 signing keys.

import gleam/bit_array
import gleam/result
import gleam/string
import kryptos/ec
import shoebox_did.{type Did} as did
import shoebox_did/document.{
  type Document, type VerificationMaterial, Document, Ed25519Jwk, P256Jwk,
  Reference, VerificationMethod,
}
import shoebox_did/url
import yabase/base58/bitcoin

/// An error resolving a DID to a signing document.
pub type ResolveError {
  /// The DID uses a method other than `key`.
  UnsupportedDidMethod
  /// The identifier does not contain a supported base58btc fingerprint.
  InvalidFingerprint
  /// The fingerprint does not have a supported public-key multicodec prefix.
  UnsupportedKeyType
  /// The decoded public key is the wrong length for its multicodec.
  InvalidPublicKeyLength
  /// The decoded P-256 public key is not a valid compressed point.
  InvalidPublicKey
}

/// Expands a base58btc Ed25519 or P-256 DID into a Shoebox signing document.
/// Checks the encoding and key length, and validates compressed P-256 points.
/// Key agreement is omitted.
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
  use material <- result.try(decode_fingerprint(fingerprint))
  use id <- result.try(
    url.parse(did.to_string(subject) <> "#" <> fingerprint)
    |> result.replace_error(InvalidFingerprint),
  )
  let method =
    VerificationMethod(
      id: id,
      kind: "JsonWebKey",
      controller: subject,
      material:,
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

fn decode_fingerprint(
  fingerprint: String,
) -> Result(VerificationMaterial, ResolveError) {
  // A 35-byte P-256 multikey needs at most 48 base58 digits.
  let size = string.code_unit_size(fingerprint)
  case fingerprint {
    "z" <> encoded if size <= 49 -> {
      use decoded <- result.try(
        bitcoin.decode(encoded) |> result.replace_error(InvalidFingerprint),
      )
      case decoded {
        // ed25519-pub (0xed) and p256-pub (0x1200) are unsigned varints.
        <<0xED, 0x01, key:bytes-size(32)>> ->
          Ok(Ed25519Jwk(bit_array.base64_url_encode(key, False)))
        <<0xED, 0x01, _:bytes>> -> Error(InvalidPublicKeyLength)
        <<0x80, 0x24, point:bytes-size(33)>> -> p256_jwk(point)
        <<0x80, 0x24, _:bytes>> -> Error(InvalidPublicKeyLength)
        _ -> Error(UnsupportedKeyType)
      }
    }
    _ -> Error(InvalidFingerprint)
  }
}

fn p256_jwk(point: BitArray) -> Result(VerificationMaterial, ResolveError) {
  use key <- result.try(
    ec.public_key_from_raw_point(ec.P256, point)
    |> result.replace_error(InvalidPublicKey),
  )
  case ec.public_key_to_raw_point(key) {
    <<0x04, x:bytes-size(32), y:bytes-size(32)>> ->
      Ok(P256Jwk(
        x: bit_array.base64_url_encode(x, False),
        y: bit_array.base64_url_encode(y, False),
      ))
    _ -> Error(InvalidPublicKey)
  }
}
