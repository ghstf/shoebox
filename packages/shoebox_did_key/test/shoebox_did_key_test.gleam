import gleedoc
import gleeunit
import shoebox_did as did
import shoebox_did/document.{Ed25519Jwk, Reference, VerificationMethod}
import shoebox_did/methods/key
import shoebox_did/url

pub fn main() {
  gleedoc.default()
  |> gleedoc.run_with(fn() {
    run_unit_tests()
    gleeunit.main()
  })
}

fn run_unit_tests() {
  resolves_ed25519_spec_vector()
  rejects_another_did_method()
  rejects_invalid_base58()
  rejects_other_key_codecs()
  rejects_truncated_ed25519_keys()
}

fn resolves_ed25519_spec_vector() {
  let fingerprint = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
  let identifier = "did:key:" <> fingerprint
  let assert Ok(subject) = did.parse(identifier)
  let assert Ok(method_id) = url.parse(identifier <> "#" <> fingerprint)
  let assert Ok(doc) = key.resolve(subject)
  let method =
    VerificationMethod(
      id: method_id,
      kind: "JsonWebKey",
      controller: subject,
      material: Ed25519Jwk("Lm_M42cB3HkUiODQsXRcweM6TByfzEHGO9ND274JcOY"),
    )

  assert doc.id == subject
  assert doc.verification_methods == [method]
  assert document.find_assertion_method(doc, method_id) == Ok(method)
  assert doc.authentication == [Reference(method_id)]
  assert doc.capability_invocation == [Reference(method_id)]
  assert doc.capability_delegation == [Reference(method_id)]
  assert doc.key_agreement == []
}

fn rejects_another_did_method() {
  let assert Ok(subject) = did.parse("did:example:alice")
  assert key.resolve(subject) == Error(key.UnsupportedDidMethod)
}

fn rejects_invalid_base58() {
  let assert Ok(subject) =
    did.parse("did:key:z0MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
  assert key.resolve(subject) == Error(key.InvalidFingerprint)
}

fn rejects_other_key_codecs() {
  let assert Ok(subject) =
    did.parse("did:key:z6LSj72tK8brWgZja8NLRwPigth2T9QRiG1uH9oKZuKjdh9p")
  assert key.resolve(subject) == Error(key.UnsupportedKeyType)
}

fn rejects_truncated_ed25519_keys() {
  let assert Ok(subject) = did.parse("did:key:zK36")
  assert key.resolve(subject) == Error(key.InvalidPublicKeyLength)
}
