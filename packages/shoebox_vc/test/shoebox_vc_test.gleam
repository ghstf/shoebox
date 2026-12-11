import gleam/dict
import gleam/dynamic
import gleam/json
import gleam/option.{Some}
import gleedoc
import gleeunit
import shoebox_vc as vc

const base_context = "https://www.w3.org/ns/credentials/v2"

const membership_context = "https://example.org/contexts/membership/v1"

pub fn main() {
  gleedoc.default()
  |> gleedoc.run_with(fn() {
    run_unit_tests()
    gleeunit.main()
  })
}

fn run_unit_tests() {
  decodes_membership_credential()
  rejects_non_string_issuer()
  decodes_context_urls_without_checking_the_base_context()
  accepts_base_context_first()
  rejects_base_context_in_second_position()
  rejects_empty_context_list()
  accepts_base_type_after_custom_type()
  rejects_missing_base_type()
}

fn decodes_membership_credential() {
  let assert Ok(credential) =
    membership_credential(
      [base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc.decode_credential

  assert credential.contexts == [base_context, membership_context]
  assert credential.types == ["VerifiableCredential", "MembershipCredential"]
  assert credential.issuer == "https://example.org/community"
  assert credential.subject.id == Some("did:example:alice")
  assert dict.to_list(credential.subject.claims)
    == [
      #("membershipLevel", dynamic.string("supporting")),
    ]
}

fn rejects_non_string_issuer() {
  let assert Error(json.UnableToDecode([error])) =
    membership_credential([base_context, membership_context], json.int(42))
    |> vc.decode_credential

  assert error.path == ["issuer"]
}

fn decodes_context_urls_without_checking_the_base_context() {
  let context = "https://example.org/wrong"
  let assert Ok(credential) =
    membership_credential(
      [context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc.decode_credential

  assert credential.contexts == [context, membership_context]
}

fn accepts_base_context_first() {
  let assert Ok(credential) =
    membership_credential(
      [base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc.decode_credential

  assert vc.validate(credential) == Ok(Nil)
}

fn rejects_base_context_in_second_position() {
  let assert Ok(credential) =
    membership_credential(
      [membership_context, base_context],
      json.string("https://example.org/community"),
    )
    |> vc.decode_credential

  assert vc.validate(credential) == Error(vc.InvalidBaseContext)
}

fn rejects_empty_context_list() {
  let assert Ok(credential) =
    membership_credential([], json.string("https://example.org/community"))
    |> vc.decode_credential

  assert vc.validate(credential) == Error(vc.InvalidBaseContext)
}

fn accepts_base_type_after_custom_type() {
  let assert Ok(credential) =
    membership_credential(
      [base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc.decode_credential

  let credential =
    vc.Credential(..credential, types: [
      "MembershipCredential",
      "VerifiableCredential",
    ])

  assert vc.validate(credential) == Ok(Nil)
}

fn rejects_missing_base_type() {
  let assert Ok(credential) =
    membership_credential(
      [base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc.decode_credential

  let credential = vc.Credential(..credential, types: ["MembershipCredential"])

  assert vc.validate(credential) == Error(vc.MissingVerifiableCredentialType)
}

fn membership_credential(contexts: List(String), issuer: json.Json) -> String {
  json.object([
    #("@context", json.array(contexts, json.string)),
    #(
      "type",
      json.array(["VerifiableCredential", "MembershipCredential"], json.string),
    ),
    #("issuer", issuer),
    #(
      "credentialSubject",
      json.object([
        #("id", json.string("did:example:alice")),
        #("membershipLevel", json.string("supporting")),
      ]),
    ),
  ])
  |> json.to_string
}
