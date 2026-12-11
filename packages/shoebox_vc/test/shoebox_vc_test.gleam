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
}

fn decodes_membership_credential() {
  let assert Ok(credential) =
    membership_credential(
      base_context,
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
    membership_credential(base_context, json.int(42))
    |> vc.decode_credential

  assert error.path == ["issuer"]
}

fn decodes_context_urls_without_checking_the_base_context() {
  let context = "https://example.org/wrong"
  let assert Ok(credential) =
    membership_credential(context, json.string("https://example.org/community"))
    |> vc.decode_credential

  assert credential.contexts == [context, membership_context]
}

fn membership_credential(context: String, issuer: json.Json) -> String {
  json.object([
    #("@context", json.array([context, membership_context], json.string)),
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
