import gleam/dict
import gleam/dynamic
import gleam/dynamic/decode
import gleam/json
import gleam/option.{None, Some}
import gleedoc
import gleeunit
import shoebox_vc/subject.{CredentialSubject}
import shoebox_vc/vc_1
import shoebox_vc/vc_2

const v2_base_context = "https://www.w3.org/ns/credentials/v2"

const membership_context = "https://example.org/contexts/membership/v1"

pub fn main() {
  gleedoc.default()
  |> gleedoc.run_with(fn() {
    run_vc_1_tests()
    run_vc_2_tests()
    gleeunit.main()
  })
}

fn run_vc_1_tests() {
  round_trips_issuance_and_expiration_dates()
  requires_issuance_date()
  rejects_v2_base_context()
}

fn round_trips_issuance_and_expiration_dates() {
  let input =
    "{\"@context\":[\"https://www.w3.org/2018/credentials/v1\"],\"type\":[\"VerifiableCredential\"],\"issuer\":\"https://example.org/issuer\",\"credentialSubject\":{\"name\":\"Alice\"},\"issuanceDate\":\"2026-01-01T00:00:00Z\",\"expirationDate\":\"2027-01-01T00:00:00Z\",\"custom\":true}"
  let assert Ok(credential) = vc_1.parse(input)

  assert credential.issuance_date == "2026-01-01T00:00:00Z"
  assert credential.expiration_date == Some("2027-01-01T00:00:00Z")
  assert vc_1.validate(credential) == Ok(Nil)

  let assert Ok(encoded) = vc_1.to_json(credential)
  assert vc_1.parse(json.to_string(encoded)) == Ok(credential)

  let fresh =
    vc_1.new(credential.issuer, credential.subject, credential.issuance_date)

  assert fresh.expiration_date == None
}

fn requires_issuance_date() {
  let assert Error(json.UnableToDecode([error])) =
    vc_1.parse(
      "{\"@context\":[\"https://www.w3.org/2018/credentials/v1\"],\"type\":[\"VerifiableCredential\"],\"issuer\":\"https://example.org/issuer\",\"credentialSubject\":{\"name\":\"Alice\"}}",
    )

  assert error.path == ["issuanceDate"]
}

fn rejects_v2_base_context() {
  let assert Ok(credential) =
    vc_1.parse(
      "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":[\"VerifiableCredential\"],\"issuer\":\"https://example.org/issuer\",\"credentialSubject\":{\"name\":\"Alice\"},\"issuanceDate\":\"2026-01-01T00:00:00Z\"}",
    )

  assert vc_1.validate(credential) == Error(vc_1.InvalidBaseContext)
  let assert CredentialSubject(id: None, ..) = credential.subject

  Nil
}

fn run_vc_2_tests() {
  decodes_membership_credential()
  rejects_non_string_issuer()
  decodes_context_urls_without_checking_the_base_context()
  accepts_base_context_first()
  rejects_base_context_in_second_position()
  rejects_empty_context_list()
  accepts_base_type_after_custom_type()
  rejects_missing_base_type()
  round_trips_credential_with_nested_claims()
  encodes_credential_without_a_subject_id()
  constructs_credential_with_defaults()
  round_trips_credential_id_and_subject_id()
  omits_absent_credential_id()
  round_trips_credential_validity_period()
  omits_absent_validity_bounds()
  round_trips_custom_credential_fields()
  encodes_standard_fields_from_the_credential()
  accepts_did_issuer()
  rejects_relative_issuer()
  accepts_claims_without_a_subject_id()
  rejects_subject_with_only_an_id()
  ignores_id_in_subject_claims()
}

fn constructs_credential_with_defaults() {
  let issuer = "https://example.org/community"
  let subject =
    CredentialSubject(
      id: Some("did:example:alice"),
      claims: dict.from_list([#("name", dynamic.string("Alice"))]),
    )

  let credential = vc_2.new(issuer, subject)

  assert credential
    == vc_2.Credential(
      id: None,
      contexts: [v2_base_context],
      types: ["VerifiableCredential"],
      issuer: issuer,
      subject: subject,
      valid_from: None,
      valid_until: None,
      extensions: dict.new(),
    )
  assert vc_2.validate(credential) == Ok(Nil)
}

fn round_trips_credential_id_and_subject_id() {
  let input =
    "{
    \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
    \"type\": [\"VerifiableCredential\"],
    \"id\": \"https://example.org/credentials/123\",
    \"issuer\": \"https://example.org/community\",
    \"credentialSubject\": {\"id\": \"did:example:alice\"}
  }"
  let assert Ok(credential) = vc_2.parse(input)
  assert credential.id == Some("https://example.org/credentials/123")
  assert credential.subject.id == Some("did:example:alice")

  let assert Ok(encoded) = vc_2.to_json(credential)
  assert vc_2.parse(json.to_string(encoded)) == Ok(credential)
}

fn omits_absent_credential_id() {
  let assert Ok(credential) =
    membership_credential(
      [v2_base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc_2.parse
  assert credential.id == None

  let assert Ok(encoded) = vc_2.to_json(credential)
  let assert Ok(fields) =
    json.parse(
      json.to_string(encoded),
      decode.dict(decode.string, decode.dynamic),
    )
  assert !dict.has_key(fields, "id")
}

fn round_trips_credential_validity_period() {
  let input =
    "{
    \"@context\": [\"https://www.w3.org/ns/credentials/v2\"],
    \"type\": [\"VerifiableCredential\"],
    \"issuer\": \"https://example.org/community\",
    \"credentialSubject\": {\"id\": \"did:example:alice\"},
    \"validFrom\": \"2026-01-01T00:00:00Z\",
    \"validUntil\": \"2027-01-01T00:00:00Z\"
  }"
  let assert Ok(credential) = vc_2.parse(input)
  assert credential.valid_from == Some("2026-01-01T00:00:00Z")
  assert credential.valid_until == Some("2027-01-01T00:00:00Z")

  let assert Ok(encoded) = vc_2.to_json(credential)
  assert vc_2.parse(json.to_string(encoded)) == Ok(credential)
}

fn omits_absent_validity_bounds() {
  let assert Ok(credential) =
    membership_credential(
      [v2_base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc_2.parse
  assert credential.valid_from == None
  assert credential.valid_until == None

  let assert Ok(encoded) = vc_2.to_json(credential)
  let assert Ok(fields) =
    json.parse(
      json.to_string(encoded),
      decode.dict(decode.string, decode.dynamic),
    )
  assert !dict.has_key(fields, "validFrom")
  assert !dict.has_key(fields, "validUntil")
}

fn decodes_membership_credential() {
  let assert Ok(credential) =
    membership_credential(
      [v2_base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc_2.parse

  assert credential.contexts == [v2_base_context, membership_context]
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
    membership_credential([v2_base_context, membership_context], json.int(42))
    |> vc_2.parse

  assert error.path == ["issuer"]
}

fn decodes_context_urls_without_checking_the_base_context() {
  let context = "https://example.org/wrong"
  let assert Ok(credential) =
    membership_credential(
      [context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc_2.parse

  assert credential.contexts == [context, membership_context]
}

fn accepts_base_context_first() {
  let assert Ok(credential) =
    membership_credential(
      [v2_base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc_2.parse

  assert vc_2.validate(credential) == Ok(Nil)
}

fn rejects_base_context_in_second_position() {
  let assert Ok(credential) =
    membership_credential(
      [membership_context, v2_base_context],
      json.string("https://example.org/community"),
    )
    |> vc_2.parse

  assert vc_2.validate(credential) == Error(vc_2.InvalidBaseContext)
}

fn rejects_empty_context_list() {
  let assert Ok(credential) =
    membership_credential([], json.string("https://example.org/community"))
    |> vc_2.parse

  assert vc_2.validate(credential) == Error(vc_2.InvalidBaseContext)
}

fn accepts_base_type_after_custom_type() {
  let assert Ok(credential) =
    membership_credential(
      [v2_base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc_2.parse

  let credential =
    vc_2.Credential(..credential, types: [
      "MembershipCredential",
      "VerifiableCredential",
    ])

  assert vc_2.validate(credential) == Ok(Nil)
}

fn rejects_missing_base_type() {
  let assert Ok(credential) =
    membership_credential(
      [v2_base_context, membership_context],
      json.string("https://example.org/community"),
    )
    |> vc_2.parse

  let credential =
    vc_2.Credential(..credential, types: ["MembershipCredential"])

  assert vc_2.validate(credential)
    == Error(vc_2.MissingVerifiableCredentialType)
}

fn accepts_did_issuer() {
  let assert Ok(credential) =
    membership_credential(
      [v2_base_context, membership_context],
      json.string("did:example:community"),
    )
    |> vc_2.parse

  assert vc_2.validate(credential) == Ok(Nil)
}

fn rejects_relative_issuer() {
  let assert Ok(credential) =
    membership_credential(
      [v2_base_context, membership_context],
      json.string("/issuers/community"),
    )
    |> vc_2.parse

  assert vc_2.validate(credential) == Error(vc_2.InvalidIssuer)
}

fn accepts_claims_without_a_subject_id() {
  let subject =
    CredentialSubject(
      id: None,
      claims: dict.from_list([#("name", dynamic.string("Alice"))]),
    )
  let credential = vc_2.new("https://example.org/community", subject)

  assert vc_2.validate(credential) == Ok(Nil)
}

fn rejects_subject_with_only_an_id() {
  let subject =
    CredentialSubject(id: Some("did:example:alice"), claims: dict.new())
  let credential = vc_2.new("https://example.org/community", subject)

  let assert Error(_) = vc_2.validate(credential)
  Nil
}

fn ignores_id_in_subject_claims() {
  let subject =
    CredentialSubject(
      id: None,
      claims: dict.from_list([#("id", dynamic.string("did:example:alice"))]),
    )
  let credential = vc_2.new("https://example.org/community", subject)

  assert vc_2.validate(credential) == Error(vc_2.MissingSubjectClaims)
}

fn round_trips_credential_with_nested_claims() {
  let input =
    "{
    \"@context\": [
      \"https://www.w3.org/ns/credentials/v2\",
      \"https://example.org/contexts/membership/v1\"
    ],
    \"type\": [\"VerifiableCredential\", \"MembershipCredential\"],
    \"issuer\": \"https://example.org/community\",
    \"credentialSubject\": {
      \"id\": \"did:example:alice\",
      \"membership\": {\"active\": true, \"benefits\": [\"newsletter\", \"events\"]}
    }
  }"
  let assert Ok(credential) = vc_2.parse(input)
  let assert Ok(encoded) = vc_2.to_json(credential)

  assert vc_2.parse(json.to_string(encoded)) == Ok(credential)
}

fn round_trips_custom_credential_fields() {
  let input =
    "{
    \"@context\": [
      \"https://www.w3.org/ns/credentials/v2\",
      \"https://example.org/contexts/membership/v1\"
    ],
    \"type\": [\"VerifiableCredential\", \"MembershipCredential\"],
    \"issuer\": \"https://example.org/community\",
    \"credentialSubject\": {\"id\": \"did:example:alice\"},
    \"membershipProgram\": {\"name\": \"Community membership\"}
  }"
  let assert Ok(credential) = vc_2.parse(input)
  assert dict.keys(credential.extensions) == ["membershipProgram"]

  let assert Ok(encoded) = vc_2.to_json(credential)
  assert vc_2.parse(json.to_string(encoded)) == Ok(credential)
}

fn encodes_standard_fields_from_the_credential() {
  let credential =
    vc_2.new(
      "https://example.org/community",
      CredentialSubject(id: Some("did:example:alice"), claims: dict.new()),
    )
  let credential =
    vc_2.Credential(
      ..credential,
      extensions: dict.from_list([
        #("issuer", dynamic.string("https://example.org/other")),
        #("id", dynamic.string("https://example.org/credentials/123")),
      ]),
    )

  let assert Ok(encoded) = vc_2.to_json(credential)
  let assert Ok(decoded) = vc_2.parse(json.to_string(encoded))
  assert decoded.issuer == credential.issuer
  assert decoded.id == None
  assert decoded.extensions == dict.new()
}

fn encodes_credential_without_a_subject_id() {
  let credential =
    vc_2.Credential(
      id: None,
      contexts: [v2_base_context, membership_context],
      types: ["VerifiableCredential", "MembershipCredential"],
      issuer: "https://example.org/community",
      subject: CredentialSubject(
        id: None,
        claims: dict.from_list([
          #("membershipLevel", dynamic.string("supporting")),
        ]),
      ),
      valid_from: None,
      valid_until: None,
      extensions: dict.new(),
    )
  let assert Ok(encoded) = vc_2.to_json(credential)
  let assert Ok(fields) =
    json.parse(json.to_string(encoded), {
      use fields <- decode.field(
        "credentialSubject",
        decode.dict(decode.string, decode.dynamic),
      )
      decode.success(fields)
    })

  assert fields == credential.subject.claims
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
