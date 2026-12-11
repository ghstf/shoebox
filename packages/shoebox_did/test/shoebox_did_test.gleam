import shoebox_did as did
import shoebox_did/document
import shoebox_did/url

import gleam/dict
import gleam/dynamic
import gleam/json
import gleam/option.{None, Some}
import gleam/result
import gleedoc
import gleeunit

pub fn main() {
  gleedoc.default()
  |> gleedoc.run_with(fn() {
    run_unit_tests()
    gleeunit.main()
  })
}

fn run_unit_tests() {
  accepts_empty_segment_before_final_segment()
  rejects_uppercase_method()
  rejects_incomplete_percent_escape()
  rejects_missing_method_id_separator()
  accepts_did_fragment()
  rejects_second_fragment_separator()
  rejects_incomplete_fragment_escape()
  accepts_percent_encoded_fragment()
  accepts_empty_fragment()
  accepts_absent_fragment()
  accepts_query_and_fragment()
  accepts_empty_query()
  rejects_invalid_query()
  keeps_question_mark_in_fragment()
  accepts_path_with_empty_segment_query_and_fragment()
  keeps_slash_in_query()
  accepts_slash_only_path()
  preserves_percent_escapes_in_path_and_query()
  rejects_invalid_path_syntax()
  round_trips_url_with_empty_query_and_fragment()
  resolves_fragment_against_bare_did()
  resolves_query_against_bare_did()
  resolves_path_against_bare_did()
  inherits_path_and_query_for_fragment_reference()
  resolves_dot_segments_against_base_path()
  rejects_non_relative_references()
  parses_minimal_document()
  rejects_document_without_id()
  rejects_did_url_as_document_id()
  parses_single_document_controller()
  parses_multiple_document_controllers()
  rejects_did_url_as_document_controller()
  parses_document_verification_methods()
  rejects_invalid_verification_method_json()
  rejects_invalid_verification_method_id()
  rejects_invalid_verification_method_controller()
  rejects_jwk_without_public_key()
  rejects_jwk_for_unsupported_curve()
  rejects_malformed_ed25519_public_key()
  rejects_short_ed25519_public_key()
  rejects_padded_ed25519_public_key()
  rejects_private_jwk_material()
  parses_authentication_references()
  rejects_malformed_authentication_reference()
  rejects_non_array_authentication()
  parses_mixed_authentication_methods()
  parses_verification_relationships_separately()
  finds_embedded_assertion_method()
  finds_referenced_assertion_method()
  rejects_authentication_only_method()
  rejects_unresolved_assertion_reference()
  rejects_empty_authentication()
  rejects_unsupported_relationship_references()
  parses_absolute_document_aliases()
  rejects_relative_document_alias()
  rejects_malformed_document_alias()
  parses_service_endpoint_shapes()
  rejects_duplicate_resolved_service_ids()
  rejects_invalid_service_endpoints()
  encodes_minimal_document()
  round_trips_document_json()
  rejects_unencodable_service_endpoint_values()
}

fn encodes_minimal_document() {
  let assert Ok(doc) = document.parse("{\"id\":\"did:example:alice\"}")
  let assert Ok(encoded) = document.to_json(doc)
  assert json.to_string(encoded) == "{\"id\":\"did:example:alice\"}"
}

fn round_trips_document_json() {
  let method = fn(id) { "{\"id\":\"" <> id <> "\",\"type\":\"JsonWebKey\",
    \"controller\":\"did:example:alice\",\"publicKeyJwk\":{
      \"kty\":\"OKP\",\"crv\":\"Ed25519\",
      \"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"
    }}" }
  let input = "{
    \"id\":\"did:example:alice\",
    \"controller\":\"did:example:bob\",
    \"alsoKnownAs\":[\"https://example.org/alice\"],
    \"verificationMethod\":[" <> method("#key") <> "],
    \"authentication\":[\"#key\"],
    \"assertionMethod\":[" <> method("#assertion-key") <> "],
    \"keyAgreement\":[\"#key\"],
    \"capabilityInvocation\":[\"#key\"],
    \"capabilityDelegation\":[\"#key\"],
    \"service\":[{
      \"id\":\"#inbox\",
      \"type\":[\"Inbox\",\"Messaging\"],
      \"serviceEndpoint\":[\"https://example.org/inbox\",{
        \"nested\":{\"values\":[null,true,false,-2,1.25,\"hi\",{},[]]}
      }]
    }]
  }"

  let assert Ok(doc) = document.parse(input)
  let assert Ok(encoded) = document.to_json(doc)
  let serialized = json.to_string(encoded)
  assert document.parse(serialized) == Ok(doc)
}

fn rejects_unencodable_service_endpoint_values() {
  let assert Ok(doc) = document.parse("{\"id\":\"did:example:alice\"}")
  let endpoint = dict.from_list([#("value", dynamic.bit_array(<<1:size(1)>>))])
  let service =
    document.Service(
      id: "did:example:alice#inbox",
      types: ["Inbox"],
      endpoints: [document.EndpointObject(endpoint)],
    )
  let doc = document.Document(..doc, services: [service])

  assert document.to_json(doc)
    == Error(document.InvalidServiceEndpointValue(
      service_id: service.id,
      property: "value",
    ))
}

fn accepts_empty_segment_before_final_segment() {
  let assert Ok(identifier) = did.parse("did:example:a::b")

  assert did.method(identifier) == "example"
}

fn rejects_uppercase_method() {
  assert did.parse("did:Example:abc") == Error(did.InvalidMethod)
}

fn rejects_incomplete_percent_escape() {
  assert did.parse("did:example:abc%3") == Error(did.InvalidMethodId)
}

fn rejects_missing_method_id_separator() {
  assert did.parse("did:example") == Error(did.InvalidShape)
}

fn accepts_did_fragment() {
  let assert Ok(reference) = url.parse("did:example:abc#key-1")

  assert url.fragment(reference) == Some("key-1")
}

fn rejects_second_fragment_separator() {
  assert result.is_error(url.parse("did:example:abc#key#extra"))
}

fn rejects_incomplete_fragment_escape() {
  assert result.is_error(url.parse("did:example:abc#key%2"))
}

fn accepts_percent_encoded_fragment() {
  assert result.is_ok(url.parse("did:example:abc#key%20one"))
}

fn accepts_empty_fragment() {
  let assert Ok(reference) = url.parse("did:example:abc#")

  assert url.fragment(reference) == Some("")
}

fn accepts_absent_fragment() {
  let assert Ok(reference) = url.parse("did:example:abc")

  assert url.fragment(reference) == None
}

fn accepts_query_and_fragment() {
  let assert Ok(reference) = url.parse("did:example:abc?versionId=1#key-1")

  assert url.query(reference) == Some("versionId=1")
  assert url.fragment(reference) == Some("key-1")
}

fn accepts_empty_query() {
  let assert Ok(reference) = url.parse("did:example:abc?")

  assert url.query(reference) == Some("")
  assert url.fragment(reference) == None
}

fn keeps_question_mark_in_fragment() {
  let assert Ok(reference) = url.parse("did:example:abc#key?part")

  assert url.query(reference) == None
  assert url.fragment(reference) == Some("key?part")
}

fn rejects_invalid_query() {
  assert url.parse("did:example:abc?key=%2") == Error(url.InvalidQuery)
  assert url.parse("did:example:abc?key=one two") == Error(url.InvalidQuery)
}

fn accepts_path_with_empty_segment_query_and_fragment() {
  let assert Ok(reference) =
    url.parse("did:example:abc/keys//active?versionId=1#key-1")

  assert url.path(reference) == Some("/keys//active")
  assert url.query(reference) == Some("versionId=1")
  assert url.fragment(reference) == Some("key-1")
}

fn keeps_slash_in_query() {
  let assert Ok(reference) = url.parse("did:example:abc?next=/keys")

  assert url.path(reference) == None
  assert url.query(reference) == Some("next=/keys")
}

fn accepts_slash_only_path() {
  let assert Ok(reference) = url.parse("did:example:abc/")

  assert url.path(reference) == Some("/")
}

fn preserves_percent_escapes_in_path_and_query() {
  let assert Ok(reference) = url.parse("did:example:abc/a%2fb?name=a%20b")

  assert url.path(reference) == Some("/a%2fb")
  assert url.query(reference) == Some("name=a%20b")
}

fn rejects_invalid_path_syntax() {
  assert url.parse("did:example:abc/has space") == Error(url.InvalidPath)
  assert url.parse("did:example:abc/a%2") == Error(url.InvalidPath)
}

fn round_trips_url_with_empty_query_and_fragment() {
  let input = "did:example:abc/a%2fb?#"
  let assert Ok(reference) = url.parse(input)

  assert url.to_string(reference) == input
}

fn resolves_fragment_against_bare_did() {
  let assert Ok(base) = url.parse("did:example:abc")
  let assert Ok(resolved) = url.resolve_relative(base, "#key-1")

  assert url.to_string(resolved) == "did:example:abc#key-1"
}

fn resolves_query_against_bare_did() {
  let assert Ok(base) = url.parse("did:example:abc")
  let assert Ok(resolved) = url.resolve_relative(base, "?versionId=1")

  assert url.to_string(resolved) == "did:example:abc?versionId=1"
}

fn resolves_path_against_bare_did() {
  let assert Ok(base) = url.parse("did:example:abc")
  let assert Ok(resolved) = url.resolve_relative(base, "keys/active")

  assert url.to_string(resolved) == "did:example:abc/keys/active"
}

fn inherits_path_and_query_for_fragment_reference() {
  let assert Ok(base) = url.parse("did:example:abc/keys?versionId=1#old")
  let assert Ok(resolved) = url.resolve_relative(base, "#key-1")

  assert url.to_string(resolved) == "did:example:abc/keys?versionId=1#key-1"
}

fn resolves_dot_segments_against_base_path() {
  let assert Ok(base) = url.parse("did:example:abc/keys/old/active")
  let assert Ok(resolved) = url.resolve_relative(base, "../new")

  assert url.to_string(resolved) == "did:example:abc/keys/new"
}

fn rejects_non_relative_references() {
  let assert Ok(base) = url.parse("did:example:abc")

  assert url.resolve_relative(base, "//host/path") == Error(url.InvalidPath)
  assert url.resolve_relative(base, "https://example.com")
    == Error(url.InvalidPath)
  assert url.resolve_relative(base, "did:example:xyz") == Error(url.InvalidPath)
}

fn parses_minimal_document() {
  let assert Ok(parsed) = document.parse("{\"id\":\"did:example:alice\"}")

  assert did.to_string(parsed.id) == "did:example:alice"
  assert parsed.controller == []
  assert parsed.also_known_as == []
  assert parsed.services == []
  assert parsed.verification_methods == []
  assert parsed.authentication == []
  assert parsed.assertion_method == []
  assert parsed.key_agreement == []
  assert parsed.capability_invocation == []
  assert parsed.capability_delegation == []
}

fn rejects_document_without_id() {
  let assert Error(document.InvalidJson(_)) = document.parse("{}")

  Nil
}

fn rejects_did_url_as_document_id() {
  let input = "{\"id\":\"did:example:alice#key-1\"}"

  assert document.parse(input) == Error(document.InvalidId(did.InvalidMethodId))
}

fn parses_single_document_controller() {
  let input =
    "{\"id\":\"did:example:alice\",\"controller\":\"did:example:bob\"}"
  let assert Ok(parsed) = document.parse(input)
  let assert Ok(bob) = did.parse("did:example:bob")

  assert parsed.controller == [bob]
}

fn parses_multiple_document_controllers() {
  let input =
    "{\"id\":\"did:example:alice\",\"controller\":[\"did:example:bob\",\"did:example:carol\"]}"
  let assert Ok(parsed) = document.parse(input)
  let assert Ok(bob) = did.parse("did:example:bob")
  let assert Ok(carol) = did.parse("did:example:carol")

  assert parsed.controller == [bob, carol]
}

fn rejects_did_url_as_document_controller() {
  let input =
    "{\"id\":\"did:example:alice\",\"controller\":\"did:example:bob#key-1\"}"

  assert document.parse(input)
    == Error(document.InvalidController(did.InvalidMethodId))
}

fn parses_document_verification_methods() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"verificationMethod\": [
      {
        \"id\": \"did:example:alice#key-1\",
        \"type\": \"JsonWebKey2020\",
        \"controller\": \"did:example:alice\",
        \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}
      },
      {
        \"id\": \"#key-2\",
        \"type\": \"JsonWebKey2020\",
        \"controller\": \"did:example:bob\",
        \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}
      }
    ]
  }"
  let assert Ok(parsed) = document.parse(input)
  let assert [first, second] = parsed.verification_methods

  assert url.to_string(first.id) == "did:example:alice#key-1"
  assert first.kind == "JsonWebKey2020"
  assert did.to_string(first.controller) == "did:example:alice"
  assert first.material
    == document.Ed25519Jwk("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
  assert url.to_string(second.id) == "did:example:alice#key-2"
  assert second.kind == "JsonWebKey2020"
  assert did.to_string(second.controller) == "did:example:bob"
}

fn rejects_invalid_verification_method_json() {
  let non_array = "{\"id\":\"did:example:alice\",\"verificationMethod\":{}}"
  let missing_type =
    "{
    \"id\": \"did:example:alice\",
    \"verificationMethod\": [{
      \"id\": \"did:example:alice#key-1\",
      \"controller\": \"did:example:alice\",
      \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}
    }]
  }"

  let assert Error(document.InvalidJson(_)) = document.parse(non_array)
  let assert Error(document.InvalidJson(_)) = document.parse(missing_type)

  Nil
}

fn rejects_invalid_verification_method_id() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"verificationMethod\": [{
      \"id\": \"did:example:alice#key#extra\",
      \"type\": \"JsonWebKey2020\",
      \"controller\": \"did:example:alice\",
      \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}
    }]
  }"

  assert document.parse(input)
    == Error(document.InvalidVerificationMethodId(url.InvalidFragment))
}

fn rejects_invalid_verification_method_controller() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"verificationMethod\": [{
      \"id\": \"did:example:alice#key-1\",
      \"type\": \"JsonWebKey2020\",
      \"controller\": \"did:example:bob#key-2\",
      \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}
    }]
  }"

  assert document.parse(input)
    == Error(document.InvalidController(did.InvalidMethodId))
}

fn rejects_jwk_without_public_key() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"verificationMethod\": [{
      \"id\": \"did:example:alice#key-1\",
      \"type\": \"JsonWebKey2020\",
      \"controller\": \"did:example:alice\",
      \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"Ed25519\"}
    }]
  }"

  let assert Error(document.InvalidJson(_)) = document.parse(input)
  Nil
}

fn rejects_jwk_for_unsupported_curve() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"verificationMethod\": [{
      \"id\": \"did:example:alice#key-1\",
      \"type\": \"JsonWebKey2020\",
      \"controller\": \"did:example:alice\",
      \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"X25519\", \"x\": \"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo\"}
    }]
  }"

  assert document.parse(input)
    == Error(document.UnsupportedJwk("OKP", "X25519"))
}

fn rejects_malformed_ed25519_public_key() {
  assert parse_ed25519_public_key("!") == Error(document.InvalidPublicKey("!"))
}

fn rejects_short_ed25519_public_key() {
  assert parse_ed25519_public_key("AA")
    == Error(document.InvalidPublicKey("AA"))
}

fn rejects_padded_ed25519_public_key() {
  let padded = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo="

  assert parse_ed25519_public_key(padded)
    == Error(document.InvalidPublicKey(padded))
}

fn parse_ed25519_public_key(
  key: String,
) -> Result(document.Document, document.ParseError) {
  document.parse("{
      \"id\": \"did:example:alice\",
      \"verificationMethod\": [{
        \"id\": \"did:example:alice#key-1\",
        \"type\": \"JsonWebKey2020\",
        \"controller\": \"did:example:alice\",
        \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"" <> key <> "\"}
      }]
    }")
}

fn rejects_private_jwk_material() {
  let input =
    "{
      \"id\": \"did:example:alice\",
      \"verificationMethod\": [{
        \"id\": \"#key-1\",
        \"type\": \"JsonWebKey2020\",
        \"controller\": \"did:example:alice\",
        \"publicKeyJwk\": {
          \"kty\": \"OKP\",
          \"crv\": \"Ed25519\",
          \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",
          \"d\": null
        }
      }]
    }"

  assert document.parse(input) == Error(document.PrivateJwkMaterial)
}

fn parses_authentication_references() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"authentication\": [\"#key-1\", \"did:example:bob#key-2\"]
  }"
  let assert Ok(parsed) = document.parse(input)
  let assert [document.Reference(relative), document.Reference(absolute)] =
    parsed.authentication

  assert url.to_string(relative) == "did:example:alice#key-1"
  assert url.to_string(absolute) == "did:example:bob#key-2"
}

fn rejects_malformed_authentication_reference() {
  let input =
    "{\"id\":\"did:example:alice\",\"authentication\":[\"#key#extra\"]}"

  assert document.parse(input)
    == Error(document.InvalidAuthenticationReference(url.InvalidFragment))
}

fn rejects_non_array_authentication() {
  let input = "{\"id\":\"did:example:alice\",\"authentication\":\"#key-1\"}"

  let assert Error(document.InvalidJson(_)) = document.parse(input)

  Nil
}

fn parses_mixed_authentication_methods() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"authentication\": [
      \"#key-1\",
      {
        \"id\": \"#embedded\",
        \"type\": \"JsonWebKey2020\",
        \"controller\": \"did:example:alice\",
        \"publicKeyJwk\": {\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}
      }
    ]
  }"
  let assert Ok(parsed) = document.parse(input)
  let assert [document.Reference(reference), document.Embedded(method)] =
    parsed.authentication

  assert url.to_string(reference) == "did:example:alice#key-1"
  assert url.to_string(method.id) == "did:example:alice#embedded"
  assert method.controller == parsed.id
}

const assertion_test_method =
  "{\"id\":\"#key-1\",\"type\":\"JsonWebKey2020\",\"controller\":\"did:example:alice\",\"publicKeyJwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}}"

fn finds_embedded_assertion_method() {
  let input =
    "{\"id\":\"did:example:alice\",\"assertionMethod\":["
    <> assertion_test_method
    <> "]}"
  let assert Ok(parsed) = document.parse(input)
  let assert Ok(id) = url.parse("did:example:alice#key-1")
  let assert [document.Embedded(expected)] = parsed.assertion_method

  assert document.find_assertion_method(parsed, id) == Ok(expected)
}

fn finds_referenced_assertion_method() {
  let input =
    "{\"id\":\"did:example:alice\",\"assertionMethod\":[\"#key-1\"],\"verificationMethod\":["
    <> assertion_test_method
    <> "]}"
  let assert Ok(parsed) = document.parse(input)
  let assert Ok(id) = url.parse("did:example:alice#key-1")
  let assert [expected] = parsed.verification_methods

  assert document.find_assertion_method(parsed, id) == Ok(expected)
}

fn rejects_authentication_only_method() {
  let input =
    "{\"id\":\"did:example:alice\",\"authentication\":[\"#key-1\"],\"verificationMethod\":["
    <> assertion_test_method
    <> "]}"
  let assert Ok(parsed) = document.parse(input)
  let assert Ok(id) = url.parse("did:example:alice#key-1")

  assert document.find_assertion_method(parsed, id) == Error(Nil)
}

fn rejects_unresolved_assertion_reference() {
  let input = "{\"id\":\"did:example:alice\",\"assertionMethod\":[\"#key-1\"]}"
  let assert Ok(parsed) = document.parse(input)
  let assert Ok(id) = url.parse("did:example:alice#key-1")

  assert document.find_assertion_method(parsed, id) == Error(Nil)
}

fn parses_verification_relationships_separately() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"assertionMethod\": [\"#assertion\"],
    \"keyAgreement\": [\"#agreement\"],
    \"capabilityInvocation\": [\"#invocation\"],
    \"capabilityDelegation\": [\"#delegation\"]
  }"
  let assert Ok(parsed) = document.parse(input)
  let assert [document.Reference(assertion)] = parsed.assertion_method
  let assert [document.Reference(agreement)] = parsed.key_agreement
  let assert [document.Reference(invocation)] = parsed.capability_invocation
  let assert [document.Reference(delegation)] = parsed.capability_delegation

  assert parsed.authentication == []
  assert url.to_string(assertion) == "did:example:alice#assertion"
  assert url.to_string(agreement) == "did:example:alice#agreement"
  assert url.to_string(invocation) == "did:example:alice#invocation"
  assert url.to_string(delegation) == "did:example:alice#delegation"
}

fn rejects_empty_authentication() {
  let input = "{\"id\":\"did:example:alice\",\"authentication\":[]}"

  assert document.parse(input)
    == Error(document.EmptyVerificationRelationship("authentication"))
}

fn rejects_unsupported_relationship_references() {
  let authority =
    "{\"id\":\"did:example:alice\",\"authentication\":[\"//example.org/key\"]}"
  let external =
    "{\"id\":\"did:example:alice\",\"assertionMethod\":[\"https://example.org/key\"]}"

  assert document.parse(authority)
    == Error(document.InvalidAuthenticationReference(url.InvalidPath))
  assert document.parse(external)
    == Error(document.InvalidVerificationRelationshipReference(
      "assertionMethod",
      url.InvalidPath,
    ))
}

fn parses_absolute_document_aliases() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"alsoKnownAs\": [\"did:example:other\", \"https://example.com/alice%2fprofile\"]
  }"
  let assert Ok(parsed) = document.parse(input)

  assert parsed.also_known_as
    == ["did:example:other", "https://example.com/alice%2fprofile"]
}

fn rejects_relative_document_alias() {
  let input =
    "{\"id\":\"did:example:alice\",\"alsoKnownAs\":[\"profiles/alice\"]}"

  assert document.parse(input)
    == Error(document.InvalidAlsoKnownAs("profiles/alice"))
}

fn rejects_malformed_document_alias() {
  let input =
    "{\"id\":\"did:example:alice\",\"alsoKnownAs\":[\"https://example.com/alice%2\"]}"

  assert document.parse(input)
    == Error(document.InvalidAlsoKnownAs("https://example.com/alice%2"))
}

fn parses_service_endpoint_shapes() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"service\": [
      {
        \"id\": \"#profile\",
        \"type\": \"LinkedDomains\",
        \"serviceEndpoint\": \"https://example.com/alice\"
      },
      {
        \"id\": \"https://example.com/inbox\",
        \"type\": [\"Inbox\", \"Mail\"],
        \"serviceEndpoint\": {\"uri\": \"mailto:alice@example.com\"}
      },
      {
        \"id\": \"services/chat\",
        \"type\": \"Chat\",
        \"serviceEndpoint\": [\"https://example.com/chat\", {\"priority\": 1}]
      }
    ]
  }"
  let assert Ok(parsed) = document.parse(input)
  let assert [website, inbox, chat] = parsed.services

  assert website.id == "did:example:alice#profile"
  assert website.types == ["LinkedDomains"]
  assert website.endpoints
    == [document.EndpointUri("https://example.com/alice")]
  assert inbox.id == "https://example.com/inbox"
  assert inbox.types == ["Inbox", "Mail"]
  let assert [document.EndpointObject(_)] = inbox.endpoints
  assert chat.id == "did:example:alice/services/chat"
  let assert [
    document.EndpointUri("https://example.com/chat"),
    document.EndpointObject(_),
  ] = chat.endpoints

  Nil
}

fn rejects_duplicate_resolved_service_ids() {
  let input =
    "{
    \"id\": \"did:example:alice\",
    \"service\": [
      {\"id\": \"#profile\", \"type\": \"Example\", \"serviceEndpoint\": \"https://example.com\"},
      {\"id\": \"did:example:alice#profile\", \"type\": \"Example\", \"serviceEndpoint\": {}}
    ]
  }"

  assert document.parse(input)
    == Error(document.DuplicateServiceId("did:example:alice#profile"))
}

fn rejects_invalid_service_endpoints() {
  let parse = fn(endpoint) { document.parse("{
      \"id\": \"did:example:alice\",
      \"service\": [{\"id\": \"#profile\", \"type\": \"Example\", \"serviceEndpoint\": " <> endpoint <> "}]
    }") }

  assert parse("[]")
    == Error(document.EmptyServiceEndpoints("did:example:alice#profile"))
  assert parse("\"profiles/alice\"")
    == Error(document.InvalidServiceEndpoint("profiles/alice"))
  assert parse("\"https://example.com/%zz\"")
    == Error(document.InvalidServiceEndpoint("https://example.com/%zz"))
  let assert Error(document.InvalidJson(_)) = parse("[42]")

  Nil
}
