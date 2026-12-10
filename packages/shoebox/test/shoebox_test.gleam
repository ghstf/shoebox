import gleam/option.{None, Some}
import gleedoc
import gleeunit
import shoebox/did
import shoebox/did/document
import shoebox/did/url

pub fn main() {
  gleedoc.default()
  |> gleedoc.run_with(fn() {
    run_unit_tests()
    gleeunit.main()
  })
}

fn run_unit_tests() {
  let assert Ok(identifier) = did.parse("did:example:a::b%2f")

  assert did.to_string(identifier) == "did:example:a::b%2f"

  let input = "did:example:a::b%2f/keys?versionId=1#key%20one"
  let assert Ok(reference) = url.parse(input)

  assert url.to_string(reference) == input

  assert url.base(reference) == identifier
  assert url.path(reference) == Some("/keys")
  assert url.query(reference) == Some("versionId=1")
  assert url.fragment(reference) == Some("key%20one")

  let assert Ok(without_fragment) = url.parse("did:example:a::b%2f")

  assert url.base(without_fragment) == identifier
  assert url.fragment(without_fragment) == None
  assert url.to_string(without_fragment) == "did:example:a::b%2f"

  let assert Ok(resolved) = url.resolve_relative(reference, "#next")
  assert url.to_string(resolved) == "did:example:a::b%2f/keys?versionId=1#next"

  let assert Ok(parsed) =
    document.parse(
      "{\"id\":\"did:example:a::b%2f\",\"controller\":\"did:example:bob\",\"alsoKnownAs\":[\"urn:example:alice\"],\"authentication\":[\"#key-1\"],\"service\":[{\"id\":\"#profile\",\"type\":\"Example\",\"serviceEndpoint\":\"https://example.com\"}]}",
    )
  assert parsed.id == identifier
  let assert Ok(bob) = did.parse("did:example:bob")
  assert parsed.controller == [bob]
  assert parsed.also_known_as == ["urn:example:alice"]
  assert parsed.verification_methods == []
  let assert [_] = parsed.authentication
  let assert [service] = parsed.services
  assert service.id == "did:example:a::b%2f#profile"
}
