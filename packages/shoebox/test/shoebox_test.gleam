import gleam/option.{None, Some}
import shoebox/did
import shoebox/did/url

pub fn main() {
  let assert Ok(identifier) = did.parse("did:example:a::b%2f")

  assert did.to_string(identifier) == "did:example:a::b%2f"

  let assert Ok(reference) =
    url.parse("did:example:a::b%2f/keys?versionId=1#key%20one")

  assert url.base(reference) == identifier
  assert url.path(reference) == Some("/keys")
  assert url.query(reference) == Some("versionId=1")
  assert url.fragment(reference) == Some("key%20one")

  let assert Ok(without_fragment) = url.parse("did:example:a::b%2f")

  assert url.base(without_fragment) == identifier
  assert url.fragment(without_fragment) == None
}
