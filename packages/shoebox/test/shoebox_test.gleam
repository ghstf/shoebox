import shoebox/did
import shoebox/did/url

pub fn main() {
  let assert Ok(identifier) = did.parse("did:example:a::b%2f")

  assert did.to_string(identifier) == "did:example:a::b%2f"

  let assert Ok(reference) = url.parse("did:example:a::b%2f#key%20one")

  assert url.base(reference) == identifier
  assert url.fragment(reference) == "key%20one"
}
