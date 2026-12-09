import shoebox/did

pub fn main() {
  let assert Ok(identifier) = did.parse("did:example:a::b%2f")

  assert did.to_string(identifier) == "did:example:a::b%2f"
}
