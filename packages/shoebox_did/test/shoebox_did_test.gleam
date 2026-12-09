import shoebox_did as did

pub fn main() {
  accepts_empty_segment_before_final_segment()
  rejects_uppercase_method()
  rejects_incomplete_percent_escape()
  rejects_missing_method_id_separator()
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
