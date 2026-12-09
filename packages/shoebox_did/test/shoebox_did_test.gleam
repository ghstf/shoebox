import shoebox_did as did
import shoebox_did/url

import gleam/option.{None, Some}
import gleam/result

pub fn main() {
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
