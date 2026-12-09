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
