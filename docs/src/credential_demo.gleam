import gleam/dict
import gleam/dynamic
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import shoebox_vc as vc

pub fn generate(
  issuer: String,
  subject_id: String,
  membership: String,
) -> Result(String, String) {
  let id = case string.trim(subject_id) {
    "" -> None
    id -> Some(id)
  }
  let subject =
    vc.CredentialSubject(
      id: id,
      claims: dict.from_list([
        #(
          "https://schema.org/memberOf",
          dynamic.string(string.trim(membership)),
        ),
      ]),
    )
  let credential = vc.new(string.trim(issuer), subject)
  vc.to_json(credential)
  |> result.map(json.to_string)
  |> result.replace_error("The credential could not be encoded.")
}

pub fn validate(input: String) -> Result(Nil, String) {
  use credential <- result.try(vc.parse(input) |> result.map_error(parse_error))
  vc.validate(credential) |> result.map_error(validation_error)
}

fn parse_error(error: json.DecodeError) -> String {
  case error {
    json.UnableToDecode(errors) ->
      errors
      |> list.map(fn(error) {
        let field = case error.path {
          [] -> "Credential"
          path -> string.join(path, ".")
        }
        field
        <> ": expected "
        <> error.expected
        <> ", found "
        <> error.found
        <> "."
      })
      |> string.join("\n")
    _ -> "Enter a complete, valid JSON document."
  }
}

fn validation_error(error: vc.ValidationError) -> String {
  case error {
    vc.InvalidBaseContext ->
      "@context must start with https://www.w3.org/ns/credentials/v2."
    vc.MissingVerifiableCredentialType ->
      "type must include VerifiableCredential."
    vc.InvalidIssuer -> "issuer must be an identifier with a URI scheme."
    vc.MissingSubjectClaims ->
      "credentialSubject must contain at least one claim besides its optional id."
  }
}
