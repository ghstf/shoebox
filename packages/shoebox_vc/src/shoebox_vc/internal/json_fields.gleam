import gleam/dict.{type Dict}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/option
import gleam/result

@internal
pub fn encode_fields(
  fields: Dict(String, Dynamic),
  invalid_value: fn(String) -> error,
) -> Result(List(#(String, json.Json)), error) {
  fields
  |> dict.to_list
  |> list.try_map(fn(entry) {
    let #(property, value) = entry
    decode.run(value, json_value_decoder())
    |> result.map(fn(value) { #(property, value) })
    |> result.replace_error(invalid_value(property))
  })
}

fn json_value_decoder() -> decode.Decoder(json.Json) {
  use <- decode.recursive
  decode.one_of(decode.map(decode.string, json.string), or: [
    decode.map(decode.bool, json.bool),
    decode.map(decode.int, json.int),
    decode.map(decode.float, json.float),
    decode.map(decode.list(json_value_decoder()), json.preprocessed_array),
    decode.map(decode.dict(decode.string, json_value_decoder()), fn(fields) {
      json.object(dict.to_list(fields))
    }),
  ])
  |> decode.optional
  |> decode.map(option.unwrap(_, json.null()))
}
