//// Credential subjects shared by VCDM 1.1 and 2.0.

import gleam/dict.{type Dict}
import gleam/dynamic.{type Dynamic}
import gleam/option.{type Option}

/// A credential subject with an optional identifier and claims.
pub type CredentialSubject {
  CredentialSubject(id: Option(String), claims: Dict(String, Dynamic))
}
