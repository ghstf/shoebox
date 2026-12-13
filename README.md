<p align="center">
  <img src="docs/site/shoebox.svg" width="180" alt="">
</p>

<h2 align="center">Shoebox</h2>
<p align="center"><em>A collection of self-sovereign identity libraries for Gleam.</em></p>

---

## Installation

Add the packages you use to the `[dependencies]` table in your `gleam.toml`.
For each entry, substitute the package name and tag from the table below.

```toml
[dependencies]
package_name = { git = "https://github.com/ghstf/shoebox.git", ref = "release-tag", path = "packages/package_name" }
```

| Package | Latest tag | Provides |
| --- | --- | --- |
| [`shoebox`](packages/shoebox) | [`shoebox-v0.6.1`](https://github.com/ghstf/shoebox/tree/shoebox-v0.6.1/packages/shoebox) | Umbrella API for DID documents and credentials |
| [`shoebox_did`](packages/shoebox_did) | [`shoebox_did-v0.4.0`](https://github.com/ghstf/shoebox/tree/shoebox_did-v0.4.0/packages/shoebox_did) | DID, DID URL, and DID document support |
| [`shoebox_did_key`](packages/shoebox_did_key) | [`shoebox_did_key-v0.3.1`](https://github.com/ghstf/shoebox/tree/shoebox_did_key-v0.3.1/packages/shoebox_did_key) | Offline Ed25519 and P-256 `did:key` resolution |
| [`shoebox_vc`](packages/shoebox_vc) | [`shoebox_vc-v0.2.0`](https://github.com/ghstf/shoebox/tree/shoebox_vc-v0.2.0/packages/shoebox_vc) | Verifiable Credentials Data Model 1.1 and 2.0 |
| [`shoebox_vc_jose`](packages/shoebox_vc_jose) | [`shoebox_vc_jose-v0.2.1`](https://github.com/ghstf/shoebox/tree/shoebox_vc_jose-v0.2.1/packages/shoebox_vc_jose) | ES256 signing and verification for credential JWTs |

Browse [all release tags](https://github.com/ghstf/shoebox/tags) for older versions.
