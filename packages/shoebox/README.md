# Shoebox

_A collection of self-sovereign identity libraries for Gleam._

## Libraries

- `shoebox` — Umbrella package for the Shoebox libraries.
- [`shoebox_did`](../shoebox_did) — Parse decentralized identifiers, DID URLs, and DID documents.
- [`shoebox_vc`](../shoebox_vc) — Create, parse, encode, and validate VCDM 1.1 and 2.0 credentials via `shoebox/vc_1` and `shoebox/vc_2`.

## Installation

Add this entry to your `gleam.toml`.

```toml
[dependencies]
shoebox = { git = "https://github.com/ghstf/shoebox.git", ref = "shoebox-v0.6.0", path = "packages/shoebox" }
```

Check the [GitHub tags](https://github.com/ghstf/shoebox/tags) for newer `shoebox-v…` releases.

See the [credential walkthrough](https://ghstf.github.io/shoebox/#usage).
