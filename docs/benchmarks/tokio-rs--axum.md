# Benchmark: `tokio-rs/axum`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`tokio-rs/axum`](https://github.com/tokio-rs/axum) |
| Commit | `b04b298` |
| Suite | `app` |
| Kind | `clean` |
| Note | idiomatic async Rust web framework |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 510 |
| Total findings | 33 |
| Priorities | P0: **6** · P1: 25 · P2: 1 · P3: 1 |

## Findings by pack

| Pack | Count |
|---|---:|
| `ci` | 26 |
| `secret` | 7 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `ci/unpinned-third-party-action` | 25 | P1 |
| `secret/private-key-pem` | 6 | P0 |
| `ci/no-explicit-permissions` | 1 | P3 |
| `secret/jwt-with-claims` | 1 | P2 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `secret/private-key-pem` | `examples/low-level-native-tls/self_signed_certs/key.pem:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `examples/low-level-openssl/self_signed_certs/key.pem:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `examples/low-level-rustls/self_signed_certs/key.pem:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `examples/tls-graceful-shutdown/self_signed_certs/key.pem:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `examples/tls-rustls/self_signed_certs/key.pem:1` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `examples/websockets-http2/self_signed_certs/key.pem:1` | Private key material committed to source |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:22` | Third-party action pinned to a mutable ref: dtolnay/rust-toolchain@beta |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:25` | Third-party action pinned to a mutable ref: Swatinem/rust-cache@v2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:38` | Third-party action pinned to a mutable ref: dtolnay/rust-toolchain@stable |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:39` | Third-party action pinned to a mutable ref: Swatinem/rust-cache@v2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:60` | Third-party action pinned to a mutable ref: dtolnay/rust-toolchain@stable |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:61` | Third-party action pinned to a mutable ref: Swatinem/rust-cache@v2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:64` | Third-party action pinned to a mutable ref: taiki-e/install-action@cargo-hack |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:72` | Third-party action pinned to a mutable ref: dtolnay/rust-toolchain@master |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:75` | Third-party action pinned to a mutable ref: taiki-e/cache-cargo-install-action@v3.0.8 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:79` | Third-party action pinned to a mutable ref: taiki-e/install-action@cargo-hack |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:80` | Third-party action pinned to a mutable ref: Swatinem/rust-cache@v2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:94` | Third-party action pinned to a mutable ref: dtolnay/rust-toolchain@master |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:97` | Third-party action pinned to a mutable ref: Swatinem/rust-cache@v2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:113` | Third-party action pinned to a mutable ref: dtolnay/rust-toolchain@master |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:116` | Third-party action pinned to a mutable ref: Swatinem/rust-cache@v2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:130` | Third-party action pinned to a mutable ref: dtolnay/rust-toolchain@nightly |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:140` | Third-party action pinned to a mutable ref: dtolnay/rust-toolchain@master |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:143` | Third-party action pinned to a mutable ref: Swatinem/rust-cache@v2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/CI.yml:160` | Third-party action pinned to a mutable ref: EmbarkStudios/cargo-deny-action@v2 |

