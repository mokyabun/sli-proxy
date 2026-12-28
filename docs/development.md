# Development

This document describes how to run the CI checks locally. The Rust toolchain version is pinned in [rust-toolchain.toml](../rust-toolchain.toml).

## Checks

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

## Docker

CI builds the image for both `linux/amd64` and `linux/arm64`. The [Dockerfile](../Dockerfile) cross-compiles, so no emulation is needed.

```sh
docker buildx build --platform linux/amd64,linux/arm64 .   # same build as CI

docker build -t sli-proxy .                                # image for the host architecture
docker build --target export --output dist .               # static Linux binary for the host architecture
```
