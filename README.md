# sli-proxy

A small HTTP/HTTPS proxy that resolves hostnames over DNS over HTTPS (DoH) and fragments the TLS `ClientHello`.

## Why

Some networks filter connections by DNS lookup or by the server name (SNI), which is sent in plain text in the TLS handshake.

sli-proxy gets past filters like these without a VPN or a custom CA certificate, and it never decrypts your HTTPS traffic. Fragmentation only works against filters that do not reassemble the handshake, so results depend on the network.

## How it works

```mermaid
flowchart LR
    client["Client<br/>browser, curl, container"]
    proxy["sli-proxy"]
    doh["DoH server<br/>1.1.1.1 by default"]
    https["HTTPS server"]
    http["HTTP server"]

    client -- "CONNECT or http:// request" --> proxy
    proxy <-- "DNS lookup over HTTPS" --> doh
    proxy -- "Fragmented ClientHello, then unchanged TLS" --> https
    proxy -- "Plain HTTP (unencrypted)" --> http
```

## Features

- **Encrypted DNS:** resolves destination hostnames only through DoH, never through the system resolver, and caches answers by TTL.
- **ClientHello fragmentation:** splits the handshake in the middle of the SNI hostname, as two TLS records (`record`, the default) or two TCP writes (`tcp`). `none` turns it off.
- **Plain HTTP forwarding:** also proxies `http://` requests. Only their DNS lookup is protected.
- **Small footprint:** ships as static binaries for Linux (`x86_64`, `aarch64`), a macOS binary (`aarch64`), and a multi-arch `scratch`-based image. (Docker image is ~5 MB)

## Installation

### Docker

```sh
docker run -d --name sli-proxy -p 127.0.0.1:8118:8118 ghcr.io/mokyabun/sli-proxy:release
```

### Docker Compose

Other services reach the proxy by its service name, so no port needs to be published. See [`compose.example.yml`](compose.example.yml) for a version with explicit settings.

```yaml
services:
  sli-proxy:
    image: ghcr.io/mokyabun/sli-proxy:release
    container_name: sli-proxy
    restart: unless-stopped

  app:
    image: <your-image>
    environment:
      HTTP_PROXY: http://sli-proxy:8118
      HTTPS_PROXY: http://sli-proxy:8118
      NO_PROXY: localhost,127.0.0.1
    depends_on:
      - sli-proxy
```

The application must support these variables. Some programs read only the lowercase `http_proxy` and `https_proxy`.

### Prebuilt binaries

Download the binary for your platform and `SHA256SUMS` from [Releases](https://github.com/mokyabun/sli-proxy/releases).

| Platform              | File                             |
| --------------------- | -------------------------------- |
| Linux `x86_64`        | `sli-proxy-x86_64-linux-musl`    |
| Linux `aarch64`       | `sli-proxy-aarch64-linux-musl`   |
| macOS (Apple silicon) | `sli-proxy-aarch64-apple-darwin` |

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
chmod +x <file>
./<file>
```

### From source

Requires Rust; the toolchain version is pinned in [`rust-toolchain.toml`](rust-toolchain.toml).

```sh
cargo build --release
./target/release/sli-proxy
```

## Usage

The proxy listens on `127.0.0.1:8118` by default and logs `proxy started` when it is ready.

```sh
docker logs sli-proxy      # Docker; the binary logs to stderr
```

Send requests through it:

```sh
curl -x http://127.0.0.1:8118 -I https://example.com   # HTTPS through a CONNECT tunnel
curl -x http://127.0.0.1:8118 -I http://example.com    # plain HTTP
```

## Security

There is no proxy authentication. Anyone who can reach the port can use the proxy, including to reach hosts on its internal network. Bind it to localhost or a private Docker or WireGuard network, and never expose it to the public internet.

## Documentation

- [Configuration](docs/configuration.md): command-line flags, environment variables, split modes and DNS behavior.
- [Development](docs/development.md): how to run the CI checks and build the image locally.

## License

[MIT](LICENSE)
