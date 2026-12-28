# sli-proxy

A small HTTP/HTTPS proxy that resolves hostnames over DNS over HTTPS (DoH, RFC 8484) and fragments the TLS `ClientHello`, for networks that filter by DNS or by the server name (SNI) in TLS handshakes.

It ships as static binaries for Linux (`x86_64`, `aarch64`) and macOS (`aarch64`), plus a multi-arch `scratch`-based Docker image (~5 MB). It has no OpenSSL dependency, does not decrypt traffic, and needs no custom CA certificate.

## Installation

### Prebuilt binaries

Download a binary from [Releases](https://github.com/mokyabun/sli-proxy/releases):

- `sli-proxy-x86_64-linux-musl`
- `sli-proxy-aarch64-linux-musl`
- `sli-proxy-aarch64-apple-darwin`

```sh
chmod +x sli-proxy-*
./sli-proxy-* --listen 127.0.0.1:8118
```

### Docker / Docker Compose

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GitHub Container Registry. The container runs as non-root (`65532:65532`) and listens on `0.0.0.0:8118` by default.

```sh
docker run -d --name sli-proxy -p 127.0.0.1:8118:8118 ghcr.io/mokyabun/sli-proxy:release
```

With Docker Compose (see [`compose.example.yml`](compose.example.yml)), other services can reach the proxy by service name without publishing a port:

```yaml
services:
  sli-proxy:
    image: ghcr.io/mokyabun/sli-proxy:release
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

### From source

Requires a recent stable Rust toolchain (see [`rust-toolchain.toml`](rust-toolchain.toml)).

```sh
cargo run --release
```

`cargo build --release` writes the binary to `target/release/sli-proxy`.

## Quick start

Send requests through the proxy:

```sh
curl -x http://127.0.0.1:8118 -I https://example.com   # CONNECT tunnel
curl -x http://127.0.0.1:8118 -I http://example.com    # plain HTTP
```

## How it works

- **HTTPS:** clients open a `CONNECT` tunnel. The proxy splits the first `ClientHello` in the middle of the SNI hostname and relays everything after it unchanged.
- **Split modes:** `record`, the default and recommended mode, sends two valid TLS records. `tcp` sends the original bytes in two TCP writes and may be rejected by some servers or network paths. `none` turns splitting off.
- **Plain HTTP:** absolute `http://` requests are rewritten to origin form, stripped of hop-by-hop headers, and sent with `Connection: close`. This traffic stays unencrypted, and only the DNS lookup is protected.
- **DNS:** destination hostnames are resolved only through DoH, never the system resolver. Answers are cached by TTL, clamped to between 30 seconds and 1 hour.
- **DoH server address:** the default endpoint is an IP address, so it needs no lookup. If `--doh-url` contains a hostname, set `--doh-ip` as well. Otherwise the system resolver looks up that one hostname at startup.

Fragmentation works only against filters that do not reassemble the handshake, so results depend on the network.

## Configuration

Command-line flags take precedence over environment variables.

| Flag | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `--listen` | `SLI_LISTEN` | `127.0.0.1:8118` | IP address and port to listen on |
| `--doh-url` | `SLI_DOH_URL` | `https://1.1.1.1/dns-query` | DoH endpoint, must be `https` |
| `--doh-ip` | `SLI_DOH_IP` | none | IP address to use for a DoH endpoint given by hostname |
| `--split-mode` | `SLI_SPLIT_MODE` | `record` | `record`, `tcp` or `none` |
| `--split-pos` | `SLI_SPLIT_POS` | middle of the SNI | Split offset in bytes, from the start of the TLS record payload (`record`) or of the raw `ClientHello` (`tcp`) |
| `--split-delay-ms` | `SLI_SPLIT_DELAY_MS` | `0` | Delay between the two fragments, in milliseconds |
| `--connect-timeout-ms` | `SLI_CONNECT_TIMEOUT_MS` | `10000` | Connect timeout for each upstream address, in milliseconds |
| `--ip-preference` | `SLI_IP_PREFERENCE` | `ipv4-first` | `ipv4-first`, `ipv6-first` or `ipv4-only` |
| `--log-level` | `SLI_LOG_LEVEL` | `info` | `off`, `error`, `warn`, `info`, `debug` or `trace` |

## Security

There is no proxy authentication: anyone who can reach the port can use the proxy, including to reach hosts on its internal network. Bind it to localhost or a private Docker or WireGuard network, and never expose it to the public internet.

## License

[MIT](LICENSE)
