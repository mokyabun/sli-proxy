# Configuration

This document describes the command-line flags and environment variables of sli-proxy, and how the split modes, DNS and plain HTTP forwarding behave.

## Options

Every flag has a matching environment variable. Flags take precedence over environment variables.

| Flag                   | Variable                 | Default                       | Description                                                                 |
| ---------------------- | ------------------------ | ----------------------------- | --------------------------------------------------------------------------- |
| `--listen`             | `SLI_LISTEN`             | `127.0.0.1:8118`              | IP address and port to listen on; the Docker image sets `0.0.0.0:8118`      |
| `--doh-url`            | `SLI_DOH_URL`            | `https://1.1.1.1/dns-query`   | DoH endpoint; must use `https`                                              |
| `--doh-ip`             | `SLI_DOH_IP`             |                               | IP address of the DoH server, for a `--doh-url` that contains a hostname    |
| `--split-mode`         | `SLI_SPLIT_MODE`         | `record`                      | One of `record`, `tcp`, `none`                                              |
| `--split-pos`          | `SLI_SPLIT_POS`          | middle of the SNI hostname    | Split offset in bytes; see [Split position](#split-position)                |
| `--split-delay-ms`     | `SLI_SPLIT_DELAY_MS`     | `0`                           | Delay between the two fragments, in milliseconds                            |
| `--connect-timeout-ms` | `SLI_CONNECT_TIMEOUT_MS` | `10000`                       | Connect timeout for each upstream address, in milliseconds; at least `1`    |
| `--ip-preference`      | `SLI_IP_PREFERENCE`      | `ipv4-first`                  | One of `ipv4-first`, `ipv6-first`, `ipv4-only`                              |
| `--log-level`          | `SLI_LOG_LEVEL`          | `info`                        | One of `off`, `error`, `warn`, `info`, `debug`, `trace`                     |

`--help` prints the same options, and `--version` prints the version.

## Split modes

Clients open HTTPS connections with `CONNECT`. The proxy splits the first `ClientHello` in the tunnel and relays everything after it unchanged.

| Mode     | Behavior                                                                                                 |
| -------- | -------------------------------------------------------------------------------------------------------- |
| `record` | Recommended. Sends the `ClientHello` as two valid TLS records, each in its own TCP write                 |
| `tcp`    | Sends the original bytes in two TCP writes; some servers or network paths may reject it                  |
| `none`   | Forwards the `ClientHello` as is                                                                         |

Tunnel traffic that does not start with a complete TLS `ClientHello` record is forwarded unchanged in every mode.

### Split position

By default, the split falls in the middle of the SNI hostname. `--split-pos` sets a fixed offset instead, counted from the start of the TLS record payload in `record` mode or of the raw `ClientHello`, including its 5-byte record header, in `tcp` mode. An out-of-range offset falls back to the default position.

If the `ClientHello` has no SNI and no valid offset is set, `record` mode forwards it unchanged and `tcp` mode splits it after 2 bytes.

## DNS

Destination hostnames are resolved only through the DoH endpoint; there is no fallback to the system resolver. IP address destinations need no lookup.

Answers are cached for their TTL, clamped to between 30 seconds and 1 hour. Addresses are tried in the order set by `--ip-preference` until one connects. `ipv4-only` skips AAAA lookups.

### DoH server address

The default endpoint is an IP address, so it needs no lookup. If `--doh-url` contains a hostname, set `--doh-ip` as well:

```sh
sli-proxy --doh-url https://dns.google/dns-query --doh-ip 8.8.8.8
```

Without `--doh-ip`, the system resolver looks up the DoH server's hostname once at startup, and the proxy logs a warning. The TLS certificate is still checked against the hostname in `--doh-url`.

## Plain HTTP

Requests for absolute `http://` URLs are rewritten to origin form, stripped of hop-by-hop headers, and sent with `Connection: close`, so each connection carries one request.

Splitting does not apply to them. The traffic between the proxy and the server stays unencrypted, and only the DNS lookup is protected.
