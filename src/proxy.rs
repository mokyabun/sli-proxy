use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::BytesMut;
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};

use crate::{
    config::Config,
    dns::{DnsError, DnsResolver},
    tls::{self, SplitOptions},
};

const MAX_REQUEST_HEAD_LEN: usize = 16 * 1024;
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const TLS_RECORD_HEADER_LEN: usize = 5;
const MAX_TLS_RECORD_LEN: usize = 16 * 1024;
const TLS_RECORD_TIMEOUT: Duration = Duration::from_secs(3);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HTTP_PORT: u16 = 80;
const HOP_BY_HOP_HEADERS: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "upgrade",
];
/// Kept even when `Connection` lists them, because the body is relayed without reframing.
const PROTECTED_HEADERS: [&str; 3] = ["content-length", "host", "transfer-encoding"];

#[derive(Debug, Clone, Copy)]
pub struct ProxyOptions {
    pub split: SplitOptions,
    pub split_delay: Duration,
    /// Applies to each upstream address separately.
    pub connect_timeout: Duration,
}

impl From<&Config> for ProxyOptions {
    fn from(config: &Config) -> Self {
        Self {
            split: SplitOptions {
                mode: config.split_mode,
                split_pos: config.split_pos,
            },
            split_delay: Duration::from_millis(config.split_delay_ms),
            connect_timeout: Duration::from_millis(config.connect_timeout_ms),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConnectTarget {
    /// Domain name or IP address, without brackets.
    pub host: String,
    pub port: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProxyRequest {
    pub target: ConnectTarget,
    /// Rewritten head to send upstream for plain HTTP, `None` for `CONNECT`.
    pub http_head: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum RequestError {
    #[error("malformed request")]
    Malformed,
}

#[derive(Debug, Error)]
enum ConnectionError {
    #[error(transparent)]
    Request(#[from] RequestError),
    #[error("cannot resolve {host}: {source}")]
    Resolve { host: String, source: DnsError },
    #[error("cannot connect to {host}:{port}: {source}")]
    Connect {
        host: String,
        port: u16,
        source: io::Error,
    },
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Serves connections until `shutdown` completes, then gives open tunnels a moment to finish.
pub async fn run_server(
    listener: TcpListener,
    resolver: Arc<dyn DnsResolver>,
    options: ProxyOptions,
    shutdown: impl Future<Output = ()>,
) {
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((client, peer)) => {
                    let resolver = resolver.clone();
                    connections.spawn(async move {
                        if let Err(error) = handle_connection(client, &*resolver, &options).await {
                            log_connection_error(peer, &error);
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "cannot accept connection");
                    // Running out of file descriptors would otherwise cause a busy loop.
                    sleep(ACCEPT_RETRY_DELAY).await;
                }
            },
            Some(_) = connections.join_next() => {}
        }
    }

    drop(listener);
    tracing::info!(open_connections = connections.len(), "shutting down");
    let drain = async { while connections.join_next().await.is_some() {} };
    if timeout(DRAIN_TIMEOUT, drain).await.is_err() {
        tracing::debug!(aborted = connections.len(), "drain timeout reached");
        connections.shutdown().await;
    }
}

fn log_connection_error(peer: SocketAddr, error: &ConnectionError) {
    match error {
        // The DoH server itself is failing, which affects every connection.
        ConnectionError::Resolve {
            source: DnsError::Transport(_) | DnsError::HttpStatus(_),
            ..
        } => tracing::warn!(%peer, %error, "connection failed"),
        _ => tracing::debug!(%peer, %error, "connection failed"),
    }
}

async fn handle_connection(
    mut client: TcpStream,
    resolver: &dyn DnsResolver,
    options: &ProxyOptions,
) -> Result<(), ConnectionError> {
    client.set_nodelay(true)?;
    let mut buf = BytesMut::new();
    let connected = match read_request_head(&mut client, &mut buf).await? {
        Some(head) => open_upstream(&head, resolver, options).await,
        None => Err(RequestError::Malformed.into()),
    };
    let (upstream, http_head) = match connected {
        Ok(connected) => connected,
        Err(error) => {
            client.write_all(error_response(&error)).await?;
            client.shutdown().await?;
            return Err(error);
        }
    };
    if let Some(head) = http_head {
        relay_http(client, upstream, head, &buf).await?;
        return Ok(());
    }
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    relay_with_split(client, upstream, buf, options).await?;
    Ok(())
}

fn error_response(error: &ConnectionError) -> &'static [u8] {
    match error {
        ConnectionError::Request(RequestError::Malformed) => {
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        }
        ConnectionError::Resolve { .. }
        | ConnectionError::Connect { .. }
        | ConnectionError::Io(_) => {
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        }
    }
}

/// Moves the request head out of `buf`, leaving any bytes the client sent after it. Returns `None`
/// when the client stops before completing a head of acceptable size.
async fn read_request_head(
    client: &mut TcpStream,
    buf: &mut BytesMut,
) -> io::Result<Option<BytesMut>> {
    const TERMINATOR: &[u8] = b"\r\n\r\n";

    let read_head = async {
        loop {
            let terminator = buf
                .windows(TERMINATOR.len())
                .position(|window| window == TERMINATOR);
            if let Some(start) = terminator {
                let head_len = start + TERMINATOR.len();
                return Ok((head_len <= MAX_REQUEST_HEAD_LEN).then(|| buf.split_to(head_len)));
            }
            if buf.len() >= MAX_REQUEST_HEAD_LEN || client.read_buf(buf).await? == 0 {
                return Ok(None);
            }
        }
    };
    timeout(REQUEST_HEAD_TIMEOUT, read_head)
        .await
        .unwrap_or(Ok(None))
}

/// Parses `CONNECT <host>:<port> HTTP/1.x` or `<METHOD> http://<host>[:<port>]/... HTTP/1.x`.
pub fn parse_request(head: &[u8]) -> Result<ProxyRequest, RequestError> {
    parse_request_head(head).ok_or(RequestError::Malformed)
}

fn parse_request_head(head: &[u8]) -> Option<ProxyRequest> {
    let line_len = head.iter().position(|&byte| byte == b'\r')?;
    let line = str::from_utf8(&head[..line_len]).ok()?;
    let mut parts = line.split(' ');
    let (Some(method), Some(uri), Some(version @ ("HTTP/1.0" | "HTTP/1.1")), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return None;
    }
    if method == "CONNECT" {
        return Some(ProxyRequest {
            target: parse_authority(uri)?,
            http_head: None,
        });
    }

    let (authority, path) = split_http_uri(uri)?;
    let target = if authority.contains(':') && !authority.ends_with(']') {
        parse_authority(authority)
    } else {
        parse_authority(&format!("{authority}:{DEFAULT_HTTP_PORT}"))
    }?;
    let mut http_head = format!("{method} {path} {version}\r\n").into_bytes();
    append_forwarded_headers(&mut http_head, &head[line_len..], authority)?;
    Some(ProxyRequest {
        target,
        http_head: Some(http_head),
    })
}

/// Splits an absolute `http://` URI into its authority and origin-form path.
fn split_http_uri(uri: &str) -> Option<(&str, String)> {
    let (scheme, rest) = uri.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") || uri.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    Some((authority, path))
}

/// Copies end-to-end headers and asks the upstream to close after one response, since the relay
/// does not track message boundaries. `fields` starts at the CRLF that ends the request line.
fn append_forwarded_headers(output: &mut Vec<u8>, fields: &[u8], authority: &str) -> Option<()> {
    let fields = fields.strip_prefix(b"\r\n")?.strip_suffix(b"\r\n")?;
    let headers = fields
        .split_inclusive(|&byte| byte == b'\n')
        .map(parse_header)
        .collect::<Option<Vec<_>>>()?;

    let connection_options: Vec<&[u8]> = headers
        .iter()
        .filter(|(name, _)| {
            name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection")
        })
        .flat_map(|(_, value)| value.split(|&byte| byte == b','))
        .map(<[u8]>::trim_ascii)
        .collect();
    let is_hop_by_hop = |name: &str| {
        contains_name(&HOP_BY_HOP_HEADERS, name)
            || (!contains_name(&PROTECTED_HEADERS, name)
                && connection_options
                    .iter()
                    .any(|option| option.eq_ignore_ascii_case(name.as_bytes())))
    };

    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        output.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());
    }
    for (name, value) in &headers {
        if !is_hop_by_hop(name) {
            output.extend_from_slice(name.as_bytes());
            output.extend_from_slice(b": ");
            output.extend_from_slice(value);
            output.extend_from_slice(b"\r\n");
        }
    }
    output.extend_from_slice(b"Connection: close\r\n\r\n");
    Some(())
}

/// Rejects folded lines and stray CR, LF or NUL bytes, which servers interpret inconsistently.
fn parse_header(line: &[u8]) -> Option<(&str, &[u8])> {
    let line = line.strip_suffix(b"\r\n")?;
    let colon = line.iter().position(|&byte| byte == b':')?;
    let (name, value) = (str::from_utf8(&line[..colon]).ok()?, &line[colon + 1..]);
    let is_token_byte =
        |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    let valid = !name.is_empty()
        && name.bytes().all(is_token_byte)
        && !value.iter().any(|byte| b"\r\n\0".contains(byte));
    valid.then(|| (name, value.trim_ascii()))
}

fn contains_name(names: &[&str], name: &str) -> bool {
    names.iter().any(|known| known.eq_ignore_ascii_case(name))
}

fn parse_authority(authority: &str) -> Option<ConnectTarget> {
    let (host, port) = authority.rsplit_once(':')?;
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        let addr = bracketed.strip_suffix(']')?;
        addr.parse::<Ipv6Addr>().ok()?;
        addr
    } else {
        let is_host_byte = |byte: u8| byte.is_ascii_alphanumeric() || b"-._".contains(&byte);
        (!host.is_empty() && host.bytes().all(is_host_byte)).then_some(host)?
    };
    // `u16::from_str` also accepts a leading plus sign.
    let port = port
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| port.parse().ok())
        .flatten()
        .filter(|&port| port != 0)?;
    Some(ConnectTarget {
        host: host.to_owned(),
        port,
    })
}

/// Returns the upstream connection and, for plain HTTP, the head to send over it.
async fn open_upstream(
    head: &[u8],
    resolver: &dyn DnsResolver,
    options: &ProxyOptions,
) -> Result<(TcpStream, Option<Vec<u8>>), ConnectionError> {
    let ProxyRequest {
        target: ConnectTarget { host, port },
        http_head,
    } = parse_request(head)?;
    let addrs = match resolver.resolve(&host).await {
        Ok(addrs) => addrs,
        Err(source) => return Err(ConnectionError::Resolve { host, source }),
    };
    match connect_any(&addrs, port, options.connect_timeout).await {
        Ok(upstream) => {
            tracing::debug!(host, port, "upstream connected");
            Ok((upstream, http_head))
        }
        Err(source) => Err(ConnectionError::Connect { host, port, source }),
    }
}

async fn connect_any(
    addrs: &[IpAddr],
    port: u16,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    let mut last_error = io::Error::from(io::ErrorKind::AddrNotAvailable);
    for &ip in addrs {
        let addr = SocketAddr::new(ip, port);
        let connected = timeout(connect_timeout, TcpStream::connect(addr))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        match connected {
            Ok(upstream) => {
                upstream.set_nodelay(true)?;
                return Ok(upstream);
            }
            Err(error) => {
                tracing::debug!(%addr, %error, "upstream address failed");
                last_error = error;
            }
        }
    }
    Err(last_error)
}

async fn relay_http(
    mut client: TcpStream,
    mut upstream: TcpStream,
    mut head: Vec<u8>,
    buffered_body: &[u8],
) -> io::Result<()> {
    head.extend_from_slice(buffered_body);
    upstream.write_all(&head).await?;
    drop(head);
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

async fn relay_with_split(
    mut client: TcpStream,
    mut upstream: TcpStream,
    mut buf: BytesMut,
    options: &ProxyOptions,
) -> io::Result<()> {
    read_first_message(&mut client, &upstream, &mut buf).await?;
    if !buf.is_empty() {
        let fragments = tls::split_client_hello(&buf, &options.split);
        for (index, fragment) in fragments.iter().enumerate() {
            if index > 0 && !options.split_delay.is_zero() {
                sleep(options.split_delay).await;
            }
            upstream.write_all(fragment).await?;
            upstream.flush().await?;
        }
    }
    drop(buf);
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Fills `buf` with the first client bytes, completing the first record if they are TLS.
///
/// `buf` stays empty when the client closes or when the upstream speaks first, as in SSH or SMTP.
async fn read_first_message(
    client: &mut TcpStream,
    upstream: &TcpStream,
    buf: &mut BytesMut,
) -> io::Result<()> {
    if buf.is_empty() {
        let mut peeked = [0];
        tokio::select! {
            read = client.read_buf(buf) => { read?; }
            _ = upstream.peek(&mut peeked) => {}
        }
    }
    let complete_record = async {
        while is_partial_tls_record(buf) && client.read_buf(buf).await? > 0 {}
        Ok(())
    };
    // An incomplete record is forwarded as is.
    timeout(TLS_RECORD_TIMEOUT, complete_record)
        .await
        .unwrap_or(Ok(()))
}

fn is_partial_tls_record(buf: &[u8]) -> bool {
    match *buf {
        [TLS_HANDSHAKE_RECORD, _, _, len_hi, len_lo, ..] => {
            let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
            len <= MAX_TLS_RECORD_LEN && buf.len() < TLS_RECORD_HEADER_LEN + len
        }
        [TLS_HANDSHAKE_RECORD, ..] => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<ProxyRequest, RequestError> {
        parse_request(format!("{line}\r\nHost: ignored\r\n\r\n").as_bytes())
    }

    fn forwarded_head(head: &str) -> String {
        let request = parse_request(head.as_bytes()).unwrap();
        String::from_utf8(request.http_head.unwrap()).unwrap()
    }

    #[test]
    fn parses_connect_targets() {
        for (authority, host, port) in [
            ("example.com:443", "example.com", 443),
            ("192.0.2.1:8443", "192.0.2.1", 8443),
            ("[::1]:443", "::1", 443),
        ] {
            let request = parse(&format!("CONNECT {authority} HTTP/1.1")).unwrap();
            assert_eq!(
                (request.target.host.as_str(), request.target.port),
                (host, port)
            );
            assert_eq!(request.http_head, None);
        }
        assert!(parse("CONNECT example.com:443 HTTP/1.0").is_ok());
    }

    #[test]
    fn rejects_malformed_requests() {
        for line in [
            "",
            "CONNECT",
            "CONNECT example.com:443",
            "CONNECT  example.com:443 HTTP/1.1",
            "CONNECT example.com:443 HTTP/1.1 extra",
            "CONNECT example.com:443 HTTP/2",
            "CONNECT example.com HTTP/1.1",
            "CONNECT :443 HTTP/1.1",
            "CONNECT example.com: HTTP/1.1",
            "CONNECT example.com:0 HTTP/1.1",
            "CONNECT example.com:+443 HTTP/1.1",
            "CONNECT example.com:65536 HTTP/1.1",
            "CONNECT ::1:443 HTTP/1.1",
            "CONNECT [::1:443 HTTP/1.1",
            "CONNECT [example.com]:443 HTTP/1.1",
            "CONNECT user@example.com:443 HTTP/1.1",
            "\u{16}\u{3}\u{1} / HTTP/1.1",
        ] {
            assert_eq!(parse(line), Err(RequestError::Malformed), "{line:?}");
        }
    }

    #[test]
    fn rewrites_absolute_http_uris_to_origin_form() {
        for (uri, host, port, path) in [
            ("http://example.com", "example.com", 80, "/"),
            ("http://example.com?q=1", "example.com", 80, "/?q=1"),
            ("HTTP://example.com:8080/", "example.com", 8080, "/"),
            (
                "http://192.0.2.1/a?u=http://b:1/",
                "192.0.2.1",
                80,
                "/a?u=http://b:1/",
            ),
            ("http://[::1]/path", "::1", 80, "/path"),
            ("http://[::1]:8080/path", "::1", 8080, "/path"),
        ] {
            for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
                let request = parse(&format!("{method} {uri} HTTP/1.1")).unwrap();
                assert_eq!(
                    (request.target.host.as_str(), request.target.port),
                    (host, port)
                );
                let head = String::from_utf8(request.http_head.unwrap()).unwrap();
                assert!(
                    head.starts_with(&format!("{method} {path} HTTP/1.1\r\n")),
                    "{head}"
                );
            }
        }
    }

    #[test]
    fn rejects_requests_without_a_valid_http_target() {
        for line in [
            "GET / HTTP/1.1",
            "OPTIONS * HTTP/1.1",
            "GET example.com:80 HTTP/1.1",
            "GET https://example.com/ HTTP/1.1",
            "GET ftp://example.com/ HTTP/1.1",
            "GET http:///path HTTP/1.1",
            "GET http://example.com:0/ HTTP/1.1",
            "GET http://::1/ HTTP/1.1",
            "GET http://user@example.com/ HTTP/1.1",
            "GET http://example.com/a\nb HTTP/1.1",
            "connect example.com:443 HTTP/1.1",
        ] {
            assert_eq!(parse(line), Err(RequestError::Malformed), "{line:?}");
        }
    }

    #[test]
    fn strips_hop_by_hop_headers() {
        let head = forwarded_head(
            "POST http://example.com/ HTTP/1.1\r\n\
             Host: example.com\r\n\
             Proxy-Connection: keep-alive, X-Proxy-Hop\r\n\
             proxy-authorization: Basic c2VjcmV0\r\n\
             Connection: Keep-Alive, x-hop, Transfer-Encoding\r\n\
             Keep-Alive: timeout=5\r\n\
             X-Hop: 1\r\n\
             X-Proxy-Hop: 1\r\n\
             Transfer-Encoding: chunked\r\n\
             X-Kept:  a: b \r\n\r\n",
        );
        assert_eq!(
            head,
            "POST / HTTP/1.1\r\n\
             Host: example.com\r\n\
             Transfer-Encoding: chunked\r\n\
             X-Kept: a: b\r\n\
             Connection: close\r\n\r\n"
        );
    }

    #[test]
    fn adds_a_missing_host_header() {
        assert_eq!(
            forwarded_head("GET http://[::1]:8080/ HTTP/1.0\r\n\r\n"),
            "GET / HTTP/1.0\r\nHost: [::1]:8080\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn rejects_malformed_headers() {
        for header in [
            "no colon",
            ": empty name",
            "Name : space before colon",
            "A: 1\r\n folded",
            "A: 1\nB: 2",
            "A: 1\rB: 2",
            "A: \0",
        ] {
            let head = format!("GET http://example.com/ HTTP/1.1\r\n{header}\r\n\r\n");
            let result = parse_request(head.as_bytes());
            assert_eq!(result, Err(RequestError::Malformed), "{header:?}");
        }
    }

    #[test]
    fn detects_partial_tls_records() {
        for partial in [
            &[0x16][..],
            &[0x16, 3, 1, 0],
            &[0x16, 3, 1, 0, 2],
            &[0x16, 3, 1, 0, 2, 1],
        ] {
            assert!(is_partial_tls_record(partial), "{partial:?}");
        }
        for complete in [
            &[][..],
            b"GET /",
            &[0x16, 3, 1, 0, 2, 1, 2],
            &[0x16, 3, 1, 0, 2, 1, 2, 3],
            &[0x16, 3, 1, 0xFF, 0xFF, 1],
        ] {
            assert!(!is_partial_tls_record(complete), "{complete:?}");
        }
    }
}
