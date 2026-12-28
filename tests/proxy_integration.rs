#[path = "support/mock_doh.rs"]
mod mock_doh;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use mock_doh::{MockDoh, Reply};
use sli_proxy::{
    config::{IpPreference, SplitMode},
    dns::DohResolver,
    proxy::{ProxyOptions, run_server},
    tls::SplitOptions,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};

const HOST: &str = "blocked.example.com";
const ESTABLISHED: &str = "HTTP/1.1 200 Connection Established\r\n\r\n";
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct Proxy {
    addr: SocketAddr,
    doh: MockDoh,
    shutdown: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

impl Proxy {
    /// Resolves [`HOST`] to loopback and every other name to NXDOMAIN.
    async fn start(split_delay: Duration) -> Self {
        let doh = MockDoh::start(|name, qtype| match (name, qtype) {
            (HOST, 1) => Reply::addrs(&["127.0.0.1"], 300),
            (HOST, _) => Reply::addrs(&[], 0),
            _ => Reply::rcode(3),
        })
        .await;
        let resolver =
            DohResolver::new(doh.url.parse().unwrap(), &[], IpPreference::Ipv4First).unwrap();
        let options = ProxyOptions {
            split: SplitOptions {
                mode: SplitMode::Record,
                split_pos: None,
            },
            split_delay,
            connect_timeout: Duration::from_secs(2),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(run_server(listener, Arc::new(resolver), options, async {
            let _ = stopped.await;
        }));
        Self {
            addr,
            doh,
            shutdown,
            server,
        }
    }

    async fn open_tunnel(&self, port: u16) -> TcpStream {
        let mut client = TcpStream::connect(self.addr).await.unwrap();
        let request = format!("CONNECT {HOST}:{port} HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        expect(&mut client, ESTABLISHED.as_bytes()).await;
        client
    }

    async fn response_to(&self, request: &[u8]) -> String {
        let mut client = TcpStream::connect(self.addr).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut response = String::new();
        timeout(TEST_TIMEOUT, client.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        response
    }
}

async fn expect(stream: &mut TcpStream, expected: &[u8]) {
    let mut received = vec![0; expected.len()];
    timeout(TEST_TIMEOUT, stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected);
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

async fn echo_server() -> u16 {
    let (listener, port) = listen().await;
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (mut reader, mut writer) = stream.split();
        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
    });
    port
}

/// Accepts one request of exactly `request_len` bytes, answers it, closes, and returns the request.
fn serve_once(
    listener: TcpListener,
    request_len: usize,
    response: &'static str,
) -> JoinHandle<String> {
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; request_len];
        stream.read_exact(&mut request).await.unwrap();
        stream.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8(request).unwrap()
    })
}

fn with_u16_len(body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).unwrap();
    [&len.to_be_bytes(), body].concat()
}

/// ClientHello whose padding pushes it past a single TCP segment, with the SNI at the end.
fn large_client_hello() -> Vec<u8> {
    let padding = [&[0x00, 0x15][..], &with_u16_len(&[0; 1500])].concat();
    let server_name = [&[0x00][..], &with_u16_len(HOST.as_bytes())].concat();
    let sni = [
        &[0x00, 0x00][..],
        &with_u16_len(&with_u16_len(&server_name)),
    ]
    .concat();
    let hello = [
        &[0x03, 0x03][..],
        &[0xAB; 32],
        &[0x00],
        &with_u16_len(&[0x13, 0x01]),
        &[0x01, 0x00],
        &with_u16_len(&[padding, sni].concat()),
    ]
    .concat();
    let handshake = [&[0x01, 0x00][..], &with_u16_len(&hello)].concat();
    [&[0x16, 0x03, 0x01][..], &with_u16_len(&handshake)].concat()
}

async fn read_record(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[..3], [0x16, 0x03, 0x01]);
    let mut payload = vec![0; u16::from_be_bytes([header[3], header[4]]).into()];
    stream.read_exact(&mut payload).await.unwrap();
    payload
}

#[tokio::test]
async fn relays_data_in_both_directions() {
    let proxy = Proxy::start(Duration::ZERO).await;
    let mut client = proxy.open_tunnel(echo_server().await).await;

    for message in [&b"plain text"[..], &[0x5A; 100_000]] {
        let (mut reader, mut writer) = client.split();
        let mut echoed = vec![0; message.len()];
        let (written, read) =
            tokio::join!(writer.write_all(message), reader.read_exact(&mut echoed));
        written.unwrap();
        read.unwrap();
        assert_eq!(echoed, message);
    }

    client.shutdown().await.unwrap();
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    assert!(proxy.doh.requests().iter().all(|query| query.name == HOST));
}

#[tokio::test]
async fn forwards_bytes_sent_together_with_the_connect_request() {
    let proxy = Proxy::start(Duration::ZERO).await;
    let port = echo_server().await;
    let mut client = TcpStream::connect(proxy.addr).await.unwrap();

    let request = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\nearly");
    client.write_all(request.as_bytes()).await.unwrap();

    expect(&mut client, format!("{ESTABLISHED}early").as_bytes()).await;
    assert!(proxy.doh.requests().is_empty());
}

#[tokio::test]
async fn relays_protocols_where_the_server_speaks_first() {
    let proxy = Proxy::start(Duration::ZERO).await;
    let (listener, port) = listen().await;
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"220 ready\r\n").await.unwrap();
        expect(&mut stream, b"EHLO").await;
        stream.write_all(b"250 ok\r\n").await.unwrap();
    });

    let mut client = proxy.open_tunnel(port).await;
    expect(&mut client, b"220 ready\r\n").await;
    client.write_all(b"EHLO").await.unwrap();
    expect(&mut client, b"250 ok\r\n").await;
}

#[tokio::test]
async fn fragments_a_client_hello_that_arrives_in_pieces() {
    let split_delay = Duration::from_millis(100);
    let proxy = Proxy::start(split_delay).await;
    let (listener, port) = listen().await;
    let mut client = proxy.open_tunnel(port).await;
    let (mut upstream, _) = listener.accept().await.unwrap();

    let hello = large_client_hello();
    let sender = async {
        for piece in [&hello[..3], &hello[3..1400], &hello[1400..]] {
            client.write_all(piece).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let receiver = async {
        let first = read_record(&mut upstream).await;
        let first_at = tokio::time::Instant::now();
        let second = read_record(&mut upstream).await;
        (first, second, first_at.elapsed())
    };
    let ((), (first, second, gap)) =
        timeout(TEST_TIMEOUT, async { tokio::join!(sender, receiver) })
            .await
            .unwrap();

    assert_eq!([&first[..], &second].concat(), hello[5..]);
    let (host_start, host_end) = HOST.as_bytes().split_at(HOST.len() / 2);
    assert!(first.ends_with(host_start));
    assert!(second.starts_with(host_end));
    assert!(gap >= split_delay / 2, "{gap:?}");
}

#[tokio::test]
async fn malformed_requests_get_400() {
    let proxy = Proxy::start(Duration::ZERO).await;
    let oversized = [b"CONNECT ", &[b'a'; 16 * 1024 - 8][..]].concat();
    for request in [
        &b"CONNECT HTTP/1.1\r\n\r\n"[..],
        b"CONNECT :443 HTTP/1.1\r\n\r\n",
        b"CONNECT example.com HTTP/1.1\r\n\r\n",
        b"garbage\r\n\r\n",
        &oversized,
    ] {
        let response = proxy.response_to(request).await;
        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }
    assert!(proxy.doh.requests().is_empty());
}

#[tokio::test]
async fn requests_without_an_http_target_get_400() {
    let proxy = Proxy::start(Duration::ZERO).await;
    for uri in [
        "/",
        "https://blocked.example.com/",
        "ftp://blocked.example.com/",
    ] {
        let request = format!("GET {uri} HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
        let response = proxy.response_to(request.as_bytes()).await;
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{uri}"
        );
    }
    assert!(proxy.doh.requests().is_empty());
}

#[tokio::test]
async fn forwards_plain_http_get_in_origin_form() {
    let proxy = Proxy::start(Duration::ZERO).await;
    let (listener, port) = listen().await;
    let forwarded = format!(
        "GET /path?q=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let reply = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    let upstream = serve_once(listener, forwarded.len(), reply);

    let request = format!(
        "GET http://{HOST}:{port}/path?q=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\n\
         Proxy-Connection: Keep-Alive\r\nAccept: */*\r\n\r\n"
    );
    assert_eq!(proxy.response_to(request.as_bytes()).await, reply);
    assert_eq!(upstream.await.unwrap(), forwarded);
    assert!(proxy.doh.requests().iter().all(|query| query.name == HOST));
    assert!(!proxy.doh.requests().is_empty());
}

#[tokio::test]
async fn forwards_plain_http_post_body_sent_with_and_after_the_head() {
    let proxy = Proxy::start(Duration::ZERO).await;
    let (listener, port) = listen().await;
    let forwarded = format!(
        "POST /submit HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 10\r\nConnection: close\r\n\r\nearly late"
    );
    let reply = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
    let upstream = serve_once(listener, forwarded.len(), reply);

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    let request = format!(
        "POST http://{HOST}:{port}/submit HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 10\r\n\r\nearly"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    client.write_all(b" late").await.unwrap();

    expect(&mut client, reply.as_bytes()).await;
    assert_eq!(upstream.await.unwrap(), forwarded);
}

#[tokio::test]
async fn unreachable_and_unresolvable_upstreams_get_502() {
    let proxy = Proxy::start(Duration::ZERO).await;
    let (listener, closed_port) = listen().await;
    drop(listener);
    for authority in [
        format!("{HOST}:{closed_port}"),
        "missing.example.com:443".to_owned(),
    ] {
        for request in [
            format!("CONNECT {authority} HTTP/1.1\r\n\r\n"),
            format!("GET http://{authority}/ HTTP/1.1\r\n\r\n"),
        ] {
            let response = proxy.response_to(request.as_bytes()).await;
            assert!(
                response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
                "{request}"
            );
        }
    }
}

#[tokio::test]
async fn shutdown_stops_accepting_and_drains_open_tunnels() {
    let proxy = Proxy::start(Duration::ZERO).await;
    let mut client = proxy.open_tunnel(echo_server().await).await;

    proxy.shutdown.send(()).unwrap();
    while TcpStream::connect(proxy.addr).await.is_ok() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    client.write_all(b"still open").await.unwrap();
    expect(&mut client, b"still open").await;
    drop(client);
    timeout(Duration::from_secs(2), proxy.server)
        .await
        .unwrap()
        .unwrap();
}
