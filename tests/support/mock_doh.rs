//! Loopback DoH server speaking plain HTTP/1.1, shared by unit and integration tests.
#![allow(dead_code)]

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const DNS_HEADER_LEN: usize = 12;

#[derive(Clone)]
pub struct Reply {
    http_status: u16,
    rcode: u8,
    addrs: Vec<IpAddr>,
    ttl: u32,
    delay: Duration,
}

impl Reply {
    pub fn addrs(addrs: &[&str], ttl: u32) -> Self {
        Self {
            http_status: 200,
            rcode: 0,
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            ttl,
            delay: Duration::ZERO,
        }
    }

    pub fn rcode(rcode: u8) -> Self {
        Self {
            rcode,
            ..Self::addrs(&[], 0)
        }
    }

    pub fn http_status(http_status: u16) -> Self {
        Self {
            http_status,
            ..Self::addrs(&[], 0)
        }
    }

    pub fn delayed(self, delay: Duration) -> Self {
        Self { delay, ..self }
    }

    fn encode(&self, query: &[u8]) -> Vec<u8> {
        let mut packet = query.to_vec();
        packet[2] = 0x81;
        packet[3] = 0x80 | self.rcode;
        packet[7] = self.addrs.len().try_into().unwrap();
        for addr in &self.addrs {
            let (record_type, data) = match addr {
                IpAddr::V4(addr) => (1, addr.octets().to_vec()),
                IpAddr::V6(addr) => (28, addr.octets().to_vec()),
            };
            packet.extend([0xC0, 0x0C, 0, record_type, 0, 1]);
            packet.extend(self.ttl.to_be_bytes());
            packet.extend([0, data.len().try_into().unwrap()]);
            packet.extend(data);
        }
        packet
    }
}

#[derive(Clone)]
pub struct Request {
    /// Lowercased request line and headers.
    pub head: String,
    pub name: String,
    pub qtype: u16,
}

pub struct MockDoh {
    pub url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl MockDoh {
    /// `reply` receives the queried name and record type.
    pub async fn start(reply: impl Fn(&str, u16) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/dns-query", listener.local_addr().unwrap());
        let requests = Arc::<Mutex<Vec<Request>>>::default();

        let recorded = requests.clone();
        let reply = Arc::new(reply);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(serve(stream, reply.clone(), recorded.clone()));
            }
        });
        Self { url, requests }
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

async fn serve(
    mut stream: TcpStream,
    reply: Arc<impl Fn(&str, u16) -> Reply>,
    requests: Arc<Mutex<Vec<Request>>>,
) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap().to_lowercase();
    let body_len = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap();
    let mut query = vec![0; body_len];
    stream.read_exact(&mut query).await.unwrap();

    let (name, qtype) = parse_question(&query[DNS_HEADER_LEN..]);
    let reply = reply(&name, qtype);
    requests.lock().unwrap().push(Request { head, name, qtype });
    tokio::time::sleep(reply.delay).await;

    let packet = reply.encode(&query);
    let response_head = format!(
        "HTTP/1.1 {} Mock\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.http_status,
        packet.len()
    );
    let response = [response_head.as_bytes(), &packet].concat();
    stream.write_all(&response).await.unwrap();
}

fn parse_question(mut question: &[u8]) -> (String, u16) {
    let mut labels = Vec::new();
    while question[0] != 0 {
        let (label, rest) = question[1..].split_at(question[0].into());
        labels.push(String::from_utf8(label.to_vec()).unwrap());
        question = rest;
    }
    (
        labels.join("."),
        u16::from_be_bytes([question[1], question[2]]),
    )
}
