use std::{
    collections::HashMap,
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use reqwest::{
    Client, Url,
    header::{ACCEPT, CONTENT_TYPE},
    redirect,
};
use tokio::time::Instant;

use super::{
    DnsError, DnsResolver,
    wire::{self, DnsAnswer, QType},
};
use crate::config::IpPreference;

const DNS_MESSAGE: &str = "application/dns-message";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const MIN_TTL: Duration = Duration::from_secs(30);
const MAX_TTL: Duration = Duration::from_secs(3600);
/// Long enough for lookups queued behind a failed one to share its error instead of retrying.
const ERROR_TTL: Duration = Duration::from_secs(1);
const CACHE_CAPACITY: usize = 2048;

/// The lock is held during a lookup, so concurrent lookups of one host wait for a single request.
type CacheSlot = Arc<tokio::sync::Mutex<Option<CacheEntry>>>;

struct CacheEntry {
    result: Result<Vec<IpAddr>, DnsError>,
    expires_at: Instant,
}

/// Caching RFC 8484 resolver.
pub struct DohResolver {
    client: Client,
    url: Url,
    ip_preference: IpPreference,
    cache: Mutex<HashMap<String, CacheSlot>>,
}

impl DohResolver {
    /// `server_ips` are used to reach a hostname-based `url`. When empty, the operating system
    /// resolves that hostname.
    pub fn new(
        url: Url,
        server_ips: &[IpAddr],
        ip_preference: IpPreference,
    ) -> Result<Self, reqwest::Error> {
        let mut builder = Client::builder()
            // The system proxy may be this very process.
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(REQUEST_TIMEOUT)
            .http2_keep_alive_while_idle(true);
        if let Some(host) = url.host_str()
            && !server_ips.is_empty()
        {
            // Port 0 selects the port of the URL.
            let addrs: Vec<_> = server_ips
                .iter()
                .map(|&ip| SocketAddr::new(ip, 0))
                .collect();
            builder = builder.resolve_to_addrs(host, &addrs);
        }
        Ok(Self {
            client: builder.build()?,
            url,
            ip_preference,
            cache: Mutex::default(),
        })
    }

    fn cache_slot(&self, host: &str) -> CacheSlot {
        let mut cache = self.cache.lock().expect("cache lock is never poisoned");
        if let Some(slot) = cache.get(host) {
            return slot.clone();
        }
        make_room(&mut cache, CACHE_CAPACITY);
        cache.entry(host.to_owned()).or_default().clone()
    }

    async fn lookup(&self, host: &str) -> Result<(Vec<IpAddr>, Duration), DnsError> {
        let answers = match self.ip_preference {
            IpPreference::Ipv4Only => vec![self.query(host, QType::A).await],
            IpPreference::Ipv4First => {
                let (v4, v6) =
                    tokio::join!(self.query(host, QType::A), self.query(host, QType::Aaaa));
                vec![v4, v6]
            }
            IpPreference::Ipv6First => {
                let (v4, v6) =
                    tokio::join!(self.query(host, QType::A), self.query(host, QType::Aaaa));
                vec![v6, v4]
            }
        };

        let mut addrs = Vec::new();
        let mut ttl = MAX_TTL;
        let mut first_error = None;
        for answer in answers {
            match answer {
                Ok(answer) => {
                    addrs.extend(answer.addrs);
                    if let Some(min_ttl) = answer.min_ttl {
                        ttl = ttl.min(Duration::from_secs(min_ttl.into()));
                    }
                }
                Err(error) => {
                    // Retry the missing address family soon.
                    ttl = MIN_TTL;
                    first_error.get_or_insert(error);
                }
            }
        }
        if addrs.is_empty() {
            return Err(first_error.unwrap_or(DnsError::NoAddresses));
        }
        Ok((addrs, ttl.max(MIN_TTL)))
    }

    async fn query(&self, host: &str, qtype: QType) -> Result<DnsAnswer, DnsError> {
        let response = self
            .client
            .post(self.url.clone())
            .header(CONTENT_TYPE, DNS_MESSAGE)
            .header(ACCEPT, DNS_MESSAGE)
            .body(wire::encode_query(host, qtype)?)
            .send()
            .await
            .map_err(transport_error)?;
        if !response.status().is_success() {
            return Err(DnsError::HttpStatus(response.status().as_u16()));
        }
        let packet = response.bytes().await.map_err(transport_error)?;
        wire::decode_response(&packet)
    }
}

#[async_trait]
impl DnsResolver for DohResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        if let Some(ip) = parse_literal_ip(host) {
            return Ok(vec![ip]);
        }
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        wire::validate_name(&host)?;

        let slot = self.cache_slot(&host);
        let mut entry = slot.lock().await;
        if let Some(cached) = entry.as_ref()
            && cached.expires_at > Instant::now()
        {
            return cached.result.clone();
        }

        let (result, ttl) = match self.lookup(&host).await {
            Ok((addrs, ttl)) => (Ok(addrs), ttl),
            Err(error) => (Err(error), ERROR_TTL),
        };
        *entry = Some(CacheEntry {
            result: result.clone(),
            expires_at: Instant::now() + ttl,
        });
        result
    }
}

fn parse_literal_ip(host: &str) -> Option<IpAddr> {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    unbracketed.unwrap_or(host).parse().ok()
}

/// Drops expired entries, then the soonest to expire, until one more entry fits. Hosts that are
/// being looked up are kept.
fn make_room(cache: &mut HashMap<String, CacheSlot>, capacity: usize) {
    if cache.len() < capacity {
        return;
    }
    let now = Instant::now();
    cache.retain(|_, slot| expires_at(slot).is_none_or(|expiry| expiry > now));
    if cache.len() < capacity {
        return;
    }
    let soonest = cache
        .iter()
        .filter_map(|(host, slot)| Some((expires_at(slot)?, host)))
        .min()
        .map(|(_, host)| host.clone());
    if let Some(host) = soonest {
        cache.remove(&host);
    }
}

fn expires_at(slot: &CacheSlot) -> Option<Instant> {
    Some(slot.try_lock().ok()?.as_ref()?.expires_at)
}

/// reqwest's own message omits the underlying cause.
fn transport_error(error: reqwest::Error) -> DnsError {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    DnsError::Transport(message)
}

#[cfg(test)]
#[path = "../../tests/support/mock_doh.rs"]
mod mock_doh;

#[cfg(test)]
mod tests {
    use super::{
        mock_doh::{MockDoh, Reply},
        *,
    };

    const HOST: &str = "www.example.com";
    const V4: &str = "192.0.2.1";
    const V6: &str = "2001:db8::1";

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn dual_stack(ttl: u32) -> impl Fn(&str, u16) -> Reply {
        move |_, qtype| {
            let addr = if qtype == QType::A as u16 { V4 } else { V6 };
            Reply::addrs(&[addr], ttl)
        }
    }

    fn resolver(server: &MockDoh, ip_preference: IpPreference) -> DohResolver {
        DohResolver::new(server.url.parse().unwrap(), &[], ip_preference).unwrap()
    }

    async fn advance(duration: Duration) {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn posts_dns_messages() {
        let server = MockDoh::start(dual_stack(300)).await;

        resolver(&server, IpPreference::Ipv4First)
            .resolve(HOST)
            .await
            .unwrap();

        let requests = server.requests();
        let mut qtypes: Vec<_> = requests.iter().map(|request| request.qtype).collect();
        qtypes.sort_unstable();
        assert_eq!(qtypes, [1, 28]);
        for request in requests {
            assert_eq!(request.name, HOST);
            assert!(request.head.starts_with("post /dns-query http/1.1\r\n"));
            for header in ["content-type", "accept"] {
                let line = format!("\r\n{header}: application/dns-message\r\n");
                assert!(request.head.contains(&line), "{}", request.head);
            }
        }
    }

    #[tokio::test]
    async fn orders_addresses_by_preference() {
        let server = MockDoh::start(dual_stack(300)).await;
        for (preference, expected) in [
            (IpPreference::Ipv4First, vec![ip(V4), ip(V6)]),
            (IpPreference::Ipv6First, vec![ip(V6), ip(V4)]),
        ] {
            let addrs = resolver(&server, preference).resolve(HOST).await;
            assert_eq!(addrs, Ok(expected));
        }
    }

    #[tokio::test]
    async fn ipv4_only_skips_aaaa() {
        let server = MockDoh::start(dual_stack(300)).await;

        let addrs = resolver(&server, IpPreference::Ipv4Only)
            .resolve(HOST)
            .await;

        assert_eq!(addrs, Ok(vec![ip(V4)]));
        assert_eq!(server.requests().len(), 1);
        assert_eq!(server.requests()[0].qtype, 1);
    }

    #[tokio::test]
    async fn literal_ips_bypass_doh() {
        let server = MockDoh::start(dual_stack(300)).await;
        let resolver = resolver(&server, IpPreference::Ipv4First);
        for (host, expected) in [("1.1.1.1", "1.1.1.1"), ("::1", "::1"), ("[::1]", "::1")] {
            assert_eq!(resolver.resolve(host).await, Ok(vec![ip(expected)]));
        }
        assert!(server.requests().is_empty());
    }

    #[tokio::test]
    async fn caches_equivalent_names_until_the_ttl_expires() {
        let server = MockDoh::start(dual_stack(300)).await;
        let resolver = resolver(&server, IpPreference::Ipv4Only);

        for host in [HOST, "WWW.Example.com", "www.example.com."] {
            resolver.resolve(host).await.unwrap();
        }
        advance(Duration::from_secs(290)).await;
        resolver.resolve(HOST).await.unwrap();
        assert_eq!(server.requests().len(), 1);

        advance(Duration::from_secs(11)).await;
        resolver.resolve(HOST).await.unwrap();
        assert_eq!(server.requests().len(), 2);
    }

    #[tokio::test]
    async fn clamps_the_ttl() {
        for (ttl, clamped) in [(0, MIN_TTL), (86_400, MAX_TTL)] {
            let server = MockDoh::start(dual_stack(ttl)).await;
            let resolver = resolver(&server, IpPreference::Ipv4First);
            let (_, ttl) = resolver.lookup(HOST).await.unwrap();
            assert_eq!(ttl, clamped);
        }
    }

    #[tokio::test]
    async fn concurrent_lookups_share_one_request() {
        for reply in [Reply::addrs(&[V4], 300), Reply::rcode(2)] {
            let reply = reply.delayed(Duration::from_millis(50));
            let server = MockDoh::start(move |_, _| reply.clone()).await;
            let resolver = Arc::new(resolver(&server, IpPreference::Ipv4Only));

            let mut lookups = tokio::task::JoinSet::new();
            for _ in 0..20 {
                let resolver = resolver.clone();
                lookups.spawn(async move { resolver.resolve(HOST).await });
            }
            let results = lookups.join_all().await;

            assert!(results.iter().all(|result| *result == results[0]));
            assert_eq!(server.requests().len(), 1);
        }
    }

    #[tokio::test]
    async fn one_failed_family_does_not_fail_the_lookup() {
        let server = MockDoh::start(|_, qtype| match qtype {
            1 => Reply::addrs(&[V4], 300),
            _ => Reply::rcode(2),
        })
        .await;
        let resolver = resolver(&server, IpPreference::Ipv4First);
        assert_eq!(resolver.lookup(HOST).await, Ok((vec![ip(V4)], MIN_TTL)));
    }

    #[tokio::test]
    async fn reports_lookup_failures() {
        for (reply, error) in [
            (Reply::rcode(3), DnsError::NxDomain),
            (Reply::addrs(&[], 0), DnsError::NoAddresses),
            (Reply::http_status(503), DnsError::HttpStatus(503)),
        ] {
            let server = MockDoh::start(move |_, _| reply.clone()).await;
            let resolver = resolver(&server, IpPreference::Ipv4First);
            assert_eq!(resolver.resolve(HOST).await, Err(error));
        }
    }

    #[tokio::test]
    async fn pinned_ip_replaces_resolution_of_the_doh_hostname() {
        let server = MockDoh::start(dual_stack(300)).await;
        let url = server.url.replace("127.0.0.1", "doh.invalid");
        let resolver = DohResolver::new(
            url.parse().unwrap(),
            &[ip("127.0.0.1")],
            IpPreference::Ipv4Only,
        )
        .unwrap();
        assert_eq!(resolver.resolve(HOST).await, Ok(vec![ip(V4)]));
    }

    #[tokio::test]
    async fn full_cache_evicts_expired_then_soonest_to_expire() {
        let now = Instant::now();
        let slot = |expires_at| {
            let result = Ok(vec![ip(V4)]);
            Arc::new(tokio::sync::Mutex::new(Some(CacheEntry {
                result,
                expires_at,
            })))
        };
        let mut cache = HashMap::from([
            ("expired".to_owned(), slot(now)),
            ("soon".to_owned(), slot(now + MIN_TTL)),
            ("late".to_owned(), slot(now + MAX_TTL)),
            ("in-flight".to_owned(), CacheSlot::default()),
        ]);

        make_room(&mut cache, 5);
        assert_eq!(cache.len(), 4);
        make_room(&mut cache, 4);
        assert!(!cache.contains_key("expired") && cache.len() == 3);
        make_room(&mut cache, 3);
        assert!(!cache.contains_key("soon") && cache.len() == 2);
    }
}
