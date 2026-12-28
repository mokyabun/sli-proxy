mod doh;
mod wire;

use std::net::IpAddr;

use async_trait::async_trait;
use thiserror::Error;

pub use doh::DohResolver;

#[async_trait]
pub trait DnsResolver: Send + Sync {
    /// Returns at least one address, in the order they should be tried.
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DnsError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DnsError {
    #[error("invalid hostname")]
    InvalidName,
    #[error("malformed DNS response")]
    MalformedResponse,
    #[error("domain does not exist (NXDOMAIN)")]
    NxDomain,
    #[error("DNS server failure (SERVFAIL)")]
    ServFail,
    #[error("DNS server returned error code {0}")]
    ResponseCode(u8),
    #[error("domain has no usable addresses")]
    NoAddresses,
    #[error("DoH server returned HTTP status {0}")]
    HttpStatus(u16),
    #[error("DoH request failed: {0}")]
    Transport(String),
}
