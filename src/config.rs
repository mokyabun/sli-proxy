use std::net::{IpAddr, SocketAddr};

use clap::{Parser, ValueEnum};
use reqwest::Url;
use thiserror::Error;
use tracing::level_filters::LevelFilter;

/// HTTP proxy that resolves over DoH and fragments TLS ClientHello messages.
#[derive(Debug, Clone, Parser)]
#[command(version, about)]
pub struct Config {
    /// Address and port to listen on
    #[arg(long, env = "SLI_LISTEN", default_value = "127.0.0.1:8118")]
    pub listen: SocketAddr,

    /// DNS over HTTPS endpoint (must be https)
    #[arg(
        long,
        env = "SLI_DOH_URL",
        default_value = "https://1.1.1.1/dns-query",
        value_parser = parse_doh_url
    )]
    pub doh_url: Url,

    /// IP address to use for the DoH endpoint instead of resolving its hostname
    #[arg(long, env = "SLI_DOH_IP")]
    pub doh_ip: Option<IpAddr>,

    /// How to split the TLS ClientHello
    #[arg(long, env = "SLI_SPLIT_MODE", value_enum, default_value_t = SplitMode::Record)]
    pub split_mode: SplitMode,

    /// Split offset in bytes, counted from the start of the TLS record payload (record mode) or of
    /// the raw ClientHello (tcp mode). Defaults to the middle of the SNI hostname, which is also
    /// used when the offset is out of range
    #[arg(long, env = "SLI_SPLIT_POS")]
    pub split_pos: Option<usize>,

    /// Delay between the split fragments, in milliseconds
    #[arg(long, env = "SLI_SPLIT_DELAY_MS", default_value_t = 0)]
    pub split_delay_ms: u64,

    /// Upstream connect timeout, in milliseconds
    #[arg(
        long,
        env = "SLI_CONNECT_TIMEOUT_MS",
        default_value_t = 10_000,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub connect_timeout_ms: u64,

    /// Which IP address family to try first
    #[arg(long, env = "SLI_IP_PREFERENCE", value_enum, default_value_t = IpPreference::Ipv4First)]
    pub ip_preference: IpPreference,

    /// Log level: off, error, warn, info, debug or trace
    #[arg(long, env = "SLI_LOG_LEVEL", default_value_t = LevelFilter::INFO)]
    pub log_level: LevelFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SplitMode {
    /// Two TLS records, split inside the SNI hostname
    Record,
    /// Two TCP segments, with the TLS bytes unchanged
    Tcp,
    /// Forward the ClientHello as is
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IpPreference {
    Ipv4First,
    Ipv6First,
    Ipv4Only,
}

#[derive(Debug, Error)]
enum DohUrlError {
    #[error("invalid DoH URL: {0}")]
    Invalid(String),
    #[error("DoH URL must use https")]
    NotHttps,
}

fn parse_doh_url(value: &str) -> Result<Url, DohUrlError> {
    let url = Url::parse(value).map_err(|error| DohUrlError::Invalid(error.to_string()))?;
    if url.scheme() != "https" {
        return Err(DohUrlError::NotHttps);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, error::ErrorKind};

    use super::*;

    fn parse(args: &[&str]) -> Result<Config, clap::Error> {
        // Ambient SLI_* variables must not influence the tests.
        let command = Config::command().mut_args(|arg| arg.env(None::<&str>));
        let argv = std::iter::once("sli-proxy").chain(args.iter().copied());
        let matches = command.try_get_matches_from(argv)?;
        <Config as clap::FromArgMatches>::from_arg_matches(&matches)
    }

    #[test]
    fn command_definition_is_valid() {
        Config::command().debug_assert();
    }

    #[test]
    fn uses_documented_defaults() {
        let config = parse(&[]).unwrap();

        assert_eq!(config.listen, "127.0.0.1:8118".parse().unwrap());
        assert_eq!(config.doh_url.as_str(), "https://1.1.1.1/dns-query");
        assert_eq!(config.doh_ip, None);
        assert_eq!(config.split_mode, SplitMode::Record);
        assert_eq!(config.split_pos, None);
        assert_eq!(config.split_delay_ms, 0);
        assert_eq!(config.connect_timeout_ms, 10_000);
        assert_eq!(config.ip_preference, IpPreference::Ipv4First);
        assert_eq!(config.log_level, LevelFilter::INFO);
    }

    #[test]
    fn cli_flags_override_defaults() {
        let config = parse(&[
            "--listen=[::1]:9000",
            "--doh-url=https://dns.google/dns-query",
            "--doh-ip=8.8.8.8",
            "--split-mode=tcp",
            "--split-pos=7",
            "--split-delay-ms=25",
            "--connect-timeout-ms=500",
            "--ip-preference=ipv4-only",
            "--log-level=debug",
        ])
        .unwrap();

        assert_eq!(config.listen, "[::1]:9000".parse().unwrap());
        assert_eq!(config.doh_url.as_str(), "https://dns.google/dns-query");
        assert_eq!(config.doh_ip, Some("8.8.8.8".parse().unwrap()));
        assert_eq!(config.split_mode, SplitMode::Tcp);
        assert_eq!(config.split_pos, Some(7));
        assert_eq!(config.split_delay_ms, 25);
        assert_eq!(config.connect_timeout_ms, 500);
        assert_eq!(config.ip_preference, IpPreference::Ipv4Only);
        assert_eq!(config.log_level, LevelFilter::DEBUG);
    }

    #[test]
    fn rejects_invalid_values() {
        for arg in [
            "--listen=localhost",
            "--doh-url=not a url",
            "--doh-url=http://1.1.1.1/dns-query",
            "--doh-ip=dns.google",
            "--split-mode=bogus",
            "--split-pos=-1",
            "--split-delay-ms=soon",
            "--connect-timeout-ms=0",
            "--ip-preference=ipv6-only",
            "--log-level=loud",
        ] {
            let kind = parse(&[arg]).unwrap_err().kind();
            assert!(
                matches!(kind, ErrorKind::InvalidValue | ErrorKind::ValueValidation),
                "{arg}: {kind:?}"
            );
        }
    }

    #[test]
    fn every_option_has_a_matching_env_var() {
        let command = Config::command();
        let options: Vec<_> = command.get_arguments().collect();

        assert_eq!(options.len(), 9);
        for option in options {
            let id = option.get_id().as_str();
            let expected = format!("SLI_{}", id.to_uppercase());
            assert_eq!(option.get_env(), Some(expected.as_ref()), "{id}");
        }
    }
}
