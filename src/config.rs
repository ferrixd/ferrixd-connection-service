//! The configuration file.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

/// What the service answers, below the path of `public_url` and without it.
pub const ROUTES: [&str; 9] = [
    "/",
    "/stats",
    "/privacy",
    "/style.css",
    "/health",
    "/v1/heartbeat",
    "/v1/listing",
    "/v1/listings",
    "/v1/stats",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// What operators set as `[reporting] url`. Its path is part of what
    /// they sign.
    pub public_url: String,
    /// Where to listen. Plain HTTP, for a reverse proxy with TLS.
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// The SQLite file.
    pub database: PathBuf,
    /// Who runs the service and how to reach them; both are published.
    pub operator: String,
    pub contact: String,
    /// More paragraphs for the privacy page, such as the legal basis.
    #[serde(default)]
    pub privacy_note: String,
    /// Whether a person approves listings before they are shown.
    #[serde(default = "default_true")]
    pub review: bool,
    /// Proxies whose `X-Forwarded-For` is believed.
    #[serde(default = "loopback")]
    pub trusted_proxies: Vec<IpAddr>,
    /// The environment variable with the accepted tokens, separated by
    /// commas. Without it, anyone may report.
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub verify: Verify,
}

/// `[limits]`: they are counted in memory only.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Reports from one address (IPv6: one /64) per hour.
    pub per_address_hour: u32,
    /// Reports signed with one key per hour.
    pub per_key_hour: u32,
    /// Keys never seen before from one network (/24 or /48) per day.
    pub new_keys_per_network_day: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_address_hour: 120,
            per_key_hour: 30,
            new_keys_per_network_day: 10,
        }
    }
}

/// `[verify]`: how the addresses of listings are checked.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Verify {
    /// Seconds for connecting, the TLS handshake and the answer together.
    pub timeout_secs: u64,
    /// Connections to one address per hour, whoever asked for them.
    pub per_target_hour: u32,
    /// Names that lead to a fixed address, which may be a private one. For
    /// tests.
    pub hosts: BTreeMap<String, IpAddr>,
}

impl Default for Verify {
    fn default() -> Self {
        Self {
            timeout_secs: 10,
            per_target_hour: 12,
            hosts: BTreeMap::new(),
        }
    }
}

fn default_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 8080))
}

fn default_true() -> bool {
    true
}

fn loopback() -> Vec<IpAddr> {
    vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut config: Self = toml::from_str(text)?;
        config
            .public_url
            .truncate(config.public_url.trim_end_matches('/').len());
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        let rest = self
            .public_url
            .strip_prefix("https://")
            .or_else(|| self.public_url.strip_prefix("http://"));
        ensure!(
            rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/')),
            "public_url has to be like https://directory.example"
        );
        ensure!(
            !self.public_url.contains(['?', '#', ' ', '"', '<', '>']),
            "public_url may have a path, but no query or fragment"
        );
        let base = self.base_path();
        ensure!(
            !base.contains(['{', '}', '*']),
            "the path of public_url may not contain braces or asterisks"
        );
        // With a proxy that cuts the path off, nobody could tell the two apart.
        let overlap = ROUTES
            .iter()
            .find(|route| **route == base || ROUTES.iter().any(|r| **route == format!("{base}{r}")))
            .filter(|_| !base.is_empty());
        if let Some(route) = overlap {
            bail!("public_url cannot have the path {base}: the service itself uses {route}");
        }
        ensure!(
            !self.operator.trim().is_empty() && !self.contact.trim().is_empty(),
            "operator and contact are needed: people have to know who runs the service"
        );
        ensure!(
            self.limits.per_address_hour > 0
                && self.limits.per_key_hour > 0
                && self.limits.new_keys_per_network_day > 0
                && self.verify.per_target_hour > 0,
            "a limit of 0 would refuse everything"
        );
        ensure!(
            (1..=60).contains(&self.verify.timeout_secs),
            "[verify] timeout_secs has to be between 1 and 60"
        );
        Ok(())
    }

    /// The path of `public_url`: empty, or like `/directory`.
    #[must_use]
    pub fn base_path(&self) -> &str {
        let authority = self.public_url.find("://").map_or(0, |i| i + 3);
        self.public_url[authority..]
            .find('/')
            .map_or("", |i| &self.public_url[authority + i..])
    }

    /// The accepted tokens; `None` if none is needed.
    pub fn tokens(&self) -> Result<Option<Vec<String>>> {
        let Some(name) = &self.token_env else {
            return Ok(None);
        };
        let value = std::env::var(name).with_context(|| format!("token_env: ${name}"))?;
        let tokens: Vec<String> = value
            .split(',')
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();
        ensure!(!tokens.is_empty(), "token_env: ${name} is empty");
        Ok(Some(tokens))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAST: &str = "database = \"x\"\noperator = \"A\"\ncontact = \"b\"\n";

    fn with(url: &str) -> Result<Config> {
        Config::parse(&format!("public_url = \"{url}\"\n{LEAST}"))
    }

    #[test]
    fn the_base_path_is_that_of_the_public_url() {
        for (url, base) in [
            ("https://d.example", ""),
            ("https://d.example/", ""),
            ("https://d.example/irc/list/", "/irc/list"),
            ("http://127.0.0.1:8080", ""),
        ] {
            assert_eq!(with(url).unwrap().base_path(), base, "{url}");
        }
    }

    #[test]
    fn mistakes_are_reported() {
        for url in [
            "",
            "d.example",
            "ftp://d.example",
            "https:///x",
            "https://d.example/?a",
        ] {
            assert!(with(url).is_err(), "{url}");
        }
        assert!(Config::parse("public_url = \"https://d.example\"").is_err());
        let typo = format!("public_url = \"https://d.example\"\nreviews = true\n{LEAST}");
        assert!(Config::parse(&typo).is_err());
    }

    #[test]
    fn the_example_is_valid() {
        Config::parse(include_str!("../deploy/directory.toml")).unwrap();
    }
}
