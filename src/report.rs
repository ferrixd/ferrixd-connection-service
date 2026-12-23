//! What servers send: the signature and the two bodies.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

use crate::MINUTE;
use crate::address::{is_public, split_host_port};

/// The largest body a service has to take.
pub const MAX_BODY: usize = 16 * 1024;
/// How far the clock of a server may differ.
pub const CLOCK_SKEW: i64 = 5 * MINUTE;

#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The public key of a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key(Vec<u8>);

impl Key {
    #[must_use]
    pub fn from_base64(text: &str) -> Option<Self> {
        let bytes = B64.decode(text.trim()).ok()?;
        (bytes.len() == 32).then_some(Self(bytes))
    }

    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The first 16 bytes of its SHA-256, in hex.
    #[must_use]
    pub fn instance(&self) -> String {
        hex(&digest(&SHA256, &self.0).as_ref()[..16])
    }

    /// Whether `signature` (base64) over `text` is from this key.
    #[must_use]
    pub fn verifies(&self, text: &str, signature: &str) -> bool {
        B64.decode(signature.trim()).is_ok_and(|signature| {
            UnparsedPublicKey::new(&ED25519, &self.0)
                .verify(text.as_bytes(), &signature)
                .is_ok()
        })
    }
}

/// The text the signature of a request covers.
#[must_use]
pub fn signed_text(method: &str, path: &str, timestamp: &str, body: &[u8]) -> String {
    let body = hex(digest(&SHA256, body).as_ref());
    format!("ferrixd-report-v1\n{method}\n{path}\n{timestamp}\n{body}")
}

/// The text the proof of a listed server covers.
#[must_use]
pub fn proof_text(nonce: &str, address: &str) -> String {
    format!("ferrixd-listing-proof-v1\n{nonce}\n{address}")
}

/// `POST /v1/heartbeat`. Unknown fields are ignored, and not stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    #[serde(skip_serializing, default)]
    pub protocol: u32,
    #[serde(skip_serializing, default)]
    pub instance: String,
    pub version: String,
    pub plugin_abi: u32,
    pub os: String,
    pub uptime: String,
    pub users: String,
    pub channels: String,
    pub features: Vec<String>,
}

pub const COUNTS: [&str; 7] = [
    "0",
    "1-9",
    "10-49",
    "50-199",
    "200-999",
    "1000-4999",
    "5000+",
];
pub const UPTIMES: [&str; 4] = ["<1d", "1-6d", "7-29d", "30d+"];

/// `PUT /v1/listing`: everything in it is published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    #[serde(skip_serializing, default)]
    pub protocol: u32,
    #[serde(skip_serializing, default)]
    pub instance: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub address: String,
    pub tls: bool,
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub contact: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

type Checked = Result<(), &'static str>;

fn check(ok: bool, problem: &'static str) -> Checked {
    if ok { Ok(()) } else { Err(problem) }
}

fn word(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn check_identity(protocol: u32, instance: &str, key: &Key) -> Checked {
    check(protocol == 1, "`protocol` has to be 1")?;
    check(
        instance == key.instance(),
        "`instance` does not belong to the key",
    )
}

impl Heartbeat {
    pub fn check(&self, key: &Key) -> Checked {
        check_identity(self.protocol, &self.instance, key)?;
        let version = |v: &str| {
            (1..=64).contains(&v.len())
                && v.starts_with(|c: char| c.is_ascii_digit())
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
        };
        check(version(&self.version), "`version` is not a version")?;
        check(word(&self.os, 24), "`os` is not a name")?;
        check(
            UPTIMES.contains(&self.uptime.as_str()),
            "`uptime` is not one of the ranges",
        )?;
        check(
            COUNTS.contains(&self.users.as_str()) && COUNTS.contains(&self.channels.as_str()),
            "`users` or `channels` is not one of the ranges",
        )?;
        check(
            self.features.len() <= 16 && self.features.iter().all(|f| word(f, 24)),
            "`features` has more than 16 entries, or one that is not a name",
        )
    }
}

impl Listing {
    pub fn check(&self, key: &Key) -> Checked {
        check_identity(self.protocol, &self.instance, key)?;
        let fits = |text: &str, max: usize| {
            text.chars().count() <= max && !text.chars().any(char::is_control)
        };
        check(
            !self.name.trim().is_empty() && fits(&self.name, 64),
            "`name` has to have 1 to 64 characters",
        )?;
        check(
            fits(&self.description, 300),
            "`description` may have 300 characters",
        )?;
        check(self.address.len() <= 260, "`address` is too long")?;
        let (host, _) = split_host_port(&self.address).ok_or("`address` is not host:port")?;
        check(
            host.parse().map_or(
                !host.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
                is_public,
            ),
            "`address` is not public",
        )?;
        let website = |url: &str| {
            url.strip_prefix("https://")
                .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
                && fits(url, 200)
                && !url.contains([' ', '"', '\'', '<', '>', '\\', '`'])
        };
        check(
            self.website.as_deref().is_none_or(website),
            "`website` has to be an https:// address with 200 characters at most",
        )?;
        check(
            self.contact.as_deref().is_none_or(|c| fits(c, 200)),
            "`contact` may have 200 characters",
        )?;
        check(
            self.tags.len() <= 8 && self.tags.iter().all(|t| word(t, 24)),
            "`tags`: 8 at most, of lower-case letters, digits and `-`",
        )
    }

    /// A checksum of what is shown, to notice changes after a review.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let shown = serde_json::to_vec(self).unwrap_or_default();
        hex(digest(&SHA256, &shown).as_ref())
    }

    #[must_use]
    pub fn host(&self) -> String {
        split_host_port(&self.address)
            .map_or("", |(host, _)| host)
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn key() -> Key {
        Key::from_bytes(vec![7; 32])
    }

    fn listing(change: Value) -> Result<(), &'static str> {
        let mut body = json!({
            "protocol": 1, "instance": key().instance(), "name": "ExampleNet",
            "description": "", "address": "irc.example.org:6697", "tls": true,
            "website": null, "contact": null, "tags": [], "added_later": 1,
        });
        body.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        serde_json::from_value::<Listing>(body)
            .map_err(|_| "type")?
            .check(&key())
    }

    #[test]
    fn listings_keep_the_documented_limits() {
        for good in [
            json!({}),
            json!({"name": "ä".repeat(64), "description": "ß".repeat(300)}),
            json!({"address": "[2a00:1450::1]:6697", "tls": false}),
            json!({"website": "https://example.org/x?y=1", "contact": "#help", "tags": vec!["a-1"; 8]}),
        ] {
            assert_eq!(listing(good.clone()), Ok(()), "{good}");
        }
        for bad in [
            json!({"protocol": 2}),
            json!({"instance": "0".repeat(32)}),
            json!({"name": " "}),
            json!({"name": "x".repeat(65)}),
            json!({"name": "a\nb"}),
            json!({"description": "x".repeat(301)}),
            json!({"address": "irc.example.org"}),
            json!({"address": "127.0.0.1:6667"}),
            json!({"address": "10.0.0.1:6667"}),
            json!({"address": "[::1]:6667"}),
            json!({"address": "localhost:6667"}),
            json!({"address": "Localhost.:6667"}),
            json!({"address": "a@b:6667"}),
            json!({"website": "http://example.org"}),
            json!({"website": "javascript:alert(1)"}),
            json!({"website": "https://"}),
            json!({"website": "https://a\" onclick=\"x"}),
            json!({"contact": "x".repeat(201)}),
            json!({"tags": ["Upper"]}),
            json!({"tags": vec!["a"; 9]}),
            json!({"tags": [""]}),
        ] {
            assert!(listing(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn heartbeats_hold_ranges_and_names_only() {
        let beat = |change: Value| {
            let mut body = json!({
                "protocol": 1, "instance": key().instance(), "version": "1.15.0", "plugin_abi": 4,
                "os": "linux", "uptime": "7-29d", "users": "10-49", "channels": "5000+",
                "features": ["federation"],
            });
            body.as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            serde_json::from_value::<Heartbeat>(body)
                .map_err(|_| "type")?
                .check(&key())
        };
        assert_eq!(beat(json!({})), Ok(()));
        assert_eq!(
            beat(json!({"version": "1.16.0-rc.1+x", "features": []})),
            Ok(())
        );
        for bad in [
            json!({"users": "12"}),
            json!({"uptime": "3d"}),
            json!({"version": "<b>"}),
            json!({"os": "Linux Host"}),
            json!({"features": vec!["a"; 17]}),
            json!({"plugin_abi": -1}),
        ] {
            assert!(beat(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_fingerprint_is_about_what_is_shown() {
        let listing: Listing =
            serde_json::from_value(json!({"name": "a", "address": "A.example.:1", "tls": true}))
                .unwrap();
        let mut other = Listing {
            instance: "x".into(),
            protocol: 1,
            ..listing.clone()
        };
        assert_eq!(listing.fingerprint(), other.fingerprint());
        other.contact = Some("c".into());
        assert_ne!(listing.fingerprint(), other.fingerprint());
        assert_eq!(listing.host(), "a.example");
    }
}
