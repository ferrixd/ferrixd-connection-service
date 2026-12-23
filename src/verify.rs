//! Checking that a listed address belongs to the server that listed it:
//! connect to it and have it sign a random value.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::WebPkiServerVerifier;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tracing::{debug, error, info};

use crate::address::{is_public, network, split_host_port};
use crate::config::Verify;
use crate::limits::Limiter;
use crate::report::{Key, hex, proof_text};
use crate::store::{Entry, Store};
use crate::{HOUR, MINUTE};

/// So many addresses are checked at a time.
const PARALLEL: usize = 8;
/// So much is read of an answer.
const MAX_ANSWER: u64 = 8 * 1024;

/// Checks the addresses of listings when they are due.
#[derive(Debug)]
pub struct Verifier {
    config: Verify,
    roots: Arc<WebPkiServerVerifier>,
    targets: Limiter<IpAddr>,
}

impl Verifier {
    pub fn new(config: Verify) -> anyhow::Result<Self> {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Ok(Self {
            targets: Limiter::new(config.per_target_hour, HOUR),
            roots: WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()?,
            config,
        })
    }

    /// Check what is due, at once when `wake` says so and every few seconds.
    pub async fn run(self: Arc<Self>, store: Arc<Store>, wake: Arc<tokio::sync::Notify>) {
        loop {
            match self.round(&store, crate::now()).await {
                Ok(0) => {
                    tokio::select! {
                        () = wake.notified() => {}
                        () = tokio::time::sleep(Duration::from_secs(20)) => {}
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    error!(err = %format!("{err:#}"), "checking listings failed");
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            }
        }
    }

    /// Check up to [`PARALLEL`] listings, and return how many were due.
    pub async fn round(self: &Arc<Self>, store: &Arc<Store>, now: i64) -> anyhow::Result<usize> {
        self.targets.purge(now);
        let due = store.due(now, PARALLEL)?;
        let count = due.len();
        let mut checks = JoinSet::new();
        for entry in due {
            let this = self.clone();
            checks.spawn(async move {
                let limit = Duration::from_secs(this.config.timeout_secs);
                let result = tokio::time::timeout(limit, this.check(&entry, now)).await;
                (
                    entry,
                    result.unwrap_or(Err(Failure::Problem("no proof in time".to_owned()))),
                )
            });
        }
        while let Some(done) = checks.join_next().await {
            let (entry, result) = done?;
            let result = match result {
                Err(Failure::TooOften) => {
                    store.postpone(&entry.instance, now + 10 * MINUTE)?;
                    continue;
                }
                Err(Failure::Problem(problem)) => Err(problem),
                Ok(trusted) => Ok(trusted),
            };
            match &result {
                Ok(_) if entry.proven.is_none() => {
                    info!(instance = entry.instance, "listing verified")
                }
                Ok(_) => {}
                Err(problem) => debug!(instance = entry.instance, problem, "listing not verified"),
            }
            store.checked(&entry, &result, now)?;
        }
        Ok(count)
    }

    /// Have the address of `entry` prove that it holds the key. Returns
    /// whether its certificate is a trusted one (`None` without TLS).
    async fn check(&self, entry: &Entry, now: i64) -> Result<Option<bool>, Failure> {
        let address = &entry.listing.address;
        let (host, port) = split_host_port(address).ok_or("not a host and port")?;
        let mut stream = None;
        for ip in self.resolve(host, port).await? {
            // The name was resolved here, and the checked address is used:
            // another lookup could give another answer.
            if !self.targets.allow(network(ip, 32, 64), now) {
                return Err(Failure::TooOften);
            }
            if let Ok(connected) = TcpStream::connect((ip, port)).await {
                stream = Some(connected);
                break;
            }
        }
        let stream = stream.ok_or("no connection")?;
        let nonce = nonce()?;
        if !entry.listing.tls {
            let proof = ask(stream, &nonce).await?;
            return proves(&proof, entry, &nonce, address).map(|()| None);
        }
        let trusted = Arc::new(AtomicBool::new(false));
        let verifier = NotingVerifier {
            roots: self.roots.clone(),
            trusted: trusted.clone(),
        };
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
        let name = ServerName::try_from(host.trim_end_matches('.').to_owned())
            .map_err(|_| "not a name for TLS")?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
            .map_err(|_| "the TLS handshake failed")?;
        let proof = ask(stream, &nonce).await?;
        proves(&proof, entry, &nonce, address).map(|()| Some(trusted.load(Ordering::Relaxed)))
    }

    /// Up to three public addresses of `host`.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, Failure> {
        if let Some(ip) = self.config.hosts.get(&host.to_ascii_lowercase()) {
            return Ok(vec![*ip]);
        }
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| "the name does not resolve")?
            .collect();
        let mut public: Vec<IpAddr> = found
            .iter()
            .map(SocketAddr::ip)
            .filter(|ip| is_public(*ip))
            .collect();
        public.truncate(3);
        if public.is_empty() {
            return Err("the name does not lead to a public address".into());
        }
        Ok(public)
    }
}

#[derive(Debug)]
enum Failure {
    /// Too many connections to this address lately.
    TooOften,
    Problem(String),
}

impl From<&str> for Failure {
    fn from(problem: &str) -> Self {
        Self::Problem(problem.to_owned())
    }
}

impl From<String> for Failure {
    fn from(problem: String) -> Self {
        Self::Problem(problem)
    }
}

/// 32 random letters and digits.
fn nonce() -> Result<String, Failure> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "no random numbers")?;
    Ok(hex(&bytes))
}

/// Send the challenge, and return the parameters of the proof.
async fn ask(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    nonce: &str,
) -> Result<Vec<String>, Failure> {
    let lost = |_| Failure::from("the connection was lost");
    let mut stream = BufReader::new(stream);
    stream
        .write_all(format!("LISTING CHALLENGE {nonce}\r\n").as_bytes())
        .await
        .map_err(lost)?;
    stream.flush().await.map_err(lost)?;
    let mut lines = stream.take(MAX_ANSWER);
    let mut line = Vec::new();
    loop {
        line.clear();
        if lines.read_until(b'\n', &mut line).await.map_err(lost)? == 0 {
            return Err("closed without a proof".into());
        }
        let text = String::from_utf8_lossy(&line);
        let mut words = text.split_ascii_whitespace();
        if words.next().is_some_and(|w| w.starts_with(':'))
            && words.next() == Some("LISTING")
            && words.next() == Some("PROOF")
        {
            return Ok(words
                .map(|w| w.trim_start_matches(':').to_owned())
                .collect());
        }
    }
}

/// `<instance> <public key> <signature>` has to be from the key of the listing,
/// about this nonce and this address.
fn proves(proof: &[String], entry: &Entry, nonce: &str, address: &str) -> Result<(), Failure> {
    let [instance, key, signature] = proof else {
        return Err("the proof is incomplete".into());
    };
    if *instance != entry.instance || *key != B64.encode(entry.key.bytes()) {
        return Err("another server answers there".into());
    }
    if !Key::from_base64(key)
        .is_some_and(|key| key.verifies(&proof_text(nonce, address), signature))
    {
        return Err("the signature of the proof is wrong".into());
    }
    Ok(())
}

/// Takes any certificate, since the signed proof says who answers, but notes
/// whether clients would trust it.
#[derive(Debug)]
struct NotingVerifier {
    roots: Arc<WebPkiServerVerifier>,
    trusted: Arc<AtomicBool>,
}

impl ServerCertVerifier for NotingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let result = self.roots.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        self.trusted.store(result.is_ok(), Ordering::Relaxed);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.roots.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.roots.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.roots.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn names_that_lead_inside_are_refused() {
        let verifier = Verifier::new(Verify::default()).unwrap();
        for host in [
            "localhost",
            "127.0.0.1",
            "10.0.0.1",
            "::1",
            "::ffff:192.168.0.1",
        ] {
            let Err(Failure::Problem(problem)) = verifier.resolve(host, 6697).await else {
                panic!("{host}");
            };
            assert!(problem.ends_with("public address"), "{host}: {problem}");
        }
        assert_eq!(verifier.resolve("1.1.1.1", 1).await.unwrap().len(), 1);
    }
}
