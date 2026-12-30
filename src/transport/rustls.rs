//! rustls + reqwest transport for macOS and Linux.
//!
//! * Client certificate: a resolver that always returns the one identity
//!   chosen by [`crate::cert::select`]; its key signs through the keystore
//!   ([`super::signing`]).
//! * Server verification:
//!   * `verify: true`: `rustls-platform-verifier` (SecTrust on macOS, the
//!     system CA bundle + webpki on Linux), or the CA certificate(s) in
//!     sapcli's `ssl_server_cert`, which replace the system trust store
//!     exactly like sapcli itself uses them;
//!   * `verify: false`: no chain, name or date checks, but the handshake
//!     signature is still verified.
//! * Redirects are followed only within the origin of the request; see
//!   [`redirect_policy`].
//! * `SSLKEYLOGFILE` is honoured, so a failing handshake can be inspected in
//!   Wireshark.
//! * Login stages ([`crate::progress`]) come from the hooks the request runs
//!   through: the DNS resolver, the server certificate verifier, the client
//!   certificate resolver and the signer. A failure none of them saw is
//!   attributed by [`failed_stage`].
//!
//! Limitation: rustls supports neither TLS 1.2 renegotiation nor TLS 1.3
//! post-handshake authentication. The server must request the client
//! certificate in the initial handshake (check S2 in `cross-platform-support.md`,
//! section 12.1; the README's Troubleshooting has the command).

use std::error::Error as StdError;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::ResolvesClientCert;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, KeyLogFile, RootCertStore,
    SignatureScheme,
};
use x509_parser::prelude::FromDer;

use hyper_util::client::proxy::matcher::Matcher;

use crate::progress::{Progress, Stage};
use crate::session::{HttpRequest, HttpResponse, Method};
use crate::transport::signing::ReportingSigningKey;

/// Total time for one request. Generous on purpose: a keychain or PIN prompt
/// can pop up in the middle of the TLS handshake.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// As many redirects as reqwest's default policy follows.
const MAX_REDIRECTS: usize = 10;

/// The certificate chain and the signing key to authenticate with.
pub struct ClientIdentity {
    /// DER certificates, leaf first, then intermediates (no root).
    pub chain: Vec<CertificateDer<'static>>,
    /// Signs through the keystore; see [`super::signing::KeystoreSigningKey`].
    pub key: Arc<dyn SigningKey>,
}

/// Which proxy settings a request follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxySettings {
    /// The environment (`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`) and on macOS
    /// the system settings, as reqwest reads them. What the plugin uses.
    System,
    /// None: connect directly, whatever the environment says. For tests,
    /// which must not depend on the proxy of the machine they run on.
    Direct,
}

/// Send `req` authenticated as `id` and collect the `Set-Cookie` headers.
/// The stages are reported to `progress`; on an error, the one that failed.
pub fn fetch_set_cookies(
    id: ClientIdentity,
    req: &HttpRequest,
    progress: &Arc<dyn Progress>,
) -> Result<HttpResponse> {
    fetch_set_cookies_with(id, req, progress, ProxySettings::System)
}

/// [`fetch_set_cookies`] with the proxy settings to follow.
pub fn fetch_set_cookies_with(
    id: ClientIdentity,
    req: &HttpRequest,
    progress: &Arc<dyn Progress>,
    proxies: ProxySettings,
) -> Result<HttpResponse> {
    let tracker = Arc::new(Tracker::new(Arc::clone(progress)));
    let id = ClientIdentity {
        chain: id.chain,
        key: Arc::new(ReportingSigningKey::new(
            id.key,
            Arc::clone(&tracker) as Arc<dyn Progress>,
        )),
    };
    let resolver = Arc::new(FixedClientCert::new(id, Arc::clone(&tracker)));
    let config = client_config(resolver, &tracker, req)
        .inspect_err(|err| tracker.fail(Stage::ServerCert, &format!("{err:#}")))?;

    let proxy = match proxies {
        ProxySettings::System => report_proxy(tracker.as_ref(), &Matcher::from_system(), &req.url),
        ProxySettings::Direct => false,
    };
    if !proxy {
        report_ip_literal(tracker.as_ref(), &req.url);
    }

    let mut client = reqwest::Client::builder();
    if proxies == ProxySettings::Direct {
        client = client.no_proxy();
    }
    let client = client
        .tls_backend_preconfigured(config)
        .user_agent(concat!(
            "sap-http-session-initializer/",
            env!("CARGO_PKG_VERSION")
        ))
        .timeout(REQUEST_TIMEOUT)
        .redirect(redirect_policy())
        .dns_resolver(ReportingResolver(Arc::clone(&tracker)))
        .build()
        .context("cannot create the HTTP client")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;

    let result = runtime.block_on(async {
        let method = match req.method {
            Method::Get => reqwest::Method::GET,
            Method::Head => reqwest::Method::HEAD,
        };
        let mut builder = client.request(method, &req.url);
        if let Some(auth) = &req.authorization {
            let mut value = reqwest::header::HeaderValue::from_str(auth)
                .context("the `auth` parameter is not a valid HTTP header value")?;
            value.set_sensitive(true);
            builder = builder.header(reqwest::header::AUTHORIZATION, value);
        }
        let response = match builder.send().await {
            Ok(response) => response,
            Err(err) => {
                tracker.report_error(&err, req);
                return Err(anyhow!(err));
            }
        };
        tracker.ok(
            Stage::RequestSent,
            &format!("{} {}", req.method.as_str(), req.url),
        );
        let set_cookies = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect();
        Ok::<_, anyhow::Error>(HttpResponse {
            status: response.status().as_u16(),
            set_cookies,
        })
    });

    // Not judged by `result`: a server that asks late (renegotiation) often
    // closes the connection when the client cannot answer, so the request
    // fails exactly when this hint matters.
    if tracker.skipped_client_auth() {
        eprintln!(
            "warning: the server did not request a client certificate during the TLS \
             handshake. If it asks for one later (TLS 1.2 renegotiation or TLS 1.3 \
             post-handshake authentication), this build cannot answer. See Troubleshooting \
             in the README (check S2)."
        );
    }
    result.with_context(|| format!("{} {} failed", req.method.as_str(), req.url))
}

/// Report the proxy `proxies` choose for `url`, without its user name and
/// password. Returns whether the request goes through one.
///
/// `proxies` is [`Matcher::from_system`] in production: the matcher reqwest
/// itself builds, so `ALL_PROXY` and the `NO_PROXY` bypass rules (and on
/// macOS the system settings) count exactly as they do for the request.
fn report_proxy(progress: &dyn Progress, proxies: &Matcher, url: &str) -> bool {
    let Ok(uri) = url.parse::<http::Uri>() else {
        return false;
    };
    let Some(proxy) = proxies.intercept(&uri) else {
        return false;
    };
    progress.ok(Stage::Proxy, &redact_proxy(&proxy.uri().to_string()));
    true
}

/// A proxy URL without credentials; reqwest also accepts it without a scheme.
fn redact_proxy(value: &str) -> String {
    let parsed = if value.contains("://") {
        reqwest::Url::parse(value).ok()
    } else {
        reqwest::Url::parse(&format!("http://{value}")).ok()
    };
    match parsed.filter(|url| url.has_host()) {
        Some(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.as_str().trim_end_matches('/').to_string()
        }
        None => "<unparsable, not shown>".to_string(),
    }
}

/// reqwest does not resolve an IP address, so the resolver never reports
/// one; say so instead.
fn report_ip_literal(progress: &dyn Progress, url: &str) {
    let Some(host) = reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(String::from))
    else {
        return;
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<IpAddr>().is_ok() {
        progress.ok(
            Stage::Dns,
            &format!("{bare} (an IP address, nothing to resolve)"),
        );
    }
}

/// Which stage a failed request failed in, when no hook along the way has
/// reported it: before the TLS handshake began and without a TLS error, it
/// is the TCP connection (refused, unreachable, timed out); before the server
/// certificate was verified, the handshake; after it, the request itself (a
/// TLS alert there usually means the server rejected the client certificate).
fn failed_stage(err: &(dyn StdError + 'static), tls_started: bool, server_verified: bool) -> Stage {
    if !tls_started && find_tls_error(err).is_none() {
        Stage::Tcp
    } else if !server_verified {
        Stage::Handshake
    } else {
        Stage::RequestSent
    }
}

/// The rustls error in `err`'s source chain. tokio-rustls wraps it in an
/// `io::Error`, whose `source()` skips it, hence `get_ref`.
fn find_tls_error<'a>(err: &'a (dyn StdError + 'static)) -> Option<&'a rustls::Error> {
    let mut next = Some(err);
    while let Some(err) = next {
        if let Some(tls) = err.downcast_ref::<rustls::Error>() {
            return Some(tls);
        }
        if let Some(tls) = err
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            return Some(tls);
        }
        next = err.source();
    }
    None
}

/// The innermost message of `err`: the actual cause, without the wrappers
/// that repeat the URL.
fn root_cause(err: &(dyn StdError + 'static)) -> String {
    if let Some(tls) = find_tls_error(err) {
        return tls.to_string();
    }
    let mut last = err;
    while let Some(next) = last.source() {
        last = next;
    }
    last.to_string()
}

/// Follow redirects only within the origin (scheme, host, port) of the
/// request.
///
/// The client certificate belongs to the whole client, not to one request, so
/// following a redirect to another origin would offer it to a server the user
/// did not configure. reqwest drops the `Authorization` header there, but not
/// the certificate. That server's cookies would also be handed to sapcli as the
/// SAP system's.
fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        // `previous` starts with the URL of the request itself.
        let original = attempt.previous().first().map(|url| url.origin());
        let next = attempt.url().origin();
        if original.as_ref() != Some(&next) {
            let message = format!(
                "the server redirected to another origin, {}; not following it, so that \
                 the client certificate is not offered to a server you did not configure",
                next.ascii_serialization()
            );
            return attempt.error(message);
        }
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error(format!("more than {MAX_REDIRECTS} redirects"));
        }
        crate::verbose!(
            "Following the {} redirect to {}",
            attempt.status(),
            attempt.url().path()
        );
        attempt.follow()
    })
}

/// The rustls configuration for `req`, authenticating with `client_cert` and
/// recording the handshake in `tracker`.
fn client_config(
    client_cert: Arc<FixedClientCert>,
    tracker: &Arc<Tracker>,
    req: &HttpRequest,
) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier: Arc<dyn ServerCertVerifier> = if !req.verify_tls {
        crate::verbose!("Server certificate verification is disabled (verify: false)");
        Arc::new(NoServerVerification(
            provider.signature_verification_algorithms,
        ))
    } else if let Some(ca_file) = &req.ssl_server_cert {
        crate::verbose!(
            "Verifying the server with the CA certificate(s) in {}",
            ca_file.display()
        );
        // What `with_root_certificates` builds: no revocation checks.
        WebPkiServerVerifier::builder_with_provider(
            Arc::new(load_roots(ca_file)?),
            Arc::clone(&provider),
        )
        .build()
        .context("cannot set up server certificate verification")?
    } else {
        Arc::new(
            rustls_platform_verifier::Verifier::new(Arc::clone(&provider))
                .context("cannot load the system trust store")?,
        )
    };

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("cannot configure TLS")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RecordingVerifier {
            inner: verifier,
            tracker: Arc::clone(tracker),
            verify_tls: req.verify_tls,
        }))
        .with_client_cert_resolver(client_cert);
    config.key_log = Arc::new(KeyLogFile::new());
    Ok(config)
}

/// Load CA certificates (PEM, or a single DER certificate) from `path`.
pub fn load_roots(path: &Path) -> Result<RootCertStore> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("cannot read ssl_server_cert {}", path.display()))?;
    let mut certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<_, _>>()
        .with_context(|| format!("cannot parse PEM in {}", path.display()))?;
    if certs.is_empty() {
        certs.push(CertificateDer::from(bytes));
    }
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        bail!(
            "no usable CA certificate in ssl_server_cert {}",
            path.display()
        );
    }
    Ok(roots)
}

/// How far the TLS handshake got, for the warning about a server that did not
/// ask for the client certificate (check S2) and for telling which stage a
/// failed request failed in. Forwards the stage events to the user's
/// [`Progress`], each success only once (a redirect may open another
/// connection), and remembers whether a failure was reported.
#[derive(Debug)]
struct Tracker {
    progress: Arc<dyn Progress>,
    /// The server certificate arrived and was accepted.
    server_verified: AtomicBool,
    /// The server asked for a client certificate.
    client_cert_requested: AtomicBool,
    /// The server certificate verifier ran, with whatever result.
    server_cert_seen: AtomicBool,
    /// A hook reported a failure already.
    failed: AtomicBool,
    reported: Mutex<Vec<Stage>>,
}

impl Tracker {
    fn new(progress: Arc<dyn Progress>) -> Self {
        Self {
            progress,
            server_verified: AtomicBool::new(false),
            client_cert_requested: AtomicBool::new(false),
            server_cert_seen: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            reported: Mutex::new(Vec::new()),
        }
    }

    /// The server did not ask for a client certificate in a handshake that got
    /// far enough to tell. rustls handles a CertificateRequest before it
    /// verifies the server certificate (TLS 1.3: CertificateRequest precedes
    /// Certificate; TLS 1.2: the certificate is verified at ServerHelloDone),
    /// so once the server is verified, a missing request is final. Without a
    /// verified server (DNS error, refused connection, untrusted certificate)
    /// there is nothing to judge.
    fn skipped_client_auth(&self) -> bool {
        self.server_verified.load(Ordering::Relaxed)
            && !self.client_cert_requested.load(Ordering::Relaxed)
    }

    /// Report the stage `err` failed in, unless a hook already reported it.
    fn report_error(&self, err: &reqwest::Error, req: &HttpRequest) {
        if self.failed.load(Ordering::Relaxed) {
            return;
        }
        let tls_started = self.server_cert_seen.load(Ordering::Relaxed)
            || self.client_cert_requested.load(Ordering::Relaxed);
        // A request reqwest could not even build (a malformed URL) never
        // reached the network.
        let stage = if err.is_builder() {
            Stage::Setup
        } else {
            failed_stage(
                err,
                tls_started,
                self.server_verified.load(Ordering::Relaxed),
            )
        };
        let cause = root_cause(err);
        let detail = if stage == Stage::RequestSent {
            format!("{} {}: {cause}", req.method.as_str(), req.url)
        } else {
            cause
        };
        self.fail(stage, &detail);
    }
}

impl Progress for Tracker {
    fn ok(&self, stage: Stage, detail: &str) {
        let mut reported = self.reported.lock().unwrap_or_else(|e| e.into_inner());
        if !reported.contains(&stage) {
            reported.push(stage);
            drop(reported);
            self.progress.ok(stage, detail);
        }
    }

    fn fail(&self, stage: Stage, detail: &str) {
        self.failed.store(true, Ordering::Relaxed);
        self.progress.fail(stage, detail);
    }
}

/// The real server certificate verifier, recording when it accepts the server.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    tracker: Arc<Tracker>,
    /// `false`: `inner` accepts anything, so say that nothing was checked.
    verify_tls: bool,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.tracker.server_cert_seen.store(true, Ordering::Relaxed);
        let verified = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .inspect_err(|err| self.tracker.fail(Stage::ServerCert, &err.to_string()))?;
        self.tracker.server_verified.store(true, Ordering::Relaxed);
        let mut detail = match crate::cert::parse(end_entity) {
            Ok(info) => format!("{} (issuer {})", info.subject, info.issuer),
            Err(_) => String::new(),
        };
        if !self.verify_tls {
            detail.push_str(if detail.is_empty() { "" } else { ", " });
            detail.push_str("NOT verified: verification is disabled");
        }
        self.tracker.ok(Stage::ServerCert, &detail);
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// Always offers the same identity, and records that the server asked.
#[derive(Debug)]
struct FixedClientCert {
    key: Arc<CertifiedKey>,
    tracker: Arc<Tracker>,
}

impl FixedClientCert {
    fn new(id: ClientIdentity, tracker: Arc<Tracker>) -> Self {
        Self {
            key: Arc::new(CertifiedKey::new(id.chain, id.key)),
            tracker,
        }
    }
}

impl ResolvesClientCert for FixedClientCert {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.tracker
            .client_cert_requested
            .store(true, Ordering::Relaxed);
        self.tracker.ok(Stage::ClientCertRequested, "");
        if crate::diag::verbose() {
            eprintln!(
                "Server requested a client certificate; accepted signature schemes: {sigschemes:?}"
            );
            if root_hint_subjects.is_empty() {
                eprintln!("Server sent no acceptable CA names");
            }
            for hint in root_hint_subjects {
                // Each hint is a DER-encoded X.501 Name.
                match x509_parser::x509::X509Name::from_der(hint) {
                    Ok((_, name)) => {
                        eprintln!("Acceptable CA: {}", crate::cert::format_name(&name))
                    }
                    Err(_) => eprintln!("Acceptable CA: <{} bytes, unparsable>", hint.len()),
                }
            }
        }
        Some(Arc::clone(&self.key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The system resolver (`getaddrinfo` on a blocking thread, as reqwest's
/// default resolver does), reporting what it finds. With a proxy, the name
/// resolved is the proxy's.
struct ReportingResolver(Arc<Tracker>);

impl reqwest::dns::Resolve for ReportingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let tracker = Arc::clone(&self.0);
        let host = name.as_str().to_string();
        Box::pin(async move {
            let lookup = host.clone();
            let found = tokio::task::spawn_blocking(move || {
                (lookup.as_str(), 0)
                    .to_socket_addrs()
                    .map(Iterator::collect::<Vec<SocketAddr>>)
            })
            .await
            .map_err(io::Error::other)
            .and_then(|result| result)
            .and_then(|addrs| {
                if addrs.is_empty() {
                    Err(io::Error::new(io::ErrorKind::NotFound, "no addresses"))
                } else {
                    Ok(addrs)
                }
            });
            match found {
                Ok(addrs) => {
                    let mut ips: Vec<String> = Vec::new();
                    for ip in addrs.iter().map(|addr| addr.ip().to_string()) {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                    tracker.ok(Stage::Dns, &format!("{host} -> {}", ips.join(", ")));
                    Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
                }
                Err(err) => {
                    tracker.fail(Stage::Dns, &format!("{host}: {err}"));
                    Err(err.into())
                }
            }
        })
    }
}

/// `verify: false`: accept any server certificate (chain, name, dates), but
/// still check that the server holds the key of the certificate it sent.
#[derive(Debug)]
struct NoServerVerification(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for NoServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_must_contain_a_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jakub-ca.pem");
        std::fs::write(&path, "Jakub's fantastic CA, but not a certificate").unwrap();
        assert!(load_roots(&path).is_err());
        assert!(load_roots(&dir.path().join("missing.pem")).is_err());

        let der = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/selection/client_auth.der"
        ))
        .unwrap();
        std::fs::write(&path, &der).unwrap();
        assert_eq!(load_roots(&path).unwrap().len(), 1);
    }

    /// An error with a source, like reqwest's wrappers.
    #[derive(Debug)]
    struct Wrapped(io::Error);

    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("error sending request for url (https://jakub.example.org/)")
        }
    }

    impl StdError for Wrapped {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn errors_are_attributed_to_their_stage() {
        let refused = Wrapped(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "Connection refused (os error 111)",
        ));
        assert_eq!(failed_stage(&refused, false, false), Stage::Tcp);
        assert_eq!(root_cause(&refused), "Connection refused (os error 111)");

        // tokio-rustls hands rustls errors up inside an io::Error.
        let alert = Wrapped(io::Error::other(rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure,
        )));
        assert_eq!(failed_stage(&alert, false, false), Stage::Handshake);
        assert_eq!(failed_stage(&alert, true, false), Stage::Handshake);
        assert_eq!(root_cause(&alert), "received fatal alert: HandshakeFailure");

        let rejected = Wrapped(io::Error::other(rustls::Error::AlertReceived(
            rustls::AlertDescription::BadCertificate,
        )));
        assert_eq!(failed_stage(&rejected, true, true), Stage::RequestSent);
        let closed = Wrapped(io::Error::from(io::ErrorKind::UnexpectedEof));
        assert_eq!(failed_stage(&closed, true, true), Stage::RequestSent);
    }

    #[test]
    fn the_proxy_reported_is_the_one_the_request_takes() {
        use crate::progress::RecordingProgress;
        const URL: &str = "https://cool-dev-abap.example.org:50001/sap/bc/adt/discovery";

        let report = |proxies: Matcher| {
            let progress = RecordingProgress::new();
            let proxy = report_proxy(&progress, &proxies, URL);
            (proxy, progress.events())
        };

        let (proxy, events) = report(
            Matcher::builder()
                .https("http://jakub:VICTORIOUS@proxy.example.org:3128")
                .build(),
        );
        assert!(proxy);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].stage, Stage::Proxy);
        assert_eq!(events[0].detail, "http://proxy.example.org:3128");

        // ALL_PROXY counts too.
        let (proxy, _) = report(Matcher::builder().all("proxy.example.org:3128").build());
        assert!(proxy);

        // NO_PROXY bypasses it: a direct connection, nothing reported.
        for no_proxy in [
            "example.org",
            ".example.org",
            "cool-dev-abap.example.org",
            "*",
        ] {
            let (proxy, events) = report(
                Matcher::builder()
                    .https("proxy.example.org:3128")
                    .no(no_proxy)
                    .build(),
            );
            assert!(!proxy, "{no_proxy}");
            assert!(events.is_empty(), "{no_proxy}");
        }
        let (proxy, _) = report(
            Matcher::builder()
                .https("proxy.example.org:3128")
                .no("other.example.com")
                .build(),
        );
        assert!(proxy);

        // An HTTP_PROXY alone is not used for HTTPS.
        let (proxy, _) = report(Matcher::builder().http("proxy.example.org:3128").build());
        assert!(!proxy);
        let (proxy, _) = report(Matcher::builder().build());
        assert!(!proxy);
    }

    #[test]
    fn proxy_credentials_are_not_shown() {
        assert_eq!(
            redact_proxy("http://jakub:VICTORIOUS@proxy.example.org:3128"),
            "http://proxy.example.org:3128"
        );
        assert_eq!(
            redact_proxy("proxy.example.org:3128"),
            "http://proxy.example.org:3128"
        );
        assert_eq!(redact_proxy("http://[::1"), "<unparsable, not shown>");
    }

    #[test]
    fn ip_addresses_need_no_lookup() {
        let progress = crate::progress::RecordingProgress::new();
        report_ip_literal(&progress, "https://127.0.0.1:44300/sap/bc/adt/discovery");
        report_ip_literal(&progress, "https://[::1]:443/");
        report_ip_literal(&progress, "https://cool-dev-abap.example.org/");
        let events = progress.events();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events[0].detail.starts_with("127.0.0.1 (an IP address"));
        assert!(events[1].detail.starts_with("::1 "));
    }
}
