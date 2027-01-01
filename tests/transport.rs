//! The shared rustls transport against an in-process server that requires a
//! client certificate. The key is a file-based test key behind the same
//! KeystoreKey interface the NSS and Keychain backends implement, so the
//! scheme selection and the raw-ECDSA → DER conversion are exercised for real.
#![cfg(not(windows))]

mod support;

use std::path::PathBuf;
use std::sync::Arc;

use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, RsaKeyPair};
use rustls::SignatureScheme::{self, *};
use rustls::pki_types::CertificateDer;

use sap_http_session_initializer::cert;
use sap_http_session_initializer::progress::{Progress, QuietProgress, RecordingProgress, Stage};
use sap_http_session_initializer::session::{HttpRequest, HttpResponse, Method};
use sap_http_session_initializer::transport::rustls::{
    ClientIdentity, ProxySettings, fetch_set_cookies_with,
};
use sap_http_session_initializer::transport::signing::{
    KeystoreKey, KeystoreSigningKey, Padding, ecdsa_raw_to_der,
};

use support::{CONTEXT_COOKIE, SESSION_COOKIE, TLS12, TLS13, TestPki, TestServer, all_schemes};

const TEST_RSA_KEY: &[u8] = include_bytes!("fixtures/keys/test-only-rsa2048.pk8");

/// Every request goes straight to the test server (or the address under
/// test), whatever proxy the machine running the tests has configured.
fn fetch_reporting(
    id: ClientIdentity,
    req: &HttpRequest,
    progress: &Arc<dyn Progress>,
) -> anyhow::Result<HttpResponse> {
    fetch_set_cookies_with(id, req, progress, ProxySettings::Direct)
}

fn fetch_set_cookies(id: ClientIdentity, req: &HttpRequest) -> anyhow::Result<HttpResponse> {
    let progress: Arc<dyn Progress> = Arc::new(QuietProgress);
    fetch_reporting(id, req, &progress)
}

/// The request's result and the stages it reported.
fn fetch_recorded(
    id: ClientIdentity,
    req: &HttpRequest,
) -> (anyhow::Result<HttpResponse>, Arc<RecordingProgress>) {
    let recording = Arc::new(RecordingProgress::new());
    let progress: Arc<dyn Progress> = recording.clone();
    (fetch_reporting(id, req, &progress), recording)
}

/// A software key standing in for a keystore.
enum RingKey {
    Rsa(RsaKeyPair),
    /// Uses the FIXED (raw r‖s) encoding, like PKCS#11 CKM_ECDSA.
    Ec(EcdsaKeyPair, SignatureScheme),
}

impl std::fmt::Debug for RingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RingKey")
    }
}

impl KeystoreKey for RingKey {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        match self {
            RingKey::Rsa(_) => matches!(
                Padding::of(scheme),
                Some(Padding::RsaPkcs1 | Padding::RsaPss)
            ),
            RingKey::Ec(_, own) => *own == scheme,
        }
    }

    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        match self {
            RingKey::Rsa(key) => {
                let padding: &'static dyn signature::RsaEncoding = match scheme {
                    RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_SHA256,
                    RSA_PKCS1_SHA384 => &signature::RSA_PKCS1_SHA384,
                    RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_SHA512,
                    RSA_PSS_SHA256 => &signature::RSA_PSS_SHA256,
                    RSA_PSS_SHA384 => &signature::RSA_PSS_SHA384,
                    RSA_PSS_SHA512 => &signature::RSA_PSS_SHA512,
                    other => return Err(format!("{other:?}")),
                };
                let mut sig = vec![0; key.public().modulus_len()];
                key.sign(padding, &rng, message, &mut sig)
                    .map_err(|e| e.to_string())?;
                Ok(sig)
            }
            RingKey::Ec(key, _) => {
                let raw = key.sign(&rng, message).map_err(|e| e.to_string())?;
                ecdsa_raw_to_der(raw.as_ref())
            }
        }
    }

    fn describe(&self) -> String {
        "Jakub's test key file".to_string()
    }
}

struct Client {
    cert: CertificateDer<'static>,
    key: Arc<RingKey>,
}

impl Client {
    fn identity(&self) -> ClientIdentity {
        let kind = cert::parse(&self.cert).unwrap().key;
        ClientIdentity {
            chain: vec![self.cert.clone()],
            key: Arc::new(KeystoreSigningKey::new(self.key.clone(), &kind).unwrap()),
        }
    }
}

fn rsa_client(pki: &TestPki) -> Client {
    let key = RsaKeyPair::from_pkcs8(TEST_RSA_KEY).unwrap();
    let public = rcgen::KeyPair::try_from(TEST_RSA_KEY).unwrap();
    Client {
        cert: pki.client_cert(&public, "Jakub the Victorious", "Philosophers of Linux"),
        key: Arc::new(RingKey::Rsa(key)),
    }
}

fn ec_client(pki: &TestPki, scheme: SignatureScheme) -> Client {
    let (fixed, rcgen_alg) = match scheme {
        ECDSA_NISTP256_SHA256 => (
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ),
        ECDSA_NISTP384_SHA384 => (
            &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        ),
        other => panic!("{other:?}"),
    };
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(fixed, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(fixed, pkcs8.as_ref(), &rng).unwrap();
    let public =
        rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8.as_ref().to_vec().into(), rcgen_alg)
            .unwrap();
    Client {
        cert: pki.client_cert(&public, "Jakub the Calisthenics Master", "sapcli Fans"),
        key: Arc::new(RingKey::Ec(key, scheme)),
    }
}

fn request(server: &TestServer, ca: Option<PathBuf>) -> HttpRequest {
    HttpRequest {
        url: server.url("/sap/bc/adt/discovery?sap-client=100"),
        method: Method::Get,
        verify_tls: true,
        authorization: Some("Basic SmFrdWI6aXNfYXdlc29tZQ==".to_string()),
        ssl_server_cert: ca,
    }
}

fn assert_session(response: &HttpResponse) {
    assert_eq!(response.status, 200);
    assert_eq!(response.set_cookies, vec![SESSION_COOKIE, CONTEXT_COOKIE]);
}

#[test]
fn rsa_over_tls13_signs_with_pss() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = rsa_client(&pki);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    let response = fetch_set_cookies(
        client.identity(),
        &request(&server, Some(pki.write_ca(dir.path()))),
    )
    .unwrap();
    assert_session(&response);

    assert_eq!(
        cert::parse(&client.cert).unwrap().key,
        cert::KeyKind::Rsa { bits: 2048 }
    );
    let seen = &server.seen()[0];
    assert_eq!(seen.scheme, Some(RSA_PSS_SHA256));
    assert_eq!(seen.version, Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(seen.client_cert.as_deref(), Some(client.cert.as_ref()));
    assert!(
        seen.request_head
            .starts_with("GET /sap/bc/adt/discovery?sap-client=100 HTTP/1.1\r\n"),
        "{}",
        seen.request_head
    );
    assert!(
        seen.request_head
            .to_lowercase()
            .contains("authorization: basic smfrdwi6axnfyxdlc29tzq=="),
        "{}",
        seen.request_head
    );
}

#[test]
fn rsa_over_tls12_uses_pkcs1_when_that_is_all_the_server_takes() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = rsa_client(&pki);
    let server = TestServer::start(&pki, client.cert.clone(), &[RSA_PKCS1_SHA256], TLS12);

    let response = fetch_set_cookies(
        client.identity(),
        &request(&server, Some(pki.write_ca(dir.path()))),
    )
    .unwrap();
    assert_session(&response);
    assert_eq!(server.seen()[0].scheme, Some(RSA_PKCS1_SHA256));
    assert_eq!(
        server.seen()[0].version,
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
}

#[test]
fn ecdsa_p256_over_tls13() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    let response = fetch_set_cookies(
        client.identity(),
        &request(&server, Some(pki.write_ca(dir.path()))),
    )
    .unwrap();
    assert_session(&response);
    assert_eq!(server.seen()[0].scheme, Some(ECDSA_NISTP256_SHA256));
}

#[test]
fn ecdsa_p384_over_tls12() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP384_SHA384);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS12);

    let response = fetch_set_cookies(
        client.identity(),
        &request(&server, Some(pki.write_ca(dir.path()))),
    )
    .unwrap();
    assert_session(&response);
    assert_eq!(server.seen()[0].scheme, Some(ECDSA_NISTP384_SHA384));
}

#[test]
fn rest_connections_send_head() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    let mut req = request(&server, Some(pki.write_ca(dir.path())));
    req.method = Method::Head;
    req.authorization = None;
    let response = fetch_set_cookies(client.identity(), &req).unwrap();
    assert_session(&response);
    let head = &server.seen()[0].request_head;
    assert!(
        head.starts_with("HEAD /sap/bc/adt/discovery?sap-client=100 "),
        "{head}"
    );
    assert!(!head.to_lowercase().contains("authorization"), "{head}");
}

#[test]
fn verify_false_accepts_an_unknown_server_ca() {
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    let mut req = request(&server, None);
    req.verify_tls = false;
    assert_session(&fetch_set_cookies(client.identity(), &req).unwrap());
}

#[test]
fn verify_true_rejects_an_unknown_server_ca() {
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    // The system trust store does not know the test CA.
    let err = fetch_set_cookies(client.identity(), &request(&server, None)).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("certificate"), "{err}");
}

#[test]
fn ssl_server_cert_replaces_the_trust_store() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let other = TestPki::new("Some Other CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    let err = fetch_set_cookies(
        client.identity(),
        &request(&server, Some(other.write_ca(dir.path()))),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("UnknownIssuer"), "{err:#}");
}

#[test]
fn server_rejects_a_different_client_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let impostor = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    let result = fetch_set_cookies(
        impostor.identity(),
        &request(&server, Some(pki.write_ca(dir.path()))),
    );
    assert!(result.is_err(), "{result:?}");
    // The handshake got as far as the client certificate, and the test
    // server's verifier turned it down; the client only sees a generic alert.
    let seen = &server.seen()[0];
    assert!(
        seen.error
            .as_deref()
            .is_some_and(|err| err.contains("not the client certificate Jakub expected")),
        "{seen:?}"
    );
}

#[test]
fn token_without_pss_cannot_do_tls13() {
    /// An RSA key on a "smart card" that only knows PKCS#1 v1.5.
    #[derive(Debug)]
    struct NoPss(RingKey);
    impl KeystoreKey for NoPss {
        fn supports(&self, scheme: SignatureScheme) -> bool {
            Padding::of(scheme) == Some(Padding::RsaPkcs1)
        }
        fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, String> {
            self.0.sign(scheme, message)
        }
        fn describe(&self) -> String {
            "a token without PSS".to_string()
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = rsa_client(&pki);
    let kind = cert::parse(&client.cert).unwrap().key;
    let identity = || {
        let key = NoPss(RingKey::Rsa(RsaKeyPair::from_pkcs8(TEST_RSA_KEY).unwrap()));
        ClientIdentity {
            chain: vec![client.cert.clone()],
            key: Arc::new(KeystoreSigningKey::new(Arc::new(key), &kind).unwrap()),
        }
    };

    // TLS 1.3 allows only RSA-PSS: no usable scheme, so the client sends an
    // empty Certificate message and the server, which requires one, refuses.
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);
    let err = fetch_set_cookies(
        identity(),
        &request(&server, Some(pki.write_ca(dir.path()))),
    )
    .unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("CertificateRequired"), "{err}");
    let seen = &server.seen()[0];
    assert_eq!(seen.scheme, None, "nothing may have been signed: {seen:?}");
    assert!(
        seen.error
            .as_deref()
            .is_some_and(|err| err.contains("peer sent no certificates")),
        "{seen:?}"
    );

    // TLS 1.2 works with PKCS#1.
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS12);
    let response = fetch_set_cookies(
        identity(),
        &request(&server, Some(pki.write_ca(dir.path()))),
    )
    .unwrap();
    assert_session(&response);
    assert_eq!(server.seen()[0].scheme, Some(RSA_PKCS1_SHA256));
}

#[test]
fn redirects_within_the_origin_are_followed() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);
    server.redirect(
        "/sap/bc/adt/discovery",
        &server.url("/sap/bc/adt/core/discovery?sap-client=100"),
    );

    let response = fetch_set_cookies(
        client.identity(),
        &request(&server, Some(pki.write_ca(dir.path()))),
    )
    .unwrap();
    assert_session(&response);
    let seen = server.seen_at_least(2);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[1]
            .request_head
            .starts_with("GET /sap/bc/adt/core/discovery?sap-client=100 "),
        "{}",
        seen[1].request_head
    );
}

#[test]
fn redirects_to_another_origin_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let sap = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);
    // Same host, another port: another origin, which also asks for a client
    // certificate.
    let elsewhere = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);
    sap.redirect(
        "/sap/bc/adt/discovery",
        &elsewhere.url("/fabulous/landing?sap-client=100"),
    );

    let result = fetch_set_cookies(
        client.identity(),
        &request(&sap, Some(pki.write_ca(dir.path()))),
    );
    let reached = elsewhere.seen();
    assert!(
        reached.is_empty(),
        "followed the redirect to another origin, client certificate sent: {}",
        reached[0].client_cert.is_some()
    );
    let err = format!("{:#}", result.unwrap_err());
    assert!(
        err.contains(&format!(
            "redirected to another origin, https://127.0.0.1:{}",
            elsewhere.port
        )),
        "{err}"
    );
}

#[test]
fn server_rejects_a_scheme_it_did_not_advertise() {
    use rustls::SignatureAlgorithm;
    use rustls::sign::{Signer, SigningKey};

    /// A broken client key that signs with RSA-PSS whatever the server offers.
    #[derive(Debug)]
    struct IgnoresTheOffer(Arc<RingKey>);
    impl SigningKey for IgnoresTheOffer {
        fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            Some(Box::new(PssAnyway(Arc::clone(&self.0))))
        }
        fn algorithm(&self) -> SignatureAlgorithm {
            SignatureAlgorithm::RSA
        }
    }
    #[derive(Debug)]
    struct PssAnyway(Arc<RingKey>);
    impl Signer for PssAnyway {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            self.0
                .sign(RSA_PSS_SHA256, message)
                .map_err(rustls::Error::General)
        }
        fn scheme(&self) -> SignatureScheme {
            RSA_PSS_SHA256
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = rsa_client(&pki);
    let server = TestServer::start(&pki, client.cert.clone(), &[RSA_PKCS1_SHA256], TLS12);
    let identity = ClientIdentity {
        chain: vec![client.cert.clone()],
        key: Arc::new(IgnoresTheOffer(Arc::clone(&client.key))),
    };

    let result = fetch_set_cookies(identity, &request(&server, Some(pki.write_ca(dir.path()))));
    let seen = &server.seen()[0];
    assert_eq!(seen.scheme, Some(RSA_PSS_SHA256));
    assert!(
        seen.error
            .as_deref()
            .is_some_and(|err| err.contains("SignedHandshakeWithUnadvertisedSigScheme")),
        "{seen:?}"
    );
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn stages_of_a_successful_login() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    // A host name, so that the resolver runs.
    let mut req = request(&server, Some(pki.write_ca(dir.path())));
    req.url = format!(
        "https://localhost:{}/sap/bc/adt/discovery?sap-client=100",
        server.port
    );
    let (result, progress) = fetch_recorded(client.identity(), &req);
    assert_session(&result.unwrap());
    // TLS 1.3: the CertificateRequest comes before the server's Certificate.
    assert_eq!(
        progress.stages(),
        vec![
            (Stage::Dns, true),
            (Stage::ClientCertRequested, true),
            (Stage::ServerCert, true),
            (Stage::Signed, true),
            (Stage::RequestSent, true),
        ]
    );
    let events = progress.events();
    assert!(events[0].detail.starts_with("localhost -> "), "{events:?}");
    assert!(events[0].detail.contains("127.0.0.1"), "{events:?}");
    assert_eq!(
        events[2].detail,
        "CN=cool-dev-abap.example.org (issuer CN=Jakub's Fantastic Test CA)"
    );
    assert_eq!(events[3].detail, "ECDSA_NISTP256_SHA256");
    assert_eq!(events[4].detail, format!("GET {}", req.url));
    // The Authorization value is never reported.
    assert!(!format!("{events:?}").contains("SmFrdWI6"), "{events:?}");
}

#[test]
fn stages_with_verify_false_say_nothing_was_checked() {
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS12);

    let mut req = request(&server, None);
    req.verify_tls = false;
    let (result, progress) = fetch_recorded(client.identity(), &req);
    assert_session(&result.unwrap());
    let events = progress.events();
    assert_eq!(events[0].stage, Stage::Dns);
    assert!(events[0].detail.contains("an IP address"), "{events:?}");
    let server_cert = events
        .iter()
        .find(|e| e.stage == Stage::ServerCert)
        .unwrap();
    assert!(
        server_cert
            .detail
            .ends_with("NOT verified: verification is disabled"),
        "{server_cert:?}"
    );
}

#[test]
fn an_unknown_server_ca_fails_at_the_server_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let other = TestPki::new("Some Other CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    let (result, progress) = fetch_recorded(
        client.identity(),
        &request(&server, Some(other.write_ca(dir.path()))),
    );
    assert!(result.is_err());
    let failure = progress.failure().unwrap();
    assert_eq!(failure.stage, Stage::ServerCert, "{:?}", progress.events());
    assert!(failure.detail.contains("UnknownIssuer"), "{failure:?}");
    // Reported once, and nothing after it.
    assert_eq!(progress.events().last(), Some(&failure));
    assert_eq!(progress.events().iter().filter(|e| !e.ok).count(), 1);
}

#[test]
fn a_rejected_client_certificate_fails_at_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let impostor = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let server = TestServer::start(&pki, client.cert.clone(), &all_schemes(), TLS13);

    let req = request(&server, Some(pki.write_ca(dir.path())));
    let (result, progress) = fetch_recorded(impostor.identity(), &req);
    assert!(result.is_err());
    // TLS 1.3: the client has finished the handshake when the server's alert
    // arrives.
    let stages = progress.stages();
    assert!(stages.contains(&(Stage::Signed, true)), "{stages:?}");
    let failure = progress.failure().unwrap();
    assert_eq!(failure.stage, Stage::RequestSent, "{stages:?}");
    assert!(
        failure.detail.starts_with(&format!("GET {}: ", req.url)),
        "{failure:?}"
    );
}

/// What the test below relies on, checked on its own: quickly refused, not
/// silently dropped (a bound socket that does not listen is, on macOS).
#[test]
fn the_closed_port_refuses_connections_at_once() {
    let (_reserved, port) = support::closed_port();
    let started = std::time::Instant::now();
    let err = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::time::Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused, "{err}");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn a_closed_port_fails_at_the_tcp_connection() {
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);
    let (_reserved, closed_port) = support::closed_port();

    let mut req = request(&TestServer::start_without_client_auth(&pki, TLS13), None);
    req.url = format!("https://127.0.0.1:{closed_port}/sap/bc/adt/discovery?sap-client=100");
    let (result, progress) = fetch_recorded(client.identity(), &req);
    assert!(result.is_err());
    assert_eq!(
        progress.stages(),
        vec![(Stage::Dns, true), (Stage::Tcp, false)]
    );
    let failure = progress.failure().unwrap();
    assert!(failure.detail.contains("refused"), "{failure:?}");
}

#[test]
fn a_malformed_url_fails_before_anything_is_sent() {
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);

    let mut req = request(&TestServer::start_without_client_auth(&pki, TLS13), None);
    req.url = "https://jakub the victorious/sap/bc/adt/discovery".into();
    let (result, progress) = fetch_recorded(client.identity(), &req);
    assert!(result.is_err());
    assert_eq!(progress.stages(), vec![(Stage::Setup, false)]);
}

#[test]
fn an_unknown_host_fails_at_name_resolution() {
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let client = ec_client(&pki, ECDSA_NISTP256_SHA256);

    let mut req = request(&TestServer::start_without_client_auth(&pki, TLS13), None);
    req.url = "https://jakub-the-victorious.invalid/sap/bc/adt/discovery?sap-client=100".into();
    let (result, progress) = fetch_recorded(client.identity(), &req);
    assert!(result.is_err());
    assert_eq!(progress.stages(), vec![(Stage::Dns, false)]);
    let failure = progress.failure().unwrap();
    assert!(
        failure.detail.starts_with("jakub-the-victorious.invalid: "),
        "{failure:?}"
    );
}
