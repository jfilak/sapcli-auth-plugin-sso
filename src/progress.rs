//! Login progress: one event per stage of opening the session, reported from
//! inside the real code path (keystore, transport, session), so that a user
//! can see exactly where a login fails.
//!
//! `test-login` prints every event ([`StderrProgress`]); plugin mode prints
//! them only with `--verbose` ([`QuietProgress`]). Details never contain
//! secrets: cookie *names* only, no `Authorization` value.

use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// A stage of the login, in the order they happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    /// The keystore could be opened.
    Keystore,
    /// A usable certificate matching `cert_subject` was found.
    Certificate,
    /// Preparing the HTTP request, before anything is sent. Reported only
    /// when it fails.
    Setup,
    /// The proxy the request goes through (macOS, Linux: from the
    /// environment, macOS also the system settings).
    Proxy,
    /// The server's (or proxy's) host name resolved to addresses.
    Dns,
    /// The TCP connection to the server (or proxy).
    Tcp,
    /// The TLS handshake, for failures no more specific stage explains.
    Handshake,
    /// The server certificate was verified.
    ServerCert,
    /// The server asked for a client certificate in the handshake.
    ClientCertRequested,
    /// The keystore signed the handshake with the private key.
    Signed,
    /// The HTTP request went out.
    RequestSent,
    /// The HTTP response arrived (status).
    Response,
    /// The response carried session cookies (names).
    Cookies,
}

impl Stage {
    /// The text shown for the stage.
    pub fn label(self) -> &'static str {
        match self {
            Stage::Keystore => "Keystore opened",
            Stage::Certificate => "Certificate found",
            Stage::Setup => "HTTP request prepared",
            Stage::Proxy => "Proxy",
            Stage::Dns => "Host name resolved",
            Stage::Tcp => "TCP connection established",
            Stage::Handshake => "TLS handshake",
            Stage::ServerCert => "Server certificate trusted",
            Stage::ClientCertRequested => "Server requested a client certificate",
            Stage::Signed => "Handshake signed with the private key",
            Stage::RequestSent => "HTTP request sent",
            Stage::Response => "HTTP response received",
            Stage::Cookies => "Session cookies received",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Receives the stage events. Called from rustls callbacks and WinHTTP status
/// callbacks too, hence `Send + Sync`; pass it as `Arc<dyn Progress>`.
pub trait Progress: fmt::Debug + Send + Sync {
    /// `stage` succeeded; `detail` may be empty.
    fn ok(&self, stage: Stage, detail: &str);

    /// `stage` failed with `detail` (the error).
    fn fail(&self, stage: Stage, detail: &str);
}

/// Where continuation lines start: under the stage name, like the hints.
const CONTINUATION: &str = "\n       ";

/// `[ OK ] Stage: detail` or `[FAIL] Stage: detail`. A detail of several
/// lines (an error with a hint or a certificate listing) keeps them, indented
/// under the stage, so every stage still starts its own `[ OK ]`/`[FAIL]`
/// line.
pub fn format_line(ok: bool, stage: Stage, detail: &str) -> String {
    let tag = if ok { "[ OK ]" } else { "[FAIL]" };
    let detail = detail.trim_end();
    if detail.is_empty() {
        format!("{tag} {stage}")
    } else {
        let detail = detail
            .lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join(CONTINUATION);
        format!("{tag} {stage}: {detail}")
    }
}

/// Advice for a failed stage, one line.
pub fn hint(stage: Stage, detail: &str) -> Option<String> {
    let text = match stage {
        Stage::Keystore => "Check the keystore; see \"Where the certificate lives\" in the README.",
        Stage::Certificate => "Run list-my-certs and pass one of its lines with --cert-subject.",
        Stage::Setup => {
            "Nothing was sent; check --ashost, --port and the auth parameter, and report the \
             error if they are right."
        }
        Stage::Proxy => return None,
        Stage::Dns => "Check the host name (--ashost), the VPN and the proxy settings.",
        Stage::Tcp => "Check the port (--port), the firewall and the VPN.",
        Stage::Handshake => {
            "The TLS handshake failed; check the port (--port) and --verbose output."
        }
        Stage::ServerCert
            if detail.contains("NotValidForName") || detail.contains("CN invalid") =>
        {
            "The server certificate is not issued for this host name; use the name it is \
             issued for in --ashost."
        }
        #[cfg(windows)]
        Stage::ServerCert => {
            "Import the corporate root CA (certmgr.msc → Trusted Root Certification \
             Authorities); --no-verify only for diagnosis."
        }
        #[cfg(not(windows))]
        Stage::ServerCert => {
            "Import the corporate root CA into the system trust store or pass it with \
             --ssl-server-cert; --no-verify only for diagnosis."
        }
        Stage::ClientCertRequested | Stage::Signed => {
            "The keystore could not sign with the private key (smart card, PIN, password file?)."
        }
        Stage::RequestSent => {
            "The connection failed after the TLS handshake; an alert from the server usually \
             means it rejected the client certificate (see --verbose \"Acceptable CA\")."
        }
        Stage::Response if detail.starts_with("401") || detail.starts_with("403") => {
            "The certificate is probably not mapped to an SAP user, or not issued by a CA the \
             server accepts (see --verbose \"Acceptable CA\")."
        }
        Stage::Response => "Check --path and --client.",
        Stage::Cookies => "Check --path (e.g. /sap/bc/adt/discovery) and --client.",
    };
    Some(format!("{text} See Troubleshooting in the README."))
}

/// The lines printed for one event: the stage line, and a hint for a failure.
fn lines(ok: bool, stage: Stage, detail: &str) -> String {
    let mut out = format_line(ok, stage, detail);
    if !ok {
        if let Some(hint) = hint(stage, detail) {
            out.push_str(CONTINUATION);
            out.push_str("Hint: ");
            out.push_str(&hint);
        }
    }
    out
}

/// Prints every event to stderr (`test-login`).
#[derive(Debug, Default)]
pub struct StderrProgress {
    failed: AtomicBool,
}

impl StderrProgress {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a failure was reported, i.e. the user has seen the error.
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }
}

impl Progress for StderrProgress {
    fn ok(&self, stage: Stage, detail: &str) {
        eprintln!("{}", lines(true, stage, detail));
    }

    fn fail(&self, stage: Stage, detail: &str) {
        self.failed.store(true, Ordering::Relaxed);
        eprintln!("{}", lines(false, stage, detail));
    }
}

/// Prints the events only with `--verbose` (plugin mode).
#[derive(Debug, Default)]
pub struct QuietProgress;

impl Progress for QuietProgress {
    fn ok(&self, stage: Stage, detail: &str) {
        crate::verbose!("{}", lines(true, stage, detail));
    }

    fn fail(&self, stage: Stage, detail: &str) {
        crate::verbose!("{}", lines(false, stage, detail));
    }
}

/// One recorded event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub stage: Stage,
    pub ok: bool,
    pub detail: String,
}

/// Records the events, for tests.
#[derive(Debug, Default)]
pub struct RecordingProgress {
    events: Mutex<Vec<Event>>,
}

impl RecordingProgress {
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything reported so far, in order.
    pub fn events(&self) -> Vec<Event> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The stages reported so far, in order.
    pub fn stages(&self) -> Vec<(Stage, bool)> {
        self.events().iter().map(|e| (e.stage, e.ok)).collect()
    }

    /// The first failure, if any.
    pub fn failure(&self) -> Option<Event> {
        self.events().into_iter().find(|e| !e.ok)
    }

    fn record(&self, stage: Stage, ok: bool, detail: &str) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Event {
                stage,
                ok,
                detail: detail.to_string(),
            });
    }
}

impl Progress for RecordingProgress {
    fn ok(&self, stage: Stage, detail: &str) {
        self.record(stage, true, detail);
    }

    fn fail(&self, stage: Stage, detail: &str) {
        self.record(stage, false, detail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_formatted() {
        assert_eq!(
            format_line(
                true,
                Stage::Certificate,
                "CN=Jakub the Victorious (valid until 2027-06-30)"
            ),
            "[ OK ] Certificate found: CN=Jakub the Victorious (valid until 2027-06-30)"
        );
        assert_eq!(
            format_line(true, Stage::ClientCertRequested, ""),
            "[ OK ] Server requested a client certificate"
        );
        assert_eq!(
            format_line(false, Stage::Tcp, "Connection refused (os error 111)"),
            "[FAIL] TCP connection established: Connection refused (os error 111)"
        );
        // An NSS error with the Firefox hint, a listing, CRLF line ends.
        assert_eq!(
            format_line(
                false,
                Stage::Keystore,
                "The NSS database directory /x does not exist.\nFirefox profiles found:\r\n  \
                 sql:/home/jakub/.mozilla/firefox/a.default\n"
            ),
            "[FAIL] Keystore opened: The NSS database directory /x does not exist.\n       \
             Firefox profiles found:\n         sql:/home/jakub/.mozilla/firefox/a.default"
        );
        assert_eq!(
            format_line(true, Stage::Tcp, "\n"),
            "[ OK ] TCP connection established"
        );
    }

    #[test]
    fn failures_come_with_a_hint() {
        let out = lines(false, Stage::Response, "401");
        let (first, second) = out.split_once('\n').unwrap();
        assert_eq!(first, "[FAIL] HTTP response received: 401");
        assert!(second.contains("not mapped to an SAP user"), "{second}");
        assert!(second.contains("Troubleshooting"), "{second}");

        let unknown_ca = hint(Stage::ServerCert, "invalid peer certificate: UnknownIssuer");
        assert!(unknown_ca.unwrap().contains("root CA"));
        let name = hint(
            Stage::ServerCert,
            "invalid peer certificate: NotValidForName",
        );
        assert!(name.unwrap().contains("--ashost"));
        assert!(hint(Stage::Dns, "").unwrap().contains("host name"));
        assert!(hint(Stage::Tcp, "").unwrap().contains("--port"));
        assert!(!lines(true, Stage::Tcp, "").contains('\n'));
    }

    #[test]
    fn stderr_progress_remembers_failures() {
        let progress = StderrProgress::new();
        progress.ok(Stage::Keystore, "the keystore of Jakub");
        assert!(!progress.failed());
        progress.fail(Stage::Dns, "jakub.invalid: not found");
        assert!(progress.failed());
    }

    #[test]
    fn recording_progress_keeps_the_order() {
        let progress = RecordingProgress::new();
        progress.ok(Stage::Keystore, "fabulous");
        progress.fail(Stage::Dns, "nope");
        assert_eq!(
            progress.stages(),
            vec![(Stage::Keystore, true), (Stage::Dns, false)]
        );
        assert_eq!(progress.failure().unwrap().detail, "nope");
    }
}
