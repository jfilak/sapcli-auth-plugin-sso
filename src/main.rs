//! sap-http-session-initializer: sapcli auth plugin that opens an SAP HTTP
//! session with a client certificate from the OS keystore.
//!
//! Without a subcommand it runs in plugin mode: a JSON request on stdin, the
//! JSON cookie response on stdout, diagnostics on stderr. `test-login` takes
//! the connection as options instead and reports every stage.

use std::io::Read;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

use sap_http_session_initializer::cert;
use sap_http_session_initializer::diag;
use sap_http_session_initializer::platform::{Identity, IdentityStore, NativeStore};
use sap_http_session_initializer::progress::{Progress, QuietProgress, StderrProgress};
use sap_http_session_initializer::protocol::{
    Connection, PARAM_CERT_SUBJECT, PluginParameters, PluginRequest,
};
use sap_http_session_initializer::session;
use sap_http_session_initializer::{GIT_BRANCH, GIT_HASH, VERSION};

#[derive(Parser)]
#[command(
    name = "sap-http-session-initializer",
    version,
    about = "sapcli auth plugin: open an SAP HTTP session with a client certificate from the OS \
             keystore.\n\nWithout a command it runs as the plugin: reads the sapcli request \
             (JSON) from stdin and prints the session cookies (JSON) to stdout."
)]
struct Cli {
    /// Print diagnostics to stderr
    #[arg(long, global = true)]
    verbose: bool,

    /// NSS database to use, e.g. sql:$HOME/.pki/nssdb (same as the nss_db parameter)
    #[cfg(nss_backend)]
    #[arg(long, global = true, value_name = "DIR")]
    nss_db: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// List the certificates with a private key, one subject per line, in the
    /// form the cert_subject parameter expects
    ListMyCerts,
    /// Check which certificate cert_subject would select
    FindMyCerts {
        /// The subject, as printed by list-my-certs
        subject: String,
    },
    /// Log in to an SAP system and print the outcome of every stage
    /// (keystore, certificate, DNS, TLS, HTTP, cookies) to stderr. Implies
    /// --verbose.
    TestLogin(TestLoginArgs),
    /// Print version information
    Version,
}

/// The connection to test, as sapcli would describe it.
#[derive(Args, Debug)]
struct TestLoginArgs {
    #[command(flatten)]
    login: LoginArgs,
}

/// The options `test-login` and `generate-config` share, so a working
/// `test-login` command line becomes a `generate-config` one by changing only
/// the sub-command name. `--ashost` and `--client` are required for
/// `test-login` (see [`cli_command`]).
#[derive(Args, Debug)]
struct LoginArgs {
    /// Host name of the SAP system
    #[arg(long)]
    ashost: Option<String>,

    /// SAP client, e.g. 100
    #[arg(long)]
    client: Option<String>,

    /// HTTPS port
    #[arg(long, default_value_t = 443)]
    port: u16,

    /// Subject of the certificate to use, as printed by list-my-certs
    #[arg(long, value_name = "SUBJECT")]
    cert_subject: Option<String>,

    /// CA certificate(s), PEM or DER, to verify the server with instead of
    /// the system trust store (macOS, Linux; ignored on Windows)
    #[arg(long, value_name = "FILE")]
    ssl_server_cert: Option<String>,

    /// Do not verify the server certificate (for diagnosis only)
    #[arg(long)]
    no_verify: bool,

    /// Connection type: adt sends GET, rest sends HEAD
    #[arg(long = "type", value_name = "TYPE", value_enum, default_value_t = ConnectionType::Adt)]
    conn_type: ConnectionType,

    /// Path of the request
    #[arg(long, default_value = "/sap/bc/adt/discovery")]
    path: String,

    /// File whose first line is the NSS database password or token PIN
    #[cfg(nss_backend)]
    #[arg(long, value_name = "FILE")]
    nss_password_file: Option<String>,

    /// Print the plugin response (JSON, with the cookie values) to stdout
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ConnectionType {
    Adt,
    Rest,
}

/// The clap command, with `--ashost` and `--client` required for
/// `test-login`: [`LoginArgs`] declares them optional, because
/// `generate-config` needs them only with `--with-connection`.
fn cli_command() -> clap::Command {
    Cli::command().mut_subcommand("test-login", |c| {
        c.mut_arg("ashost", |a| a.required(true))
            .mut_arg("client", |a| a.required(true))
    })
}

/// Parse `args` (program name first) like `main` does, keeping the matches
/// for `value_source`.
#[cfg(test)]
fn parse_cli<I, T>(args: I) -> Result<(Cli, clap::ArgMatches), clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = cli_command().try_get_matches_from(args)?;
    let cli = Cli::from_arg_matches(&matches)?;
    Ok((cli, matches))
}

fn main() -> ExitCode {
    let matches = cli_command().get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let test_login = matches!(cli.command, Some(Command::TestLogin(_)));
    diag::set_verbose(cli.verbose || test_login);

    let result = match &cli.command {
        None => plugin(&cli),
        Some(Command::ListMyCerts) => list_my_certs(&cli),
        Some(Command::FindMyCerts { subject }) => find_my_certs(&cli, subject),
        Some(Command::TestLogin(args)) => return test_login_command(&cli, &args.login),
        Some(Command::Version) => {
            println!("Version: {VERSION}");
            println!("Git branch: {GIT_BRANCH}");
            println!("Git hash: {GIT_HASH}");
            Ok(())
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Plugin mode: JSON request on stdin, JSON response on stdout. The global
/// options (`--nss-db`) apply here too; sapcli itself starts the plugin without
/// arguments, but they help when running a request by hand.
fn plugin(cli: &Cli) -> Result<()> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("cannot read the request from stdin")?;
    let mut request: PluginRequest =
        serde_json::from_str(&input).context("cannot parse the plugin request (JSON on stdin)")?;
    eprintln!("Received request: {}", request.summary());
    merge_parameters(&mut request.parameters, &cli_parameters(cli))?;

    let progress: Arc<dyn Progress> = Arc::new(QuietProgress);
    let response = session::run_native(&request, &progress)?;
    println!("{}", serde_json::to_string(&response)?);
    Ok(())
}

/// `test-login`: the request from the options, every stage on stderr.
fn test_login_command(cli: &Cli, args: &LoginArgs) -> ExitCode {
    let request = match test_login_request(cli, args) {
        Ok(request) => request,
        Err(err) => {
            eprintln!("Error: {err:#}");
            return ExitCode::FAILURE;
        }
    };
    let progress = Arc::new(StderrProgress::new());
    let reporter: Arc<dyn Progress> = progress.clone();
    let result = session::test_login_native(&request, &reporter).and_then(|response| {
        eprintln!("Login succeeded.");
        if args.json {
            println!("{}", serde_json::to_string(&response)?);
        }
        Ok(())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // A failed stage has shown the error already.
            if progress.failed() {
                eprintln!("Login failed.");
            } else {
                eprintln!("Error: {err:#}");
            }
            ExitCode::FAILURE
        }
    }
}

/// The plugin request `test-login`'s options stand for, with the global
/// options merged in.
fn test_login_request(cli: &Cli, args: &LoginArgs) -> Result<PluginRequest> {
    let ashost = args.ashost.clone().context("--ashost is required")?;
    let client = args.client.clone().context("--client is required")?;
    let mut parameters = PluginParameters::new();
    if let Some(subject) = &args.cert_subject {
        parameters.insert(PARAM_CERT_SUBJECT, subject.clone());
    }
    #[cfg(nss_backend)]
    if let Some(file) = &args.nss_password_file {
        parameters.insert(
            sap_http_session_initializer::protocol::PARAM_NSS_PASSWORD_FILE,
            file.clone(),
        );
    }
    merge_parameters(&mut parameters, &cli_parameters(cli))?;
    Ok(PluginRequest {
        connection: Connection {
            proto: "https".to_string(),
            ashost,
            port: args.port.to_string(),
            client,
            conn_type: match args.conn_type {
                ConnectionType::Adt => "adt",
                ConnectionType::Rest => "rest",
            }
            .to_string(),
            path: args.path.clone(),
            sysnr: None,
            verify_ssl: !args.no_verify,
            ssl_server_cert: args.ssl_server_cert.clone(),
        },
        parameters,
    })
}

/// The plugin parameters the CLI options stand for.
fn cli_parameters(cli: &Cli) -> PluginParameters {
    #[allow(unused_mut)]
    let mut params = PluginParameters::new();
    #[cfg(nss_backend)]
    if let Some(db) = &cli.nss_db {
        params.insert(
            sap_http_session_initializer::protocol::PARAM_NSS_DB,
            db.clone(),
        );
    }
    #[cfg(not(nss_backend))]
    let _ = cli;
    params
}

/// Add the parameters given as CLI options to the request's. One set both ways
/// to different values is an error, not a silent choice.
fn merge_parameters(request: &mut PluginParameters, cli: &PluginParameters) -> Result<()> {
    for name in cli.names() {
        let value = cli.get(name).unwrap_or_default();
        if let Some(existing) = request.get_non_empty(name) {
            if existing != value {
                bail!(
                    "--{} {value} conflicts with the request's {name} parameter {existing}; \
                     use one of them",
                    name.replace('_', "-")
                );
            }
        }
        request.insert(name, value);
    }
    Ok(())
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn list_my_certs(cli: &Cli) -> Result<()> {
    let store = NativeStore::open(&cli_parameters(cli))?;
    let identities = store.identities()?;
    if identities.is_empty() {
        eprintln!(
            "No certificate with a private key found in {}.",
            store.describe()
        );
        if let Some(hint) = store.hint_when_empty() {
            eprintln!("{hint}");
        }
        return Ok(());
    }

    let now = now();
    for identity in identities {
        let info = match cert::parse(identity.cert_der()) {
            Ok(info) => info,
            Err(err) => {
                eprintln!("warning: skipping a certificate that cannot be parsed: {err:#}");
                continue;
            }
        };
        // stdout: exactly the value for cert_subject.
        println!("{}", info.subject);

        let reasons = info.unusable_reasons(now);
        if !reasons.is_empty() {
            let reasons: Vec<String> = reasons.iter().map(ToString::to_string).collect();
            eprintln!("  ^ cannot be used: {}", reasons.join(", "));
        }
        // Migration safety net: the shared formatter must reproduce what
        // Windows printed (CertNameToStrW); report any difference.
        if let Some(native) = identity.native_subject() {
            // Same escaping as the shared formatter: no raw control characters.
            let native = cert::printable(&native);
            if native != info.subject {
                eprintln!(
                    "  ^ note: Windows formats this subject as \"{native}\"; both forms are \
                     accepted in cert_subject. Please report this difference."
                );
            } else {
                sap_http_session_initializer::verbose!("  native subject: identical");
            }
        }
        if diag::verbose() {
            print_details(&info);
        }
    }
    Ok(())
}

fn print_details(info: &cert::CertInfo) {
    eprintln!("  issuer:     {}", info.issuer);
    eprintln!("  serial:     {}", info.serial);
    eprintln!(
        "  valid:      {} .. {}",
        cert::format_date(info.not_before),
        cert::format_date(info.not_after)
    );
    eprintln!("  key:        {}", info.key);
    eprintln!(
        "  client EKU: {}",
        match info.client_auth {
            cert::ClientAuthUsage::NoExtension => "no EKU extension (allowed)",
            cert::ClientAuthUsage::Allowed => "allowed",
            cert::ClientAuthUsage::NotAllowed => "not allowed",
        }
    );
    diag::hexdump("  subject (DER)", &info.subject_der);
}

fn find_my_certs(cli: &Cli, subject: &str) -> Result<()> {
    let store = NativeStore::open(&cli_parameters(cli))?;
    let chosen = cert::select(
        cert::candidates(store.identities()?),
        Some(subject),
        now(),
        &store.describe(),
    )?;
    println!("Found certificate with subject: {}", chosen.info.subject);
    if diag::verbose() {
        print_details(&chosen.info);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, &str)]) -> PluginParameters {
        let mut params = PluginParameters::new();
        for (name, value) in pairs {
            params.insert(*name, *value);
        }
        params
    }

    #[test]
    fn cli_options_fill_in_the_request_parameters() {
        let mut request = params(&[("cert_subject", "CN=Jakub the Victorious")]);
        merge_parameters(
            &mut request,
            &params(&[("nss_db", "sql:/home/jakub/.pki/nssdb")]),
        )
        .unwrap();
        assert_eq!(request.get("nss_db"), Some("sql:/home/jakub/.pki/nssdb"));
        assert_eq!(request.get("cert_subject"), Some("CN=Jakub the Victorious"));

        // The same value both ways, or an empty one in the request, is fine.
        merge_parameters(
            &mut request,
            &params(&[("nss_db", "sql:/home/jakub/.pki/nssdb")]),
        )
        .unwrap();
        let mut blank = params(&[("nss_db", " ")]);
        merge_parameters(&mut blank, &params(&[("nss_db", "sql:/fabulous")])).unwrap();
        assert_eq!(blank.get("nss_db"), Some("sql:/fabulous"));
    }

    #[test]
    fn conflicting_cli_option_and_parameter_is_an_error() {
        let mut request = params(&[("nss_db", "sql:/home/jakub/.pki/nssdb")]);
        let err = merge_parameters(&mut request, &params(&[("nss_db", "sql:/victorious")]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--nss-db sql:/victorious conflicts"), "{err}");
        assert!(
            err.contains("nss_db parameter sql:/home/jakub/.pki/nssdb"),
            "{err}"
        );
    }

    fn test_login(args: &[&str]) -> Result<PluginRequest> {
        let (cli, _) = parse_cli(["sap-http-session-initializer"].iter().chain(args).copied())?;
        let Some(Command::TestLogin(test)) = &cli.command else {
            panic!("not test-login");
        };
        test_login_request(&cli, &test.login)
    }

    #[test]
    fn test_login_defaults() {
        let req = test_login(&[
            "test-login",
            "--ashost",
            "cool-dev-abap.example.org",
            "--client",
            "100",
        ])
        .unwrap();
        let c = &req.connection;
        assert_eq!(c.proto, "https");
        assert_eq!(c.port, "443");
        assert_eq!(c.conn_type, "adt");
        assert_eq!(c.path, "/sap/bc/adt/discovery");
        assert_eq!(c.sysnr, None);
        assert!(c.verify_ssl);
        assert_eq!(c.ssl_server_cert, None);
        assert_eq!(req.parameters.names().count(), 0);

        let http = session::HttpRequest::from_connection(c, &req.parameters).unwrap();
        assert_eq!(
            http.url,
            "https://cool-dev-abap.example.org:443/sap/bc/adt/discovery?sap-client=100"
        );
        assert_eq!(http.method, session::Method::Get);
        assert_eq!(http.authorization, None);
    }

    #[test]
    fn test_login_options() {
        let req = test_login(&[
            "test-login",
            "--ashost",
            "h",
            "--client",
            "001",
            "--port",
            "44300",
            "--cert-subject",
            "CN=Jakub the Victorious, O=Philosophers of Linux",
            "--ssl-server-cert",
            "/etc/jakub/ca.pem",
            "--no-verify",
            "--type",
            "rest",
            "--path",
            "/sap/opu/odata",
        ])
        .unwrap();
        let c = &req.connection;
        assert_eq!(
            (c.port.as_str(), c.client.as_str(), c.conn_type.as_str()),
            ("44300", "001", "rest")
        );
        assert_eq!(c.path, "/sap/opu/odata");
        assert!(!c.verify_ssl);
        assert_eq!(c.ssl_server_cert.as_deref(), Some("/etc/jakub/ca.pem"));
        assert_eq!(
            req.parameters.get(PARAM_CERT_SUBJECT),
            Some("CN=Jakub the Victorious, O=Philosophers of Linux")
        );

        // Required options, valid values only, and no --auth.
        // clap enforces them (exit code 2), not test_login_request.
        for args in [
            &["test-login", "--ashost", "h"],
            &["test-login", "--client", "100"],
        ] {
            let err = test_login(args).unwrap_err();
            assert!(err.downcast_ref::<clap::Error>().is_some(), "{err}");
            assert!(err.to_string().contains("required arguments"), "{err}");
        }
        let base = ["test-login", "--ashost", "h", "--client", "100"];
        assert!(test_login(&[&base[..], &["--port", "fabulous"]].concat()).is_err());
        assert!(test_login(&[&base[..], &["--type", "philosophy"]].concat()).is_err());
        assert!(test_login(&[&base[..], &["--auth", "Basic x"]].concat()).is_err());
    }

    #[cfg(nss_backend)]
    #[test]
    fn test_login_merges_the_nss_options() {
        use sap_http_session_initializer::protocol::{PARAM_NSS_DB, PARAM_NSS_PASSWORD_FILE};

        // --nss-db is global: before or after the subcommand.
        for args in [
            &[
                "--nss-db",
                "sql:/home/jakub/.pki/nssdb",
                "test-login",
                "--ashost",
                "h",
                "--client",
                "100",
                "--nss-password-file",
                "/home/jakub/pin",
            ][..],
            &[
                "test-login",
                "--ashost",
                "h",
                "--client",
                "100",
                "--nss-password-file",
                "/home/jakub/pin",
                "--nss-db",
                "sql:/home/jakub/.pki/nssdb",
            ][..],
        ] {
            let req = test_login(args).unwrap();
            assert_eq!(
                req.parameters.get(PARAM_NSS_DB),
                Some("sql:/home/jakub/.pki/nssdb")
            );
            assert_eq!(
                req.parameters.get(PARAM_NSS_PASSWORD_FILE),
                Some("/home/jakub/pin")
            );
        }
    }
}
