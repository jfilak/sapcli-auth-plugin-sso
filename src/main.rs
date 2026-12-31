//! sap-http-session-initializer: sapcli auth plugin that opens an SAP HTTP
//! session with a client certificate from the OS keystore.
//!
//! Without a subcommand it runs in plugin mode: a JSON request on stdin, the
//! JSON cookie response on stdout, diagnostics on stderr. `test-login` takes
//! the connection as options instead and reports every stage.
//! `generate-config` takes the same options and writes the sapcli
//! configuration that names this program as the auth plugin.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::parser::ValueSource;
use clap::{ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

use sap_http_session_initializer::cert;
use sap_http_session_initializer::config_gen::{
    self, ConnectionEntry, ContextEntry, LocationEnv, SapcliConfig, UserEntry,
};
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
    /// Write a sapcli configuration file that names this program as the auth
    /// plugin, show it, and print the sapcli commands that add it to your
    /// configuration. Takes the options of test-login; does not log in.
    GenerateConfig(GenerateConfigArgs),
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

/// What to generate. The connection, user and context names are the keys
/// in sapcli's configuration.
#[derive(Args, Debug)]
struct GenerateConfigArgs {
    /// Name of the sapcli user to generate
    #[arg(long, value_name = "NAME", value_parser = name_parser("--with-user"))]
    with_user: String,

    /// Also generate a sapcli connection with this name from --ashost,
    /// --client, --port, --ssl-server-cert and --no-verify
    #[arg(
        long,
        value_name = "NAME",
        value_parser = name_parser("--with-connection"),
        conflicts_with = "use_connection",
        requires_all = ["ashost", "client"]
    )]
    with_connection: Option<String>,

    /// Name of a connection already in your sapcli configuration, for
    /// --with-context
    #[arg(long, value_name = "NAME", value_parser = name_parser("--use-connection"))]
    use_connection: Option<String>,

    /// Also generate a sapcli context with this name, linking the user and
    /// the connection
    #[arg(long, value_name = "NAME", value_parser = name_parser("--with-context"))]
    with_context: Option<String>,

    /// File to write [default: sapcli-<user>.yml in the current directory]
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Overwrite the file if it exists
    #[arg(long)]
    force: bool,

    #[command(flatten)]
    login: LoginArgs,
}

/// A clap value parser for the name of a sapcli entry given as `option`.
fn name_parser(
    option: &'static str,
) -> impl Fn(&str) -> Result<String, String> + Clone + Send + Sync + 'static {
    move |name: &str| config_gen::validate_name(option, name).map(|()| name.to_string())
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
        Some(Command::GenerateConfig(args)) => {
            let sub = matches
                .subcommand_matches("generate-config")
                .expect("generate-config was parsed");
            generate_config(&cli, args, sub)
        }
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

/// What `generate-config` takes from the process environment.
struct GenerateEnv {
    cwd: PathBuf,
    exe: PathBuf,
    /// For `~` in option paths: `$HOME`, on Windows `%USERPROFILE%`.
    home: Option<String>,
    location: LocationEnv,
}

impl GenerateEnv {
    fn current() -> Result<GenerateEnv> {
        let var = |name| std::env::var_os(name).filter(|v| !v.is_empty());
        let location = if cfg!(windows) {
            LocationEnv {
                windows: true,
                temp_dirs: ["TEMP", "TMP"]
                    .into_iter()
                    .filter_map(var)
                    .map(PathBuf::from)
                    .collect(),
                home: var("USERPROFILE").map(PathBuf::from),
            }
        } else {
            LocationEnv {
                windows: false,
                temp_dirs: std::iter::once(PathBuf::from("/tmp"))
                    .chain(var("TMPDIR").map(PathBuf::from))
                    .collect(),
                home: var("HOME").map(PathBuf::from),
            }
        };
        Ok(GenerateEnv {
            cwd: std::env::current_dir().context("cannot determine the current directory")?,
            exe: std::env::current_exe().context("cannot determine the path of this program")?,
            // Windows' home is %USERPROFILE%; HOME there, if set at all, is
            // often an MSYS or Cygwin value.
            home: std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .ok()
                .filter(|h| !h.is_empty()),
            location,
        })
    }
}

/// The validated `generate-config` options: what to write where, the
/// warnings to show, and the plugin parameters for the certificate check.
#[derive(Debug)]
struct Plan {
    config: SapcliConfig,
    output: PathBuf,
    warnings: Vec<String>,
    check_parameters: PluginParameters,
}

const CONTEXT_NEEDS_CONNECTION: &str = "--with-context needs a connection: add --with-connection \
     NAME to generate one, or --use-connection NAME to use one already in your sapcli \
     configuration";

/// `generate-config`: validate, check the certificate, write the file, then
/// show it (stdout) and the instructions (stderr). Nothing on stdout on error.
fn generate_config(cli: &Cli, args: &GenerateConfigArgs, matches: &ArgMatches) -> Result<()> {
    let plan = plan_config(cli, args, &GenerateEnv::current()?)?;
    for warning in &plan.warnings {
        eprintln!("{warning}");
    }
    let subject = plan.config.user.cert_subject.as_deref();
    match check_certificate(&plan.check_parameters, subject) {
        CheckMessage::Warning(text) => eprintln!("Warning: {text}"),
        CheckMessage::Hint(text) => eprintln!("Hint: {text}"),
        CheckMessage::Verbose(text) => sap_http_session_initializer::verbose!("{text}"),
    }
    if diag::verbose() {
        let explicit = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
        for line in ignored_options(args, explicit) {
            eprintln!("{line}");
        }
    }

    let yaml = config_gen::to_yaml(&plan.config, VERSION);
    write_new_file(&plan.output, &yaml, args.force)?;
    print!("{yaml}");
    std::io::stdout()
        .flush()
        .context("cannot write to stdout")?;
    eprint!(
        "{}",
        config_gen::instructions(&plan.output.display().to_string(), &plan.config)
    );
    Ok(())
}

/// Validate the options and build what to write, with absolute paths.
/// Touches the file system only to check that the named files exist.
fn plan_config(cli: &Cli, args: &GenerateConfigArgs, env: &GenerateEnv) -> Result<Plan> {
    let login = &args.login;
    if args.with_context.is_some()
        && args.with_connection.is_none()
        && args.use_connection.is_none()
    {
        bail!(CONTEXT_NEEDS_CONNECTION);
    }
    if let Some(subject) = &login.cert_subject {
        check_value("--cert-subject", subject)?;
    }

    let exe = if cfg!(windows) {
        config_gen::strip_verbatim_prefix(&env.exe)
    } else {
        env.exe.clone()
    };
    let command = exe
        .to_str()
        .with_context(|| {
            format!(
                "the path of this program is not valid Unicode and cannot be written to the \
                 configuration: {}",
                exe.display()
            )
        })?
        .to_string();
    check_value("the path of this program", &command)?;

    let mut warnings = Vec::new();
    if let Some(folder) = config_gen::temporary_location(&exe, &env.location) {
        let name = exe
            .file_name()
            .map_or_else(|| command.clone(), |n| n.to_string_lossy().into_owned());
        warnings.push(config_gen::location_warning(&folder, &name, &env.location));
    }
    let mut missing = Vec::new();

    let connection = match &args.with_connection {
        Some(name) => {
            // clap requires both with --with-connection.
            let ashost = login
                .ashost
                .clone()
                .context("--with-connection needs --ashost")?;
            let client = login
                .client
                .clone()
                .context("--with-connection needs --client")?;
            check_value("--ashost", &ashost)?;
            check_value("--client", &client)?;
            let ssl_server_cert = login
                .ssl_server_cert
                .as_deref()
                .map(|file| file_option("--ssl-server-cert", file, env, &mut missing))
                .transpose()?;
            if login.no_verify {
                warnings.push(format!(
                    "Warning: the connection {name} is generated with ssl_verify: false, which \
                     disables server certificate checks. Use it for diagnosis only."
                ));
            }
            Some(ConnectionEntry {
                name: name.clone(),
                ashost,
                client,
                port: login.port,
                ssl_server_cert,
                ssl_verify: !login.no_verify,
            })
        }
        None => None,
    };

    #[cfg(nss_backend)]
    let (nss_db, nss_password_file) = (
        cli.nss_db
            .as_deref()
            .map(|db| nss_db_option(db, env, &mut missing))
            .transpose()?,
        login
            .nss_password_file
            .as_deref()
            .map(|file| file_option("--nss-password-file", file, env, &mut missing))
            .transpose()?,
    );
    #[cfg(not(nss_backend))]
    let (nss_db, nss_password_file): (Option<String>, Option<String>) = {
        let _ = cli;
        (None, None)
    };
    warnings.append(&mut missing);

    let mut check_parameters = PluginParameters::new();
    if let Some(db) = &nss_db {
        check_parameters.insert(
            sap_http_session_initializer::protocol::PARAM_NSS_DB,
            db.clone(),
        );
    }
    if let Some(file) = &nss_password_file {
        check_parameters.insert(
            sap_http_session_initializer::protocol::PARAM_NSS_PASSWORD_FILE,
            file.clone(),
        );
    }

    let context = args.with_context.as_ref().map(|name| ContextEntry {
        name: name.clone(),
        connection: args
            .with_connection
            .clone()
            .or_else(|| args.use_connection.clone())
            .expect("checked above"),
        user: args.with_user.clone(),
        connection_is_existing: args.with_connection.is_none(),
    });

    let output = match &args.output {
        Some(file) => file.clone(),
        None => PathBuf::from(config_gen::default_file_name(&args.with_user)),
    };
    let output = std::path::absolute(env.cwd.join(&output))
        .with_context(|| format!("cannot make {} absolute", output.display()))?;
    // Early, before the warnings; write_new_file checks again without a race.
    if !args.force && output.exists() {
        bail!(exists_message(&output));
    }

    Ok(Plan {
        config: SapcliConfig {
            connection,
            user: UserEntry {
                name: args.with_user.clone(),
                command,
                cert_subject: login.cert_subject.clone(),
                nss_db,
                nss_password_file,
            },
            context,
        },
        output,
        warnings,
        check_parameters,
    })
}

fn check_value(option: &str, value: &str) -> Result<()> {
    config_gen::validate_value(option, value).map_err(|msg| anyhow!(msg))
}

/// `path` with `~` expanded, made absolute against `env.cwd`, as text.
fn absolute_path(path: &str, env: &GenerateEnv) -> Result<String> {
    let path = config_gen::expand_home(path, env.home.as_deref(), env.location.windows);
    let absolute = std::path::absolute(env.cwd.join(&path))
        .with_context(|| format!("cannot make {path} absolute"))?;
    absolute.into_os_string().into_string().map_err(|path| {
        anyhow!(
            "{} is not valid Unicode and cannot be written to the configuration",
            PathBuf::from(path).display()
        )
    })
}

/// A file option made absolute; a missing file, or a path that is not a file
/// (a directory), adds a warning to `missing`.
fn file_option(
    option: &str,
    value: &str,
    env: &GenerateEnv,
    missing: &mut Vec<String>,
) -> Result<String> {
    check_value(option, value)?;
    let absolute = absolute_path(value, env)?;
    let path = Path::new(&absolute);
    if !path.exists() {
        missing.push(format!(
            "Warning: {option} {value} does not exist ({absolute})"
        ));
    } else if !path.is_file() {
        missing.push(format!(
            "Warning: {option} {value} is not a file ({absolute})"
        ));
    }
    Ok(absolute)
}

/// `--nss-db` made absolute, keeping its prefix; a missing directory adds a
/// warning to `missing`.
#[cfg(nss_backend)]
fn nss_db_option(value: &str, env: &GenerateEnv, missing: &mut Vec<String>) -> Result<String> {
    check_value("--nss-db", value)?;
    let db =
        config_gen::absolute_nss_db(value, env.home.as_deref(), |path| absolute_path(path, env))?;
    let (_, dir) = config_gen::split_nss_prefix(&db);
    if !Path::new(dir).is_dir() {
        missing.push(format!("Warning: --nss-db {value} does not exist ({dir})"));
    }
    Ok(db)
}

fn exists_message(path: &Path) -> String {
    format!(
        "{} exists; add --force to overwrite it, or choose another file with --output",
        path.display()
    )
}

/// Write `content` to a new file `path`; an existing one only with `force`.
///
/// Without `force` the file is created with `create_new`, so a file that
/// appears in the meantime is not overwritten either; if writing fails, the
/// incomplete file is removed. With `force` the content goes to a temporary
/// file next to `path` first, which then replaces `path` in one rename: an
/// interrupted or failed write leaves the previous file as it was.
fn write_new_file(path: &Path, content: &str, force: bool) -> Result<()> {
    let cannot_write = |err: std::io::Error| {
        let cd = if cfg!(windows) {
            "cd %USERPROFILE%"
        } else {
            "cd $HOME"
        };
        anyhow!(
            "cannot write {}: {err}\nHint: run the command from a folder you can write to, e.g. \
             {cd}, or use --output",
            path.display()
        )
    };
    if !force {
        return match create_and_write(path, content) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => bail!(exists_message(path)),
            Err(err) => Err(cannot_write(err)),
        };
    }

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let temporary = create_temporary(path, content, stamp).map_err(cannot_write)?;
    // On Windows, rename replaces an existing file too (MOVEFILE_REPLACE_EXISTING).
    std::fs::rename(&temporary, path).map_err(|err| {
        // Ours: create_temporary made it.
        let _ = std::fs::remove_file(&temporary);
        cannot_write(err)
    })
}

/// A new temporary file next to `path` with `content`, named after the
/// process and `stamp` (the time of this run), so that leftovers of earlier
/// runs practically never collide. A name that is taken anyway is never
/// touched; the next one is tried, without a limit: every attempt is a new
/// name, and any other error ends the search.
fn create_temporary(path: &Path, content: &str, stamp: u128) -> std::io::Result<PathBuf> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let pid = std::process::id();
    for attempt in 0u64.. {
        let temporary = path.with_file_name(format!(".{name}.{pid}.{stamp}.{attempt}.tmp"));
        match create_and_write(&temporary, content) {
            Ok(()) => return Ok(temporary),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    unreachable!("u64 attempts exhausted")
}

/// Create the new file `path` (never an existing one) with `content`, synced
/// to disk; on a write error the file is removed again.
fn create_and_write(path: &Path, content: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
        .inspect_err(|_| {
            drop(file);
            let _ = std::fs::remove_file(path);
        })
}

/// The options given explicitly that `generate-config` ignores, each with the
/// reason. `explicit(id)` tells whether the option was on the command line
/// (defaults are never reported).
fn ignored_options(args: &GenerateConfigArgs, explicit: impl Fn(&str) -> bool) -> Vec<String> {
    const NOT_CONFIGURATION: &str = "per command, it is not part of the configuration";
    let login = &args.login;
    let mut lines = Vec::new();
    let mut ignore = |id: &str, shown: String, reason: &str| {
        if explicit(id) {
            lines.push(format!("{shown} ignored on purpose: {reason}"));
        }
    };

    let conn_type = login
        .conn_type
        .to_possible_value()
        .map(|v| v.get_name().to_string())
        .unwrap_or_default();
    ignore(
        "conn_type",
        format!("--type {conn_type}"),
        &format!("sapcli chooses the connection type {NOT_CONFIGURATION}"),
    );
    ignore(
        "path",
        format!("--path {}", login.path),
        &format!("sapcli chooses the request path {NOT_CONFIGURATION}"),
    );
    ignore(
        "json",
        "--json".to_string(),
        "generate-config does not log in",
    );

    if args.with_connection.is_none() {
        let reason = "no --with-connection given";
        if let Some(ashost) = &login.ashost {
            ignore("ashost", format!("--ashost {ashost}"), reason);
        }
        if let Some(client) = &login.client {
            ignore("client", format!("--client {client}"), reason);
        }
        ignore("port", format!("--port {}", login.port), reason);
        if let Some(file) = &login.ssl_server_cert {
            ignore(
                "ssl_server_cert",
                format!("--ssl-server-cert {file}"),
                reason,
            );
        }
        ignore("no_verify", "--no-verify".to_string(), reason);
    }
    if args.with_context.is_none() {
        if let Some(name) = &args.use_connection {
            ignore(
                "use_connection",
                format!("--use-connection {name}"),
                "no --with-context given",
            );
        }
    }
    lines
}

/// The outcome of the certificate check, printed to stderr.
#[derive(Debug, PartialEq, Eq)]
enum CheckMessage {
    Warning(String),
    Hint(String),
    /// Only with `--verbose`.
    Verbose(String),
}

/// Which certificate the plugin would select with these parameters. Opens the
/// keystore and lists it without any prompt or dialog; never touches a
/// private key.
fn check_certificate(params: &PluginParameters, subject: Option<&str>) -> CheckMessage {
    #[cfg(nss_backend)]
    sap_http_session_initializer::platform::nss::set_check_only(true);
    let store = match NativeStore::open(params) {
        Ok(store) => store,
        Err(err) => return CheckMessage::Warning(format!("cannot check the certificate: {err:#}")),
    };
    certificate_messages(
        store.identities_non_interactive(),
        subject,
        now(),
        &store.describe(),
    )
}

/// [`check_certificate`]'s decision, for the identities a store listed.
fn certificate_messages<I: Identity>(
    identities: Result<Vec<I>>,
    subject: Option<&str>,
    now: i64,
    store: &str,
) -> CheckMessage {
    let identities = match identities {
        Ok(identities) => identities,
        Err(err) => return CheckMessage::Warning(format!("cannot check the certificate: {err:#}")),
    };
    let subject = subject.map(str::trim).filter(|s| !s.is_empty());
    match cert::select(cert::candidates(identities), subject, now, store) {
        Ok(chosen) if subject.is_some() => CheckMessage::Verbose(format!(
            "Certificate found: {} (valid until {})",
            chosen.info.subject,
            cert::format_date(chosen.info.not_after)
        )),
        Ok(chosen) => {
            let subject = &chosen.info.subject;
            // Never a broken (or harmful) command line: subjects often contain `"`.
            let add = match config_gen::shell_arg(subject) {
                (quoted, false) => format!("add --cert-subject {quoted}"),
                (_, true) => format!(
                    "add --cert-subject with the subject {subject}, quoted by hand: it contains \
                     characters your shell may interpret even inside double quotes"
                ),
            };
            CheckMessage::Hint(format!(
                "the configuration does not name a certificate; it works while the keystore \
                 holds exactly one usable certificate. To keep working after another one is \
                 added, {add}."
            ))
        }
        Err(err) => CheckMessage::Warning(format!("{err:#}")),
    }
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

    const TEST_LOGIN_DEFAULTS: &[&str] = &[
        "test-login",
        "--ashost",
        "cool-dev-abap.example.org",
        "--client",
        "100",
    ];

    const TEST_LOGIN_OPTIONS: &[&str] = &[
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
    ];

    #[cfg(nss_backend)]
    const TEST_LOGIN_NSS: [&[&str]; 2] = [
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
        ],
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
        ],
    ];

    #[test]
    fn test_login_defaults() {
        let req = test_login(TEST_LOGIN_DEFAULTS).unwrap();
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
        let req = test_login(TEST_LOGIN_OPTIONS).unwrap();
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
        for args in TEST_LOGIN_NSS {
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

    fn parse(args: &[&str]) -> Result<(Cli, ArgMatches), clap::Error> {
        parse_cli(["sap-http-session-initializer"].iter().chain(args).copied())
    }

    fn generate_args(cli: &Cli) -> &GenerateConfigArgs {
        let Some(Command::GenerateConfig(args)) = &cli.command else {
            panic!("not generate-config");
        };
        args
    }

    /// A directory that does not exist, absolute on every OS.
    fn cwd() -> PathBuf {
        std::env::temp_dir().join("sapcli-generate-config-unit-test")
    }

    fn test_env() -> GenerateEnv {
        GenerateEnv {
            cwd: cwd(),
            exe: cwd().join("bin").join("sap-http-session-initializer"),
            home: Some("/home/jakub".to_string()),
            location: LocationEnv::default(),
        }
    }

    fn plan(args: &[&str]) -> Result<Plan> {
        let (cli, _) = parse(args)?;
        plan_config(&cli, generate_args(&cli), &test_env())
    }

    fn in_cwd(path: &str) -> String {
        cwd().join(path).to_str().unwrap().to_string()
    }

    #[test]
    fn generate_config_accepts_every_test_login_command_line() {
        #[allow(unused_mut)] // extended on nss_backend
        let mut lines = vec![TEST_LOGIN_DEFAULTS, TEST_LOGIN_OPTIONS];
        #[cfg(nss_backend)]
        lines.extend(TEST_LOGIN_NSS);
        for line in lines {
            let mut args: Vec<&str> = line
                .iter()
                .map(|&arg| {
                    if arg == "test-login" {
                        "generate-config"
                    } else {
                        arg
                    }
                })
                .collect();
            args.extend(["--with-user", "u"]);
            let (cli, _) = parse(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
            assert_eq!(generate_args(&cli).with_user, "u");
        }
    }

    #[test]
    fn generate_config_option_rules() {
        let usage_error = |args: &[&str]| {
            let err = parse(&[&["generate-config"][..], args].concat())
                .err()
                .unwrap_or_else(|| panic!("accepted: {args:?}"));
            assert_eq!(err.exit_code(), 2, "{err}");
            err.to_string()
        };
        // Everything optional but --with-user, even --ashost and --client.
        assert!(parse(&["generate-config", "--with-user", "u"]).is_ok());
        assert!(usage_error(&[]).contains("--with-user"));
        let conflict = usage_error(&[
            "--with-user",
            "u",
            "--with-connection",
            "c",
            "--use-connection",
            "d",
            "--ashost",
            "h",
            "--client",
            "100",
        ]);
        assert!(conflict.contains("cannot be used with"), "{conflict}");
        let base = ["--with-user", "u", "--with-connection", "c"];
        assert!(usage_error(&[&base[..], &["--ashost", "h"]].concat()).contains("--client"));
        assert!(usage_error(&[&base[..], &["--client", "1"]].concat()).contains("--ashost"));
        assert!(
            parse(
                &[
                    &["generate-config"][..],
                    &base,
                    &["--ashost", "h", "--client", "1"]
                ]
                .concat()
            )
            .is_ok()
        );

        for option in [
            "--with-user",
            "--with-connection",
            "--use-connection",
            "--with-context",
        ] {
            for bad in ["", " ", " a", "a ", "a\tb", "a\nb", "\u{1b}"] {
                let mut args = vec!["--ashost", "h", "--client", "1", option, bad];
                if option != "--with-user" {
                    args.extend(["--with-user", "u"]);
                }
                let err = usage_error(&args);
                assert!(err.contains(&format!("{option}: the name")), "{err}");
            }
        }
    }

    #[test]
    fn with_context_needs_a_connection() {
        let err = plan(&["generate-config", "--with-user", "u", "--with-context", "x"])
            .unwrap_err()
            .to_string();
        assert_eq!(err, CONTEXT_NEEDS_CONNECTION);
        assert_eq!(
            CONTEXT_NEEDS_CONNECTION,
            "--with-context needs a connection: add --with-connection NAME to generate one, or \
             --use-connection NAME to use one already in your sapcli configuration"
        );
    }

    #[test]
    fn sections_follow_the_options() {
        let connection = ["--with-connection", "c", "--ashost", "h", "--client", "001"];
        let user = ["generate-config", "--with-user", "u"];

        let only_user = plan(&user).unwrap();
        assert_eq!(only_user.config.connection, None);
        assert_eq!(only_user.config.context, None);
        assert_eq!(only_user.output, cwd().join("sapcli-u.yml"));
        assert_eq!(
            only_user.config.user,
            UserEntry {
                name: "u".to_string(),
                command: in_cwd(&format!(
                    "bin{}sap-http-session-initializer",
                    std::path::MAIN_SEPARATOR
                )),
                cert_subject: None,
                nss_db: None,
                nss_password_file: None,
            }
        );
        assert!(only_user.warnings.is_empty(), "{:?}", only_user.warnings);

        let with_connection = plan(&[&user[..], &connection].concat()).unwrap();
        assert_eq!(
            with_connection.config.connection,
            Some(ConnectionEntry {
                name: "c".to_string(),
                ashost: "h".to_string(),
                client: "001".to_string(),
                port: 443,
                ssl_server_cert: None,
                ssl_verify: true,
            })
        );
        assert_eq!(with_connection.config.context, None);

        let full = plan(&[&user[..], &connection, &["--with-context", "x"]].concat()).unwrap();
        assert_eq!(
            full.config.context,
            Some(ContextEntry {
                name: "x".to_string(),
                connection: "c".to_string(),
                user: "u".to_string(),
                connection_is_existing: false,
            })
        );

        let existing = plan(
            &[
                &user[..],
                &["--use-connection", "old", "--with-context", "x"],
            ]
            .concat(),
        )
        .unwrap();
        assert_eq!(existing.config.connection, None);
        let context = existing.config.context.unwrap();
        assert_eq!(context.connection, "old");
        assert!(context.connection_is_existing);

        // Without --with-connection the connection options are ignored.
        let ignored = plan(
            &[
                &user[..],
                &["--ashost", "h", "--client", "1", "--no-verify"],
            ]
            .concat(),
        )
        .unwrap();
        assert_eq!(ignored.config.connection, None);
        assert!(ignored.warnings.is_empty(), "{:?}", ignored.warnings);
    }

    #[test]
    fn option_paths_are_made_absolute() {
        let plan = plan(&[
            "generate-config",
            "--with-user",
            "u",
            "--with-connection",
            "c",
            "--ashost",
            "h",
            "--client",
            "1",
            "--ssl-server-cert",
            "ca.pem",
            "--output",
            "out.yml",
        ])
        .unwrap();
        let ca = in_cwd("ca.pem");
        assert_eq!(
            plan.config.connection.unwrap().ssl_server_cert.as_deref(),
            Some(ca.as_str())
        );
        assert_eq!(plan.output, cwd().join("out.yml"));
        assert_eq!(
            plan.warnings,
            vec![format!(
                "Warning: --ssl-server-cert ca.pem does not exist ({ca})"
            )]
        );
    }

    #[test]
    fn a_directory_is_not_a_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("certs")).unwrap();
        std::fs::write(dir.path().join("ca.pem"), "").unwrap();
        let mut env = test_env();
        env.cwd = dir.path().to_path_buf();
        let plan_with = |file: &str| {
            let (cli, _) = parse(&[
                "generate-config",
                "--with-user",
                "u",
                "--with-connection",
                "c",
                "--ashost",
                "h",
                "--client",
                "1",
                "--ssl-server-cert",
                file,
            ])
            .unwrap();
            plan_config(&cli, generate_args(&cli), &env)
                .unwrap()
                .warnings
        };
        let certs = std::path::absolute(dir.path().join("certs")).unwrap();
        assert_eq!(
            plan_with("certs"),
            [format!(
                "Warning: --ssl-server-cert certs is not a file ({})",
                certs.display()
            )]
        );
        assert!(plan_with("ca.pem").is_empty());
    }

    #[cfg(nss_backend)]
    #[test]
    fn nss_options_are_made_absolute() {
        use sap_http_session_initializer::protocol::{PARAM_NSS_DB, PARAM_NSS_PASSWORD_FILE};

        let plan = plan(&[
            "--nss-db",
            "sql:nssdb",
            "generate-config",
            "--with-user",
            "u",
            "--nss-password-file",
            "~/pin",
        ])
        .unwrap();
        let db = format!("sql:{}", in_cwd("nssdb"));
        assert_eq!(plan.config.user.nss_db.as_deref(), Some(db.as_str()));
        assert_eq!(
            plan.config.user.nss_password_file.as_deref(),
            Some("/home/jakub/pin")
        );
        // The check uses exactly what the plugin will.
        assert_eq!(plan.check_parameters.get(PARAM_NSS_DB), Some(db.as_str()));
        assert_eq!(
            plan.check_parameters.get(PARAM_NSS_PASSWORD_FILE),
            Some("/home/jakub/pin")
        );
        assert_eq!(
            plan.warnings,
            vec![
                format!(
                    "Warning: --nss-db sql:nssdb does not exist ({})",
                    in_cwd("nssdb")
                ),
                "Warning: --nss-password-file ~/pin does not exist (/home/jakub/pin)".to_string(),
            ]
        );
    }

    #[test]
    fn values_with_control_characters_are_rejected() {
        let connection = ["--with-connection", "c", "--ashost", "h", "--client", "1"];
        for (option, args) in [
            ("--cert-subject", vec!["--cert-subject", "CN=a\nb"]),
            (
                "--ashost",
                vec!["--with-connection", "c", "--ashost", "h\t", "--client", "1"],
            ),
            (
                "--client",
                vec![
                    "--with-connection",
                    "c",
                    "--ashost",
                    "h",
                    "--client",
                    "\u{1b}1",
                ],
            ),
            (
                "--ssl-server-cert",
                [&connection[..], &["--ssl-server-cert", "a\u{85}b"]].concat(),
            ),
        ] {
            let err = plan(&[&["generate-config", "--with-user", "u"][..], &args].concat())
                .unwrap_err()
                .to_string();
            assert_eq!(err, format!("{option} must not contain control characters"));
        }
        // list-my-certs prints them escaped; that is fine.
        assert!(
            plan(&[
                "generate-config",
                "--with-user",
                "u",
                "--cert-subject",
                r"CN=a\nb"
            ])
            .is_ok()
        );

        let mut env = test_env();
        env.exe = cwd().join("a\nb");
        let (cli, _) = parse(&["generate-config", "--with-user", "u"]).unwrap();
        let err = plan_config(&cli, generate_args(&cli), &env)
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "the path of this program must not contain control characters"
        );
    }

    #[test]
    fn no_verify_warns_only_with_a_generated_connection() {
        const WARNING: &str = "Warning: the connection c is generated with ssl_verify: false, \
                               which disables server certificate checks. Use it for diagnosis \
                               only.";
        let base = [
            "generate-config",
            "--with-user",
            "u",
            "--ashost",
            "h",
            "--client",
            "1",
            "--no-verify",
        ];
        let with = plan(&[&base[..], &["--with-connection", "c"]].concat()).unwrap();
        assert_eq!(with.warnings, vec![WARNING.to_string()]);
        assert!(!with.config.connection.unwrap().ssl_verify);
        assert!(plan(&base).unwrap().warnings.is_empty());
    }

    #[test]
    fn temporary_location_is_warned_about_first() {
        let mut env = test_env();
        env.exe = cwd().join("Downloads").join("sap-http-session-initializer");
        env.location.windows = cfg!(windows);
        let (cli, _) = parse(&[
            "generate-config",
            "--with-user",
            "u",
            "--with-connection",
            "c",
            "--ashost",
            "h",
            "--client",
            "1",
            "--no-verify",
        ])
        .unwrap();
        let warnings = plan_config(&cli, generate_args(&cli), &env)
            .unwrap()
            .warnings;
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].starts_with(&format!(
                "Warning: this program runs from {}, a folder",
                in_cwd("Downloads")
            )),
            "{warnings:?}"
        );
    }

    #[test]
    fn an_existing_file_needs_force() {
        let dir = std::env::temp_dir().join(format!("sapcli-gc-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("out.yml");
        write_new_file(&file, "first\n", false).unwrap();
        let err = write_new_file(&file, "second\n", false)
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            format!(
                "{} exists; add --force to overwrite it, or choose another file with --output",
                file.display()
            )
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "first\n");
        write_new_file(&file, "second\n", true).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "second\n");
        // --force replaced it through a temporary file, which is gone.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["out.yml"]);

        // Temporary files this run did not create are left alone, however
        // many names they take.
        let pid = std::process::id();
        let leftovers: Vec<PathBuf> = (0..150)
            .map(|attempt| dir.join(format!(".out.yml.{pid}.42.{attempt}.tmp")))
            .collect();
        for leftover in &leftovers {
            std::fs::write(leftover, "someone else's").unwrap();
        }
        let temporary = create_temporary(&file, "third\n", 42).unwrap();
        assert_eq!(temporary, dir.join(format!(".out.yml.{pid}.42.150.tmp")));
        std::fs::remove_file(&temporary).unwrap();
        for leftover in &leftovers {
            assert_eq!(std::fs::read_to_string(leftover).unwrap(), "someone else's");
            std::fs::remove_file(leftover).unwrap();
        }
        write_new_file(&file, "third\n", true).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "third\n");

        // A failed --force write leaves what was there, and no temporary file.
        let occupied = dir.join("occupied");
        std::fs::create_dir(&occupied).unwrap();
        std::fs::write(occupied.join("keep"), "kept").unwrap();
        let err = write_new_file(&occupied, "x", true)
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("cannot write "), "{err}");
        assert_eq!(
            std::fs::read_to_string(occupied.join("keep")).unwrap(),
            "kept"
        );
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["occupied", "out.yml"]);
        std::fs::remove_dir_all(&occupied).unwrap();

        let mut env = test_env();
        env.cwd = dir.clone();
        let (cli, _) =
            parse(&["generate-config", "--with-user", "u", "--output", "out.yml"]).unwrap();
        let err = plan_config(&cli, generate_args(&cli), &env)
            .unwrap_err()
            .to_string();
        assert!(err.contains("exists; add --force"), "{err}");
        let (cli, _) = parse(&[
            "generate-config",
            "--with-user",
            "u",
            "--output",
            "out.yml",
            "--force",
        ])
        .unwrap();
        assert!(plan_config(&cli, generate_args(&cli), &env).is_ok());

        let err = write_new_file(&dir.join("missing").join("x.yml"), "x", false)
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("cannot write "), "{err}");
        assert!(
            err.contains("\nHint: run the command from a folder you can write to"),
            "{err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn ignored(args: &[&str]) -> Vec<String> {
        let (cli, matches) = parse(args).unwrap();
        let sub = matches.subcommand_matches("generate-config").unwrap();
        ignored_options(generate_args(&cli), |id| {
            sub.value_source(id) == Some(ValueSource::CommandLine)
        })
    }

    #[test]
    fn ignored_options_are_the_explicit_ones() {
        // Defaults (--port 443, --type adt, --path ...) are never reported.
        assert!(ignored(&["generate-config", "--with-user", "u"]).is_empty());
        assert_eq!(
            ignored(&[
                "generate-config",
                "--with-user",
                "u",
                "--type",
                "rest",
                "--path",
                "/sap/opu/odata",
                "--json",
                "--ashost",
                "cool-dev-abap.example.org",
                "--client",
                "100",
                "--port",
                "50001",
                "--ssl-server-cert",
                "ca.pem",
                "--no-verify",
                "--use-connection",
                "corporate-server",
            ]),
            [
                "--type rest ignored on purpose: sapcli chooses the connection type per command, \
                 it is not part of the configuration",
                "--path /sap/opu/odata ignored on purpose: sapcli chooses the request path per \
                 command, it is not part of the configuration",
                "--json ignored on purpose: generate-config does not log in",
                "--ashost cool-dev-abap.example.org ignored on purpose: no --with-connection given",
                "--client 100 ignored on purpose: no --with-connection given",
                "--port 50001 ignored on purpose: no --with-connection given",
                "--ssl-server-cert ca.pem ignored on purpose: no --with-connection given",
                "--no-verify ignored on purpose: no --with-connection given",
                "--use-connection corporate-server ignored on purpose: no --with-context given",
            ]
        );
        // Given explicitly with its default value: still reported.
        assert_eq!(
            ignored(&["generate-config", "--with-user", "u", "--port", "443"]),
            ["--port 443 ignored on purpose: no --with-connection given"]
        );
        // Used with --with-connection / --with-context.
        assert!(
            ignored(&[
                "generate-config",
                "--with-user",
                "u",
                "--with-connection",
                "c",
                "--ashost",
                "h",
                "--client",
                "1",
                "--port",
                "50001",
                "--no-verify",
                "--with-context",
                "x",
            ])
            .is_empty()
        );
        assert!(
            ignored(&[
                "generate-config",
                "--with-user",
                "u",
                "--use-connection",
                "c",
                "--with-context",
                "x",
            ])
            .is_empty()
        );
    }

    const CLIENT_AUTH: &[u8] = include_bytes!("../tests/fixtures/selection/client_auth.der");
    const SERVER_AUTH_ONLY: &[u8] =
        include_bytes!("../tests/fixtures/selection/server_auth_only.der");
    const NO_EKU: &[u8] = include_bytes!("../tests/fixtures/selection/no_eku.der");
    const JAKUB: &str = "CN=Jakub the Victorious, O=Philosophers of Linux";
    /// 2026-03-01 (UTC); CLIENT_AUTH is valid 2026-01-01 .. 2027-01-01.
    const MARCH: i64 = 1_772_323_200;

    struct FakeIdentity(&'static [u8]);

    impl Identity for FakeIdentity {
        fn cert_der(&self) -> &[u8] {
            self.0
        }
    }

    fn check(ids: Vec<&'static [u8]>, subject: Option<&str>) -> CheckMessage {
        let ids = ids.into_iter().map(FakeIdentity).collect();
        certificate_messages(Ok(ids), subject, MARCH, "the store of champions")
    }

    #[test]
    fn certificate_check_outcomes() {
        assert_eq!(
            check(vec![CLIENT_AUTH, NO_EKU], Some(JAKUB)),
            CheckMessage::Verbose(format!(
                "Certificate found: {JAKUB} (valid until 2027-01-01)"
            ))
        );

        let CheckMessage::Warning(text) = check(vec![CLIENT_AUTH], Some("CN=Nobody")) else {
            panic!("not a warning");
        };
        assert!(
            text.starts_with("No certificate with subject \"CN=Nobody\""),
            "{text}"
        );
        let CheckMessage::Warning(text) = check(
            vec![SERVER_AUTH_ONLY],
            Some("CN=Jakub the Server Whisperer, O=sapcli Fans"),
        ) else {
            panic!("not a warning");
        };
        assert!(text.contains("cannot be used"), "{text}");

        assert_eq!(
            check(vec![CLIENT_AUTH, SERVER_AUTH_ONLY], None),
            CheckMessage::Hint(format!(
                "the configuration does not name a certificate; it works while the keystore \
                 holds exactly one usable certificate. To keep working after another one is \
                 added, add --cert-subject \"{JAKUB}\"."
            ))
        );
        let CheckMessage::Warning(text) = check(vec![CLIENT_AUTH, NO_EKU], None) else {
            panic!("not a warning");
        };
        assert!(text.starts_with("Several certificates found"), "{text}");
        let CheckMessage::Warning(text) = check(vec![], None) else {
            panic!("not a warning");
        };
        assert_eq!(
            text,
            "No certificate with a private key found in the store of champions."
        );

        // A subject with quotes is not put into a command line.
        const QUOTED: &[u8] = include_bytes!("../tests/fixtures/subjects/special_chars.der");
        let CheckMessage::Hint(text) = check(vec![QUOTED], None) else {
            panic!("not a hint");
        };
        assert!(
            text.ends_with(
                "add --cert-subject with the subject CN=\"Calisthenics + Code\", OU=\"Philosophy \
                 \"\"Deep\"\" Thoughts\", O=\"Jakub, the Victorious\", quoted by hand: it \
                 contains characters your shell may interpret even inside double quotes."
            ),
            "{text}"
        );

        let failed: Result<Vec<FakeIdentity>> = Err(anyhow!("the keychain is locked"));
        assert_eq!(
            certificate_messages(failed, None, MARCH, "x"),
            CheckMessage::Warning(
                "cannot check the certificate: the keychain is locked".to_string()
            )
        );
    }
}
