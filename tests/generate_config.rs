//! `generate-config` run as a program, in a temporary directory: the file it
//! writes, stdout, stderr and the exit codes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BINARY: &str = env!("CARGO_BIN_EXE_sap-http-session-initializer");

fn run(dir: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(BINARY);
    command.arg("generate-config").args(args).current_dir(dir);
    // Keep the certificate check away from a developer's own NSS database.
    if !cfg!(windows) {
        command.env("HOME", dir);
    }
    command.output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The `command:` value of the generated YAML.
fn command_path(yaml: &str) -> PathBuf {
    let line = yaml
        .lines()
        .find_map(|line| line.strip_prefix("      command: '"))
        .unwrap_or_else(|| panic!("no command line:\n{yaml}"));
    PathBuf::from(line.strip_suffix('\'').unwrap().replace("''", "'"))
}

#[test]
fn generate_config_writes_shows_and_explains() {
    let dir = tempfile::tempdir().unwrap();
    let args = [
        "--with-user",
        "sso-user",
        "--with-connection",
        "c",
        "--with-context",
        "x",
        "--ashost",
        "h",
        "--client",
        "001",
        "--port",
        "50001",
    ];

    let output = run(dir.path(), &args);
    let err = stderr(&output);
    assert!(output.status.success(), "{err}");
    let file = dir.path().join("sapcli-sso-user.yml");
    let content = std::fs::read(&file).unwrap();
    assert!(!content.starts_with(b"\xEF\xBB\xBF"), "BOM");
    let yaml = String::from_utf8(content.clone()).unwrap();
    assert_eq!(output.stdout, content, "stdout differs from the file");
    assert!(yaml.contains("\n    client: '001'\n"), "{yaml}");
    assert!(yaml.contains("\n    port: 50001\n"), "{yaml}");
    assert!(yaml.contains("\ncontexts:\n  'x':\n"), "{yaml}");
    assert_eq!(
        std::fs::canonicalize(command_path(&yaml)).unwrap(),
        std::fs::canonicalize(BINARY).unwrap()
    );
    assert!(err.contains("sapcli config merge --source \""), "{err}");
    assert!(err.contains("sapcli-sso-user.yml\"\n"), "{err}");
    assert!(err.contains("sapcli config use-context x\n"), "{err}");
    // A cargo build directory counts as temporary (Unix rule).
    let cargo_build = ["/target/debug/", "/target/release/"]
        .iter()
        .any(|dir| BINARY.contains(dir));
    if !cfg!(windows) && cargo_build {
        assert!(err.contains("a folder that is often cleaned up"), "{err}");
    }

    // The file exists now.
    let output = run(dir.path(), &args);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(output.stdout.is_empty());
    assert!(err.contains("exists; add --force"), "{err}");
    assert_eq!(std::fs::read(&file).unwrap(), content);

    let mut changed: Vec<&str> = args
        .iter()
        .map(|&arg| if arg == "50001" { "44300" } else { arg })
        .collect();
    changed.push("--force");
    let output = run(dir.path(), &changed);
    assert!(output.status.success(), "{}", stderr(&output));
    let yaml = std::fs::read_to_string(&file).unwrap();
    assert!(yaml.contains("\n    port: 44300\n"), "{yaml}");
    assert_eq!(output.stdout, yaml.as_bytes());
}

#[test]
fn generate_config_errors_write_nothing() {
    let dir = tempfile::tempdir().unwrap();

    let output = run(dir.path(), &["--with-user", "u", "--with-context", "x"]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(output.stdout.is_empty());
    assert!(err.contains("--with-context needs a connection"), "{err}");

    // Usage errors are clap's: exit code 2.
    let output = run(dir.path(), &["--with-user", " u"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(output.stdout.is_empty());

    let output = run(
        dir.path(),
        &["--with-user", "u", "--output", "missing/dir/x.yml"],
    );
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(output.stdout.is_empty());
    assert!(err.contains("Error: cannot write "), "{err}");
    assert!(err.contains("Hint: run the command from a folder"), "{err}");

    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
