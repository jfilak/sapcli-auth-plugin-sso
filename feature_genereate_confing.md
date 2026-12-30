# Feature: `generate-config`

## 1. Motivation

sapcli starts this plugin through the `command` field of a user's
`auth_plugin` section, so the user has to know the absolute path of the
binary on the filesystem and type it into `~/.sapcli/config.yml` without
mistakes. That is hard for Windows users in particular: the binary often
lives in a folder they reached by double-clicking, paths contain backslashes
and spaces, and reading or editing YAML files on the command line is
uncomfortable.

`generate-config` lets the binary describe itself: it writes a small sapcli
configuration fragment that already contains its own absolute path and the
plugin parameters, prints that fragment, and prints the exact sapcli commands
to merge it.

## 2. Goals and non-goals

### Goals

- Maximal comfort for Windows users without any graphical tooling.
- The user can test a login with `test-login` and then generate the
  configuration by replacing only the sub-command name with `generate-config`
  in the same command line.
- Every instruction the user needs is printed ready to copy and paste into
  cmd.exe or PowerShell.
- The generated YAML is printed to the terminal as well, so nobody needs to
  open the file to review it.
- The generated file is read correctly by sapcli on every platform.

### Non-goals

- The plugin never reads, writes or locates sapcli's configuration file
  (`~/.sapcli/config.yml`, `SAPCLI_CONFIG`). Merging is sapcli's
  responsibility (`sapcli config merge`). Reasons: separation of
  responsibilities, no risk of damaging or mis-formatting the user's
  configuration, no coupling to sapcli's config format beyond the documented
  sections, and the user can review the file before it takes effect.
- No network access. `generate-config` does not log in; `test-login` is the
  tool for that.
- No interactive prompts.

## 3. User workflow

1. Find the certificate: `sap-http-session-initializer.exe list-my-certs`.
2. Test the login:

   ```bat
   sap-http-session-initializer.exe test-login --ashost cool-dev-abap.example.org --port 50001 --client 100 --cert-subject "CN=jakub@thefilaks.net, O=tinkers"
   ```

3. Replace `test-login` with `generate-config` and add the names:

   ```bat
   sap-http-session-initializer.exe generate-config --ashost cool-dev-abap.example.org --port 50001 --client 100 --cert-subject "CN=jakub@thefilaks.net, O=tinkers" --with-user sso-user --with-connection corporate-server --with-context corporate-sso
   ```

4. Review the printed YAML, then copy and paste the printed commands:

   ```bat
   sapcli config merge --source "C:\Users\jakub\sapcli-sso-user.yml"
   sapcli config use-context corporate-sso
   ```

## 4. Command line

```
sap-http-session-initializer generate-config --with-user <NAME>
    [--with-connection <NAME> | --use-connection <NAME>]
    [--with-context <NAME>]
    [--output <FILE>] [--force]
    [the options of test-login]
```

The global options `--verbose` and (Linux) `--nss-db` work as for every other
sub-command, before or after the sub-command name.

### 4.1 New options

| Option | Required | Meaning |
|---|---|---|
| `--with-user <NAME>` | yes | Name of the sapcli user entry to generate (key in `users:`). |
| `--with-connection <NAME>` | no | Also generate a sapcli connection entry with this name (key in `connections:`) from `--ashost`, `--client`, `--port`, `--ssl-server-cert`, `--no-verify`. |
| `--use-connection <NAME>` | no | Name of a connection that already exists in the user's sapcli configuration. Nothing is generated for it; it is only referenced by `--with-context`. |
| `--with-context <NAME>` | no | Also generate a sapcli context entry with this name (key in `contexts:`) linking the user from `--with-user` and the connection from `--with-connection` or `--use-connection`. |
| `--output <FILE>` | no | File to write. Default: `sapcli-<user>.yml` in the current working directory (see 6.1). |
| `--force` | no | Overwrite `--output` if it exists. |

Rules (enforced by clap where possible, otherwise by validation with exit
code 1 and a clear message):

- `--with-connection` and `--use-connection` are mutually exclusive.
- `--with-context` requires exactly one of `--with-connection` or
  `--use-connection`. Error message:
  `--with-context needs a connection: add --with-connection NAME to generate one, or --use-connection NAME to use one already in your sapcli configuration`.
- `--use-connection` without `--with-context` is accepted but has no effect;
  it is reported in verbose mode like the other ignored options (4.3).
- `--with-connection` requires `--ashost` and `--client`.
- Names (`--with-user`, `--with-connection`, `--use-connection`,
  `--with-context`) must be non-empty after trimming and must not contain
  control characters. Leading/trailing whitespace is an error, not trimmed
  silently, because the name is what the user will type in sapcli later.
  These are clap value parsers, so invalid names are usage errors (exit
  code 2).
- Every other value written to the YAML (`--cert-subject`, `--ashost`,
  `--client`, `--ssl-server-cert`, `--nss-db`, `--nss-password-file`, the
  program path) must not contain control characters: single-quoted YAML
  cannot hold them, and a raw newline would be read as a space. Exit code 1,
  e.g. `--cert-subject must not contain control characters`.

### 4.2 Options shared with `test-login`

`generate-config` accepts every option of `test-login`, so a working
`test-login` command line becomes a `generate-config` one by replacing the
sub-command name. The options are defined once in a shared clap `Args`
struct, flattened into both sub-commands, so the two cannot drift apart.
The difference: `--ashost` and `--client` are optional in `generate-config`
(required only with `--with-connection`), so the shared struct declares them
as `Option<String>` and `test-login` keeps them required by its own
validation (or by a `required` override); the existing `test-login` tests
asserting they are required must keep passing.

| `test-login` option | Used by `generate-config` for | Without `--with-connection` |
|---|---|---|
| `--cert-subject <SUBJECT>` | `users.<u>.auth_plugin.parameters.cert_subject` | used |
| `--nss-password-file <FILE>` (Linux) | `users.<u>.auth_plugin.parameters.nss_password_file`, made absolute | used |
| `--nss-db <DIR>` (global, Linux) | `users.<u>.auth_plugin.parameters.nss_db`, made absolute (see 5.3) | used |
| `--ashost <HOST>` | `connections.<c>.ashost` | ignored |
| `--client <CLIENT>` | `connections.<c>.client` | ignored |
| `--port <PORT>` | `connections.<c>.port` (default 443, always written) | ignored |
| `--ssl-server-cert <FILE>` | `connections.<c>.ssl_server_cert`, made absolute | ignored |
| `--no-verify` | `connections.<c>.ssl_verify: false` | ignored |
| `--type adt\|rest` | not a sapcli configuration field | ignored |
| `--path <PATH>` | not a sapcli configuration field | ignored |
| `--json` | no meaning without a login | ignored |

`--type` and `--path` are chosen by sapcli per command, they are not part of
a connection.

### 4.3 Ignored options

An option that is accepted but ignored never causes an error or a warning in
normal mode. In verbose mode (`--verbose`) each ignored option that was
given explicitly on the command line is reported on stderr, one line each,
saying it was ignored on purpose and why, e.g.

```
--type rest ignored on purpose: sapcli chooses the connection type per command, it is not part of the configuration
--path /sap/opu/odata ignored on purpose: sapcli chooses the request path per command, it is not part of the configuration
--json ignored on purpose: generate-config does not log in
--ashost cool-dev-abap.example.org ignored on purpose: no --with-connection given
--use-connection corporate-server ignored on purpose: no --with-context given
```

"Given explicitly" is determined with clap's `ArgMatches::value_source`
(`ValueSource::CommandLine`), so defaults (`--port 443`, `--type adt`,
`--path /sap/bc/adt/discovery`) are never reported.

Exception: `--no-verify` together with `--with-connection` is not ignored
and always prints a warning (normal mode too), because it disables server
certificate verification in the generated configuration permanently:

```
Warning: the connection corporate-server is generated with ssl_verify: false, which disables server certificate checks. Use it for diagnosis only.
```

## 5. Generated content

### 5.1 Sections

| Options | `connections:` | `users:` | `contexts:` |
|---|---|---|---|
| `--with-user` only (default) | | yes | |
| `+ --with-connection` | yes | yes | |
| `+ --with-connection + --with-context` | yes | yes | yes |
| `+ --use-connection + --with-context` | | yes | yes (refers to the existing connection) |

`current-context` is never generated: `sapcli config merge` only merges
`connections`, `users` and `contexts`. The printed instructions include
`sapcli config use-context` instead (section 7).

### 5.2 Format

Full example (`--with-user sso-user --with-connection corporate-server
--with-context corporate-sso`, Windows):

```yaml
# Generated by sap-http-session-initializer 0.0.6 generate-config
connections:
  'corporate-server':
    ashost: 'cool-dev-abap.example.org'
    client: '100'
    port: 50001
    ssl: true
users:
  'sso-user':
    auth_plugin:
      command: 'C:\Users\jakub\Tools\sap-http-session-initializer.exe'
      parameters:
        cert_subject: 'CN=jakub@thefilaks.net, O=tinkers'
contexts:
  'corporate-sso':
    connection: 'corporate-server'
    user: 'sso-user'
```

Rules:

- Section order: `connections`, `users`, `contexts`; sections that are not
  generated are omitted entirely.
- Field order inside entries is fixed as shown; optional fields follow:
  connection `ssl_server_cert`, then `ssl_verify: false`; user parameters in
  the order `cert_subject`, `nss_db`, `nss_password_file`.
- Optional fields that were not given are omitted (no empty values, no
  `null`).
- Every string scalar and every entry name is emitted single-quoted, with an
  embedded `'` doubled (`''`). This is safe for Windows backslashes, spaces,
  `:`, `,`, `=`, `#`, `"`, leading `*`, `&`, `!`, `%`, `@`, and values that
  would otherwise be read as numbers or booleans (`client: '001'`, a user
  named `yes`). Non-ASCII characters are written as UTF-8.
- `port` is an unquoted integer, `ssl` and `ssl_verify` are unquoted
  booleans: sapcli converts them anyway, but this matches sapcli's own
  `config view` output.
- `ssl: true` is always written for a generated connection: the plugin only
  supports HTTPS.
- 2-space indentation, `\n` line endings in the file (sapcli's YAML parser
  accepts both; the console output uses the platform's native newlines via
  `println!`).
- First line is a comment with the version; sapcli ignores comments.
- No secrets are ever written. `nss_password_file` is a path, never the PIN.
  `auth` (Authorization header) has no `test-login` option and is not
  generated.
- The YAML emitter is hand-written (no new runtime dependency; `serde_yaml`
  is unmaintained). Only the subset above is needed.

### 5.3 The `command` path

- Taken from `std::env::current_exe()`.
- Not canonicalized on Windows (`canonicalize` returns `\\?\C:\...`). If the
  path starts with `\\?\` followed by a drive letter, the prefix is
  stripped; `\\?\UNC\server\share` becomes `\\server\share`.
- On macOS and Linux the path is used as returned (Linux already resolves
  symlinks via `/proc/self/exe`).
- Paths given as options (`--ssl-server-cert`, `--nss-password-file`,
  `--nss-db`) are made absolute against the current directory with
  `std::path::absolute` (no symlink resolution, no existence requirement).
  For `--nss-db` a `sql:`, `dbm:`, `extern:` or `rdb:` prefix is kept and
  only the part after it is made absolute. A leading `~/` (or a bare `~`) in
  these options is expanded with `$HOME` first (Windows: `%USERPROFILE%`, also `~\`). A missing file, or a path that is not a file, is a warning (`Warning: --ssl-server-cert ca.pem
  does not exist (C:\...\ca.pem)`), not an error.
- The path must be valid Unicode; otherwise exit code 1 with
  `the path of this program is not valid Unicode and cannot be written to the configuration: <lossy path>`.

#### Location warnings

The generated `command` breaks when the binary moves or disappears. A
warning is printed (normal mode) when the binary is in a place that is
likely temporary:

- Windows: below `%TEMP%` or `%TMP%` (covers "run from inside a ZIP", which
  extracts to `%TEMP%\Temp1_*`), or a path component equal to `Downloads`
  (case-insensitive).
- macOS, Linux: below `/tmp`, `$TMPDIR`, a path component `Downloads`, or
  `target/debug` / `target/release` (a cargo build directory).

```
Warning: this program runs from C:\Users\jakub\Downloads, a folder that is often cleaned up. Move sap-http-session-initializer.exe to a permanent folder, e.g. C:\Users\jakub\Tools, and run generate-config again from there.
```

## 6. Output file

### 6.1 Location and name

- Default: `sapcli-<user>.yml` in the current working directory, where
  `<user>` is `--with-user` with every character outside `[A-Za-z0-9._-]`
  replaced by `_` (Windows forbids `\ / : * ? " < > |` in file names).
- `--output <FILE>` overrides it; a relative path is resolved against the
  current directory.
- The path printed in the instructions is always absolute.

### 6.2 Writing

- Encoding: UTF-8 without a byte-order mark. This is why the plugin writes
  the file itself rather than asking users to redirect stdout: Windows
  PowerShell 5.1 `>` writes UTF-16, and sapcli reads the file as UTF-8.
- Existing file: refused unless `--force`, using `create_new` so there is
  no race. Exit code 1:
  `C:\Users\jakub\sapcli-sso-user.yml exists; add --force to overwrite it, or choose another file with --output`.
- Not writable (e.g. current directory `C:\Windows\System32` in an
  administrator terminal): exit code 1 with the OS error and
  `Hint: run the command from a folder you can write to, e.g. cd %USERPROFILE%, or use --output`.
- The file is written completely before anything is printed to stdout, so
  stdout never shows YAML that was not saved.
- The plugin does not refuse an `--output` that points at sapcli's own
  configuration file, but it never chooses it by default and `--force` is
  required to overwrite any existing file. (Detecting sapcli's config path
  would couple the plugin to sapcli's lookup rules, which this feature avoids
  on purpose.)

## 7. Console output

- **stdout:** exactly the generated YAML, identical to the file content.
- **stderr:** everything else: warnings, verbose lines, and the
  instructions.

Order on the terminal: warnings, then the YAML (stdout), then the
instructions. Since stdout and stderr interleave on a console, stdout is
flushed before the instructions are written.

Instructions (paths and names filled in; the commands work unchanged in
cmd.exe, PowerShell, and POSIX shells):

```
Wrote C:\Users\jakub\sapcli-sso-user.yml (shown above).

Review it, then add it to your sapcli configuration:

    sapcli config merge --source "C:\Users\jakub\sapcli-sso-user.yml"

Entries whose names already exist in your sapcli configuration are kept
unchanged and reported as "Skipped". To replace them, add --overwrite:

    sapcli config merge --overwrite --source "C:\Users\jakub\sapcli-sso-user.yml"

Then switch to the new context:

    sapcli config use-context corporate-sso
```

Variants:

- Without `--with-context`, the last block is replaced by:

  ```
  Then use the user in a context, e.g.:

      sapcli config set-context <CONTEXT> --connection <CONNECTION> --user sso-user
  ```

  with `<CONNECTION>` replaced by the `--with-connection` name when given.
- With `--use-connection`, an extra line:
  `The context corporate-sso uses the connection corporate-server, which must already exist in your sapcli configuration (sapcli config get-connections).`
- Arguments in printed commands are double-quoted when they contain a space,
  a backslash, or a character special to cmd.exe or PowerShell; the file
  path is always double-quoted. A value double quotes do not protect (it
  contains `"`, `%`, `$` or `` ` ``; a name also a double or trailing
  backslash, a POSIX file path likewise) is never printed inside a command,
  where pasting it could run part of it: the command shows a placeholder
  (`<FILE>`, `<USER>`, `<CONNECTION>`, `<CONTEXT>`), and a note gives the
  value, names the characters and asks to type it in, quoted by hand. The
  `--cert-subject` hint of the certificate check does the same.
- Never uses `~`, `%VAR%` or `$env:VAR` in printed commands.

## 8. Certificate check (local, no network)

After validation and before writing, the keystore is opened with the same
parameters as the plugin (`--nss-db`, `--nss-password-file`) and the
selection the plugin will make is simulated with `cert::select`. Outcomes
are warnings only; the file is still written, because the configuration may
be generated on a machine other than the one that uses it, or before the
certificate is installed.

| Situation | Message (stderr) |
|---|---|
| keystore cannot be opened | `Warning: cannot check the certificate: <error>` |
| `--cert-subject` matches a usable certificate | verbose only: `Certificate found: <subject> (valid until <date>)` |
| `--cert-subject` matches nothing / only unusable | `Warning:` + the `cert::select` error text |
| no `--cert-subject`, exactly one usable certificate | `Hint: the configuration does not name a certificate; it works while the keystore holds exactly one usable certificate. To keep working after another one is added, add --cert-subject "<subject>".` |
| no `--cert-subject`, zero or several | `Warning:` + the `cert::select` error text |

The check never shows a prompt or dialog: it only opens the store and lists
identities (`IdentityStore::identities_non_interactive`), never acquires a
private key and never signs. The Keychain disables user interaction for the
search and skips items that need authentication, so a locked keychain is
reported as `Warning: cannot check the certificate: the keychain is
locked`. NSS never asks for a password anyway; a token that needs one is
reported as a warning.

## 9. Exit codes

- `0`: the file was written (with or without warnings).
- `1`: invalid options, file exists without `--force`, write failure, or a
  non-Unicode program path. Nothing is written to stdout in that case.
- `2`: clap usage errors (unchanged clap behaviour).

## 10. Code layout

- `src/main.rs`
  - `Command::GenerateConfig(GenerateConfigArgs)`.
  - Shared `LoginArgs` struct flattened into `TestLoginArgs` and
    `GenerateConfigArgs`; `test_login_request` keeps working on it.
  - Dispatch, ignored-option reporting (needs `ArgMatches`, so `main` parses
    with `Cli::command().get_matches()` + `Cli::from_arg_matches`), file
    writing and printing.
- `src/config_gen.rs` (new, in the library; pure, no I/O):
  - `struct SapcliConfig { connection, user, context }` built from the
    options.
  - `fn to_yaml(&SapcliConfig, version) -> String`.
  - `fn yaml_quote(&str) -> String`.
  - `fn default_file_name(user) -> String`.
  - `fn instructions(file, &SapcliConfig) -> String`.
  - `fn strip_verbatim_prefix(&Path) -> PathBuf`.
  - `fn temporary_location(&Path, env) -> Option<String>` (environment
    passed in for testability).
- `README.md`: new section "Generating the sapcli configuration" placed
  before "Usage", which then becomes the manual alternative; the
  "Installation" note about remembering the absolute path is softened to
  point at `generate-config`.

## 11. Tests

Unit tests (`src/config_gen.rs`, `src/main.rs`):

- Option parsing:
  - every `test-login` command line from the existing tests is accepted by
    `generate-config` with `test-login` replaced and `--with-user` added;
  - `--with-user` is required;
  - `--with-connection` + `--use-connection` is rejected;
  - `--with-context` without a connection is rejected with the message from
    4.1;
  - `--with-connection` without `--ashost` or `--client` is rejected;
  - `test-login` still requires `--ashost` and `--client`;
  - invalid names (empty, whitespace around, control characters) are
    rejected.
- Ignored options: reported only when given explicitly and only in verbose
  mode; defaults never reported; `--no-verify` with `--with-connection`
  warns always.
- YAML:
  - exact expected output for each row of the table in 5.1;
  - quoting: `'` doubled, backslashes kept, `client: '001'`, names like
    `yes`, `null`, `123`, `#x`, `a: b`, non-ASCII subject;
  - optional fields omitted when absent, present in the specified order.
- Round trip: dev-dependency YAML parser (e.g. `serde_norway` or
  `yaml-rust2`, dev only) parses the output back to the same values,
  including all subjects in `tests/fixtures/subjects/*.txt`.
- Paths: `\\?\C:\x` → `C:\x`, `\\?\UNC\s\sh\x` → `\\s\sh\x`; relative option
  paths made absolute; `sql:` prefix preserved for `nss_db`.
- Temporary-location detection for each listed case, and no warning for a
  normal location.
- Default file name sanitising (`a/b:c` → `sapcli-a_b_c.yml`).
- Instructions: contain the absolute quoted path, `--overwrite` variant,
  `use-context` only with `--with-context`, the `set-context` hint without
  it, the extra line with `--use-connection`.

Integration test (`tests/`): run the binary with `generate-config` in a
temporary directory; check the file exists, is UTF-8 without BOM, equals
stdout, a second run fails with exit code 1 and `--force` succeeds.

Manual check on Windows (release checklist): cmd.exe and PowerShell 5.1,
binary in a folder with spaces, then `sapcli config merge --source ...`
and a sapcli command using the new context.

## 12. Compatibility

- Plugin mode (no sub-command) and all existing sub-commands are unchanged.
- Requires a sapcli version that has `sapcli config merge` and
  `sapcli config use-context`; the README states this.
- No new runtime dependencies.
