# sapcli authentication plugin for Client Certificate SSO

This project ships a utility that makes a dummy HTTP request authenticated with
a **client certificate from your operating system's keystore** to establish a
session with an ABAP system, and then dumps the HTTP session cookies to
standard output so [sapcli](https://github.com/jfilak/sapcli) can use them to
communicate over HTTP without the need to authenticate again.

The private key never leaves the keystore, so non-exportable keys and smart
cards work:

| OS | Certificates from | TLS |
|---|---|---|
| Windows | Certificate Store, `CurrentUser\MY` (certmgr.msc → Personal) | WinHTTP + SChannel |
| macOS | Keychain identities (Keychain Access), including smart cards | rustls, signing in the Keychain |
| Linux | NSS database (`~/.pki/nssdb` or `~/.local/share/pki/nssdb`, or a Firefox profile), including smart cards via PKCS#11 | rustls, signing in NSS |

## Installation

Download the binary from [Releases](https://github.com/jfilak/sapcli-auth-plugin-sso/releases):

- **Windows:** `sap-http-session-initializer.exe`
- **macOS:** `sap-http-session-initializer-<version>-macos-universal.tar.gz`
  (Apple Silicon and Intel). Downloads are quarantined by Gatekeeper; after
  unpacking run `xattr -d com.apple.quarantine sap-http-session-initializer`.
- **Linux:** `sap-http-session-initializer-<version>-x86_64-linux-gnu.tar.gz`.
  Needs the NSS libraries, 3.44 or newer (`nss` on Fedora/RHEL, `libnss3` on
  Debian/Ubuntu), which practically every desktop has.

Put the binary in a permanent location (not a temporary directory) and
remember its absolute path; you need it in sapcli's configuration.

## Usage

Update your `~/.sapcli/config.yml`:

```yaml
connections:
  corporate-server:
    ashost: cool-dev-abap.example.org
    client: '100'
    port: 50001
    ssl: true
    sysnr: 00

users:
  sso-user:
    auth_plugin:
      command: C:\<absolute path>\sap-http-session-initializer.exe   # Windows
      # command: /usr/local/bin/sap-http-session-initializer         # macOS, Linux
      parameters:
        cert_subject: "CN=jakub@thefilaks.net, O=tinkers"

contexts:
  corporate-sso:
    user: sso-user
    connection: corporate-server

current-context: corporate-sso
```

### Parameters

| Parameter | Platforms | Meaning |
|---|---|---|
| `cert_subject` | all | Subject of the certificate to use, as printed by `list-my-certs`. Compared case-insensitively. Optional if the keystore holds exactly one usable certificate. |
| `auth` | all | Value of an `Authorization` header to send along. |
| `nss_db` | Linux | NSS database. With no value the default is probed on disk like Chromium (M146+): the legacy `sql:$HOME/.pki/nssdb` if it exists, otherwise `sql:$HOME/.local/share/pki/nssdb`. For Firefox use its profile directory, e.g. `sql:/home/jakub/.mozilla/firefox/victorious.default-release`. |
| `nss_password_file` | Linux | File whose first line is the NSS database password or token PIN. Required if the database or the smart card has one: the plugin never asks interactively. `chmod 600` it. |

Parameters a platform does not know are ignored, so one configuration file
can be shared across machines; `cert_subject` is the same on every OS.

sapcli's connection option `verify` is honoured on every platform.
`ssl_server_cert` applies only on macOS and Linux: there it names the CA
certificate(s), PEM or DER, that the server certificate is verified with
instead of the system trust store, exactly as sapcli uses it. Windows ignores
it and verifies the server with the Windows certificate stores; import a
corporate CA there (certmgr.msc → Trusted Root Certification Authorities).

### Choosing the certificate

List the certificates that have a private key. Each line is exactly what goes
into `cert_subject`:

```bash
sap-http-session-initializer list-my-certs
```

```
CN=jakub@thefilaks.net, O=tinkers
CN=filak.jakub@gmail.net, O=talkers
```

Check which certificate a subject selects:

```bash
sap-http-session-initializer find-my-certs "CN=filak.jakub@gmail.net, O=talkers"
```

Certificates that are expired, not yet valid, or whose Extended Key Usage does
not allow TLS client authentication are not used; `list-my-certs` marks them.
If several certificates have the same subject (an old and a renewed one), the
newest is used.

Add `--verbose` to any command for details (issuer, validity, key type, the
TLS handshake). On Linux, `--nss-db <DIR>` selects the NSS database.
`test-login` (below) tries a login with the connection given as options.

### Testing configuration

`test-login` logs in exactly as sapcli would, with the connection given as
command-line options, and prints one line per stage, so you can see where a
login fails. Use the values of your sapcli connection:

Windows (cmd.exe or PowerShell):

```bat
sap-http-session-initializer.exe test-login --ashost cool-dev-abap.example.org --port 50001 --client 100 --cert-subject "CN=jakub@thefilaks.net, O=tinkers"
```

macOS, Linux:

```bash
sap-http-session-initializer test-login --ashost cool-dev-abap.example.org --port 50001 \
    --client 100 --cert-subject "CN=jakub@thefilaks.net, O=tinkers"
```

```
[ OK ] Keystore opened: NSS database sql:/home/jakub/.local/share/pki/nssdb
[ OK ] Certificate found: CN=jakub@thefilaks.net, O=tinkers (valid until 2027-06-30)
[ OK ] Host name resolved: cool-dev-abap.example.org -> 10.20.30.40
[ OK ] Server requested a client certificate
[ OK ] Server certificate trusted: CN=cool-dev-abap.example.org (issuer CN=Corp CA)
[ OK ] Handshake signed with the private key: RSA_PSS_SHA256
[ OK ] HTTP request sent: GET https://cool-dev-abap.example.org:50001/sap/bc/adt/discovery?sap-client=100
[ OK ] HTTP response received: 200
[ OK ] Session cookies received: SAP_SESSIONID_XYZ_100, sap-usercontext
Login succeeded.
```

The login succeeds if the server answers 2xx with at least one session cookie.
Otherwise the failed stage is marked `[FAIL]` with the error and a hint, e.g.

```
[FAIL] HTTP response received: 401
       Hint: The certificate is probably not mapped to an SAP user, or not issued by a CA the server accepts (see --verbose "Acceptable CA"). See Troubleshooting in the README.
Login failed.
```

and the command exits with a non-zero status. On Windows, WinHTTP reports the
name resolution, the TCP connection (`TCP connection established: <IP>`) and
the request; a server certificate is only reported when it is not trusted. On
macOS and Linux the proxy from `HTTPS_PROXY` is shown, if set. `test-login`
implies `--verbose`, so the other lines are details (acceptable CAs, the TLS
handshake). All of it goes to stderr; cookie values are never printed.

Options (only `--ashost` and `--client` are required):

| Option | Default | Meaning |
|---|---|---|
| `--ashost <HOST>` | | Host name of the SAP system |
| `--client <CLIENT>` | | SAP client |
| `--port <PORT>` | `443` | HTTPS port |
| `--cert-subject <SUBJECT>` | | As the `cert_subject` parameter |
| `--ssl-server-cert <FILE>` | | As sapcli's `ssl_server_cert` (macOS, Linux) |
| `--no-verify` | | As sapcli's `verify: false`; for diagnosis only |
| `--type adt\|rest` | `adt` | `adt` sends GET, `rest` sends HEAD |
| `--path <PATH>` | `/sap/bc/adt/discovery` | Path of the request |
| `--nss-db <DIR>`, `--nss-password-file <FILE>` | | As the `nss_db` and `nss_password_file` parameters (Linux) |
| `--json` | | Also print the plugin response to stdout, **including the cookie values** |

#### Advanced: a request on standard input

Without a command the binary runs as the plugin, exactly as sapcli starts it:
it reads the request (JSON) from stdin and prints the cookies (JSON) to
stdout. To feed it a request by hand, write the connection to a file, e.g.
`config.json`:

```json
{
  "connection": {
    "proto": "https",
    "ashost": "cool-dev-abap.example.org",
    "port": "50001",
    "client": "100",
    "type": "adt",
    "path": "/sap/bc/adt/discovery",
    "sysnr": null,
    "verify": true,
    "ssl_server_cert": null
  },
  "parameters": {
    "cert_subject": "CN=jakub@thefilaks.net, O=tinkers"
  }
}
```

and pipe it in:

```bat
:: cmd.exe
type config.json | sap-http-session-initializer.exe
```

```powershell
# PowerShell
Get-Content config.json | .\sap-http-session-initializer.exe
```

```bash
# macOS, Linux
sap-http-session-initializer < config.json
```

Add `--verbose` to see the stage lines there too.

## Where the certificate lives

- **Windows:** `certmgr.msc` → Personal → Certificates.
- **macOS:** Keychain Access → My Certificates. Check with
  `security find-identity -v -p ssl-client`. To add one, import the PKCS#12
  file (File → Import Items). The first use shows "sap-http-session-initializer
  wants to sign using key … in your keychain"; choose *Always Allow*.
- **Linux:** an NSS database. Chromium (since M146) and many system tools use
  `~/.local/share/pki/nssdb`, falling back to the legacy `~/.pki/nssdb` when it
  already exists; Firefox keeps its own in its profile directory. The plugin's
  default follows the same order: the legacy `~/.pki/nssdb` if present,
  otherwise the shared `~/.local/share/pki/nssdb`. Point the commands below at
  the database you actually use (the shared location if you have neither) so you
  do not inspect the wrong store or create a legacy one that then takes
  precedence:

  ```bash
  NSSDIR="$HOME/.local/share/pki/nssdb"   # or $HOME/.pki/nssdb, if that is the one you use
  certutil -L -d "sql:$NSSDIR"            # list; user certificates have trust flags u,u,u
  ```

  (package `nss-tools` / `libnss3-tools`). To add a PKCS#12 file to that same
  database:

  ```bash
  mkdir -p "$NSSDIR"
  certutil -N -d "sql:$NSSDIR" --empty-password   # only if the database does not exist
  pk12util -i jakub-the-victorious.p12 -d "sql:$NSSDIR"
  ```

  Smart cards work if their PKCS#11 module (e.g. OpenSC) is registered in the
  database: `modutil -list -dbdir "sql:$NSSDIR"`.

## Troubleshooting

`test-login` (see [Testing configuration](#testing-configuration)) shows the
stage a login fails in; the entries below name it.

- **`[FAIL] Host name resolved`:** the host name in `ashost` is unknown. Check
  the spelling, the VPN, and the proxy settings (behind a proxy the name
  resolved may be the proxy's).
- **`[FAIL] TCP connection established`** (connection refused or timed out):
  check the port, the firewall and the VPN.
- **"the server did not request a client certificate during the TLS
  handshake"** (macOS, Linux; `test-login` shows no `Server requested a client
  certificate` line): the server may ask for the certificate only
  after the handshake (TLS 1.2 renegotiation or TLS 1.3 post-handshake
  authentication), which works with Windows/WinHTTP but not with the macOS
  and Linux builds. Check it with OpenSSL ≥ 1.1.1 (not macOS's LibreSSL):

  ```bash
  HOST=cool-dev-abap.example.org PORT=50001 URLPATH='/sap/bc/adt/discovery?sap-client=100'
  printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$URLPATH" "$HOST" \
    | openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -tls1_2 -ign_eof -msg 2>&1 \
    | grep -E 'HelloRequest|CertificateRequest|Finished|^HTTP/1\.[01] '
  ```

  A `HelloRequest` line, or a `CertificateRequest` after the `Finished`
  lines, means the server asks late. Please open an issue with the output.
  This is check S2 of the complete checklist in `cross-platform-support.md`,
  section 12.1.
- **`invalid peer certificate: UnknownIssuer`** (macOS, Linux; `[FAIL] Server
  certificate trusted`): the server's CA is not trusted. Install the corporate
  root CA into the system trust store or point `ssl_server_cert`
  (`--ssl-server-cert`) at it; use `verify: false` (`--no-verify`) only for
  temporary diagnosis because it disables server certificate checks. Note that
  macOS and Linux require the host name in the server certificate's
  subjectAltName; Windows also accepts it in the CN. On Windows the same stage
  names the problem (unknown CA, CN invalid, date invalid, revoked); import a
  corporate CA in certmgr.msc → Trusted Root Certification Authorities.
- **The server answers 401/403** (`[FAIL] HTTP response received: 401`): it
  did not accept the certificate, usually because it is not mapped to an SAP
  user. Check with `--verbose` which CAs the server accepts ("Acceptable CA").
- **`[FAIL] HTTP request sent` with a TLS alert** (macOS, Linux): the server
  closed the connection after the handshake, which usually means it rejected
  the client certificate; check "Acceptable CA" as above.
- **"the server redirected to another origin"** (macOS, Linux): redirects are
  followed only to the same scheme, host and port, so the client certificate
  is never offered to a server you did not configure. Point the connection
  (`ashost`, `port`) at the server the error names, if you trust it.
- **Linux, "needs a password or PIN, and this tool does not ask for it":** the
  NSS database or the smart card is protected; set `nss_password_file`.
- **`SSLKEYLOGFILE`** (macOS, Linux): set it to a file name to decrypt a
  captured handshake in Wireshark.

## Building from source

Rust ≥ 1.85 (`rustup`), then `cargo build --release`.

- **Linux:** a C compiler (for `ring`) and the NSS libraries. Install
  `nss-devel` (Fedora/RHEL/Alma) or `libnss3-dev` (Debian/Ubuntu) so
  pkg-config finds them; without it the build links `-lnss3 -lnssutil3
  -lnspr4` from the default library path and prints a warning. The NSS
  headers are not needed. `NSS_LIB_DIR` overrides the library directory.
- **macOS:** Xcode command line tools.
- **Windows:** the MSVC toolchain.

Tests: `cargo test`. On Linux the NSS end-to-end tests need `certutil`
(`nss-tools` / `libnss3-tools`) on `PATH` or in `NSS_TOOLS_DIR`, so they are
reported as ignored; run them with `cargo test -- --include-ignored`.

The design is described in [cross-platform-support.md](cross-platform-support.md).
