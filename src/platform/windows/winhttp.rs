//! The request over WinHTTP. SChannel does the TLS handshake and uses the
//! private key where it is stored (CSP/KSP, smart card), so non-exportable
//! keys work. WinHTTP also handles TLS renegotiation, post-handshake client
//! authentication and the automatic (WPAD/PAC) proxy.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
use windows::Win32::Networking::WinHttp::*;
use windows::Win32::Security::Cryptography::CERT_CONTEXT;
use windows::core::{PCWSTR, PWSTR};

use super::WindowsIdentity;
use super::error::winhttp_error_message;
use crate::progress::{Progress, Stage};
use crate::session::{HttpRequest, HttpResponse};

/// Convert a Rust &str into a NUL-terminated UTF-16 Vec<u16>.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A component WinHttpCrackUrl located in `url` (pointer + length into it).
/// Empty if the component is missing; never reads through a NULL pointer.
///
/// # Safety
/// `ptr` and `len` must come from WinHttpCrackUrl run on `url`.
unsafe fn component(url: &[u16], ptr: PWSTR, len: u32) -> &[u16] {
    if ptr.is_null() || len == 0 {
        return &[];
    }
    debug_assert!(url.as_ptr_range().contains(&ptr.0.cast_const()));
    // SAFETY: WinHttpCrackUrl points into `url`, which the result borrows.
    unsafe { std::slice::from_raw_parts(ptr.0, len as usize) }
}

/// The object name for WinHttpOpenRequest, NUL-terminated: the path (`/` if
/// empty) and the query. WinHttpCrackUrl's extra info is `?query#fragment`;
/// a fragment is never sent to the server.
fn object_name(path: &[u16], extra_info: &[u16]) -> Vec<u16> {
    let query = match extra_info.iter().position(|&c| c == u16::from(b'#')) {
        Some(fragment) => &extra_info[..fragment],
        None => extra_info,
    };
    let mut name: Vec<u16> = if path.is_empty() {
        vec![u16::from(b'/')]
    } else {
        path.to_vec()
    };
    name.extend_from_slice(query);
    name.push(0);
    name
}

/// RAII wrapper for WinHTTP handles (HINTERNET).
struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: we own this handle.
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

/// The notifications [`status_callback`] handles. Each
/// `WINHTTP_CALLBACK_FLAG_*` of these is the same bit as its status.
const CALLBACK_FLAGS: u32 = WINHTTP_CALLBACK_STATUS_RESOLVING_NAME
    | WINHTTP_CALLBACK_STATUS_NAME_RESOLVED
    | WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER
    | WINHTTP_CALLBACK_STATUS_REQUEST_SENT
    | WINHTTP_CALLBACK_FLAG_SECURE_FAILURE;

/// What the status callback reports to. The request handle's context value
/// points to it, so it must outlive the callback registration
/// ([`CallbackRegistration`]).
struct Tracker {
    progress: Arc<dyn Progress>,
    /// `GET https://…`, for the request stage.
    request_line: String,
    /// The name WinHTTP resolves: the server's, or the proxy's.
    resolving: Mutex<String>,
    resolved: AtomicBool,
    connected: AtomicBool,
    sent: AtomicBool,
    /// The `WINHTTP_CALLBACK_STATUS_FLAG_*` of a SECURE_FAILURE, 0 if none.
    secure_failure: AtomicU32,
}

impl Tracker {
    /// Handle one notification.
    ///
    /// # Safety
    /// `info` and `info_len` must be what WinHTTP passed for `status`.
    unsafe fn on_status(&self, status: u32, info: *mut c_void, info_len: u32) {
        match status {
            WINHTTP_CALLBACK_STATUS_RESOLVING_NAME => {
                // SAFETY: the server name, a NUL-terminated wide string.
                let name = unsafe { wide_from_ptr(info) };
                *self.resolving.lock().unwrap_or_else(|e| e.into_inner()) = name;
            }
            WINHTTP_CALLBACK_STATUS_NAME_RESOLVED => {
                // SAFETY: the IP address, a NUL-terminated wide string.
                let ip = unsafe { wide_from_ptr(info) };
                if !self.resolved.swap(true, Ordering::Relaxed) {
                    let name = self
                        .resolving
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    self.progress.ok(Stage::Dns, &format!("{name} -> {ip}"));
                }
            }
            WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER => {
                // SAFETY: the IP address, a NUL-terminated wide string.
                let ip = unsafe { wide_from_ptr(info) };
                if !self.connected.swap(true, Ordering::Relaxed) {
                    self.progress.ok(Stage::Tcp, &ip);
                }
            }
            WINHTTP_CALLBACK_STATUS_REQUEST_SENT => {
                if !self.sent.swap(true, Ordering::Relaxed) {
                    self.progress.ok(Stage::RequestSent, &self.request_line);
                }
            }
            WINHTTP_CALLBACK_STATUS_SECURE_FAILURE
                if !info.is_null() && info_len as usize >= std::mem::size_of::<u32>() =>
            {
                // SAFETY: a DWORD of flags.
                let flags = unsafe { info.cast::<u32>().read_unaligned() };
                self.secure_failure.fetch_or(flags, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Report the stage a failed WinHTTP call with error `code` failed in.
    fn report_error(&self, code: u32) {
        let flags = self.secure_failure.load(Ordering::Relaxed);
        let stage = failed_stage(code, self.connected.load(Ordering::Relaxed), flags);
        let message = winhttp_error_message(code);
        let detail = match stage {
            Stage::ServerCert if flags != 0 => {
                format!("{} ({message})", secure_failure_text(flags))
            }
            Stage::RequestSent | Stage::Response => format!("{}: {message}", self.request_line),
            _ => message,
        };
        self.progress.fail(stage, &detail);
    }
}

/// Which stage a WinHTTP error belongs to.
fn failed_stage(code: u32, connected: bool, secure_flags: u32) -> Stage {
    match code {
        ERROR_WINHTTP_NAME_NOT_RESOLVED => Stage::Dns,
        ERROR_WINHTTP_CANNOT_CONNECT => Stage::Tcp,
        ERROR_WINHTTP_SECURE_CHANNEL_ERROR => Stage::Handshake,
        ERROR_WINHTTP_SECURE_FAILURE
            if secure_flags & !WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR == 0 =>
        {
            Stage::Handshake
        }
        ERROR_WINHTTP_SECURE_FAILURE
        | ERROR_WINHTTP_SECURE_INVALID_CA
        | ERROR_WINHTTP_SECURE_CERT_CN_INVALID
        | ERROR_WINHTTP_SECURE_CERT_DATE_INVALID
        | ERROR_WINHTTP_SECURE_CERT_REVOKED
        | ERROR_WINHTTP_SECURE_CERT_REV_FAILED
        | ERROR_WINHTTP_SECURE_INVALID_CERT
        | ERROR_WINHTTP_SECURE_CERT_WRONG_USAGE => Stage::ServerCert,
        ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED => Stage::ClientCertRequested,
        _ if !connected => Stage::Tcp,
        _ => Stage::RequestSent,
    }
}

/// The problems a SECURE_FAILURE's flags name.
fn secure_failure_text(flags: u32) -> String {
    const NAMES: &[(u32, &str)] = &[
        (
            WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA,
            "the issuing CA is not trusted (unknown CA)",
        ),
        (
            WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID,
            "CN invalid: the certificate is not issued for this host name",
        ),
        (
            WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID,
            "date invalid: expired or not yet valid",
        ),
        (
            WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED,
            "the certificate is revoked",
        ),
        (
            WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED,
            "the revocation check failed",
        ),
        (
            WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT,
            "the certificate is invalid",
        ),
        (
            WINHTTP_CALLBACK_STATUS_FLAG_CERT_WRONG_USAGE,
            "the certificate is not for server authentication",
        ),
        (
            WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR,
            "security channel error",
        ),
    ];
    let names: Vec<&str> = NAMES
        .iter()
        .filter(|(flag, _)| flags & flag != 0)
        .map(|(_, name)| *name)
        .collect();
    if names.is_empty() {
        format!("flags {flags:#x}")
    } else {
        names.join(", ")
    }
}

/// A NUL-terminated wide string from a status notification, at most 256
/// characters (host names and IP addresses).
///
/// # Safety
/// `ptr` must be NULL or point to a NUL-terminated UTF-16 string.
unsafe fn wide_from_ptr(ptr: *const c_void) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let ptr = ptr.cast::<u16>();
    let mut len = 0;
    // SAFETY: the string is NUL-terminated (caller); we stop at the NUL.
    while len < 256 && unsafe { ptr.add(len).read_unaligned() } != 0 {
        len += 1;
    }
    let chars: Vec<u16> = (0..len)
        // SAFETY: within the string, see above.
        .map(|i| unsafe { ptr.add(i).read_unaligned() })
        .collect();
    String::from_utf16_lossy(&chars)
}

/// WinHTTP's status callback: forwards to the [`Tracker`] in the handle's
/// context value.
unsafe extern "system" fn status_callback(
    _handle: *mut c_void,
    context: usize,
    status: u32,
    info: *mut c_void,
    info_len: u32,
) {
    if context == 0 {
        return;
    }
    // SAFETY: `context` is the Tracker send() registered, which outlives the
    // registration (CallbackRegistration).
    let tracker = unsafe { &*(context as *const Tracker) };
    // Never unwind into WinHTTP.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: WinHTTP's own arguments for `status`.
        unsafe { tracker.on_status(status, info, info_len) }
    }));
}

/// Removes the status callback from the request handle when dropped, before
/// the handle and the [`Tracker`] go away.
struct CallbackRegistration(*mut c_void);

impl Drop for CallbackRegistration {
    fn drop(&mut self) {
        // SAFETY: the request handle is still open (dropped after this).
        unsafe {
            let _ = WinHttpSetStatusCallback(self.0, None, 0, 0);
        }
    }
}

/// Send `req` with the client certificate of `identity` and collect the
/// response's status and `Set-Cookie` headers. Name resolution, the
/// connection, server certificate failures and the request are reported to
/// `progress` from WinHTTP's status callback.
pub(super) fn send(
    identity: &WindowsIdentity,
    req: &HttpRequest,
    progress: &Arc<dyn Progress>,
) -> Result<HttpResponse> {
    // Declared before the handles: it must outlive them.
    let tracker = Tracker {
        progress: Arc::clone(progress),
        request_line: format!("{} {}", req.method.as_str(), req.url),
        resolving: Mutex::new(String::new()),
        resolved: AtomicBool::new(false),
        connected: AtomicBool::new(false),
        sent: AtomicBool::new(false),
        secure_failure: AtomicU32::new(0),
    };

    // 1. Crack the URL into components.
    let url_w = wide(&req.url);
    let mut comps = URL_COMPONENTS {
        dwStructSize: std::mem::size_of::<URL_COMPONENTS>() as u32,
        // Setting dwXxxLength = u32::MAX with a null pointer tells WinHttpCrackUrl
        // to fill in pointers + lengths into the original url_w buffer (no copies).
        dwSchemeLength: u32::MAX,
        dwHostNameLength: u32::MAX,
        dwUrlPathLength: u32::MAX,
        dwExtraInfoLength: u32::MAX,
        ..Default::default()
    };
    // SAFETY: `url_w` outlives every pointer WinHttpCrackUrl stores in `comps`.
    unsafe {
        WinHttpCrackUrl(&url_w, 0, &mut comps).context("WinHttpCrackUrl failed")?;
    }

    if comps.nScheme != WINHTTP_INTERNET_SCHEME_HTTPS {
        bail!("Only HTTPS URLs are supported (client-cert auth requires TLS)");
    }

    // SAFETY: all three were set by WinHttpCrackUrl on `url_w`.
    let (host, path, extra_info) = unsafe {
        (
            component(&url_w, comps.lpszHostName, comps.dwHostNameLength),
            component(&url_w, comps.lpszUrlPath, comps.dwUrlPathLength),
            component(&url_w, comps.lpszExtraInfo, comps.dwExtraInfoLength),
        )
    };
    let mut host_z: Vec<u16> = host.to_vec();
    host_z.push(0);
    // WinHttpOpenRequest wants the object name including the query.
    let path_z = object_name(path, extra_info);

    let method_w = wide(req.method.as_str());
    let agent_w = wide("wincertauth/0.1");

    // 2. Session → Connection → Request.
    // SAFETY: every pointer passed below points to a live, NUL-terminated buffer.
    let session = unsafe {
        WinHttpOpen(
            PCWSTR(agent_w.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        bail!("WinHttpOpen failed: {:?}", unsafe { GetLastError() });
    }
    let session = WinHttpHandle(session);

    let conn = unsafe { WinHttpConnect(session.0, PCWSTR(host_z.as_ptr()), comps.nPort, 0) };
    if conn.is_null() {
        bail!("WinHttpConnect failed: {:?}", unsafe { GetLastError() });
    }
    let conn = WinHttpHandle(conn);

    let request = unsafe {
        WinHttpOpenRequest(
            conn.0,
            PCWSTR(method_w.as_ptr()),
            PCWSTR(path_z.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            ptr::null(),
            WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH,
        )
    };
    if request.is_null() {
        bail!("WinHttpOpenRequest failed: {:?}", unsafe { GetLastError() });
    }
    let request = WinHttpHandle(request);

    // Stage reports: the context value is what the callback gets as dwContext.
    let context = (&tracker as *const Tracker as usize).to_ne_bytes();
    // SAFETY: `tracker` outlives the registration below, which is removed
    // before the request handle is closed.
    unsafe {
        WinHttpSetOption(
            Some(request.0),
            WINHTTP_OPTION_CONTEXT_VALUE,
            Some(context.as_slice()),
        )
        .context("WinHttpSetOption(CONTEXT_VALUE) failed")?;
        // Without the callback the request still works, only unreported.
        let _ = WinHttpSetStatusCallback(request.0, Some(status_callback), CALLBACK_FLAGS, 0);
    }
    let _registration = CallbackRegistration(request.0);

    // 3. Bind the client cert to the request.
    //
    // The server *might* not ask for a client cert until after we send the
    // first time, in which case WinHttpSendRequest returns
    // ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED and we'd set the option then and
    // retry. Setting it up front is simpler and always works when we already
    // know we want to authenticate.
    //
    // The option buffer is the CERT_CONTEXT struct itself; WinHTTP duplicates
    // the context internally.
    let cert: &CERT_CONTEXT = identity.context();
    // SAFETY: `cert` is a valid reference to a context CryptoAPI allocated, so
    // all size_of::<CERT_CONTEXT>() bytes of it are readable for the borrow.
    let cert_bytes = unsafe {
        std::slice::from_raw_parts(
            (cert as *const CERT_CONTEXT).cast::<u8>(),
            std::mem::size_of::<CERT_CONTEXT>(),
        )
    };
    unsafe {
        WinHttpSetOption(
            Some(request.0),
            WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
            Some(cert_bytes),
        )
        .context("WinHttpSetOption(CLIENT_CERT_CONTEXT) failed")?;
    }

    if !req.verify_tls {
        let flags: u32 = SECURITY_FLAG_IGNORE_UNKNOWN_CA
            | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
            | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
            | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        unsafe {
            WinHttpSetOption(
                Some(request.0),
                WINHTTP_OPTION_SECURITY_FLAGS,
                Some(flags.to_ne_bytes().as_slice()),
            )
            .context("WinHttpSetOption(SECURITY_FLAGS) failed")?;
        }
    }
    if req.ssl_server_cert.is_some() {
        crate::verbose!(
            "Note: ssl_server_cert is ignored on Windows; the server is verified with the \
             Windows certificate stores"
        );
    }

    if let Some(auth) = &req.authorization {
        let header: Vec<u16> = format!("Authorization: {auth}").encode_utf16().collect(); // no NUL
        unsafe {
            WinHttpAddRequestHeaders(request.0, &header, WINHTTP_ADDREQ_FLAG_ADD)
                .context("WinHttpAddRequestHeaders failed")?;
        }
    }

    // 4. Send + receive.
    if unsafe { WinHttpSendRequest(request.0, None, None, 0, 0, 0) }.is_err() {
        let code = unsafe { GetLastError().0 };
        tracker.report_error(code);
        bail!("WinHttpSendRequest failed: {}", winhttp_error_message(code));
    }
    if unsafe { WinHttpReceiveResponse(request.0, ptr::null_mut()) }.is_err() {
        let code = unsafe { GetLastError().0 };
        tracker.report_error(code);
        bail!(
            "WinHttpReceiveResponse failed: {}",
            winhttp_error_message(code)
        );
    }

    // 5. Status and all Set-Cookie headers. Failures before WinHttpSendRequest
    // are left to the session, which reports them as Stage::Setup.
    (|| -> Result<HttpResponse> {
        Ok(HttpResponse {
            status: read_status(request.0)?,
            set_cookies: read_cookies(request.0)?,
        })
    })()
    .inspect_err(|err| {
        tracker.progress.fail(
            Stage::Response,
            &format!("{}: {err:#}", tracker.request_line),
        )
    })
}

fn read_status(request: *mut c_void) -> Result<u16> {
    let mut status: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: `status` has room for the u32 that FLAG_NUMBER asks for.
    unsafe {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as *mut c_void),
            &mut size,
            ptr::null_mut(),
        )
        .context("WinHttpQueryHeaders(STATUS_CODE) failed")?;
    }
    Ok(u16::try_from(status).unwrap_or(0))
}

/// Query every Set-Cookie header of the response. The index starts at 0 and
/// is incremented by WinHttpQueryHeaders until it fails with
/// ERROR_WINHTTP_HEADER_NOT_FOUND.
fn read_cookies(request: *mut c_void) -> Result<Vec<String>> {
    const ERROR_WINHTTP_HEADER_NOT_FOUND: u32 = 12150;

    let mut index: u32 = 0;
    let mut cookies = Vec::new();
    loop {
        // First call with a null buffer to get the required size.
        let mut size: u32 = 0;
        let sizing = unsafe {
            WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_SET_COOKIE,
                PCWSTR::null(),
                None,
                &mut size,
                &mut index,
            )
        };
        if sizing.is_err() {
            let err = unsafe { GetLastError() };
            if err.0 == ERROR_WINHTTP_HEADER_NOT_FOUND {
                break; // no more cookies
            }
            if err != ERROR_INSUFFICIENT_BUFFER {
                return Err(anyhow!("WinHttpQueryHeaders sizing call failed: {err:?}"));
            }
        }

        // size is in BYTES, including the terminating NUL.
        let mut buf: Vec<u16> = vec![0u16; (size as usize) / 2];
        unsafe {
            WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_SET_COOKIE,
                PCWSTR::null(),
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut size,
                &mut index,
            )
            .context("WinHttpQueryHeaders data call failed")?;
        }

        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        cookies.push(String::from_utf16_lossy(&buf[..end]));
    }
    Ok(cookies)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(path: &str, extra_info: &str) -> String {
        let path: Vec<u16> = path.encode_utf16().collect();
        let extra_info: Vec<u16> = extra_info.encode_utf16().collect();
        let mut name = object_name(&path, &extra_info);
        assert_eq!(name.pop(), Some(0), "NUL-terminated");
        String::from_utf16(&name).unwrap()
    }

    #[test]
    fn object_name_is_path_and_query() {
        assert_eq!(
            name("/sap/bc/adt/discovery", "?sap-client=100"),
            "/sap/bc/adt/discovery?sap-client=100"
        );
        assert_eq!(name("/sap/bc/adt/discovery", ""), "/sap/bc/adt/discovery");
    }

    #[test]
    fn object_name_never_starts_without_a_slash() {
        assert_eq!(name("", "?sap-client=100"), "/?sap-client=100");
        assert_eq!(name("", ""), "/");
    }

    #[test]
    fn object_name_drops_the_fragment() {
        assert_eq!(
            name(
                "/sap/bc/adt/discovery",
                "?sap-client=100#jakub-is-victorious"
            ),
            "/sap/bc/adt/discovery?sap-client=100"
        );
        assert_eq!(name("/fabulous", "#only-a-fragment"), "/fabulous");
    }

    #[test]
    fn errors_are_attributed_to_their_stage() {
        assert_eq!(
            failed_stage(ERROR_WINHTTP_NAME_NOT_RESOLVED, false, 0),
            Stage::Dns
        );
        assert_eq!(
            failed_stage(ERROR_WINHTTP_CANNOT_CONNECT, false, 0),
            Stage::Tcp
        );
        assert_eq!(failed_stage(ERROR_WINHTTP_TIMEOUT, false, 0), Stage::Tcp);
        assert_eq!(
            failed_stage(ERROR_WINHTTP_TIMEOUT, true, 0),
            Stage::RequestSent
        );
        assert_eq!(
            failed_stage(
                ERROR_WINHTTP_SECURE_FAILURE,
                true,
                WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA
            ),
            Stage::ServerCert
        );
        assert_eq!(
            failed_stage(ERROR_WINHTTP_SECURE_FAILURE, true, 0),
            Stage::Handshake
        );
        assert_eq!(
            failed_stage(ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED, true, 0),
            Stage::ClientCertRequested
        );
    }

    #[test]
    fn secure_failure_flags_are_named() {
        let text = secure_failure_text(
            WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA | WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID,
        );
        assert!(text.contains("unknown CA"), "{text}");
        assert!(text.contains("CN invalid"), "{text}");
        assert_eq!(secure_failure_text(0x0400_0000), "flags 0x4000000");
    }
}
