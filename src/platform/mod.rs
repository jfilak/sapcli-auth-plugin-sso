//! The boundary between platform code and shared code.
//!
//! Each keystore has a backend module implementing [`IdentityStore`]. Exactly
//! one backend is compiled into a binary and exported as [`NativeStore`], so
//! dispatch is static:
//!
//! | target | backend | TLS + HTTP |
//! |---|---|---|
//! | Windows | `windows`: CryptoAPI `CurrentUser\MY` | WinHTTP + SChannel |
//! | macOS | `keychain`: Keychain identities | rustls + reqwest |
//! | Linux, other Unix | `nss`: NSS database | rustls + reqwest |
//!
//! Backends are named after the technology, not the OS, so FreeBSD and other
//! Unixes use the NSS backend unchanged.
//!
//! ## Checking without interaction
//!
//! `generate-config` checks the certificate the plugin would select with
//! [`IdentityStore::open`] and [`IdentityStore::identities_non_interactive`]
//! only. That must never show a prompt or dialog: it never acquires a private
//! key and never signs, and
//!
//! * Windows only enumerates `CurrentUser\MY` and queries certificate
//!   properties, which never shows CSP or smart-card UI;
//! * NSS has no interactive password callback at all; in check-only mode
//!   (`nss::set_check_only`) a token that needs a PIN is reported as a
//!   warning instead of an error;
//! * the Keychain disables user interaction and skips items that need
//!   authentication, so a locked keychain is reported instead of unlocked.

use std::sync::Arc;

use anyhow::Result;

use crate::progress::Progress;
use crate::protocol::PluginParameters;
use crate::session::{HttpRequest, HttpResponse};

/// A certificate plus a handle to its private key. The key itself never
/// leaves the platform keystore.
pub trait Identity {
    /// DER-encoded leaf certificate. Subject, EKU and validity are derived
    /// from it in shared code ([`crate::cert`]), identically on every platform.
    fn cert_der(&self) -> &[u8];

    /// The subject as the platform's own API renders it, if that is what the
    /// tool used to match `cert_subject` against (Windows: `CertNameToStrW`).
    /// Used to keep existing configurations working and for the old/new
    /// comparison in `list-my-certs`, which reports any difference.
    fn native_subject(&self) -> Option<String> {
        None
    }
}

/// A keystore. Implemented once per backend.
pub trait IdentityStore: Sized {
    type Identity: Identity;

    /// Open the store. `params` are the sapcli plugin parameters (e.g. `nss_db`).
    fn open(params: &PluginParameters) -> Result<Self>;

    /// Human-readable name of what was searched, for messages
    /// (`CurrentUser\MY`, the keychain search list, the NSS database path).
    fn describe(&self) -> String;

    /// Every certificate in the store that has an associated private key.
    fn identities(&self) -> Result<Vec<Self::Identity>>;

    /// [`identities`](Self::identities) without any prompt or dialog: what
    /// would need one (a locked keychain, a PIN) is skipped or an error. The
    /// default is `identities`, for backends that never interact there.
    fn identities_non_interactive(&self) -> Result<Vec<Self::Identity>> {
        self.identities()
    }

    /// Send `req` authenticated as `id` and return the status and the raw
    /// `Set-Cookie` header values. The transport reports its stages
    /// (name resolution through the HTTP request) to `progress`, including
    /// the stage that failed when it returns an error.
    fn fetch_set_cookies(
        &self,
        id: &Self::Identity,
        req: &HttpRequest,
        progress: &Arc<dyn Progress>,
    ) -> Result<HttpResponse>;

    /// Advice printed when the store holds no certificate with a private key.
    fn hint_when_empty(&self) -> Option<String> {
        None
    }
}

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "macos")]
pub mod keychain;

// nss_backend comes from build.rs, which also links NSS: Unix, but not Apple.
#[cfg(nss_backend)]
pub mod nss;

#[cfg(windows)]
pub use self::windows::Store as NativeStore;

#[cfg(target_os = "macos")]
pub use self::keychain::Store as NativeStore;

#[cfg(nss_backend)]
pub use self::nss::Store as NativeStore;

#[cfg(not(any(windows, target_os = "macos", nss_backend)))]
compile_error!(
    "unsupported platform: no certificate store backend (Windows, macOS, or a non-Apple Unix with NSS)"
);
