//! TLS authentication using external pre-shared keys.
//!
//! Both peers use a connected blocking TCP socket. Configure [`ClientConfig::new`]
//! with the identity and raw key bytes. For [`ServerConfig::from_file`], encode
//! the key in hexadecimal after the identity and a colon. The server reads
//! the file during handshakes, so keep it private and accessible for the
//! configuration's lifetime.
//!
//! After [`ServerConfig::accept`], use [`crate::TlsStream::psk_identity`] to
//! retrieve the authenticated identity for application authorization.

use crate::{
    Error, TlsStream,
    credentials::{Alpn, datum},
    ffi, initialize,
    stream::SessionCredentials,
};
use std::ffi::CString;
use std::net::TcpStream;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::Arc;

const PRIORITIES: &std::ffi::CStr =
    c"-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1:-KX-ALL:+ECDHE-PSK:+DHE-PSK:+PSK";

/// Client authentication by an external PSK identity and secret.
#[derive(Clone)]
pub struct ClientConfig(Arc<ClientCredentials>);

pub(crate) struct ClientCredentials(NonNull<ffi::gnutls_psk_client_credentials_st>);

// SAFETY: GnuTLS permits sharing read-only credentials after setup.
unsafe impl Send for ClientCredentials {}
// SAFETY: The initialized native configuration is read-only during handshakes.
unsafe impl Sync for ClientCredentials {}

impl ClientCredentials {
    pub(crate) fn as_ptr(&self) -> ffi::gnutls_psk_client_credentials_t {
        self.0.as_ptr()
    }
}

impl Drop for ClientCredentials {
    fn drop(&mut self) {
        // SAFETY: The last owner releases the credentials after every session is gone.
        unsafe { ffi::gnutls_psk_free_client_credentials(self.as_ptr()) };
    }
}

impl ClientConfig {
    /// Store a nonempty identity and a raw binary key of at least 16 bytes.
    pub fn new(identity: &[u8], key: &[u8]) -> Result<Self, Error> {
        if identity.len() > u16::MAX as usize || key.len() < 16 {
            return Err(Error::InvalidInput("invalid PSK identity or key size"));
        }
        let identity = datum(identity)?;
        let key = datum(key)?;
        initialize()?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and raw is writable.
        let result = unsafe { ffi::gnutls_psk_allocate_client_credentials(&mut raw) };
        Error::check("initialize PSK client credentials", result)?;
        let credentials = ClientCredentials(
            NonNull::new(raw).expect("GnuTLS returned null PSK credentials on success"),
        );
        // SAFETY: The credentials are unshared and both data buffers are readable during setup.
        let result = unsafe {
            ffi::gnutls_psk_set_client_credentials2(
                raw,
                &identity,
                &key,
                ffi::gnutls_psk_key_flags_GNUTLS_PSK_KEY_RAW,
            )
        };
        Error::check("load PSK identity and key", result)?;
        Ok(Self(Arc::new(credentials)))
    }

    /// Authenticate a peer that knows the shared secret over a connected TCP socket.
    pub fn connect(&self, socket: TcpStream) -> Result<TlsStream, Error> {
        TlsStream::connect_psk(
            SessionCredentials::PskClient(Arc::clone(&self.0)),
            socket,
            PRIORITIES,
            &Alpn::default(),
        )
    }
}

/// A server authentication configuration backed by a GnuTLS PSK password file.
#[derive(Clone)]
pub struct ServerConfig(Arc<ServerCredentials>);

pub(crate) struct ServerCredentials(NonNull<ffi::gnutls_psk_server_credentials_st>);

// SAFETY: GnuTLS permits sharing read-only credentials after setup.
unsafe impl Send for ServerCredentials {}
// SAFETY: The initialized native configuration is read-only during handshakes.
unsafe impl Sync for ServerCredentials {}

impl ServerCredentials {
    pub(crate) fn as_ptr(&self) -> ffi::gnutls_psk_server_credentials_t {
        self.0.as_ptr()
    }
}

impl Drop for ServerCredentials {
    fn drop(&mut self) {
        // SAFETY: The last owner releases the credentials after every session is gone.
        unsafe { ffi::gnutls_psk_free_server_credentials(self.as_ptr()) };
    }
}

impl ServerConfig {
    /// Configure a password file with `identity:hexadecimal-key` entries.
    /// GnuTLS reads the file during each handshake. Use a private file with random keys.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = CString::new(path.as_ref().as_os_str().as_bytes())
            .map_err(|_| Error::InvalidInput("invalid PSK file path"))?;
        initialize()?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and raw is writable.
        let result = unsafe { ffi::gnutls_psk_allocate_server_credentials(&mut raw) };
        Error::check("initialize PSK server credentials", result)?;
        let credentials = ServerCredentials(
            NonNull::new(raw).expect("GnuTLS returned null PSK credentials on success"),
        );
        // SAFETY: The credentials are unshared and GnuTLS copies the NUL-terminated path.
        let result = unsafe { ffi::gnutls_psk_set_server_credentials_file(raw, path.as_ptr()) };
        Error::check("configure PSK password file", result)?;
        Ok(Self(Arc::new(credentials)))
    }

    /// Authenticate a client using the configured password file.
    pub fn accept(&self, socket: TcpStream) -> Result<TlsStream, Error> {
        TlsStream::connect_psk(
            SessionCredentials::PskServer(Arc::clone(&self.0)),
            socket,
            PRIORITIES,
            &Alpn::default(),
        )
    }
}
