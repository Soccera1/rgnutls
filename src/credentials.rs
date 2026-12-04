use crate::{Error, TlsStream, ffi};
use std::ffi::CStr;
use std::net::TcpStream;
use std::ptr::{self, NonNull};
use std::sync::{Arc, OnceLock};

const PRIORITIES: &CStr = match (cfg!(feature = "legacy-tls"), cfg!(feature = "ssl")) {
    (false, false) => c"-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1",
    (true, false) => c"-VERS-SSL3.0:+VERS-TLS1.1:+VERS-TLS1.0",
    (false, true) => c"-VERS-TLS1.0:-VERS-TLS1.1:+VERS-SSL3.0",
    (true, true) => c"+VERS-TLS1.1:+VERS-TLS1.0:+VERS-SSL3.0",
};

pub(crate) struct Credentials(NonNull<ffi::gnutls_certificate_credentials_st>);

// SAFETY: Credentials are configured before publication and only accessed read-only
// once shared. GnuTLS permits sharing read-only credentials between sessions and threads.
unsafe impl Send for Credentials {}
// SAFETY: The same read-only guarantee holds for access through shared references.
unsafe impl Sync for Credentials {}

impl Credentials {
    fn new() -> Result<Self, Error> {
        static INIT: OnceLock<i32> = OnceLock::new();
        // SAFETY: Initialization is serialized. Its reference is held for the process lifetime.
        let initialized = *INIT.get_or_init(|| unsafe { ffi::gnutls_global_init() });
        Error::check("initialize GnuTLS", initialized)?;

        let mut raw = ptr::null_mut();
        // SAFETY: raw is a valid out pointer and GnuTLS is initialized.
        let result = unsafe { ffi::gnutls_certificate_allocate_credentials(&mut raw) };
        Error::check("allocate certificate credentials", result)?;
        Ok(Self(
            NonNull::new(raw).expect("GnuTLS returned null credentials on success"),
        ))
    }

    pub(crate) fn as_ptr(&self) -> ffi::gnutls_certificate_credentials_t {
        self.0.as_ptr()
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        // SAFETY: The only owner frees the handle after all sessions using it are gone.
        unsafe { ffi::gnutls_certificate_free_credentials(self.as_ptr()) };
    }
}

/// Reusable trust configuration for TLS clients.
#[derive(Clone)]
pub struct ClientConfig(Arc<Credentials>);

impl ClientConfig {
    /// Load the system's trusted certificate authorities through GnuTLS.
    pub fn with_system_trust() -> Result<Self, Error> {
        let credentials = Credentials::new()?;
        // SAFETY: The credentials are live and have yet to be shared.
        let count = unsafe { ffi::gnutls_certificate_set_x509_system_trust(credentials.as_ptr()) };
        if Error::check("load system trust", count)? == 0 {
            return Err(Error::NoTrustAnchors);
        }
        Ok(Self(Arc::new(credentials)))
    }

    /// Load trusted certificate authorities from a PEM bundle.
    pub fn with_ca_pem(pem: &[u8]) -> Result<Self, Error> {
        let datum = datum(pem)?;
        let credentials = Credentials::new()?;
        // SAFETY: The credentials are live and unshared. GnuTLS reads the PEM during import.
        let count = unsafe {
            ffi::gnutls_certificate_set_x509_trust_mem(
                credentials.as_ptr(),
                &datum,
                ffi::gnutls_x509_crt_fmt_t_GNUTLS_X509_FMT_PEM,
            )
        };
        if Error::check("load PEM trust anchors", count)? == 0 {
            return Err(Error::NoTrustAnchors);
        }
        Ok(Self(Arc::new(credentials)))
    }

    /// Perform a blocking TLS client handshake over a connected TCP socket.
    ///
    /// `server_name` is the expected ASCII DNS name (using A-labels for internationalized
    /// names) or an IP address. The handshake verifies the certificate chain, identity,
    /// and TLS server purpose.
    pub fn connect(&self, server_name: &str, socket: TcpStream) -> Result<TlsStream, Error> {
        TlsStream::connect(Arc::clone(&self.0), server_name, socket, PRIORITIES)
    }
}

/// Reusable certificate and private key for TLS servers.
#[derive(Clone)]
pub struct ServerConfig(Arc<Credentials>);

impl ServerConfig {
    /// Load a PEM certificate chain (leaf first) and its unencrypted PEM private key.
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, Error> {
        let chain = datum(chain)?;
        let key = datum(key)?;
        let credentials = Credentials::new()?;
        // SAFETY: The credentials are live and unshared. GnuTLS imports the chain and key
        // during the call. A null password selects an unencrypted key.
        let result = unsafe {
            ffi::gnutls_certificate_set_x509_key_mem2(
                credentials.as_ptr(),
                &chain,
                &key,
                ffi::gnutls_x509_crt_fmt_t_GNUTLS_X509_FMT_PEM,
                ptr::null(),
                0,
            )
        };
        Error::check("load server certificate and key", result)?;
        Ok(Self(Arc::new(credentials)))
    }

    /// Perform a blocking TLS server handshake over an accepted TCP socket.
    pub fn accept(&self, socket: TcpStream) -> Result<TlsStream, Error> {
        TlsStream::accept(Arc::clone(&self.0), socket, PRIORITIES)
    }
}

fn datum(bytes: &[u8]) -> Result<ffi::gnutls_datum_t, Error> {
    if bytes.is_empty() {
        return Err(Error::InvalidInput("PEM input must be nonempty"));
    }
    Ok(ffi::gnutls_datum_t {
        // The const datum parameters consume these bytes as read-only input.
        data: bytes.as_ptr().cast_mut(),
        size: bytes
            .len()
            .try_into()
            .map_err(|_| Error::InvalidInput("PEM input exceeds the GnuTLS size limit"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    #[test]
    #[ignore = "requires a system GnuTLS policy that permits TLS 1.0 and 1.1"]
    fn legacy_tls_feature_controls_both_roles() {
        let enabled = cfg!(feature = "legacy-tls");
        check_protocol("TLS1.0", c"-VERS-ALL:+VERS-TLS1.0", enabled);
        check_protocol("TLS1.1", c"-VERS-ALL:+VERS-TLS1.1", enabled);
    }

    #[test]
    #[ignore = "requires GnuTLS built with SSL 3.0 and a system policy that permits it"]
    fn ssl3_feature_controls_both_roles() {
        check_protocol("SSL3.0", c"-VERS-ALL:+VERS-SSL3.0", cfg!(feature = "ssl"));
    }

    fn check_protocol(version: &str, priorities: &'static CStr, enabled: bool) {
        let client = ClientConfig::with_ca_pem(include_bytes!("../tests/fixtures/ca.pem")).unwrap();
        let server = ServerConfig::from_pem(
            include_bytes!("../tests/fixtures/serverAuth.pem"),
            include_bytes!("../tests/fixtures/server-key.pem"),
        )
        .unwrap();

        let (client_under_test, _) = handshake(
            |socket| client.connect("localhost", socket),
            |socket| TlsStream::accept(Arc::clone(&server.0), socket, priorities),
        );
        let (_, server_under_test) = handshake(
            |socket| TlsStream::connect(Arc::clone(&client.0), "localhost", socket, priorities),
            |socket| server.accept(socket),
        );

        for (role, result) in [("client", client_under_test), ("server", server_under_test)] {
            if enabled {
                assert_eq!(result.unwrap().protocol_version(), Some(version), "{role}");
            } else {
                assert!(
                    result.is_err(),
                    "{role} accepted {version} without the feature"
                );
            }
        }
    }

    fn handshake(
        client: impl FnOnce(TcpStream) -> Result<TlsStream, Error>,
        server: impl FnOnce(TcpStream) -> Result<TlsStream, Error> + Send,
    ) -> (Result<TlsStream, Error>, Result<TlsStream, Error>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client_socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_socket, _) = listener.accept().unwrap();
        for socket in [&client_socket, &server_socket] {
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }
        thread::scope(|scope| {
            let worker = scope.spawn(|| server(server_socket));
            let client = client(client_socket);
            (client, worker.join().unwrap())
        })
    }
}
