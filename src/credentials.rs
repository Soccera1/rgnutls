use crate::{
    DtlsSocket, Error, Handshake, Resumption, TlsStream, ffi, native::OutputDatum,
    stream::Transport, transport::CustomTransport,
};
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::ptr::{self, NonNull};
use std::sync::Arc;

const PRIORITIES: &CStr = match (cfg!(feature = "legacy-tls"), cfg!(feature = "ssl")) {
    (false, false) => c"-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1",
    (true, false) => c"-VERS-SSL3.0:+VERS-TLS1.1:+VERS-TLS1.0",
    (false, true) => c"-VERS-TLS1.0:-VERS-TLS1.1:+VERS-SSL3.0",
    (true, true) => c"+VERS-TLS1.1:+VERS-TLS1.0:+VERS-SSL3.0",
};
const DTLS_PRIORITIES: &CStr = c"-VERS-DTLS1.0";

pub(crate) struct Credentials(NonNull<ffi::gnutls_certificate_credentials_st>);

// SAFETY: Credentials are configured before publication and only accessed read-only
// once shared. GnuTLS permits sharing read-only credentials between sessions and threads.
unsafe impl Send for Credentials {}
// SAFETY: The same read-only guarantee holds for access through shared references.
unsafe impl Sync for Credentials {}

impl Credentials {
    fn new() -> Result<Self, Error> {
        crate::initialize()?;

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

    fn add_identity(&mut self, chain: &[u8], key: &[u8]) -> Result<(), Error> {
        let chain = datum(chain)?;
        let key = datum(key)?;
        // SAFETY: The credentials are live and unshared. GnuTLS imports both inputs
        // during the call. A null password selects an unencrypted key.
        let result = unsafe {
            ffi::gnutls_certificate_set_x509_key_mem2(
                self.as_ptr(),
                &chain,
                &key,
                ffi::gnutls_x509_crt_fmt_t_GNUTLS_X509_FMT_PEM,
                ptr::null(),
                0,
            )
        };
        Error::check("load certificate and key", result)?;
        Ok(())
    }

    fn add_ca_pem(&mut self, pem: &[u8]) -> Result<(), Error> {
        let datum = datum(pem)?;
        // SAFETY: The live credentials are unshared and GnuTLS reads the datum during import.
        let count = unsafe {
            ffi::gnutls_certificate_set_x509_trust_mem(
                self.as_ptr(),
                &datum,
                ffi::gnutls_x509_crt_fmt_t_GNUTLS_X509_FMT_PEM,
            )
        };
        if Error::check("load PEM trust anchors", count)? == 0 {
            return Err(Error::NoTrustAnchors);
        }
        Ok(())
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        // SAFETY: The only owner frees the handle after all sessions using it are gone.
        unsafe { ffi::gnutls_certificate_free_credentials(self.as_ptr()) };
    }
}

/// Reusable trust configuration for TLS clients.
///
/// Start with [`Self::with_system_trust`] for system roots or [`Self::with_ca_pem`]
/// for a private CA bundle. The latter loads only the supplied anchors.
/// For mutual TLS, choose [`Self::with_system_trust_and_identity_pem`] or
/// [`Self::with_ca_and_identity_pem`] and supply a leaf-first chain and key.
///
/// Reuse the configuration across connections. Clones share credentials,
/// including the identity used to scope [`Resumption`] tickets.
#[derive(Clone)]
pub struct ClientConfig {
    credentials: Arc<Credentials>,
    alpn: Alpn,
    priorities: Option<Arc<CString>>,
}

impl ClientConfig {
    fn new(credentials: Credentials) -> Self {
        Self {
            credentials: Arc::new(credentials),
            alpn: Alpn::default(),
            priorities: None,
        }
    }

    /// Load the system's trusted certificate authorities through GnuTLS.
    pub fn with_system_trust() -> Result<Self, Error> {
        Self::from_system_trust(None)
    }

    /// Load system trust and a PEM identity to present when a server requests a client certificate.
    pub fn with_system_trust_and_identity_pem(chain: &[u8], key: &[u8]) -> Result<Self, Error> {
        Self::from_system_trust(Some((chain, key)))
    }

    fn from_system_trust(identity: Option<(&[u8], &[u8])>) -> Result<Self, Error> {
        let mut credentials = Credentials::new()?;
        // SAFETY: The credentials are live and have yet to be shared.
        let count = unsafe { ffi::gnutls_certificate_set_x509_system_trust(credentials.as_ptr()) };
        if Error::check("load system trust", count)? == 0 {
            return Err(Error::NoTrustAnchors);
        }
        if let Some((chain, key)) = identity {
            credentials.add_identity(chain, key)?;
        }
        Ok(Self::new(credentials))
    }

    /// Load trusted certificate authorities from a PEM bundle.
    pub fn with_ca_pem(pem: &[u8]) -> Result<Self, Error> {
        let mut credentials = Credentials::new()?;
        credentials.add_ca_pem(pem)?;
        Ok(Self::new(credentials))
    }

    /// Load custom trust and a PEM identity to present when a server requests a client certificate.
    pub fn with_ca_and_identity_pem(ca: &[u8], chain: &[u8], key: &[u8]) -> Result<Self, Error> {
        let mut credentials = Credentials::new()?;
        credentials.add_ca_pem(ca)?;
        credentials.add_identity(chain, key)?;
        Ok(Self::new(credentials))
    }

    /// Offer the listed application protocols in preference order during the handshake.
    ///
    /// If `required` is true, the peer must negotiate an application protocol.
    pub fn with_alpn(mut self, protocols: &[&[u8]], required: bool) -> Result<Self, Error> {
        self.alpn = Alpn::new(protocols, required, false)?;
        Ok(self)
    }

    /// Append GnuTLS priority options to this configuration's stream handshakes.
    /// The settings can change cipher selection and certificate verification policy.
    pub fn with_priority_options(mut self, options: &str) -> Result<Self, Error> {
        self.priorities = Some(Arc::new(priority_options(options)?));
        Ok(self)
    }

    fn priorities(&self) -> &CStr {
        self.priorities
            .as_deref()
            .map_or(PRIORITIES, CString::as_c_str)
    }

    /// Perform a blocking TLS client handshake over a connected TCP socket.
    ///
    /// `server_name` is the expected ASCII DNS name (using A-labels for internationalized
    /// names) or an IP address. The handshake verifies the certificate chain, identity,
    /// and TLS server purpose.
    pub fn connect(&self, server_name: &str, socket: TcpStream) -> Result<TlsStream, Error> {
        TlsStream::connect(
            Arc::clone(&self.credentials),
            server_name,
            socket,
            self.priorities(),
            &self.alpn,
        )
    }

    /// Connect with session tickets enabled, optionally attempting to resume a previous session.
    ///
    /// Pass `None` on the first call. After reading the server's response, call
    /// [`TlsStream::take_resumption`] and pass its result to a subsequent call.
    /// Check [`TlsStream::is_resumed`] to distinguish resumption from a full handshake.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] if the ticket's server name, credentials,
    /// ALPN settings or priority options differ from those of this connection.
    pub fn connect_resumable(
        &self,
        server_name: &str,
        socket: TcpStream,
        ticket: Option<Resumption>,
    ) -> Result<TlsStream, Error> {
        TlsStream::connect_resumable(
            Arc::clone(&self.credentials),
            server_name,
            socket,
            self.priorities(),
            &self.alpn,
            ticket,
        )
    }

    /// Prepare a TLS client handshake over a TCP socket switched to nonblocking mode.
    pub fn start_connect(&self, server_name: &str, socket: TcpStream) -> Result<Handshake, Error> {
        let transport = Transport::nonblocking_tcp(socket)?;
        let stream = TlsStream::prepare_client(
            Arc::clone(&self.credentials),
            server_name,
            transport,
            self.priorities(),
            &self.alpn,
        )?;
        Ok(Handshake::new(stream, self.alpn.required()))
    }

    /// Authenticate a DTLS server over a connected, blocking UDP socket.
    pub fn connect_dtls(&self, server_name: &str, socket: UdpSocket) -> Result<DtlsSocket, Error> {
        let transport = Transport::connected_udp(socket)?;
        TlsStream::connect(
            Arc::clone(&self.credentials),
            server_name,
            transport,
            DTLS_PRIORITIES,
            &self.alpn,
        )
        .map(DtlsSocket)
    }

    /// Authenticate a server over a custom, blocking byte transport.
    pub fn connect_transport(
        &self,
        server_name: &str,
        io: impl Read + Write + Send + 'static,
    ) -> Result<TlsStream, Error> {
        TlsStream::connect(
            Arc::clone(&self.credentials),
            server_name,
            Transport::Custom(CustomTransport::new(io)),
            self.priorities(),
            &self.alpn,
        )
    }
}

/// Reusable certificate and private key for TLS servers.
///
/// Use [`Self::from_pem`] for a single identity, [`Self::from_identities_pem`]
/// for SNI selection, or [`Self::with_client_ca_pem`] to require client
/// authentication. Each call to [`Self::accept`] handles one connected socket.
/// Clones share credentials and any configured ticket key.
#[derive(Clone)]
pub struct ServerConfig {
    credentials: Arc<Credentials>,
    alpn: Alpn,
    require_client_cert: bool,
    ticket_key: Option<Arc<OutputDatum>>,
    priorities: Option<Arc<CString>>,
}

impl ServerConfig {
    fn new(credentials: Credentials, require_client_cert: bool) -> Self {
        Self {
            credentials: Arc::new(credentials),
            alpn: Alpn::default(),
            require_client_cert,
            ticket_key: None,
            priorities: None,
        }
    }

    /// Load a PEM certificate chain (leaf first) and its unencrypted PEM private key.
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, Error> {
        Self::from_identities_pem(&[(chain, key)])
    }

    /// Load a server identity from a PKCS#12 archive.
    pub fn from_pkcs12(
        input: &[u8],
        encoding: crate::x509::Encoding,
        password: &str,
    ) -> Result<Self, Error> {
        let data = datum(input)?;
        let password =
            CString::new(password).map_err(|_| Error::InvalidInput("invalid PKCS#12 password"))?;
        let credentials = Credentials::new()?;
        // SAFETY: The unshared credentials own the imported identity. Input and password
        // stay readable throughout the call.
        let result = unsafe {
            ffi::gnutls_certificate_set_x509_simple_pkcs12_mem(
                credentials.as_ptr(),
                &data,
                encoding.native(),
                password.as_ptr(),
            )
        };
        Error::check("load PKCS#12 server identity", result)?;
        Ok(Self::new(credentials, false))
    }

    /// Load PEM certificate chains and keys for GnuTLS to select using SNI and key compatibility.
    pub fn from_identities_pem(identities: &[(&[u8], &[u8])]) -> Result<Self, Error> {
        Self::from_pem_options(identities, None)
    }

    /// Load the server certificate and private key from PKCS#11 object URIs.
    #[cfg(feature = "pkcs11")]
    pub fn from_pkcs11(certificate_uri: &str, key_uri: &str) -> Result<Self, Error> {
        let certificate = crate::pkcs11::uri(certificate_uri)?;
        let key = crate::pkcs11::uri(key_uri)?;
        let credentials = Credentials::new()?;
        // SAFETY: The credentials are unshared and the GnuTLS key loader imports the
        // certificate and key into its own storage before returning.
        let result = unsafe {
            ffi::gnutls_certificate_set_x509_key_file2(
                credentials.as_ptr(),
                certificate.as_ptr(),
                key.as_ptr(),
                ffi::gnutls_x509_crt_fmt_t_GNUTLS_X509_FMT_PEM,
                ptr::null(),
                0,
            )
        };
        Error::check("load PKCS#11 server certificate and key", result)?;
        Ok(Self::new(credentials, false))
    }

    /// Load PEM server identities and require client certificates issued by the specified CAs.
    ///
    /// This authenticates the client certificate chain and TLS client purpose. The application
    /// can inspect the authenticated peer certificate to make authorization decisions.
    pub fn with_client_ca_pem(identities: &[(&[u8], &[u8])], ca: &[u8]) -> Result<Self, Error> {
        Self::from_pem_options(identities, Some(ca))
    }

    fn from_pem_options(identities: &[(&[u8], &[u8])], ca: Option<&[u8]>) -> Result<Self, Error> {
        if identities.is_empty() {
            return Err(Error::InvalidInput(
                "at least one server identity is required",
            ));
        }
        let mut credentials = Credentials::new()?;
        if let Some(ca) = ca {
            credentials.add_ca_pem(ca)?;
        }
        for (chain, key) in identities {
            credentials.add_identity(chain, key)?;
        }
        Ok(Self::new(credentials, ca.is_some()))
    }

    /// Configure ALPN with the server's protocol order taking precedence.
    ///
    /// If `required` is true, the peer must negotiate an application protocol.
    pub fn with_alpn(mut self, protocols: &[&[u8]], required: bool) -> Result<Self, Error> {
        self.alpn = Alpn::new(protocols, required, true)?;
        if self.ticket_key.is_some() {
            return self.with_session_tickets();
        }
        Ok(self)
    }

    /// Enable session tickets for TCP connections using this server configuration.
    /// This mode is available for servers that do not require client certificates.
    pub fn with_session_tickets(mut self) -> Result<Self, Error> {
        if self.require_client_cert {
            return Err(Error::InvalidInput(
                "session tickets are unavailable when client certificates are required",
            ));
        }
        let mut key = OutputDatum::secret();
        // SAFETY: The server configuration already initialized GnuTLS and key is writable.
        let result = unsafe { ffi::gnutls_session_ticket_key_generate(key.as_mut_ptr()) };
        Error::check("generate TLS session ticket key", result)?;
        self.ticket_key = Some(Arc::new(key));
        Ok(self)
    }

    /// Append GnuTLS priority options to this configuration's stream handshakes.
    /// A new ticket key is generated when session tickets are enabled.
    pub fn with_priority_options(mut self, options: &str) -> Result<Self, Error> {
        self.priorities = Some(Arc::new(priority_options(options)?));
        if self.ticket_key.is_some() {
            return self.with_session_tickets();
        }
        Ok(self)
    }

    fn priorities(&self) -> &CStr {
        self.priorities
            .as_deref()
            .map_or(PRIORITIES, CString::as_c_str)
    }

    /// Perform a blocking TLS server handshake over an accepted TCP socket.
    pub fn accept(&self, socket: TcpStream) -> Result<TlsStream, Error> {
        if let Some(key) = &self.ticket_key {
            return TlsStream::accept_with_tickets(
                Arc::clone(&self.credentials),
                socket,
                self.priorities(),
                &self.alpn,
                key,
            );
        }
        TlsStream::accept(
            Arc::clone(&self.credentials),
            socket,
            self.priorities(),
            &self.alpn,
            self.require_client_cert,
        )
    }

    /// Prepare a TLS server handshake over a TCP socket switched to nonblocking mode.
    /// Session tickets are specific to the blocking TCP API.
    pub fn start_accept(&self, socket: TcpStream) -> Result<Handshake, Error> {
        let transport = Transport::nonblocking_tcp(socket)?;
        let stream = TlsStream::prepare_server(
            Arc::clone(&self.credentials),
            transport,
            self.priorities(),
            &self.alpn,
            self.require_client_cert,
        )?;
        Ok(Handshake::new(stream, self.alpn.required()))
    }

    /// Accept an already selected DTLS peer on a connected, blocking UDP socket.
    /// The application is responsible for peer selection before calling this method.
    pub fn accept_dtls(&self, socket: UdpSocket) -> Result<DtlsSocket, Error> {
        let transport = Transport::connected_udp(socket)?;
        TlsStream::accept(
            Arc::clone(&self.credentials),
            transport,
            DTLS_PRIORITIES,
            &self.alpn,
            self.require_client_cert,
        )
        .map(DtlsSocket)
    }

    /// Perform a server handshake over a custom, blocking byte transport.
    pub fn accept_transport(
        &self,
        io: impl Read + Write + Send + 'static,
    ) -> Result<TlsStream, Error> {
        TlsStream::accept(
            Arc::clone(&self.credentials),
            Transport::Custom(CustomTransport::new(io)),
            self.priorities(),
            &self.alpn,
            self.require_client_cert,
        )
    }
}

fn priority_options(options: &str) -> Result<CString, Error> {
    if options.is_empty() {
        return Err(Error::InvalidInput("priority options must be nonempty"));
    }
    let mut value = PRIORITIES.to_bytes().to_vec();
    value.push(b':');
    value.extend_from_slice(options.as_bytes());
    // Retain the crate's opt-in boundaries even when the suffix adds a legacy protocol.
    if !cfg!(feature = "ssl") {
        value.extend_from_slice(b":-VERS-SSL3.0");
    }
    if !cfg!(feature = "legacy-tls") {
        value.extend_from_slice(b":-VERS-TLS1.0:-VERS-TLS1.1");
    }
    let value = CString::new(value)
        .map_err(|_| Error::InvalidInput("priority options contain a NUL byte"))?;
    let mut cache = ptr::null_mut();
    // SAFETY: The priority text is NUL terminated and the out pointer is writable.
    let result = unsafe {
        ffi::gnutls_priority_init2(
            &mut cache,
            value.as_ptr(),
            ptr::null_mut(),
            ffi::GNUTLS_PRIORITY_INIT_DEF_APPEND,
        )
    };
    Error::check("parse TLS priority options", result)?;
    // SAFETY: GnuTLS returned an owned priority cache on success.
    unsafe { ffi::gnutls_priority_deinit(cache) };
    Ok(value)
}

pub(crate) fn datum(bytes: &[u8]) -> Result<ffi::gnutls_datum_t, Error> {
    if bytes.is_empty() {
        return Err(Error::InvalidInput("input must be nonempty"));
    }
    datum_allow_empty(bytes)
}

pub(crate) fn datum_allow_empty(bytes: &[u8]) -> Result<ffi::gnutls_datum_t, Error> {
    Ok(ffi::gnutls_datum_t {
        // The const datum parameters consume these bytes as read-only input.
        data: bytes.as_ptr().cast_mut(),
        size: bytes
            .len()
            .try_into()
            .map_err(|_| Error::InvalidInput("input exceeds the GnuTLS size limit"))?,
    })
}

#[derive(Clone, Default, Eq, PartialEq)]
pub(crate) struct Alpn {
    pub(crate) protocols: Vec<Vec<u8>>,
    pub(crate) flags: u32,
}

impl Alpn {
    pub(crate) fn required(&self) -> bool {
        self.flags & ffi::gnutls_alpn_flags_t_GNUTLS_ALPN_MANDATORY != 0
    }

    fn new(protocols: &[&[u8]], required: bool, server: bool) -> Result<Self, Error> {
        if (required && protocols.is_empty())
            || protocols.iter().any(|p| p.is_empty() || p.len() > 255)
        {
            return Err(Error::InvalidInput("invalid ALPN protocol list"));
        }
        let mut flags = 0;
        if required {
            flags |= ffi::gnutls_alpn_flags_t_GNUTLS_ALPN_MANDATORY;
        }
        if server {
            flags |= ffi::gnutls_alpn_flags_t_GNUTLS_ALPN_SERVER_PRECEDENCE;
        }
        Ok(Self {
            protocols: protocols.iter().map(|p| p.to_vec()).collect(),
            flags,
        })
    }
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
            |socket| {
                TlsStream::accept(
                    Arc::clone(&server.credentials),
                    socket,
                    priorities,
                    &server.alpn,
                    false,
                )
            },
        );
        let (_, server_under_test) = handshake(
            |socket| {
                TlsStream::connect(
                    Arc::clone(&client.credentials),
                    "localhost",
                    socket,
                    priorities,
                    &client.alpn,
                )
            },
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
