use crate::{
    Error,
    credentials::{Alpn, Credentials},
    ffi,
    native::OutputDatum,
    psk,
    transport::CustomTransport,
};
use std::ffi::CStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) enum Transport {
    Tcp(TcpStream),
    NonblockingTcp(TcpStream),
    Udp(UdpSocket),
    Custom(CustomTransport),
}

impl From<TcpStream> for Transport {
    fn from(socket: TcpStream) -> Self {
        Self::Tcp(socket)
    }
}

impl Transport {
    pub(crate) fn nonblocking_tcp(socket: TcpStream) -> Result<Self, Error> {
        socket.set_nonblocking(true).map_err(Error::Transport)?;
        Ok(Self::NonblockingTcp(socket))
    }

    pub(crate) fn connected_udp(socket: UdpSocket) -> Result<Self, Error> {
        socket
            .peer_addr()
            .map_err(|_| Error::InvalidInput("DTLS requires a connected UDP socket"))?;
        Ok(Self::Udp(socket))
    }

    unsafe fn attach(&mut self, session: ffi::gnutls_session_t) {
        let fd: RawFd = match self {
            Self::Tcp(socket) | Self::NonblockingTcp(socket) => socket.as_raw_fd(),
            Self::Udp(socket) => socket.as_raw_fd(),
            // SAFETY: The enclosing stream retains the transport until session deinit.
            Self::Custom(transport) => return unsafe { transport.attach(session) },
        };
        // SAFETY: The enclosing stream owns this descriptor until session deinit.
        unsafe { ffi::gnutls_transport_set_int2(session, fd, fd) };
    }
}

/// An established TLS connection over a blocking TCP socket or custom byte stream.
///
/// Record I/O errors make the stream unusable. This includes a socket timeout or
/// a would-block result. A clean TLS shutdown by the peer ends the read side.
/// Call [`TlsStream::close`] to send a TLS close alert before dropping the socket.
pub struct TlsStream {
    session: NonNull<ffi::gnutls_session_int>,
    _socket: Transport,
    _credentials: SessionCredentials,
    verification: Option<Verification>,
    failed: bool,
    read_eof: bool,
    resume_scope: Option<ResumeScope>,
    control_messages: Arc<AtomicUsize>,
}

pub(crate) enum SessionCredentials {
    Certificate(Arc<Credentials>),
    PskClient(Arc<psk::ClientCredentials>),
    PskServer(Arc<psk::ServerCredentials>),
}

/// An opaque, single-use session ticket bound to the authenticated server and client configuration.
pub struct Resumption {
    scope: ResumeScope,
    data: OutputDatum,
}

struct ResumeScope {
    credentials: Arc<Credentials>,
    alpn: Alpn,
    name: String,
    priorities: Vec<u8>,
}

// SAFETY: Moving the stream between threads transfers exclusive ownership of the
// session and its socket. The retained verification data and credentials stay at stable addresses.
unsafe impl Send for TlsStream {}

impl TlsStream {
    pub(crate) fn connect_psk(
        credentials: SessionCredentials,
        socket: TcpStream,
        priorities: &CStr,
        alpn: &Alpn,
    ) -> Result<Self, Error> {
        let role = match &credentials {
            SessionCredentials::PskClient(_) => ffi::GNUTLS_CLIENT,
            SessionCredentials::PskServer(_) => ffi::GNUTLS_SERVER,
            SessionCredentials::Certificate(_) => unreachable!("PSK requires PSK credentials"),
        };
        let mut stream = Self::new(role, credentials, socket.into(), priorities, alpn)?;
        stream.handshake(alpn)?;
        Ok(stream)
    }

    pub(crate) fn connect(
        credentials: Arc<Credentials>,
        server_name: &str,
        socket: impl Into<Transport>,
        priorities: &CStr,
        alpn: &Alpn,
    ) -> Result<Self, Error> {
        let mut stream =
            Self::prepare_client(credentials, server_name, socket.into(), priorities, alpn)?;
        stream.handshake(alpn)?;
        Ok(stream)
    }

    pub(crate) fn connect_resumable(
        credentials: Arc<Credentials>,
        server_name: &str,
        socket: TcpStream,
        priorities: &CStr,
        alpn: &Alpn,
        ticket: Option<Resumption>,
    ) -> Result<Self, Error> {
        let (name, ip) = identity(server_name)?;
        let name = ip.map_or_else(|| name.to_ascii_lowercase(), |ip| ip.to_string());
        if let Some(ticket) = ticket.as_ref() {
            if !Arc::ptr_eq(&ticket.scope.credentials, &credentials)
                || ticket.scope.alpn != *alpn
                || ticket.scope.name != name
                || ticket.scope.priorities != priorities.to_bytes()
            {
                return Err(Error::InvalidInput(
                    "TLS resumption ticket belongs to a different server or configuration",
                ));
            }
        }
        let scope = ResumeScope {
            credentials: Arc::clone(&credentials),
            alpn: alpn.clone(),
            name,
            priorities: priorities.to_bytes().to_vec(),
        };
        let mut stream =
            Self::prepare_client(credentials, server_name, socket.into(), priorities, alpn)?;
        let session = stream.session.as_ptr();
        // SAFETY: This live client session has yet to start its handshake.
        Error::check("enable TLS client tickets", unsafe {
            ffi::gnutls_session_ticket_enable_client(session)
        })?;
        if let Some(ticket) = ticket {
            let bytes = ticket.data.bytes();
            // SAFETY: The ticket was generated by GnuTLS for the same verified origin and
            // configuration. The native call imports the data while bytes are readable.
            let result = unsafe {
                ffi::gnutls_session_set_data(session, bytes.as_ptr().cast(), bytes.len())
            };
            Error::check("import TLS resumption ticket", result)?;
        }
        stream.handshake(alpn)?;
        stream.resume_scope = Some(scope);
        Ok(stream)
    }

    pub(crate) fn prepare_client(
        credentials: Arc<Credentials>,
        server_name: &str,
        socket: Transport,
        priorities: &CStr,
        alpn: &Alpn,
    ) -> Result<Self, Error> {
        let (name, ip) = identity(server_name)?;
        let mut stream = Self::new(
            ffi::GNUTLS_CLIENT,
            SessionCredentials::Certificate(credentials),
            socket,
            priorities,
            alpn,
        )?;
        let verification = Verification::new(name, ip);

        if ip.is_none() {
            // SAFETY: The session is live and the DNS buffer is readable for the given
            // length, with a trailing NUL for diagnostic paths in GnuTLS.
            let result = unsafe {
                ffi::gnutls_server_name_set(
                    stream.session.as_ptr(),
                    ffi::gnutls_server_name_type_t_GNUTLS_NAME_DNS,
                    verification.identity.as_ptr().cast(),
                    name.len(),
                )
            };
            Error::check("set server name indication", result)?;
        }

        stream.set_verification(verification);
        Ok(stream)
    }

    pub(crate) fn accept(
        credentials: Arc<Credentials>,
        socket: impl Into<Transport>,
        priorities: &CStr,
        alpn: &Alpn,
        require_client_cert: bool,
    ) -> Result<Self, Error> {
        let mut stream = Self::prepare_server(
            credentials,
            socket.into(),
            priorities,
            alpn,
            require_client_cert,
        )?;
        stream.handshake(alpn)?;
        Ok(stream)
    }

    pub(crate) fn accept_with_tickets(
        credentials: Arc<Credentials>,
        socket: TcpStream,
        priorities: &CStr,
        alpn: &Alpn,
        key: &OutputDatum,
    ) -> Result<Self, Error> {
        let mut stream = Self::prepare_server(credentials, socket.into(), priorities, alpn, false)?;
        // SAFETY: The session is a live server session and GnuTLS copies the generated key.
        let result = unsafe {
            ffi::gnutls_session_ticket_enable_server(stream.session.as_ptr(), key.as_ptr())
        };
        Error::check("enable TLS server tickets", result)?;
        stream.handshake(alpn)?;
        Ok(stream)
    }

    pub(crate) fn prepare_server(
        credentials: Arc<Credentials>,
        socket: Transport,
        priorities: &CStr,
        alpn: &Alpn,
        require_client_cert: bool,
    ) -> Result<Self, Error> {
        let mut stream = Self::new(
            ffi::GNUTLS_SERVER,
            SessionCredentials::Certificate(credentials),
            socket,
            priorities,
            alpn,
        )?;
        if require_client_cert {
            // SAFETY: This live server session has trust anchors for client authentication.
            unsafe {
                ffi::gnutls_certificate_server_set_request(
                    stream.session.as_ptr(),
                    ffi::gnutls_certificate_request_t_GNUTLS_CERT_REQUIRE,
                )
            };
            stream.set_verification(Verification::client_purpose());
        }
        Ok(stream)
    }

    fn new(
        role: u32,
        credentials: SessionCredentials,
        socket: Transport,
        priorities: &CStr,
        alpn: &Alpn,
    ) -> Result<Self, Error> {
        let mut session = ptr::null_mut();
        let mut flags = role | ffi::GNUTLS_NO_SIGNAL | ffi::GNUTLS_NO_TICKETS;
        if matches!(socket, Transport::Udp(_)) {
            flags |= ffi::GNUTLS_DATAGRAM;
        }
        if matches!(socket, Transport::NonblockingTcp(_)) {
            flags |= ffi::GNUTLS_NONBLOCK;
        }
        // SAFETY: Credentials construction initialized GnuTLS. session is a valid out pointer.
        let result = unsafe { ffi::gnutls_init(&mut session, flags) };
        Error::check("allocate TLS session", result)?;

        let session = NonNull::new(session).expect("GnuTLS returned a null session on success");
        let mut stream = Self {
            session,
            _socket: socket,
            _credentials: credentials,
            verification: None,
            failed: false,
            read_eof: false,
            resume_scope: None,
            control_messages: Arc::new(AtomicUsize::new(0)),
        };

        // SAFETY: The session is live and the suffix is a static C string. No error pointer
        // is requested. Appending retains the system's GnuTLS defaults.
        let result = unsafe {
            ffi::gnutls_set_default_priority_append(
                session.as_ptr(),
                priorities.as_ptr(),
                ptr::null_mut(),
                0,
            )
        };
        Error::check("apply TLS priorities", result)?;

        let (kind, handle) = match &stream._credentials {
            SessionCredentials::Certificate(c) => (
                ffi::gnutls_credentials_type_t_GNUTLS_CRD_CERTIFICATE,
                c.as_ptr().cast(),
            ),
            SessionCredentials::PskClient(c) => (
                ffi::gnutls_credentials_type_t_GNUTLS_CRD_PSK,
                c.as_ptr().cast(),
            ),
            SessionCredentials::PskServer(c) => (
                ffi::gnutls_credentials_type_t_GNUTLS_CRD_PSK,
                c.as_ptr().cast(),
            ),
        };
        // SAFETY: The handle matches the selected type and is retained until session deinit.
        let result = unsafe { ffi::gnutls_credentials_set(session.as_ptr(), kind, handle) };
        Error::check("attach TLS credentials", result)?;

        if !alpn.protocols.is_empty() {
            let protocols: Vec<_> = alpn
                .protocols
                .iter()
                .map(|p| crate::credentials::datum(p))
                .collect::<Result<_, _>>()?;
            let count = u32::try_from(protocols.len())
                .map_err(|_| Error::InvalidInput("too many ALPN protocols"))?;
            // SAFETY: GnuTLS synchronously copies the valid protocol array and its bytes.
            let result = unsafe {
                ffi::gnutls_alpn_set_protocols(
                    session.as_ptr(),
                    protocols.as_ptr(),
                    count,
                    alpn.flags,
                )
            };
            Error::check("set ALPN protocols", result)?;
        }

        // SAFETY: The stream owns the transport for the entire lifetime of the session.
        unsafe { stream._socket.attach(session.as_ptr()) };
        // SAFETY: The hook accesses only the counter retained until session deinit.
        unsafe {
            ffi::gnutls_session_set_ptr(
                session.as_ptr(),
                Arc::as_ptr(&stream.control_messages).cast_mut().cast(),
            );
            ffi::gnutls_handshake_set_hook_function(
                session.as_ptr(),
                ffi::RGNUTLS_HANDSHAKE_ANY,
                ffi::GNUTLS_HOOK_POST as i32,
                Some(control_message),
            );
        }
        Ok(stream)
    }

    fn set_verification(&mut self, verification: Verification) {
        let data = verification.data.as_ptr().cast();
        let count = verification.count;
        self.verification = Some(verification);
        // SAFETY: The typed values and their backing bytes remain valid until deinit.
        unsafe { ffi::gnutls_session_set_verify_cert2(self.session.as_ptr(), data, count, 0) };
    }

    fn handshake(&mut self, alpn: &Alpn) -> Result<(), Error> {
        // SAFETY: The live session is fully configured, with exclusive access.
        let result = retry_interrupted(|| unsafe { ffi::gnutls_handshake(self.session.as_ptr()) });
        self.check_handshake(result, alpn.required())
    }

    fn check_handshake(&self, result: i32, require_alpn: bool) -> Result<(), Error> {
        if result == ffi::GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR {
            // SAFETY: This session just failed certificate verification.
            let status =
                unsafe { ffi::gnutls_session_get_verify_cert_status(self.session.as_ptr()) };
            return Err(Error::GnuTls {
                operation: "TLS handshake",
                code: result,
                verification_status: Some(status),
            });
        }
        Error::check("TLS handshake", result)?;
        if require_alpn && self.alpn_protocol().is_none() {
            return Err(Error::native(
                "negotiate required ALPN protocol",
                ffi::GNUTLS_E_NO_APPLICATION_PROTOCOL,
            ));
        }
        Ok(())
    }

    /// Return the negotiated ALPN identifier as opaque bytes.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        let mut selected = ffi::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        };
        // SAFETY: The live session owns any selected protocol and out is writable.
        let result =
            unsafe { ffi::gnutls_alpn_get_selected_protocol(self.session.as_ptr(), &mut selected) };
        if result < 0 || selected.data.is_null() {
            return None;
        }
        // SAFETY: The selected protocol is valid for the shared borrow of the session.
        Some(unsafe { slice::from_raw_parts(selected.data, selected.size as usize) })
    }

    /// Return whether GnuTLS resumed this session using a previously issued ticket.
    pub fn is_resumed(&self) -> bool {
        // SAFETY: The session has completed its handshake and is live.
        unsafe { ffi::gnutls_session_is_resumed(self.session.as_ptr()) != 0 }
    }

    /// Take a received ticket for a future TCP connection. Each stream can yield one ticket.
    /// For TLS 1.3, call this after reading data to give GnuTLS time to receive the ticket.
    pub fn take_resumption(&mut self) -> Result<Option<Resumption>, Error> {
        if self.failed {
            return Err(Error::SessionFailed);
        }
        if self.resume_scope.is_none() {
            return Ok(None);
        }
        let session = self.session.as_ptr();
        // SAFETY: The session has completed its handshake and is live.
        let flags = unsafe { ffi::gnutls_session_get_flags(session) };
        if flags & ffi::gnutls_session_flags_t_GNUTLS_SFLAGS_SESSION_TICKET == 0 {
            return Ok(None);
        }
        let mut data = OutputDatum::secret();
        // SAFETY: The live client has a received ticket and data is a writable output datum.
        let result = unsafe { ffi::gnutls_session_get_data2(session, data.as_mut_ptr()) };
        Error::check("export TLS resumption ticket", result)?;
        let scope = self.resume_scope.take().expect("session is resumable");
        Ok(Some(Resumption { scope, data }))
    }

    /// Return the negotiated cipher suite name.
    pub fn cipher_suite(&self) -> Option<&str> {
        // SAFETY: The live session returns null or a static NUL-terminated suite name.
        let name = unsafe { ffi::gnutls_ciphersuite_get(self.session.as_ptr()) };
        if name.is_null() {
            return None;
        }
        // SAFETY: A non-null value is a valid C string owned by GnuTLS.
        unsafe { CStr::from_ptr(name) }.to_str().ok()
    }

    /// Return the authenticated PSK client identity on a PSK server connection.
    pub fn psk_identity(&self) -> Option<&[u8]> {
        if !matches!(self._credentials, SessionCredentials::PskServer(_)) {
            return None;
        }
        let mut data = ffi::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        };
        // SAFETY: This is an established PSK server session and the out pointer is valid.
        let result =
            unsafe { ffi::gnutls_psk_server_get_username2(self.session.as_ptr(), &mut data) };
        if result < 0 || data.data.is_null() {
            return None;
        }
        // SAFETY: The session owns the PSK identity for the lifetime of the shared borrow.
        Some(unsafe { slice::from_raw_parts(data.data, data.size as usize) })
    }

    /// Derive application-specific keying material from the established connection.
    /// Use an application-specific exporter label. An empty context and an absent context
    /// remain distinct on protocols where GnuTLS makes that distinction.
    pub fn export_keying_material(
        &mut self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        if self.failed {
            return Err(Error::SessionFailed);
        }
        if label.is_empty() || context.is_some_and(|context| context.len() > u16::MAX as usize) {
            return Err(Error::InvalidInput(
                "invalid TLS exporter label or context length",
            ));
        }
        let (context_len, context) =
            context.map_or((0, ptr::null()), |c| (c.len(), c.as_ptr().cast()));
        // SAFETY: The session is live, the explicit input lengths match the borrowed slices,
        // and the output buffer is writable for the supplied length.
        let result = unsafe {
            ffi::gnutls_prf_rfc5705(
                self.session.as_ptr(),
                label.len(),
                label.as_ptr().cast(),
                context_len,
                context,
                out.len(),
                out.as_mut_ptr().cast(),
            )
        };
        Error::check("export TLS keying material", result)?;
        Ok(())
    }

    pub(crate) fn datagram_limit(&self) -> usize {
        // SAFETY: This method is called only by DtlsSocket, which owns a live datagram session.
        unsafe { ffi::gnutls_dtls_get_data_mtu(self.session.as_ptr()) as usize }
    }

    pub(crate) fn receive_datagram(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.check_io()?;
        if self.read_eof {
            return Ok(None);
        }
        let mut handle = ptr::null_mut();
        // SAFETY: The session is live and handle is a writable packet out pointer.
        let result = retry_interrupted(|| unsafe {
            ffi::gnutls_record_recv_packet(self.session.as_ptr(), &mut handle)
        });
        let read = self.record_result("receive DTLS datagram", result)?;
        if read == 0 {
            self.read_eof = true;
            return Ok(None);
        }
        let packet = ReceivedPacket(
            NonNull::new(handle)
                .ok_or_else(|| io::Error::other("GnuTLS returned no DTLS packet"))?,
        );
        let mut data = ffi::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        };
        // SAFETY: packet owns the native packet and data is a writable out parameter.
        unsafe { ffi::gnutls_packet_get(packet.0.as_ptr(), &mut data, ptr::null_mut()) };
        if data.data.is_null() || data.size as usize != read {
            return Err(io::Error::other("GnuTLS returned invalid DTLS packet data"));
        }
        // SAFETY: The native packet owns read bytes until packet is dropped.
        Ok(Some(
            unsafe { slice::from_raw_parts(data.data, read) }.to_vec(),
        ))
    }

    /// Borrow the peer's DER certificates in the order provided by the peer.
    pub fn peer_certificates_der(&self) -> Vec<&[u8]> {
        if !matches!(self._credentials, SessionCredentials::Certificate(_)) {
            return Vec::new();
        }
        let mut count = 0;
        // SAFETY: The session is live, and count is a valid out parameter.
        let peers = unsafe { ffi::gnutls_certificate_get_peers(self.session.as_ptr(), &mut count) };
        if peers.is_null() || count == 0 {
            return Vec::new();
        }
        // SAFETY: GnuTLS owns the array and its certificate data. The output borrows
        // the stream, preventing a mutable operation from invalidating the data.
        unsafe { slice::from_raw_parts(peers, count as usize) }
            .iter()
            .filter(|datum| !datum.data.is_null())
            .map(|datum| unsafe { slice::from_raw_parts(datum.data, datum.size as usize) })
            .collect()
    }

    /// Return the stapled OCSP response for the peer's certificate index, when present.
    pub fn stapled_ocsp_der(&self, certificate_index: u32) -> Option<&[u8]> {
        if !matches!(self._credentials, SessionCredentials::Certificate(_)) {
            return None;
        }
        let mut datum = ffi::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        };
        // SAFETY: GnuTLS returns a session-owned response through a writable out parameter.
        let result = unsafe {
            ffi::gnutls_ocsp_status_request_get2(
                self.session.as_ptr(),
                certificate_index,
                &mut datum,
            )
        };
        if result < 0 || datum.data.is_null() {
            return None;
        }
        // SAFETY: The response remains valid while the session is shared-borrowed.
        Some(unsafe { slice::from_raw_parts(datum.data, datum.size as usize) })
    }

    /// Return GnuTLS's name for the negotiated protocol version, if available.
    pub fn protocol_version(&self) -> Option<&str> {
        // SAFETY: The session completed its handshake. The version name is either null or
        // a NUL-terminated string owned by GnuTLS, and no mutable session access can overlap.
        unsafe {
            let version = ffi::gnutls_protocol_get_version(self.session.as_ptr());
            let name = ffi::gnutls_protocol_get_name(version);
            if name.is_null() {
                return None;
            }
            CStr::from_ptr(name).to_str().ok()
        }
    }

    /// Send a TLS close notification and drop the connection.
    pub fn close(self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::SessionFailed);
        }
        // SAFETY: We have exclusive access to a live session with no pending record write.
        let result = retry_interrupted(|| unsafe {
            ffi::gnutls_bye(
                self.session.as_ptr(),
                ffi::gnutls_close_request_t_GNUTLS_SHUT_WR,
            )
        });
        Error::check("send TLS close notification", result)?;
        Ok(())
    }

    fn check_io(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS session has failed",
            ));
        }
        Ok(())
    }

    fn record_result(&mut self, operation: &'static str, result: isize) -> io::Result<usize> {
        if result >= 0 {
            return Ok(result as usize);
        }
        // In particular, GnuTLS can retain a partially sent record on E_AGAIN. Rust's
        // Write trait permits different input on the next call, so retire the session.
        self.failed = true;
        Err(Error::record(operation, result as i32))
    }

    fn direction(&self) -> IoDirection {
        // SAFETY: The session is live. Callers ask after an operation returned E_AGAIN.
        if unsafe { ffi::gnutls_record_get_direction(self.session.as_ptr()) } == 0 {
            IoDirection::Read
        } else {
            IoDirection::Write
        }
    }

    fn fd(&self) -> BorrowedFd<'_> {
        match &self._socket {
            Transport::NonblockingTcp(socket) => socket.as_fd(),
            _ => unreachable!("nonblocking TLS requires a TCP socket"),
        }
    }

    fn receive_record(&mut self, buffer: &mut [u8]) -> isize {
        loop {
            let before = self.control_messages.load(Ordering::Relaxed);
            // SAFETY: The session is live and exclusively borrowed, and buffer is writable.
            let result = retry_interrupted(|| unsafe {
                ffi::gnutls_record_recv(
                    self.session.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            });
            // GnuTLS can report E_AGAIN after consuming a TLS 1.3 control message.
            // Retry only when that happened. Socket readiness failures go back to the caller.
            if result != ffi::GNUTLS_E_AGAIN as isize
                || before == self.control_messages.load(Ordering::Relaxed)
            {
                return result;
            }
        }
    }
}

/// The readiness a nonblocking TLS operation needs before it can advance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IoDirection {
    /// Wait for the socket to become readable.
    Read,
    /// Wait for the socket to become writable.
    Write,
}

/// A TCP TLS handshake that can be driven by a readiness loop.
///
/// Create this with [`crate::ClientConfig::start_connect`] or
/// [`crate::ServerConfig::start_accept`]. Call [`Self::advance`] immediately.
/// On [`HandshakeProgress::Pending`], use [`AsFd::as_fd`] on the returned
/// handshake to wait for the requested readiness before advancing again.
pub struct Handshake {
    stream: TlsStream,
    require_alpn: bool,
}

/// The result of advancing a nonblocking handshake.
pub enum HandshakeProgress {
    /// The handshake completed and records can be transferred.
    Ready(NonblockingTls),
    /// Wait for `direction` and advance the returned handshake again.
    Pending {
        /// The partially completed handshake.
        handshake: Handshake,
        /// The socket readiness needed for the next attempt.
        direction: IoDirection,
    },
}

impl Handshake {
    pub(crate) fn new(stream: TlsStream, require_alpn: bool) -> Self {
        Self {
            stream,
            require_alpn,
        }
    }

    /// Advance until the handshake completes, fails, or needs socket readiness.
    pub fn advance(self) -> Result<HandshakeProgress, Error> {
        // SAFETY: This object exclusively owns the live socket and handshake.
        let result =
            retry_interrupted(|| unsafe { ffi::gnutls_handshake(self.stream.session.as_ptr()) });
        if result == ffi::GNUTLS_E_AGAIN {
            return Ok(HandshakeProgress::Pending {
                direction: self.stream.direction(),
                handshake: self,
            });
        }
        self.stream.check_handshake(result, self.require_alpn)?;
        Ok(HandshakeProgress::Ready(NonblockingTls {
            stream: self.stream,
            write: Vec::new(),
            operation: None,
            write_closed: false,
        }))
    }
}

impl AsFd for Handshake {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.fd()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Read,
    Write,
    Shutdown,
}

/// An established nonblocking TCP TLS connection.
/// Retry a pending operation when [`Self::direction`] is ready before starting another one.
pub struct NonblockingTls {
    stream: TlsStream,
    write: Vec<u8>,
    operation: Option<Operation>,
    write_closed: bool,
}

impl NonblockingTls {
    /// Return the readiness required by a pending operation.
    pub fn direction(&self) -> Option<IoDirection> {
        self.operation.map(|_| self.stream.direction())
    }

    /// Return the negotiated TLS version.
    pub fn protocol_version(&self) -> Option<&str> {
        self.stream.protocol_version()
    }

    /// Return the negotiated ALPN identifier.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.stream.alpn_protocol()
    }

    /// Read decrypted bytes, returning `WouldBlock` if the operation is pending.
    pub fn try_read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.stream.read_eof {
            return Ok(0);
        }
        self.check_operation(Operation::Read)?;
        let result = self.stream.receive_record(buffer);
        let read = self.finish_operation(Operation::Read, "receive TLS record", result)?;
        self.stream.read_eof = read == 0;
        Ok(read)
    }

    /// Send up to one TLS record. On `WouldBlock`, retry with the same leading bytes.
    pub fn try_write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS write side is closed",
            ));
        }
        self.check_operation(Operation::Write)?;
        if self.operation.is_none() {
            if buffer.is_empty() {
                return Ok(0);
            }
            // SAFETY: The session is live and its handshake is complete.
            let max = unsafe { ffi::gnutls_record_get_max_size(self.stream.session.as_ptr()) };
            self.write
                .extend_from_slice(&buffer[..buffer.len().min(max)]);
        } else if !buffer.starts_with(&self.write) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "retry with the same pending TLS record",
            ));
        }
        // SAFETY: The session is exclusively borrowed and every retry passes exactly the
        // same pointer and size until GnuTLS reports completion.
        let result = retry_interrupted(|| unsafe {
            ffi::gnutls_record_send(
                self.stream.session.as_ptr(),
                self.write.as_ptr().cast(),
                self.write.len(),
            )
        });
        let result = self.finish_operation(Operation::Write, "send TLS record", result);
        if self.operation.is_none() {
            self.clear_write();
        }
        result
    }

    /// Send the TLS close notification, retrying after `WouldBlock` until complete.
    pub fn try_shutdown(&mut self) -> io::Result<()> {
        if self.write_closed {
            return Ok(());
        }
        self.check_operation(Operation::Shutdown)?;
        // SAFETY: No other I/O operation is pending and the socket remains live.
        let result = retry_interrupted(|| unsafe {
            ffi::gnutls_bye(
                self.stream.session.as_ptr(),
                ffi::gnutls_close_request_t_GNUTLS_SHUT_WR,
            )
        });
        self.finish_operation(Operation::Shutdown, "close TLS session", result as isize)?;
        self.write_closed = true;
        Ok(())
    }

    fn clear_write(&mut self) {
        if !self.write.is_empty() {
            // SAFETY: The owned plaintext buffer is writable for its initialized length.
            unsafe { ffi::gnutls_memset(self.write.as_mut_ptr().cast(), 0, self.write.len()) };
            self.write.clear();
        }
    }

    fn check_operation(&self, requested: Operation) -> io::Result<()> {
        self.stream.check_io()?;
        if self
            .operation
            .is_some_and(|operation| operation != requested)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "retry the pending TLS operation first",
            ));
        }
        Ok(())
    }

    fn finish_operation(
        &mut self,
        operation: Operation,
        name: &'static str,
        result: isize,
    ) -> io::Result<usize> {
        if result == ffi::GNUTLS_E_AGAIN as isize {
            self.operation = Some(operation);
            return Err(Error::record(name, result as i32));
        }
        self.operation = None;
        self.stream.record_result(name, result)
    }
}

impl AsFd for NonblockingTls {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.fd()
    }
}

impl Drop for NonblockingTls {
    fn drop(&mut self) {
        self.clear_write();
    }
}

impl fmt::Debug for TlsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("failed", &self.failed)
            .field("read_eof", &self.read_eof)
            .finish_non_exhaustive()
    }
}

impl Read for TlsStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.check_io()?;
        if self.read_eof {
            return Ok(0);
        }
        let result = self.receive_record(buffer);
        let read = self.record_result("receive TLS record", result)?;
        self.read_eof = read == 0;
        Ok(read)
    }
}

unsafe extern "C" fn control_message(
    session: ffi::gnutls_session_t,
    kind: u32,
    _: u32,
    incoming: u32,
    _: *const ffi::gnutls_datum_t,
) -> i32 {
    use ffi::{
        gnutls_handshake_description_t_GNUTLS_HANDSHAKE_KEY_UPDATE as KEY_UPDATE,
        gnutls_handshake_description_t_GNUTLS_HANDSHAKE_NEW_SESSION_TICKET as TICKET,
    };
    if incoming != 0 && matches!(kind, TICKET | KEY_UPDATE) {
        // SAFETY: This callback is registered only with our live Arc pointer in the session.
        let counter = unsafe { &*ffi::gnutls_session_get_ptr(session).cast::<AtomicUsize>() };
        counter.fetch_add(1, Ordering::Relaxed);
    }
    0
}

impl Write for TlsStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.check_io()?;
        // SAFETY: The live session is exclusively borrowed and the buffer is readable.
        // Interrupted sends retry with the exact same pointer and length.
        let result = retry_interrupted(|| unsafe {
            ffi::gnutls_record_send(self.session.as_ptr(), buffer.as_ptr().cast(), buffer.len())
        });
        self.record_result("send TLS record", result)
    }

    fn flush(&mut self) -> io::Result<()> {
        // A successful record_send writes directly to the transport.
        self.check_io()
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner and all resources borrowed by GnuTLS are still live.
        unsafe { ffi::gnutls_deinit(self.session.as_ptr()) };
    }
}

struct ReceivedPacket(NonNull<ffi::mbuffer_st>);

impl Drop for ReceivedPacket {
    fn drop(&mut self) {
        // SAFETY: This object has sole ownership of the GnuTLS packet.
        unsafe { ffi::gnutls_packet_deinit(self.0.as_ptr()) };
    }
}

fn retry_interrupted<T: PartialEq + TryFrom<i32>>(mut call: impl FnMut() -> T) -> T {
    let interrupted = T::try_from(ffi::GNUTLS_E_INTERRUPTED).ok();
    loop {
        let result = call();
        if interrupted.as_ref() != Some(&result) {
            return result;
        }
    }
}

fn identity(name: &str) -> Result<(&str, Option<IpAddr>), Error> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let ip = name.parse::<IpAddr>().ok();
    if ip.is_none()
        && (name.len() > 253
            || name.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return Err(Error::InvalidInput(
            "expected an ASCII DNS name or IP address",
        ));
    }
    Ok((name, ip))
}

struct Verification {
    data: NonNull<[ffi::gnutls_typed_vdata_st; 2]>,
    identity: Vec<u8>,
    count: u32,
}

impl Verification {
    fn new(name: &str, ip: Option<IpAddr>) -> Self {
        use ffi::{
            gnutls_vdata_types_t_GNUTLS_DT_DNS_HOSTNAME as DNS,
            gnutls_vdata_types_t_GNUTLS_DT_IP_ADDRESS as IP,
        };

        let (kind, mut identity) = match ip {
            Some(IpAddr::V4(ip)) => (IP, ip.octets().to_vec()),
            Some(IpAddr::V6(ip)) => (IP, ip.octets().to_vec()),
            None => {
                let mut dns = Vec::with_capacity(name.len() + 1);
                dns.extend_from_slice(name.as_bytes());
                dns.push(0);
                (DNS, dns)
            }
        };
        let data = Box::new([
            ffi::gnutls_typed_vdata_st {
                type_: kind,
                data: identity.as_mut_ptr(),
                size: identity.len() as u32,
            },
            Self::purpose(ffi::GNUTLS_KP_TLS_WWW_SERVER),
        ]);
        Self {
            // GnuTLS keeps this pointer. Keep raw ownership until the session is gone.
            data: NonNull::from(Box::leak(data)),
            identity,
            count: 2,
        }
    }

    fn client_purpose() -> Self {
        let purpose = Self::purpose(ffi::GNUTLS_KP_TLS_WWW_CLIENT);
        Self {
            data: NonNull::from(Box::leak(Box::new([purpose, purpose]))),
            identity: Vec::new(),
            count: 1,
        }
    }

    fn purpose(oid: &'static [u8]) -> ffi::gnutls_typed_vdata_st {
        ffi::gnutls_typed_vdata_st {
            type_: ffi::gnutls_vdata_types_t_GNUTLS_DT_KEY_PURPOSE_OID,
            // GnuTLS treats the static OID as read-only input.
            data: oid.as_ptr().cast_mut(),
            size: oid.len() as u32,
        }
    }
}

impl Drop for Verification {
    fn drop(&mut self) {
        // SAFETY: This is the original Box allocation. No session may access it after deinit.
        unsafe { drop(Box::from_raw(self.data.as_ptr())) };
    }
}
