use crate::{Error, credentials::Credentials, ffi};
use std::ffi::CStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::ptr::{self, NonNull};
use std::sync::Arc;

/// An established TLS connection over a blocking TCP socket.
///
/// Record I/O errors make the stream unusable. This includes a socket timeout or
/// a would-block result. A clean TLS shutdown by the peer ends the read side.
/// Call [`TlsStream::close`] to send a TLS close alert before dropping the socket.
pub struct TlsStream {
    session: NonNull<ffi::gnutls_session_int>,
    _socket: TcpStream,
    _credentials: Arc<Credentials>,
    verification: Option<Verification>,
    failed: bool,
    read_eof: bool,
}

// SAFETY: Moving the stream between threads transfers exclusive ownership of the
// session and its socket. The retained verification data and credentials stay at stable addresses.
unsafe impl Send for TlsStream {}

impl TlsStream {
    pub(crate) fn connect(
        credentials: Arc<Credentials>,
        server_name: &str,
        socket: TcpStream,
        priorities: &'static CStr,
    ) -> Result<Self, Error> {
        let (name, ip) = identity(server_name)?;
        let mut stream = Self::new(ffi::GNUTLS_CLIENT, credentials, socket, priorities)?;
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

        let data = verification.data.as_ptr().cast();
        stream.verification = Some(verification);
        // SAFETY: Both typed values and their backing bytes remain valid until deinit.
        unsafe { ffi::gnutls_session_set_verify_cert2(stream.session.as_ptr(), data, 2, 0) };
        stream.handshake()?;
        Ok(stream)
    }

    pub(crate) fn accept(
        credentials: Arc<Credentials>,
        socket: TcpStream,
        priorities: &'static CStr,
    ) -> Result<Self, Error> {
        let mut stream = Self::new(ffi::GNUTLS_SERVER, credentials, socket, priorities)?;
        stream.handshake()?;
        Ok(stream)
    }

    fn new(
        role: u32,
        credentials: Arc<Credentials>,
        socket: TcpStream,
        priorities: &'static CStr,
    ) -> Result<Self, Error> {
        let mut session = ptr::null_mut();
        let flags = role | ffi::GNUTLS_NO_SIGNAL | ffi::GNUTLS_NO_TICKETS;
        // SAFETY: Credentials construction initialized GnuTLS. session is a valid out pointer.
        let result = unsafe { ffi::gnutls_init(&mut session, flags) };
        Error::check("allocate TLS session", result)?;

        let session = NonNull::new(session).expect("GnuTLS returned a null session on success");
        let stream = Self {
            session,
            _socket: socket,
            _credentials: credentials,
            verification: None,
            failed: false,
            read_eof: false,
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

        // SAFETY: The credentials handle matches the certificate type and the Arc retains it
        // until the session has been deinitialized.
        let result = unsafe {
            ffi::gnutls_credentials_set(
                session.as_ptr(),
                ffi::gnutls_credentials_type_t_GNUTLS_CRD_CERTIFICATE,
                stream._credentials.as_ptr().cast(),
            )
        };
        Error::check("attach TLS credentials", result)?;

        let fd = stream._socket.as_raw_fd();
        // SAFETY: The stream owns the socket for the entire lifetime of the session.
        unsafe { ffi::gnutls_transport_set_int2(session.as_ptr(), fd, fd) };
        Ok(stream)
    }

    fn handshake(&mut self) -> Result<(), Error> {
        // SAFETY: The live session is fully configured, with exclusive access.
        let result = retry_interrupted(|| unsafe { ffi::gnutls_handshake(self.session.as_ptr()) });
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
        Ok(())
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
        // SAFETY: The session is live and exclusively borrowed. The slice is writable for
        // its full length and GnuTLS uses it only during the call.
        let result = retry_interrupted(|| unsafe {
            ffi::gnutls_record_recv(
                self.session.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        });
        let read = self.record_result("receive TLS record", result)?;
        self.read_eof = read == 0;
        Ok(read)
    }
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
        let purpose = ffi::GNUTLS_KP_TLS_WWW_SERVER;
        let data = Box::new([
            ffi::gnutls_typed_vdata_st {
                type_: kind,
                data: identity.as_mut_ptr(),
                size: identity.len() as u32,
            },
            ffi::gnutls_typed_vdata_st {
                type_: ffi::gnutls_vdata_types_t_GNUTLS_DT_KEY_PURPOSE_OID,
                // GnuTLS treats the static OID as read-only input.
                data: purpose.as_ptr().cast_mut(),
                size: purpose.len() as u32,
            },
        ]);
        Self {
            // GnuTLS keeps this pointer. Keep raw ownership until the session is gone.
            data: NonNull::from(Box::leak(data)),
            identity,
        }
    }
}

impl Drop for Verification {
    fn drop(&mut self) {
        // SAFETY: This is the original Box allocation. No session may access it after deinit.
        unsafe { drop(Box::from_raw(self.data.as_ptr())) };
    }
}
