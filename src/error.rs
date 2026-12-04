use crate::ffi;
use std::{ffi::CStr, fmt, io};

/// A GnuTLS operation or transport configuration failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An argument was invalid.
    InvalidInput(&'static str),
    /// The certificate source contained no trust anchors.
    NoTrustAnchors,
    /// A prior record error made graceful shutdown unavailable.
    SessionFailed,
    /// A socket could not be configured for the selected transport mode.
    Transport(io::Error),
    /// GnuTLS returned a negative error code.
    GnuTls {
        /// The native operation that failed.
        operation: &'static str,
        /// The native GnuTLS error code.
        code: i32,
        /// The GnuTLS certificate status flags, when peer verification failed.
        verification_status: Option<u32>,
    },
}

impl Error {
    /// Whether the linked GnuTLS build reports that an operation is unavailable.
    pub fn is_unsupported(&self) -> bool {
        matches!(
            self,
            Self::GnuTls {
                code: ffi::GNUTLS_E_UNIMPLEMENTED_FEATURE,
                ..
            }
        )
    }

    pub(crate) fn native(operation: &'static str, code: i32) -> Self {
        Self::GnuTls {
            operation,
            code,
            verification_status: None,
        }
    }

    pub(crate) fn check(operation: &'static str, result: i32) -> Result<i32, Self> {
        if result < 0 {
            Err(Self::native(operation, result))
        } else {
            Ok(result)
        }
    }

    pub(crate) fn record(operation: &'static str, code: i32) -> io::Error {
        let kind = match code {
            ffi::GNUTLS_E_AGAIN => io::ErrorKind::WouldBlock,
            ffi::GNUTLS_E_TIMEDOUT => io::ErrorKind::TimedOut,
            ffi::GNUTLS_E_PREMATURE_TERMINATION => io::ErrorKind::UnexpectedEof,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, Self::native(operation, code))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(reason) => f.write_str(reason),
            Self::NoTrustAnchors => f.write_str("no trusted CA certificates were loaded"),
            Self::SessionFailed => f.write_str("TLS session has failed"),
            Self::Transport(error) => write!(f, "configure TLS transport: {error}"),
            Self::GnuTls {
                operation,
                code,
                verification_status,
            } => {
                // SAFETY: gnutls_strerror accepts any code and returns a static C string.
                let description = unsafe { CStr::from_ptr(ffi::gnutls_strerror(*code)) };
                write!(f, "{operation}: {} ({code})", description.to_string_lossy())?;
                if let Some(status) = verification_status {
                    write!(f, ", certificate verification status {status:#x}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            _ => None,
        }
    }
}
