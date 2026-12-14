//! PKCS#7 certificate containers and PKCS#12 key archives.
//!
//! Use [`Pkcs7::certificates`] to extract owned X.509 certificates. Select
//! trust anchors independently and validate the intended leaf and intermediates
//! with [`crate::x509::TrustList`].
//!
//! [`Pkcs12::import`] parses an archive. [`Pkcs12::verify_mac`] returns
//! `Ok(false)` if the MAC check fails. To configure a TLS server directly
//! from the original archive bytes, use [`crate::ServerConfig::from_pkcs12`].

use crate::{
    Error,
    credentials::datum,
    ffi, initialize,
    native::OutputDatum,
    x509::{Certificate, Encoding},
};
use std::ffi::CString;
use std::ptr::{self, NonNull};

/// An owned PKCS#7 container.
pub struct Pkcs7(NonNull<ffi::gnutls_pkcs7_int>);

impl Pkcs7 {
    /// Parse a DER or PEM PKCS#7 container.
    pub fn import(input: &[u8], encoding: Encoding) -> Result<Self, Error> {
        initialize()?;
        let input = datum(input)?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and raw is writable.
        let result = unsafe { ffi::gnutls_pkcs7_init(&mut raw) };
        Error::check("initialize PKCS#7 container", result)?;
        let container =
            Self(NonNull::new(raw).expect("GnuTLS returned a null PKCS#7 handle on success"));
        // SAFETY: The container is owned and the input is readable during import.
        let result = unsafe { ffi::gnutls_pkcs7_import(raw, &input, encoding.native()) };
        Error::check("import PKCS#7 container", result)?;
        Ok(container)
    }

    /// Return the certificates included in this container.
    pub fn certificates(&self) -> Result<Vec<Certificate>, Error> {
        // SAFETY: The parsed container is live.
        let count = unsafe { ffi::gnutls_pkcs7_get_crt_count(self.0.as_ptr()) };
        let count = Error::check("count PKCS#7 certificates", count)? as u32;
        let mut certificates = Vec::new();
        for index in 0..count {
            let mut data = OutputDatum::new();
            // SAFETY: The index is in bounds and the DER allocation transfers ownership.
            let result = unsafe {
                ffi::gnutls_pkcs7_get_crt_raw2(self.0.as_ptr(), index, data.as_mut_ptr())
            };
            Error::check("read PKCS#7 certificate", result)?;
            certificates.push(Certificate::import(data.bytes(), Encoding::Der)?);
        }
        Ok(certificates)
    }

    /// Export this container as DER or PEM bytes.
    pub fn export(&self, encoding: Encoding) -> Result<Vec<u8>, Error> {
        let mut data = OutputDatum::new();
        // SAFETY: The live container exports a new allocation owned by data.
        let result = unsafe {
            ffi::gnutls_pkcs7_export2(self.0.as_ptr(), encoding.native(), data.as_mut_ptr())
        };
        Error::check("export PKCS#7 container", result)?;
        Ok(data.bytes().to_vec())
    }
}

impl Drop for Pkcs7 {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner of the native container.
        unsafe { ffi::gnutls_pkcs7_deinit(self.0.as_ptr()) };
    }
}

/// An owned PKCS#12 archive.
pub struct Pkcs12(NonNull<ffi::gnutls_pkcs12_int>);

impl Pkcs12 {
    /// Parse a DER or PEM PKCS#12 archive.
    pub fn import(input: &[u8], encoding: Encoding) -> Result<Self, Error> {
        initialize()?;
        let input = datum(input)?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and raw is writable.
        let result = unsafe { ffi::gnutls_pkcs12_init(&mut raw) };
        Error::check("initialize PKCS#12 archive", result)?;
        let archive =
            Self(NonNull::new(raw).expect("GnuTLS returned a null PKCS#12 handle on success"));
        // SAFETY: The archive is owned and the input is readable during import.
        let result = unsafe { ffi::gnutls_pkcs12_import(raw, &input, encoding.native(), 0) };
        Error::check("import PKCS#12 archive", result)?;
        Ok(archive)
    }

    /// Check the archive's MAC with the supplied password.
    pub fn verify_mac(&self, password: &str) -> Result<bool, Error> {
        let password =
            CString::new(password).map_err(|_| Error::InvalidInput("invalid PKCS#12 password"))?;
        // SAFETY: The archive is live and password is a readable NUL-terminated string.
        let result = unsafe { ffi::gnutls_pkcs12_verify_mac(self.0.as_ptr(), password.as_ptr()) };
        if result == ffi::GNUTLS_E_MAC_VERIFY_FAILED {
            return Ok(false);
        }
        Error::check("verify PKCS#12 archive MAC", result)?;
        Ok(true)
    }

    /// Export this archive in the requested encoding.
    pub fn export(&self, encoding: Encoding) -> Result<Vec<u8>, Error> {
        let mut data = OutputDatum::secret();
        // SAFETY: The live archive exports a new allocation owned by data.
        let result = unsafe {
            ffi::gnutls_pkcs12_export2(self.0.as_ptr(), encoding.native(), data.as_mut_ptr())
        };
        Error::check("export PKCS#12 archive", result)?;
        Ok(data.bytes().to_vec())
    }
}

impl Drop for Pkcs12 {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner of the native archive.
        unsafe { ffi::gnutls_pkcs12_deinit(self.0.as_ptr()) };
    }
}
