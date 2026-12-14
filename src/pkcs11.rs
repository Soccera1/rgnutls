//! Token discovery and certificate loading for GnuTLS PKCS#11 providers.
//!
//! Enable the `pkcs11` feature with a GnuTLS build that supports PKCS#11.
//! [`token_urls`] enumerates configured tokens. To load an individual certificate,
//! supply a certificate object URI to [`import_certificate`]. For a TLS server,
//! pass the certificate and matching private key object URIs to
//! [`crate::ServerConfig::from_pkcs11`].

use crate::{Error, ffi, initialize, native, x509::Certificate};
use std::ffi::{CStr, CString};
use std::ptr;

/// Enumerate the token URIs available from the configured PKCS#11 providers.
pub fn token_urls() -> Result<Vec<String>, Error> {
    initialize()?;
    let mut urls = Vec::new();
    for index in 0..=u32::MAX {
        let mut url = ptr::null_mut();
        // SAFETY: url is a writable out pointer. GnuTLS transfers a string allocation on success.
        let result = unsafe {
            ffi::gnutls_pkcs11_token_get_url(
                index,
                ffi::gnutls_pkcs11_url_type_t_GNUTLS_PKCS11_URL_GENERIC,
                &mut url,
            )
        };
        if result == ffi::GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE {
            return Ok(urls);
        }
        Error::check("enumerate PKCS#11 tokens", result)?;
        if url.is_null() {
            return Err(Error::InvalidInput("GnuTLS returned an empty token URI"));
        }
        // SAFETY: url is a live NUL-terminated string owned by this function.
        let owned = unsafe { CStr::from_ptr(url) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: The string was allocated by GnuTLS and is no longer borrowed.
        unsafe { native::free(url.cast()) };
        urls.push(owned);
    }
    Ok(urls)
}

/// Read an X.509 certificate selected by a PKCS#11 object URI.
pub fn import_certificate(url: &str) -> Result<Certificate, Error> {
    let url = uri(url)?;
    let mut certificate = Certificate::new()?;
    // SAFETY: The certificate is owned and the URL remains valid during import.
    let result =
        unsafe { ffi::gnutls_x509_crt_import_url(certificate.as_mut_ptr(), url.as_ptr(), 0) };
    Error::check("import PKCS#11 certificate", result)?;
    Ok(certificate)
}

pub(crate) fn uri(url: &str) -> Result<CString, Error> {
    if !url.starts_with("pkcs11:") || url.len() == "pkcs11:".len() {
        return Err(Error::InvalidInput("expected a PKCS#11 object URI"));
    }
    CString::new(url).map_err(|_| Error::InvalidInput("invalid PKCS#11 URI"))
}
