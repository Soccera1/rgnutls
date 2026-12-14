//! OCSP request construction and response inspection.
//!
//! Build a [`Request`] with one or more leaf and issuer pairs. The caller
//! transports the exported request to the responder.
//!
//! ```rust
//! use rgnutls::{crypto::Digest, ocsp::Request, x509::Certificate};
//!
//! fn request_der(leaf: &Certificate, issuer: &Certificate) -> Result<Vec<u8>, rgnutls::Error> {
//!     let mut request = Request::new()?;
//!     request.add_certificate(leaf, issuer, Digest::from_name("SHA256")?)?;
//!     request.randomize_nonce()?;
//!     request.export_der()
//! }
//! ```
//!
//! For a stapled response, pass the bytes from [`crate::TlsStream::stapled_ocsp_der`]
//! to [`Response::import`] with [`Encoding::Der`]. [`Response::status`] reports
//! the responder's protocol status. A successful response alone says nothing
//! about whether the certificate is revoked. The signature flags and indexed
//! certificate match are separate checks. This API does not provide a complete
//! freshness or revocation decision.

use crate::{
    Error,
    credentials::datum,
    crypto::Digest,
    ffi, initialize,
    native::OutputDatum,
    x509::{Certificate, Encoding},
};
use std::ptr::{self, NonNull};

/// An owned OCSP request.
pub struct Request(NonNull<ffi::gnutls_ocsp_req_int>);

impl Request {
    /// Create an empty request, ready to add one or more certificates.
    pub fn new() -> Result<Self, Error> {
        initialize()?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and raw is writable.
        let result = unsafe { ffi::gnutls_ocsp_req_init(&mut raw) };
        Error::check("initialize OCSP request", result)?;
        Ok(Self(
            NonNull::new(raw).expect("GnuTLS returned a null OCSP request on success"),
        ))
    }

    /// Parse a DER-encoded request.
    pub fn import(input: &[u8]) -> Result<Self, Error> {
        let input = datum(input)?;
        let request = Self::new()?;
        // SAFETY: The owned request and input buffer stay live during import.
        let result = unsafe { ffi::gnutls_ocsp_req_import(request.0.as_ptr(), &input) };
        Error::check("import OCSP request", result)?;
        Ok(request)
    }

    /// Add a certificate and issuer pair to the request.
    pub fn add_certificate(
        &mut self,
        certificate: &Certificate,
        issuer: &Certificate,
        digest: Digest,
    ) -> Result<(), Error> {
        // SAFETY: The three native objects are live, and GnuTLS borrows the certificates.
        let result = unsafe {
            ffi::gnutls_ocsp_req_add_cert(
                self.0.as_ptr(),
                digest.id(),
                issuer.as_ptr(),
                certificate.as_ptr(),
            )
        };
        Error::check("add certificate to OCSP request", result)?;
        Ok(())
    }

    /// Add or replace the request nonce with a new random value.
    pub fn randomize_nonce(&mut self) -> Result<(), Error> {
        // SAFETY: This object exclusively owns the request handle.
        let result = unsafe { ffi::gnutls_ocsp_req_randomize_nonce(self.0.as_ptr()) };
        Error::check("randomize OCSP nonce", result)?;
        Ok(())
    }

    /// Export the request in DER encoding.
    pub fn export_der(&self) -> Result<Vec<u8>, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: The request is live and GnuTLS allocates output for the caller.
        let result = unsafe { ffi::gnutls_ocsp_req_export(self.0.as_ptr(), output.as_mut_ptr()) };
        Error::check("export OCSP request", result)?;
        Ok(output.bytes().to_vec())
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner of an initialized request.
        unsafe { ffi::gnutls_ocsp_req_deinit(self.0.as_ptr()) };
    }
}

/// An owned OCSP response. Parsing and signature verification are separate operations.
pub struct Response(NonNull<ffi::gnutls_ocsp_resp_int>);

impl Response {
    /// Parse a DER- or PEM-encoded OCSP response.
    pub fn import(input: &[u8], encoding: Encoding) -> Result<Self, Error> {
        initialize()?;
        let input = datum(input)?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and raw is writable.
        let result = unsafe { ffi::gnutls_ocsp_resp_init(&mut raw) };
        Error::check("initialize OCSP response", result)?;
        let response =
            Self(NonNull::new(raw).expect("GnuTLS returned a null OCSP response on success"));
        // SAFETY: The response object is live and the input is readable during the call.
        let result = unsafe { ffi::gnutls_ocsp_resp_import2(raw, &input, encoding.native()) };
        Error::check("import OCSP response", result)?;
        Ok(response)
    }

    /// Return the native OCSP protocol status. Zero represents a successful response.
    pub fn status(&self) -> Result<u32, Error> {
        // SAFETY: The response is parsed and owned by this object.
        let result = unsafe { ffi::gnutls_ocsp_resp_get_status(self.0.as_ptr()) };
        Ok(Error::check("read OCSP response status", result)? as u32)
    }

    /// Verify the signature against the specified issuer and return verification flags.
    /// Zero flags mean the signature verified. Check certificate identity and freshness
    /// before using the result to make a revocation decision.
    pub fn verify_signature(&self, issuer: &Certificate) -> Result<u32, Error> {
        let mut flags = 0;
        // SAFETY: Both objects are live and flags is a writable out parameter.
        let result = unsafe {
            ffi::gnutls_ocsp_resp_verify_direct(self.0.as_ptr(), issuer.as_ptr(), &mut flags, 0)
        };
        Error::check("verify OCSP response signature", result)?;
        Ok(flags)
    }

    /// Check that the indexed single response refers to the supplied certificate.
    pub fn check_certificate(&self, index: u32, certificate: &Certificate) -> Result<(), Error> {
        // SAFETY: Both objects are live and GnuTLS checks the index.
        let result = unsafe {
            ffi::gnutls_ocsp_resp_check_crt(self.0.as_ptr(), index, certificate.as_ptr())
        };
        Error::check("check OCSP response certificate", result)?;
        Ok(())
    }

    /// Export the response in the requested encoding.
    pub fn export(&self, encoding: Encoding) -> Result<Vec<u8>, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: The response is live and GnuTLS allocates output for the caller.
        let result = unsafe {
            ffi::gnutls_ocsp_resp_export2(self.0.as_ptr(), output.as_mut_ptr(), encoding.native())
        };
        Error::check("export OCSP response", result)?;
        Ok(output.bytes().to_vec())
    }
}

impl Drop for Response {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner of an initialized response.
        unsafe { ffi::gnutls_ocsp_resp_deinit(self.0.as_ptr()) };
    }
}
