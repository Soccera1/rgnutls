//! Owned X.509 certificates and certificate inspection.
//!
//! [`Certificate::import`] parses one certificate. Use [`TrustList::import`]
//! to load a CA bundle and optional revocation list in the same encoding.
//! Pass a nonempty chain to [`TrustList::verify_chain`], leaf first.
//!
//! A successful call can return an invalid chain. Inspect [`VerificationStatus::is_valid`]
//! before accepting the result. [`VerificationStatus::bits`] exposes the native flags.
//! Chain verification leaves identity and purpose checks to the caller.
//! For a TLS server connection, [`crate::ClientConfig::connect`] performs all three.
//!
//! ```rust
//! use rgnutls::x509::{Certificate, Encoding, TrustList};
//!
//! fn trusted_leaf(ca: &[u8], leaf: &[u8]) -> Result<bool, rgnutls::Error> {
//!     let trust = TrustList::import(ca, None, Encoding::Pem)?;
//!     let cert = Certificate::import(leaf, Encoding::Der)?;
//!     Ok(trust.verify_chain(&[&cert])?.is_valid())
//! }
//! ```
//!
//! When inspecting a [`RevocationList`] separately, check the status
//! from [`RevocationList::verify`] before relying on [`RevocationList::lists`].
//!
//! For enrollment, [`CertificateRequest::sign`] builds a request from a
//! distinguished name and private key. [`CertificateRequest::verify_signature`]
//! checks a request's signature independently of any issuance decision.

use crate::{
    Error, credentials::datum, crypto::Digest, ffi, initialize, keys::PrivateKey,
    native::OutputDatum,
};
use std::ffi::CString;
use std::ptr::{self, NonNull};

/// The encoding of an X.509 certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Encoding {
    /// Binary ASN.1 Distinguished Encoding Rules.
    Der,
    /// Base64 text with a certificate header and footer.
    Pem,
}

impl Encoding {
    pub(crate) fn native(self) -> ffi::gnutls_x509_crt_fmt_t {
        match self {
            Self::Der => ffi::gnutls_x509_crt_fmt_t_GNUTLS_X509_FMT_DER,
            Self::Pem => ffi::gnutls_x509_crt_fmt_t_GNUTLS_X509_FMT_PEM,
        }
    }
}

/// An owned GnuTLS X.509 certificate.
pub struct Certificate(NonNull<ffi::gnutls_x509_crt_int>);

impl Certificate {
    /// Parse a single DER- or PEM-encoded certificate.
    pub fn import(input: &[u8], encoding: Encoding) -> Result<Self, Error> {
        let input = datum(input)?;
        let mut certificate = Self::new()?;
        // SAFETY: The certificate is live and the input remains readable throughout import.
        let result = unsafe {
            ffi::gnutls_x509_crt_import(certificate.as_mut_ptr(), &input, encoding.native())
        };
        Error::check("import X.509 certificate", result)?;
        Ok(certificate)
    }

    pub(crate) fn new() -> Result<Self, Error> {
        initialize()?;
        let mut handle = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and handle is a writable out pointer.
        let result = unsafe { ffi::gnutls_x509_crt_init(&mut handle) };
        Error::check("initialize X.509 certificate", result)?;
        Ok(Self(
            NonNull::new(handle).expect("GnuTLS returned a null certificate on success"),
        ))
    }

    pub(crate) fn as_mut_ptr(&mut self) -> ffi::gnutls_x509_crt_t {
        self.0.as_ptr()
    }

    pub(crate) fn as_ptr(&self) -> ffi::gnutls_x509_crt_t {
        self.0.as_ptr()
    }

    /// Encode the certificate as DER or PEM bytes.
    pub fn export(&self, encoding: Encoding) -> Result<Vec<u8>, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: The certificate is live and the native call transfers the output allocation.
        let result = unsafe {
            ffi::gnutls_x509_crt_export2(self.0.as_ptr(), encoding.native(), output.as_mut_ptr())
        };
        Error::check("export X.509 certificate", result)?;
        Ok(output.bytes().to_vec())
    }

    /// Return the RFC 4514 subject distinguished name.
    pub fn subject(&self) -> Result<String, Error> {
        self.name(ffi::gnutls_x509_crt_get_dn2)
    }

    /// Return the RFC 4514 issuer distinguished name.
    pub fn issuer(&self) -> Result<String, Error> {
        self.name(ffi::gnutls_x509_crt_get_issuer_dn2)
    }

    fn name(
        &self,
        get: unsafe extern "C" fn(ffi::gnutls_x509_crt_t, *mut ffi::gnutls_datum_t) -> i32,
    ) -> Result<String, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: Both supported getters allocate a DN string for a valid certificate.
        let result = unsafe { get(self.0.as_ptr(), output.as_mut_ptr()) };
        Error::check("read X.509 distinguished name", result)?;
        Ok(distinguished_name(&output))
    }

    /// Check the DNS name or textual IP address against this certificate's identity.
    /// This is an identity check. Chain validation is a separate operation.
    pub fn matches_hostname(&self, name: &str) -> Result<bool, Error> {
        let name =
            CString::new(name).map_err(|_| Error::InvalidInput("invalid certificate hostname"))?;
        if name.as_bytes().is_empty() {
            return Err(Error::InvalidInput("certificate hostname must be nonempty"));
        }
        // SAFETY: The certificate is live and name is a NUL-terminated string.
        Ok(unsafe { ffi::gnutls_x509_crt_check_hostname(self.0.as_ptr(), name.as_ptr()) } != 0)
    }

    /// Compute a digest of the certificate's DER encoding.
    pub fn fingerprint(&self, digest: Digest) -> Result<Vec<u8>, Error> {
        digest.hash(&self.export(Encoding::Der)?)
    }
}

fn distinguished_name(data: &OutputDatum) -> String {
    let name = data.bytes();
    String::from_utf8_lossy(name.strip_suffix(&[0]).unwrap_or(name)).into_owned()
}

/// An owned PKCS#10 certificate signing request.
pub struct CertificateRequest(NonNull<ffi::gnutls_x509_crq_int>);

impl CertificateRequest {
    fn new() -> Result<Self, Error> {
        initialize()?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and the pointer is writable.
        let result = unsafe { ffi::gnutls_x509_crq_init(&mut raw) };
        Error::check("initialize certificate request", result)?;
        Ok(Self(NonNull::new(raw).expect(
            "GnuTLS returned a null certificate request on success",
        )))
    }

    /// Create and sign a version-one request for a distinguished name such as `CN=example.org`.
    pub fn sign(subject: &str, key: &mut PrivateKey, digest: Digest) -> Result<Self, Error> {
        let subject =
            CString::new(subject).map_err(|_| Error::InvalidInput("invalid request subject"))?;
        let request = Self::new()?;
        let raw = request.0.as_ptr();
        let public = key.public_key()?;
        // SAFETY: The request is owned and initialized. GnuTLS copies the named public key.
        unsafe {
            Error::check(
                "set certificate request version",
                ffi::gnutls_x509_crq_set_version(raw, 1),
            )?;
            Error::check(
                "set certificate request subject",
                ffi::gnutls_x509_crq_set_dn(raw, subject.as_ptr(), ptr::null_mut()),
            )?;
            Error::check(
                "set certificate request public key",
                ffi::gnutls_x509_crq_set_pubkey(raw, public.as_ptr()),
            )?;
            Error::check(
                "sign certificate request",
                ffi::gnutls_x509_crq_privkey_sign(raw, key.as_ptr(), digest.id(), 0),
            )?;
        }
        Ok(request)
    }

    /// Parse a DER- or PEM-encoded signing request.
    pub fn import(input: &[u8], encoding: Encoding) -> Result<Self, Error> {
        let input = datum(input)?;
        let request = Self::new()?;
        // SAFETY: The initialized request is owned and input is readable during import.
        let result =
            unsafe { ffi::gnutls_x509_crq_import(request.0.as_ptr(), &input, encoding.native()) };
        Error::check("import certificate request", result)?;
        Ok(request)
    }

    /// Export this request in the requested encoding.
    pub fn export(&self, encoding: Encoding) -> Result<Vec<u8>, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: The output datum takes ownership of the allocation made by GnuTLS.
        let result = unsafe {
            ffi::gnutls_x509_crq_export2(self.0.as_ptr(), encoding.native(), output.as_mut_ptr())
        };
        Error::check("export certificate request", result)?;
        Ok(output.bytes().to_vec())
    }

    /// Return the requested subject distinguished name.
    pub fn subject(&self) -> Result<String, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: The request is live and the datum is a writable out parameter.
        let result = unsafe { ffi::gnutls_x509_crq_get_dn2(self.0.as_ptr(), output.as_mut_ptr()) };
        Error::check("read certificate request subject", result)?;
        Ok(distinguished_name(&output))
    }

    /// Verify the request's proof of possession against its embedded public key.
    pub fn verify_signature(&self) -> Result<(), Error> {
        // SAFETY: GnuTLS is verifying an initialized certificate request.
        let result = unsafe { ffi::gnutls_x509_crq_verify(self.0.as_ptr(), 0) };
        Error::check("verify certificate request signature", result)?;
        Ok(())
    }
}

impl Drop for CertificateRequest {
    fn drop(&mut self) {
        // SAFETY: Sole owner of this request.
        unsafe { ffi::gnutls_x509_crq_deinit(self.0.as_ptr()) };
    }
}

/// An owned X.509 certificate revocation list.
pub struct RevocationList(NonNull<ffi::gnutls_x509_crl_int>);

impl RevocationList {
    /// Parse a DER- or PEM-encoded revocation list.
    pub fn import(input: &[u8], encoding: Encoding) -> Result<Self, Error> {
        let input = datum(input)?;
        initialize()?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and raw is a writable out pointer.
        let result = unsafe { ffi::gnutls_x509_crl_init(&mut raw) };
        Error::check("initialize X.509 revocation list", result)?;
        let list = Self(NonNull::new(raw).expect("GnuTLS returned a null CRL on success"));
        // SAFETY: The owned list exists and the input datum stays readable during import.
        let result = unsafe { ffi::gnutls_x509_crl_import(raw, &input, encoding.native()) };
        Error::check("import X.509 revocation list", result)?;
        Ok(list)
    }

    /// Export the revocation list in the requested encoding.
    pub fn export(&self, encoding: Encoding) -> Result<Vec<u8>, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: The CRL is live and GnuTLS allocates the output.
        let result = unsafe {
            ffi::gnutls_x509_crl_export2(self.0.as_ptr(), encoding.native(), output.as_mut_ptr())
        };
        Error::check("export X.509 revocation list", result)?;
        Ok(output.bytes().to_vec())
    }

    /// Return the signed CRL's issuer distinguished name.
    pub fn issuer(&self) -> Result<String, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: The CRL is live and the datum is a writable out parameter.
        let result =
            unsafe { ffi::gnutls_x509_crl_get_issuer_dn2(self.0.as_ptr(), output.as_mut_ptr()) };
        Error::check("read X.509 revocation list issuer", result)?;
        Ok(distinguished_name(&output))
    }

    /// Return the number of revoked entries in the list.
    pub fn entry_count(&self) -> Result<u32, Error> {
        // SAFETY: The CRL is parsed and live.
        let result = unsafe { ffi::gnutls_x509_crl_get_crt_count(self.0.as_ptr()) };
        Ok(Error::check("count X.509 revocation entries", result)? as u32)
    }

    /// Verify the revocation list using the specified trusted issuer certificate.
    pub fn verify(&self, issuer: &Certificate) -> Result<VerificationStatus, Error> {
        let ca = issuer.as_ptr();
        let mut status = 0;
        // SAFETY: The issuer and CRL are live and the one-element CA list is readable.
        let result =
            unsafe { ffi::gnutls_x509_crl_verify(self.0.as_ptr(), &ca, 1, 0, &mut status) };
        Error::check("verify X.509 revocation list", result)?;
        Ok(VerificationStatus(status))
    }

    /// Check whether the list includes this certificate. Verify the CRL before trusting the result.
    pub fn lists(&self, certificate: &Certificate) -> Result<bool, Error> {
        let crl = self.0.as_ptr();
        // SAFETY: Both objects exist and the one-element CRL list is readable.
        let result =
            unsafe { ffi::gnutls_x509_crt_check_revocation(certificate.as_ptr(), &crl, 1) };
        Ok(Error::check("check certificate revocation", result)? != 0)
    }
}

impl Drop for RevocationList {
    fn drop(&mut self) {
        // SAFETY: Sole owner of the initialized CRL.
        unsafe { ffi::gnutls_x509_crl_deinit(self.0.as_ptr()) };
    }
}

impl Drop for Certificate {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner of the initialized GnuTLS handle.
        unsafe { ffi::gnutls_x509_crt_deinit(self.0.as_ptr()) };
    }
}

/// A verification result containing GnuTLS certificate status flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationStatus(u32);

impl VerificationStatus {
    /// Return whether the chain passed verification.
    pub fn is_valid(self) -> bool {
        self.0 == 0
    }

    /// Return the native `gnutls_certificate_status_t` flags.
    pub fn bits(self) -> u32 {
        self.0
    }
}

/// An owned trust list for standalone certificate chain validation.
pub struct TrustList(NonNull<ffi::gnutls_x509_trust_list_st>);

impl TrustList {
    /// Load trusted certificates and optional certificate revocation lists from memory.
    pub fn import(ca: &[u8], crl: Option<&[u8]>, encoding: Encoding) -> Result<Self, Error> {
        initialize()?;
        let ca = datum(ca)?;
        let crl = crl.map(datum).transpose()?;
        let crl = crl.as_ref().map_or(ptr::null(), ptr::from_ref);
        let mut handle = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and handle is a writable out pointer.
        let result = unsafe { ffi::gnutls_x509_trust_list_init(&mut handle, 0) };
        Error::check("initialize X.509 trust list", result)?;
        let list =
            Self(NonNull::new(handle).expect("GnuTLS returned a null trust list on success"));
        // SAFETY: The trust list is owned, and GnuTLS imports the input into its own storage.
        let result = unsafe {
            ffi::gnutls_x509_trust_list_add_trust_mem(handle, &ca, crl, encoding.native(), 0, 0)
        };
        if Error::check("import X.509 trust anchors", result)? == 0 {
            return Err(Error::NoTrustAnchors);
        }
        Ok(list)
    }

    /// Verify a certificate chain, with the leaf certificate first.
    ///
    /// Check the returned status to determine whether the chain is trusted. Server identity
    /// and certificate purpose are separate checks.
    pub fn verify_chain(&self, chain: &[&Certificate]) -> Result<VerificationStatus, Error> {
        if chain.is_empty() {
            return Err(Error::InvalidInput("certificate chain is empty"));
        }
        let count = u32::try_from(chain.len())
            .map_err(|_| Error::InvalidInput("certificate chain is too large"))?;
        let mut chain: Vec<_> = chain
            .iter()
            .map(|certificate| certificate.as_ptr())
            .collect();
        let mut status = 0;
        // SAFETY: The handles are live and remain owned by the caller. The mutable pointer
        // is to a local array of handles, which GnuTLS borrows for verification.
        let result = unsafe {
            ffi::gnutls_x509_trust_list_verify_crt(
                self.0.as_ptr(),
                chain.as_mut_ptr(),
                count,
                0,
                &mut status,
                None,
            )
        };
        Error::check("verify X.509 certificate chain", result)?;
        Ok(VerificationStatus(status))
    }
}

impl Drop for TrustList {
    fn drop(&mut self) {
        // SAFETY: The trust list owns all certificates and CRLs added by import.
        unsafe { ffi::gnutls_x509_trust_list_deinit(self.0.as_ptr(), 1) };
    }
}
