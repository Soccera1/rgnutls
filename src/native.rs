use crate::ffi;
use std::ffi::c_void;
use std::ptr;
use std::slice;

/// A GnuTLS datum returned with ownership transferred to the caller.
pub(crate) struct OutputDatum {
    data: ffi::gnutls_datum_t,
    secret: bool,
}

// SAFETY: The native buffer has a single owner and can be freed on any thread.
unsafe impl Send for OutputDatum {}
// SAFETY: Shared access only reads the buffer and changing it requires exclusive access.
unsafe impl Sync for OutputDatum {}

impl OutputDatum {
    pub(crate) fn new() -> Self {
        Self {
            data: ffi::gnutls_datum_t {
                data: ptr::null_mut(),
                size: 0,
            },
            secret: false,
        }
    }

    pub(crate) fn secret() -> Self {
        Self {
            secret: true,
            ..Self::new()
        }
    }

    pub(crate) fn as_ptr(&self) -> *const ffi::gnutls_datum_t {
        &self.data
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut ffi::gnutls_datum_t {
        &mut self.data
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        if self.data.data.is_null() || self.data.size == 0 {
            return &[];
        }
        // SAFETY: The native output contract promises a readable buffer of size bytes.
        unsafe { slice::from_raw_parts(self.data.data, self.data.size as usize) }
    }
}

impl Drop for OutputDatum {
    fn drop(&mut self) {
        if !self.data.data.is_null() {
            if self.secret {
                // SAFETY: This is an exclusively owned secret allocation of the reported size.
                unsafe { ffi::gnutls_memset(self.data.data.cast(), 0, self.data.size as usize) };
            }
            // SAFETY: The datum owns memory returned by a GnuTLS allocating API.
            unsafe { free(self.data.data.cast()) };
        }
    }
}

/// Release a pointer returned by a GnuTLS allocating API.
pub(crate) unsafe fn free(pointer: *mut c_void) {
    // SAFETY: The caller owns an allocation from GnuTLS. The native allocator is fixed
    // for the lifetime of this library and must match the one that allocated this object.
    unsafe { ffi::gnutls_free.expect("GnuTLS allocator is initialized")(pointer) };
}
