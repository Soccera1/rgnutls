use crate::ffi;
use std::any::Any;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;

trait Io: Read + Write + Send {}
impl<T: Read + Write + Send> Io for T {}

pub(crate) struct CustomTransport(NonNull<State>);

struct State {
    io: Box<dyn Io>,
    session: ffi::gnutls_session_t,
    panic: Option<Box<dyn Any + Send>>,
}

impl CustomTransport {
    pub(crate) fn new(transport: impl Read + Write + Send + 'static) -> Self {
        let state = Box::new(State {
            io: Box::new(transport),
            session: ptr::null_mut(),
            panic: None,
        });
        Self(NonNull::from(Box::leak(state)))
    }

    /// Attach to one live session owned by the same stream.
    pub(crate) unsafe fn attach(&mut self, session: ffi::gnutls_session_t) {
        // SAFETY: The owning stream keeps the state allocated until after session deinit.
        unsafe {
            (*self.0.as_ptr()).session = session;
            ffi::gnutls_transport_set_ptr(session, self.0.as_ptr().cast());
            ffi::gnutls_transport_set_vec_push_function(session, None);
            ffi::gnutls_transport_set_pull_timeout_function(session, None);
            ffi::gnutls_transport_set_pull_function(session, Some(pull));
            ffi::gnutls_transport_set_push_function(session, Some(push));
        }
    }
}

impl Drop for CustomTransport {
    fn drop(&mut self) {
        // SAFETY: The owning stream has deinitialized the session and owns this allocation.
        unsafe { drop(Box::from_raw(self.0.as_ptr())) };
    }
}

unsafe extern "C" fn pull(state: *mut c_void, data: *mut c_void, len: usize) -> isize {
    // SAFETY: GnuTLS passes back the exclusive transport context installed by attach.
    let state = unsafe { &mut *state.cast::<State>() };
    if len == 0 {
        return 0;
    }
    if data.is_null() || len > isize::MAX as usize {
        return native_error(state, ffi::EIO);
    }
    // SAFETY: GnuTLS supplies writable storage, which may be uninitialized. Initialize it
    // before exposing it to any Rust Read implementation.
    let bytes = unsafe {
        ptr::write_bytes(data.cast::<u8>(), 0, len);
        slice::from_raw_parts_mut(data.cast::<u8>(), len)
    };
    run_io(state, len, |io| io.read(bytes))
}

unsafe extern "C" fn push(state: *mut c_void, data: *const c_void, len: usize) -> isize {
    // SAFETY: GnuTLS passes back the exclusive transport context installed by attach.
    let state = unsafe { &mut *state.cast::<State>() };
    if len == 0 {
        return 0;
    }
    if data.is_null() || len > isize::MAX as usize {
        return native_error(state, ffi::EIO);
    }
    // SAFETY: GnuTLS provides readable ciphertext valid for the duration of this call.
    let bytes = unsafe { slice::from_raw_parts(data.cast::<u8>(), len) };
    run_io(state, len, |io| {
        // Buffered transports must flush handshake bytes before GnuTLS tries to read.
        // Once any bytes have been accepted, an error is terminal for this transport.
        io.write_all(bytes).map_err(io::Error::other)?;
        loop {
            match io.flush() {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => return result.map(|()| len).map_err(io::Error::other),
            }
        }
    })
}

fn run_io(
    state: &mut State,
    limit: usize,
    operation: impl FnOnce(&mut dyn Io) -> io::Result<usize>,
) -> isize {
    if state.panic.is_some() {
        return native_error(state, ffi::EIO);
    }
    let result = catch_unwind(AssertUnwindSafe(|| match operation(&mut *state.io) {
        Ok(count) if count <= limit => Ok(count as isize),
        Ok(_) => Err(ffi::EIO),
        Err(error) => Err(match error.kind() {
            io::ErrorKind::Interrupted => ffi::EINTR,
            io::ErrorKind::WouldBlock => ffi::EAGAIN,
            io::ErrorKind::TimedOut => ffi::ETIMEDOUT,
            _ => ffi::EIO,
        }),
    }));
    match result {
        Ok(Ok(count)) => count,
        Ok(Err(errno)) => native_error(state, errno),
        Err(payload) => {
            // Drop the payload at the Rust boundary so even a destructor that panics cannot
            // unwind into GnuTLS.
            state.panic = Some(payload);
            native_error(state, ffi::EIO)
        }
    }
}

fn native_error(state: &State, errno: u32) -> isize {
    // SAFETY: This context belongs to the live session whose I/O callback is running.
    unsafe { ffi::gnutls_transport_set_errno(state.session, errno as i32) };
    -1
}
