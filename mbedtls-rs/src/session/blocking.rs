use core::ffi::{c_int, c_uchar, c_void, CStr};

use io::{Error, ErrorKind, ErrorType, Read, Write};

use crate::sys::*;

use super::{
    check_saved_session_server_name, SavedSession, ServerName, SessionConfig, SessionError,
    SessionState, TlsReference, TlsVersion,
};

/// Re-export of the `embedded-io` crate so that users don't have to explicitly depend on it
/// to use e.g. `write_all` or `read_exact`.
pub mod io {
    pub use embedded_io::*;
}

/// A blocking TLS session over a stream represented by `embedded-io`'s `Read` and `Write` traits.
pub struct Session<'a, T>
where
    T: Read + Write,
{
    /// The underlying stream implementing `Read` and `Write`
    stream: T,
    /// The session state
    state: SessionState<'a>,
    /// Whether the session is connected
    connected: bool,
    /// Whether we received a close notify from the peer
    eof: bool,
    /// The real I/O error kind captured by a BIO callback, if any.
    ///
    /// A BIO callback can only return an `i32` to MbedTLS, so a stream `Err`
    /// (or a zero-length read meaning EOF) is recorded here and surfaced by the
    /// `read`/`write`/handshake loops, which would otherwise only see an opaque
    /// MbedTLS code.
    last_io_err: Option<ErrorKind>,
    /// Platform yield hook invoked between restartable-ECC retry slices.
    yield_fn: fn(),
    /// Reference to the active Tls instance
    _tls_ref: TlsReference<'a>,
}

impl<'a, T> Session<'a, T>
where
    T: Read + Write,
{
    /// Create a session for a TLS stream.
    ///
    /// # Arguments
    /// - `tls_ref` - A reference to the active `Tls` instance.
    /// - `stream` - The stream for the connection.
    /// - `config` - The session configuration.
    ///
    /// # Returns
    /// - A `Session` instance or a `TlsError` on failure.
    ///
    /// The stream is consumed, and is dropped alongside the error if creation
    /// fails. A caller that wants to keep the stream across a failed creation
    /// can pass `&mut stream` instead — `Read` and `Write` are implemented for
    /// `&mut T`, and on failure the borrow ends with the returned error,
    /// leaving the stream usable.
    pub fn new(
        tls: TlsReference<'a>,
        stream: T,
        config: &SessionConfig<'a>,
    ) -> Result<Self, SessionError> {
        Self::new_with_yield(tls, stream, config, || {})
    }

    /// Create a session for a TLS stream with a platform yield hook.
    ///
    /// `yield_fn` is invoked between the bounded slices of an in-progress restartable
    /// elliptic-curve operation, so platforms with a scheduler can give up the rest of their
    /// time slice (e.g. `std::thread::yield_now`) instead of re-entering Mbed TLS immediately.
    /// Mbed TLS only reports an in-progress operation when it is built with restartable ECP
    /// (the `ecp-restartable` feature, or `CONFIG_MBEDTLS_ECP_RESTARTABLE` on ESP-IDF);
    /// otherwise the hook is never invoked.
    ///
    /// # Arguments
    /// - `tls_ref` - A reference to the active `Tls` instance.
    /// - `stream` - The stream for the connection.
    /// - `config` - The session configuration.
    /// - `yield_fn` - The platform yield hook.
    ///
    /// # Returns
    /// - A `Session` instance or a `TlsError` on failure.
    pub fn new_with_yield(
        tls: TlsReference<'a>,
        stream: T,
        config: &SessionConfig<'a>,
        yield_fn: fn(),
    ) -> Result<Self, SessionError> {
        Ok(Self {
            stream,
            state: SessionState::new(config)?,
            connected: false,
            eof: false,
            last_io_err: None,
            yield_fn,
            _tls_ref: tls,
        })
    }

    /// Get a mutable reference to the underlying stream
    pub fn stream(&mut self) -> &mut T {
        &mut self.stream
    }

    /// Set the server name for the TLS connection.
    ///
    /// Must be called before the handshake is triggered (by `connect`,
    /// `connect_with_session`, `read`, or `write`); changing the server name on
    /// an already-connected session is rejected, because the saved session would
    /// otherwise be bound to a name that was not used to negotiate it.
    ///
    /// An empty name is rejected.
    ///
    /// # Arguments
    /// - `server_name`: The server name as a C string
    pub fn set_server_name(&mut self, server_name: &CStr) -> Result<(), SessionError> {
        self.set_hostname(Some(server_name))
    }

    /// Send no server name: the client sends no SNI, and MbedTLS does not
    /// verify the name in the server's certificate (`mbedtls_ssl_set_hostname`
    /// with `NULL`). The rest of the certificate chain is still verified.
    ///
    /// Use this for a server reached by its IP address, which RFC 6066 does not
    /// allow in SNI. Then verify the identity of the server in some other way,
    /// for example its `iPAddress` subject alternative name in a
    /// [`VerifyCallback`](crate::VerifyCallback). Or give the IP address to
    /// [`Session::set_server_name`]: MbedTLS matches it against the `iPAddress`
    /// subject alternative name, but the client then sends the IP address in
    /// SNI. Without a server name and without this call, a client with
    /// [`AuthMode::Required`](crate::AuthMode::Required) fails the handshake.
    ///
    /// A session saved after this call can only be resumed into a session that
    /// also skipped the server name. Must be called before the handshake, as
    /// [`Session::set_server_name`].
    pub fn skip_server_name(&mut self) -> Result<(), SessionError> {
        self.set_hostname(None)
    }

    fn set_hostname(&mut self, server_name: Option<&CStr>) -> Result<(), SessionError> {
        if self.connected {
            return Err(SessionError::MbedTls(MbedtlsError::new(
                MBEDTLS_ERR_SSL_BAD_INPUT_DATA,
            )));
        }

        super::set_hostname(&mut self.state.ssl_context, server_name)?;

        Ok(())
    }

    fn connect_internal(
        &mut self,
        saved_session: Option<&SavedSession>,
    ) -> Result<(), SessionError> {
        if self.connected {
            return Ok(());
        }

        self.state.reset()?;

        if let Some(saved_session) = saved_session {
            // Reject resuming a session captured for a different server name
            // before installing it (cross-host resume can skip cert validation
            // on TLS 1.2). See `check_saved_session_server_name`.
            check_saved_session_server_name(
                &saved_session.server_name,
                self.state.ssl_context.private_hostname,
            )?;

            merr!(unsafe {
                mbedtls_ssl_set_session(
                    &mut *self.state.ssl_context as *mut _,
                    &*saved_session.mbedtls_session,
                )
            })?;
        }

        loop {
            match self.call_mbedtls(|ssl_ctx| unsafe { mbedtls_ssl_handshake(ssl_ctx) }) {
                MBEDTLS_ERR_SSL_WANT_READ => continue,
                MBEDTLS_ERR_SSL_WANT_WRITE => continue,
                // See https://github.com/Mbed-TLS/mbedtls/issues/8749
                MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET => continue,
                other => {
                    if let Some(kind) = self.last_io_err.take() {
                        return Err(SessionError::Io(kind));
                    }
                    merr!(other)?;

                    self.connected = true;
                    self.eof = false;

                    break Ok(());
                }
            }
        }
    }

    /// Negotiate the TLS connection
    ///
    /// This function will perform the TLS handshake with the server.
    ///
    /// Note that calling it is not mandatory, because the TLS session is anyway
    /// negotiated during the first read or write operation.
    pub fn connect(&mut self) -> Result<(), SessionError> {
        self.connect_internal(None)
    }

    /// Negotiate the TLS connection attempting to reuse a previously captured session.
    ///
    /// Use [`Session::save`] to get a copy of the session to use here  
    pub fn connect_with_session(
        &mut self,
        saved_session: &SavedSession,
    ) -> Result<(), SessionError> {
        self.connect_internal(Some(saved_session))
    }

    /// Get the TLS verification details
    ///
    /// The details are a bitmask of various flags indicating the result of the certificate verification.
    ///
    /// # Returns
    /// - 0 if verification succeeded
    /// - `0xFFFFFFFF` before the handshake (0 with MbedTLS older than 3.6.6, which
    ///   an older ESP-IDF can have)
    /// - A bitmask of verification failure flags otherwise
    ///
    /// NOTE: This function should be called only after a `connect()` call.
    pub fn tls_verification_details(&self) -> u32 {
        unsafe { mbedtls_ssl_get_verify_result(&*self.state.ssl_context) }
    }

    /// Get the negotiated ALPN protocol, if any.
    ///
    /// NOTE: This function should be called only after a `connect()` call.
    pub fn tls_alpn(&self) -> Option<&CStr> {
        unsafe {
            let ptr = mbedtls_ssl_get_alpn_protocol(&*self.state.ssl_context);
            if ptr.is_null() {
                None
            } else {
                Some(CStr::from_ptr(ptr))
            }
        }
    }

    /// Get the TLS protocol version negotiated during the handshake.
    ///
    /// Returns `None` before a successful `connect()`, and after `close()`.
    ///
    /// Use this to confirm which protocol version is actually in use - in
    /// particular when a peer is only known to behave correctly on a specific
    /// version, in combination with capping `max_version`.
    pub fn tls_version(&self) -> Option<TlsVersion> {
        // Gated on `connected`: MbedTLS seeds this field with the configured maximum
        // version at setup and on every session reset, so on its own it reports a
        // version the peers have not actually agreed on yet.
        //
        // The field is read directly rather than through `mbedtls_ssl_get_version_number`,
        // which is a `static inline` and therefore not exposed by bindgen.
        self.connected
            .then(|| TlsVersion::from_mbed_tls_version(self.state.ssl_context.private_tls_version))
            .flatten()
    }

    /// Read unencrypted data from the TLS connection
    ///
    /// # Arguments
    /// - `buf` - The buffer to read the data into
    ///
    /// # Returns
    /// The number of bytes read or an error
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, SessionError> {
        self.connect()?;

        if self.eof {
            return Ok(0);
        }

        // A zero-length read is `Ok(0)` by the `Read` contract; without this
        // `mbedtls_ssl_read` would return 0 and the `other == 0` arm below
        // would misreport it as an abrupt close.
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            match self.call_mbedtls(|ssl_ctx| unsafe {
                mbedtls_ssl_read(ssl_ctx as *const _ as *mut _, buf.as_mut_ptr(), buf.len())
            }) {
                MBEDTLS_ERR_SSL_WANT_READ => continue,
                // See https://github.com/Mbed-TLS/mbedtls/issues/8749
                MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET => continue,
                MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY => {
                    self.eof = true;
                    break Ok(0);
                }
                other => {
                    if let Some(kind) = self.last_io_err.take() {
                        break Err(SessionError::Io(kind));
                    }
                    // A BIO `CONN_EOF` makes `mbedtls_ssl_read` return 0 (it is
                    // not propagated as the negative code), so an abrupt close
                    // with no TLS close-notify lands here as 0 and surfaces as
                    // `ConnectionReset`.
                    if other == 0 {
                        break Err(SessionError::Io(ErrorKind::ConnectionReset));
                    }
                    let len = merr!(other)?;
                    break Ok(len as usize);
                }
            }
        }
    }

    /// Write unencrypted data to the TLS connection
    ///
    /// # Arguments:
    /// - `data` - The data to write
    ///
    /// # Returns:
    /// - The number of bytes written or an error
    pub fn write(&mut self, data: &[u8]) -> Result<usize, SessionError> {
        self.connect()?;

        loop {
            match self.call_mbedtls(|ssl_ctx| unsafe {
                mbedtls_ssl_write(ssl_ctx as *const _ as *mut _, data.as_ptr(), data.len())
            }) {
                MBEDTLS_ERR_SSL_WANT_WRITE => continue,
                // See https://github.com/Mbed-TLS/mbedtls/issues/8749
                MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET => continue,
                other => {
                    if let Some(kind) = self.last_io_err.take() {
                        break Err(SessionError::Io(kind));
                    }
                    let len = merr!(other)?;
                    break Ok(len as usize);
                }
            }
        }
    }

    /// Flush the TLS connection
    ///
    /// This function will flush the TLS connection, ensuring that all data is sent.
    ///
    /// # Returns:
    /// - An error if the flush failed
    pub fn flush(&mut self) -> Result<(), SessionError> {
        self.connect()?;

        self.stream.flush().map_err(SessionError::from_io)
    }

    /// Close the TLS connection
    ///
    /// This function will close the TLS connection, sending the TLS "close notify" info to the peer.
    ///
    /// # Returns:
    /// - An error if the close failed
    pub fn close(&mut self) -> Result<(), SessionError> {
        if !self.connected {
            return Ok(());
        }

        let result =
            self.call_mbedtls(|ssl| unsafe { mbedtls_ssl_close_notify(ssl as *const _ as *mut _) });
        if let Some(kind) = self.last_io_err.take() {
            return Err(SessionError::Io(kind));
        }
        merr!(result)?;

        self.flush()?;

        self.connected = false;

        Ok(())
    }

    /// Helper function to call MbedTLS functions with BIO callbacks set.
    /// In-progress ECC operations are retried until completion, invoking the
    /// session's yield hook between retries.
    fn call_mbedtls<F>(&mut self, mut f: F) -> c_int
    where
        F: FnMut(&mut mbedtls_ssl_context) -> c_int,
    {
        // Clear any error captured by a previous call so a stale kind can never
        // leak into this call's result; the BIO callbacks set it afresh.
        self.last_io_err = None;

        unsafe {
            mbedtls_ssl_set_bio(
                &mut *self.state.ssl_context as *mut _,
                self as *const _ as *mut Self as *mut c_void,
                Some(Self::raw_send),
                Some(Self::raw_receive),
                None,
            );
        }

        // Re-enter a restartable ECC operation in progress until it completes,
        // invoking the platform yield hook between the bounded slices; only the
        // async session turns it into a cooperative `Poll::Pending`. Mbed TLS only
        // reports an in-progress result when built with restartable ECP (the
        // `ecp-restartable` feature, or `CONFIG_MBEDTLS_ECP_RESTARTABLE` on ESP-IDF),
        // so the loop is a no-op otherwise.
        let result = loop {
            let result = f(&mut self.state.ssl_context);
            if result == MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS {
                (self.yield_fn)();
                continue;
            }
            break result;
        };

        // Remove the callbacks so that we get a warning from MbedTLS in case
        // it needs to invoke them when we don't anticipate so (for bugs detection)
        unsafe {
            mbedtls_ssl_set_bio(
                &mut *self.state.ssl_context as *mut _,
                core::ptr::null_mut(),
                None,
                None,
                None,
            );
        }

        result
    }

    /// The MbedTLS BIO receive callback
    fn bio_receive(&mut self, buf: &mut [u8]) -> c_int {
        match self.stream.read(buf) {
            // `embedded-io`'s `Read` reports EOF as `Ok(0)` for a non-empty
            // buffer (and MbedTLS always passes a non-empty one). Returning
            // `CONN_EOF` terminates the read; returning `WANT_READ` here made
            // MbedTLS retry forever against a closed stream.
            Ok(0) => MBEDTLS_ERR_SSL_CONN_EOF,
            Ok(len) => len as c_int,
            Err(e) => {
                self.last_io_err = Some(e.kind());
                MBEDTLS_ERR_SSL_CONN_EOF
            }
        }
    }

    /// The MbedTLS BIO send callback
    fn bio_send(&mut self, data: &[u8]) -> c_int {
        match self.stream.write(data) {
            // `embedded-io`'s `Write` must not return `Ok(0)` for a non-empty
            // buffer (it reports `WriteZero` instead), so a `0` here is a
            // non-conforming stream making no progress; terminate rather than
            // spin retrying `WANT_WRITE`.
            Ok(0) => {
                self.last_io_err = Some(ErrorKind::WriteZero);
                MBEDTLS_ERR_SSL_CONN_EOF
            }
            Ok(written) => written as c_int,
            Err(e) => {
                self.last_io_err = Some(e.kind());
                MBEDTLS_ERR_SSL_CONN_EOF
            }
        }
    }

    /// The raw MbedTLS BIO receive callback
    unsafe extern "C" fn raw_receive(ctx: *mut c_void, buf: *mut c_uchar, len: usize) -> c_int {
        let session = (ctx as *mut Self).as_mut().unwrap();

        session.bio_receive(core::slice::from_raw_parts_mut(buf as *mut _, len))
    }

    /// The raw MbedTLS BIO send callback
    unsafe extern "C" fn raw_send(ctx: *mut c_void, buf: *const c_uchar, len: usize) -> c_int {
        let session = (ctx as *mut Self).as_mut().unwrap();

        session.bio_send(core::slice::from_raw_parts(buf as *const _, len))
    }

    /// Capture the negotiated MbedTLS session for possible reuse.
    pub fn save(&self) -> Result<SavedSession, SessionError> {
        let mut mbedtls_session: super::super::MBox<mbedtls_ssl_session> =
            super::super::MBox::new().ok_or(MbedtlsError::new(MBEDTLS_ERR_SSL_ALLOC_FAILED))?;

        merr!(unsafe { mbedtls_ssl_get_session(&*self.state.ssl_context, &mut *mbedtls_session) })?;

        let hostname_ptr = self.state.ssl_context.private_hostname;
        let server_name = if hostname_ptr.is_null() {
            None
        } else {
            // SAFETY: a non-null hostname pointer on `mbedtls_ssl_context` is a
            // nul-terminated string owned by the SSL context (heap-allocated, or
            // MbedTLS's static empty string for a skipped server name); we only
            // borrow it long enough to copy its bytes.
            let cstr = unsafe { CStr::from_ptr(hostname_ptr) };
            Some(
                ServerName::from_cstr(cstr)
                    .ok_or(MbedtlsError::new(MBEDTLS_ERR_SSL_ALLOC_FAILED))?,
            )
        };

        Ok(SavedSession {
            mbedtls_session,
            server_name,
        })
    }
}

impl<T> Drop for Session<'_, T>
where
    T: Read + Write,
{
    fn drop(&mut self) {
        if let Err(e) = self.close() {
            error!("Error during TLS session close: {:?}", e);
        }

        debug!("Session dropped - freeing memory");
    }
}

impl<T> ErrorType for Session<'_, T>
where
    T: Read + Write,
{
    type Error = SessionError;
}

impl<T> Read for Session<'_, T>
where
    T: Read + Write,
{
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        Self::read(self, buf)
    }
}

impl<T> Write for Session<'_, T>
where
    T: Read + Write,
{
    fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        Self::write(self, buf)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Self::flush(self)
    }
}
