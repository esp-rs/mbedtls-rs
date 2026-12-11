// Regenerate the fixtures with:
// openssl ecparam -name prime256v1 -genkey -noout -out key.pem
// openssl req -x509 -key key.pem -out cert.pem -sha256 -days 36500 -subj "/CN=mbedtls-rs.local" -addext "subjectAltName=DNS:mbedtls-rs.local"
// openssl x509 -in cert.pem -outform der -out cert.der
// openssl pkcs8 -topk8 -nocrypt -in key.pem -outform der -out key.der

use core::convert::Infallible;
use core::ffi::CStr;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::channel;
use std::sync::{Mutex, MutexGuard, PoisonError};

use mbedtls_rs::blocking::io::{ErrorKind, ErrorType, Read, Write};
use mbedtls_rs::blocking::Session;
use mbedtls_rs::io::{Read as AsyncRead, Write as AsyncWrite};
use mbedtls_rs::sys::{
    MbedtlsError, MBEDTLS_ERR_SSL_BAD_INPUT_DATA,
    MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME,
};
use mbedtls_rs::Session as AsyncSession;
use mbedtls_rs::{
    Certificate, ClientSessionConfig, Credentials, PrivateKey, SavedSession, ServerSessionConfig,
    SessionConfig, SessionError, Tls, TlsReference, TlsVersion, X509,
};
use rand::{Rng, TryCryptoRng, TryRng};

const CERTIFICATE: &[u8] = include_bytes!("fixtures/cert.der");
const PRIVATE_KEY: &[u8] = include_bytes!("fixtures/key.der");
const PAYLOAD: &[u8] = b"real mbedtls-rs server name";
const SERVER_NAME: &CStr = c"mbedtls-rs.local";

// Tls owns a process-global RNG callback, so tests must not overlap Tls lifetimes.
static SERIAL: Mutex<()> = Mutex::new(());

fn serialize_tls_lifetimes() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

struct StdRng;

impl TryRng for StdRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(rand::rng().next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(rand::rng().next_u64())
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        rand::rng().fill_bytes(destination);
        Ok(())
    }
}

impl TryCryptoRng for StdRng {}

/// A stream that never carries any bytes, for the tests without a handshake.
struct IdleStream;

impl ErrorType for IdleStream {
    type Error = Infallible;
}

impl Read for IdleStream {
    fn read(&mut self, _buffer: &mut [u8]) -> Result<usize, Self::Error> {
        Ok(0)
    }
}

impl Write for IdleStream {
    fn write(&mut self, buffer: &[u8]) -> Result<usize, Self::Error> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// `embedded-io` adapter over a `std` TCP stream, with the `ErrorKind` mapped
/// by hand (the `embedded-io` `std` feature is not enabled for this crate).
/// It keeps a copy of every byte written, so a test can look at the
/// ClientHello.
struct TcpEndpoint {
    stream: TcpStream,
    written: Vec<u8>,
}

impl TcpEndpoint {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            written: Vec::new(),
        }
    }
}

fn io_error_kind(error: std::io::Error) -> ErrorKind {
    match error.kind() {
        std::io::ErrorKind::BrokenPipe => ErrorKind::BrokenPipe,
        std::io::ErrorKind::ConnectionAborted => ErrorKind::ConnectionAborted,
        std::io::ErrorKind::ConnectionReset => ErrorKind::ConnectionReset,
        std::io::ErrorKind::Interrupted => ErrorKind::Interrupted,
        std::io::ErrorKind::NotConnected => ErrorKind::NotConnected,
        std::io::ErrorKind::TimedOut => ErrorKind::TimedOut,
        _ => ErrorKind::Other,
    }
}

impl ErrorType for TcpEndpoint {
    type Error = ErrorKind;
}

impl Read for TcpEndpoint {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Self::Error> {
        std::io::Read::read(&mut self.stream, buffer).map_err(io_error_kind)
    }
}

impl Write for TcpEndpoint {
    fn write(&mut self, buffer: &[u8]) -> Result<usize, Self::Error> {
        let written = std::io::Write::write(&mut self.stream, buffer).map_err(io_error_kind)?;
        self.written.extend_from_slice(&buffer[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        std::io::Write::flush(&mut self.stream).map_err(io_error_kind)
    }
}

// The async traits block in place, see `block_on`.
impl AsyncRead for TcpEndpoint {
    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Self::Error> {
        Read::read(self, buffer)
    }
}

impl AsyncWrite for TcpEndpoint {
    async fn write(&mut self, buffer: &[u8]) -> Result<usize, Self::Error> {
        Write::write(self, buffer)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        Write::flush(self)
    }
}

fn bad_input_data() -> SessionError {
    SessionError::MbedTls(MbedtlsError::new(MBEDTLS_ERR_SSL_BAD_INPUT_DATA))
}

fn server_config() -> SessionConfig<'static> {
    SessionConfig::Server(ServerSessionConfig::new(
        Credentials {
            certificate: Certificate::new_no_copy(CERTIFICATE).unwrap(),
            private_key: PrivateKey::new(X509::DER(PRIVATE_KEY), None).unwrap(),
        }
        .into(),
    ))
}

/// A client that trusts the fixture certificate. TLS 1.2, so that `save`
/// does not need a session ticket.
fn client_config(server_name: Option<&'static CStr>) -> SessionConfig<'static> {
    SessionConfig::Client(ClientSessionConfig {
        ca_chain: Some(Certificate::new_no_copy(CERTIFICATE).unwrap()),
        server_name,
        max_version: Some(TlsVersion::Tls1_2),
        ..ClientSessionConfig::new()
    })
}

struct Outcome {
    result: Result<(), SessionError>,
    /// Every byte the client wrote, the ClientHello first.
    written: Vec<u8>,
    /// The client session, saved after a completed handshake.
    saved: Option<SavedSession>,
}

/// Runs a real handshake of a blocking client against the fixture server and
/// echoes a payload. The client has `server_name` in its configuration, then
/// calls `skip_server_name` if `skip` is true, and resumes `resume` if given.
fn handshake(
    server_name: Option<&'static CStr>,
    skip: bool,
    resume: Option<&SavedSession>,
) -> Outcome {
    with_server(|tls_reference, address| client(tls_reference, address, server_name, skip, resume))
}

/// As [`handshake`], with an async client.
fn async_handshake(
    server_name: Option<&'static CStr>,
    skip: bool,
    resume: Option<&SavedSession>,
) -> Outcome {
    with_server(|tls_reference, address| {
        block_on(async_client(
            tls_reference,
            address,
            server_name,
            skip,
            resume,
        ))
    })
}

/// Runs the fixture server for one connection, and `client` against it.
fn with_server<R>(client: impl FnOnce(TlsReference<'_>, SocketAddr) -> R) -> R {
    let _serial = serialize_tls_lifetimes();
    let mut rng = StdRng;
    // SAFETY: `rng` is declared before `tls`, and every session and `tls` are
    // dropped in this scope before the borrowed RNG can go out of scope.
    let tls = unsafe { Tls::new_local_borrows(&mut rng) }.unwrap();
    let tls_reference = tls.reference();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    // The client signals completion by dropping its sender, so the server keeps
    // its TCP stream open until the client has sent its own close notify.
    let (client_done_sender, client_done_receiver) = channel::<()>();

    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            let (stream, _peer) = listener.accept().unwrap();
            let mut session =
                Session::new(tls_reference, TcpEndpoint::new(stream), &server_config()).unwrap();
            // The server fails too when the client rejects its certificate.
            if session.connect().is_ok() {
                let mut received = [0; PAYLOAD.len()];
                session.read_exact(&mut received).unwrap();
                session.write_all(&received).unwrap();
                session.close().unwrap();
            }
            let _ = client_done_receiver.recv();
        });

        let outcome = client(tls_reference, address);
        drop(client_done_sender);
        server.join().unwrap();
        outcome
    })
}

fn client(
    tls_reference: TlsReference<'_>,
    address: SocketAddr,
    server_name: Option<&'static CStr>,
    skip: bool,
    resume: Option<&SavedSession>,
) -> Outcome {
    let stream = TcpStream::connect(address).unwrap();
    let config = client_config(server_name);
    let mut session = Session::new(tls_reference, TcpEndpoint::new(stream), &config).unwrap();
    if skip {
        session.skip_server_name().unwrap();
    }

    let result = match resume {
        Some(saved) => session.connect_with_session(saved),
        None => session.connect(),
    };
    let mut saved = None;
    if result.is_ok() {
        saved = Some(session.save().unwrap());
        session.write_all(PAYLOAD).unwrap();
        let mut echoed = [0; PAYLOAD.len()];
        session.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, PAYLOAD);
        session.close().unwrap();
    }

    Outcome {
        result,
        written: core::mem::take(&mut session.stream().written),
        saved,
    }
}

async fn async_client(
    tls_reference: TlsReference<'_>,
    address: SocketAddr,
    server_name: Option<&'static CStr>,
    skip: bool,
    resume: Option<&SavedSession>,
) -> Outcome {
    let stream = TcpStream::connect(address).unwrap();
    let config = client_config(server_name);
    let mut session = AsyncSession::new(tls_reference, TcpEndpoint::new(stream), &config).unwrap();
    if skip {
        session.skip_server_name().unwrap();
    }

    let result = match resume {
        Some(saved) => session.connect_with_session(saved).await,
        None => session.connect().await,
    };
    let mut saved = None;
    if result.is_ok() {
        // The server name cannot change after the handshake.
        assert_eq!(session.skip_server_name(), Err(bad_input_data()));
        saved = Some(session.save().unwrap());
        session.write_all(PAYLOAD).await.unwrap();
        let mut echoed = [0; PAYLOAD.len()];
        session.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, PAYLOAD);
        session.close().await.unwrap();
    }

    Outcome {
        result,
        written: core::mem::take(&mut session.stream().written),
        saved,
    }
}

/// Polls `future` until it completes. The test stream blocks in place of
/// returning `Poll::Pending`, so no waker is needed.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

/// Resumes `saved` into a session that never reaches the network: the server
/// name check runs before the handshake.
fn idle_resume(
    server_name: Option<&'static CStr>,
    skip: bool,
    saved: &SavedSession,
) -> Result<(), SessionError> {
    let _serial = serialize_tls_lifetimes();
    let mut rng = StdRng;
    // SAFETY: `rng` is declared before `tls`, and the session and `tls` are
    // dropped in this scope before the borrowed RNG can go out of scope.
    let tls = unsafe { Tls::new_local_borrows(&mut rng) }.unwrap();
    let mut session = Session::new(tls.reference(), IdleStream, &client_config(server_name))?;
    if skip {
        session.skip_server_name()?;
    }
    session.connect_with_session(saved)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The control for the next test: the configured name is in the ClientHello.
#[test]
fn configured_server_name_is_sent() {
    let outcome = handshake(Some(SERVER_NAME), false, None);

    assert_eq!(outcome.result, Ok(()));
    assert!(contains(&outcome.written, SERVER_NAME.to_bytes()));
}

/// `skip_server_name` removes the configured name: the ClientHello has no
/// SNI, and the handshake completes without a name to verify.
#[test]
fn skipped_server_name_is_not_sent() {
    let outcome = handshake(Some(SERVER_NAME), true, None);

    assert_eq!(outcome.result, Ok(()));
    assert!(!contains(&outcome.written, SERVER_NAME.to_bytes()));
}

/// Without a server name and without `skip_server_name`, MbedTLS refuses to
/// verify the certificate.
#[test]
fn client_without_server_name_fails() {
    let outcome = handshake(None, false, None);

    assert_eq!(
        outcome.result,
        Err(SessionError::MbedTls(MbedtlsError::new(
            MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME
        )))
    );
}

#[test]
fn empty_server_name_is_rejected() {
    let _serial = serialize_tls_lifetimes();
    let mut rng = StdRng;
    // SAFETY: `rng` is declared before `tls`, and every session and `tls` are
    // dropped in this scope before the borrowed RNG can go out of scope.
    let tls = unsafe { Tls::new_local_borrows(&mut rng) }.unwrap();

    let mut session = Session::new(tls.reference(), IdleStream, &client_config(None)).unwrap();
    assert_eq!(session.set_server_name(c""), Err(bad_input_data()));

    let created = Session::new(tls.reference(), IdleStream, &client_config(Some(c"")));
    assert_eq!(created.err(), Some(bad_input_data()));
}

/// A session saved after `skip_server_name` resumes into a session that also
/// skipped the server name, and into no other.
#[test]
fn skipped_server_name_binds_a_saved_session() {
    let skipped = handshake(Some(SERVER_NAME), true, None).saved.unwrap();
    let named = handshake(Some(SERVER_NAME), false, None).saved.unwrap();

    assert_eq!(
        idle_resume(Some(SERVER_NAME), false, &skipped),
        Err(bad_input_data())
    );
    assert_eq!(idle_resume(None, false, &skipped), Err(bad_input_data()));
    assert_eq!(
        idle_resume(Some(SERVER_NAME), true, &named),
        Err(bad_input_data())
    );

    let resumed = handshake(Some(SERVER_NAME), true, Some(&skipped));
    assert_eq!(resumed.result, Ok(()));
}

/// The async session: `skip_server_name` before the handshake removes the
/// name from the ClientHello, and is rejected after the handshake. The saved
/// session stays bound to the skipped server name.
#[test]
fn async_skipped_server_name_is_not_sent_and_binds_a_saved_session() {
    let outcome = async_handshake(Some(SERVER_NAME), true, None);
    assert_eq!(outcome.result, Ok(()));
    assert!(!contains(&outcome.written, SERVER_NAME.to_bytes()));
    let skipped = outcome.saved.unwrap();

    let named = async_handshake(Some(SERVER_NAME), false, Some(&skipped));
    assert_eq!(named.result, Err(bad_input_data()));

    let resumed = async_handshake(Some(SERVER_NAME), true, Some(&skipped));
    assert_eq!(resumed.result, Ok(()));
}
