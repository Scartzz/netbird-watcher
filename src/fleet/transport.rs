use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, Response, StatusCode, Uri, header},
};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    ServerConfig, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    version::TLS13,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const TLS_NAME: &str = "netbird-watcher-fleet.invalid";
const SOCKS_ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 1080);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_CONNECTIONS: usize = 64;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_IDENTITY_BYTES: u64 = 16 * 1024;

type Fingerprint = [u8; 32];

/// The directly authenticated watcher. Request headers cannot set this extension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedPeer(pub String);

#[derive(Clone)]
pub struct FleetTransport {
    identity: Arc<Identity>,
    pins: Arc<RwLock<PinIndex>>,
    server: TlsAcceptor,
    socks: SocketAddr,
}

#[derive(Serialize, Deserialize)]
struct Identity {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
}

impl Identity {
    fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(self.cert_der.clone())]
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key_der.clone()).into()
    }
}

#[derive(Debug, Default)]
struct PinIndex {
    by_id: BTreeMap<String, Fingerprint>,
    by_cert: BTreeMap<Fingerprint, String>,
}

impl FleetTransport {
    /// Initialise the fleet identity in this installation's state directory.
    pub fn load_or_create(state_dir: &Path) -> Result<Self> {
        let identity = Arc::new(load_or_create_identity(state_dir)?);
        let pins = Arc::new(RwLock::new(PinIndex::default()));
        let provider = provider();
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(Arc::new(PinVerifier {
                expected: ExpectedPin::Clients(pins.clone()),
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_single_cert(identity.cert_chain(), identity.key())?;
        // Every connection must prove possession of a currently pinned key.
        server.send_tls13_tickets = 0;
        Ok(Self {
            identity,
            pins,
            server: TlsAcceptor::from(Arc::new(server)),
            socks: SOCKS_ADDRESS,
        })
    }

    pub fn fingerprint(&self) -> String {
        let mut text = String::with_capacity(64);
        for byte in fingerprint(&self.identity.cert_der) {
            write!(text, "{byte:02x}").expect("writing to String cannot fail");
        }
        text
    }

    /// Replace the pins with one complete, verified Management roster snapshot.
    pub fn replace_pins(&self, peers: impl IntoIterator<Item = (String, String)>) -> Result<()> {
        let mut index = PinIndex::default();
        for (id, pin) in peers {
            let pin = parse_fingerprint(&pin)?;
            ensure!(!id.is_empty(), "fleet roster contains an empty watcher ID");
            ensure!(
                index.by_id.insert(id.clone(), pin).is_none()
                    && index.by_cert.insert(pin, id).is_none(),
                "fleet roster contains duplicate certificate or watcher identities"
            );
        }
        *self
            .pins
            .write()
            .map_err(|_| anyhow::anyhow!("fleet pin store is unavailable"))? = index;
        Ok(())
    }

    pub async fn request(
        &self,
        peer_id: &str,
        address: SocketAddr,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let pin = self
            .peer_pin(peer_id)
            .context("fleet watcher is not pinned")?;
        let uri = path.parse::<Uri>().context("invalid fleet request path")?;
        ensure!(
            uri.scheme().is_none()
                && uri.authority().is_none()
                && path.starts_with('/')
                && !path.starts_with("//"),
            "fleet request must use an origin-form path"
        );
        let ip = address.ip().to_canonical();
        ensure!(
            address.port() != 0 && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(),
            "invalid fleet overlay destination"
        );
        let address = SocketAddr::new(ip, address.port());
        let serialized = body
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        ensure!(
            serialized.len() <= MAX_REQUEST_BYTES,
            "fleet request body is too large"
        );
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, TLS_NAME)
            .header(header::CONNECTION, "close")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serialized))?;
        let result = timeout(
            EXCHANGE_TIMEOUT,
            self.transfer(peer_id, address, pin, request),
        )
        .await
        .context("fleet request timed out")??;
        ensure!(
            self.peer_pin(peer_id) == Some(pin),
            "fleet watcher identity changed"
        );
        Ok(result)
    }

    fn peer_pin(&self, peer_id: &str) -> Option<Fingerprint> {
        self.pins.read().ok()?.by_id.get(peer_id).copied()
    }

    async fn transfer(
        &self,
        peer_id: &str,
        address: SocketAddr,
        pin: Fingerprint,
        request: Request<Body>,
    ) -> Result<Value> {
        let provider = provider();
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier {
                expected: ExpectedPin::Server(pin),
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_client_auth_cert(self.identity.cert_chain(), self.identity.key())?;
        client.resumption = Resumption::disabled();
        let socket = connect_socks(self.socks, address).await?;
        let name = ServerName::try_from(TLS_NAME).context("invalid fleet TLS name")?;
        let tls = TlsConnector::from(Arc::new(client))
            .connect(name, socket)
            .await
            .context("authenticate fleet watcher")?;
        ensure!(
            self.peer_pin(peer_id) == Some(pin),
            "fleet watcher identity changed"
        );
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .context("open fleet HTTP connection")?;
        let response = async {
            let response = sender
                .send_request(request)
                .await
                .context("send fleet request")?;
            ensure!(
                response.status().is_success(),
                "fleet request returned HTTP {}",
                response.status()
            );
            let bytes = to_bytes(Body::new(response.into_body()), MAX_RESPONSE_BYTES)
                .await
                .context("read bounded fleet response")?;
            serde_json::from_slice(&bytes).context("decode fleet response")
        };
        tokio::pin!(response);
        tokio::select! {
            biased;
            result = &mut response => result,
            result = connection => {
                result.context("fleet HTTP connection failed")?;
                response.await
            }
        }
    }

    /// Serve an Axum router on the Watcher's NetBird local-forwarded listener.
    pub async fn serve(
        &self,
        listener: TcpListener,
        router: Router,
        cancel: CancellationToken,
    ) -> Result<()> {
        ensure!(
            matches!(
                listener.local_addr()?.ip(),
                IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
            ),
            "fleet TLS listener must use the NetBird local-forwarding loopback address"
        );
        let capacity = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = connections.join_next(), if !connections.is_empty() => {},
                accepted = listener.accept() => {
                    let (socket, _) = accepted.context("accept fleet connection")?;
                    let Ok(permit) = capacity.clone().try_acquire_owned() else { continue };
                    let transport = self.clone();
                    let router = router.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = transport.serve_connection(socket, router).await {
                            tracing::debug!(error = %error, "fleet connection closed");
                        }
                    });
                }
            }
        }
        connections.shutdown().await;
        Ok(())
    }

    async fn serve_connection(&self, socket: TcpStream, router: Router) -> Result<()> {
        timeout(EXCHANGE_TIMEOUT, async {
            let tls = self
                .server
                .accept(socket)
                .await
                .context("authenticate fleet client")?;
            let cert = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .context("fleet client did not present a certificate")?;
            let pin = fingerprint(cert.as_ref());
            let peer_id = self
                .pins
                .read()
                .ok()
                .and_then(|pins| pins.by_cert.get(&pin).cloned())
                .context("fleet client is not pinned")?;
            let service = service_fn(|request| {
                let peer = AuthenticatedPeer(peer_id.clone());
                let router = router.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        self.dispatch(router, request, peer, pin).await,
                    )
                }
            });
            http1::Builder::new()
                .keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(4))
                .max_buf_size(16 * 1024)
                .serve_connection(TokioIo::new(tls), service)
                .await
                .context("serve fleet HTTP request")
        })
        .await
        .context("fleet connection timed out")?
    }

    async fn dispatch(
        &self,
        router: Router,
        request: Request<Incoming>,
        peer: AuthenticatedPeer,
        pin: Fingerprint,
    ) -> Response<Body> {
        let (mut parts, incoming) = request.into_parts();
        let Ok(bytes) = to_bytes(Body::new(incoming), MAX_REQUEST_BYTES).await else {
            return error_response(StatusCode::PAYLOAD_TOO_LARGE);
        };
        if self.peer_pin(&peer.0) != Some(pin) {
            return error_response(StatusCode::FORBIDDEN);
        }
        parts.extensions.insert(peer);
        let request = Request::from_parts(parts, Body::from(bytes));
        let response = router
            .oneshot(request)
            .await
            .expect("Axum Router is infallible");
        let (parts, body) = response.into_parts();
        let Ok(bytes) = to_bytes(body, MAX_RESPONSE_BYTES).await else {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        Response::from_parts(parts, Body::from(bytes))
    }
}

fn error_response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    // Keep Fleet on the ring provider already used by the Watcher HTTP client.
    Arc::new(rustls::crypto::ring::default_provider())
}

async fn connect_socks(proxy: SocketAddr, address: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy)
        .await
        .context("connect fleet NetBird SOCKS listener")?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut negotiation = [0; 2];
    stream.read_exact(&mut negotiation).await?;
    ensure!(
        negotiation == [5, 0],
        "unexpected NetBird SOCKS authentication response"
    );

    let mut request = vec![5, 1, 0];
    match address.ip() {
        IpAddr::V4(ip) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&address.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut response = [0; 4];
    stream.read_exact(&mut response).await?;
    ensure!(
        response[..3] == [5, 0, 0],
        "NetBird SOCKS could not connect to fleet watcher"
    );
    let address_bytes = match response[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.read_u8().await?),
        _ => bail!("invalid NetBird SOCKS address type"),
    };
    let mut tail = [0; 257];
    stream.read_exact(&mut tail[..address_bytes + 2]).await?;
    Ok(stream)
}

#[derive(Debug)]
enum ExpectedPin {
    Server(Fingerprint),
    Clients(Arc<RwLock<PinIndex>>),
}

#[derive(Debug)]
struct PinVerifier {
    expected: ExpectedPin,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinVerifier {
    fn check(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), TlsError> {
        let presented = fingerprint(leaf.as_ref());
        let matches = match &self.expected {
            ExpectedPin::Server(expected) => presented == *expected,
            ExpectedPin::Clients(pins) => pins
                .read()
                .is_ok_and(|pins| pins.by_cert.contains_key(&presented)),
        };
        if matches && intermediates.is_empty() {
            // Exact leaf pins replace CA and hostname verification. Rustls still
            // checks CertificateVerify against the pinned leaf's public key.
            Ok(())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if signature.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.check(leaf, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("fleet requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for PinVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.check(leaf, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("fleet requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn fingerprint(der: &[u8]) -> Fingerprint {
    ring::digest::digest(&ring::digest::SHA256, der)
        .as_ref()
        .try_into()
        .expect("SHA-256 has 32 bytes")
}

fn parse_fingerprint(text: &str) -> Result<Fingerprint> {
    ensure!(
        text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid fleet certificate fingerprint"
    );
    let mut value = [0; 32];
    for (index, byte) in value.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .context("invalid fleet certificate fingerprint")?;
    }
    Ok(value)
}

fn load_or_create_identity(state_dir: &Path) -> Result<Identity> {
    let path = state_dir.join("fleet-identity.json");
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "fleet identity must be a regular file");
            return read_identity(&path);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect fleet identity"),
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).context("generate fleet key")?;
    let mut params = rcgen::CertificateParams::new(vec![TLS_NAME.to_owned()])?;
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let cert = params
        .self_signed(&key)
        .context("generate fleet certificate")?;
    let identity = Identity {
        cert_der: cert.der().as_ref().to_vec(),
        key_der: key.serialize_der(),
    };
    let suffix = crate::reconcile::random_id()?;
    let stage = state_dir.join(format!(".fleet-identity-{suffix}.new"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&stage)
        .context("create staged fleet identity")?;
    let result = (|| {
        serde_json::to_writer(&mut file, &identity).context("write fleet identity")?;
        file.sync_all().context("sync fleet identity")?;
        match fs::hard_link(&stage, &path) {
            Ok(()) => Ok(identity),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => read_identity(&path),
            Err(error) => Err(error).context("publish fleet identity"),
        }
    })();
    drop(file);
    let _ = fs::remove_file(stage);
    result
}

fn read_identity(path: &Path) -> Result<Identity> {
    let metadata = fs::symlink_metadata(path).context("inspect fleet identity")?;
    ensure!(metadata.is_file(), "fleet identity must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "fleet identity is accessible to other users"
        );
    }
    let mut raw = Vec::new();
    File::open(path)
        .context("open fleet identity")?
        .take(MAX_IDENTITY_BYTES + 1)
        .read_to_end(&mut raw)?;
    ensure!(
        raw.len() as u64 <= MAX_IDENTITY_BYTES,
        "fleet identity is too large"
    );
    serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("decode fleet identity"))
}

#[cfg(test)]
mod tests {
    use axum::{
        Extension, Json,
        routing::{get, post},
    };
    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn identity_is_persistent_and_private() {
        let dir = tempdir().unwrap();
        let first = FleetTransport::load_or_create(dir.path()).unwrap();
        let second = FleetTransport::load_or_create(dir.path()).unwrap();
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.fingerprint().len(), 64);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = dir.path().join("fleet-identity.json");
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(FleetTransport::load_or_create(dir.path()).is_err());
        }
    }

    #[tokio::test]
    async fn socks_round_trip_authenticates_both_ends_and_checks_updated_roster() {
        let server_dir = tempdir().unwrap();
        let client_dir = tempdir().unwrap();
        let server = FleetTransport::load_or_create(server_dir.path()).unwrap();
        let mut client = FleetTransport::load_or_create(client_dir.path()).unwrap();
        let peer = "worker-a".to_owned();
        let server_id = "worker-b".to_owned();
        server
            .replace_pins([(peer.clone(), client.fingerprint())])
            .unwrap();
        client
            .replace_pins([(server_id.clone(), server.fingerprint())])
            .unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let backend = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/snapshot", get(|Extension(peer): Extension<AuthenticatedPeer>| async move {
                Json(json!({"authenticated": peer.0}))
            }))
            .route("/vote", post(|Extension(peer): Extension<AuthenticatedPeer>, Json(body): Json<Value>| async move {
                Json(json!({"authenticated": peer.0, "body": body}))
            }));
        let cancel = CancellationToken::new();
        let server_task = {
            let server = server.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move { server.serve(listener, app, cancel).await })
        };
        let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.socks = socks.local_addr().unwrap();
        let overlay = SocketAddr::from(([100, 84, 0, 1], 8333));
        let socks_task = tokio::spawn(test_socks(socks, backend));

        let response = client
            .request(&server_id, overlay, Method::GET, "/snapshot", None)
            .await
            .unwrap();
        assert_eq!(response, json!({"authenticated": peer}));
        let vote = json!({"term": 3});
        let response = client
            .request(&server_id, overlay, Method::POST, "/vote", Some(&vote))
            .await
            .unwrap();
        assert_eq!(response, json!({"authenticated": peer, "body": vote}));

        // The entire roster is replaced atomically. Duplicate pins cannot be
        // interpreted as a different authenticated identity.
        assert!(
            server
                .replace_pins([
                    (peer.clone(), client.fingerprint()),
                    ("impostor".to_owned(), client.fingerprint()),
                ])
                .is_err()
        );
        assert!(
            client
                .request(&server_id, overlay, Method::GET, "/snapshot", None)
                .await
                .is_ok()
        );

        // An unlisted client is refused by the listening watcher.
        server.replace_pins([]).unwrap();
        assert!(
            client
                .request(&server_id, overlay, Method::GET, "/snapshot", None)
                .await
                .is_err()
        );
        server.replace_pins([(peer, client.fingerprint())]).unwrap();

        // A TLS server with a different certificate cannot impersonate the
        // expected node even when SOCKS supplies that server's socket.
        client
            .replace_pins([(server_id.clone(), "00".repeat(32))])
            .unwrap();
        assert!(
            client
                .request(&server_id, overlay, Method::GET, "/snapshot", None)
                .await
                .is_err()
        );

        cancel.cancel();
        server_task.await.unwrap().unwrap();
        socks_task.abort();
    }

    async fn test_socks(listener: TcpListener, backend: SocketAddr) {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hello = [0; 3];
                client.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello, [5, 1, 0]);
                client.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                client.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..8], &[5, 1, 0, 1, 100, 84, 0, 1]);
                assert_eq!(u16::from_be_bytes(request[8..].try_into().unwrap()), 8333);
                let mut target = TcpStream::connect(backend).await.unwrap();
                client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
            });
        }
    }
}
