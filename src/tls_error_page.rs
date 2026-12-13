use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    fmt,
    fs::{self, File},
    future::ready,
    io::Read,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{body::Body, http::StatusCode, response::Response};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{
    ServerConfig,
    client::verify_server_name,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::{ClientHello, NoServerSessionStorage, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    config,
    error_page::{ErrorPage, loopback_listener, render_response},
};

const CERTIFICATE_ROOT: &str = "/certs/error-pages";
const MAX_CHAIN_BYTES: u64 = 256 * 1024;
const MAX_KEY_BYTES: u64 = 64 * 1024;
const MAX_CONNECTIONS: usize = 64;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(8);
const HEADER_TIMEOUT: Duration = Duration::from_secs(4);

pub(crate) struct TlsErrorPages {
    pub port: u16,
    sites: Arc<Sites>,
    provider: Arc<CryptoProvider>,
}

impl TlsErrorPages {
    pub(crate) async fn start(reserved_ports: &[u16], cancel: CancellationToken) -> Result<Self> {
        let sites = Arc::new(Sites::default());
        let provider = crypto_provider();
        let acceptor = tls_acceptor(provider.clone(), sites.clone())?;
        let listener = loopback_listener(reserved_ports).await?;
        let port = listener.local_addr()?.port();
        let registered = sites.clone();
        tokio::spawn(async move {
            if let Err(error) = serve(listener, acceptor, registered, cancel).await {
                tracing::warn!(%error, "TLS error page listener stopped");
            }
        });
        Ok(Self {
            port,
            sites,
            provider,
        })
    }

    pub(crate) async fn set(&self, domain: &str, error: ErrorPage) -> Result<()> {
        let domain = config::domain(domain)?;
        let directory = Path::new(CERTIFICATE_ROOT).join(&domain);
        let name = domain.clone();
        let provider = self.provider.clone();
        let certificate =
            tokio::task::spawn_blocking(move || load_certificate(&directory, &name, &provider))
                .await?
                .with_context(|| format!("load TLS error page certificate for {domain}"))?;
        self.sites.insert(domain, Site { certificate, error })
    }

    pub(crate) fn retain(&self, active_or_pending: &BTreeSet<String>) {
        if let Ok(mut sites) = self.sites.0.write() {
            sites.retain(|name, _| active_or_pending.contains(name));
        }
    }
}

struct Site {
    certificate: Arc<CertifiedKey>,
    error: ErrorPage,
}

#[derive(Default)]
struct Sites(RwLock<BTreeMap<String, Site>>);

impl Sites {
    fn insert(&self, domain: String, site: Site) -> Result<()> {
        self.0
            .write()
            .map_err(|_| anyhow::anyhow!("TLS error page catalog unavailable"))?
            .insert(domain, site);
        Ok(())
    }

    fn error_for(&self, name: &str) -> Option<ErrorPage> {
        let name = config::domain(name).ok()?;
        self.0.read().ok()?.get(&name).map(|site| site.error)
    }
}

impl fmt::Debug for Sites {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsErrorPageSites").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for Sites {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = config::domain(hello.server_name()?).ok()?;
        self.0
            .read()
            .ok()?
            .get(&name)
            .map(|site| site.certificate.clone())
    }
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_acceptor(provider: Arc<CryptoProvider>, sites: Arc<Sites>) -> Result<TlsAcceptor> {
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(sites);
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Each handshake must resolve the currently registered hostname.
    tls.session_storage = Arc::new(NoServerSessionStorage {});
    tls.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

fn load_certificate(
    directory: &Path,
    domain: &str,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    let chain_pem = read_pem(&directory.join("fullchain.pem"), MAX_CHAIN_BYTES)
        .context("read fullchain.pem")?;
    let chain: Vec<_> = CertificateDer::pem_slice_iter(&chain_pem)
        .collect::<Result<_, _>>()
        .context("parse fullchain.pem")?;
    let leaf = chain
        .first()
        .context("fullchain.pem contains no certificate")?;
    let leaf =
        ParsedCertificate::try_from(leaf).context("parse TLS error page leaf certificate")?;
    let name = ServerName::try_from(domain).context("invalid TLS error page server name")?;
    verify_server_name(&leaf, &name).context("certificate does not cover the hostname")?;

    let key_pem =
        read_pem(&directory.join("privkey.pem"), MAX_KEY_BYTES).context("read privkey.pem")?;
    let mut keys = PrivateKeyDer::pem_slice_iter(&key_pem);
    let key = keys
        .next()
        .context("privkey.pem contains no private key")?
        .context("parse privkey.pem")?;
    ensure!(
        keys.next().is_none(),
        "privkey.pem must contain one private key"
    );
    let certificate =
        CertifiedKey::from_der(chain, key, provider).context("load certificate and private key")?;
    certificate
        .keys_match()
        .context("certificate and private key must match")?;
    Ok(Arc::new(certificate))
}

fn read_pem(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path)?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "expected a regular PEM file within the size limit"
    );
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "PEM file exceeds the size limit"
    );
    Ok(bytes)
}

async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    sites: Arc<Sites>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            accepted = listener.accept() => {
                let (socket, _) = accepted.context("accept TLS error page connection")?;
                if connections.len() < MAX_CONNECTIONS {
                    let acceptor = acceptor.clone();
                    let sites = sites.clone();
                    connections.spawn(async move {
                        let _ = timeout(EXCHANGE_TIMEOUT, serve_connection(socket, acceptor, sites)).await;
                    });
                }
            }
        }
    }
    connections.shutdown().await;
    Ok(())
}

async fn serve_connection<S>(socket: S, acceptor: TlsAcceptor, sites: Arc<Sites>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tls = acceptor.accept(socket).await?;
    let name = tls
        .get_ref()
        .1
        .server_name()
        .context("TLS error page requires an SNI hostname")?
        .to_owned();
    http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(16 * 1024)
        .serve_connection(
            TokioIo::new(tls),
            service_fn(|request| {
                let response = match sites.error_for(&name) {
                    Some(page) => render_response(page, request.method()),
                    None => {
                        let mut response = Response::new(Body::empty());
                        *response.status_mut() = StatusCode::NOT_FOUND;
                        response
                    }
                };
                ready(Ok::<_, Infallible>(response))
            }),
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use rcgen::generate_simple_self_signed;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::TlsConnector;

    use super::*;

    const NAME: &str = "app.example.test";
    const OTHER_NAME: &str = "other.example.test";

    fn pem(kind: &str, bytes: &[u8]) -> String {
        format!(
            "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
            STANDARD.encode(bytes)
        )
    }

    #[test]
    fn rejects_missing_pem_wrong_hostname_and_mismatched_key() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path();
        let provider = crypto_provider();
        assert!(load_certificate(path, NAME, &provider).is_err());

        let valid = generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
        fs::write(
            path.join("fullchain.pem"),
            pem("CERTIFICATE", valid.cert.der().as_ref()),
        )
        .unwrap();
        let other = generate_simple_self_signed(vec![OTHER_NAME.to_owned()]).unwrap();
        let other_key = pem("PRIVATE KEY", &other.signing_key.serialize_der());
        fs::write(path.join("privkey.pem"), other_key).unwrap();
        assert!(load_certificate(path, NAME, &provider).is_err());

        let valid_key = pem("PRIVATE KEY", &valid.signing_key.serialize_der());
        fs::write(path.join("privkey.pem"), valid_key).unwrap();
        assert!(load_certificate(path, OTHER_NAME, &provider).is_err());
        assert!(load_certificate(path, NAME, &provider).is_ok());
    }

    #[tokio::test]
    async fn tls_serves_registered_sni_only_and_rejects_retired_names() {
        let provider = crypto_provider();
        let sites = Arc::new(Sites::default());
        let valid = generate_simple_self_signed(vec![NAME.into(), OTHER_NAME.into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(valid.cert.der().clone()).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(valid.signing_key.serialize_der());
        let certificate = CertifiedKey::from_der(
            vec![valid.cert.der().clone()],
            key.into(),
            provider.as_ref(),
        )
        .unwrap();
        sites
            .insert(
                NAME.into(),
                Site {
                    certificate: Arc::new(certificate),
                    error: ErrorPage::Starting,
                },
            )
            .unwrap();
        let acceptor = tls_acceptor(provider.clone(), sites.clone()).unwrap();
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client));

        for name in [OTHER_NAME, NAME, NAME] {
            let (socket, server) = tokio::io::duplex(8192);
            let task = tokio::spawn(serve_connection(server, acceptor.clone(), sites.clone()));
            let server_name = ServerName::try_from(name).unwrap();
            let client = connector.connect(server_name, socket).await;
            if name == NAME && sites.error_for(name).is_some() {
                let mut client = client.unwrap();
                client
                    .write_all(b"GET /original-path HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
                    .await
                    .unwrap();
                let mut bytes = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut client, &mut bytes)
                    .await
                    .unwrap();
                let response = std::str::from_utf8(&bytes).unwrap();
                assert!(response.starts_with("HTTP/1.1 503"));
                assert!(response.contains(ErrorPage::Starting.description()));
                let handle = TlsErrorPages {
                    port: 0,
                    sites: sites.clone(),
                    provider: provider.clone(),
                };
                handle.retain(&BTreeSet::new());
                task.await.unwrap().unwrap();
            } else {
                assert!(client.is_err());
                assert!(task.await.unwrap().is_err());
            }
        }
    }
}
