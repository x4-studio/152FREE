use crate::{AppResult, config::Config};
use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    service::TowerToHyperService,
};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

fn reload<T: Send + Sync + 'static>(
    config: &Config,
    pin: Option<&str>,
    build: fn(&[Vec<u8>]) -> AppResult<T>,
) -> AppResult<watch::Receiver<T>> {
    let mut paths = vec![config.ca.clone(), config.cert.clone(), config.key.clone()];
    if let Some(pin) = pin {
        paths.push(pin.into())
    }
    let read = move || {
        paths
            .iter()
            .map(std::fs::read)
            .collect::<std::io::Result<Vec<_>>>()
    };
    let mut active = read()?;
    let (tx, rx) = watch::channel(build(&active)?);
    tokio::spawn(async move {
        while !tx.is_closed() {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let load = read.clone();
            let Ok(Ok(files)) = tokio::task::spawn_blocking(load).await else {
                eprintln!("TLS files unavailable, keeping active credentials");
                continue;
            };
            if active != files {
                match build(&files) {
                    Ok(next) => {
                        tx.send_replace(next);
                        active = files;
                        eprintln!("TLS credentials reloaded");
                    }
                    Err(_) => eprintln!("TLS update rejected, keeping active credentials"),
                }
            }
        }
    });
    Ok(rx)
}

pub fn client(config: &Config) -> AppResult<watch::Receiver<reqwest::Client>> {
    reload(config, None, build_client)
}

fn build_client(files: &[Vec<u8>]) -> AppResult<reqwest::Client> {
    let mut identity = files[1].clone();
    identity.push(b'\n');
    identity.extend(&files[2]);
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .http2_prior_knowledge()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&files[0])?)
        .identity(reqwest::Identity::from_pem(&identity)?)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .max_tls_version(reqwest::tls::Version::TLS_1_3)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(75))
        .build()?;
    Ok(client)
}

type ServerIdentity = (TlsAcceptor, Arc<CertificateDer<'static>>);
fn build_server(files: &[Vec<u8>]) -> AppResult<ServerIdentity> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&files[0])?)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            CertificateDer::pem_slice_iter(&files[1]).collect::<Result<_, _>>()?,
            PrivateKeyDer::from_pem_slice(&files[2])?,
        )?;
    server.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let pinned = Arc::new(CertificateDer::from_pem_slice(&files[3])?);
    Ok((acceptor, pinned))
}

pub async fn serve(config: &Config, ru_cert: &str, router: Router) -> AppResult<()> {
    let credentials = reload(config, Some(ru_cert), build_server)?;
    let listener = TcpListener::bind(config.listen).await?;
    let connections = Arc::new(Semaphore::new(64));
    loop {
        let permit = connections.clone().acquire_owned().await?;
        let (socket, _) = listener.accept().await?;
        let mut generation = credentials.clone();
        let (acceptor, pinned) = generation.borrow_and_update().clone();
        let service = TowerToHyperService::new(router.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(Duration::from_secs(5), acceptor.accept(socket)).await
            else {
                return;
            };
            let session = &stream.get_ref().1;
            if session.alpn_protocol() != Some(b"h2")
                || session.peer_certificates().and_then(|chain| chain.first())
                    != Some(pinned.as_ref())
            {
                return;
            }
            let connection = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .max_concurrent_streams(32)
                .max_header_list_size(16 * 1024)
                .serve_connection(TokioIo::new(stream), service);
            tokio::pin!(connection);
            tokio::select! {
                _=generation.changed()=>{
                    connection.as_mut().graceful_shutdown();
                    let _=timeout(Duration::from_secs(75),connection).await;
                },
                _=&mut connection=>{}
            }
        });
    }
}
