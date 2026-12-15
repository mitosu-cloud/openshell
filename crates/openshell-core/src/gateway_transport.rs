// SPDX-License-Identifier: Apache-2.0

//! Authenticated HTTP/2 transport for first-party gateway connections.

use hyper_util::rt::TokioIo;
use miette::{IntoDiagnostic, Result, WrapErr};
use openshell_crypto::tls::{
    check_gateway_ca, check_gateway_identity, gateway_provider, with_gateway_server_roots,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::{io, net::IpAddr, path::Path, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

fn transport(endpoint: Endpoint) -> Endpoint {
    endpoint
        .connect_timeout(Duration::from_secs(10))
        .http2_keep_alive_interval(Duration::from_secs(10))
        .keep_alive_while_idle(true)
        .keep_alive_timeout(Duration::from_secs(20))
        .http2_adaptive_window(true)
}

fn certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .into_diagnostic()?;
    if certificates.is_empty() {
        return Err(miette::miette!("missing ML-DSA-87 gateway certificate"));
    }
    Ok(certificates)
}

/// Construct the managed TLS profile. The transport supplies its own ALPN protocols.
pub fn client_config(
    ca_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certificates(ca_pem)? {
        check_gateway_ca(&cert).into_diagnostic()?;
        roots.add(cert).into_diagnostic()?;
    }
    config_with_roots(roots, client_identity)
}

fn config_with_roots(
    roots: rustls::RootCertStore,
    client_identity: Option<(&[u8], &[u8])>,
) -> Result<rustls::ClientConfig> {
    let identity = if let Some((cert_pem, key_pem)) = client_identity {
        let chain = certificates(cert_pem)?;
        check_gateway_identity(&chain, Some(&roots)).into_diagnostic()?;
        Some((
            chain,
            PrivateKeyDer::from_pem_slice(key_pem).into_diagnostic()?,
        ))
    } else {
        None
    };
    let builder =
        rustls::ClientConfig::builder_with_provider(gateway_provider().into_diagnostic()?)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .into_diagnostic()?;
    let builder = with_gateway_server_roots(builder, roots).into_diagnostic()?;
    let mut config = if let Some((chain, key)) = identity {
        builder
            .with_client_auth_cert(chain, key)
            .into_diagnostic()?
    } else {
        builder.with_no_client_auth()
    };
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Dial the endpoint while authenticating the configured TLS name and private CA.
/// Supply a client certificate chain and key for mutually authenticated connections.
pub async fn connect_tls(
    endpoint: &str,
    tls_name: Option<&str>,
    ca_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
) -> Result<Channel> {
    connect_configured(endpoint, tls_name, client_config(ca_pem, client_identity)?).await
}

/// Connect using ML-DSA-87 authorities from the caller's platform trust store.
pub async fn connect_tls_with_platform_roots(
    endpoint: &str,
    certificates: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<Channel> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certificates {
        if check_gateway_ca(&cert).is_ok() {
            roots.add(cert).into_diagnostic()?;
        }
    }
    if roots.is_empty() {
        return Err(miette::miette!(
            "no trusted ML-DSA-87 service CA in the platform trust store"
        ));
    }
    connect_configured(endpoint, None, config_with_roots(roots, None)?).await
}

async fn connect_configured(
    endpoint: &str,
    tls_name: Option<&str>,
    mut config: rustls::ClientConfig,
) -> Result<Channel> {
    let origin: Uri = endpoint
        .parse()
        .into_diagnostic()
        .wrap_err("invalid gateway URI")?;
    if origin.scheme_str() != Some("https")
        || origin.authority().is_none_or(|a| a.as_str().contains('@'))
    {
        return Err(miette::miette!("gateway TLS requires an HTTPS endpoint"));
    }
    let host = origin
        .host()
        .ok_or_else(|| miette::miette!("missing gateway host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = origin.port_u16().unwrap_or(443);
    let name = ServerName::try_from(
        tls_name
            .filter(|value| !value.is_empty())
            .unwrap_or(&host)
            .to_owned(),
    )
    .into_diagnostic()
    .wrap_err("invalid gateway TLS name")?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    // The custom connector owns TLS. Keep the HTTPS authority on every HTTP/2 request.
    transport(Endpoint::from_static("http://connector.invalid").origin(origin))
        .connect_with_connector(service_fn(move |_: Uri| {
            let (host, name, connector) = (host.clone(), name.clone(), connector.clone());
            async move {
                let socket = TcpStream::connect((host.as_str(), port)).await?;
                socket.set_nodelay(true)?;
                let stream = connector.connect(name, socket).await?;
                if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gateway did not negotiate HTTP/2",
                    ));
                }
                Ok(TokioIo::new(stream))
            }
        }))
        .await
        .into_diagnostic()
        .wrap_err("failed to connect to the gateway")
}

/// Open a local HTTP/2 channel and verify the peer UID on every connection.
#[cfg(unix)]
pub async fn connect_unix_same_uid(path: &Path) -> Result<Channel> {
    let path = path.to_path_buf();
    transport(Endpoint::from_static("http://[::]:50051"))
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = path.clone();
            async move {
                let stream = tokio::net::UnixStream::connect(path).await?;
                if stream.peer_cred()?.uid() != rustix::process::geteuid().as_raw() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Unix socket peer has a different effective UID",
                    ));
                }
                Ok(TokioIo::new(stream))
            }
        }))
        .await
        .into_diagnostic()
        .wrap_err("failed to connect to the private Unix socket")
}

/// Managed Unix transport is unavailable on this platform.
#[cfg(not(unix))]
pub async fn connect_unix_same_uid(_path: &Path) -> Result<Channel> {
    Err(miette::miette!(
        "managed Unix sockets are unsupported on this platform"
    ))
}

pub(crate) async fn supervisor_channel(
    endpoint: &str,
    ca: Option<&Path>,
    tls_name: Option<&str>,
) -> Result<Channel> {
    if endpoint.starts_with("https://") {
        let path = ca.ok_or_else(|| miette::miette!("OPENSHELL_TLS_CA is required"))?;
        let pem = std::fs::read(path)
            .into_diagnostic()
            .wrap_err_with(|| format!("failed to read gateway CA from {}", path.display()))?;
        return connect_tls(endpoint, tls_name, &pem, None).await;
    }
    if ca.is_some() || tls_name.is_some_and(|name| !name.is_empty()) || !local_endpoint(endpoint) {
        return Err(miette::miette!(
            "supervisor gateway connections require HTTPS with the configured CA"
        ));
    }
    transport(Endpoint::from_shared(endpoint.to_owned()).into_diagnostic()?)
        .connect()
        .await
        .into_diagnostic()
        .wrap_err("failed to connect to the local gateway")
}

fn local_endpoint(endpoint: &str) -> bool {
    if let Some(path) = endpoint
        .strip_prefix("unix://")
        .or_else(|| endpoint.strip_prefix("unix:"))
    {
        return Path::new(path).is_absolute();
    }
    is_loopback_http_endpoint(endpoint)
}

/// Accept plaintext HTTP only for a numeric loopback address.
pub fn is_loopback_http_endpoint(endpoint: &str) -> bool {
    let Ok(uri) = endpoint.parse::<Uri>() else {
        return false;
    };
    uri.scheme_str() == Some("http")
        && uri
            .authority()
            .is_some_and(|authority| !authority.as_str().contains('@'))
        && uri.host().is_some_and(|host| {
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{HealthRequest, open_shell_client::OpenShellClient};
    use openshell_crypto::pki;
    use rustls::HandshakeKind;
    use rustls::crypto::aws_lc_rs::cipher_suite::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    };
    use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tonic::codegen::{Bytes, http};

    #[tokio::test]
    async fn managed_client_authenticates_each_connection_even_when_tickets_are_offered() {
        let ca_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = pki::self_signed(ca_params, &ca_key).unwrap();
        let key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let params = rcgen::CertificateParams::new(vec!["gateway.test".into()]).unwrap();
        let cert = pki::signed_by(params, &key, &ca, &ca_key).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(gateway_provider().unwrap())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der().unwrap()).into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

        let managed = client_config(ca.pem().as_bytes(), None).unwrap();
        let mut resumable = managed.clone();
        resumable.resumption = rustls::client::Resumption::default();

        tokio::time::timeout(Duration::from_secs(5), async {
            for (config, second) in [
                (managed, HandshakeKind::Full),
                (resumable, HandshakeKind::Resumed),
            ] {
                let connector = TlsConnector::from(Arc::new(config));
                for expected in [HandshakeKind::Full, second] {
                    let (client, server) = tokio::io::duplex(16 * 1024);
                    let client = async {
                        let name = ServerName::try_from("gateway.test").unwrap();
                        let mut stream = connector.connect(name, client).await.unwrap();
                        assert_eq!(stream.read_u8().await.unwrap(), 7);
                        assert_eq!(stream.get_ref().1.handshake_kind(), Some(expected));
                    };
                    let server = async {
                        let mut stream = acceptor.accept(server).await.unwrap();
                        stream.write_u8(7).await.unwrap();
                        stream.flush().await.unwrap();
                    };
                    tokio::join!(client, server);
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn managed_gateway_server_keys_are_distinct_from_pinned_authorities() {
        let authority_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority = pki::self_signed(params.clone(), &authority_key).unwrap();
        let rotation_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rotation");
        let rotation = pki::self_signed(params, &rotation_key).unwrap();
        let serving_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let authorities = authority.pem() + &rotation.pem();
        let connector = TlsConnector::from(Arc::new(
            client_config(authorities.as_bytes(), None).unwrap(),
        ));
        for (key, accepted) in [
            (&serving_key, true),
            (&authority_key, false),
            (&rotation_key, false),
        ] {
            let params = rcgen::CertificateParams::new(vec!["gateway.test".into()]).unwrap();
            let leaf = pki::signed_by(params, key, &authority, &authority_key).unwrap();
            let server = rustls::ServerConfig::builder_with_provider(gateway_provider().unwrap())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der().unwrap())
                        .into(),
                )
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            let (client, server) = tokio::io::duplex(32 * 1024);
            let (client, server) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    connector.connect(ServerName::try_from("gateway.test").unwrap(), client),
                    acceptor.accept(server),
                )
            })
            .await
            .unwrap();
            assert_eq!(client.is_ok(), accepted);
            assert_eq!(server.is_ok(), accepted);
        }
    }

    #[tokio::test]
    async fn supervisor_authenticates_the_gateway_before_sending_rpc_data() {
        let ca_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = pki::self_signed(ca_params, &ca_key).unwrap();
        let key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let params = rcgen::CertificateParams::new(vec!["supervisor-gateway.test".into()]).unwrap();
        let cert = pki::signed_by(params, &key, &ca, &ca_key).unwrap();
        assert!(client_config(cert.pem().as_bytes(), None).is_err());
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca.pem()).unwrap();
        let name = "supervisor-gateway.test";
        let aes256 = TLS13_AES_256_GCM_SHA384;
        let classical = pki::generate_simple_self_signed(vec!["extra.test".into()]).unwrap();
        for (group, cipher, name, alpn, extra, accepted) in [
            (X25519MLKEM768, aes256, name, true, None, true),
            (
                X25519MLKEM768,
                TLS13_AES_128_GCM_SHA256,
                name,
                true,
                None,
                false,
            ),
            (X25519, aes256, name, true, None, false),
            (X25519MLKEM768, aes256, "wrong-name.test", true, None, false),
            (X25519MLKEM768, aes256, name, false, None, false),
            (
                X25519MLKEM768,
                aes256,
                name,
                true,
                Some(classical.cert.der()),
                false,
            ),
        ] {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![group];
            provider.cipher_suites = vec![cipher];
            let chain = std::iter::once(cert.der().clone())
                .chain(extra.cloned())
                .collect();
            let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    chain,
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der().unwrap())
                        .into(),
                )
                .unwrap();
            if alpn {
                config.alpn_protocols = vec![b"h2".to_vec()];
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (finished, received) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(async move {
                let session = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                    .accept(listener.accept().await.unwrap().0)
                    .await;
                if !accepted {
                    if alpn {
                        assert!(session.is_err());
                    }
                    return;
                }
                let session = session.unwrap();
                assert_eq!(
                    session
                        .get_ref()
                        .1
                        .negotiated_cipher_suite()
                        .unwrap()
                        .suite(),
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                );
                assert_eq!(
                    session
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name(),
                    rustls::NamedGroup::X25519MLKEM768
                );
                let mut h2 = h2::server::handshake(session).await.unwrap();
                let (request, mut response) = h2.accept().await.unwrap().unwrap();
                assert_eq!(
                    request.uri().authority().unwrap().as_str(),
                    addr.to_string()
                );
                assert_eq!(request.uri().path(), "/openshell.v1.OpenShell/Health");
                let headers = http::Response::builder()
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let mut stream = response.send_response(headers, false).unwrap();
                stream
                    .send_data(Bytes::from_static(&[0, 0, 0, 0, 2, 8, 1]), false)
                    .unwrap();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                stream.send_trailers(trailers).unwrap();
                // Drive the connection until the client has consumed the response.
                tokio::select! {
                    _ = received => {}
                    incoming = h2.accept() => assert!(incoming.is_none()),
                }
            });
            tokio::time::timeout(Duration::from_secs(10), async {
                let channel =
                    supervisor_channel(&format!("https://{addr}"), Some(&ca_path), Some(name))
                        .await;
                if accepted {
                    assert_eq!(
                        OpenShellClient::new(channel.unwrap())
                            .health(HealthRequest {})
                            .await
                            .unwrap()
                            .into_inner()
                            .status,
                        1
                    );
                } else {
                    assert!(channel.is_err());
                }
                let _ = finished.send(());
                peer.await.unwrap();
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn configured_trust_requires_tls_even_on_loopback() {
        for endpoint in [
            "http://127.0.0.1:80",
            "unix:///tmp/example.sock",
            "http://gateway.test",
        ] {
            let error = supervisor_channel(endpoint, Some(Path::new("/unused")), None)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("require HTTPS"));
        }
        assert!(local_endpoint("unix:///tmp/example.sock"));
        assert!(local_endpoint("http://[::1]:1234"));
        assert!(local_endpoint("http://127.0.0.2"));
        assert!(!local_endpoint("http://user@127.0.0.1"));
        assert!(!local_endpoint("http://gateway.test"));
        assert!(!local_endpoint("unix:relative.sock"));
        let classic = pki::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        assert!(check_gateway_identity(std::slice::from_ref(classic.cert.der()), None).is_err());
    }
}
