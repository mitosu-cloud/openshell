// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use openshell_core::config::GatewayInterceptorConfig;
use openshell_core::extension_protocol::{ExtensionFamily, extension_metadata};
use openshell_core::proto::gateway_interceptor::v1::{
    DescribeRequest, InterceptorEvaluation, InterceptorManifest, InterceptorResult,
    ProviderProfileSnapshot, ProviderProfileSnapshotRequest,
    gateway_interceptor_server::{GatewayInterceptor, GatewayInterceptorServer},
};
use openshell_crypto::pki;
use openshell_extension_core::BearerTokenSlot;
use openshell_gateway_interceptors::{
    InterceptorTransport, initialize_with_transport, validate_configs_with_transport,
};
use rustls::crypto::aws_lc_rs::cipher_suite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384};
use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status, transport::Server};

const NAME: &str = "policy-service";
const TEST_TOKEN: &str = "disposable-interceptor-test";

#[derive(Clone)]
struct Observer(Arc<AtomicUsize>);

#[tonic::async_trait]
impl GatewayInterceptor for Observer {
    async fn describe(
        &self,
        request: Request<DescribeRequest>,
    ) -> Result<Response<InterceptorManifest>, Status> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            != Some("Bearer disposable-interceptor-test")
        {
            return Err(Status::unauthenticated("missing test credential"));
        }
        Ok(Response::new(InterceptorManifest {
            name: NAME.into(),
            extension: Some(extension_metadata(
                ExtensionFamily::GatewayInterceptor,
                NAME,
                "1.0.0",
                [],
            )),
            ..Default::default()
        }))
    }

    async fn snapshot_provider_profiles(
        &self,
        _: Request<ProviderProfileSnapshotRequest>,
    ) -> Result<Response<ProviderProfileSnapshot>, Status> {
        Err(Status::unimplemented("profiles unused"))
    }

    async fn evaluate(
        &self,
        _: Request<InterceptorEvaluation>,
    ) -> Result<Response<InterceptorResult>, Status> {
        Err(Status::unimplemented("evaluation unused"))
    }
}

#[test]
fn managed_config_requires_private_tls_trust_or_an_absolute_unix_socket() {
    for (endpoint, ca, insecure, accepted) in [
        ("http://127.0.0.1:18081", false, false, false),
        ("https://localhost:18081", false, false, false),
        ("https://localhost:18081", true, true, false),
        ("https://localhost:18081", true, false, true),
        ("unix://relative.sock", false, false, false),
        ("unix:///run/private/policy.sock", true, false, false),
        ("unix:///run/private/policy.sock", false, false, true),
    ] {
        let config = GatewayInterceptorConfig {
            name: NAME.into(),
            grpc_endpoint: endpoint.into(),
            tls_ca_cert_path: ca.then(|| PathBuf::from("/run/private/ca.pem")),
            allow_insecure_transport: insecure,
            ..Default::default()
        };
        let valid = validate_configs_with_transport(&[config], InterceptorTransport::PostQuantum);
        assert_eq!(valid.is_ok(), accepted, "{endpoint}: {valid:?}");
    }
}

fn issue_ca() -> (pki::KeyPair, pki::Certificate) {
    let key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = pki::self_signed(params, &key).unwrap();
    (key, cert)
}

fn tokens() -> Option<BTreeMap<String, BearerTokenSlot>> {
    Some(BTreeMap::from([(
        NAME.into(),
        BearerTokenSlot::new(TEST_TOKEN, i64::MAX).unwrap(),
    )]))
}

#[tokio::test]
async fn managed_startup_delivers_describe_only_after_the_required_tls_profile() {
    let scratch = tempfile::tempdir().unwrap();
    let (ca_key, ca) = issue_ca();
    let (_, other_ca) = issue_ca();
    let ca_path = scratch.path().join("ca.pem");
    let other_path = scratch.path().join("other-ca.pem");
    std::fs::write(&ca_path, ca.pem()).unwrap();
    std::fs::write(&other_path, other_ca.pem()).unwrap();
    let key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
    let cert = pki::signed_by(
        rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap(),
        &key,
        &ca,
        &ca_key,
    )
    .unwrap();
    for (group, cipher, host, root, permitted) in [
        (
            X25519MLKEM768,
            TLS13_AES_256_GCM_SHA384,
            "localhost",
            &ca_path,
            true,
        ),
        (
            X25519,
            TLS13_AES_256_GCM_SHA384,
            "localhost",
            &ca_path,
            false,
        ),
        (
            X25519MLKEM768,
            TLS13_AES_128_GCM_SHA256,
            "localhost",
            &ca_path,
            false,
        ),
        (
            X25519MLKEM768,
            TLS13_AES_256_GCM_SHA384,
            "127.0.0.1",
            &ca_path,
            false,
        ),
        (
            X25519MLKEM768,
            TLS13_AES_256_GCM_SHA384,
            "localhost",
            &other_path,
            false,
        ),
    ] {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![group];
        provider.cipher_suites = vec![cipher];
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der().unwrap()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = Arc::new(AtomicUsize::new(0));
        let observer = Observer(calls.clone());
        let peer = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if let Ok(stream) = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                .accept(stream)
                .await
            {
                let incoming =
                    tokio_stream::once(Ok::<_, io::Error>(stream)).chain(tokio_stream::pending());
                Server::builder()
                    .add_service(GatewayInterceptorServer::new(observer))
                    .serve_with_incoming(incoming)
                    .await
                    .unwrap();
            }
        });
        let config = GatewayInterceptorConfig {
            name: NAME.into(),
            grpc_endpoint: format!("https://{host}:{port}"),
            tls_ca_cert_path: Some(root.clone()),
            ..Default::default()
        };
        let result =
            initialize_with_transport(vec![config], tokens(), InterceptorTransport::PostQuantum)
                .await;
        peer.abort();
        assert_eq!(
            result.is_ok(),
            permitted,
            "{host} {group:?} {cipher:?}: {result:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), usize::from(permitted));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn managed_startup_authenticates_an_interceptor_on_a_unix_socket() {
    let scratch = tempfile::tempdir().unwrap();
    let socket = scratch.path().join("policy.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observer = Observer(calls.clone());
    let peer = tokio::spawn(async move {
        Server::builder()
            .add_service(GatewayInterceptorServer::new(observer))
            .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
            .await
            .unwrap();
    });
    let config = GatewayInterceptorConfig {
        name: NAME.into(),
        grpc_endpoint: format!("unix://{}", socket.display()),
        ..Default::default()
    };
    let result =
        initialize_with_transport(vec![config], tokens(), InterceptorTransport::PostQuantum).await;
    peer.abort();
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
