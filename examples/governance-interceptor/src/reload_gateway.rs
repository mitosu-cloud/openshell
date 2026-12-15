// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::time::Duration;

use openshell_core::gateway_transport::{connect_tls, is_loopback_http_endpoint};
use tonic::transport::{Channel, Endpoint, Uri};
use zeroize::Zeroizing;

pub(crate) enum ReloadGateway {
    Managed {
        endpoint: String,
        ca_path: PathBuf,
        client_cert_path: PathBuf,
        client_key_path: PathBuf,
    },
    LocalDevelopment(Endpoint),
}

impl ReloadGateway {
    pub(crate) fn from_options(
        endpoint: Option<String>,
        ca_path: Option<PathBuf>,
        client_cert_path: Option<PathBuf>,
        client_key_path: Option<PathBuf>,
    ) -> Result<Option<Self>, String> {
        let has_tls_options =
            ca_path.is_some() || client_cert_path.is_some() || client_key_path.is_some();
        let Some(endpoint) = endpoint else {
            return if has_tls_options {
                Err("gateway TLS options require --gateway-endpoint".into())
            } else {
                Ok(None)
            };
        };
        if !has_tls_options && is_loopback_http_endpoint(&endpoint) {
            let endpoint = Endpoint::from_shared(endpoint).map_err(|error| error.to_string())?;
            return Ok(Some(Self::LocalDevelopment(
                endpoint.connect_timeout(Duration::from_secs(10)),
            )));
        }
        let uri: Uri = endpoint
            .parse()
            .map_err(|error| format!("invalid gateway URL: {error}"))?;
        if uri.scheme_str() != Some("https")
            || uri
                .authority()
                .is_none_or(|authority| authority.as_str().contains('@'))
        {
            return Err(
                "gateway reloads require HTTPS or numeric loopback HTTP for development".into(),
            );
        }
        let (Some(ca_path), Some(client_cert_path), Some(client_key_path)) =
            (ca_path, client_cert_path, client_key_path)
        else {
            return Err(
                "HTTPS gateway reloads require --gateway-ca, --gateway-client-cert and --gateway-client-key"
                    .into(),
            );
        };
        Ok(Some(Self::Managed {
            endpoint,
            ca_path,
            client_cert_path,
            client_key_path,
        }))
    }

    pub(crate) async fn connect(&self) -> Result<Channel, String> {
        match self {
            Self::Managed {
                endpoint,
                ca_path,
                client_cert_path,
                client_key_path,
            } => {
                let ca = read_pem(ca_path).await?;
                let cert = read_pem(client_cert_path).await?;
                let key = Zeroizing::new(read_pem(client_key_path).await?);
                connect_tls(endpoint, None, &ca, Some((&cert, key.as_slice())))
                    .await
                    .map_err(|error| format!("connect to managed gateway {endpoint}: {error:?}"))
            }
            Self::LocalDevelopment(endpoint) => endpoint
                .connect()
                .await
                .map_err(|error| format!("connect to local gateway {}: {error}", endpoint.uri())),
        }
    }
}

async fn read_pem(path: &Path) -> Result<Vec<u8>, String> {
    tokio::fs::read(path)
        .await
        .map_err(|error| format!("read gateway TLS file {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use openshell_crypto::pki;
    use rustls::crypto::aws_lc_rs::cipher_suite::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    };
    use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::net::TcpListener;
    use tonic::codegen::{Bytes, http};

    #[test]
    fn configuration_limits_plaintext_to_development_loopback() {
        let options = |endpoint: &str, configured: bool| {
            ReloadGateway::from_options(
                Some(endpoint.into()),
                configured.then(|| PathBuf::from("ca.pem")),
                configured.then(|| PathBuf::from("client.pem")),
                configured.then(|| PathBuf::from("client.key")),
            )
        };
        assert!(matches!(
            options("http://127.0.0.1:8080", false),
            Ok(Some(ReloadGateway::LocalDevelopment(_)))
        ));
        assert!(matches!(
            options("https://gateway.test:8080", true),
            Ok(Some(ReloadGateway::Managed { .. }))
        ));
        for (url, configured) in [
            ("http://127.0.0.1:8080", true),
            ("http://localhost:8080", false),
            ("http://gateway.test:8080", false),
            ("http://user@127.0.0.1:8080", false),
            ("https://user@gateway.test:8080", true),
            ("https://gateway.test:8080", false),
        ] {
            assert!(options(url, configured).is_err(), "{url}");
        }
        assert!(ReloadGateway::from_options(None, Some("ca.pem".into()), None, None).is_err());
        assert!(
            ReloadGateway::from_options(
                Some("https://gateway.test:8080".into()),
                Some("ca.pem".into()),
                Some("client.pem".into()),
                None,
            )
            .is_err()
        );
        assert!(matches!(
            ReloadGateway::from_options(None, None, None, None),
            Ok(None)
        ));
    }

    #[tokio::test]
    async fn managed_reload_requires_a_verified_post_quantum_gateway() {
        let ca_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = pki::self_signed(params.clone(), &ca_key).unwrap();
        let unrelated_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let unrelated_ca = pki::self_signed(params, &unrelated_key).unwrap();
        let server_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let server = pki::signed_by(
            rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap(),
            &server_key,
            &ca,
            &ca_key,
        )
        .unwrap();
        let client_key = pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let mut client_params = rcgen::CertificateParams::default();
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client = pki::signed_by(client_params, &client_key, &ca, &ca_key).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let ca_path = directory.path().join("ca.pem");
        let unrelated_path = directory.path().join("unrelated.pem");
        let client_cert_path = directory.path().join("client.pem");
        let client_key_path = directory.path().join("client.key");
        std::fs::write(&ca_path, ca.pem()).unwrap();
        std::fs::write(&unrelated_path, unrelated_ca.pem()).unwrap();
        std::fs::write(&client_cert_path, client.pem()).unwrap();
        std::fs::write(&client_key_path, client_key.serialize_pem().unwrap()).unwrap();

        let policy_yaml = std::fs::read_to_string(crate::default_policy_path()).unwrap();
        let governance = crate::GovernanceInterceptorService::from_policy_and_profiles_path(
            &policy_yaml,
            crate::default_profiles_path(),
        )
        .unwrap();
        let state = governance.current_policy_state();
        let aes256 = TLS13_AES_256_GCM_SHA384;
        for (group, cipher, trust, accepted) in [
            (X25519MLKEM768, aes256, &ca_path, true),
            (X25519, aes256, &ca_path, false),
            (X25519MLKEM768, TLS13_AES_128_GCM_SHA256, &ca_path, false),
            (X25519MLKEM768, aes256, &unrelated_path, false),
        ] {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![group];
            provider.cipher_suites = vec![cipher];
            let provider = Arc::new(provider);
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.der().clone()).unwrap();
            let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()
            .unwrap();
            let mut config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(
                    vec![server.der().clone()],
                    PrivatePkcs8KeyDer::from(server_key.serialize_der().unwrap()).into(),
                )
                .unwrap();
            config.alpn_protocols = vec![b"h2".to_vec()];
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let gateway = ReloadGateway::from_options(
                Some(format!("https://{}", listener.local_addr().unwrap())),
                Some(trust.clone()),
                Some(client_cert_path.clone()),
                Some(client_key_path.clone()),
            )
            .unwrap()
            .unwrap();
            let client_der = client.der().clone();
            let (finished, done) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(async move {
                let incoming = listener.accept().await.unwrap().0;
                let session = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                    .accept(incoming)
                    .await;
                if !accepted {
                    assert!(session.is_err());
                    return;
                }
                let session = session.unwrap();
                assert_eq!(
                    session.get_ref().1.peer_certificates(),
                    Some(&[client_der][..])
                );
                let mut connection = h2::server::handshake(session).await.unwrap();
                let (request, mut response) = connection.accept().await.unwrap().unwrap();
                assert_eq!(
                    request.uri().path(),
                    "/openshell.v1.OpenShell/ListSandboxes"
                );
                let headers = http::Response::builder()
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let mut stream = response.send_response(headers, false).unwrap();
                stream
                    .send_data(Bytes::from_static(&[0; 5]), false)
                    .unwrap();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                stream.send_trailers(trailers).unwrap();
                tokio::select! {
                    _ = done => {}
                    received = connection.accept() => assert!(received.is_none()),
                }
            });
            tokio::time::timeout(Duration::from_secs(10), async {
                let result = crate::propagate_policy_to_running_sandboxes(&gateway, &state).await;
                assert_eq!(result.is_ok(), accepted, "{result:?}");
                let _ = finished.send(());
                peer.await.unwrap();
            })
            .await
            .unwrap();
        }
    }
}
