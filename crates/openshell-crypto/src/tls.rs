// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Rustls adapter. Explicit configurations use this provider. Library callers
//! may retain an embedder's process default; that default is not attested here.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{VerifierBuilderError, WantsClientCert, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, ConfigBuilder, DigitallySignedStruct, DistinguishedName, Error,
    RootCertStore, SignatureScheme, WantsVerifier,
};
use std::sync::Arc;
use x509_parser::asn1_rs::{Any, FromDer};

/// Construct the application's TLS provider without changing the process default.
#[must_use]
pub fn provider() -> CryptoProvider {
    crate::default_context().backend().tls_provider()
}

/// Ensure a provider is available, preserving a host application's existing choice.
///
/// Returns the actual installed provider, including when another thread wins the
/// installation race. Callers must not infer backend identity from this operation.
pub fn ensure_default_provider() -> &'static Arc<CryptoProvider> {
    if CryptoProvider::get_default().is_none() {
        let _ = provider().install_default();
    }
    CryptoProvider::get_default().expect("a crypto provider was installed")
}

/// Verification algorithms for custom TLS certificate verifiers.
#[must_use]
pub fn signature_verification_algorithms() -> WebPkiSupportedAlgorithms {
    configuration_provider().signature_verification_algorithms
}

/// Load a TLS signing key through the selected provider's key adapter.
pub fn any_supported_signing_key(
    key: &rustls::pki_types::PrivateKeyDer<'_>,
) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
    configuration_provider()
        .key_provider
        .load_private_key(key.clone_key())
}

/// Provider for `OpenShell` configurations.
///
/// An explicitly selected context
/// wins even if a dependency initialized Rustls first. Otherwise retain an
/// embedder's installed provider, preserving the existing library contract.
#[must_use]
pub fn configuration_provider() -> Arc<CryptoProvider> {
    if crate::explicitly_selected() {
        Arc::new(provider())
    } else {
        ensure_default_provider().clone()
    }
}

/// Require the managed gateway's hybrid group, record cipher and signature scheme.
pub fn gateway_provider() -> Result<Arc<CryptoProvider>, Error> {
    let mut provider = (*configuration_provider()).clone();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    if provider.kx_groups.is_empty() {
        return Err(Error::General("gateway TLS requires X25519MLKEM768".into()));
    }
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    if provider.cipher_suites.is_empty() {
        return Err(Error::General(
            "gateway TLS requires AES-256-GCM with SHA-384".into(),
        ));
    }
    let schemes = provider.signature_verification_algorithms.mapping;
    let index = schemes
        .iter()
        .position(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_87)
        .ok_or_else(|| Error::General("gateway TLS requires ML-DSA-87".into()))?;
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: schemes[index].1,
        mapping: &schemes[index..=index],
    };
    Ok(Arc::new(provider))
}

/// Check the certificates presented by a server before verifying its trust path.
pub fn with_gateway_server_roots(
    builder: ConfigBuilder<ClientConfig, WantsVerifier>,
    roots: RootCertStore,
) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, VerifierBuilderError> {
    let roots = Arc::new(roots);
    let verifier = WebPkiServerVerifier::builder_with_provider(
        roots.clone(),
        builder.crypto_provider().clone(),
    )
    .build()?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(GatewayServerVerifier { verifier, roots })))
}

/// Check the managed certificate profile and client authority keys.
#[must_use]
pub fn with_gateway_client_chain(
    verifier: Arc<dyn ClientCertVerifier>,
    roots: Arc<RootCertStore>,
) -> Arc<dyn ClientCertVerifier> {
    Arc::new(GatewayClientVerifier { verifier, roots })
}

/// Validate a locally configured gateway or sandbox identity before using its key.
pub fn check_gateway_identity(
    certificates: &[CertificateDer<'_>],
    roots: Option<&RootCertStore>,
) -> Result<(), Error> {
    let (leaf, intermediates) = certificates
        .split_first()
        .ok_or_else(invalid_gateway_identity)?;
    verify_gateway_chain(leaf, intermediates, roots)
}

fn invalid_gateway_identity() -> Error {
    Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}

fn verify_gateway_chain(
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    roots: Option<&RootCertStore>,
) -> Result<(), Error> {
    let leaf = managed_certificate(leaf).map_err(|_| invalid_gateway_identity())?;
    let public_key = leaf.public_key().raw;
    if leaf.is_ca() {
        return Err(invalid_gateway_identity());
    }
    for certificate in intermediates {
        let issuer = managed_certificate(certificate).map_err(|_| invalid_gateway_identity())?;
        if issuer.public_key().raw == public_key {
            return Err(invalid_gateway_identity());
        }
    }
    // Rustls stores the DER sequence contents for each trust anchor's public key.
    let (_, leaf_key) = Any::from_der(public_key).map_err(|_| invalid_gateway_identity())?;
    if roots
        .into_iter()
        .flat_map(|store| &store.roots)
        .any(|root| root.subject_public_key_info.as_ref() == leaf_key.data)
    {
        return Err(invalid_gateway_identity());
    }
    Ok(())
}

#[derive(Debug)]
struct GatewayServerVerifier {
    verifier: Arc<WebPkiServerVerifier>,
    roots: Arc<RootCertStore>,
}

impl ServerCertVerifier for GatewayServerVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        verify_gateway_chain(leaf, intermediates, Some(&self.roots))?;
        self.verifier
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct GatewayClientVerifier {
    verifier: Arc<dyn ClientCertVerifier>,
    roots: Arc<RootCertStore>,
}

impl ClientCertVerifier for GatewayClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.verifier.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.verifier.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.verifier.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        verify_gateway_chain(leaf, intermediates, Some(&self.roots))?;
        self.verifier.verify_client_cert(leaf, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

/// Check the public key and signature algorithms of a managed gateway certificate.
pub fn check_gateway_certificate(der: &[u8]) -> Result<(), Error> {
    managed_certificate(der).map(|_| ())
}

/// A managed trust anchor must be authorized to issue certificates.
pub fn check_gateway_ca(der: &[u8]) -> Result<(), Error> {
    let cert = managed_certificate(der)?;
    if !cert.is_ca()
        || !cert
            .key_usage()
            .is_ok_and(|usage| usage.is_none_or(|usage| usage.value.key_cert_sign()))
    {
        return Err(Error::General(
            "expected a certificate-signing ML-DSA-87 CA".into(),
        ));
    }
    Ok(())
}

fn managed_certificate(der: &[u8]) -> Result<x509_parser::certificate::X509Certificate<'_>, Error> {
    let invalid = || Error::General("expected an ML-DSA-87 gateway certificate".into());
    let (tail, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| invalid())?;
    let key = cert.public_key();
    let algorithm = &key.algorithm;
    if !tail.is_empty()
        || algorithm.algorithm.to_id_string() != "2.16.840.1.101.3.4.3.19"
        || algorithm.parameters.is_some()
        || key.subject_public_key.unused_bits != 0
        || key.subject_public_key.data.len() != 2592
        || cert.signature_algorithm != *algorithm
        || cert.signature != *algorithm
    {
        return Err(invalid());
    }
    Ok(cert)
}

/// Client builder using the same provider as key loading and custom verifiers.
#[must_use]
pub fn client_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    client_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Client builder preserving an explicit protocol-version policy.
#[must_use]
pub fn client_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(configuration_provider())
        .with_protocol_versions(versions)
        .expect("selected TLS provider must support the requested protocol versions")
}

/// Server builder using the selected configuration provider.
#[must_use]
pub fn server_builder() -> ConfigBuilder<rustls::ServerConfig, WantsVerifier> {
    server_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Server builder preserving an explicit protocol-version policy.
#[must_use]
pub fn server_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> ConfigBuilder<rustls::ServerConfig, WantsVerifier> {
    rustls::ServerConfig::builder_with_provider(configuration_provider())
        .with_protocol_versions(versions)
        .expect("selected TLS provider must support the requested protocol versions")
}
