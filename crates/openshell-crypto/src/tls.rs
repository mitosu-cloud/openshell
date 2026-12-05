// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Rustls adapter. Explicit configurations use this provider. Library callers
//! may retain an embedder's process default; that default is not attested here.

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use std::sync::Arc;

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
) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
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
pub fn gateway_provider() -> Result<Arc<CryptoProvider>, rustls::Error> {
    let mut provider = (*configuration_provider()).clone();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    if provider.kx_groups.is_empty() {
        return Err(rustls::Error::General(
            "gateway TLS requires X25519MLKEM768".into(),
        ));
    }
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    if provider.cipher_suites.is_empty() {
        return Err(rustls::Error::General(
            "gateway TLS requires AES-256-GCM with SHA-384".into(),
        ));
    }
    let schemes = provider.signature_verification_algorithms.mapping;
    let index = schemes
        .iter()
        .position(|(scheme, _)| *scheme == rustls::SignatureScheme::ML_DSA_87)
        .ok_or_else(|| rustls::Error::General("gateway TLS requires ML-DSA-87".into()))?;
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: schemes[index].1,
        mapping: &schemes[index..=index],
    };
    Ok(Arc::new(provider))
}

/// Check the public key and signature algorithms of a managed gateway certificate.
pub fn check_gateway_certificate(der: &[u8]) -> Result<(), rustls::Error> {
    managed_certificate(der).map(|_| ())
}

/// A managed trust anchor must be authorized to issue certificates.
pub fn check_gateway_ca(der: &[u8]) -> Result<(), rustls::Error> {
    let cert = managed_certificate(der)?;
    if !cert.is_ca()
        || !cert
            .key_usage()
            .is_ok_and(|usage| usage.is_none_or(|usage| usage.value.key_cert_sign()))
    {
        return Err(rustls::Error::General(
            "expected a certificate-signing ML-DSA-87 CA".into(),
        ));
    }
    Ok(())
}

fn managed_certificate(
    der: &[u8],
) -> Result<x509_parser::certificate::X509Certificate<'_>, rustls::Error> {
    let invalid = || rustls::Error::General("expected an ML-DSA-87 gateway certificate".into());
    let (tail, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| invalid())?;
    let algorithm = &cert.public_key().algorithm;
    if !tail.is_empty()
        || algorithm.algorithm.to_id_string() != "2.16.840.1.101.3.4.3.19"
        || algorithm.parameters.is_some()
        || cert.signature_algorithm != *algorithm
        || cert.signature != *algorithm
    {
        return Err(invalid());
    }
    Ok(cert)
}

/// Client builder using the same provider as key loading and custom verifiers.
#[must_use]
pub fn client_builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    client_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Client builder preserving an explicit protocol-version policy.
#[must_use]
pub fn client_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(configuration_provider())
        .with_protocol_versions(versions)
        .expect("selected TLS provider must support the requested protocol versions")
}

/// Server builder using the selected configuration provider.
#[must_use]
pub fn server_builder() -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    server_builder_with_protocol_versions(rustls::DEFAULT_VERSIONS)
}

/// Server builder preserving an explicit protocol-version policy.
#[must_use]
pub fn server_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    rustls::ServerConfig::builder_with_provider(configuration_provider())
        .with_protocol_versions(versions)
        .expect("selected TLS provider must support the requested protocol versions")
}
