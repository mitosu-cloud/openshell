// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use openshell_crypto::pki::KeyPair;
use rustls::pki_types::CertificateDer;

use crate::jwt::{JwtKeyMaterial, generate_jwt_key};
use miette::{IntoDiagnostic, Result, WrapErr};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, KeyUsagePurpose, SanType, string::Ia5String,
};
use std::net::IpAddr;

/// All PEM-encoded materials produced by [`generate_pki`].
#[allow(clippy::struct_field_names)]
pub struct PkiBundle {
    pub ca_cert_pem: String,
    #[allow(dead_code)]
    pub ca_key_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    /// PKCS#8 PEM Ed25519 private key for minting per-sandbox JWTs.
    pub jwt_signing_key_pem: String,
    /// SPKI PEM Ed25519 public key, paired with `jwt_signing_key_pem`.
    pub jwt_public_key_pem: String,
    /// Stable identifier embedded in the `kid` header of every minted JWT.
    pub jwt_key_id: String,
}

/// Default SANs always included on the server certificate.
///
/// Covers the host aliases used by every supported runtime: Kubernetes service DNS,
/// `host.docker.internal` for Docker Desktop and rootless Docker on Linux,
/// and `host.containers.internal` for Podman containers reaching their host.
pub const DEFAULT_SERVER_SANS: &[&str] = &[
    "openshell",
    "openshell.openshell.svc",
    "openshell.openshell.svc.cluster.local",
    "localhost",
    "openshell.localhost",
    "*.openshell.localhost",
    "host.docker.internal",
    "host.containers.internal",
    "127.0.0.1",
    "::1",
];

/// Generate a complete PKI bundle: CA, server cert, and client cert.
///
/// `extra_sans` are additional Subject Alternative Names to add to the server
/// certificate (e.g. the remote host's IP or hostname for remote deployments).
///
/// Certificate validity uses the `rcgen` defaults (1975–4096), which effectively
/// never expire. This is appropriate for an internal dev-cluster PKI where certs
/// are ephemeral to the cluster's lifetime.
pub fn generate_pki(extra_sans: &[String]) -> Result<PkiBundle> {
    // --- CA ---
    let ca_key = openshell_crypto::pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87)
        .into_diagnostic()
        .wrap_err("failed to generate CA key")?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())
        .into_diagnostic()
        .wrap_err("failed to create CA params")?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::OrganizationName, "openshell");
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "openshell-ca");

    let ca_cert = openshell_crypto::pki::self_signed(ca_params, &ca_key)
        .into_diagnostic()
        .wrap_err("failed to self-sign CA certificate")?;

    // --- Server cert ---
    let server_key = openshell_crypto::pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87)
        .into_diagnostic()
        .wrap_err("failed to generate server key")?;
    let server_sans = build_server_sans(extra_sans);
    let mut server_params = CertificateParams::new(Vec::<String>::new())
        .into_diagnostic()
        .wrap_err("failed to create server cert params")?;
    server_params.subject_alt_names = server_sans;
    server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.use_authority_key_identifier_extension = true;
    server_params
        .distinguished_name
        .push(DnType::CommonName, "openshell-server");

    let server_cert =
        openshell_crypto::pki::signed_by(server_params, &server_key, &ca_cert, &ca_key)
            .into_diagnostic()
            .wrap_err("failed to sign server certificate")?;

    let ca_cert_pem = ca_cert.pem();
    let ca_key_pem = ca_key.serialize_pem().into_diagnostic()?;
    let (client_cert_pem, client_key_pem) =
        issue_client("openshell-client", &ca_cert.into_issuer(ca_key))?;

    // --- JWT signing key (Ed25519, used to mint per-sandbox identity tokens) ---
    let JwtKeyMaterial {
        signing_key_pem: jwt_signing_key_pem,
        public_key_pem: jwt_public_key_pem,
        kid: jwt_key_id,
    } = generate_jwt_key().wrap_err("failed to generate JWT signing key")?;

    Ok(PkiBundle {
        ca_cert_pem,
        ca_key_pem,
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem().into_diagnostic()?,
        client_cert_pem,
        client_key_pem,
        jwt_signing_key_pem,
        jwt_public_key_pem,
        jwt_key_id,
    })
}

fn issue_client(name: &str, issuer: &rcgen::Issuer<'_, KeyPair>) -> Result<(String, String)> {
    let key =
        openshell_crypto::pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).into_diagnostic()?;
    let mut params = CertificateParams::new(Vec::<String>::new()).into_diagnostic()?;
    params.use_authority_key_identifier_extension = true;
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.distinguished_name.push(DnType::CommonName, name);
    params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, "openshell-user");
    let cert = openshell_crypto::pki::signed_by_issuer(params, &key, issuer).into_diagnostic()?;
    Ok((cert.pem(), key.serialize_pem().into_diagnostic()?))
}

fn load_identity(
    cert_pem: &str,
    key_pem: &str,
    ca: bool,
) -> Result<(CertificateDer<'static>, KeyPair)> {
    use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};
    let (tail, block) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|_| miette::miette!("invalid gateway certificate PEM"))?;
    miette::ensure!(
        block.label == "CERTIFICATE" && tail.iter().all(u8::is_ascii_whitespace),
        "expected one gateway certificate"
    );
    let (tail, cert) = parse_x509_certificate(&block.contents)
        .map_err(|_| miette::miette!("invalid gateway certificate DER"))?;
    let key = KeyPair::from_pem(key_pem).into_diagnostic()?;
    let algorithm = &cert.public_key().algorithm;
    miette::ensure!(
        tail.is_empty()
            && cert.is_ca() == ca
            && cert.validity().is_valid()
            && key.algorithm() == &rcgen::PKCS_ML_DSA_87
            && key.public_key_der() == cert.public_key().raw
            && cert.signature_algorithm == *algorithm
            && cert.signature == *algorithm,
        "expected a current ML-DSA-87 gateway certificate and matching key"
    );
    Ok((CertificateDer::from(block.contents), key))
}

/// Issue a distinct native CLI credential from the gateway's persisted authority.
pub fn issue_cli_certificate(ca_pem: &str, ca_key_pem: &str) -> Result<(String, String)> {
    let (der, key) = load_identity(ca_pem, ca_key_pem, true)?;
    let issuer = openshell_crypto::pki::issuer_from_der(&der, key).into_diagnostic()?;
    issue_client("openshell-cli", &issuer)
}

/// Verify both persisted TLS identities against their local authority before gateway startup.
pub fn validate_gateway_tls(
    ca: (&str, &str),
    server: (&str, &str),
    client: (&str, &str),
) -> Result<()> {
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::pki_types::UnixTime;
    use std::sync::Arc;

    let (ca, ca_key) = load_identity(ca.0, ca.1, true)?;
    let (server, server_key) = load_identity(server.0, server.1, false)?;
    let (client, client_key) = load_identity(client.0, client.1, false)?;
    let keys = [
        ca_key.public_key_der(),
        server_key.public_key_der(),
        client_key.public_key_der(),
    ];
    miette::ensure!(
        keys[0] != keys[1] && keys[0] != keys[2] && keys[1] != keys[2],
        "gateway TLS roles require distinct keys"
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca).into_diagnostic()?;
    let roots = Arc::new(roots);
    let provider = openshell_crypto::tls::configuration_provider();
    let now = UnixTime::now();
    rustls::client::WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
        .build()
        .into_diagnostic()?
        .verify_server_cert(
            &server,
            &[],
            &"localhost".try_into().into_diagnostic()?,
            &[],
            now,
        )
        .into_diagnostic()?;
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider)
        .build()
        .into_diagnostic()?
        .verify_client_cert(&client, &[], now)
        .into_diagnostic()?;
    Ok(())
}

/// Build the SAN list for the server certificate from defaults + extras.
fn build_server_sans(extra_sans: &[String]) -> Vec<SanType> {
    let mut sans = Vec::new();

    for s in DEFAULT_SERVER_SANS {
        add_san(&mut sans, s);
    }
    for s in extra_sans {
        add_san(&mut sans, s);
    }

    sans
}

/// Add a SAN, automatically choosing `IpAddress` or `DnsName` based on the value.
fn add_san(sans: &mut Vec<SanType>, value: &str) {
    if let Ok(ip) = value.parse::<IpAddr>() {
        sans.push(SanType::IpAddress(ip));
    } else if let Ok(dns) = Ia5String::try_from(value) {
        sans.push(SanType::DnsName(dns));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_pki_produces_valid_pem() {
        let bundle = generate_pki(&["10.0.0.1".to_string(), "myhost.example.com".to_string()])
            .expect("generate_pki failed");

        // All PEM strings should be non-empty and contain PEM markers
        assert!(bundle.ca_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.ca_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(bundle.server_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.server_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(bundle.client_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.client_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(bundle.jwt_signing_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(bundle.jwt_public_key_pem.contains("BEGIN PUBLIC KEY"));
        assert_eq!(bundle.jwt_key_id.len(), 32, "kid is 16 bytes hex-encoded");
    }

    #[test]
    fn gateway_tls_checks_persisted_roles_and_issuer() {
        let first = generate_pki(&[]).unwrap();
        let other = generate_pki(&[]).unwrap();
        let ca = (first.ca_cert_pem.as_str(), first.ca_key_pem.as_str());
        let server = (
            first.server_cert_pem.as_str(),
            first.server_key_pem.as_str(),
        );
        let client = (
            first.client_cert_pem.as_str(),
            first.client_key_pem.as_str(),
        );
        validate_gateway_tls(ca, server, client).unwrap();
        let (cli_cert, cli_key) = issue_cli_certificate(ca.0, ca.1).unwrap();
        validate_gateway_tls(ca, server, (&cli_cert, &cli_key)).unwrap();
        assert!(validate_gateway_tls(ca, client, server).is_err());
        assert!(validate_gateway_tls(ca, server, (client.0, server.1)).is_err());
        assert!(
            validate_gateway_tls(ca, server, (&other.client_cert_pem, &other.client_key_pem))
                .is_err()
        );
        assert!(issue_cli_certificate(ca.0, &other.ca_key_pem).is_err());
        let classical =
            openshell_crypto::pki::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        assert!(
            load_identity(
                &classical.cert.pem(),
                &classical.key_pair.serialize_pem().unwrap(),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn generate_pki_no_extra_sans() {
        let bundle = generate_pki(&[]).expect("generate_pki failed");
        assert!(bundle.server_cert_pem.contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn generate_pki_emits_strict_verifier_extensions() {
        use x509_parser::pem::parse_x509_pem;
        use x509_parser::prelude::{FromDer, ParsedExtension, X509Certificate};

        let bundle = generate_pki(&[]).expect("generate_pki failed");
        let parse = |pem: &str| -> Vec<u8> {
            parse_x509_pem(pem.as_bytes())
                .expect("valid PEM")
                .1
                .contents
        };
        let ca_der = parse(&bundle.ca_cert_pem);
        let ca = X509Certificate::from_der(&ca_der).expect("valid CA cert").1;
        let ca_key_usage = ca
            .key_usage()
            .expect("readable key usage")
            .expect("CA has a key usage extension");
        assert!(ca_key_usage.value.key_cert_sign());
        assert!(ca_key_usage.value.crl_sign());
        let ca_ski = ca
            .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
            .expect("readable SKI")
            .expect("CA has a Subject Key Identifier");

        for (name, pem) in [
            ("server", &bundle.server_cert_pem),
            ("client", &bundle.client_cert_pem),
        ] {
            let der = parse(pem);
            let cert = X509Certificate::from_der(&der).expect("valid leaf cert").1;
            let aki = cert
                .get_extension_unique(
                    &x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER,
                )
                .expect("readable AKI")
                .unwrap_or_else(|| panic!("{name} cert has no Authority Key Identifier"));
            let (
                ParsedExtension::AuthorityKeyIdentifier(aki),
                ParsedExtension::SubjectKeyIdentifier(ski),
            ) = (aki.parsed_extension(), ca_ski.parsed_extension())
            else {
                panic!("{name}: unexpected extension shapes");
            };
            let key_id = aki
                .key_identifier
                .as_ref()
                .unwrap_or_else(|| panic!("{name} AKI has no key identifier"));
            assert_eq!(key_id.0, ski.0, "{name} AKI must match the CA SKI");
        }
    }

    #[test]
    fn build_server_sans_includes_defaults_and_extras() {
        let extras = vec!["192.168.1.100".to_string(), "remote.host".to_string()];
        let sans = build_server_sans(&extras);

        // Should have all default SANs + 2 extras
        assert_eq!(sans.len(), DEFAULT_SERVER_SANS.len() + 2);
    }

    #[test]
    fn default_server_sans_include_local_container_hostnames() {
        assert!(DEFAULT_SERVER_SANS.contains(&"host.docker.internal"));
        assert!(DEFAULT_SERVER_SANS.contains(&"host.containers.internal"));
        assert!(DEFAULT_SERVER_SANS.contains(&"127.0.0.1"));
        assert!(DEFAULT_SERVER_SANS.contains(&"::1"));
    }
}
