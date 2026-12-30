//! The gateway's compact ML-DSA-87 JWS profile (RFC 7515 and RFC 9964).
use crate::{CryptoError, default_context};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rustls::pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::sync::Arc;
use x509_parser::{prelude::FromDer, x509::SubjectPublicKeyInfo};

pub const ALGORITHM: &str = "ML-DSA-87";
const PUBLIC_KEY_BYTES: usize = 2592;
const SIGNATURE_BYTES: usize = 4627;

/// Session refresh can reconstruct the exact signed successor after a restart.
pub trait TokenSigner: Send + Sync {
    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, CryptoError>;
    fn public_key(&self) -> Vec<u8>;
}

#[derive(Clone)]
pub struct SigningKey(Arc<dyn TokenSigner>);

impl SigningKey {
    pub fn from_pem(bytes: &[u8]) -> Result<Self, CryptoError> {
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(bytes)
            .map_err(|_| CryptoError::Operation)?;
        default_context()
            .backend()
            .gateway_token_signer(der.secret_pkcs8_der())
            .map(Self)
    }

    pub fn matches(&self, public: &PublicKey) -> bool {
        self.0.public_key() == public.0
    }

    pub fn encode<T: Serialize>(
        &self,
        typ: &str,
        kid: &str,
        claims: &T,
    ) -> Result<String, CryptoError> {
        let header = ProtectedHeader {
            alg: ALGORITHM.into(),
            typ: Some(typ.into()),
            kid: Some(kid.into()),
        };
        let header = serde_json::to_vec(&header).map_err(|_| CryptoError::Operation)?;
        let payload = serde_json::to_vec(claims).map_err(|_| CryptoError::Operation)?;
        let input = format!("{}.{}", B64.encode(header), B64.encode(payload));
        let signature = self.0.sign(input.as_bytes())?;
        Ok(format!("{input}.{}", B64.encode(signature)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    pub fn from_pem(bytes: &[u8]) -> Result<Self, CryptoError> {
        let block = pem::parse_many(bytes).map_err(|_| CryptoError::Operation)?;
        let [block] = block.as_slice() else {
            return Err(CryptoError::Operation);
        };
        if block.tag() != "PUBLIC KEY" {
            return Err(CryptoError::Operation);
        }
        let (tail, key) =
            SubjectPublicKeyInfo::from_der(block.contents()).map_err(|_| CryptoError::Operation)?;
        if !tail.is_empty()
            || key.algorithm.algorithm.to_id_string() != "2.16.840.1.101.3.4.3.19"
            || key.algorithm.parameters.is_some()
            || key.subject_public_key.unused_bits != 0
            || key.subject_public_key.data.len() != PUBLIC_KEY_BYTES
        {
            return Err(CryptoError::Operation);
        }
        Ok(Self(key.subject_public_key.data.to_vec()))
    }

    /// Import the public parameter of a trusted RFC 9964 ML-DSA-87 JWK.
    pub fn from_encoded(value: &str) -> Result<Self, CryptoError> {
        if Some(value.len()) != base64::encoded_len(PUBLIC_KEY_BYTES, false) {
            return Err(CryptoError::Operation);
        }
        B64.decode(value)
            .map(Self)
            .map_err(|_| CryptoError::Operation)
    }

    pub fn encoded(&self) -> String {
        B64.encode(&self.0)
    }

    /// Authenticate the protected header and payload before decoding application claims.
    pub fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        typ: &str,
        kid: &str,
    ) -> Result<T, CryptoError> {
        let header = header(token)?;
        if header.alg != ALGORITHM
            || header.typ.as_deref() != Some(typ)
            || header.kid.as_deref() != Some(kid)
        {
            return Err(CryptoError::Authentication);
        }
        let (input, encoded_sig) = token.rsplit_once('.').ok_or(CryptoError::Authentication)?;
        let (_, payload) = input.split_once('.').ok_or(CryptoError::Authentication)?;
        if Some(encoded_sig.len()) != base64::encoded_len(SIGNATURE_BYTES, false)
            || payload.contains('.')
        {
            return Err(CryptoError::Authentication);
        }
        let signature = B64
            .decode(encoded_sig)
            .map_err(|_| CryptoError::Authentication)?;
        default_context()
            .backend()
            .verify_gateway_token(&self.0, input.as_bytes(), &signature)?;
        let claims = B64
            .decode(payload)
            .map_err(|_| CryptoError::Authentication)?;
        serde_json::from_slice(&claims).map_err(|_| CryptoError::Authentication)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedHeader {
    pub alg: String,
    pub typ: Option<String>,
    pub kid: Option<String>,
}

/// Read unverified header fields for key selection. Authorization requires signature verification.
pub fn header(token: &str) -> Result<ProtectedHeader, CryptoError> {
    let (encoded, _) = token.split_once('.').ok_or(CryptoError::Authentication)?;
    let json = B64
        .decode(encoded)
        .map_err(|_| CryptoError::Authentication)?;
    serde_json::from_slice(&json).map_err(|_| CryptoError::Authentication)
}

#[cfg(all(test, feature = "aws-lc"))]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn replay_after_key_reload_is_exact_and_binds_the_protected_input() {
        let pair = crate::pki::generate_keypair_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let pem = pair.serialize_pem().unwrap();
        let sign = |claims: &Value| {
            SigningKey::from_pem(pem.as_bytes())
                .unwrap()
                .encode("example+jwt", "a", claims)
                .unwrap()
        };
        let claims = json!({"nonce": 42});
        let token = sign(&claims);
        assert_eq!(sign(&claims), token);
        let key = PublicKey::from_pem(pair.public_key_pem().as_bytes()).unwrap();
        let key = PublicKey::from_encoded(&key.encoded()).unwrap();
        assert_eq!(
            key.verify::<Value>(&token, "example+jwt", "a").unwrap(),
            claims
        );
        let verify = |value: &str| key.verify::<Value>(value, "example+jwt", "a");
        let (input, sig) = token.rsplit_once('.').unwrap();
        let (header, payload) = input.split_once('.').unwrap();
        assert_eq!(B64.decode(sig).unwrap().len(), SIGNATURE_BYTES);
        let altered = B64.encode(br#"{"nonce":43}"#);
        assert!(verify(&format!("{header}.{altered}.{sig}")).is_err());
        for replacement in [
            json!({"alg":"EdDSA","typ":"example+jwt","kid":"a"}),
            json!({"alg":ALGORITHM,"typ":"example+jwt","kid":"a","crit":["other"]}),
        ] {
            let header = B64.encode(replacement.to_string());
            assert!(verify(&format!("{header}.{payload}.{sig}")).is_err());
        }
        assert!(key.verify::<Value>(&token, "other+jwt", "a").is_err());
        assert!(key.verify::<Value>(&token, "example+jwt", "b").is_err());
        assert!(verify(&format!("{input}.{sig}=")).is_err());
        assert!(verify(&format!("{input}.{}", &sig[..sig.len() - 1])).is_err());
        let classical = crate::pki::generate_jwt_keypair().unwrap();
        assert!(PublicKey::from_pem(classical.public_key_pem().as_bytes()).is_err());
        assert!(SigningKey::from_pem(classical.serialize_pem().unwrap().as_bytes()).is_err());
    }
}
