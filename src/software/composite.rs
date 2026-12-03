//! Composite ML-DSA signatures from
//! draft-ietf-jose-pq-composite-sigs-07 and RFC 10073.
//!
//! Component keys never become independently addressable `SoftwareKey`
//! values. They are decoded inside an operation and dropped immediately,
//! preserving the draft's requirement that a component key is not reused as
//! a standalone key or in another composite combination.

use crate::algorithm::{CompositeMlDsaVariant, MlDsaVariant};
use crate::backend::{require_supported, KeyAlgorithm, Operation};
use crate::error::{Error, Result};
use crate::key::{RustCryptoKey, SoftwareKey};
use zeroize::Zeroizing;

const COMPOSITE_SIGNATURE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const ML_DSA_SEED_LEN: usize = 32;
const P256_EC_PRIVATE_PREFIX: &[u8] = &[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
const P256_EC_PRIVATE_SUFFIX: &[u8] = &[
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];
const P384_EC_PRIVATE_PREFIX: &[u8] = &[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const P384_EC_PRIVATE_SUFFIX: &[u8] = &[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// Generate a fresh aggregate composite key.
///
/// Both component keys are generated for this composite key alone. The
/// returned public and private encodings are the aggregate serializations
/// required by RFC 10073 and draft-ietf-jose-pq-composite-sigs-07, not SPKI
/// or PKCS#8 documents.
pub fn generate_composite_ml_dsa(variant: CompositeMlDsaVariant) -> Result<SoftwareKey> {
    let key_algorithm = KeyAlgorithm::CompositeMlDsa(variant);
    require_supported(Operation::KeyImport(key_algorithm))?;

    let mut ml_dsa_seed = Zeroizing::new(vec![0u8; ML_DSA_SEED_LEN]);
    fill_secret(&mut ml_dsa_seed)?;

    let traditional_private = generate_traditional_private(variant)?;

    let mut private = Zeroizing::new(Vec::with_capacity(variant.private_key_len()));
    private.extend_from_slice(&ml_dsa_seed);
    private.extend_from_slice(&traditional_private);
    let public = derive_public(variant, &private)?;

    Ok(SoftwareKey::from_rustcrypto(
        RustCryptoKey::CompositeMlDsa {
            variant,
            private: Some(std::mem::take(&mut *private)),
            public,
        },
    ))
}

fn generate_traditional_private(variant: CompositeMlDsaVariant) -> Result<Zeroizing<Vec<u8>>> {
    match variant {
        CompositeMlDsaVariant::MlDsa44Es256 | CompositeMlDsaVariant::MlDsa65Es256 => {
            let mut scalar = Zeroizing::new(vec![0u8; 32]);
            loop {
                fill_secret(&mut scalar)?;
                if p256::ecdsa::SigningKey::from_slice(&scalar).is_ok() {
                    return Ok(encode_ec_private(
                        &scalar,
                        P256_EC_PRIVATE_PREFIX,
                        P256_EC_PRIVATE_SUFFIX,
                    ));
                }
            }
        }
        CompositeMlDsaVariant::MlDsa65Es384 | CompositeMlDsaVariant::MlDsa87Es384 => {
            let mut scalar = Zeroizing::new(vec![0u8; 48]);
            loop {
                fill_secret(&mut scalar)?;
                if p384::ecdsa::SigningKey::from_slice(&scalar).is_ok() {
                    return Ok(encode_ec_private(
                        &scalar,
                        P384_EC_PRIVATE_PREFIX,
                        P384_EC_PRIVATE_SUFFIX,
                    ));
                }
            }
        }
        CompositeMlDsaVariant::MlDsa44Ed25519 => {
            let mut private = Zeroizing::new(vec![0u8; 32]);
            fill_secret(&mut private)?;
            Ok(private)
        }
    }
}

fn encode_ec_private(scalar: &[u8], prefix: &[u8], suffix: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut encoded = Zeroizing::new(Vec::with_capacity(
        prefix.len() + scalar.len() + suffix.len(),
    ));
    encoded.extend_from_slice(prefix);
    encoded.extend_from_slice(scalar);
    encoded.extend_from_slice(suffix);
    encoded
}

fn fill_secret(output: &mut [u8]) -> Result<()> {
    getrandom::fill(output)
        .map_err(|error| Error::Crypto(format!("OS entropy draw failed: {error}")))
}

/// Validate aggregate RFC 10073 key material during import.
pub(crate) fn validate_import(
    variant: CompositeMlDsaVariant,
    private: Option<&[u8]>,
    public: &[u8],
) -> Result<()> {
    if public.len() != variant.public_key_len() {
        return Err(Error::Key(format!(
            "{} public key must be {} bytes, got {}",
            variant.name(),
            variant.public_key_len(),
            public.len()
        )));
    }
    validate_public(variant, public)?;

    if let Some(private) = private {
        if private.len() != variant.private_key_len() {
            return Err(Error::Key(format!(
                "{} private key must be {} bytes, got {}",
                variant.name(),
                variant.private_key_len(),
                private.len()
            )));
        }
        let derived = derive_public(variant, private)?;
        if derived != public {
            return Err(Error::Key(format!(
                "{} aggregate public key does not match the private key",
                variant.name()
            )));
        }
    }
    Ok(())
}

fn validate_public(variant: CompositeMlDsaVariant, public: &[u8]) -> Result<()> {
    let ml_len = variant.ml_dsa_public_key_len();
    let (ml_public, traditional_public) = public.split_at(ml_len);
    validate_ml_dsa_public(variant.ml_dsa_variant(), ml_public)?;
    validate_traditional_public(variant, traditional_public)
}

fn validate_ml_dsa_public(variant: MlDsaVariant, public: &[u8]) -> Result<()> {
    fn validate<P: ml_dsa::MlDsaParams>(public: &[u8]) -> Result<()> {
        ml_dsa::EncodedVerifyingKey::<P>::try_from(public)
            .map(|encoded| {
                let _ = ml_dsa::VerifyingKey::<P>::decode(&encoded);
            })
            .map_err(|_| Error::Key("invalid ML-DSA public-key length".into()))
    }

    match variant {
        MlDsaVariant::MlDsa44 => validate::<ml_dsa::MlDsa44>(public),
        MlDsaVariant::MlDsa65 => validate::<ml_dsa::MlDsa65>(public),
        MlDsaVariant::MlDsa87 => validate::<ml_dsa::MlDsa87>(public),
    }
}

fn validate_traditional_public(variant: CompositeMlDsaVariant, public: &[u8]) -> Result<()> {
    match variant {
        CompositeMlDsaVariant::MlDsa44Es256 | CompositeMlDsaVariant::MlDsa65Es256 => {
            validate_uncompressed_point(public, 65, "P-256")?;
            p256::ecdsa::VerifyingKey::from_sec1_bytes(public)
                .map(|_| ())
                .map_err(|error| Error::Key(format!("invalid P-256 public key: {error}")))
        }
        CompositeMlDsaVariant::MlDsa65Es384 | CompositeMlDsaVariant::MlDsa87Es384 => {
            validate_uncompressed_point(public, 97, "P-384")?;
            p384::ecdsa::VerifyingKey::from_sec1_bytes(public)
                .map(|_| ())
                .map_err(|error| Error::Key(format!("invalid P-384 public key: {error}")))
        }
        CompositeMlDsaVariant::MlDsa44Ed25519 => {
            let bytes: &[u8; 32] = public
                .try_into()
                .map_err(|_| Error::Key("Ed25519 public key must be 32 bytes".into()))?;
            ed25519_dalek::VerifyingKey::from_bytes(bytes)
                .map(|_| ())
                .map_err(|error| Error::Key(format!("invalid Ed25519 public key: {error}")))
        }
    }
}

fn validate_uncompressed_point(point: &[u8], expected_len: usize, curve: &str) -> Result<()> {
    if point.len() != expected_len {
        return Err(Error::Key(format!(
            "{curve} public key must be an {expected_len}-byte uncompressed point, got {} bytes",
            point.len()
        )));
    }
    if point.first() != Some(&0x04) {
        return Err(Error::Key(format!(
            "{curve} public key must use the 0x04 uncompressed-point prefix"
        )));
    }
    Ok(())
}

fn derive_public(variant: CompositeMlDsaVariant, private: &[u8]) -> Result<Vec<u8>> {
    if private.len() != variant.private_key_len() {
        return Err(Error::Key(format!(
            "{} private key must be {} bytes, got {}",
            variant.name(),
            variant.private_key_len(),
            private.len()
        )));
    }
    let (ml_dsa_seed, traditional_private) = private.split_at(ML_DSA_SEED_LEN);
    let mut public = Vec::with_capacity(variant.public_key_len());
    public.extend_from_slice(&derive_ml_dsa_public(
        variant.ml_dsa_variant(),
        ml_dsa_seed,
    )?);
    public.extend_from_slice(&derive_traditional_public(variant, traditional_private)?);
    Ok(public)
}

fn derive_ml_dsa_public(variant: MlDsaVariant, seed: &[u8]) -> Result<Vec<u8>> {
    fn derive<P: ml_dsa::MlDsaParams>(seed: &[u8]) -> Result<Vec<u8>> {
        let seed = ml_dsa::Seed::try_from(seed)
            .map_err(|_| Error::Key("ML-DSA seed must be 32 bytes".into()))?;
        Ok(ml_dsa::ExpandedSigningKey::<P>::from_seed(&seed)
            .verifying_key()
            .encode()
            .to_vec())
    }

    match variant {
        MlDsaVariant::MlDsa44 => derive::<ml_dsa::MlDsa44>(seed),
        MlDsaVariant::MlDsa65 => derive::<ml_dsa::MlDsa65>(seed),
        MlDsaVariant::MlDsa87 => derive::<ml_dsa::MlDsa87>(seed),
    }
}

fn derive_traditional_public(variant: CompositeMlDsaVariant, private: &[u8]) -> Result<Vec<u8>> {
    match variant {
        CompositeMlDsaVariant::MlDsa44Es256 | CompositeMlDsaVariant::MlDsa65Es256 => {
            let scalar = decode_ec_private(
                private,
                P256_EC_PRIVATE_PREFIX,
                P256_EC_PRIVATE_SUFFIX,
                "P-256",
                32,
            )?;
            let signing_key = p256::ecdsa::SigningKey::from_slice(scalar)
                .map_err(|error| Error::Key(format!("invalid P-256 private key: {error}")))?;
            Ok(signing_key
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec())
        }
        CompositeMlDsaVariant::MlDsa65Es384 | CompositeMlDsaVariant::MlDsa87Es384 => {
            let scalar = decode_ec_private(
                private,
                P384_EC_PRIVATE_PREFIX,
                P384_EC_PRIVATE_SUFFIX,
                "P-384",
                48,
            )?;
            let signing_key = p384::ecdsa::SigningKey::from_slice(scalar)
                .map_err(|error| Error::Key(format!("invalid P-384 private key: {error}")))?;
            Ok(signing_key
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec())
        }
        CompositeMlDsaVariant::MlDsa44Ed25519 => {
            let bytes: &[u8; 32] = private
                .try_into()
                .map_err(|_| Error::Key("Ed25519 private key must be 32 bytes".into()))?;
            Ok(ed25519_dalek::SigningKey::from_bytes(bytes)
                .verifying_key()
                .to_bytes()
                .to_vec())
        }
    }
}

fn decode_ec_private<'a>(
    encoded: &'a [u8],
    prefix: &[u8],
    suffix: &[u8],
    curve: &str,
    scalar_len: usize,
) -> Result<&'a [u8]> {
    if encoded.len() != prefix.len() + scalar_len + suffix.len()
        || !encoded.starts_with(prefix)
        || !encoded.ends_with(suffix)
    {
        return Err(Error::Key(format!(
            "{curve} private key must use the exact RFC 10073 ECPrivateKey encoding"
        )));
    }
    Ok(&encoded[prefix.len()..prefix.len() + scalar_len])
}

/// Sign using both components and return `ML-DSA signature || traditional
/// signature`.
pub(crate) fn sign(
    key: &RustCryptoKey,
    variant: CompositeMlDsaVariant,
    message: &[u8],
) -> Result<Vec<u8>> {
    let RustCryptoKey::CompositeMlDsa {
        variant: key_variant,
        private: Some(private),
        ..
    } = key
    else {
        return Err(Error::Key(format!(
            "{} aggregate private key required for signing",
            variant.name()
        )));
    };
    if *key_variant != variant {
        return Err(Error::Key(format!(
            "composite key is {}, but signature requires {}",
            key_variant.name(),
            variant.name()
        )));
    }

    let representative = message_representative(variant, message);
    let (ml_dsa_seed, traditional_private) = private.split_at(ML_DSA_SEED_LEN);
    let ml_signature = sign_ml_dsa(
        variant.ml_dsa_variant(),
        ml_dsa_seed,
        &representative,
        variant.label(),
    )?;
    let traditional_signature = sign_traditional(variant, traditional_private, &representative)?;

    let mut signature = Vec::with_capacity(variant.max_signature_len());
    signature.extend_from_slice(&ml_signature);
    signature.extend_from_slice(&traditional_signature);
    let (minimum, maximum) = variant.signature_len_bounds();
    debug_assert!((minimum..=maximum).contains(&signature.len()));
    Ok(signature)
}

fn sign_ml_dsa(
    variant: MlDsaVariant,
    seed: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    fn sign<P: ml_dsa::MlDsaParams>(
        seed: &[u8],
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>> {
        let seed = ml_dsa::Seed::try_from(seed)
            .map_err(|_| Error::Key("ML-DSA seed must be 32 bytes".into()))?;
        let signing_key = ml_dsa::ExpandedSigningKey::<P>::from_seed(&seed);
        signing_key
            .sign_randomized(message, context, &mut getrandom::SysRng)
            .map(|signature| signature.encode().to_vec())
            .map_err(|error| Error::Crypto(format!("ML-DSA sign failed: {error}")))
    }

    match variant {
        MlDsaVariant::MlDsa44 => sign::<ml_dsa::MlDsa44>(seed, message, context),
        MlDsaVariant::MlDsa65 => sign::<ml_dsa::MlDsa65>(seed, message, context),
        MlDsaVariant::MlDsa87 => sign::<ml_dsa::MlDsa87>(seed, message, context),
    }
}

fn sign_traditional(
    variant: CompositeMlDsaVariant,
    private: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    use signature::hazmat::PrehashSigner;

    match variant {
        CompositeMlDsaVariant::MlDsa44Es256 | CompositeMlDsaVariant::MlDsa65Es256 => {
            use sha2::Digest;
            let scalar = decode_ec_private(
                private,
                P256_EC_PRIVATE_PREFIX,
                P256_EC_PRIVATE_SUFFIX,
                "P-256",
                32,
            )?;
            let signing_key = p256::ecdsa::SigningKey::from_slice(scalar)
                .map_err(|error| Error::Key(format!("invalid P-256 private key: {error}")))?;
            let digest = sha2::Sha256::digest(message);
            let signature: p256::ecdsa::Signature = signing_key
                .sign_prehash(&digest)
                .map_err(|error| Error::Crypto(format!("ECDSA P-256 sign failed: {error}")))?;
            Ok(signature.to_der().as_bytes().to_vec())
        }
        CompositeMlDsaVariant::MlDsa65Es384 | CompositeMlDsaVariant::MlDsa87Es384 => {
            use sha2::Digest;
            let scalar = decode_ec_private(
                private,
                P384_EC_PRIVATE_PREFIX,
                P384_EC_PRIVATE_SUFFIX,
                "P-384",
                48,
            )?;
            let signing_key = p384::ecdsa::SigningKey::from_slice(scalar)
                .map_err(|error| Error::Key(format!("invalid P-384 private key: {error}")))?;
            let digest = sha2::Sha384::digest(message);
            let signature: p384::ecdsa::Signature = signing_key
                .sign_prehash(&digest)
                .map_err(|error| Error::Crypto(format!("ECDSA P-384 sign failed: {error}")))?;
            Ok(signature.to_der().as_bytes().to_vec())
        }
        CompositeMlDsaVariant::MlDsa44Ed25519 => {
            use ed25519_dalek::Signer;
            let bytes: &[u8; 32] = private
                .try_into()
                .map_err(|_| Error::Key("Ed25519 private key must be 32 bytes".into()))?;
            Ok(ed25519_dalek::SigningKey::from_bytes(bytes)
                .sign(message)
                .to_bytes()
                .to_vec())
        }
    }
}

/// Verify both component signatures. Malformed signature encodings are
/// reported as an invalid signature rather than an operation error.
pub(crate) fn verify(
    key: &RustCryptoKey,
    variant: CompositeMlDsaVariant,
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    let RustCryptoKey::CompositeMlDsa {
        variant: key_variant,
        public,
        ..
    } = key
    else {
        return Err(Error::Key(format!(
            "{} aggregate public key required for verification",
            variant.name()
        )));
    };
    if *key_variant != variant {
        return Err(Error::Key(format!(
            "composite key is {}, but verification requires {}",
            key_variant.name(),
            variant.name()
        )));
    }
    let (minimum, maximum) = variant.signature_len_bounds();
    if !(minimum..=maximum).contains(&signature.len()) {
        return Ok(false);
    }

    let (ml_signature, traditional_signature) = signature.split_at(variant.ml_dsa_signature_len());
    if !traditional_signature_is_canonical(variant, traditional_signature) {
        return Ok(false);
    }

    let representative = message_representative(variant, message);
    let (ml_public, traditional_public) = public.split_at(variant.ml_dsa_public_key_len());

    // Evaluate both components even if the first fails. Besides following the
    // draft literally, this avoids exposing which component rejected a
    // well-formed aggregate through an obvious short-circuit.
    let ml_valid = verify_ml_dsa(
        variant.ml_dsa_variant(),
        ml_public,
        &representative,
        variant.label(),
        ml_signature,
    );
    let traditional_valid = verify_traditional(
        variant,
        traditional_public,
        &representative,
        traditional_signature,
    );
    Ok(ml_valid && traditional_valid)
}

fn verify_ml_dsa(
    variant: MlDsaVariant,
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    fn verify<P: ml_dsa::MlDsaParams>(
        public: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        let Ok(public) = ml_dsa::EncodedVerifyingKey::<P>::try_from(public) else {
            return false;
        };
        let verifying_key = ml_dsa::VerifyingKey::<P>::decode(&public);
        let Ok(encoded_signature) = ml_dsa::EncodedSignature::<P>::try_from(signature) else {
            return false;
        };
        let Some(signature) = ml_dsa::Signature::<P>::decode(&encoded_signature) else {
            return false;
        };
        verifying_key.verify_with_context(message, context, &signature)
    }

    match variant {
        MlDsaVariant::MlDsa44 => verify::<ml_dsa::MlDsa44>(public, message, context, signature),
        MlDsaVariant::MlDsa65 => verify::<ml_dsa::MlDsa65>(public, message, context, signature),
        MlDsaVariant::MlDsa87 => verify::<ml_dsa::MlDsa87>(public, message, context, signature),
    }
}

fn verify_traditional(
    variant: CompositeMlDsaVariant,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    use signature::hazmat::PrehashVerifier;

    match variant {
        CompositeMlDsaVariant::MlDsa44Es256 | CompositeMlDsaVariant::MlDsa65Es256 => {
            use sha2::Digest;
            let Ok(verifying_key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public) else {
                return false;
            };
            let Ok(signature) = p256::ecdsa::Signature::from_der(signature) else {
                return false;
            };
            verifying_key
                .verify_prehash(&sha2::Sha256::digest(message), &signature)
                .is_ok()
        }
        CompositeMlDsaVariant::MlDsa65Es384 | CompositeMlDsaVariant::MlDsa87Es384 => {
            use sha2::Digest;
            let Ok(verifying_key) = p384::ecdsa::VerifyingKey::from_sec1_bytes(public) else {
                return false;
            };
            let Ok(signature) = p384::ecdsa::Signature::from_der(signature) else {
                return false;
            };
            verifying_key
                .verify_prehash(&sha2::Sha384::digest(message), &signature)
                .is_ok()
        }
        CompositeMlDsaVariant::MlDsa44Ed25519 => {
            let Ok(public) = <&[u8; 32]>::try_from(public) else {
                return false;
            };
            let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(public) else {
                return false;
            };
            let Ok(signature) = ed25519_dalek::Signature::from_slice(signature) else {
                return false;
            };
            verifying_key.verify_strict(message, &signature).is_ok()
        }
    }
}

fn traditional_signature_is_canonical(variant: CompositeMlDsaVariant, signature: &[u8]) -> bool {
    match variant {
        CompositeMlDsaVariant::MlDsa44Es256 | CompositeMlDsaVariant::MlDsa65Es256 => {
            let Ok(parsed) = p256::ecdsa::Signature::from_der(signature) else {
                return false;
            };
            parsed.to_der().as_bytes() == signature
        }
        CompositeMlDsaVariant::MlDsa65Es384 | CompositeMlDsaVariant::MlDsa87Es384 => {
            let Ok(parsed) = p384::ecdsa::Signature::from_der(signature) else {
                return false;
            };
            parsed.to_der().as_bytes() == signature
        }
        CompositeMlDsaVariant::MlDsa44Ed25519 => signature.len() == 64,
    }
}

/// Build the byte string signed by both component algorithms.
fn message_representative(variant: CompositeMlDsaVariant, message: &[u8]) -> Vec<u8> {
    use sha2::Digest;

    let prehash = match variant {
        CompositeMlDsaVariant::MlDsa44Es256 => sha2::Sha256::digest(message).to_vec(),
        CompositeMlDsaVariant::MlDsa65Es256
        | CompositeMlDsaVariant::MlDsa65Es384
        | CompositeMlDsaVariant::MlDsa87Es384
        | CompositeMlDsaVariant::MlDsa44Ed25519 => sha2::Sha512::digest(message).to_vec(),
    };

    let mut representative = Vec::with_capacity(
        COMPOSITE_SIGNATURE_PREFIX.len() + variant.label().len() + 1 + prehash.len(),
    );
    representative.extend_from_slice(COMPOSITE_SIGNATURE_PREFIX);
    representative.extend_from_slice(variant.label());
    representative.push(0);
    representative.extend_from_slice(&prehash);
    representative
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm::SignatureAlgorithm;
    use crate::software::sign::{SoftwareSigner, SoftwareVerifier};
    use crate::traits::{Signer, Verifier};

    #[test]
    fn draft07_metadata_is_exact() {
        let expected = [
            (
                CompositeMlDsaVariant::MlDsa44Es256,
                "ML-DSA-44-ES256",
                b"COMPSIG-MLDSA44-ECDSA-P256-SHA256".as_slice(),
                MlDsaVariant::MlDsa44,
                1_377,
                83,
                (2_428, 2_492),
            ),
            (
                CompositeMlDsaVariant::MlDsa65Es256,
                "ML-DSA-65-ES256",
                b"COMPSIG-MLDSA65-ECDSA-P256-SHA512".as_slice(),
                MlDsaVariant::MlDsa65,
                2_017,
                83,
                (3_317, 3_381),
            ),
            (
                CompositeMlDsaVariant::MlDsa65Es384,
                "ML-DSA-65-ES384",
                b"COMPSIG-MLDSA65-ECDSA-P384-SHA512".as_slice(),
                MlDsaVariant::MlDsa65,
                2_049,
                96,
                (3_317, 3_413),
            ),
            (
                CompositeMlDsaVariant::MlDsa87Es384,
                "ML-DSA-87-ES384",
                b"COMPSIG-MLDSA87-ECDSA-P384-SHA512".as_slice(),
                MlDsaVariant::MlDsa87,
                2_689,
                96,
                (4_635, 4_731),
            ),
            (
                CompositeMlDsaVariant::MlDsa44Ed25519,
                "ML-DSA-44-Ed25519",
                b"COMPSIG-MLDSA44-Ed25519-SHA512".as_slice(),
                MlDsaVariant::MlDsa44,
                1_344,
                64,
                (2_484, 2_484),
            ),
        ];
        for (variant, name, label, ml_dsa, public, private, signature_bounds) in expected {
            assert_eq!(variant.name(), name);
            assert_eq!(variant.label(), label);
            assert_eq!(variant.ml_dsa_variant(), ml_dsa);
            assert_eq!(variant.public_key_len(), public, "{}", variant.name());
            assert_eq!(variant.private_key_len(), private, "{}", variant.name());
            assert_eq!(
                variant.signature_len_bounds(),
                signature_bounds,
                "{}",
                variant.name()
            );
            assert_eq!(variant.max_signature_len(), signature_bounds.1);
        }
    }

    #[test]
    fn jose_draft_message_representatives_match_appendix_a() {
        let cases = [
            (
                CompositeMlDsaVariant::MlDsa44Es256,
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534134342d45434453412d503235362d53484132353600ba9670882b8315b4c583eafaeb079e0488fc557aba239ba5f9f562fea63fee52",
            ),
            (
                CompositeMlDsaVariant::MlDsa44Ed25519,
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534134342d456432353531392d53484135313200d23794746d85892c086d70a49905c7e9e4012755204e01da3af1d4d17743a448ec42685a47c8913bde2cf7eb4deb3e41aee03802d6bb889ebf61177aff41cbab",
            ),
            (
                CompositeMlDsaVariant::MlDsa65Es256,
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132003c0860140c9827362bea6ce409bad08c87f67b85daf9ed683ef2e6af2bc559a92ccaff26d3da9ee6b7cad46d1332f08ec2ca4b817ca5c27d3f260b73cf4325b4",
            ),
            (
                CompositeMlDsaVariant::MlDsa65Es384,
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503338342d534841353132003152f0f3015a53da1d13a562034a375f3f0137ddec8e160f319c3cb22d930665cbdc8329b71e7aedc3c123527f540734a3c1228aec72ed0ed261a60802bf8328",
            ),
            (
                CompositeMlDsaVariant::MlDsa87Es384,
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534138372d45434453412d503338342d53484135313200c6e74eec87cc66427e79b59b94d43773c7e5f186967e8be973ed9d3f56fdab8cc6037c003b066915d54565074e83ab2e4f2ef6a1921ca96231fe6a6b6b63b109",
            ),
        ];
        let messages = [
            b"eyJhbGciOiJNTC1EU0EtNDQtRVMyNTYiLCJraWQiOiJiSjhhQTdaSXNIWU5HYjRHVmFJeHVweUhMbUZOdVUxalRoeHFBWEswU2lvIn0.SXQncyBhIGRhbmdlcm91cyBidXNpbmVzcywgRnJvZG8sIGdvaW5nIG91dCB5b3VyIGRvb3Iu".as_slice(),
            b"eyJhbGciOiJNTC1EU0EtNDQtRWQyNTUxOSIsImtpZCI6IjVFVHp0eWFBUWt2ZmxobWpKNm10ZHdsV0ViM05yNHltY0RwTjhlWFE4aDQifQ.SXQncyBhIGRhbmdlcm91cyBidXNpbmVzcywgRnJvZG8sIGdvaW5nIG91dCB5b3VyIGRvb3Iu".as_slice(),
            b"eyJhbGciOiJNTC1EU0EtNjUtRVMyNTYiLCJraWQiOiJSS2NrWXBaRC1GajQ5NFE0dmFlTm1xNmMzbXFnX0VoTGtpVU9vNW1oTllFIn0.SXQncyBhIGRhbmdlcm91cyBidXNpbmVzcywgRnJvZG8sIGdvaW5nIG91dCB5b3VyIGRvb3Iu".as_slice(),
            b"eyJhbGciOiJNTC1EU0EtNjUtRVMzODQiLCJraWQiOiJxbW82ZFQ3cjZnSy1GUVE2dk5WbS0tSjJXeHlDM21oTnU0VTh5bjB3MzV3In0.SXQncyBhIGRhbmdlcm91cyBidXNpbmVzcywgRnJvZG8sIGdvaW5nIG91dCB5b3VyIGRvb3Iu".as_slice(),
            b"eyJhbGciOiJNTC1EU0EtODctRVMzODQiLCJraWQiOiJ5SDdIemgtdjRqUU9jYThuNnZMdEZPRzMxbzBwVDJNRFpENUZ0dlE3UmVnIn0.SXQncyBhIGRhbmdlcm91cyBidXNpbmVzcywgRnJvZG8sIGdvaW5nIG91dCB5b3VyIGRvb3Iu".as_slice(),
        ];

        for ((variant, expected), message) in cases.into_iter().zip(messages) {
            assert_eq!(
                message_representative(variant, message),
                hex::decode(expected).expect("valid draft hex"),
                "{}",
                variant.name()
            );
        }
    }

    #[test]
    fn all_variants_generate_import_sign_and_verify() {
        std::thread::Builder::new()
            .name("composite-roundtrip".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                for variant in CompositeMlDsaVariant::ALL {
                    let key = generate_composite_ml_dsa(variant).expect("composite key generation");
                    assert_eq!(
                        key.algorithm(),
                        KeyAlgorithm::CompositeMlDsa(variant),
                        "{}",
                        variant.name()
                    );
                    let public = key
                        .export_composite_public()
                        .expect("aggregate public export");
                    let private = key
                        .export_composite_private()
                        .expect("aggregate private export");
                    assert_eq!(public.len(), variant.public_key_len());
                    assert_eq!(private.len(), variant.private_key_len());

                    let imported_private =
                        SoftwareKey::from_composite_ml_dsa(variant, Some(&private), &public)
                            .expect("aggregate private import");
                    let imported_public =
                        SoftwareKey::from_composite_ml_dsa(variant, None, &public)
                            .expect("aggregate public import");
                    assert!(!imported_public.has_private_key());

                    let algorithm = SignatureAlgorithm::CompositeMlDsa(variant);
                    let signer =
                        SoftwareSigner::new(algorithm, imported_private).expect("composite signer");
                    let verifier = SoftwareVerifier::new(algorithm, imported_public)
                        .expect("composite verifier");
                    let message = b"composite signatures require both components";
                    let signature = signer.sign(message).expect("composite sign");
                    let (minimum, maximum) = variant.signature_len_bounds();
                    assert!((minimum..=maximum).contains(&signature.len()));
                    assert!(
                        verifier
                            .verify(message, &signature)
                            .expect("composite verify"),
                        "{}",
                        variant.name()
                    );
                    assert!(
                        !verifier
                            .verify(b"different message", &signature)
                            .expect("wrong-message verify"),
                        "{}",
                        variant.name()
                    );

                    let mut bad_ml_dsa = signature.clone();
                    bad_ml_dsa[0] ^= 0x80;
                    assert!(
                        !verifier
                            .verify(message, &bad_ml_dsa)
                            .expect("mutated ML-DSA verify"),
                        "{} accepted a damaged ML-DSA component",
                        variant.name()
                    );

                    let mut bad_traditional = signature.clone();
                    *bad_traditional.last_mut().expect("non-empty signature") ^= 0x80;
                    assert!(
                        !verifier
                            .verify(message, &bad_traditional)
                            .expect("mutated traditional verify"),
                        "{} accepted a damaged traditional component",
                        variant.name()
                    );

                    assert!(!verifier
                        .verify(message, &signature[..signature.len() - 1])
                        .expect("truncated signature verify"));
                    let mut extended = signature;
                    extended.push(0);
                    assert!(!verifier
                        .verify(message, &extended)
                        .expect("extended signature verify"));
                }
            })
            .expect("spawn large-stack test thread")
            .join()
            .expect("composite roundtrip thread");
    }

    #[test]
    fn import_rejects_mismatched_and_malformed_aggregate_keys() {
        let variant = CompositeMlDsaVariant::MlDsa44Es256;
        let first = generate_composite_ml_dsa(variant).expect("first key");
        let second = generate_composite_ml_dsa(variant).expect("second key");
        let first_private = first.export_composite_private().expect("private");
        let second_public = second.export_composite_public().expect("public");

        let mismatch =
            SoftwareKey::from_composite_ml_dsa(variant, Some(&first_private), &second_public)
                .expect_err("mismatched aggregate key must fail");
        assert!(
            mismatch.to_string().contains("does not match"),
            "{mismatch}"
        );

        let short_public = &second_public[..second_public.len() - 1];
        assert!(SoftwareKey::from_composite_ml_dsa(variant, None, short_public).is_err());

        let mut invalid_point = second_public;
        let traditional_offset = variant.ml_dsa_public_key_len();
        invalid_point[traditional_offset..].fill(0);
        assert!(SoftwareKey::from_composite_ml_dsa(variant, None, &invalid_point).is_err());
    }

    #[test]
    fn ecdsa_private_keys_require_the_exact_draft07_encoding() {
        let cases = [
            (
                CompositeMlDsaVariant::MlDsa44Es256,
                P256_EC_PRIVATE_PREFIX,
                P256_EC_PRIVATE_SUFFIX,
                32,
            ),
            (
                CompositeMlDsaVariant::MlDsa65Es384,
                P384_EC_PRIVATE_PREFIX,
                P384_EC_PRIVATE_SUFFIX,
                48,
            ),
        ];

        for (variant, prefix, suffix, scalar_len) in cases {
            let key = generate_composite_ml_dsa(variant).expect("key generation");
            let private = key.export_composite_private().expect("private export");
            let encoded = &private[ML_DSA_SEED_LEN..];
            assert!(encoded.starts_with(prefix));
            assert!(encoded.ends_with(suffix));
            assert_eq!(encoded.len(), prefix.len() + scalar_len + suffix.len());

            let public = key.export_composite_public().expect("public export");
            let mut wrong_parameters = private.to_vec();
            *wrong_parameters.last_mut().expect("non-empty encoding") ^= 1;
            assert!(
                SoftwareKey::from_composite_ml_dsa(variant, Some(&wrong_parameters), &public,)
                    .is_err()
            );

            let raw_scalar = &encoded[prefix.len()..prefix.len() + scalar_len];
            let mut draft03_private = private[..ML_DSA_SEED_LEN].to_vec();
            draft03_private.extend_from_slice(raw_scalar);
            assert!(
                SoftwareKey::from_composite_ml_dsa(variant, Some(&draft03_private), &public,)
                    .is_err()
            );

            let mut zero_scalar = private.to_vec();
            zero_scalar
                [ML_DSA_SEED_LEN + prefix.len()..ML_DSA_SEED_LEN + prefix.len() + scalar_len]
                .fill(0);
            assert!(
                SoftwareKey::from_composite_ml_dsa(variant, Some(&zero_scalar), &public).is_err()
            );

            let mut out_of_range_scalar = private.to_vec();
            out_of_range_scalar
                [ML_DSA_SEED_LEN + prefix.len()..ML_DSA_SEED_LEN + prefix.len() + scalar_len]
                .fill(0xff);
            assert!(SoftwareKey::from_composite_ml_dsa(
                variant,
                Some(&out_of_range_scalar),
                &public,
            )
            .is_err());

            let mut with_public_field = private.to_vec();
            with_public_field.extend_from_slice(&[0xa1, 0x03, 0x03, 0x01, 0x00]);
            assert!(
                SoftwareKey::from_composite_ml_dsa(variant, Some(&with_public_field), &public,)
                    .is_err()
            );
        }
    }

    #[test]
    fn ecdsa_public_keys_require_uncompressed_points() {
        for variant in [
            CompositeMlDsaVariant::MlDsa44Es256,
            CompositeMlDsaVariant::MlDsa65Es384,
        ] {
            let key = generate_composite_ml_dsa(variant).expect("key generation");
            let public = key.export_composite_public().expect("public export");
            let offset = variant.ml_dsa_public_key_len();
            assert_eq!(public[offset], 0x04);

            let mut missing_prefix = public.clone();
            missing_prefix[offset] = 0x05;
            assert!(SoftwareKey::from_composite_ml_dsa(variant, None, &missing_prefix).is_err());

            let mut draft03_public = public[..offset].to_vec();
            draft03_public.extend_from_slice(&public[offset + 1..]);
            assert!(SoftwareKey::from_composite_ml_dsa(variant, None, &draft03_public).is_err());

            let mut compressed = public[..offset].to_vec();
            compressed.push(0x02);
            compressed.extend_from_slice(&public[offset + 1..offset + 33]);
            assert!(SoftwareKey::from_composite_ml_dsa(variant, None, &compressed).is_err());
        }
    }

    #[test]
    fn ecdsa_signatures_require_one_complete_canonical_der_value() {
        let valid = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        let valid_sign_padded = [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01];
        let malformed: &[&[u8]] = &[
            &[],
            &[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            &[0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            &[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01],
            &[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01],
            &[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01],
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x03, 0x01, 0x01],
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01],
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00],
        ];

        for (variant, scalar_len) in [
            (CompositeMlDsaVariant::MlDsa44Es256, 32usize),
            (CompositeMlDsaVariant::MlDsa65Es384, 48usize),
        ] {
            assert!(traditional_signature_is_canonical(variant, &valid));
            assert!(traditional_signature_is_canonical(
                variant,
                &valid_sign_padded
            ));
            for signature in malformed {
                assert!(
                    !traditional_signature_is_canonical(variant, signature),
                    "{} accepted {}",
                    variant.name(),
                    hex::encode(signature)
                );
            }

            let mut overlong = vec![0x30, (scalar_len + 6) as u8, 0x02, (scalar_len + 1) as u8];
            overlong.extend(std::iter::repeat_n(1, scalar_len + 1));
            overlong.extend_from_slice(&[0x02, 0x01, 0x01]);
            assert!(!traditional_signature_is_canonical(variant, &overlong));
        }
    }

    #[test]
    fn draft03_raw_ecdsa_signature_is_rejected() {
        let variant = CompositeMlDsaVariant::MlDsa44Es256;
        let key = generate_composite_ml_dsa(variant).expect("key generation");
        let verifier = SoftwareVerifier::new(SignatureAlgorithm::CompositeMlDsa(variant), key)
            .expect("verifier");
        let raw_draft03 = vec![0u8; variant.ml_dsa_signature_len() + 64];
        assert!(!verifier
            .verify(b"message", &raw_draft03)
            .expect("malformed signature is invalid"));
    }

    #[test]
    fn composite_keys_cannot_cross_variant_boundaries() {
        let key =
            generate_composite_ml_dsa(CompositeMlDsaVariant::MlDsa44Es256).expect("key generation");
        let wrong_algorithm =
            SignatureAlgorithm::CompositeMlDsa(CompositeMlDsaVariant::MlDsa65Es256);
        assert!(SoftwareSigner::new(wrong_algorithm, key.clone()).is_err());
        assert!(SoftwareVerifier::new(wrong_algorithm, key).is_err());
    }

    #[test]
    fn composite_rejects_caller_provided_pq_context() {
        let variant = CompositeMlDsaVariant::MlDsa44Ed25519;
        let key = generate_composite_ml_dsa(variant).expect("key generation");
        let error = match SoftwareSigner::new_with_pq_context(
            SignatureAlgorithm::CompositeMlDsa(variant),
            key,
            b"application-context",
        ) {
            Ok(_) => panic!("composite application context must be empty"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("does not accept a context"),
            "{error}"
        );
    }
}
