//! The pooled PKCS#11 signer: session failover for HSM cluster deployments.
//!
//! [`PooledPkcs11Signer`] holds the provider and login material instead of a
//! live session, so a dead session (an HSM cluster node failing over, a
//! network partition, a token reset) is recoverable: the next `sign()`
//! re-opens the session against a surviving member of the cluster, re-finds
//! the key handle, and proceeds. Session-class failures (transport loss,
//! session-handle invalidation) transition the state to [`PoolState::Dead`];
//! key/mechanism errors do not — retrying a wrong mechanism or a missing key
//! would just fail again.

use std::sync::Mutex;

use cryptoki::error::Error as CrError;
use zeroize::Zeroizing;

use crate::algorithm::SignatureAlgorithm;
use crate::error::{Error, Result};
use crate::pkcs11::{
    prepare_sign_data, signature_mechanism, validate_ecdsa_signature_len, validate_key_curve,
    Pkcs11Provider, Pkcs11Session,
};
use crate::Signer;

/// The pooled signer's state: a live session, or the mark that the last
/// session died and the next `sign()` must reopen. `Dead` does NOT hold the
/// error — the caller already saw it.
enum PoolState {
    /// The live session and the key handle found on it.
    Live {
        session: Pkcs11Session,
        key_handle: cryptoki::object::ObjectHandle,
    },
    /// The session died: reopen on next use.
    Dead,
}

/// A PKCS#11 signer that survives the death of its session.
///
/// Unlike [`Pkcs11Signer`](super::Pkcs11Signer), which holds one
/// `Arc<Mutex<Session>>` and is poisoned permanently when the session dies,
/// the pooled signer holds the provider (module + slot binding + login
/// material) and rebuilds the session on demand. The bounded retry: at most
/// one reopen per `sign()` call — a persistently dead backend surfaces the
/// reopen error, not a tight retry loop.
///
/// The strict, fixed-session behavior remains available through
/// [`Pkcs11Signer::new`](super::Pkcs11Signer::new) for deployments whose
/// policy requires a stable session handle.
pub struct PooledPkcs11Signer {
    provider: Pkcs11Provider,
    /// The login PIN: retained because reopening requires re-login.
    /// Zeroized on drop.
    pin: Zeroizing<Vec<u8>>,
    key_label: String,
    algorithm: SignatureAlgorithm,
    state: Mutex<PoolState>,
}

impl PooledPkcs11Signer {
    /// Create a pooled signer that signs with the private key identified by
    /// `key_label` on the token this provider is bound to. The first session
    /// opens eagerly so construction fails on a mislabelled key or a wrong
    /// curve before the signer reaches production traffic.
    pub fn new(
        provider: Pkcs11Provider,
        pin: impl Into<Vec<u8>>,
        key_label: &str,
        algorithm: SignatureAlgorithm,
    ) -> Result<Self> {
        let pin = Zeroizing::new(pin.into());
        let (session, key_handle) = open_and_find(&provider, &pin, key_label, algorithm)?;
        Ok(Self {
            provider,
            pin,
            key_label: key_label.to_owned(),
            algorithm,
            state: Mutex::new(PoolState::Live { session, key_handle }),
        })
    }

    fn sign_inner(&self, data: &[u8]) -> Result<Vec<u8>> {
        crate::backend::require_fips_approved(crate::backend::Operation::Sign(
            self.algorithm,
        ))?;
        let mechanism = signature_mechanism(
            &self.algorithm,
            crate::backend::Operation::Sign(self.algorithm),
        )?;
        let sign_data = prepare_sign_data(&self.algorithm, data)?;

        // The borrow structure: the live-session attempt and the reopen are
        // two separate lock acquisitions — the guard is dropped between them
        // so the reopen can run without holding the pool lock over the
        // provider's session machinery.
        let mut reopened = false;
        loop {
            // Phase one: attempt the signature on the current state.
            let attempt = {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|e| Error::Pkcs11(format!("pool lock poisoned: {e}")))?;
                // The outcome computation and the state transition are
                // separate: Rust's borrow checker rejects writing through
                // `guard` while a `&mut` derived from it is live, so the
                // decision is computed first, the transition second.
                enum Step {
                    Done(Result<Vec<u8>>),
                    SessionDied,
                    Reopen,
                }
                let step = match &mut *guard {
                    PoolState::Live { session, key_handle } => {
                        let inner = session.session();
                        let locked = inner.lock().map_err(|e| {
                            Error::Pkcs11(format!("session lock poisoned: {e}"))
                        })?;
                        match locked.sign(&mechanism, *key_handle, &sign_data) {
                            Ok(signature) => Step::Done(Ok(signature)),
                            Err(e) if is_session_class_error(&e) && !reopened => {
                                reopened = true;
                                Step::SessionDied
                            }
                            Err(e) => {
                                Step::Done(Err(Error::Pkcs11(format!("C_Sign failed: {e}"))))
                            }
                        }
                    }
                    PoolState::Dead => Step::Reopen,
                };
                if matches!(step, Step::SessionDied) {
                    *guard = PoolState::Dead;
                }
                match step {
                    Step::Done(result) => Some(result),
                    // SessionDied falls through: the next loop iteration
                    // reopens (the arm above flips to Dead first).
                    _ => None,
                }
            };
            match attempt {
                Some(result) => return result,
                None => {}
            }
            // Phase two: reopen (the guard is released; this is the fix
            // for the borrow conflict — the reopen does not run under the
            // pool lock, so a slow reopen never stalls other signers).
            let (session, key_handle) = open_and_find(
                &self.provider,
                &self.pin,
                &self.key_label,
                self.algorithm,
            )?;
            {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|e| Error::Pkcs11(format!("pool lock poisoned: {e}")))?;
                *guard = PoolState::Live { session, key_handle };
            }
            // Loop: the next iteration signs on the freshly opened session.
        }
    }
}

impl Signer for PooledPkcs11Signer {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let signature = self.sign_inner(data)?;
        validate_ecdsa_signature_len(self.algorithm, &signature)?;
        Ok(signature)
    }
}

/// Open a session and find the key handle, or fail with the underlying error.
fn open_and_find(
    provider: &Pkcs11Provider,
    pin: &Zeroizing<Vec<u8>>,
    key_label: &str,
    algorithm: SignatureAlgorithm,
) -> Result<(Pkcs11Session, cryptoki::object::ObjectHandle)> {
    let session = provider.open_session_bytes(pin)?;
    let key_handle = session.find_private_key(key_label)?;
    validate_key_curve(&session, key_handle, algorithm)?;
    Ok((session, key_handle))
}

/// Whether the error is one that reopening the session could fix: cryptoki
/// reports PKCS#11 return-value failures as `Pkcs11(RvError, Function)`. A
/// missing key or an invalid mechanism is NOT session-class.
fn is_session_class_error(e: &CrError) -> bool {
    matches!(
        e,
        CrError::Pkcs11(
            cryptoki::error::RvError::SessionHandleInvalid
                | cryptoki::error::RvError::SessionCount
                | cryptoki::error::RvError::DeviceError
                | cryptoki::error::RvError::DeviceMemory
                | cryptoki::error::RvError::TokenNotPresent
                | cryptoki::error::RvError::TokenNotRecognized,
            _
        )
    )
}
