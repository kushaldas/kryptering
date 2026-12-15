//! Pooled PKCS#11 sessions with single-flight failover for HSM deployments.
//!
//! [`Pkcs11SessionPool`] manages a bounded set of authenticated PKCS#11
//! sessions against one token, and [`PooledPkcs11Signer`] signs using sessions
//! checked out from that pool:
//!
//! - **Parallel signing without mutex convoying**: checked-out sessions execute
//!   `C_Sign` (and per-use RSA modulus validation per ADR 0003) outside the
//!   pool lock. Additional sessions are opened lazily up to `max_sessions`,
//!   reusing the application's token login per PKCS#11 without repeating
//!   `C_Login`, and adapting automatically if the token hits
//!   `CKR_SESSION_COUNT`.
//! - **Multi-key sharing on one token**: create one [`Pkcs11SessionPool`] per
//!   token and call [`Pkcs11SessionPool::signer`] (or
//!   [`Pkcs11SessionPool::signer_by_id`]) for each key. All signers share the
//!   same login epoch, session budget, and failover recovery without triggering
//!   `CKR_USER_ALREADY_LOGGED_IN`.
//! - **Single-flight failover with slot re-enumeration**: on a session-class
//!   error (invalid/closed session, transport or device loss, token reset,
//!   logged-out state, or invalidated object handle), exactly one thread drains
//!   and closes stale sessions outside the pool lock, re-enumerates the slot
//!   via the provider's original selector, authenticates a fresh session, and
//!   wakes waiting callers. Every `sign()` call performs at most one recovery
//!   cycle — a persistently dead backend surfaces the recovery error rather
//!   than looping.
//!
//! Deployments whose policy requires one fixed, irreplaceable session handle
//! should continue to use [`Pkcs11Signer`](super::Pkcs11Signer).

use std::fmt;
use std::sync::{Arc, Condvar, Mutex};

use cryptoki::error::{Error as CrError, RvError};
use cryptoki::object::{ObjectClass, ObjectHandle};
use cryptoki::session::{Session, SessionState};
use cryptoki::slot::Slot;
use zeroize::Zeroizing;

use crate::algorithm::SignatureAlgorithm;
use crate::backend::Operation;
use crate::error::{Error, Result};
use crate::pkcs11::{
    find_object_on_session_raw, prepare_sign_data, signature_mechanism,
    validate_ecdsa_signature_len, validate_key_curve_raw, validate_rsa_key_raw, Pkcs11Provider,
    SessionOpError,
};
use crate::Signer;

/// Default maximum number of concurrent PKCS#11 sessions managed by a
/// [`Pkcs11SessionPool`].
///
/// Sessions are opened lazily as concurrency demands them, so a single-threaded
/// caller opens only one session while concurrent callers scale up to this cap
/// without exhausting constrained hardware tokens.
pub const DEFAULT_MAX_SESSIONS: usize = 4;

/// Key identity and algorithm bound to a [`PooledPkcs11Signer`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeySpec {
    label: String,
    id: Option<Vec<u8>>,
    algorithm: SignatureAlgorithm,
}

/// Classification of an operation failure inside a pooled session.
enum OpError {
    /// Session/transport/token-lifecycle failure that bounded recovery can fix.
    SessionClass(Error),
    /// Non-session failure (policy, key mismatch, invalid mechanism/data):
    /// never triggers recovery.
    Terminal(Error),
}

/// Failure modes when opening an additional sibling session in an active epoch.
enum SiblingError {
    /// Token reached its open-session limit (`CKR_SESSION_COUNT`).
    SessionLimit,
    /// Transport/login failure requiring single-flight recovery.
    SessionClass(Error),
    /// Non-recoverable failure (fork check, uninitialized backend, etc.).
    Terminal(Error),
}

/// Internal backend abstraction so the pool's concurrency, single-flight
/// failover, retry bounds, and panic safety are unit-tested without an HSM.
trait PoolBackend: Send + Sync {
    type Slot: Copy + Send + Sync + fmt::Debug;
    type Session: Send;
    type KeyHandle: Copy + Send;

    fn initial_slot(&self) -> Self::Slot;
    fn resolve_slot(&self) -> Result<Self::Slot>;
    fn open_authenticated(&self, slot: Self::Slot) -> Result<Self::Session>;
    fn open_sibling(&self, slot: Self::Slot) -> std::result::Result<Self::Session, SiblingError>;
    fn find_and_validate_key(
        &self,
        session: &Self::Session,
        key: &KeySpec,
    ) -> std::result::Result<Self::KeyHandle, OpError>;
    fn sign_with_key(
        &self,
        session: &Self::Session,
        handle: Self::KeyHandle,
        key: &KeySpec,
        prepared_data: &[u8],
    ) -> std::result::Result<Vec<u8>, OpError>;
}

struct CryptokiBackend {
    provider: Pkcs11Provider,
    /// Login PIN retained for failover re-authentication; zeroized on drop.
    pin: Zeroizing<Vec<u8>>,
}

impl PoolBackend for CryptokiBackend {
    type Slot = Slot;
    type Session = Session;
    type KeyHandle = ObjectHandle;

    fn initial_slot(&self) -> Slot {
        self.provider.bound_slot()
    }

    fn resolve_slot(&self) -> Result<Slot> {
        self.provider.resolve_slot()
    }

    fn open_authenticated(&self, slot: Slot) -> Result<Session> {
        self.provider
            .open_raw_authenticated_session(slot, &self.pin)
    }

    fn open_sibling(&self, slot: Slot) -> std::result::Result<Session, SiblingError> {
        match self.provider.open_raw_sibling_session(slot) {
            Ok(session) => Ok(session),
            Err(SessionOpError::Cryptoki {
                error: CrError::Pkcs11(RvError::SessionCount, _),
                ..
            }) => Err(SiblingError::SessionLimit),
            Err(SessionOpError::Cryptoki { context, error }) => {
                let err = Error::Pkcs11(format!("{context}: {error}"));
                if is_session_class_error(&error) {
                    Err(SiblingError::SessionClass(err))
                } else {
                    Err(SiblingError::Terminal(err))
                }
            }
            Err(SessionOpError::Other(err)) => Err(SiblingError::Terminal(err)),
        }
    }

    fn find_and_validate_key(
        &self,
        session: &Session,
        key: &KeySpec,
    ) -> std::result::Result<ObjectHandle, OpError> {
        let handle = match find_object_on_session_raw(
            session,
            &key.label,
            ObjectClass::PRIVATE_KEY,
            key.id.as_deref(),
        ) {
            Ok(handle) => handle,
            Err(SessionOpError::Other(err)) => {
                // Private key objects vanish when the token logs out; check
                // session state so a logout before lookup triggers recovery
                // rather than misreporting a missing key.
                if let Ok(info) = session.get_session_info() {
                    if !matches!(
                        info.session_state(),
                        SessionState::RwUser | SessionState::RoUser
                    ) {
                        return Err(OpError::SessionClass(Error::Pkcs11(
                            "session is no longer logged in".into(),
                        )));
                    }
                } else {
                    return Err(OpError::SessionClass(err));
                }
                return Err(OpError::Terminal(err));
            }
            Err(err) => return Err(classify_session_op_error(err)),
        };
        validate_key_curve_raw(session, handle, key.algorithm)
            .map_err(classify_session_op_error)?;
        Ok(handle)
    }

    fn sign_with_key(
        &self,
        session: &Session,
        handle: ObjectHandle,
        key: &KeySpec,
        prepared_data: &[u8],
    ) -> std::result::Result<Vec<u8>, OpError> {
        let operation = Operation::Sign(key.algorithm);
        let mechanism =
            signature_mechanism(&key.algorithm, operation).map_err(OpError::Terminal)?;
        // Enforce ADR 0003 RSA key strength under exclusive session ownership
        // immediately before C_Sign, preserving session-class errors for failover.
        validate_rsa_key_raw(session, handle, operation).map_err(classify_session_op_error)?;
        session
            .sign(&mechanism, handle, prepared_data)
            .map_err(|error| classify_cryptoki_error("C_Sign failed", error))
    }
}

struct CachedSession<S, H> {
    session: S,
    generation: u64,
    /// Per-session resolved key handles. Linear scan over the small number of
    /// keys bound to one token avoids hashing overhead on the hot path.
    handles: Vec<(KeySpec, H)>,
}

impl<S, H: Copy> CachedSession<S, H> {
    fn new(session: S, generation: u64) -> Self {
        Self {
            session,
            generation,
            handles: Vec::new(),
        }
    }

    fn cached_handle(&self, key: &KeySpec) -> Option<H> {
        self.handles
            .iter()
            .find_map(|(spec, handle)| (spec == key).then_some(*handle))
    }

    fn cache_handle(&mut self, key: &KeySpec, handle: H) {
        if let Some((_, existing)) = self.handles.iter_mut().find(|(spec, _)| spec == key) {
            *existing = handle;
        } else {
            self.handles.push((key.clone(), handle));
        }
    }
}

enum PoolStatus<Sl> {
    /// Authenticated epoch on `slot`. At least one session is idle or in flight.
    Active { generation: u64, slot: Sl },
    /// No authenticated session exists (previous epoch died or last recovery
    /// failed). The next caller enters `Recovering`.
    NeedsRecovery { failed_generation: u64 },
    /// Exactly one thread is recovering to `target_generation`; all other
    /// callers wait on `condvar`.
    Recovering { target_generation: u64 },
}

struct PoolState<Sl, S, H> {
    status: PoolStatus<Sl>,
    idle: Vec<CachedSession<S, H>>,
    /// Sessions currently checked out or being opened as siblings.
    in_flight: usize,
    /// Subset of `in_flight` currently inside `open_sibling`.
    opening_siblings: usize,
    /// Idle sessions drained from the pool whose `C_CloseSession` drops are
    /// still running outside the pool lock. `run_recovery` waits for both
    /// `in_flight` and `closing_sessions` to reach zero before calling
    /// `C_Login`.
    closing_sessions: usize,
    /// Dynamic cap lowered if the token returns `CKR_SESSION_COUNT`, reset to
    /// `max_sessions` after recovery.
    effective_max_sessions: usize,
    /// Outcome of the latest completed recovery, keyed by `target_generation`.
    last_recovery: Option<(u64, std::result::Result<(), String>)>,
}

type StateGuard<'a, B> = std::sync::MutexGuard<
    'a,
    PoolState<<B as PoolBackend>::Slot, <B as PoolBackend>::Session, <B as PoolBackend>::KeyHandle>,
>;

struct PoolCore<B: PoolBackend> {
    backend: B,
    max_sessions: usize,
    state: Mutex<PoolState<B::Slot, B::Session, B::KeyHandle>>,
    condvar: Condvar,
}

/// RAII guard ensuring an in-flight recovery always leaves `Recovering` and
/// wakes waiting threads, even if the recoverer panics.
struct RecoveryGuard<'a, B: PoolBackend> {
    core: &'a PoolCore<B>,
    target_generation: u64,
    armed: bool,
}

impl<'a, B: PoolBackend> RecoveryGuard<'a, B> {
    fn new(core: &'a PoolCore<B>, target_generation: u64) -> Self {
        Self {
            core,
            target_generation,
            armed: true,
        }
    }

    fn finish_ok(
        mut self,
        slot: B::Slot,
        session: B::Session,
    ) -> Result<CachedSession<B::Session, B::KeyHandle>> {
        self.armed = false;
        let mut guard = self.core.lock_state()?;
        debug_assert_eq!(guard.closing_sessions, 0);
        guard.status = PoolStatus::Active {
            generation: self.target_generation,
            slot,
        };
        guard.in_flight = 1;
        guard.opening_siblings = 0;
        guard.effective_max_sessions = self.core.max_sessions;
        guard.last_recovery = Some((self.target_generation, Ok(())));
        self.core.condvar.notify_all();
        Ok(CachedSession::new(session, self.target_generation))
    }

    fn finish_err(mut self, err: Error) -> Error {
        self.armed = false;
        if let Ok(mut guard) = self.core.state.lock() {
            guard.status = PoolStatus::NeedsRecovery {
                failed_generation: self.target_generation,
            };
            guard.last_recovery = Some((self.target_generation, Err(err.to_string())));
            self.core.condvar.notify_all();
        }
        err
    }
}

impl<B: PoolBackend> Drop for RecoveryGuard<'_, B> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut guard) = self.core.state.lock() {
            guard.status = PoolStatus::NeedsRecovery {
                failed_generation: self.target_generation,
            };
            guard.last_recovery = Some((
                self.target_generation,
                Err("PKCS#11 session recovery aborted".into()),
            ));
            self.core.condvar.notify_all();
        }
    }
}

/// RAII guard for a sibling session open in progress, ensuring `in_flight` and
/// `opening_siblings` are released if `open_sibling` panics.
struct SiblingOpenGuard<'a, B: PoolBackend> {
    core: &'a PoolCore<B>,
    armed: bool,
}

impl<'a, B: PoolBackend> SiblingOpenGuard<'a, B> {
    fn new(core: &'a PoolCore<B>) -> Self {
        Self { core, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<B: PoolBackend> Drop for SiblingOpenGuard<'_, B> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut guard) = self.core.state.lock() {
            guard.opening_siblings = guard.opening_siblings.saturating_sub(1);
            guard.in_flight = guard.in_flight.saturating_sub(1);
            if let PoolStatus::Active { generation, .. } = guard.status {
                if guard.idle.is_empty() && guard.in_flight == 0 {
                    guard.status = PoolStatus::NeedsRecovery {
                        failed_generation: generation,
                    };
                }
            }
            self.core.condvar.notify_all();
        }
    }
}

/// RAII guard for a checked-out session, ensuring its `Session` is dropped
/// outside the pool lock and `in_flight` is decremented if the caller panics.
struct CheckedOutSession<'a, B: PoolBackend> {
    core: &'a PoolCore<B>,
    entry: Option<CachedSession<B::Session, B::KeyHandle>>,
}

impl<'a, B: PoolBackend> CheckedOutSession<'a, B> {
    fn new(core: &'a PoolCore<B>, entry: CachedSession<B::Session, B::KeyHandle>) -> Self {
        Self {
            core,
            entry: Some(entry),
        }
    }

    fn entry_mut(&mut self) -> &mut CachedSession<B::Session, B::KeyHandle> {
        self.entry.as_mut().expect("checked-out session present")
    }

    fn generation(&self) -> u64 {
        self.entry
            .as_ref()
            .expect("checked-out session present")
            .generation
    }

    fn return_healthy(mut self) {
        if let Some(entry) = self.entry.take() {
            self.core.release_healthy(entry);
        }
    }

    fn take_dead(mut self) -> CachedSession<B::Session, B::KeyHandle> {
        self.entry.take().expect("checked-out session present")
    }
}

impl<B: PoolBackend> Drop for CheckedOutSession<'_, B> {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            // Drop the raw session outside the pool mutex so C_CloseSession
            // never runs under lock.
            drop(entry);
            if let Ok(mut guard) = self.core.state.lock() {
                guard.in_flight = guard.in_flight.saturating_sub(1);
                if let PoolStatus::Active { generation, .. } = guard.status {
                    if guard.idle.is_empty() && guard.in_flight == 0 {
                        guard.status = PoolStatus::NeedsRecovery {
                            failed_generation: generation,
                        };
                    }
                }
                self.core.condvar.notify_all();
            }
        }
    }
}

/// RAII guard for drained idle sessions being closed outside the pool lock.
///
/// Tracks `PoolState::closing_sessions` across the `C_CloseSession` drops so
/// `run_recovery` cannot call `C_Login` while drained idle sessions are still
/// open, and releases the count even if a session's `Drop` impl panics.
struct ClosingSessionsGuard<'a, B: PoolBackend> {
    core: &'a PoolCore<B>,
    sessions: Vec<CachedSession<B::Session, B::KeyHandle>>,
}

impl<'a, B: PoolBackend> ClosingSessionsGuard<'a, B> {
    fn new(core: &'a PoolCore<B>, sessions: Vec<CachedSession<B::Session, B::KeyHandle>>) -> Self {
        Self { core, sessions }
    }
}

impl<B: PoolBackend> Drop for ClosingSessionsGuard<'_, B> {
    fn drop(&mut self) {
        let count = self.sessions.len();
        if count == 0 {
            return;
        }
        struct Release<'a, B: PoolBackend> {
            core: &'a PoolCore<B>,
            count: usize,
        }
        impl<B: PoolBackend> Drop for Release<'_, B> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.core.state.lock() {
                    guard.closing_sessions = guard.closing_sessions.saturating_sub(self.count);
                    self.core.condvar.notify_all();
                }
            }
        }
        let _release = Release {
            core: self.core,
            count,
        };
        self.sessions.clear();
    }
}

enum FailureAction<S, H> {
    RetryWith(CachedSession<S, H>),
    RetryCheckout,
}

impl<B: PoolBackend> PoolCore<B> {
    fn new(backend: B, max_sessions: usize) -> Result<Self> {
        if max_sessions == 0 {
            return Err(Error::Pkcs11(
                "PKCS#11 session pool max_sessions must be at least 1".into(),
            ));
        }
        let slot = backend.initial_slot();
        let session = backend.open_authenticated(slot)?;
        let initial_entry = CachedSession::new(session, 1);
        let mut idle = Vec::with_capacity(max_sessions);
        idle.push(initial_entry);
        Ok(Self {
            backend,
            max_sessions,
            state: Mutex::new(PoolState {
                status: PoolStatus::Active {
                    generation: 1,
                    slot,
                },
                idle,
                in_flight: 0,
                opening_siblings: 0,
                closing_sessions: 0,
                effective_max_sessions: max_sessions,
                last_recovery: None,
            }),
            condvar: Condvar::new(),
        })
    }

    fn lock_state(&self) -> Result<StateGuard<'_, B>> {
        self.state
            .lock()
            .map_err(|e| Error::Pkcs11(format!("pool lock poisoned: {e}")))
    }

    fn wait_state<'a>(&self, guard: StateGuard<'a, B>) -> Result<StateGuard<'a, B>> {
        self.condvar
            .wait(guard)
            .map_err(|e| Error::Pkcs11(format!("pool lock poisoned: {e}")))
    }

    fn run_with_recovery<T>(
        &self,
        mut op: impl FnMut(
            &mut CachedSession<B::Session, B::KeyHandle>,
        ) -> std::result::Result<T, OpError>,
        exhausted_msg: &'static str,
    ) -> Result<T> {
        let mut recovered = false;
        let mut pre_acquired: Option<CachedSession<B::Session, B::KeyHandle>> = None;

        for _attempt in 0..2 {
            let entry = match pre_acquired.take() {
                Some(entry) => entry,
                None => self.checkout(&mut recovered)?,
            };
            let mut checked = CheckedOutSession::new(self, entry);
            match op(checked.entry_mut()) {
                Ok(value) => {
                    checked.return_healthy();
                    return Ok(value);
                }
                Err(OpError::Terminal(err)) => {
                    checked.return_healthy();
                    return Err(err);
                }
                Err(OpError::SessionClass(err)) => {
                    let failed_gen = checked.generation();
                    let dead = checked.take_dead();
                    match self.handle_session_failure(dead, failed_gen, err, &mut recovered)? {
                        FailureAction::RetryWith(fresh) => pre_acquired = Some(fresh),
                        FailureAction::RetryCheckout => {}
                    }
                }
            }
        }

        Err(Error::Pkcs11(exhausted_msg.into()))
    }

    /// Eagerly validate that `key` exists and passes curve policy on an
    /// authenticated session, caching its handle on that session.
    ///
    /// Performs at most one single-flight recovery cycle on session-class
    /// failures and never returns a dead session to the idle pool.
    fn validate_key_eager(&self, key: &KeySpec) -> Result<()> {
        self.run_with_recovery(
            |entry| self.ensure_key_handle(entry, key).map(|_| ()),
            "PKCS#11 key lookup failed after bounded session recovery",
        )
    }

    fn ensure_key_handle(
        &self,
        entry: &mut CachedSession<B::Session, B::KeyHandle>,
        key: &KeySpec,
    ) -> std::result::Result<B::KeyHandle, OpError> {
        if let Some(handle) = entry.cached_handle(key) {
            return Ok(handle);
        }
        let handle = self.backend.find_and_validate_key(&entry.session, key)?;
        entry.cache_handle(key, handle);
        Ok(handle)
    }

    /// Sign `prepared_data` with `key`, performing at most one single-flight
    /// recovery cycle if a session-class error occurs.
    fn sign(&self, key: &KeySpec, prepared_data: &[u8]) -> Result<Vec<u8>> {
        self.run_with_recovery(
            |entry| {
                let handle = self.ensure_key_handle(entry, key)?;
                self.backend
                    .sign_with_key(&entry.session, handle, key, prepared_data)
            },
            "PKCS#11 signing failed after bounded session recovery",
        )
    }

    fn checkout(&self, recovered: &mut bool) -> Result<CachedSession<B::Session, B::KeyHandle>> {
        loop {
            enum Action<Sl, S, H> {
                Got(CachedSession<S, H>),
                OpenSibling {
                    generation: u64,
                    slot: Sl,
                },
                Recover {
                    target_generation: u64,
                    old_idle: Vec<CachedSession<S, H>>,
                },
                WaitRecovering {
                    target_generation: u64,
                },
                WaitIdle,
            }

            let action = {
                let mut guard = self.lock_state()?;
                match guard.status {
                    PoolStatus::Active { generation, slot } => {
                        if let Some(entry) = guard.idle.pop() {
                            guard.in_flight += 1;
                            Action::Got(entry)
                        } else if guard.in_flight + guard.closing_sessions
                            < guard.effective_max_sessions
                        {
                            guard.in_flight += 1;
                            guard.opening_siblings += 1;
                            Action::OpenSibling { generation, slot }
                        } else {
                            Action::WaitIdle
                        }
                    }
                    PoolStatus::Recovering { target_generation } => {
                        Action::WaitRecovering { target_generation }
                    }
                    PoolStatus::NeedsRecovery { failed_generation } => {
                        if *recovered {
                            let msg = guard
                                .last_recovery
                                .as_ref()
                                .and_then(|(_, r)| r.as_ref().err().cloned())
                                .unwrap_or_else(|| {
                                    "PKCS#11 session recovery already attempted".into()
                                });
                            return Err(Error::Pkcs11(msg));
                        }
                        *recovered = true;
                        let target_generation = failed_generation + 1;
                        guard.status = PoolStatus::Recovering { target_generation };
                        let old_idle = std::mem::take(&mut guard.idle);
                        Action::Recover {
                            target_generation,
                            old_idle,
                        }
                    }
                }
            };

            match action {
                Action::Got(entry) => return Ok(entry),
                Action::WaitIdle => {
                    let mut guard = self.lock_state()?;
                    while matches!(guard.status, PoolStatus::Active { .. })
                        && guard.idle.is_empty()
                        && guard.in_flight + guard.closing_sessions >= guard.effective_max_sessions
                    {
                        guard = self.wait_state(guard)?;
                    }
                }
                Action::WaitRecovering { target_generation } => {
                    if *recovered {
                        let guard = self.lock_state()?;
                        let msg = guard
                            .last_recovery
                            .as_ref()
                            .and_then(|(_, r)| r.as_ref().err().cloned())
                            .unwrap_or_else(|| "PKCS#11 session recovery already attempted".into());
                        return Err(Error::Pkcs11(msg));
                    }
                    *recovered = true;
                    let mut guard = self.lock_state()?;
                    while matches!(
                        guard.status,
                        PoolStatus::Recovering {
                            target_generation: tg
                        } if tg == target_generation
                    ) {
                        guard = self.wait_state(guard)?;
                    }
                    if let Some((tg, Err(msg))) = &guard.last_recovery {
                        if *tg == target_generation {
                            return Err(Error::Pkcs11(msg.clone()));
                        }
                    }
                }
                Action::Recover {
                    target_generation,
                    old_idle,
                } => {
                    return self.run_recovery(target_generation, old_idle);
                }
                Action::OpenSibling { generation, slot } => {
                    let mut open_guard = SiblingOpenGuard::new(self);
                    let opened = self.backend.open_sibling(slot);
                    match opened {
                        Ok(session) => {
                            let stale = {
                                let mut guard = self.lock_state()?;
                                open_guard.disarm();
                                guard.opening_siblings -= 1;
                                !matches!(
                                    guard.status,
                                    PoolStatus::Active {
                                        generation: cur,
                                        ..
                                    } if cur == generation
                                )
                            };
                            if !stale {
                                return Ok(CachedSession::new(session, generation));
                            }
                            // Recovery started while we were opening a sibling:
                            // close it outside the lock and release in_flight.
                            drop(session);
                            let mut guard = self.lock_state()?;
                            guard.in_flight -= 1;
                            self.condvar.notify_all();
                        }
                        Err(SiblingError::SessionLimit) => {
                            let mut guard = self.lock_state()?;
                            open_guard.disarm();
                            guard.opening_siblings -= 1;
                            guard.in_flight -= 1;
                            let live_sessions =
                                guard.idle.len() + (guard.in_flight - guard.opening_siblings);
                            if live_sessions == 0 {
                                if let PoolStatus::Active { generation: g, .. } = guard.status {
                                    if guard.in_flight == 0 {
                                        guard.status = PoolStatus::NeedsRecovery {
                                            failed_generation: g,
                                        };
                                    }
                                }
                                self.condvar.notify_all();
                                return Err(Error::Pkcs11(
                                    "C_OpenSession failed: token session limit reached".into(),
                                ));
                            }
                            // Adapt the cap downward so callers wait on the
                            // sessions the token actually allows instead of
                            // hammering C_OpenSession.
                            guard.effective_max_sessions =
                                guard.effective_max_sessions.min(live_sessions.max(1));
                            self.condvar.notify_all();
                            while matches!(guard.status, PoolStatus::Active { .. })
                                && guard.idle.is_empty()
                                && guard.in_flight + guard.closing_sessions
                                    >= guard.effective_max_sessions
                            {
                                guard = self.wait_state(guard)?;
                            }
                        }
                        Err(SiblingError::SessionClass(err)) => {
                            {
                                let mut guard = self.lock_state()?;
                                open_guard.disarm();
                                guard.opening_siblings -= 1;
                            }
                            // `in_flight` is still held for us; pass a dummy
                            // drop-free handoff into failure handling.
                            match self.handle_open_failure(generation, err, recovered)? {
                                FailureAction::RetryWith(fresh) => return Ok(fresh),
                                FailureAction::RetryCheckout => {}
                            }
                        }
                        Err(SiblingError::Terminal(err)) => {
                            let mut guard = self.lock_state()?;
                            open_guard.disarm();
                            guard.opening_siblings -= 1;
                            guard.in_flight -= 1;
                            if let PoolStatus::Active { generation: g, .. } = guard.status {
                                if guard.idle.is_empty() && guard.in_flight == 0 {
                                    guard.status = PoolStatus::NeedsRecovery {
                                        failed_generation: g,
                                    };
                                }
                            }
                            self.condvar.notify_all();
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    fn release_healthy(&self, entry: CachedSession<B::Session, B::KeyHandle>) {
        let stale = {
            let Ok(mut guard) = self.state.lock() else {
                drop(entry);
                return;
            };
            if matches!(
                guard.status,
                PoolStatus::Active { generation, .. } if generation == entry.generation
            ) {
                guard.idle.push(entry);
                guard.in_flight = guard.in_flight.saturating_sub(1);
                self.condvar.notify_one();
                return;
            }
            Some(entry)
        };

        // Drop the stale session (calling C_CloseSession) outside the lock,
        // then decrement in_flight so any waiting recoverer sees all handles
        // closed before calling C_Login.
        drop(stale);
        if let Ok(mut guard) = self.state.lock() {
            guard.in_flight = guard.in_flight.saturating_sub(1);
            if let PoolStatus::Active { generation, .. } = guard.status {
                if guard.idle.is_empty() && guard.in_flight == 0 {
                    guard.status = PoolStatus::NeedsRecovery {
                        failed_generation: generation,
                    };
                }
            }
            self.condvar.notify_all();
        }
    }

    fn handle_session_failure(
        &self,
        dead: CachedSession<B::Session, B::KeyHandle>,
        failed_gen: u64,
        err: Error,
        recovered: &mut bool,
    ) -> Result<FailureAction<B::Session, B::KeyHandle>> {
        // Close the dead session outside the pool lock before waking a
        // recoverer or becoming one.
        drop(dead);
        self.handle_open_failure(failed_gen, err, recovered)
    }

    fn handle_open_failure(
        &self,
        failed_gen: u64,
        err: Error,
        recovered: &mut bool,
    ) -> Result<FailureAction<B::Session, B::KeyHandle>> {
        enum Decision<S, H> {
            StartRecovery {
                target_generation: u64,
                old_idle: Vec<CachedSession<S, H>>,
            },
            WaitRecovery {
                target_generation: u64,
            },
            RetryCheckout,
            Fail {
                old_idle: Vec<CachedSession<S, H>>,
            },
        }

        let decision = {
            let mut guard = self.lock_state()?;
            guard.in_flight = guard.in_flight.saturating_sub(1);
            self.condvar.notify_all();

            match guard.status {
                PoolStatus::Active { generation, .. } if generation > failed_gen => {
                    if *recovered {
                        Decision::Fail {
                            old_idle: Vec::new(),
                        }
                    } else {
                        *recovered = true;
                        Decision::RetryCheckout
                    }
                }
                PoolStatus::Recovering { target_generation } => {
                    if *recovered {
                        Decision::Fail {
                            old_idle: Vec::new(),
                        }
                    } else {
                        *recovered = true;
                        Decision::WaitRecovery { target_generation }
                    }
                }
                PoolStatus::Active { generation, .. } => {
                    // `generation == failed_gen`
                    let old_idle = std::mem::take(&mut guard.idle);
                    if *recovered {
                        // Even though this call has spent its recovery budget,
                        // purge dead sessions so the next caller does not
                        // waste a guaranteed-failing C_Sign round-trip. Track
                        // drained idle sessions in `closing_sessions` so a
                        // subsequent recovery waits for their C_CloseSession
                        // drops to complete before calling C_Login.
                        guard.closing_sessions += old_idle.len();
                        if guard.in_flight == 0 {
                            guard.status = PoolStatus::NeedsRecovery {
                                failed_generation: generation,
                            };
                        }
                        Decision::Fail { old_idle }
                    } else {
                        *recovered = true;
                        let target_generation = generation + 1;
                        guard.status = PoolStatus::Recovering { target_generation };
                        Decision::StartRecovery {
                            target_generation,
                            old_idle,
                        }
                    }
                }
                PoolStatus::NeedsRecovery { .. } => {
                    if *recovered {
                        Decision::Fail {
                            old_idle: Vec::new(),
                        }
                    } else {
                        Decision::RetryCheckout
                    }
                }
            }
        };

        match decision {
            Decision::Fail { old_idle } => {
                let closing = ClosingSessionsGuard::new(self, old_idle);
                drop(closing);
                Err(err)
            }
            Decision::RetryCheckout => Ok(FailureAction::RetryCheckout),
            Decision::WaitRecovery { target_generation } => {
                let mut guard = self.lock_state()?;
                while matches!(
                    guard.status,
                    PoolStatus::Recovering {
                        target_generation: tg
                    } if tg == target_generation
                ) {
                    guard = self.wait_state(guard)?;
                }
                if let Some((tg, outcome)) = &guard.last_recovery {
                    if *tg == target_generation {
                        return match outcome {
                            Ok(()) => Ok(FailureAction::RetryCheckout),
                            Err(msg) => Err(Error::Pkcs11(msg.clone())),
                        };
                    }
                }
                Err(err)
            }
            Decision::StartRecovery {
                target_generation,
                old_idle,
            } => {
                let fresh = self.run_recovery(target_generation, old_idle)?;
                Ok(FailureAction::RetryWith(fresh))
            }
        }
    }

    fn run_recovery(
        &self,
        target_generation: u64,
        old_idle: Vec<CachedSession<B::Session, B::KeyHandle>>,
    ) -> Result<CachedSession<B::Session, B::KeyHandle>> {
        let rec_guard = RecoveryGuard::new(self, target_generation);

        // Close idle sessions drained on entry to recovery outside the pool
        // lock while `rec_guard` is armed so even a panic during drop wakes
        // waiters instead of leaving the pool stuck in `Recovering`.
        drop(old_idle);

        // Wait until every session from the previous generation (both
        // in-flight sessions and drained idle sessions being closed outside
        // the lock) has finished its C_CloseSession, ensuring C_Login does not
        // race with lingering pool sessions on the same token.
        {
            let mut guard = self.lock_state()?;
            while guard.in_flight > 0 || guard.closing_sessions > 0 {
                guard = self.wait_state(guard)?;
            }
        }

        let new_slot = match self.backend.resolve_slot() {
            Ok(slot) => slot,
            Err(err) => return Err(rec_guard.finish_err(err)),
        };
        let session = match self.backend.open_authenticated(new_slot) {
            Ok(session) => session,
            Err(err) => return Err(rec_guard.finish_err(err)),
        };

        rec_guard.finish_ok(new_slot, session)
    }
}

/// A bounded pool of authenticated PKCS#11 sessions for one token, with
/// single-flight failover recovery.
///
/// Construct one pool per token and call [`signer`](Self::signer) or
/// [`signer_by_id`](Self::signer_by_id) for each signing key. All signers
/// created from the same pool share the token's login epoch, session cap, and
/// failover recovery without triggering `CKR_USER_ALREADY_LOGGED_IN`.
///
/// Cloning a `Pkcs11SessionPool` is cheap and shares the same underlying pool.
#[derive(Clone)]
pub struct Pkcs11SessionPool {
    core: Arc<PoolCore<CryptokiBackend>>,
}

impl fmt::Debug for Pkcs11SessionPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11SessionPool")
            .field("max_sessions", &self.core.max_sessions)
            .finish_non_exhaustive()
    }
}

impl Pkcs11SessionPool {
    /// Create a session pool bound to `provider` with [`DEFAULT_MAX_SESSIONS`].
    ///
    /// Opens and authenticates the first session eagerly so an invalid PIN or
    /// already-logged-in token fails fast at startup (preserving ADR 0003).
    pub fn new(provider: Pkcs11Provider, pin: impl Into<Vec<u8>>) -> Result<Self> {
        Self::with_max_sessions(provider, pin, DEFAULT_MAX_SESSIONS)
    }

    /// Create a session pool bound to `provider` with an explicit upper bound
    /// of `max_sessions` concurrent PKCS#11 sessions (must be at least 1).
    pub fn with_max_sessions(
        provider: Pkcs11Provider,
        pin: impl Into<Vec<u8>>,
        max_sessions: usize,
    ) -> Result<Self> {
        let backend = CryptokiBackend {
            provider,
            pin: Zeroizing::new(pin.into()),
        };
        let core = PoolCore::new(backend, max_sessions)?;
        Ok(Self {
            core: Arc::new(core),
        })
    }

    /// Return the configured upper bound on concurrent sessions.
    pub fn max_sessions(&self) -> usize {
        self.core.max_sessions
    }

    /// Create a [`PooledPkcs11Signer`] backed by this pool for the private key
    /// identified by `key_label`.
    ///
    /// Resolves the key and checks `CKA_EC_PARAMS` eagerly so mislabelled keys
    /// or mismatched curves fail before production traffic arrives.
    pub fn signer(
        &self,
        key_label: &str,
        algorithm: SignatureAlgorithm,
    ) -> Result<PooledPkcs11Signer> {
        self.build_signer(KeySpec {
            label: key_label.to_owned(),
            id: None,
            algorithm,
        })
    }

    /// Create a [`PooledPkcs11Signer`] backed by this pool for the private key
    /// identified by both `key_label` and `CKA_ID`.
    pub fn signer_by_id(
        &self,
        key_label: &str,
        key_id: &[u8],
        algorithm: SignatureAlgorithm,
    ) -> Result<PooledPkcs11Signer> {
        self.build_signer(KeySpec {
            label: key_label.to_owned(),
            id: Some(key_id.to_vec()),
            algorithm,
        })
    }

    fn build_signer(&self, key: KeySpec) -> Result<PooledPkcs11Signer> {
        self.core.validate_key_eager(&key)?;
        Ok(PooledPkcs11Signer {
            core: Arc::clone(&self.core),
            key,
        })
    }
}

/// A PKCS#11 signer backed by a bounded session pool that survives session and
/// HSM cluster failover.
///
/// Unlike [`Pkcs11Signer`](super::Pkcs11Signer), which holds one
/// `Arc<Mutex<Session>>` and stays permanently poisoned when its session dies,
/// `PooledPkcs11Signer` checks out sessions from a [`Pkcs11SessionPool`] so
/// concurrent callers execute `C_Sign` in parallel and a dead session triggers
/// single-flight slot re-enumeration and re-authentication.
///
/// To sign with multiple keys on the same token, build one
/// [`Pkcs11SessionPool`] and call [`Pkcs11SessionPool::signer`] for each key.
/// For deployments whose policy requires a single fixed session handle, keep
/// [`Pkcs11Signer::new`](super::Pkcs11Signer::new).
pub struct PooledPkcs11Signer {
    core: Arc<PoolCore<CryptokiBackend>>,
    key: KeySpec,
}

impl fmt::Debug for PooledPkcs11Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledPkcs11Signer")
            .field("key_label", &self.key.label)
            .field("has_key_id", &self.key.id.is_some())
            .field("algorithm", &self.key.algorithm)
            .field("max_sessions", &self.core.max_sessions)
            .finish_non_exhaustive()
    }
}

impl PooledPkcs11Signer {
    /// Create a pooled signer with its own [`Pkcs11SessionPool`] (capped at
    /// [`DEFAULT_MAX_SESSIONS`]) for the private key identified by `key_label`.
    ///
    /// The first session opens and authenticates eagerly and validates the key
    /// label and curve before returning.
    pub fn new(
        provider: Pkcs11Provider,
        pin: impl Into<Vec<u8>>,
        key_label: &str,
        algorithm: SignatureAlgorithm,
    ) -> Result<Self> {
        Self::with_max_sessions(provider, pin, key_label, algorithm, DEFAULT_MAX_SESSIONS)
    }

    /// Create a pooled signer with an explicit upper bound on concurrent
    /// sessions (`max_sessions >= 1`).
    pub fn with_max_sessions(
        provider: Pkcs11Provider,
        pin: impl Into<Vec<u8>>,
        key_label: &str,
        algorithm: SignatureAlgorithm,
        max_sessions: usize,
    ) -> Result<Self> {
        let pool = Pkcs11SessionPool::with_max_sessions(provider, pin, max_sessions)?;
        pool.signer(key_label, algorithm)
    }

    /// Create a pooled signer for the private key identified by `key_label`
    /// and `CKA_ID`, with [`DEFAULT_MAX_SESSIONS`].
    pub fn new_by_id(
        provider: Pkcs11Provider,
        pin: impl Into<Vec<u8>>,
        key_label: &str,
        key_id: &[u8],
        algorithm: SignatureAlgorithm,
    ) -> Result<Self> {
        let pool = Pkcs11SessionPool::new(provider, pin)?;
        pool.signer_by_id(key_label, key_id, algorithm)
    }
}

impl Signer for PooledPkcs11Signer {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let operation = Operation::Sign(self.key.algorithm);
        crate::backend::require_fips_approved(operation)?;
        // Validate mechanism support before acquiring any pool state.
        let _ = signature_mechanism(&self.key.algorithm, operation)?;
        // Pre-hash ECDSA once (or borrow `data` zero-copy for RSA/EdDSA/HMAC)
        // so failover retries do not repeat digest computation.
        let sign_data = prepare_sign_data(&self.key.algorithm, data)?;
        let signature = self.core.sign(&self.key, &sign_data)?;
        validate_ecdsa_signature_len(self.key.algorithm, &signature)?;
        Ok(signature)
    }
}

fn classify_session_op_error(err: SessionOpError) -> OpError {
    match err {
        SessionOpError::Cryptoki { context, error } => classify_cryptoki_error(context, error),
        SessionOpError::Other(err) => OpError::Terminal(err),
    }
}

fn classify_cryptoki_error(context: &'static str, error: CrError) -> OpError {
    let wrapped = Error::Pkcs11(format!("{context}: {error}"));
    if is_session_class_error(&error) {
        OpError::SessionClass(wrapped)
    } else {
        OpError::Terminal(wrapped)
    }
}

/// Whether a cryptoki error indicates a dead/stale session, lost transport,
/// token reset, or invalidated login/handle that a single bounded recovery
/// (slot re-enumeration + session reopen + re-login + key re-lookup) can fix.
///
/// Key-policy, mechanism, or input errors are explicitly excluded so callers
/// see them immediately without churning HSM sessions.
fn is_session_class_error(e: &CrError) -> bool {
    matches!(
        e,
        CrError::Pkcs11(
            RvError::SessionHandleInvalid
                | RvError::SessionClosed
                | RvError::DeviceError
                | RvError::DeviceMemory
                | RvError::DeviceRemoved
                | RvError::TokenNotPresent
                | RvError::TokenNotRecognized
                | RvError::UserNotLoggedIn
                | RvError::ObjectHandleInvalid
                | RvError::KeyHandleInvalid,
            _
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Barrier;

    use crate::algorithm::{EcCurve, HashAlgorithm};

    fn test_key() -> KeySpec {
        KeySpec {
            label: "test-key".into(),
            id: None,
            algorithm: SignatureAlgorithm::Ecdsa(EcCurve::P256, HashAlgorithm::Sha256),
        }
    }

    type DropHook = Arc<Mutex<Option<Arc<dyn Fn(u64) + Send + Sync>>>>;
    type SignHook = Mutex<Option<Arc<dyn Fn(u64) -> Option<OpError> + Send + Sync>>>;

    struct MockSession {
        epoch: u64,
        slot: u64,
        open_counter: Arc<AtomicUsize>,
        on_drop: DropHook,
    }

    impl Drop for MockSession {
        fn drop(&mut self) {
            let hook = self.on_drop.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook(self.epoch);
            }
            self.open_counter.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct MockBackend {
        current_slot: AtomicU64,
        resolve_calls: AtomicUsize,
        open_auth_calls: AtomicUsize,
        open_sibling_calls: AtomicUsize,
        sign_calls: AtomicUsize,
        open_sessions: Arc<AtomicUsize>,
        max_open_sessions: AtomicUsize,
        epoch: AtomicU64,
        /// Minimum valid epoch; sessions with `session.epoch < valid_epoch`
        /// fail with a session-class error.
        valid_epoch: AtomicU64,
        /// If true, `resolve_slot` fails (simulating absent or ambiguous token).
        fail_resolve_slot: AtomicBool,
        /// If true, `open_authenticated` fails with a transport error.
        fail_open_auth: AtomicBool,
        /// If true, `find_and_validate_key` fails with a terminal error.
        fail_find_terminal: AtomicBool,
        /// If true, `sign_with_key` always fails with a session-class error.
        always_fail_sign_session: AtomicBool,
        /// If true, `sign_with_key` fails with a terminal error (no recovery).
        fail_sign_terminal: AtomicBool,
        /// Optional cap simulating `CKR_SESSION_COUNT` on `open_sibling`.
        sibling_limit: AtomicUsize,
        /// If true, assert `open_sessions == 0` when `open_authenticated` runs
        /// (verifying all prior sessions closed before C_Login).
        assert_zero_open_on_auth: AtomicBool,
        /// Optional barrier inside `sign_with_key` to prove concurrent signing.
        sign_barrier: Option<Arc<Barrier>>,
        /// Optional hook invoked inside `sign_with_key` before normal checks.
        on_sign: SignHook,
        /// Optional hook invoked inside `MockSession::drop` before decrementing
        /// `open_sessions` (simulating a slow `C_CloseSession`).
        on_session_drop: DropHook,
        /// If true, `open_authenticated` panics once to test panic recovery.
        panic_next_auth: AtomicBool,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                current_slot: AtomicU64::new(1),
                resolve_calls: AtomicUsize::new(0),
                open_auth_calls: AtomicUsize::new(0),
                open_sibling_calls: AtomicUsize::new(0),
                sign_calls: AtomicUsize::new(0),
                open_sessions: Arc::new(AtomicUsize::new(0)),
                max_open_sessions: AtomicUsize::new(0),
                epoch: AtomicU64::new(0),
                valid_epoch: AtomicU64::new(1),
                fail_resolve_slot: AtomicBool::new(false),
                fail_open_auth: AtomicBool::new(false),
                fail_find_terminal: AtomicBool::new(false),
                always_fail_sign_session: AtomicBool::new(false),
                fail_sign_terminal: AtomicBool::new(false),
                sibling_limit: AtomicUsize::new(usize::MAX),
                assert_zero_open_on_auth: AtomicBool::new(true),
                sign_barrier: None,
                on_sign: Mutex::new(None),
                on_session_drop: Arc::new(Mutex::new(None)),
                panic_next_auth: AtomicBool::new(false),
            }
        }

        fn record_open_sessions(&self, count: usize) {
            self.max_open_sessions.fetch_max(count, Ordering::SeqCst);
        }

        fn invalidate_all_sessions(&self) {
            let next = self.epoch.load(Ordering::SeqCst) + 1;
            self.valid_epoch.store(next, Ordering::SeqCst);
        }
    }

    impl PoolBackend for MockBackend {
        type Slot = u64;
        type Session = MockSession;
        type KeyHandle = u64;

        fn initial_slot(&self) -> u64 {
            self.current_slot.load(Ordering::SeqCst)
        }

        fn resolve_slot(&self) -> Result<u64> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_resolve_slot.load(Ordering::SeqCst) {
                return Err(Error::Pkcs11(
                    "no initialized token matches selector".into(),
                ));
            }
            Ok(self.current_slot.load(Ordering::SeqCst))
        }

        fn open_authenticated(&self, slot: u64) -> Result<MockSession> {
            if self.panic_next_auth.swap(false, Ordering::SeqCst) {
                panic!("simulated panic in vendor C_Login");
            }
            self.open_auth_calls.fetch_add(1, Ordering::SeqCst);
            if self.assert_zero_open_on_auth.load(Ordering::SeqCst) {
                assert_eq!(
                    self.open_sessions.load(Ordering::SeqCst),
                    0,
                    "stale sessions must be closed outside the lock before C_Login"
                );
            }
            if self.fail_open_auth.load(Ordering::SeqCst) {
                return Err(Error::Pkcs11("backend unreachable".into()));
            }
            let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
            let open = self.open_sessions.fetch_add(1, Ordering::SeqCst) + 1;
            self.record_open_sessions(open);
            Ok(MockSession {
                epoch,
                slot,
                open_counter: Arc::clone(&self.open_sessions),
                on_drop: Arc::clone(&self.on_session_drop),
            })
        }

        fn open_sibling(&self, slot: u64) -> std::result::Result<MockSession, SiblingError> {
            self.open_sibling_calls.fetch_add(1, Ordering::SeqCst);
            let limit = self.sibling_limit.load(Ordering::SeqCst);
            let mut cur = self.open_sessions.load(Ordering::SeqCst);
            let prev = loop {
                if cur >= limit {
                    return Err(SiblingError::SessionLimit);
                }
                match self.open_sessions.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(prev) => break prev,
                    Err(actual) => cur = actual,
                }
            };
            self.record_open_sessions(prev + 1);
            let session = MockSession {
                epoch: self.epoch.load(Ordering::SeqCst),
                slot,
                open_counter: Arc::clone(&self.open_sessions),
                on_drop: Arc::clone(&self.on_session_drop),
            };
            if session.epoch < self.valid_epoch.load(Ordering::SeqCst) {
                // `session` drops here and releases the reserved quota.
                return Err(SiblingError::SessionClass(Error::Pkcs11(
                    "sibling session not logged in".into(),
                )));
            }
            Ok(session)
        }

        fn find_and_validate_key(
            &self,
            session: &MockSession,
            _key: &KeySpec,
        ) -> std::result::Result<u64, OpError> {
            if session.epoch < self.valid_epoch.load(Ordering::SeqCst) {
                return Err(OpError::SessionClass(Error::Pkcs11(
                    "session dead during lookup".into(),
                )));
            }
            if self.fail_find_terminal.load(Ordering::SeqCst) {
                return Err(OpError::Terminal(Error::Pkcs11(
                    "key not found on token".into(),
                )));
            }
            Ok(session.slot * 100 + session.epoch)
        }

        fn sign_with_key(
            &self,
            session: &MockSession,
            handle: u64,
            _key: &KeySpec,
            prepared_data: &[u8],
        ) -> std::result::Result<Vec<u8>, OpError> {
            self.sign_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(barrier) = &self.sign_barrier {
                barrier.wait();
            }
            let hook = self.on_sign.lock().unwrap().clone();
            if let Some(hook) = hook {
                if let Some(err) = hook(session.epoch) {
                    return Err(err);
                }
            }
            if self.fail_sign_terminal.load(Ordering::SeqCst) {
                return Err(OpError::Terminal(Error::Pkcs11("mechanism invalid".into())));
            }
            if self.always_fail_sign_session.load(Ordering::SeqCst)
                || session.epoch < self.valid_epoch.load(Ordering::SeqCst)
            {
                return Err(OpError::SessionClass(Error::Pkcs11(
                    "session handle invalid".into(),
                )));
            }
            let mut out = handle.to_be_bytes().to_vec();
            out.extend_from_slice(prepared_data);
            Ok(out)
        }
    }

    /// Invariant: a session-class error triggers one recovery (re-enumerating
    /// the slot and closing old sessions before C_Login) and succeeds.
    #[test]
    fn single_thread_recovers_and_re_enumerates_slot() {
        let pool = PoolCore::new(MockBackend::new(), 4).unwrap();
        let key = test_key();
        let sig1 = pool.sign(&key, b"msg1").unwrap();
        assert_eq!(&sig1[..8], &101u64.to_be_bytes());
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 1);

        // Simulate cluster failover moving the token to slot 7 and killing sessions.
        pool.backend.current_slot.store(7, Ordering::SeqCst);
        pool.backend.invalidate_all_sessions();

        let sig2 = pool.sign(&key, b"msg2").unwrap();
        assert_eq!(&sig2[..8], &702u64.to_be_bytes());
        assert_eq!(pool.backend.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 2);
    }

    /// Invariant: terminal (key/mechanism/policy) errors never trigger recovery.
    #[test]
    fn terminal_error_does_not_reopen_session() {
        let pool = PoolCore::new(MockBackend::new(), 4).unwrap();
        let key = test_key();
        pool.backend
            .fail_sign_terminal
            .store(true, Ordering::SeqCst);

        let err = pool.sign(&key, b"msg").unwrap_err();
        assert!(err.to_string().contains("mechanism invalid"));
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 1);
        assert_eq!(pool.backend.resolve_calls.load(Ordering::SeqCst), 0);
    }

    /// Invariant: every `sign()` call performs at most one recovery cycle even
    /// when starting from `NeedsRecovery` or when the backend keeps failing,
    /// and a session-class error after recovery never leaves the failed session
    /// marked `Active`.
    #[test]
    fn bounded_retry_on_persistently_dead_backend() {
        let pool = PoolCore::new(MockBackend::new(), 4).unwrap();
        let key = test_key();
        // Cache the key handle on the initial session (as `signer()` does), so
        // Call 1 reaches `sign_with_key` directly.
        pool.validate_key_eager(&key).unwrap();
        pool.backend.invalidate_all_sessions();
        pool.backend.fail_open_auth.store(true, Ordering::SeqCst);

        // Call 1: fails live sign, attempts 1 recovery (fails), leaves NeedsRecovery.
        assert!(pool.sign(&key, b"a").is_err());
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 2);
        assert_eq!(pool.backend.sign_calls.load(Ordering::SeqCst), 1);

        // Call 2: starts in NeedsRecovery; open succeeds, but sign still returns
        // a session-class error — must NOT perform a second recovery in the same
        // call, and must transition back to NeedsRecovery instead of leaving the
        // failed session Live.
        pool.backend.fail_open_auth.store(false, Ordering::SeqCst);
        pool.backend
            .always_fail_sign_session
            .store(true, Ordering::SeqCst);
        assert!(pool.sign(&key, b"b").is_err());
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 3);
        assert_eq!(pool.backend.sign_calls.load(Ordering::SeqCst), 2);
        assert!(matches!(
            pool.lock_state().unwrap().status,
            PoolStatus::NeedsRecovery { .. }
        ));

        // Call 3: backend is healthy again; because Call 2 left NeedsRecovery,
        // Call 3 recovers directly without wasting a doomed sign_with_key on
        // Call 2's failed session.
        pool.backend
            .always_fail_sign_session
            .store(false, Ordering::SeqCst);
        assert!(pool.sign(&key, b"c").is_ok());
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 4);
        assert_eq!(pool.backend.sign_calls.load(Ordering::SeqCst), 3);
    }

    /// Invariant: if slot re-enumeration fails closed during recovery (absent
    /// or ambiguous token), callers receive the resolution error and the pool
    /// recovers cleanly once the selector resolves again.
    #[test]
    fn recovery_fails_closed_when_slot_resolution_fails_and_recovers_later() {
        let pool = PoolCore::new(MockBackend::new(), 4).unwrap();
        let key = test_key();
        pool.backend.invalidate_all_sessions();
        pool.backend.fail_resolve_slot.store(true, Ordering::SeqCst);

        let err = pool.sign(&key, b"a").unwrap_err();
        assert!(err.to_string().contains("no initialized token matches"));
        // Must not call open_authenticated when slot resolution failed.
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 1);
        assert!(matches!(
            pool.lock_state().unwrap().status,
            PoolStatus::NeedsRecovery { .. }
        ));

        // Token reappears on a new slot; next sign resolves and recovers.
        pool.backend.current_slot.store(9, Ordering::SeqCst);
        pool.backend
            .fail_resolve_slot
            .store(false, Ordering::SeqCst);
        let sig = pool.sign(&key, b"b").unwrap();
        assert_eq!(&sig[..8], &902u64.to_be_bytes());
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 2);
    }

    /// Invariant: concurrent failover runs single-flight — 16 racing threads
    /// produce exactly 1 authenticated reopen and all 16 succeed.
    #[test]
    fn concurrent_failover_is_single_flight() {
        let pool = Arc::new(PoolCore::new(MockBackend::new(), 4).unwrap());
        let key = test_key();
        // Warm up pool before failover.
        assert!(pool.sign(&key, b"warm").is_ok());
        pool.backend.invalidate_all_sessions();

        let barrier = Arc::new(Barrier::new(16));
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..16)
                .map(|i| {
                    let p = Arc::clone(&pool);
                    let b = Arc::clone(&barrier);
                    let k = key.clone();
                    s.spawn(move || {
                        b.wait();
                        p.sign(&k, &[i as u8]).unwrap()
                    })
                })
                .collect();
            for h in handles {
                let sig = h.join().unwrap();
                assert!(!sig.is_empty());
            }
        });

        assert_eq!(
            pool.backend.open_auth_calls.load(Ordering::SeqCst),
            2,
            "16 concurrent failover callers must perform exactly 1 re-login"
        );
    }

    /// Invariant: concurrent callers against a backend where open succeeds but
    /// sign always returns a session-class error terminate cleanly (no livelock).
    #[test]
    fn concurrent_persistent_sign_failure_never_livelocks() {
        let pool = Arc::new(PoolCore::new(MockBackend::new(), 4).unwrap());
        let key = test_key();
        pool.backend
            .always_fail_sign_session
            .store(true, Ordering::SeqCst);

        let barrier = Arc::new(Barrier::new(8));
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let p = Arc::clone(&pool);
                    let b = Arc::clone(&barrier);
                    let k = key.clone();
                    s.spawn(move || {
                        b.wait();
                        assert!(p.sign(&k, b"msg").is_err());
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        });
    }

    /// Invariant: checked-out sessions execute `sign_with_key` in parallel
    /// outside the pool lock (4 threads meeting at a barrier inside `sign`
    /// would deadlock if serialized behind a single mutex).
    #[test]
    fn parallel_sessions_execute_sign_concurrently() {
        let mut backend = MockBackend::new();
        backend.sign_barrier = Some(Arc::new(Barrier::new(4)));
        let pool = Arc::new(PoolCore::new(backend, 4).unwrap());
        let key = test_key();

        std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|i| {
                    let p = Arc::clone(&pool);
                    let k = key.clone();
                    s.spawn(move || p.sign(&k, &[i as u8]).unwrap())
                })
                .collect();
            for h in handles {
                assert!(!h.join().unwrap().is_empty());
            }
        });

        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 1);
        assert_eq!(pool.backend.open_sibling_calls.load(Ordering::SeqCst), 3);
    }

    /// Invariant: hitting `CKR_SESSION_COUNT` while growing the pool adapts
    /// the effective cap downward and waits on existing sessions instead of
    /// failing callers or hammering `C_OpenSession`.
    #[test]
    fn session_count_limit_falls_back_to_existing_sessions() {
        let backend = MockBackend::new();
        // Only 2 sessions allowed even though max_sessions = 4.
        backend.sibling_limit.store(2, Ordering::SeqCst);
        let pool = Arc::new(PoolCore::new(backend, 4).unwrap());
        let key = test_key();

        let barrier = Arc::new(Barrier::new(6));
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..6)
                .map(|_| {
                    let p = Arc::clone(&pool);
                    let b = Arc::clone(&barrier);
                    let k = key.clone();
                    s.spawn(move || {
                        b.wait();
                        for _ in 0..10 {
                            assert!(p.sign(&k, b"msg").is_ok());
                        }
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        });

        assert!(pool.backend.open_sessions.load(Ordering::SeqCst) <= 2);
        assert!(pool.backend.max_open_sessions.load(Ordering::SeqCst) <= 2);
    }

    /// Regression: when a post-recovery failure drains an idle session and
    /// transitions to `NeedsRecovery`, a subsequent recoverer must wait for
    /// that drained idle session's `C_CloseSession` to finish before calling
    /// `C_Login` (preventing `CKR_USER_ALREADY_LOGGED_IN`).
    #[test]
    fn recovery_waits_for_drained_idle_sessions_to_close_after_post_recovery_failure() {
        let pool = Arc::new(PoolCore::new(MockBackend::new(), 4).unwrap());
        let key = test_key();
        pool.backend.invalidate_all_sessions();

        let a_entered_sign = Arc::new(Barrier::new(2));
        let a_proceed_sign = Arc::new(Barrier::new(2));
        let paused_once = Arc::new(AtomicBool::new(false));
        {
            let entered = Arc::clone(&a_entered_sign);
            let proceed = Arc::clone(&a_proceed_sign);
            let paused = Arc::clone(&paused_once);
            *pool.backend.on_sign.lock().unwrap() = Some(Arc::new(move |epoch| {
                if epoch == 2 && !paused.swap(true, Ordering::SeqCst) {
                    entered.wait();
                    proceed.wait();
                    return Some(OpError::SessionClass(Error::Pkcs11(
                        "post-recovery session dead".into(),
                    )));
                }
                None
            }));
        }

        // Thread A encounters the invalidated epoch-1 session, recovers to
        // epoch 2 (`recovered == true`), and pauses inside `sign_with_key`.
        let pool_a = Arc::clone(&pool);
        let key_a = key.clone();
        let handle_a = std::thread::spawn(move || pool_a.sign(&key_a, b"from-a"));

        a_entered_sign.wait();
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 2);

        // Open a second (sibling) epoch-2 session and return it to `idle`.
        assert!(pool.sign(&key, b"from-b").is_ok());
        assert_eq!(pool.lock_state().unwrap().idle.len(), 1);
        assert_eq!(pool.backend.open_sessions.load(Ordering::SeqCst), 2);

        // Hold the drained idle session mid-close (2nd drop in epoch 2; the
        // 1st drop is Thread A's own dead session in `handle_session_failure`).
        let epoch2_drops = Arc::new(AtomicUsize::new(0));
        let idle_drop_started = Arc::new(Barrier::new(2));
        let idle_drop_release = Arc::new(Barrier::new(2));
        {
            let drops = Arc::clone(&epoch2_drops);
            let started = Arc::clone(&idle_drop_started);
            let release = Arc::clone(&idle_drop_release);
            *pool.backend.on_session_drop.lock().unwrap() = Some(Arc::new(move |epoch| {
                if epoch == 2 && drops.fetch_add(1, Ordering::SeqCst) == 1 {
                    started.wait();
                    release.wait();
                }
            }));
        }

        // Let Thread A fail post-recovery, publish `NeedsRecovery`, and block
        // while closing the drained idle session outside the pool lock.
        a_proceed_sign.wait();
        idle_drop_started.wait();

        // Thread C enters recovery while the drained idle session is still open.
        let pool_c = Arc::clone(&pool);
        let key_c = key.clone();
        let handle_c = std::thread::spawn(move || pool_c.sign(&key_c, b"from-c"));

        while !matches!(
            pool.lock_state().unwrap().status,
            PoolStatus::Recovering {
                target_generation: 3
            }
        ) {
            std::thread::yield_now();
        }
        // Give Thread C time to attempt `open_authenticated` if the barrier
        // were missing; `assert_zero_open_on_auth` would panic immediately.
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(
            pool.backend.open_auth_calls.load(Ordering::SeqCst),
            2,
            "recovery must not call C_Login while drained idle sessions are still closing"
        );
        assert_eq!(pool.backend.open_sessions.load(Ordering::SeqCst), 1);
        assert_eq!(pool.lock_state().unwrap().closing_sessions, 1);

        // Finish closing the idle session so Thread C can proceed safely.
        idle_drop_release.wait();

        assert!(handle_a.join().unwrap().is_err());
        assert!(handle_c.join().unwrap().is_ok());
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 3);
        assert_eq!(pool.lock_state().unwrap().closing_sessions, 0);
    }

    /// Regression: `validate_key_eager` (backing `Pkcs11SessionPool::signer`)
    /// must discard dead sessions instead of returning them to `idle`, recover
    /// cleanly after a token reset before signer creation, and still keep
    /// healthy sessions on terminal key/curve errors without re-authenticating.
    #[test]
    fn validate_key_eager_discards_dead_sessions_and_recovers() {
        let pool = PoolCore::new(MockBackend::new(), 4).unwrap();
        let key = test_key();

        // 1. Token resets after pool creation and recovery is temporarily
        // unavailable: dead session must be discarded and pool must enter
        // `NeedsRecovery` rather than returning the dead session to `idle`.
        pool.backend.invalidate_all_sessions();
        pool.backend.fail_open_auth.store(true, Ordering::SeqCst);
        assert!(pool.validate_key_eager(&key).is_err());
        {
            let guard = pool.lock_state().unwrap();
            assert!(
                guard.idle.is_empty(),
                "dead session must never be returned to the idle pool"
            );
            assert!(matches!(guard.status, PoolStatus::NeedsRecovery { .. }));
        }
        assert_eq!(pool.backend.open_sessions.load(Ordering::SeqCst), 0);

        // Once the token returns, the next `validate_key_eager` recovers cleanly.
        pool.backend.fail_open_auth.store(false, Ordering::SeqCst);
        pool.validate_key_eager(&key).unwrap();
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 3);
        assert_eq!(pool.lock_state().unwrap().idle.len(), 1);

        // 2. Token resets again while healthy: `validate_key_eager` recovers in
        // a single call and caches the handle on the fresh epoch.
        pool.backend.invalidate_all_sessions();
        let key2 = KeySpec {
            label: "second-key".into(),
            id: None,
            algorithm: SignatureAlgorithm::Ecdsa(EcCurve::P256, HashAlgorithm::Sha256),
        };
        pool.validate_key_eager(&key2).unwrap();
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 4);
        assert!(pool.sign(&key2, b"msg").is_ok());
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 4);

        // 3. Terminal lookup failure (missing key / wrong curve): session is
        // healthy and returned to `idle` without triggering recovery.
        pool.backend
            .fail_find_terminal
            .store(true, Ordering::SeqCst);
        let missing_key = KeySpec {
            label: "missing-key".into(),
            id: None,
            algorithm: SignatureAlgorithm::Ecdsa(EcCurve::P256, HashAlgorithm::Sha256),
        };
        assert!(pool.validate_key_eager(&missing_key).is_err());
        assert_eq!(pool.backend.open_auth_calls.load(Ordering::SeqCst), 4);
        {
            let guard = pool.lock_state().unwrap();
            assert_eq!(guard.idle.len(), 1);
            assert!(matches!(guard.status, PoolStatus::Active { .. }));
        }
    }

    /// Invariant: a panic during recovery releases `Recovering` so waiting
    /// threads wake up cleanly instead of deadlocking forever.
    #[test]
    fn panic_during_recovery_unblocks_waiters() {
        let pool = Arc::new(PoolCore::new(MockBackend::new(), 2).unwrap());
        let key = test_key();
        pool.backend.invalidate_all_sessions();
        pool.backend.panic_next_auth.store(true, Ordering::SeqCst);

        let pool_ref = Arc::clone(&pool);
        let key_ref = key.clone();
        let panicked = std::thread::spawn(move || pool_ref.sign(&key_ref, b"a")).join();
        assert!(panicked.is_err());

        // Subsequent call must recover cleanly rather than hanging.
        assert!(pool.sign(&key, b"b").is_ok());
    }

    /// Invariant: session-lifecycle errors trigger recovery; key, mechanism,
    /// PIN, and open-only errors do not.
    #[test]
    fn session_class_error_classification() {
        use cryptoki::context::Function;

        for func in [
            Function::SignInit,
            Function::Sign,
            Function::GetAttributeValue,
            Function::FindObjects,
        ] {
            for rv in [
                RvError::SessionHandleInvalid,
                RvError::SessionClosed,
                RvError::DeviceError,
                RvError::DeviceMemory,
                RvError::DeviceRemoved,
                RvError::TokenNotPresent,
                RvError::TokenNotRecognized,
                RvError::UserNotLoggedIn,
                RvError::ObjectHandleInvalid,
                RvError::KeyHandleInvalid,
            ] {
                assert!(
                    is_session_class_error(&CrError::Pkcs11(rv, func)),
                    "{rv:?} from {func:?} must be session-class"
                );
            }
        }

        for rv in [
            RvError::SessionCount,
            RvError::MechanismInvalid,
            RvError::MechanismParamInvalid,
            RvError::KeyTypeInconsistent,
            RvError::KeySizeRange,
            RvError::KeyFunctionNotPermitted,
            RvError::DataInvalid,
            RvError::DataLenRange,
            RvError::ArgumentsBad,
            RvError::PinIncorrect,
            RvError::PinLocked,
            RvError::UserAlreadyLoggedIn,
        ] {
            assert!(
                !is_session_class_error(&CrError::Pkcs11(rv, Function::Sign)),
                "{rv:?} must NOT be session-class"
            );
        }
    }

    /// Invariant: `max_sessions == 0` is rejected at construction.
    #[test]
    fn zero_max_sessions_rejected() {
        assert!(PoolCore::new(MockBackend::new(), 0).is_err());
    }
}
