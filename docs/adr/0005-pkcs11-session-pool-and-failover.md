# ADR 0005 - Bounded PKCS#11 session pooling and single-flight failover

**Status:** Accepted
**Date:** 2026-12-15
**Related:** [ADR 0003](0003-cryptographic-input-and-token-validation.md),
[ADR 0004](0004-pkcs11-module-lifetime.md),
[provider guidance](../providers.md)

## Context

`Pkcs11Signer` (and the other fixed-session PKCS#11 operation types) hold a
single `Arc<Mutex<cryptoki::session::Session>>`. That design has two limits in
long-lived, high-concurrency HSM deployments:

1. **Permanent session poisoning on failover.** When the backing HSM cluster
   member fails over, the transport drops, or the token resets, `C_Sign` fails
   with a session/transport error forever because the session handle cannot be
   replaced without rebuilding the signer from scratch.
2. **Full serialization of concurrent signing.** Every thread sharing a signer
   serializes behind one `Mutex<Session>` across the entire HSM round-trip,
   causing mutex convoying and steep p99 latency spikes even when the HSM or
   cluster can serve multiple PKCS#11 sessions in parallel.

At the same time, Kryptering's existing PKCS#11 security boundaries must remain
intact:

- [ADR 0003](0003-cryptographic-input-and-token-validation.md) requires
  `C_Login` to fail closed on `CKR_USER_ALREADY_LOGGED_IN` so supplied PINs are
  genuinely authenticated, requires `CKA_EC_PARAMS` curve checks on signature
  keys, and requires reading `CKA_MODULUS` on every RSA operation under
  exclusive session ownership.
- [ADR 0004](0004-pkcs11-module-lifetime.md) governs process-lifetime module
  retention and fork rejection before PKCS#11 calls.

An initial single-session failover prototype (`Mutex<PoolState>` dropping its
lock before calling `open_session_bytes`) exposed three concurrency hazards:
racing callers during failover all invoked `C_Login` simultaneously and failed
with `CKR_USER_ALREADY_LOGGED_IN`; entering on `Dead` bypassed the retry bound
and risked an unbounded reopen loop under contention; and holding one session
still serialized all steady-state `C_Sign` calls while acquiring two nested
mutexes.

## Decision

### Separate token session pooling from per-key signers

Introduce `Pkcs11SessionPool` and `PooledPkcs11Signer` in `kryptering::pkcs11::pool`
(re-exported from `kryptering::pkcs11`), keeping `Pkcs11Signer` unchanged for
deployments whose audit or FIPS policy requires one fixed session handle.

- **`Pkcs11SessionPool`** owns a `Pkcs11Provider`, the login PIN in a
  `Zeroizing<Vec<u8>>`, a bounded session cap (`DEFAULT_MAX_SESSIONS = 4`,
  configurable via `with_max_sessions`, minimum 1), and the pool state machine.
  Multiple `PooledPkcs11Signer` instances for different keys on the same token
  are created from one pool via `pool.signer(...)` / `pool.signer_by_id(...)`,
  sharing one login epoch, one session cap, and one failover coordinator
  without hitting `CKR_USER_ALREADY_LOGGED_IN`.
- **`PooledPkcs11Signer::new`** (and `with_max_sessions` / `new_by_id`)
  remains a convenience constructor that creates a dedicated pool for
  single-key deployments.
- Neither type prints the retained PIN in `Debug`.

### Lazy multi-session checkout outside the pool lock

PKCS#11 login state (`CKS_RW_USER_FUNCTIONS`) is application-wide per token,
not per session:

- Pool construction opens and authenticates session #1 eagerly via `C_Login`,
  failing closed on `CKR_USER_ALREADY_LOGGED_IN` just like
  `Pkcs11Provider::open_session`.
- Steady-state `sign()` pops an idle `(Session, handles)` entry under a short
  pool lock, releases the lock, and runs `validate_rsa_key` + `C_Sign` with
  exclusive ownership of that raw `Session` (no nested `Mutex<Session>` and no
  pool lock held during HSM I/O).
- When all checked-out sessions are busy and `in_flight < effective_max_sessions`,
  a caller opens a sibling session via `C_OpenSession` outside the lock without
  calling `C_Login`, verifies via `C_GetSessionInfo` that the session entered
  `CKS_RW_USER_FUNCTIONS` / `CKS_RO_USER_FUNCTIONS` (treating a public session
  as a lost login that triggers recovery), and caches per-session resolved key
  handles.
- If a token reports `CKR_SESSION_COUNT` while growing past session #1, the
  pool lowers `effective_max_sessions` to the live count and waits on existing
  sessions instead of failing callers or spinning on `C_OpenSession`.
- `prepare_sign_data` borrows caller data via `Cow<'_, [u8]>` so non-ECDSA
  mechanisms avoid per-call full-payload heap copies, and ECDSA pre-hashing
  runs once before the pool retry loop.

### Generation-tagged single-flight failover with slot re-enumeration

`Pkcs11Provider` retains its original slot selector (`SingleInitialized`,
`SlotId`, or `Token { label, serial }`). On normal calls the bound `Slot` is
reused without `C_GetSlotList`; on recovery the provider re-enumerates slots
using the original selector.

Session failures are classified strictly:

- **Session-class errors** (`SessionHandleInvalid`, `SessionClosed`,
  `DeviceError`, `DeviceMemory`, `DeviceRemoved`, `TokenNotPresent`,
  `TokenNotRecognized`, `UserNotLoggedIn`, `ObjectHandleInvalid`,
  `KeyHandleInvalid`) trigger recovery. `ObjectHandleInvalid` and
  `KeyHandleInvalid` are included because private token objects disappear after
  `C_Logout` or HA failover; if a key was genuinely deleted, recovery runs once
  and surfaces the missing-key error cleanly.
- **Terminal errors** (policy rejections such as undersized RSA moduli, wrong
  curves, `MechanismInvalid`, `KeyFunctionNotPermitted`, `DataInvalid`,
  `PinIncorrect`, `SessionCount`) return immediately without reopening.

Recovery runs single-flight via `PoolStatus::{Active, NeedsRecovery, Recovering, AuthFailed}`
and a `Condvar`:

1. Dead and idle sessions are always dropped (invoking `C_CloseSession`)
   **outside** the pool mutex so a stalled network HSM close never blocks other
   threads.
2. Exactly one thread transitions `Active` / `NeedsRecovery` to
   `Recovering { target_generation }` and waits until both `in_flight == 0` and
   `closing_sessions == 0` so every checked-out, opening, and drained-idle
   session from the previous epoch has closed before `C_Login` runs.
3. The recoverer calls `resolve_slot()` and `open_raw_authenticated_session()`,
   then either publishes `Active { generation: target_generation, slot }` (and
   resets `effective_max_sessions`), latches `AuthFailed` on fatal credential
   errors (`CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED`, `CKR_PIN_EXPIRED`,
   `CKR_PIN_INVALID`, `CKR_PIN_LEN_RANGE`, `CKR_USER_PIN_NOT_INITIALIZED`) so
   later callers cannot lock out the token by retrying a stale PIN, or records
   a transient error and transitions to `NeedsRecovery`, waking all waiters via
   `notify_all()`.
4. RAII guards (`RecoveryGuard`, `SiblingOpenGuard`, `CheckedOutSession`,
   `ClosingSessionsGuard`) ensure panics release `in_flight` /
   `closing_sessions` and exit `Recovering` without deadlocking waiters.
5. Every `sign()` / `signer()` call tracks `recovered: bool` across all state
   arms (including stale sibling-open handoffs overlapping recovery) and caps
   operations to at most two attempts and one recovery cycle, preventing
   unbounded retry loops or livelocks against a degraded backend.
6. Each `PooledPkcs11Signer` receives a unique binding ID and pins verifiable
   key-specific identity material (`CKA_UNIQUE_ID`, `CKA_PUBLIC_KEY_INFO`,
   `CKA_MODULUS`, or `CKA_EC_POINT` on `CKO_PRIVATE_KEY`, alongside `CKA_KEY_TYPE`,
   `CKA_ID`, `CKA_PUBLIC_EXPONENT`, `CKA_EC_PARAMS`, and `CKA_CHECK_VALUE`). On
   PKCS#11 v2.40 tokens where EC/EdDSA private keys omit public/unique
   attributes, a unique companion `CKO_PUBLIC_KEY` is accepted only after a
   fresh random domain-separated `C_Sign` + `C_Verify` challenge proves the
   private and public objects form a key pair. Only ECDSA and EdDSA use this
   fallback. RSA keys must expose key-specific identity material on the private
   object. The proof helper also enforces the RSA modulus policy before each
   token operation in case the fallback expands to RSA in the future.
   Keys without verifiable identity fail closed with `Error::Key`. Recreating a
   signer on the same pool always performs a fresh lookup, dropping a signer
   evicts its cached binding, and sibling or post-failover sessions fail closed
   with `Error::Key` if the key behind a label changed.

### Security parity with ADR 0003 and ADR 0004

- `PooledPkcs11Signer` enforces `require_fips_approved`, `CKA_EC_PARAMS` curve
  validation (eagerly on construction and on each session's first lookup),
  per-use `CKA_MODULUS` RSA strength validation (2048-bit floor; 1024-bit in
  non-FIPS `legacy`), and ECDSA raw `r || s` output-length validation.
- Raw session opens and slot re-enumeration run `MODULE_CONTEXTS.check_process()`
  (fork rejection) and `ensure_backend()` (mandatory FIPS initialization).
- Retaining the PIN in `Zeroizing<Vec<u8>>` is an explicit tradeoff required
  for automatic re-login; callers that cannot retain a PIN in process memory
  should keep `Pkcs11Signer`.

## Tradeoffs and alternatives

- **Single-session failover only (no pool).** Rejected: a single `Mutex<Session>`
  provides zero concurrency scaling and exhibits severe p99 mutex convoying
  under multi-threaded load, while lazy multi-session pooling keeps single-thread
  footprint identical (1 session) and scales transparently under load.
- **Sharing one global login cache across independent `Pkcs11Provider` instances.**
  Rejected: bypassing `CKR_USER_ALREADY_LOGGED_IN` across unrelated providers
  would violate ADR 0003's guarantee that every `open_session` call authenticates
  the supplied PIN. Sharing is instead explicit through `Pkcs11SessionPool`.
- **Background health-check / reconnect thread.** Rejected: Kryptering has no
  runtime or thread-spawning policy, and lazy on-demand single-flight recovery
  avoids idle HSM chatter while bounding failover cost to one reopen.

## Verification

- The 18 unit tests in `src/pkcs11/pool.rs` cover exclusion of RSA from
  companion proofs, slot re-enumeration on failover, fail-closed slot resolution
  and later recovery, terminal error non-retry, strict single-recovery bound
  from `NeedsRecovery` without leaving failed sessions `Active`, recovery
  waiting for drained idle sessions to finish closing after a post-recovery
  failure, eager key binding discarding dead sessions and recovering after a
  pre-signer token reset, `AuthFailed` latching on fatal PIN errors, bounded
  stale sibling-open handoff across overlapping failovers, per-signer key
  identity pinning and signer recreation across key relabelling, rejection of
  non-key-specific identity metadata, 16-thread single-flight failover with
  exactly 1 `C_Login`, zero livelock on persistent sign failures, true 4-thread
  parallel execution outside the pool lock, `CKR_SESSION_COUNT` cap adaptation
  with atomic mock quota enforcement, panic safety during recovery, and
  `RvError` classification across `SignInit`, `Sign`, `GetAttributeValue`,
  `FindObjects`, and `Login`.
- **SoftHSM2 integration tests (`tests/pkcs11_softhsm.rs`)**: multi-key sharing
  on one `Pkcs11SessionPool`, `Debug` PIN non-leakage, ADR 0003 rejection of
  512/1024-bit RSA keys and independent second pools, single-thread recovery
  after `C_CloseAllSessions` and `C_Logout`, pre-signer recovery, full and
  private-only key relabelling / rotation detection (including sign/verify
  proof against an unchanged companion public key), rejection of private keys
  lacking verifiable identity material, stale-PIN latching without locking
  SoftHSM2, and 5 rounds × 8-thread concurrent failover with 0 failures.
- **Release SoftHSM2 concurrency benchmark (100 ops/thread, full ADR 0003
  per-use `CKA_MODULUS` validation active)**:

  | Workload | Threads | `Pkcs11Signer` | `PooledPkcs11Signer` (`max=4`) | `PooledPkcs11Signer` (`max=8`) |
  |---|---:|---:|---:|---:|
  | ECDSA P-256 | 1 | 6,555 ops/s (p99 0.19 ms) | 6,416 ops/s (p99 0.20 ms) | 3,583 ops/s (p99 0.66 ms) |
  | ECDSA P-256 | 4 | 4,097 ops/s (p99 14.2 ms) | 11,275 ops/s (p99 0.73 ms) | 7,342 ops/s (p99 3.52 ms) |
  | ECDSA P-256 | 8 | 4,011 ops/s (p99 26.7 ms) | 7,839 ops/s (p99 10.9 ms) | 6,262 ops/s (p99 6.88 ms) |
  | RSA-2048 | 1 | 393 ops/s (p99 6.52 ms) | 391 ops/s (p99 3.28 ms) | 408 ops/s (p99 5.28 ms) |
  | RSA-2048 | 4 | 377 ops/s (p99 12.0 ms) | 1,038 ops/s (p99 8.45 ms) | 1,300 ops/s (p99 7.82 ms) |
  | RSA-2048 | 8 | 353 ops/s (p99 261.7 ms) | 930 ops/s (p99 103.6 ms) | 1,414 ops/s (p99 17.4 ms) |

  At 4 threads, the default pool size (`4`) delivers 2.75× throughput on both
  ECDSA P-256 (19× lower p99) and RSA-2048; at 8 threads on RSA-2048,
  `max_sessions = 8` delivers 4.0× throughput and 15× lower p99 latency.

