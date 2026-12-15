# Dependency ecosystem status

**Last reviewed:** 2026-12-15 (previous: 2026-12-09)
**Tool:** `cargo outdated --depth 1` against the top-level `Cargo.toml`
**Scope:** all direct dependencies, plus compatible transitive updates and `cargo audit`.

This document records which direct-dep major bumps are currently
*ecosystem-blocked* — i.e. the upstream crate has shipped a new major,
but other direct deps we still need haven't caught up to the new
trait version, so taking the bump unilaterally produces trait-bound
errors at compile time. It exists so that future `cargo outdated`
runs don't re-litigate the same investigation: the blockers and the
upstream gating versions are listed up front.

## Status at a glance

**All three RustCrypto trait waves are taken.** Every direct dependency sits
on a single trait line: `digest 0.11`, `signature 3`, `rand_core 0.10`,
`elliptic-curve 0.14` (hybrid-array), `pkcs8 0.11` / `spki 0.8` / `der 0.8`,
`crypto-bigint 0.7`, `cipher 0.5`. The lockfile now contains sha3 0.11
(direct dependency and slh-dsa) and sha3 0.12 (ml-kem 0.3.4); these are
internal hash implementations sharing digest 0.11, with no exchanged types.

| Crate | Current | Latest | Reason held |
|---|---|---|---|
| `sha3` | 0.11.0 | 0.12.0 | 0.12 removed `EagerHash`; current HMAC/HKDF/DSA and SLH-DSA consumers require the old API |

`cargo outdated --depth 1` reports only this row after the update.
The exact Ed448/X448 prerelease pins are still the latest published releases.

### SHA-3 compatibility evidence (registry sources)

| Consumer | Requirement / API |
|---|---|
| `hmac 0.13.0` | `digest = 0.11.2`; `Hmac<D: EagerHash>` |
| `hkdf 0.13.0` | uses HMAC and its `EagerHash` bound |
| `dsa 0.7.0` | `digest = 0.11`; signing uses eager hash cores |
| `slh-dsa 0.2.0` | `sha3 = 0.11` |
| `ml-kem 0.3.8` | `sha3 = 0.12` internally |

Revisit the direct SHA-3 bump when these consumers support the new hash
implementation. No probe was needed: the upstream type bounds and removed
exports establish the blocker.

Deliberately removed: `rand` (replaced by `getrandom::SysRng` everywhere),
`generic-array` (gone with digest 0.10), the unused provider-neutral
`pkcs8 0.10` dependency, and the `pkcs8-pq` alias (now plain `pkcs8 0.11`).

### Updates applied on 2026-12-15 (release 0.8.3)

- MSRV raised from Rust 1.88 to Rust 1.89 (`Cargo.toml`, `README.md`, CI).
- Direct dependencies: `ecdsa` `0.17.0 -> 0.17.1` (replacing yanked `0.17.0`;
  adopted raw unpadded prehash input for FIPS 186-5 `bits2int`), `p521`
  `0.14.0 -> 0.14.1`, `aes` `0.9.2 -> 0.9.4`, `ml-kem` `0.3.7 -> 0.3.8`,
  `aws-lc-rs` `1.19.0 -> 1.20.0`, `ml-dsa` `0.1.2 -> 0.1.3`, `rustls`
  `0.23.48 -> 0.23.49`.
- Lockfile patches via `cargo update`: `autocfg` `1.5.1 -> 1.5.2`,
  `aws-lc-fips-sys` `0.14.4 -> 0.14.5`, `aws-lc-sys` `0.47.0 -> 0.48.0`,
  `cc` `1.13.0 -> 1.14.0`, `cpufeatures` `0.3.1 -> 0.3.2`,
  `find-msvc-tools` `0.1.17 -> 0.1.18`, `hybrid-array` `0.4.15 -> 0.4.16`,
  `keccak` `0.2.2 -> 0.2.3`, `module-lattice` `0.2.6 -> 0.2.7`; dropped
  `fs_extra 1.3.0`.
- Verification: `cargo audit --deny warnings` clean (0 vulnerabilities, 0
  warnings, 153 packages, 1,650 advisories); RustCrypto full tests (229 passed)
  and AWS-LC full tests (83 passed), including cross-implementation P-521
  FIPS 186-5 verification; `cargo clippy -- -D warnings` and `cargo +1.89.0 check`
  on both feature sets, and `cargo fmt -- --check` all pass.

### Updates applied on 2026-12-09 (release 0.8.2)

- Direct dependencies: `slh-dsa` `0.2.0-rc.5 -> 0.2.0` (stable), `ml-kem`
  `0.3.4 -> 0.3.7`, `crypto-bigint` `0.7.11 -> 0.7.12`, `getrandom`
  `0.4.3 -> 0.4.4`, `rustls` `0.23.47 -> 0.23.48`; manifest floor bumps for
  `ml-dsa` (`0.1.2`) and `aws-lc-rs` (`1.19`).
- Lockfile patches via `cargo update`: `block-buffer` `0.12.1 -> 0.12.2`,
  `cc` `1.12.0 -> 1.13.0`, `ctutils` `0.4.8 -> 0.4.9`, `find-msvc-tools`
  `0.1.16 -> 0.1.17`, `memchr` `2.8.3 -> 2.8.4`, `module-lattice`
  `0.2.4 -> 0.2.6`, `r-efi` `6.0.0 -> 7.2.0`, `rustc-hash` `2.1.3 -> 2.1.4`,
  `serde` / `serde_core` / `serde_derive` `1.0.229 -> 1.0.230` (resolving
  yanked-crate audit warnings).
- Verification: `cargo audit --deny warnings` clean (0 vulnerabilities, 0
  warnings, 154 packages, advisory DB `35cac1c5`); `cargo test --locked --lib
  --features legacy,post-quantum` (198 passed); AWS-LC `--no-default-features
  --features aws-lc,legacy,post-quantum,pkcs11` (52 passed); clippy on both
  feature sets, `cargo +1.88.0 check --locked --features legacy,post-quantum`,
  and `cargo fmt --all -- --check` all pass.

---

## Wave taken — digest 0.11 / signature 3 / rand_core 0.10 / elliptic-curve 0.14 (2026-10-16)

The last blocker was `rsa`: every other crate in Waves 1 and 3 had shipped
a final, but `rsa 0.10` exists only as release candidates. The decision was
to pin `rsa = "=0.10.0-rc.19"` (same precedent as `slh-dsa` and
`ed448-goldilocks`) and take the whole wave in one commit.

### Why take an rsa release candidate

- It is the only way to get Brainpool curves (`bp256`/`bp384 0.14` need
  `elliptic-curve 0.14`), and to unify the trait lines the post-quantum
  crates already pulled in.
- rc.19 drops `num-bigint-dig` (and with it `rand 0.8`), closing the
  RUSTSEC-2026-0097 exposure.
- rc.19's `PaddingScheme` / `RandomizedSigner` APIs take a *fallible*
  `TryCryptoRng` and run every private operation with RSA blinding when an
  RNG is supplied. Kryptering supplies `getrandom::SysRng` on all of them.
- **It does not fix the Marvin attack.** RUSTSEC-2023-0071 lists no patched
  version and names rc.18 as still affected. The audit ignore stays, with
  rewritten rationale, in `.cargo/audit.toml`.

Completed on 2026-11-09: stable `rsa 0.10.0` is now selected with a caret
requirement, and the refreshed advisory database marks it as patched.

### Direct-dep bumps taken

```
digest         0.10 -> 0.11
sha1, sha2     0.10 -> 0.11
sha3           0.10 -> 0.11   (NOT 0.12, see status table)
md-5           0.10 -> 0.11
ripemd         0.1  -> 0.2
hmac, hkdf, pbkdf2   0.12 -> 0.13
rsa            0.9  -> =0.10.0-rc.19
ecdsa          0.16 -> 0.17
dsa            0.6  -> 0.7    (+ `hazmat` feature: SigningKey is gated)
p256/p384/p521 0.13 -> 0.14
ed25519-dalek  2.1  -> 3.0    (+ `alloc` feature: pkcs8 encode impls need it)
x25519-dalek   2.0  -> 3.0
signature      2    -> 3      (features rand_core, digest)
pkcs8-pq       ->  pkcs8 0.11 (alias removed)
rand           removed
generic-array  removed
pkcs8 0.10     removed (was unused)
dev-deps: rand 0.8 -> getrandom 0.4 + rand_core 0.10 (`UnwrapErr(SysRng)`)
```

### Source fallout (all in kryptering's own code)

- **rsa rc.19**: `BigUint` -> `rsa::BoxedUint`; `n().bits()` is now `u32`
  (`src/key.rs`, `src/software/sign.rs`); PKCS#1 v1.5 and PSS signing use
  `RandomizedSigner::try_sign_with_rng(&mut getrandom::SysRng, ..)`
  (blinding, RNG failure -> `Error::Crypto`); OAEP / PKCS#1 v1.5 transport
  go through `rsa::traits::PaddingScheme::{encrypt, decrypt(Some(rng), ..)}`;
  `Oaep::<D, MGD>::new_with_mgf_hash()` and `label: Option<Box<[u8]>>`, so
  the old UTF-8-only label restriction is gone (RFC 8017 octet strings are
  passed through byte-for-byte). `RsaPrivateKey::new` refuses < 1024 bits,
  so the PSS salt-capacity unit tests build synthetic public moduli.
- **ecdsa 0.17 / elliptic-curve 0.14**: `VerifyingKey::from_encoded_point`
  gone (`p521::ecdsa::VerifyingKey::from(&PublicKey)`), `sec1::ToEncodedPoint`
  deprecated (`ToSec1Point::to_sec1_point`), `EncodedPoint` alias gone
  (`PublicKey::from_sec1_bytes` parses and validates in one step),
  `SecretKey::random` / `SigningKey::random` deprecated (`Generate`).
- **dsa 0.7**: `DigestSigner`/`DigestVerifier` take a closure that updates
  the digest; `Signature::from_components -> Option`; `r()/s()` are
  `NonZero<BoxedUint>` (`to_be_bytes_trimmed_vartime`).
- **hmac 0.13**: `new_from_slice` moved to `KeyInit`.
- **RNG**: `src/backend.rs` `fill_random` uses `getrandom::fill`. No
  `rand_core 0.6` trait remains, so ADR 0001's split is retired.
- No changes were needed in `src/kdf.rs`, `src/pkcs12.rs`, `src/hazmat/`,
  the PKCS#11 provider, or the AWS-LC provider.

### Verification

- clippy `--all-targets -D warnings` clean for default,
  `rustcrypto,legacy,post-quantum` and `aws-lc,legacy`
- lib tests: 146 (default), 150 (rustcrypto complete), 19 (aws-lc,legacy);
  provider_baseline / provider_parity / tls_provider pass on both providers;
  FIPS known answers pass; SoftHSM2 integration test passes
- `cargo +1.88.0 check --locked` passes (after the `aes 0.9.2` hold)
- `cargo audit --deny warnings` exits 0 (148 deps scanned, down from 179)
- AWS-LC feature tree contains no RustCrypto primitive crate and no longer
  carries `pkcs8 0.10` / `spki 0.7` / `der 0.7`

---

## Recently unblocked — post-quantum pre-release wave (2026-06-01)

The post-quantum crates were previously pinned to exact pre-releases
because their APIs were still churning. Finals (or newer RCs) have now
shipped and were taken together in this update:

| Crate | Was | Now | Pin style |
|---|---|---|---|
| `ml-dsa` | `=0.1.0-rc.8` | `0.1.0` | caret (final) |
| `pkcs8-pq` (`pkcs8`) | `=0.11.0-rc.11` | `0.11.0` | caret (final) |
| `slh-dsa` | `0.2.0-rc.4` | `0.2.0-rc.5` | pre-release caret (still RC) |

`ml-dsa 0.1.0`, `pkcs8 0.11.0` final, and `slh-dsa 0.2.0-rc.5` resolve
together cleanly — they agree on the same `pkcs8 0.11`, `signature 3`,
and `digest 0.11` lines. New transitive deps pulled: `shake 0.1.0`,
`sponge-cursor 0.1.0` (both clean under `cargo audit`).

**Source fallout:** `ml-dsa 0.1.0` removed the `KeyGen` trait (in rc.8 it
was a blanket `impl<P> KeyGen for P` used only as a bound). Key generation
now lives on `SigningKey::<P>::generate()` via the new `Generate` trait.
kryptering never called `key_gen` — it generates keys via
`ExpandedSigningKey::<P>::from_seed` — so the fix was simply dropping the
now-nonexistent `+ ml_dsa::KeyGen` bound from the four
`P: ml_dsa::MlDsaParams + ml_dsa::KeyGen` sites in `src/software/sign.rs`.
No behavioural change; 96 lib tests still pass.

`slh-dsa` remains a release candidate (`0.2.0-rc.5`); it has no final yet.
Keep the pre-release caret pin until `slh-dsa 0.2.0` final ships.

---

## Recently unblocked — cipher 0.5 wave (2026-07-01)

The two blockers Wave 2 was waiting on both shipped finals since the
last review, so the whole wave was taken together in one migration:

| Blocker | Was | Now |
|---|---|---|
| `aes-gcm` | 0.10 (internal `aes 0.8`) | **0.11.0** (internal `aes 0.9`) |
| `pkcs5` (transitive, PBES2) | 0.7 (`des 0.8`) | **0.8.1** (`des 0.9`) |

Direct-dep bumps taken:

```
aes      0.8 -> 0.9
aes-gcm  0.10 -> 0.11
aes-kw   0.2 -> 0.3
cbc      0.1 -> 0.2
des      0.8 -> 0.9   (legacy feature)
```

`cipher` moved 0.4 -> 0.5 in the lockfile as a result. No half-wave:
every direct block-cipher dep moved at once.

**Source fallout** (all in kryptering's own code — verified against the
registry sources for each new major):

- **cbc 0.2 (`cipher 0.5`)**: the block-mode traits were renamed
  `BlockEncryptMut`/`BlockDecryptMut` -> `BlockModeEncrypt`/`BlockModeDecrypt`,
  and the padded helpers lost their `_mut` suffix
  (`encrypt_padded_mut`/`decrypt_padded_mut` -> `encrypt_padded`/`decrypt_padded`).
  `KeyIvInit::new_from_slices` and the `block_padding::NoPadding` path are
  unchanged. Touched `src/hazmat/aes_cbc.rs`, `src/software/cipher.rs`
  (3DES-CBC), `src/software/keywrap.rs` (3DES-CBC). The 3DES sites also
  moved from `new(key.into(), iv.into())` to `new_from_slices(key, iv)?`
  because `&Array: From<&[u8]>` was removed from hybrid-array.
- **aes-kw 0.3**: `Kek<C>` was replaced by `AesKw<C>`; construction is now
  via `KeyInit::new_from_slice` (returns `Result`, no longer panics on bad
  length); `wrap`/`unwrap` were renamed `wrap_key`/`unwrap_key`. Touched
  `src/software/keywrap.rs`. The RFC 3394 / NIST SP 800-38F known-answer
  vectors still pass byte-for-byte, confirming the wrap output is identical.
- **aes-gcm 0.11**: no trait/method changes, but `Nonce::from_slice` is now
  deprecated in favour of `TryFrom` (hybrid-array). Replaced with
  `Nonce::from([u8; 12])` on the encrypt path and a checked `try_into` +
  `Nonce::from` on the decrypt path. Touched `src/software/cipher.rs`.

96 -> 107 lib tests passed under the then-current complete RustCrypto feature
set; clippy with all targets was clean and `cargo audit --deny warnings`
exited 0. Provider builds now use the explicit matrix documented in
`docs/providers.md`.

---

## Wave 2 — `cipher 0.5` / block-cipher majors — ✅ DONE (2026-07-01)

This wave is complete. `aes-gcm 0.11` and `pkcs5 0.8` shipped finals,
which were the two blockers (the former moved its internal `aes` to
0.9, the latter its `des` to 0.9), so `aes`, `aes-kw`, `cbc`, and `des`
were all bumped together on 2026-07-01. See "Recently unblocked —
cipher 0.5 wave" above for the blocker table and source fallout.

## Ed448 dependency (2026-07-23, updated 2026-12-03)

Kryptering pins `ed448-goldilocks =0.14.0-pre.15`, because that is still a
pre-release and signature behavior must not change through an implicit update.
Draft-07 composite signatures no longer use Ed448; the dependency remains for
the standalone Ed448 API and X448 support. Its `alloc`, `signing`, and `pkcs8`
features are enabled.

The crate uses `signature 3`, `rand_core 0.10` and `elliptic-curve 0.14`,
which since the 2026-10-16 wave is the single trait line of the whole crate.
Revisit the exact pin, upstream audit status, and API calls when a final
`ed448-goldilocks 0.14` is released.

Since 0.7.0 the crate also backs standalone Ed448 keys (with its `pkcs8`
feature for RFC 8410 envelopes) and, through `x448 =0.14.0-pre.12`, X448
agreement. `x448` pins `ed448-goldilocks ^0.14.0-pre.15` exactly, so the
two must be bumped in the same change.

## Curve crates added for 0.7.0 (2026-10-16)

| Crate | Version | Features | Used for |
|---|---|---|---|
| `k256` | 0.14 | `arithmetic, ecdsa, ecdh, pkcs8, std` (no `schnorr`) | secp256k1 / ES256K |
| `bp256`, `bp384` | 0.14 | `arithmetic, ecdsa, pkcs8, sha256/sha384, std` | brainpoolP256r1 / P384r1 (`sha*` provides the RFC 6979 nonce digest) |
| `ecdsa` | 0.17 | `algorithm, pkcs8, der, std` | generic `SigningKey<C>` for the Brainpool curves |
| `elliptic-curve` | 0.14 | `ecdh, pkcs8, std` | `ecdh::diffie_hellman` for Brainpool |
| `x448` | `=0.14.0-pre.12` | `static_secrets` | X448 |

`bp256`/`bp384` 0.6.x (the old elliptic-curve 0.13 line) only shipped
`wip-arithmetic-do-not-use`, which is why Brainpool required the wave.

---

## What was actually pulled on 2026-11-09

Updated compatible dependencies and moved RSA from its exact release-candidate
pin to stable `rsa = "0.10"` in normal and dev dependencies:

```text
aws-lc-fips-sys      0.14.3           -> 0.14.4
aws-lc-rs            1.18.2           -> 1.19.0
aws-lc-sys           0.46.0           -> 0.47.0
cc                   1.8.0            -> 1.11.1
crypto-bigint        0.7.5            -> 0.7.11
ctutils              0.4.3            -> 0.4.8
der                  0.8.2            -> 0.8.3
elliptic-curve       0.14.1           -> 0.14.3
find-msvc-tools      0.1.14           -> 0.1.15
inout                0.2.3            -> 0.2.6
libc                 0.2.190          -> 0.2.191
log                  0.4.34           -> 0.4.35
ml-dsa               0.1.1            -> 0.1.2
ml-kem               0.3.2            -> 0.3.4
module-lattice       0.2.3            -> 0.2.4
pkcs1                0.8.0-rc.5       -> 0.8.0
rsa                  0.10.0-rc.19     -> 0.10.0
rustls-webpki        0.103.15         -> 0.103.16
syn                  3.0.9            -> 3.0.10
```

Added sha3 0.12.0 transitively through ml-kem; retained direct sha3 0.11.
RSA stable explicitly gates PKCS#1 v1.5 behind `pkcs1v15`, so both dependency
entries enable it. Renamed RSA key types to `PrivateKey` / `PublicKey` and
bigint queries to `bit_width` / `bit_width_vartime`, which upstream defines
as direct replacements. Raised the direct crypto-bigint minimum to 0.7.11
because the code now uses these names.

RSA stable also enforces a 1024-bit minimum when constructing or importing
public keys, including under `legacy`. Keep that upstream validation in
production. The existing PSS capacity tests use synthetic 512–536-bit moduli;
their fixture now uses `new_with_size_limits` to exercise the same encoding
boundaries without weakening production imports.

The refreshed RustSec database lists `rsa >= 0.10.0` as patched for
RUSTSEC-2023-0071. Removed the former Marvin exception from `.cargo/audit.toml`;
no advisory ignores remain. Historical sections below describe the state
at the time of each previous update.

Verification (Linux x86_64):

- `cargo test --locked`: default provider unit and integration suites pass.
- `cargo test --locked --features legacy,post-quantum,tls-ring`: 191 library
  tests plus provider baseline (12), parity (16), TLS (1), and other enabled
  integration tests pass.
- `cargo test --locked --no-default-features --features aws-lc,legacy,pkcs11,tls-aws-lc`:
  50 library tests plus provider baseline (12), parity (16), TLS (1), and
  other enabled integration tests pass.
- SoftHSM2 integration runs with `KRYPTERING_TEST_SOFTHSM2_MODULE` set to
  `/usr/lib/softhsm/libsofthsm2.so`; the complete PKCS#11 operation test passes.
- FIPS initialization (1), attestation (1), and known-answer (5) tests pass
  with `--no-default-features --features fips,tls-aws-lc`.
- Clippy with `--all-targets -- -D warnings` passes for default, complete
  RustCrypto plus ring TLS, and AWS-LC plus legacy/PKCS#11/AWS-LC TLS.
- `cargo +1.88.0 check --locked` passes.
- `cargo doc --locked --features legacy,post-quantum,tls-ring --no-deps`
  passes with `RUSTDOCFLAGS=-D warnings`.
- AWS-LC's normal dependency tree contains no RustCrypto primitive crate.
- `cargo audit --deny warnings` exits 0 with 154 dependencies scanned and
  no ignored advisories. `cargo outdated --depth 1` shows only AES and SHA-3.
- `cargo fmt --all -- --check` and `git diff --check` pass.

`--all-features` is deliberately invalid because document providers and TLS
providers are mutually exclusive; the explicit matrix above verifies them
separately. FIPS was tested locally on x86_64; ARM remains a CI check.

## What was actually pulled on 2026-10-16

`cargo update` compat-range patches (no Cargo.toml changes required),
notably clearing **four rustls advisories** (RUSTSEC-2026-0346, -0347,
-0348, -0349, all fixed in 0.23.46):

```
rustls        0.23.45 -> 0.23.46
aes           0.9.1   -> 0.9.3
aes-gcm       0.11.0  -> 0.11.1
aws-lc-rs     1.18.1  -> 1.18.2   (aws-lc-sys 0.45 -> 0.46, aws-lc-fips-sys 0.14.2 -> 0.14.3)
rand          0.8.7   -> 0.8.8
thiserror     2.0.18  -> 2.0.21
zeroize       1.9.0   -> 1.9.1
sha2          0.11.0  -> 0.11.1   (transitive, PQ line)
spki          0.8.0   -> 0.8.1
der           0.8.1   -> 0.8.2
hybrid-array  0.4.13  -> 0.4.15
cc            1.2.67  -> 1.8.0
bindgen       0.72.1  -> 0.73.2
libc, log, serde, syn, zerocopy, smallvec, ... (45 packages in total)
```

Pin held back deliberately (lockfile only):

```
aes  0.9.3 -> 0.9.2   (0.9.3 requires rustc 1.89; MSRV is 1.88)
```

After the update:
- clippy (`--all-targets -D warnings`) clean for default,
  `rustcrypto,legacy,post-quantum` and `aws-lc,legacy`
- lib tests: 146 (default), 150 (rustcrypto complete), 19 (aws-lc,legacy)
- provider_baseline / provider_parity / tls_provider pass on both providers
- `cargo audit --deny warnings` exits 0 (179 deps scanned)

## What was actually pulled on 2026-07-01

Direct-dep major bumps (the `cipher 0.5` wave — see "Recently unblocked
— cipher 0.5 wave" above for the source migration):

```
aes      0.8 -> 0.9
aes-gcm  0.10 -> 0.11
aes-kw   0.2 -> 0.3
cbc      0.1 -> 0.2
des      0.8 -> 0.9   (legacy)
# cipher 0.4 -> 0.5 followed transitively
```

`cargo update` compat-range patches (no Cargo.toml changes required),
notably clearing a **yanked** advisory:

```
crypto-bigint  0.7.3 -> 0.7.5   (0.7.3 was YANKED — cargo audit warning, now gone)
zeroize        1.8.2 -> 1.9.0
ml-dsa         0.1.0 -> 0.1.1
getrandom      0.4.2 -> 0.4.3
block-buffer   0.12.0 -> 0.12.1
hybrid-array   0.4.12 -> 0.4.13
log            0.4.30 -> 0.4.33
quote          1.0.45 -> 1.0.46
smallvec       1.15.1 -> 1.15.2
syn            2.0.117 -> 2.0.118
zerocopy(+derive) 0.8.50 -> 0.8.52
zeroize_derive 1.4.3 -> 1.5.0
```

Pin held back deliberately (dropped on 2026-10-16 together with digest 0.10):

```
generic-array  0.14.9 -> 0.14.7 (pinned)
```

`generic-array 0.14.9` added a `#[deprecated(note = "please upgrade to
generic-array 1.x")]` attribute to `from_slice`, which fires 12 times in
`src/digest.rs` (via `p256::FieldBytes::from_slice`) and breaks
`clippy -- -D warnings`. `from_slice` cannot be dropped without moving to
`generic-array 1.x`, which is gated behind the `digest 0.11` wave (Wave 1,
still blocked on `rsa 0.10`). Pinning to `0.14.7` — the last 0.14 release
without the deprecation attribute — keeps clippy clean without touching the
digest-0.10-era code. Drop this pin when Wave 1 is taken.

After the update (before selectable providers were introduced):
- the complete RustCrypto feature set built cleanly
- the complete RustCrypto library suite passed 107 tests
- clippy with all targets was clean
- `cargo audit --deny warnings` exits 0 (127 deps scanned, no yanked crates)

## What was actually pulled on 2026-06-01

Direct-dep major bumps (post-quantum pre-release wave — see "Recently
unblocked" above):

```
ml-dsa    0.1.0-rc.8   -> 0.1.0    (KeyGen bound dropped in src/software/sign.rs)
pkcs8-pq  0.11.0-rc.11 -> 0.11.0
slh-dsa   0.2.0-rc.4   -> 0.2.0-rc.5
```

`cargo update` compat-range patches (no Cargo.toml changes required):

```
autocfg        1.5.0   -> 1.5.1
cmov           0.5.3   -> 0.5.4
cpubits        0.1.0   -> 0.1.1
crypto-common  0.2.1   -> 0.2.2
digest         0.11.2  -> 0.11.3   (transitive, PQ line)
hashbrown      0.17.0  -> 0.17.1
hybrid-array   0.4.10  -> 0.4.12
libc           0.2.185 -> 0.2.186
log            0.4.29  -> 0.4.30
memchr         2.8.0   -> 2.8.1
module-lattice 0.2.1   -> 0.2.3
serde_json     1.0.149 -> 1.0.150
serdect        0.4.2   -> 0.4.3
signature      3.0.0-rc.10 -> 3.0.0  (transitive, PQ line)
typenum        1.20.0  -> 1.20.1
zerocopy       0.8.48  -> 0.8.50
```

New transitive deps added: `shake 0.1.0`, `sponge-cursor 0.1.0`.

After the update (before selectable providers were introduced):
- the complete RustCrypto feature set and its individual combinations built
- the complete RustCrypto library suite passed 96 tests
- clippy with all targets was clean
- `cargo audit --deny warnings` exits 0 (155 deps scanned)

## What was actually pulled on 2026-04-23

`cargo update` picked up these compat-range patches (no Cargo.toml
changes required):

```
cmov      0.5.2  -> 0.5.3
ctutils   0.4.0  -> 0.4.2
libc      0.2.184 -> 0.2.185
rand      0.8.5  -> 0.8.6
rand_core 0.10.0 -> 0.10.1
semver    1.0.27 -> 1.0.28
sha3      0.10.8 -> 0.10.9
spki      0.8.0-rc.4 -> 0.8.0
typenum   1.19.0 -> 1.20.0
```

After the update (before selectable providers were introduced):
- the complete RustCrypto feature set built cleanly
- the complete RustCrypto library suite passed 93 tests
- clippy with all targets was clean
- `cargo audit --deny warnings` exits 0

## How to re-evaluate

```bash
cargo outdated --depth 1
```

Expected "behind" rows and why (as of 2026-11-09): `sha3 0.12` (EagerHash,
see status table) and `aes 0.9.4` (MSRV). Anything else that appears as a new major is a
new wave: read the crate's registry `Cargo.toml` for the trait crate it
pins, probe with a one-line `Cargo.toml` edit if unclear, and take the
whole wave in one commit as was done above.
