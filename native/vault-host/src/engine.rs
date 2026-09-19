// SPDX-License-Identifier: MPL-2.0
//
// Vault state machine + request handlers (Build Plan §5.1).
//
// States:
//   Uninitialized -> no usable vault metadata on disk.
//   Locked        -> vault exists, MK not currently held in memory.
//   Unlocked      -> MK held in memory (this process unwrapped it this session).
//   Erased        -> cryptographic erasure done; terminal.
//
// The engine owns the `HardwareSecretProvider` and the `Vault`. It enforces:
//   * weak-secret rejection in software-fallback mode,
//   * the no-recovery acknowledgement at setup,
//   * the counter policy (increment-before-attempt, reset-on-success, erase at
//     the limit) and escalating delays,
//   * the crypto-erasure ordering (provider.invalidate first).
//
// Responses are built as `serde_json::Value` so each request can carry its own
// shape while always including `id` and `ok`.

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::counter::{delay_ms_for_failures, AttemptBudget};
use crate::error::{ErrorCode, Result, VaultError};
use crate::hardware::{self, HardwareKind, HardwareSecretProvider};
use crate::kdf::Argon2Params;
use crate::protocol::{ErrorResponse, Request};
use crate::vault::Vault;

/// Minimum passphrase length accepted in SOFTWARE-fallback mode. Hardware-backed
/// modes can accept shorter secrets because the hardware enforces rate limiting;
/// software mode cannot, so we force entropy via length (and block all-digits).
pub const MIN_SOFTWARE_SECRET_LEN: usize = 12;

/// Maximum accepted software-mode secret length, in UTF-8 bytes, checked before
/// any structural analysis runs. No legitimate passphrase needs more than this;
/// the cap exists to bound `check_software_secret_strength`'s own work against a
/// pathological `setup` request submitting a secret sized close to the 1 MiB
/// frame cap (`protocol::MAX_MESSAGE_LEN`) — see the `is_periodic` doc comment
/// for the specific quadratic-time issue this closes off. Checked on the raw
/// byte length (cheap, no allocation) before the string is ever collected into
/// a `Vec<char>`.
pub const MAX_SOFTWARE_SECRET_LEN: usize = 512;

/// Upper bound on the configurable attempt budget. High enough for any sane
/// policy, low enough that the lockout still actually fires. An unbounded budget
/// silently disables cryptographic erasure.
pub const MAX_ATTEMPTS_LIMIT: u32 = 1000;

/// Minimum number of DISTINCT characters a software-mode passphrase must contain.
/// Blocks trivial low-entropy strings that pass a raw length check
/// (e.g. "aaaaaaaaaaaa").
pub const MIN_SOFTWARE_SECRET_DISTINCT: usize = 5;

/// High-level vault state, reported on the wire as `state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Uninitialized,
    Locked,
    Unlocked,
    Erased,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Uninitialized => "uninitialized",
            State::Locked => "locked",
            State::Unlocked => "unlocked",
            State::Erased => "erased",
        }
    }
}

/// The engine: holds the vault, the provider, and the in-memory unlock state.
pub struct Engine {
    vault: Vault,
    provider: Box<dyn HardwareSecretProvider>,
    /// Argon2 params used for NEW vaults. Existing vaults use their persisted
    /// params (read from metadata) regardless of this.
    setup_params: Argon2Params,
    /// In-memory unlocked Master Key for this session, if unlocked. Zeroized on
    /// drop / on lock.
    mk: Option<Zeroizing<[u8; crate::kdf::KEY_LEN]>>,
    /// Cached "erased this session" flag so we report Erased even if a metadata
    /// read transiently fails after we just erased.
    erased_session: bool,
}

impl Engine {
    /// Build an engine rooted at the vault directory, auto-detecting the best
    /// available hardware provider (software in the default build).
    pub fn new(vault_dir: impl Into<std::path::PathBuf>) -> Self {
        let dir = vault_dir.into();
        let provider = hardware::detect(&dir);
        Engine {
            vault: Vault::new(dir),
            provider,
            setup_params: Argon2Params::default(),
            mk: None,
            erased_session: false,
        }
    }

    /// Construct with an explicit provider and Argon2 params.
    ///
    /// Intended for TESTS (unit and the separate integration-test crate, which
    /// cannot see `#[cfg(test)]` items) to inject a `SoftwareFallback` plus
    /// `Argon2Params::testing_cheap()` for speed. Production code uses
    /// [`Engine::new`], which auto-detects the provider and uses safe default
    /// params. Exposed (not `cfg(test)`) only so integration tests can call it;
    /// it performs no unsafe action on its own.
    pub fn with_provider(
        vault_dir: impl Into<std::path::PathBuf>,
        provider: Box<dyn HardwareSecretProvider>,
        setup_params: Argon2Params,
    ) -> Self {
        Engine {
            vault: Vault::new(vault_dir.into()),
            provider,
            setup_params,
            mk: None,
            erased_session: false,
        }
    }

    /// Compute the current state from disk + session.
    fn current_state(&self) -> Result<State> {
        if self.erased_session {
            return Ok(State::Erased);
        }
        match self.vault.load_meta()? {
            None => Ok(State::Uninitialized),
            Some(meta) if meta.erased => Ok(State::Erased),
            Some(_) => {
                if self.mk.is_some() {
                    Ok(State::Unlocked)
                } else {
                    Ok(State::Locked)
                }
            }
        }
    }

    fn hardware_kind(&self) -> HardwareKind {
        self.provider.kind()
    }

    /// Dispatch one parsed request to its handler, returning the JSON response.
    /// Errors from handlers are converted to the standard error envelope here so
    /// every code path yields a well-formed response that echoes `id`.
    pub fn handle(&mut self, req: Request) -> Value {
        let id = req.id();
        let result = match &req {
            Request::Status { id } => self.handle_status(*id),
            Request::Setup {
                id,
                secret,
                max_attempts,
                acknowledge_no_recovery,
            } => self.handle_setup(
                *id,
                secret.as_str(),
                *max_attempts,
                *acknowledge_no_recovery,
            ),
            Request::Unlock { id, secret } => self.handle_unlock(*id, secret.as_str()),
            Request::Lock { id } => self.handle_lock(*id),
            Request::Erase { id, confirm } => self.handle_erase(*id, *confirm),
            Request::Unknown { .. } => Err(VaultError::invalid_request("unknown request type")),
        };
        match result {
            Ok(v) => v,
            Err(e) => serde_json::to_value(ErrorResponse::from_error(id, &e))
                .unwrap_or_else(|_| json!({"id": id.unwrap_or(0), "ok": false, "error": "internal", "message": "response serialization failed"})),
        }
    }

    /// Convenience for tests / the main loop: parse raw JSON bytes and handle.
    /// (The main loop uses `protocol::parse_frame` + `handle` directly; this is
    /// here so integration tests can drive the engine without re-framing.)
    pub fn handle_json_bytes(&mut self, payload: &[u8]) -> Value {
        match crate::protocol::parse_frame(payload) {
            Ok(req) => self.handle(req),
            Err(e) => serde_json::to_value(ErrorResponse::from_error(None, &e)).unwrap_or_else(
                |_| json!({"id": 0, "ok": false, "error": "internal", "message": "x"}),
            ),
        }
    }

    fn handle_status(&self, id: i64) -> Result<Value> {
        let state = self.current_state()?;
        let max_attempts = match self.vault.load_meta()? {
            Some(m) if !m.erased => m.max_attempts,
            _ => 0,
        };
        let attempts_remaining = if matches!(state, State::Locked | State::Unlocked) {
            // A counter that cannot be read trustworthily must not be reported
            // as a fresh budget: fail closed to 0 remaining. This has to match
            // the unlock path's posture exactly. `read_counter()` returns Ok(0)
            // for a *deleted* counter (never-written and missing-after-setup look
            // identical to it), but `handle_unlock` treats a missing counter on an
            // initialized vault as tamper and erases (see `counter_present()` gate
            // below). Reporting `max_attempts - 0 = full budget` there would make
            // the status indicator advertise a fresh budget for a vault the next
            // unlock will irreversibly erase. Gate on presence first, then value.
            if !self.provider.counter_present() {
                0
            } else {
                match self.provider.read_counter() {
                    Ok(used) => max_attempts.saturating_sub(used),
                    Err(_) => 0,
                }
            }
        } else {
            0
        };
        Ok(json!({
            "id": id,
            "ok": true,
            "state": state.as_str(),
            "hardware": self.hardware_kind().as_str(),
            "maxAttempts": max_attempts,
            "attemptsRemaining": attempts_remaining,
        }))
    }

    fn handle_setup(
        &mut self,
        id: i64,
        secret: &str,
        max_attempts: u32,
        acknowledge_no_recovery: bool,
    ) -> Result<Value> {
        // Serialize against concurrent setup/unlock/erase on the same vault dir.
        let _lock = self.vault.lock_exclusive()?;
        // Already initialized (and not erased) -> reject. An erased vault is
        // also "already been set up"; require an explicit fresh start only via a
        // clean directory, so we reject setup over an erased vault too with
        // already-initialized (its metadata still exists). This is deliberate:
        // re-setup must be an explicit out-of-band action, not silent.
        match self.current_state()? {
            State::Locked | State::Unlocked => {
                return Err(VaultError::already_initialized());
            }
            State::Erased => {
                // Allow re-initialization after erasure: the data is already
                // gone, so creating a brand-new vault here is safe and is the
                // expected recovery-from-erase flow. Fall through to setup.
            }
            State::Uninitialized => {}
        }

        // No-recovery acknowledgement is mandatory.
        if !acknowledge_no_recovery {
            return Err(VaultError::no_recovery_not_acknowledged());
        }

        // Sanity-bound max_attempts. 0 would mean "erase on first try"; reject.
        // Also cap it: an unbounded budget (e.g. u32::MAX) turns the lockout into
        // "effectively never erase", quietly defeating the control — reject that
        // rather than accept an attacker-friendly (or fat-fingered) value.
        if max_attempts == 0 || max_attempts > MAX_ATTEMPTS_LIMIT {
            return Err(VaultError::invalid_request(format!(
                "maxAttempts must be between 1 and {MAX_ATTEMPTS_LIMIT}"
            )));
        }

        // Weak-secret check ONLY in software-fallback mode (hardware enforces
        // rate-limiting so short secrets are acceptable there; software cannot).
        if self.hardware_kind() == HardwareKind::Software {
            check_software_secret_strength(secret)?;
        }

        // Reset the session erased flag if we are re-initializing post-erase, and
        // ensure no stale erased metadata blocks the new vault: create() will
        // overwrite vault.json with a fresh (non-erased) record. We also clear
        // any session MK.
        self.erased_session = false;
        self.mk = None;

        let meta = self
            .vault
            .create(secret.as_bytes(), max_attempts, self.setup_params, self.provider.as_ref())?;

        Ok(json!({
            "id": id,
            "ok": true,
            "state": State::Locked.as_str(),
            "hardware": meta.hardware.as_str(),
            "maxAttempts": meta.max_attempts,
        }))
    }

    fn handle_unlock(&mut self, id: i64, secret: &str) -> Result<Value> {
        let state = self.current_state()?;
        match state {
            State::Uninitialized => return Err(VaultError::not_initialized()),
            State::Erased => return Err(VaultError::erased()),
            // An unlock on an already-unlocked vault is a RE-AUTHENTICATION:
            // it re-verifies the secret under the same counter policy as a
            // locked unlock (increment before the attempt, reset on success,
            // erase at the limit). Returning unverified success here would make
            // `unlock` useless as a gate for sensitive re-actions — any secret
            // would "work" while the session is unlocked. A failed re-auth
            // keeps the session unlocked (the caller already holds it) but
            // burns budget exactly like a locked attempt.
            State::Unlocked | State::Locked => {}
        }

        // Serialize the whole attempt against other concurrently-spawned host
        // processes so the counter read-modify-write cannot be raced (many real
        // guesses consuming one budget slot). Held until this function returns.
        let _lock = self.vault.lock_exclusive()?;

        let meta = self
            .vault
            .load_meta()?
            .ok_or_else(VaultError::not_initialized)?;

        // Re-check erasure under the lock. The pre-lock `current_state()` check
        // above is advisory: a second host process on the same vault dir can
        // erase during the window between that check and acquiring the exclusive
        // lock. If it did, `meta.erased` is now set — finalize and report the
        // true `erased` state rather than proceeding into the attempt path (which
        // would burn a counter increment on an already-dead vault and surface a
        // misleading `internal` error).
        if meta.erased {
            self.finalize_erase()?;
            return Ok(json!({
                "id": id,
                "ok": false,
                "error": "erased",
                "state": State::Erased.as_str()
            }));
        }

        // Authenticate the lockout policy BEFORE acting on max_attempts. In
        // hardware mode the MAC key is sealed, so a tampered vault.json (e.g. an
        // inflated attempt budget) is detected and we fail closed. A gone secret
        // surfaces as Erased and is finalized like any other erased read.
        match self.vault.verify_policy_mac(&meta, self.provider.as_ref()) {
            Ok(()) => {}
            Err(e) if e.code == ErrorCode::Erased => {
                self.finalize_erase()?;
                return Ok(json!({
                    "id": id,
                    "ok": false,
                    "error": "erased",
                    "state": State::Erased.as_str()
                }));
            }
            Err(e) => return Err(e), // tamper -> refuse, no unlock, no budget change
        }

        // The counter is written at setup and only removed by tampering/FS loss.
        // A configured vault whose counter has vanished must NOT be handed a
        // fresh budget (the rollback the counter exists to prevent): fail closed,
        // same posture as a corrupt counter.
        if !self.provider.counter_present() {
            self.finalize_erase()?;
            return Ok(json!({
                "id": id,
                "ok": false,
                "error": "erased",
                "state": State::Erased.as_str()
            }));
        }

        // COUNTER POLICY: increment BEFORE the attempt and persist immediately.
        // A corrupt/tampered counter reads as Erased (fail closed); complete
        // the erasure so the reported state is the real state.
        let attempt_number = match self.provider.increment_counter() {
            Ok(n) => n,
            Err(e) if e.code == ErrorCode::Erased => {
                self.finalize_erase()?;
                return Ok(json!({
                    "id": id,
                    "ok": false,
                    "error": "erased",
                    "state": State::Erased.as_str()
                }));
            }
            Err(other) => return Err(other),
        };
        let budget = AttemptBudget::evaluate(attempt_number, meta.max_attempts);

        // Try to unwrap the MK.
        match self.vault.unwrap_mk(&meta, secret.as_bytes(), self.provider.as_ref()) {
            Ok(mk) => {
                // The MK unwrapped under an authenticated AEAD, so knowledge of
                // the secret is cryptographically proven RIGHT HERE. Reset the
                // counter first, before touching the container: proving the
                // secret is the event the budget exists to gate, so a subsequent
                // container read that fails (truncated/corrupt `container.enc`)
                // must NOT burn budget on a user who demonstrably knows the
                // secret — otherwise repeated correct unlocks against a corrupt
                // container would walk the counter to the limit and erase.
                //
                // Resetting unconditionally on success is INTENTIONAL, whatever
                // the counter's prior value. In software mode the counter file
                // offers no offline protection anyway (a disk imager restores it
                // at will — see SoftwareFallback's warning); only hardware modes
                // make the budget non-bypassable.
                self.provider.reset_counter()?;
                // Load the container into memory (proves the MK is good
                // end-to-end). A failure here is surfaced as-is (a non-budget
                // error) with the counter already reset.
                let _profile = self.vault.read_container(&mk)?;
                // (_profile holds the decrypted profile blob; in the full
                // product vault-ui/host would expose it to Gecko via the chosen
                // container mechanism. v1 keeps it in memory then drops it,
                // zeroized, since we don't mount a FS here.)
                self.mk = Some(mk);
                Ok(json!({"id": id, "ok": true, "state": State::Unlocked.as_str()}))
            }
            Err(e) if e.code == ErrorCode::Erased => {
                // The hardware secret is gone (corrupt/removed) -> effectively
                // erased. Surface as erased.
                self.finalize_erase()?;
                Ok(json!({"id": id, "ok": false, "error": "erased", "state": State::Erased.as_str()}))
            }
            Err(e) if e.code == ErrorCode::BadSecret => {
                if budget.at_limit {
                    // Final failed attempt -> cryptographic erasure.
                    self.finalize_erase()?;
                    Ok(json!({
                        "id": id,
                        "ok": false,
                        "error": "erased",
                        "state": State::Erased.as_str()
                    }))
                } else {
                    let delay = delay_ms_for_failures(attempt_number);
                    Ok(json!({
                        "id": id,
                        "ok": false,
                        "error": "bad-secret",
                        "attemptsRemaining": budget.remaining_after_this,
                        "delayMs": delay,
                    }))
                }
            }
            // Any other error (internal) propagates as an error envelope without
            // consuming the "logical" attempt budget beyond the increment we
            // already persisted (which is the conservative, fail-safe choice).
            Err(other) => Err(other),
        }
    }

    fn handle_lock(&mut self, id: i64) -> Result<Value> {
        match self.current_state()? {
            State::Uninitialized => return Err(VaultError::not_initialized()),
            State::Erased => return Err(VaultError::erased()),
            _ => {}
        }
        // Drop (zeroize) the in-memory MK. In the full product this is also where
        // the container FS would be unmounted / re-sealed.
        self.mk = None;
        Ok(json!({"id": id, "ok": true, "state": State::Locked.as_str()}))
    }

    fn handle_erase(&mut self, id: i64, confirm: bool) -> Result<Value> {
        if !confirm {
            return Err(VaultError::invalid_request("erase requires confirm == true"));
        }
        // Serialize against concurrent unlock/setup so an erase cannot interleave
        // with a counter update on the same vault dir.
        let _lock = self.vault.lock_exclusive()?;
        match self.current_state()? {
            State::Uninitialized => {
                // Nothing to erase. Be lenient: report erased state (the goal,
                // "no recoverable data", already holds) but mark it explicitly.
                self.finalize_erase()?;
                Ok(json!({"id": id, "ok": true, "state": State::Erased.as_str()}))
            }
            State::Erased => {
                Ok(json!({"id": id, "ok": true, "state": State::Erased.as_str()}))
            }
            State::Locked | State::Unlocked => {
                self.finalize_erase()?;
                Ok(json!({"id": id, "ok": true, "state": State::Erased.as_str()}))
            }
        }
    }

    /// Perform cryptographic erasure and update session state.
    ///
    /// The in-memory MK is dropped FIRST and UNCONDITIONALLY: an erase must never
    /// leave a usable key in memory (or the session reporting `unlocked`), even
    /// if the on-disk erase steps below error out. `erased_session` is only set
    /// once `vault.erase` reports success, so a genuine erase failure surfaces as
    /// an error and the state does not falsely claim `erased`.
    fn finalize_erase(&mut self) -> Result<()> {
        self.mk = None; // Zeroizing drop wipes the key bytes.
        self.vault.erase(self.provider.as_ref())?;
        self.erased_session = true;
        Ok(())
    }
}

/// Reject weak secrets in software-fallback mode: block all-digit secrets (PINs)
/// and anything shorter than `MIN_SOFTWARE_SECRET_LEN`. Returns `weak-secret`.
///
/// This is the honest compensation for the absence of hardware rate-limiting:
/// without a non-extractable hardware secret, an offline attacker's only cost is
/// Argon2id per guess, so the passphrase MUST carry real entropy.
pub fn check_software_secret_strength(secret: &str) -> Result<()> {
    // Bound the work below *before* doing anything else. `secret.len()` is the
    // UTF-8 byte length (a `str` field, O(1), no allocation) and is always >=
    // the char count checked next, so this cap also bounds every subsequent
    // O(n)/O(n log n) pass over the collected characters. See the security
    // fixed-issue note on `is_periodic` for why this cap exists at all: without
    // it, a `setup` request could submit a secret sized close to the 1 MiB
    // frame cap and previously drove this function's periodicity check
    // quadratic, hanging the vault host (and the exclusive vault-directory lock
    // `handle_setup` holds for the whole request) for well over a minute on a
    // single crafted frame.
    if secret.len() > MAX_SOFTWARE_SECRET_LEN {
        return Err(VaultError::weak_secret(format!(
            "software-mode secret must be at most {MAX_SOFTWARE_SECRET_LEN} bytes"
        )));
    }
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() < MIN_SOFTWARE_SECRET_LEN {
        return Err(VaultError::weak_secret(format!(
            "software-mode secret must be at least {MIN_SOFTWARE_SECRET_LEN} characters (no hardware rate-limiting)"
        )));
    }
    if !secret.is_empty() && chars.iter().all(|c| c.is_ascii_digit()) {
        return Err(VaultError::weak_secret(
            "software-mode secret must not be all digits (a numeric PIN is offline-guessable)",
        ));
    }
    // Too few distinct characters => very low entropy despite the length
    // (e.g. "aaaaaaaaaaaa", "abababababab").
    let distinct: std::collections::BTreeSet<char> = chars.iter().copied().collect();
    if distinct.len() < MIN_SOFTWARE_SECRET_DISTINCT {
        return Err(VaultError::weak_secret(format!(
            "software-mode secret is too repetitive (needs at least {MIN_SOFTWARE_SECRET_DISTINCT} distinct characters)"
        )));
    }
    // Reject a fully periodic string (a short block repeated to length), e.g.
    // "qwertyqwerty" or "abcabcabcabc". Reuses the `chars` slice already
    // collected above instead of having `is_periodic` collect its own copy.
    if is_periodic(&chars) {
        return Err(VaultError::weak_secret(
            "software-mode secret is a repeated pattern; use a non-repeating passphrase",
        ));
    }
    // HONEST LIMIT: this catches structural weakness (short, all-digit,
    // low-distinct, periodic) but NOT dictionary words or leaked passwords
    // (e.g. "password1234") — that needs a wordlist/zxcvbn-class estimator,
    // tracked as a follow-up. The primary defense remains Argon2id cost.
    Ok(())
}

/// True if `chars` is a non-trivial repetition of a shorter block (period < len).
///
/// Operates on Unicode scalar values, not bytes: an earlier byte-doubling
/// implementation trimmed one *byte* off each end and would silently return
/// `false` when the first or last character was multi-byte UTF-8 (the byte
/// offset landed mid-character, `str::get` returned `None`), so a fully periodic
/// non-ASCII passphrase like "ééééééééééé…" bypassed the periodicity filter.
///
/// SECURITY FIXED ISSUE: the previous implementation doubled `chars` and
/// linearly scanned for every rotation offset (`doubled[start..start+n] ==
/// chars[..]` for `start` in `1..n`), an O(n) slice-equality check run O(n)
/// times — O(n²) overall with no cap on `n` from the caller at the time. A
/// `setup` request's `secret` has no length limit of its own (only the 1 MiB
/// frame cap applied), so a single crafted request could hang the vault host
/// for well over a minute while holding the exclusive per-vault-directory lock
/// (`Engine::handle_setup`), blocking every other concurrently-spawned host
/// process's `setup`/`unlock`/`erase` on the same vault for the duration — a
/// local denial-of-service confirmed empirically before this fix. This
/// implementation instead computes the string's smallest period in O(n) time
/// via the KMP failure function: `chars` has a period `p < n` iff `p = n -
/// failure[n-1]` evenly divides `n`, a standard result (the failure function
/// gives the length of the longest proper prefix that is also a suffix of
/// `chars[..=i]`, so `n - failure[n-1]` is the string's shortest period).
/// `check_software_secret_strength` additionally caps input length before
/// calling this, so the two fixes are independent and each closes the DoS on
/// its own.
fn is_periodic(chars: &[char]) -> bool {
    let n = chars.len();
    if n < 2 {
        return false;
    }
    // failure[i] = length of the longest proper prefix of chars[..=i] that is
    // also a suffix of chars[..=i] (the classic KMP failure/pi function).
    let mut failure = vec![0usize; n];
    let mut k = 0usize;
    for i in 1..n {
        while k > 0 && chars[i] != chars[k] {
            k = failure[k - 1];
        }
        if chars[i] == chars[k] {
            k += 1;
        }
        failure[i] = k;
    }
    let period = n - failure[n - 1];
    period < n && n.is_multiple_of(period)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::SoftwareFallback;
    use tempfile::tempdir;

    fn engine(dir: &std::path::Path) -> Engine {
        Engine::with_provider(
            dir.to_path_buf(),
            Box::new(SoftwareFallback::new(dir.to_path_buf())),
            Argon2Params::testing_cheap(),
        )
    }

    const GOOD: &str = "a strong enough passphrase";

    #[test]
    fn weak_secret_checks() {
        assert!(check_software_secret_strength("123456").is_err()); // short + digits
        assert!(check_software_secret_strength("1234567890123").is_err()); // all digits
        assert!(check_software_secret_strength("short").is_err()); // too short
        // Low-entropy despite adequate length:
        assert!(check_software_secret_strength("aaaaaaaaaaaa").is_err()); // 1 distinct char
        assert!(check_software_secret_strength("abababababab").is_err()); // 2 distinct + periodic
        assert!(check_software_secret_strength("qwertyqwerty").is_err()); // repeated block
        // Multibyte, high-distinct, adequate length, but still a repeated block:
        // only the periodicity check can reject it, and it must not be defeated by
        // the leading multi-byte character. (Byte-offset trimming used to skip it.)
        assert!(check_software_secret_strength("αβγδεζαβγδεζ").is_err());
        assert!(check_software_secret_strength(GOOD).is_ok());
        assert!(check_software_secret_strength("correct horse battery").is_ok());
    }

    /// Test-only convenience: `is_periodic` takes an already-collected `&[char]`
    /// in production code (so callers can reuse one collection across checks);
    /// tests still read most naturally against string literals.
    fn periodic(s: &str) -> bool {
        let chars: Vec<char> = s.chars().collect();
        is_periodic(&chars)
    }

    #[test]
    fn periodicity_detector() {
        assert!(periodic("abcabcabc"));
        assert!(periodic("xxxxxx"));
        assert!(!periodic("abcabca")); // not a whole repetition
        assert!(!periodic("a strong enough passphrase"));
        assert!(!periodic(""));
        // Multibyte / non-ASCII: the detector must operate on scalar values, not
        // bytes. A leading multi-byte char used to make byte-trimming return false.
        assert!(periodic("éééééé")); // period 1, multi-byte
        assert!(periodic("αβγδεζαβγδεζ")); // period 6, multi-byte
        assert!(periodic("😀🎈😀🎈😀🎈")); // period 2, 4-byte chars
        assert!(!periodic("é strong enough")); // non-periodic, multi-byte lead
    }

    #[test]
    fn periodicity_detector_runs_in_linear_time_on_large_input() {
        // Regression test for the confirmed algorithmic-complexity DoS: prior to
        // the KMP rewrite this took over 100s on a ~1 MiB near-periodic input
        // while holding the vault's exclusive lock. A generous wall-clock bound
        // (well under a second even on slow CI) catches any reintroduction of
        // quadratic behavior without being flaky about exact timing.
        let mut s = String::with_capacity(200_000);
        for _ in 0..40_000 {
            s.push_str("abcde");
        }
        s.push('!'); // break exact periodicity; still worst-case-shaped input
        let start = std::time::Instant::now();
        let chars: Vec<char> = s.chars().collect();
        let result = is_periodic(&chars);
        assert!(!result);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "is_periodic took {:?} on a 200,001-character input; expected linear time",
            start.elapsed()
        );
    }

    #[test]
    fn setup_rejects_oversized_secret_before_any_structural_check() {
        // A secret over MAX_SOFTWARE_SECRET_LEN must be rejected fast, before
        // the (now-linear, but still real) per-character checks run at all.
        let huge = "a".repeat(MAX_SOFTWARE_SECRET_LEN + 1);
        let start = std::time::Instant::now();
        let result = check_software_secret_strength(&huge);
        assert!(result.is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(200));
    }

    #[test]
    fn setup_rejects_unbounded_max_attempts() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        let r = e.handle_json_bytes(
            format!(
                r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true,"maxAttempts":4000000000}}"#
            )
            .as_bytes(),
        );
        assert_eq!(r["error"], "invalid-request");
    }

    #[test]
    fn naive_policy_metadata_tamper_is_detected_on_unlock() {
        // An attacker inflates maxAttempts in vault.json WITHOUT recomputing the
        // policy MAC. The MAC catches the mismatch and refuses to act on the
        // inflated budget.
        //
        // HONEST SCOPE: this proves detection of a NAIVE edit only. In SOFTWARE
        // mode the MAC key is derived from the on-disk secret material (there is
        // no sealed hardware key), so a local attacker who can read the vault dir
        // can recompute a VALID MAC over their inflated budget — this test does
        // NOT prove resistance to that, and software mode explicitly offers no
        // offline protection (see the reset-on-success note in handle_unlock and
        // SoftwareFallback's warning). The property is only load-bearing where a
        // hardware-sealed MAC key exists (TPM/Secure Enclave), which is gated off
        // in the default CI feature set. Renamed from the former
        // `..._fails_closed_on_unlock` so the name does not overclaim.
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true,"maxAttempts":3}}"#)
                .as_bytes(),
        );
        // Rewrite maxAttempts directly on disk (leaving the MAC stale).
        let meta_path = d.path().join("vault.json");
        let raw = std::fs::read_to_string(&meta_path).unwrap();
        let mut meta: Value = serde_json::from_str(&raw).unwrap();
        meta["maxAttempts"] = serde_json::json!(4_000_000_000u64);
        std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();

        // Unlock must refuse (integrity failure), not proceed on the inflated
        // budget.
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":2,"secret":"nope nope nope"}"#);
        assert_eq!(r["ok"], false, "tampered metadata must not unlock: {r}");
        assert_eq!(r["error"], "internal");
    }

    #[test]
    fn deleting_the_counter_after_setup_fails_closed() {
        // Deleting counter.bin to wipe accumulated failed attempts must NOT hand
        // back a fresh budget; a configured vault with a missing counter fails
        // closed (into erasure, same posture as a corrupt counter).
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true,"maxAttempts":3}}"#)
                .as_bytes(),
        );
        std::fs::remove_file(d.path().join("counter.bin")).unwrap();

        let r = e.handle_json_bytes(
            format!(r#"{{"type":"unlock","id":2,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["ok"], false, "missing counter must fail closed: {r}");
        assert_eq!(r["error"], "erased");
        assert_eq!(r["state"], "erased");
    }

    #[test]
    fn status_reports_zero_budget_when_counter_missing_after_setup() {
        // A configured vault whose counter.bin has been deleted must NOT be
        // advertised by `status` as having a fresh budget: the very next unlock
        // treats the missing counter as tamper and erases, so the indicator must
        // fail closed to 0 remaining (matching the unlock path's posture).
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true,"maxAttempts":6}}"#)
                .as_bytes(),
        );
        std::fs::remove_file(d.path().join("counter.bin")).unwrap();

        let r = e.handle_json_bytes(br#"{"type":"status","id":2}"#);
        assert_eq!(r["state"], "locked");
        assert_eq!(
            r["attemptsRemaining"], 0,
            "status must not advertise a fresh budget for a vault the next unlock will erase: {r}"
        );
    }

    #[test]
    fn correct_secret_with_corrupt_container_does_not_burn_budget() {
        // If container.enc is truncated/corrupt but the secret is correct, the MK
        // unwraps (secret is cryptographically proven) — the counter must reset,
        // never walk toward erasure. Repeated correct unlocks against a corrupt
        // container must never erase the vault or consume budget.
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true,"maxAttempts":2}}"#)
                .as_bytes(),
        );
        // Burn one attempt so the counter is non-zero going in.
        e.handle_json_bytes(br#"{"type":"unlock","id":2,"secret":"wrong passphrase!!"}"#);
        // Corrupt the container.
        std::fs::write(d.path().join("container.enc"), b"garbage").unwrap();

        for i in 0..4 {
            let r = e.handle_json_bytes(
                format!(r#"{{"type":"unlock","id":{},"secret":"{GOOD}"}}"#, 10 + i).as_bytes(),
            );
            assert_eq!(r["ok"], false, "corrupt container yields an error: {r}");
            assert_ne!(r["error"], "erased", "a correct secret must never erase: {r}");
            assert_ne!(r["error"], "bad-secret", "the secret is correct: {r}");
        }
        // The vault is still alive and the budget was reset (not consumed).
        let r = e.handle_json_bytes(br#"{"type":"status","id":99}"#);
        assert_eq!(r["state"], "locked");
        assert_eq!(r["attemptsRemaining"], 2, "budget must be reset, not burned: {r}");
    }

    #[test]
    fn setup_requires_ack() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["ok"], false);
        assert_eq!(r["error"], "no-recovery-not-acknowledged");
    }

    #[test]
    fn setup_rejects_weak_in_software() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        let r = e.handle_json_bytes(
            br#"{"type":"setup","id":1,"secret":"123456","acknowledgeNoRecovery":true}"#,
        );
        assert_eq!(r["error"], "weak-secret");
    }

    #[test]
    fn full_happy_path_roundtrip() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());

        // setup
        let r = e.handle_json_bytes(
            format!(
                r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true}}"#
            )
            .as_bytes(),
        );
        assert_eq!(r["ok"], true, "setup: {r}");
        assert_eq!(r["state"], "locked");

        // status -> locked
        let r = e.handle_json_bytes(br#"{"type":"status","id":2}"#);
        assert_eq!(r["state"], "locked");
        assert_eq!(r["hardware"], "software");
        assert_eq!(r["maxAttempts"], 6);

        // unlock (correct)
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"unlock","id":3,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["ok"], true, "unlock: {r}");
        assert_eq!(r["state"], "unlocked");

        // status -> unlocked, counter reset so attemptsRemaining == max
        let r = e.handle_json_bytes(br#"{"type":"status","id":4}"#);
        assert_eq!(r["state"], "unlocked");
        assert_eq!(r["attemptsRemaining"], 6);

        // lock
        let r = e.handle_json_bytes(br#"{"type":"lock","id":5}"#);
        assert_eq!(r["state"], "locked");

        // unlock again
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"unlock","id":6,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["state"], "unlocked");
    }

    #[test]
    fn already_initialized_rejected() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true}}"#)
                .as_bytes(),
        );
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":2,"secret":"{GOOD}","acknowledgeNoRecovery":true}}"#)
                .as_bytes(),
        );
        assert_eq!(r["error"], "already-initialized");
    }

    #[test]
    fn wrong_secret_increments_and_escalates() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true,"maxAttempts":6}}"#)
                .as_bytes(),
        );

        // 1st wrong: remaining 5, delay 0
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":2,"secret":"wrong passphrase!!"}"#);
        assert_eq!(r["error"], "bad-secret");
        assert_eq!(r["attemptsRemaining"], 5);
        assert_eq!(r["delayMs"], 0);

        // 2nd wrong: remaining 4, delay 1000
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":3,"secret":"wrong passphrase!!"}"#);
        assert_eq!(r["attemptsRemaining"], 4);
        assert_eq!(r["delayMs"], 1000);

        // 3rd wrong: remaining 3, delay 5000
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":4,"secret":"wrong passphrase!!"}"#);
        assert_eq!(r["attemptsRemaining"], 3);
        assert_eq!(r["delayMs"], 5000);

        // A correct unlock now resets the counter.
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"unlock","id":5,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["state"], "unlocked");
        let r = e.handle_json_bytes(br#"{"type":"status","id":6}"#);
        assert_eq!(r["attemptsRemaining"], 6);
    }

    #[test]
    fn reaching_max_attempts_erases() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        // Small max for speed.
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true,"maxAttempts":3}}"#)
                .as_bytes(),
        );

        // 1
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":2,"secret":"nope nope nope"}"#);
        assert_eq!(r["error"], "bad-secret");
        // 2
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":3,"secret":"nope nope nope"}"#);
        assert_eq!(r["error"], "bad-secret");
        // 3 -> erase
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":4,"secret":"nope nope nope"}"#);
        assert_eq!(r["error"], "erased");
        assert_eq!(r["state"], "erased");

        // Now even the CORRECT secret cannot unlock; vault is erased.
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"unlock","id":5,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["error"], "erased");

        // status reports erased.
        let r = e.handle_json_bytes(br#"{"type":"status","id":6}"#);
        assert_eq!(r["state"], "erased");
    }

    #[test]
    fn explicit_erase_requires_confirm() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true}}"#)
                .as_bytes(),
        );
        let r = e.handle_json_bytes(br#"{"type":"erase","id":2}"#);
        assert_eq!(r["error"], "invalid-request");
        let r = e.handle_json_bytes(br#"{"type":"erase","id":3,"confirm":true}"#);
        assert_eq!(r["ok"], true);
        assert_eq!(r["state"], "erased");
    }

    #[test]
    fn unlock_before_setup_is_not_initialized() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":1,"secret":"whatever long enough"}"#);
        assert_eq!(r["error"], "not-initialized");
    }

    #[test]
    fn unknown_type_is_invalid_request() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        let r = e.handle_json_bytes(br#"{"type":"explode","id":9}"#);
        assert_eq!(r["error"], "invalid-request");
        assert_eq!(r["id"], 9);
    }

    #[test]
    fn corrupt_counter_erases_on_unlock_and_zeroes_status_budget() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true}}"#)
                .as_bytes(),
        );

        // Tamper: truncate the counter file (the crash window itself is closed
        // by atomic writes, so a malformed file means tampering/corruption).
        std::fs::write(d.path().join("counter.bin"), [0u8; 2]).unwrap();

        // status must NOT advertise a fresh budget against an unaccountable
        // counter (and must not mutate anything).
        let r = e.handle_json_bytes(br#"{"type":"status","id":2}"#);
        assert_eq!(r["state"], "locked");
        assert_eq!(r["attemptsRemaining"], 0);

        // Even the CORRECT secret now fails closed into cryptographic erasure.
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"unlock","id":3,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["ok"], false, "unlock over corrupt counter: {r}");
        assert_eq!(r["error"], "erased");
        assert_eq!(r["state"], "erased");

        let r = e.handle_json_bytes(br#"{"type":"status","id":4}"#);
        assert_eq!(r["state"], "erased");
    }

    #[test]
    fn unlock_while_unlocked_is_real_reauth() {
        let d = tempdir().unwrap();
        let mut e = engine(d.path());
        e.handle_json_bytes(
            format!(r#"{{"type":"setup","id":1,"secret":"{GOOD}","acknowledgeNoRecovery":true,"maxAttempts":6}}"#)
                .as_bytes(),
        );
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"unlock","id":2,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["state"], "unlocked");

        // A WRONG secret while unlocked must NOT be reported as success — and
        // it burns budget like any other failed attempt.
        let r = e.handle_json_bytes(br#"{"type":"unlock","id":3,"secret":"not the passphrase"}"#);
        assert_eq!(r["ok"], false);
        assert_eq!(r["error"], "bad-secret");
        assert_eq!(r["attemptsRemaining"], 5);

        // The session itself stays unlocked (the caller already holds it).
        let r = e.handle_json_bytes(br#"{"type":"status","id":4}"#);
        assert_eq!(r["state"], "unlocked");
        assert_eq!(r["attemptsRemaining"], 5);

        // A correct re-auth succeeds and resets the budget.
        let r = e.handle_json_bytes(
            format!(r#"{{"type":"unlock","id":5,"secret":"{GOOD}"}}"#).as_bytes(),
        );
        assert_eq!(r["ok"], true);
        assert_eq!(r["state"], "unlocked");
        let r = e.handle_json_bytes(br#"{"type":"status","id":6}"#);
        assert_eq!(r["attemptsRemaining"], 6);
    }
}
