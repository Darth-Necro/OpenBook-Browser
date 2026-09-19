// SPDX-License-Identifier: MPL-2.0
//
// Key-derivation core for the OpenBook vault (Build Plan §5.1).
//
//   KEK = HKDF-SHA256( ikm = Argon2id(secret, salt, params) XOR hardware_secret,
//                      info = "openbook-vault-kek-v1" ) -> 32 bytes
//
// Both the Argon2id output and `hardware_secret` are exactly 32 bytes. We XOR
// them to form the HKDF input keying material (IKM), then HKDF-Extract+Expand to
// the 32-byte Key-Encryption-Key (KEK). The KEK then AEAD-wraps the random
// 256-bit Master Key (see `vault.rs`).
//
// Design rationale:
//   * Argon2id (RFC 9106) makes each offline guess of `secret` expensive. It
//     does NOT save a low-entropy PIN on its own — hence the hardware binding.
//   * XOR-ing in a non-extractable `hardware_secret` means that even with the
//     full ciphertext + metadata, an offline attacker who lacks the device's
//     hardware secret cannot derive the KEK at all. Invalidating that hardware
//     secret is what makes erasure instantaneous and irreversible.
//   * HKDF domain-separates and produces a clean 32-byte key regardless of any
//     structure in the XOR output.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{VaultError, Result};

/// HKDF `info` string. Versioned so we can rotate the derivation without
/// ambiguity. Changing this is a breaking change to existing vaults.
pub const KEK_INFO: &[u8] = b"openbook-vault-kek-v1";

/// HKDF `info` string for the policy-authentication MAC key (domain-separated
/// from the KEK so the two derived keys are independent).
pub const POLICY_MAC_INFO: &[u8] = b"openbook-vault-policy-mac-v1";

/// Length of every key in this module: 256 bits.
pub const KEY_LEN: usize = 32;

/// Argon2id cost parameters, serialized into `vault.json` so a vault created
/// with one parameter set can always be re-derived even if defaults change.
///
/// Defaults (see `default()`): m = 64 MiB, t = 3, p = 1 — a sensible high-cost
/// interactive default per RFC 9106 §4 (the "first recommended option" is
/// m=2 GiB; the "second recommended option" is m=64 MiB, t=3, p=4). We pick
/// m=64 MiB, t=3, p=1 to stay within the memory budget of a desktop native
/// host while keeping per-guess cost high; `p=1` keeps the derivation
/// single-threaded and deterministic across machines (important for the
/// cross-machine determinism the test vectors assert). Tune upward on capable
/// hardware; the value used is always persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Argon2Params {
    /// Memory cost in KiB (RFC 9106 `m`).
    pub m_cost_kib: u32,
    /// Iterations / time cost (RFC 9106 `t`).
    pub t_cost: u32,
    /// Degree of parallelism (RFC 9106 `p`).
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Argon2Params {
            m_cost_kib: 64 * 1024, // 64 MiB
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Params {
    /// A deliberately cheap parameter set so the test suites run fast.
    ///
    /// SECURITY: NEVER use this for a real vault. It exists so unit AND
    /// integration tests (a separate crate, which cannot see `#[cfg(test)]`
    /// items) can construct fast params. Real vaults use [`Argon2Params::default`]
    /// (64 MiB / t=3 / p=1). This is named loudly to avoid accidental use.
    pub fn testing_cheap() -> Self {
        Argon2Params {
            m_cost_kib: 64, // 64 KiB — far below any safe value
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn to_argon2_params(self) -> Result<Params> {
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|e| VaultError::internal(format!("invalid argon2 params: {e}")))
    }
}

/// Run Argon2id over `secret` and `salt`, producing a 32-byte derived key.
/// Returned in a `Zeroizing` buffer so it is wiped on drop.
pub fn argon2id(secret: &[u8], salt: &[u8], params: Argon2Params) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.to_argon2_params()?);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    a2.hash_password_into(secret, salt, out.as_mut())
        .map_err(|e| VaultError::internal(format!("argon2id failed: {e}")))?;
    Ok(out)
}

/// XOR two 32-byte buffers into a new buffer (constant time w.r.t. data: a fixed
/// 32-iteration loop with no data-dependent branches).
fn xor32(a: &[u8; KEY_LEN], b: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    for i in 0..KEY_LEN {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Derive the 32-byte KEK from the user secret and the hardware secret.
///
///   ikm = Argon2id(secret, salt, params) XOR hardware_secret
///   KEK = HKDF-SHA256(ikm, info = KEK_INFO)
///
/// The salt is unique per vault; `hardware_secret` is the 32-byte value from the
/// `HardwareSecretProvider`. Output is zeroized on drop.
pub fn derive_kek(
    secret: &[u8],
    salt: &[u8],
    hardware_secret: &[u8; KEY_LEN],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let a2 = argon2id(secret, salt, params)?;
    let ikm = xor32(&a2, hardware_secret);

    // HKDF-Extract (salt = None per the design: the per-vault randomness already
    // lives in the Argon2 salt and the hardware secret) + Expand to 32 bytes.
    let hk = Hkdf::<Sha256>::new(None, ikm.as_ref());
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(KEK_INFO, kek.as_mut())
        .map_err(|_| VaultError::internal("hkdf expand failed"))?;
    Ok(kek)
}

/// Derive the 32-byte key used to authenticate the lockout policy (the
/// security-critical `vault.json` fields: max_attempts, erased, params, salt,
/// wrapped MK) via HMAC-SHA256.
///
/// The key is derived from the hardware secret ALONE (not the user passphrase),
/// because the policy must be verifiable before the user authenticates — the
/// attempt budget is consulted on every unlock try. In hardware-backed mode the
/// hardware secret is sealed and non-extractable, so an offline attacker who
/// edits `vault.json` (e.g. to raise `maxAttempts`) cannot recompute a matching
/// MAC, and the tampering fails closed. In software-fallback mode the attacker
/// can read the secret file, so this is defense-in-depth only — but it makes the
/// design correct for when a real hardware provider lands.
pub fn derive_policy_mac_key(hardware_secret: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(None, hardware_secret);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(POLICY_MAC_INFO, out.as_mut())
        .expect("KEY_LEN is a valid HKDF-SHA256 output length");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed inputs for determinism vectors. These are NOT secrets — they are
    // test fixtures. The expected hex values are computed by this very code and
    // pinned so that any future change to the KDF construction is caught.
    const SECRET: &[u8] = b"correct horse battery staple";
    const SALT: &[u8] = b"0123456789abcdef"; // 16-byte fixed salt
    const HW: [u8; KEY_LEN] = [0x11; KEY_LEN];

    #[test]
    fn argon2id_is_deterministic() {
        let p = Argon2Params::testing_cheap();
        let a = argon2id(SECRET, SALT, p).unwrap();
        let b = argon2id(SECRET, SALT, p).unwrap();
        assert_eq!(a.as_ref(), b.as_ref(), "argon2id must be deterministic");
    }

    #[test]
    fn argon2id_known_vector() {
        // Pinned vector for (SECRET, SALT, testing_cheap params). Computed by this
        // implementation; locks the Argon2id config (id variant, v0x13, m=64KiB,
        // t=1, p=1, 32-byte output).
        let p = Argon2Params::testing_cheap();
        let out = argon2id(SECRET, SALT, p).unwrap();
        let got = hex::encode(out.as_ref());
        // Known-answer vector for Argon2id (id variant, v0x13, m=64KiB, t=1, p=1,
        // 32-byte output) over (SECRET, SALT). Computed by this implementation
        // and pinned. If this fails after a dependency bump the Argon2id output
        // changed — investigate (a real algorithm change) before updating it.
        assert_eq!(
            got,
            "6aae361c12fe20f022b47b290a1c3ff26c792515f68c50e44e696c06c9301ffd",
            "argon2id known-answer vector mismatch"
        );
    }

    #[test]
    fn xor_property_holds() {
        let a = [0xaau8; KEY_LEN];
        let b = [0x55u8; KEY_LEN];
        let x = xor32(&a, &b);
        // 0xAA ^ 0x55 == 0xFF
        assert!(x.as_ref().iter().all(|&v| v == 0xff));
        // XOR is its own inverse: (a ^ b) ^ b == a
        let back = xor32(&x, &b);
        assert_eq!(back.as_ref(), &a);
    }

    #[test]
    fn kek_is_deterministic_same_inputs() {
        let p = Argon2Params::testing_cheap();
        let k1 = derive_kek(SECRET, SALT, &HW, p).unwrap();
        let k2 = derive_kek(SECRET, SALT, &HW, p).unwrap();
        assert_eq!(k1.as_ref(), k2.as_ref());
    }

    #[test]
    fn kek_changes_with_hardware_secret() {
        // The whole erasure model rests on this: change/destroy the hardware
        // secret and the KEK is different (i.e. the old wrapped MK is
        // undecryptable).
        let p = Argon2Params::testing_cheap();
        let k1 = derive_kek(SECRET, SALT, &HW, p).unwrap();
        let hw2 = [0x22u8; KEY_LEN];
        let k2 = derive_kek(SECRET, SALT, &hw2, p).unwrap();
        assert_ne!(k1.as_ref(), k2.as_ref());
    }

    #[test]
    fn kek_changes_with_secret() {
        let p = Argon2Params::testing_cheap();
        let k1 = derive_kek(SECRET, SALT, &HW, p).unwrap();
        let k2 = derive_kek(b"a different passphrase entirely", SALT, &HW, p).unwrap();
        assert_ne!(k1.as_ref(), k2.as_ref());
    }

    #[test]
    fn kek_changes_with_salt() {
        let p = Argon2Params::testing_cheap();
        let k1 = derive_kek(SECRET, SALT, &HW, p).unwrap();
        let k2 = derive_kek(SECRET, b"fedcba9876543210", &HW, p).unwrap();
        assert_ne!(k1.as_ref(), k2.as_ref());
    }

    // --- known-answer vectors across a dependency generation ------------------
    //
    // argon2 0.5 -> 0.6, hkdf 0.12 -> 0.13, hmac 0.12 -> 0.13 and sha2 0.10 ->
    // 0.11 move to the digest 0.11 / crypto-common 0.2 generation. Nothing above
    // this line would have caught a change in the DERIVED BYTES: the KEK tests
    // only assert determinism and difference, so a vault written by the old
    // build could have become permanently unopenable by the new one and every
    // test would still pass.
    //
    // These three vectors close that gap. The first two were computed under the
    // OLD versions and must still hold; the third is RFC 5869's own vector, so
    // the HKDF implementation is checked against the standard and not merely
    // against itself.

    #[test]
    fn kek_known_vector_across_dependency_bump() {
        let p = Argon2Params::testing_cheap();
        let kek = derive_kek(SECRET, SALT, &HW, p).unwrap();
        assert_eq!(
            hex::encode(kek.as_ref()),
            "8d9fff64465d7937874a0c76507f9ef799f3f14a18e4c8b8e317736c188b6f3e",
            "the KEK changed: every existing vault just became undecryptable"
        );
    }

    #[test]
    fn policy_mac_key_known_vector_across_dependency_bump() {
        let k = derive_policy_mac_key(&HW);
        assert_eq!(
            hex::encode(k.as_ref()),
            "d46ed501f3941344eda7482d3ac8c1a498718e2825ca2b67259e94365905d6c4",
            "the policy MAC key changed: stored policy MACs would all fail to verify"
        );
    }

    #[test]
    fn hkdf_sha256_matches_rfc5869_test_case_1() {
        // RFC 5869 Appendix A.1. An external vector: it checks the dependency
        // against the standard rather than against our own previous output.
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).expect("42 bytes is a valid length");
        assert_eq!(
            hex::encode(okm),
            concat!(
                "3cb25f25faacd57a90434f64d0362f2a",
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865",
            ),
            "HKDF-SHA256 no longer matches RFC 5869"
        );
    }

}
