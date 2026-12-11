#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression: upstream signer pinning must accept a genuine signature made by
a SIGNING SUBKEY of the pinned primary key, and must reject look-alike keys.

Observed 2026-09-15 (release/evidence/tester6/UPSTREAM-PIN-before.log): Mozilla
signed the Firefox 155.0.1 SHA256SUMS with signing subkey 827E…7AA3 of the pinned
primary 14F2…0353; fetch-verify-upstream.sh compared only VALIDSIG field 3 (the
subkey) with the allowlist and REJECTED the genuine manifest (exit 5). The pin
now lives in build/scripts/pin-signer.sh, which evaluates gpgv STATUS RECORDS
only and matches the signing-key OR the bound primary-key fingerprint exactly.

Real gpgv + ephemeral GNUPGHOME (throwaway keys generated here; never a
production key). Synthetic status files cover the policy branches (revoked /
expired / duplicate / malformed records) deterministically.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / "build" / "scripts" / "pin-signer.sh"

checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    if not cond:
        failures.append(msg)
        print(f"  FAIL: {msg}")
    else:
        print(f"  ok: {msg}")


def run(cmd, env=None, cwd=None, inp=None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, cwd=cwd, input=inp, capture_output=True, text=True)


def pin(status_path: Path, expected: str) -> subprocess.CompletedProcess:
    return run([str(PIN), str(status_path), expected])


def gpgv_status_fd(keyring: Path, sig: Path, data: Path, out: Path) -> int:
    # Use a shell redirection so fd 3 is the status file (portable, explicit).
    cmd = f'gpgv --status-fd=3 --keyring {keyring} {sig} {data} 3>{out}'
    return subprocess.run(["bash", "-c", cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def main() -> int:
    for tool in ("gpg", "gpgv"):
        if shutil.which(tool) is None:
            print(f"FAIL: required tool missing: {tool} (this gate must not be skipped)")
            return 2
    check(PIN.is_file() and os.access(PIN, os.X_OK), "build/scripts/pin-signer.sh exists and is executable")

    with tempfile.TemporaryDirectory(prefix="openbook-pin-") as td:
        tdp = Path(td)
        home = tdp / "gnupg"
        home.mkdir(mode=0o700)
        env = dict(os.environ, GNUPGHOME=str(home))
        base = ["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""]

        def fpr_of(uid_substr: str, kind: str = "fpr") -> str:
            out = run(base + ["--list-keys", "--with-colons", "--with-subkey-fingerprints"], env=env).stdout
            lines = out.splitlines()
            # pub / fpr / uid blocks: find the block whose uid contains uid_substr
            current_pub_fpr, hit = None, None
            i = 0
            while i < len(lines):
                f = lines[i].split(":")
                if f[0] == "pub":
                    # next line is fpr of the primary
                    current_pub_fpr = lines[i + 1].split(":")[9]
                if f[0] == "uid" and uid_substr in f[9]:
                    hit = current_pub_fpr
                i += 1
            assert hit, f"no key with uid containing {uid_substr!r}"
            return hit

        def subkey_fprs(primary: str) -> list[str]:
            out = run(base + ["--list-keys", "--with-colons", "--with-subkey-fingerprints", primary], env=env).stdout
            lines = out.splitlines()
            subs = []
            for i, l in enumerate(lines):
                if l.startswith("sub:"):
                    subs.append(lines[i + 1].split(":")[9])
            return subs

        # Key A: the pinned primary, plus a SIGNING SUBKEY (the Mozilla shape).
        r = run(base + ["--quick-gen-key", "OpenBook Test Primary <a@example.invalid>", "ed25519", "sign", "never"], env=env)
        check(r.returncode == 0, f"generate key A: {r.stderr.strip()[:200]}")
        a_fpr = fpr_of("a@example.invalid")
        r = run(base + ["--quick-add-key", a_fpr, "ed25519", "sign", "never"], env=env)
        check(r.returncode == 0, f"add signing subkey to A: {r.stderr.strip()[:200]}")
        subs = subkey_fprs(a_fpr)
        check(len(subs) == 1, f"A has exactly one signing subkey ({subs})")
        a_sub = subs[0]

        # Key B: a DIFFERENT key whose user ID contains A's fingerprint as text
        # (the tester6 OB6-01 decoy shape).
        decoy_uid = f"Mozilla Software Releases ({a_fpr}) <b@example.invalid>"
        r = run(base + ["--quick-gen-key", decoy_uid, "ed25519", "sign", "never"], env=env)
        check(r.returncode == 0, f"generate decoy key B: {r.stderr.strip()[:200]}")
        b_fpr = fpr_of("b@example.invalid")
        check(b_fpr != a_fpr, "decoy B has a different fingerprint from A")

        keyring = tdp / "keys.gpg"
        with open(keyring, "wb") as fh:
            exp = subprocess.run(base + ["--export", a_fpr, b_fpr], env=env, capture_output=True)
            fh.write(exp.stdout)
        check(keyring.stat().st_size > 0, "exported isolated keyring with A and B")

        data = tdp / "SHA256SUMS"
        data.write_text("deadbeef  source/firefox-0.0.0.source.tar.xz\n")

        def sign_with(key_sel: str, out: Path) -> None:
            r = run(base + ["-u", key_sel, "--armor", "--detach-sign", "-o", str(out), str(data)], env=env)
            assert r.returncode == 0, r.stderr

        sig_sub, sig_pri, sig_b = tdp / "sub.asc", tdp / "pri.asc", tdp / "b.asc"
        sign_with(a_sub + "!", sig_sub)
        sign_with(a_fpr + "!", sig_pri)
        sign_with(b_fpr + "!", sig_b)

        # 1. Genuine signature by A's SIGNING SUBKEY, pin = A primary -> ACCEPT.
        st = tdp / "st_sub"
        rc = gpgv_status_fd(keyring, sig_sub, data, st)
        check(rc == 0, "gpgv accepts the subkey signature with the isolated keyring")
        txt = st.read_text()
        check(" VALIDSIG " in txt and txt.strip().splitlines()[-1] != "", "status file has VALIDSIG")
        p = pin(st, a_fpr)
        check(p.returncode == 0, f"pin accepts subkey signature bound to pinned primary (rc={p.returncode}: {p.stderr.strip()})")
        check("primary-key" in p.stdout, "pin reports the match on the primary key")

        # 2. Signature by A's primary key itself -> ACCEPT.
        st2 = tdp / "st_pri"
        gpgv_status_fd(keyring, sig_pri, data, st2)
        p = pin(st2, a_fpr)
        check(p.returncode == 0, "pin accepts a signature made by the pinned primary key itself")

        # 3. Decoy key B (UID contains A's fingerprint) -> REJECT.
        st3 = tdp / "st_b"
        rc = gpgv_status_fd(keyring, sig_b, data, st3)
        check(rc == 0, "gpgv itself accepts B (it is in the keyring) — pinning must do the rejecting")
        p = pin(st3, a_fpr)
        check(p.returncode == 5, f"pin REJECTS decoy key whose UID contains the pinned fingerprint (rc={p.returncode})")
        check(a_fpr in (st3.read_text()), "decoy status text really does contain the pinned fingerprint (in the UID)")

        # 4. Short key id in the allowlist -> REJECT (never partial-match).
        p = pin(st, a_fpr[-16:])
        check(p.returncode == 5, "pin refuses a short (16-hex) id in the allowlist")
        p = pin(st, a_fpr[-8:])
        check(p.returncode == 5, "pin refuses an 8-hex short id")

        # 5. Allowlist with several entries, one matching -> ACCEPT; none -> REJECT.
        p = pin(st, f"{b_fpr},{a_fpr}")
        check(p.returncode == 0, "pin accepts when one of several full fingerprints matches")
        p = pin(st, b_fpr)
        check(p.returncode == 5, "pin rejects when only a non-matching full fingerprint is listed")

        # 6. Tampered data -> gpgv fails (BADSIG) -> pin rejects on the status file too.
        tampered = tdp / "SHA256SUMS.tampered"
        tampered.write_text("cafebabe  source/firefox-0.0.0.source.tar.xz\n")
        st4 = tdp / "st_bad"
        rc = gpgv_status_fd(keyring, sig_sub, tampered, st4)
        check(rc != 0, "gpgv fails on tampered data")
        p = pin(st4, a_fpr)
        check(p.returncode == 5, "pin rejects a BADSIG status record")

        # 7. Case-insensitive fingerprint input, still exact.
        p = pin(st, a_fpr.lower())
        check(p.returncode == 0, "pin normalizes case (lowercase allowlist entry accepted)")

        # 8. Synthetic status files: policy branches.
        def synth(lines: list[str]) -> Path:
            f = tdp / f"synth_{len(list(tdp.glob('synth_*')))}"
            f.write_text("".join(l + "\n" for l in lines))
            return f

        good = f"[GNUPG:] GOODSIG {a_sub[-16:]} OpenBook Test Primary <a@example.invalid>"
        valid = f"[GNUPG:] VALIDSIG {a_sub} 2026-09-04 1788487573 0 4 0 22 10 00 {a_fpr}"
        p = pin(synth([good, valid, f"[GNUPG:] REVKEYSIG {a_sub[-16:]} x"]), a_fpr)
        check(p.returncode == 5, "revoked-key signature (REVKEYSIG) rejected by policy")
        p = pin(synth([good, valid, f"[GNUPG:] EXPKEYSIG {a_sub[-16:]} x"]), a_fpr)
        check(p.returncode == 5, "expired-key signature (EXPKEYSIG) rejected by policy")
        p = pin(synth([good, valid, "[GNUPG:] EXPSIG x y"]), a_fpr)
        check(p.returncode == 5, "expired signature (EXPSIG) rejected by policy")
        p = pin(synth([good, valid, valid]), a_fpr)
        check(p.returncode == 5, "two VALIDSIG records rejected (exactly one required)")
        # The later parse would also reject two lines, so assert the REASON: without
        # this a weakened count check (-ge 1) survives unnoticed (review angle 8).
        check("exactly one VALIDSIG" in p.stderr, f"two VALIDSIG records are refused by the count check itself ({p.stderr.strip()})")
        two_distinct = synth([good, valid, f"[GNUPG:] VALIDSIG {b_fpr} 2026-09-04 1788487573 0 4 0 22 10 00 {b_fpr}"])
        p = pin(two_distinct, f"{a_fpr},{b_fpr}")
        check(p.returncode == 5 and "exactly one VALIDSIG" in p.stderr,
              "two VALIDSIG records from DIFFERENT pinned keys are refused, not matched on the first")
        p = pin(synth([valid]), a_fpr)
        check(p.returncode == 5, "VALIDSIG without GOODSIG rejected")
        p = pin(synth([good, f"[GNUPG:] VALIDSIG {a_sub[:39]} 2026-09-04 1 0 4 0 22 10 00 {a_fpr}"]), a_fpr)
        check(p.returncode == 5, "malformed (39-hex) signing fingerprint rejected")
        p = pin(synth([good, f"[GNUPG:] VALIDSIG {a_sub} 2026-09-04 1 0 4 0 22 10 00 {b_fpr}"]), a_fpr)
        check(p.returncode == 5, "subkey bound to a DIFFERENT primary is rejected even if the subkey fpr text appears elsewhere")
        p = pin(synth([good, valid, "[GNUPG:] NO_PUBKEY 0123456789ABCDEF"]), a_fpr)
        check(p.returncode == 5, "NO_PUBKEY record rejected")
        p = pin(synth([]), a_fpr)
        check(p.returncode == 5, "empty status file rejected")

        # 9. The fetch script delegates to pin-signer.sh (no inline substring logic).
        fetch = (ROOT / "build" / "scripts" / "fetch-verify-upstream.sh").read_text()
        check("pin-signer.sh" in fetch, "fetch-verify-upstream.sh delegates the pin to pin-signer.sh")
        check("actual_fpr=" not in fetch, "the old inline field-3-only pin is gone")
        check("14F26682D0916CDD81E37B6D61B7B526D98F0353" in fetch, "the Mozilla PRIMARY fingerprint remains the pin")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
