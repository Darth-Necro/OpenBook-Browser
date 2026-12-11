#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""promote.sh hands ONE frozen candidate from approval to signing to publication.

Runs the real promote.sh with a real gpg and real attestation (the fixtures of
test_promotion.py). A `gpg` shim on PATH swaps the ORIGINAL candidate file at the
moment the artifact is being signed (after sign.sh's pre-check): the race the
approval/sign/publish window exposes.

Before (lead-base): promote.sh signed and wrote outputs next to the caller's path;
a swap during signing was detected by sign.sh (signature discarded) but the signed
approval had already been written beside the swapped file. Now: the candidate is
copied once into a private 0700 staging directory, every step uses that copy, and
outputs are placed beside the original only if it still hashes to the approved bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import test_promotion as tp  # noqa: E402
import deb_fixture  # noqa: E402

PROMOTE = ROOT / "build" / "scripts" / "promote.sh"
checks = 0
failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def main() -> int:
    for tool in ("gpg", "gpgv", "sha256sum"):
        if shutil.which(tool) is None:
            print(f"BLOCKED: {tool} unavailable; the handoff gate did not run (not a pass)")
            return 77
    with tempfile.TemporaryDirectory(prefix="ob-handoff-") as td:
        tmp = Path(td)
        (tmp / "att").mkdir()
        tp.ATT.update(tp.make_attestation(tmp / "att"))
        att = tp.ATT
        chain = deb_fixture.make_chain(tmp / "chain", att)
        tp.CHAIN.update(chain)
        real_gpg = shutil.which("gpg")

        def scenario(name: str, *, swap_during_artifact_sign: bool, evidence_for: bytes, cand_bytes: bytes,
                     extra=(), env_extra=None):
            d = tmp / name; d.mkdir()
            cand = d / "openbook-156.0-1-linux-x64.deb"
            cand.write_bytes(cand_bytes)
            digest = hashlib.sha256(evidence_for).hexdigest()
            (d / "desc.json").write_text(json.dumps(tp.good_descriptor(hashlib.sha256(cand_bytes).hexdigest())))
            (d / "ev.json").write_text(json.dumps({**tp.good_evidence(digest), "generated_utc": tp.utc(-30)}))
            tp.endorse(d / "ev.json", att)
            (d / "pc.json").write_text(json.dumps(tp.good_pin_currency()))
            tp.endorse(d / "pc.json", att)
            bindir = d / "bin"; bindir.mkdir()
            shim = bindir / "gpg"
            shim.write_text(f"""#!/usr/bin/env bash
# swap the ORIGINAL candidate when the artifact (not the approval) is being signed
args="$*"
if [[ "$args" == *--detach-sign* && "$args" == *{cand.name} && "$args" != *approval* && -n "${{OB_SWAP:-}}" ]]; then
  printf 'SWAPPED-AFTER-APPROVAL' > "{cand}"
fi
# M23/M24: tamper with the PRIVATE staged copy (the file sign.sh is asked to sign)
last="${{@: -1}}"
if [[ "$*" == *--detach-sign* && -n "${{OB_TAMPER:-}}" ]]; then
  if [[ "$OB_TAMPER" == pre && "$last" == *.approval.json ]]; then
    printf 'X' >> "${{last%.approval.json}}"           # before sign.sh runs
  elif [[ "$OB_TAMPER" == during && "$last" == *{cand.name} && "$last" != *approval* ]]; then
    printf 'X' >> "$last"                              # while sign.sh is signing
  fi
fi
exec {real_gpg} "$@"
""")
            shim.chmod(0o755)
            (d / "tmp").mkdir()
            env = {**att["env"], "PATH": f"{bindir}:{os.environ['PATH']}", "TMPDIR": str(d / "tmp")}
            env.update(env_extra or {})
            if swap_during_artifact_sign:
                env["OB_SWAP"] = "1"
            cp = subprocess.run(["bash", str(PROMOTE), "--candidate", str(cand), "--descriptor", str(d / "desc.json"),
                                 "--evidence", str(d / "ev.json"),
                                 "--package-inventory", str(chain["inventory"]), "--deb-inventory", str(chain["deb_inventory"]),
                                 "--provenance", str(att["path"]), "--approved-keyring", str(att["keyring"]),
                                 "--signing-key", att["fpr"], "--version", "156.0-1",
                                 "--pin-currency", str(d / "pc.json"), "--evidence-signer", att["fpr"],
                                 "--evidence-keyring", str(att["keyring"]), *extra],
                                capture_output=True, text=True, env=env)
            return d, cand, cp

        data = Path(chain["deb"]).read_bytes()
        # --- positive control -------------------------------------------------
        d, cand, cp = scenario("ok", swap_during_artifact_sign=False, evidence_for=data, cand_bytes=data)
        check(cp.returncode == 0, f"POSITIVE CONTROL: an approved candidate is promoted (rc={cp.returncode}: {cp.stderr[-200:]})")
        sig = Path(str(cand) + ".asc")
        check(sig.is_file() and subprocess.run(["gpg", "--verify", str(sig), str(cand)], env=att["env"],
                                               capture_output=True).returncode == 0,
              "the release signature beside the original verifies over the approved bytes")
        appr = Path(str(cand) + ".approval.json")
        check(appr.is_file() and Path(str(appr) + ".asc").is_file()
              and json.loads(appr.read_text())["candidate"]["sha256"] == hashlib.sha256(data).hexdigest(),
              "the signed approval beside the original names the approved hash")
        check(list((d / "tmp").iterdir()) == [], "the private staging directory is removed afterwards")

        # --- the original is swapped while the artifact is being signed ---------
        d, cand, cp = scenario("swap", swap_during_artifact_sign=True, evidence_for=data, cand_bytes=data)
        check(cp.returncode != 0, f"a swap of the original during signing FAILS the promotion (rc={cp.returncode})")
        beside = sorted(p.name for p in d.iterdir() if p.name.startswith(cand.name) and p.name != cand.name)
        check(beside == [], f"nothing (no approval, no signature) is left beside a candidate that changed during promotion: {beside}")
        check(cand.read_bytes() == b"SWAPPED-AFTER-APPROVAL", "(the swap really happened in this scenario)")

        # --- M23/M24: sign.sh's own re-hash of the staged copy (defence in depth, asserted by message) --
        d, cand, cp = scenario("tamper-pre", swap_during_artifact_sign=False, evidence_for=data, cand_bytes=data,
                               env_extra={"OB_TAMPER": "pre"})
        check(cp.returncode != 0 and "changed after approval; refusing to sign" in cp.stderr,
              f"M23: promote.sh passes --expect-sha256, so sign.sh refuses a staged copy altered before signing (rc={cp.returncode}: {cp.stderr[-160:]})")
        d, cand, cp = scenario("tamper-during", swap_during_artifact_sign=False, evidence_for=data, cand_bytes=data,
                               env_extra={"OB_TAMPER": "during"})
        check(cp.returncode != 0 and "changed while it was being signed" in cp.stderr
              and not Path(str(cand) + ".asc").exists() and not Path(str(cand) + ".approval.json").exists(),
              f"M24: sign.sh re-hashes after signing and discards the signature (rc={cp.returncode}: {cp.stderr[-160:]})")

        # --- evidence from acceptance of bytes A, candidate replaced by B ------
        d, cand, cp = scenario("stale", swap_during_artifact_sign=False, evidence_for=data, cand_bytes=b"different bytes")
        check(cp.returncode == 1, f"a candidate that is not the bytes the gates ran against is refused (rc={cp.returncode})")
        check(not Path(str(cand) + ".asc").exists() and not Path(str(cand) + ".approval.json").exists(),
              "refusal writes no approval and no signature")

        # --- dry run: approval beside the original, no signatures ---------------
        d, cand, cp = scenario("dry", swap_during_artifact_sign=False, evidence_for=data, cand_bytes=data, extra=("--dry-run",))
        check(cp.returncode == 0 and Path(str(cand) + ".approval.json").is_file()
              and not Path(str(cand) + ".approval.json.asc").exists() and not Path(str(cand) + ".asc").exists(),
              "--dry-run writes the approval only (no approval signature, no artifact signature)")

        # --- R3-02: no flag and no environment variable redefines production approval -----------
        d, cand, cp = scenario("flag", swap_during_artifact_sign=False, evidence_for=data, cand_bytes=data,
                               extra=("--mandatory", str(tp.MANDATORY)))
        check(cp.returncode == 2 and "dev-override-inputs" in cp.stderr,
              f"promote.sh REFUSES --mandatory without --dev-override-inputs (rc={cp.returncode})")
        weak = tmp / "weak-env.json"
        w = json.loads(tp.MANDATORY.read_text()); w["gates"] = {"component-gates": w["gates"]["component-gates"]}
        weak.write_text(json.dumps(w))
        d, cand, cp = scenario("env", swap_during_artifact_sign=False, evidence_for=data, cand_bytes=data, extra=("--dry-run",),
                               env_extra={"MANDATORY": str(weak), "SCOPE": str(weak), "POLICY_PINS": str(weak)})
        appr = json.loads(Path(str(cand) + ".approval.json").read_text()) if Path(str(cand) + ".approval.json").is_file() else {}
        check(cp.returncode == 0 and appr.get("policy_sha256") == hashlib.sha256(tp.MANDATORY.read_bytes()).hexdigest(),
              f"ambient MANDATORY/SCOPE/POLICY_PINS variables are ignored: the approval is decided against release/ (rc={cp.returncode})")
        d, cand, cp = scenario("dev", swap_during_artifact_sign=False, evidence_for=data, cand_bytes=data,
                               extra=("--dev-override-inputs", "--mandatory", str(tp.MANDATORY)))
        appr = json.loads(Path(str(cand) + ".approval.json").read_text()) if Path(str(cand) + ".approval.json").is_file() else {}
        check(cp.returncode == 0 and appr.get("promotable") is False and not Path(str(cand) + ".asc").exists()
              and not Path(str(cand) + ".approval.json.asc").exists(),
              f"--dev-override-inputs forces a dry run: non-promotable approval, nothing signed (rc={cp.returncode})")

    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
