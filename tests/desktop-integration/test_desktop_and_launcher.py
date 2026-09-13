#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Desktop-integration gate: the .desktop entry and the launcher's activation-
argument safety (proposal §3/§4). Verifiable without a GUI.

- The desktop entry launches the INSTALLED binary, Terminal=false, correct WM
  class, only http/https/html handlers (no mailto), and New/Private-Window
  actions.
- The launcher passes URLs/paths VERBATIM with no shell interpolation: spaces,
  Unicode, query strings, local HTML, and command-injection attempts must reach
  the browser as single opaque arguments with NO side effects.

Run: python3 tests/desktop-integration/test_desktop_and_launcher.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "packaging" / "linux" / "openbook.desktop.in"
LAUNCHER = ROOT / "packaging" / "linux" / "openbook-launcher.sh"

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def parse_desktop(text: str) -> dict[str, str]:
    d = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line and not line.startswith("#") and not line.startswith("["):
            k, v = line.split("=", 1)
            d.setdefault(k, v)
    return d


def test_desktop_entry() -> None:
    text = DESKTOP.read_text(encoding="utf-8")
    d = parse_desktop(text)
    check(d.get("Type") == "Application", "Type must be Application")
    check(d.get("Terminal") == "false", "Terminal must be false (no terminal on launch)")
    check(d.get("Exec", "").startswith("/usr/bin/openbook"),
          "Exec must launch the installed /usr/bin/openbook, not a source script")
    check("build.sh" not in text and "/mach" not in text and "npm " not in text,
          "desktop entry must not reference a dev/build script")
    check(d.get("StartupWMClass") == "openbook",
          "StartupWMClass must match MOZ_APP_REMOTINGNAME (openbook)")
    check(d.get("Icon") == "openbook", "Icon must be the themed name 'openbook'")
    mime = d.get("MimeType", "")
    check("x-scheme-handler/http" in mime and "x-scheme-handler/https" in mime and "text/html" in mime,
          "MimeType must declare http/https/html handlers")
    check("mailto" not in mime, "must NOT register mailto (feature not implemented)")
    check("new-private-window" in text and "new-window" in text,
          "must expose New Window + New Private Window actions")


def _run_launcher(args: list[str], fake_bin: Path, outfile: Path, env_extra=None):
    env = os.environ.copy()
    env["OPENBOOK_BIN_OVERRIDE"] = str(fake_bin)
    env["OPENBOOK_ARGS_OUT"] = str(outfile)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(["bash", str(LAUNCHER), *args], env=env,
                          capture_output=True, text=True)


def test_launcher_passes_args_verbatim_no_injection() -> None:
    with tempfile.TemporaryDirectory() as d:
        fake_bin = Path(d, "openbook")
        outfile = Path(d, "argv.txt")
        # Fake browser: write each argv entry as a NUL-separated record so we can
        # compare exactly (spaces/newlines preserved).
        fake_bin.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\0" "$@" > "$OPENBOOK_ARGS_OUT"\n'
        )
        os.chmod(fake_bin, 0o755)
        pwned = Path(d, "pwned")
        tricky = [
            "hello world",
            "café ünïcode 中文",
            "https://example.com/path?a=1&b=2#frag",
            f"/tmp/some file.html",
            f"$(touch {pwned})",       # must NOT execute
            f"; touch {pwned}",         # must NOT execute
            "`id`",
            "a" * 4000,                  # long URL
        ]
        cp = _run_launcher(tricky, fake_bin, outfile)
        check(cp.returncode == 0, f"launcher should exec the fake binary; rc={cp.returncode} {cp.stderr}")
        check(not pwned.exists(), "command-injection attempt in an argument MUST NOT execute")
        got = outfile.read_bytes().split(b"\0")[:-1]
        got = [g.decode("utf-8") for g in got]
        check(got == tricky, f"args must be passed verbatim; got {got!r}")


def test_launcher_missing_binary_fails_closed() -> None:
    with tempfile.TemporaryDirectory() as d:
        cp = _run_launcher(["https://x"], Path(d, "nonexistent"), Path(d, "o"))
        check(cp.returncode != 0, "missing installed binary must fail (not silently succeed)")


def test_launcher_refuses_root_without_override() -> None:
    # We cannot become root here; assert the guard exists in the script text.
    text = LAUNCHER.read_text(encoding="utf-8")
    import re
    check("refusing to launch as root" in text and "OPENBOOK_ALLOW_ROOT" in text,
          "launcher must refuse to run as root by default")
    check(re.search(r"(?m)^\s*eval\b", text) is None, "launcher must not invoke eval")
    check('exec "$OPENBOOK_BIN" "$@"' in text, "launcher must exec with quoted \"$@\" (no interpolation)")


def main() -> int:
    for fn in [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]:
        fn()
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    print(f"OK: desktop entry + launcher arg-safety — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
