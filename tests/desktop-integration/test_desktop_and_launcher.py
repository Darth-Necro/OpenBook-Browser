#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Desktop-integration gate: the .desktop entry and the launcher's activation-
argument safety (proposal §3/§4). Verifiable without a GUI.

- The desktop entry launches the INSTALLED binary, Terminal=false, only
  http/https/html handlers (no mailto), New/Private-Window actions, and a
  StartupWMClass equal to the remoting name the pinned mozconfig produces
  (Firefox 156 toolkit/moz.configure: MOZ_APP_REMOTINGNAME = --with-app-name
  on the release channel, "<name>-<channel>" otherwise; nsAppRunner.cpp hands
  it to g_set_prgname, i.e. the X11 WM_CLASS / Wayland app id). When
  OPENBOOK_APPLICATION_INI points at a real build's application.ini that
  derivation is additionally corroborated against the RemotingName the built
  browser actually carries. The rendered entry is also run through
  desktop-file-validate when that tool is installed.
- The launcher passes URLs/paths VERBATIM with no shell interpolation: spaces,
  Unicode, query strings, local HTML, and command-injection attempts must reach
  the browser as single opaque arguments with NO side effects.
- The launcher refuses to run as root (uid 0) without the explicit
  OPENBOOK_ALLOW_ROOT override, and decides that on the kernel's effective uid
  (`id -u`), never on bash's env-importable $EUID.

Identity model (tester6 / OB6-16). Pass-through checks ALWAYS execute as an
unprivileged identity; root refusal is asserted SEPARATELY and the test never
reads an output file that a refusal legitimately did not create.
  * As an ordinary user: pass-through runs directly. Root refusal is exercised
    against the UNMODIFIED launcher under `fakeroot` (LD_PRELOAD makes
    geteuid() return 0 for the launcher process only). There is deliberately
    NO test hook inside the launcher: a hook that could make real root look
    unprivileged would be abusable, so the launcher keeps refusing real root
    unconditionally (modulo its documented OPENBOOK_ALLOW_ROOT override). If
    fakeroot is not installed the refusal path is asserted statically and a
    NOTE says so.
  * As root (euid 0, e.g. a CI container): refusal is asserted directly (clear
    message, non-zero, no output file), and the pass-through checks run by
    dropping to an unprivileged account (OPENBOOK_TEST_UNPRIV_USER, else
    SUDO_USER, else `nobody`) via setpriv / runuser / su. The fake browser
    records the uid it ran as, so a drop that did not take effect FAILS. No
    unprivileged account or no drop tool is a loud FAILURE naming the
    prerequisite, never a skip.
Running this gate ITSELF under fakeroot is refused (loud FAIL): fakeroot would
simulate both the root identity and the privilege drop.

Run: python3 tests/desktop-integration/test_desktop_and_launcher.py
"""
from __future__ import annotations

import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "packaging" / "linux" / "openbook.desktop.in"
LAUNCHER = ROOT / "packaging" / "linux" / "openbook-launcher.sh"
# The Linux x64 preview mozconfig is the single source of the app/remoting name.
MOZCONFIG = ROOT / "build" / "mozconfig" / "mozconfig.linux-x64"
VERSION = ROOT / "VERSION"

REFUSAL_TEXT = "refusing to launch as root"

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"  FAIL: {msg}", file=sys.stderr)


def note(msg: str) -> None:
    print(f"  NOTE: {msg}")


# A check that could not run because a REQUIRED tool is missing. It is not a note
# and not a pass: the gate ends with exit 77 (BLOCKED) so the missing validation
# cannot read as green.
SKIPPED: list[str] = []


def skip(msg: str) -> None:
    SKIPPED.append(msg)
    print(f"  SKIP: {msg}")


# ---------------------------------------------------------------- desktop entry

def parse_desktop(text: str) -> dict[str, str]:
    d = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line and not line.startswith("#") and not line.startswith("["):
            k, v = line.split("=", 1)
            d.setdefault(k, v)
    return d


def expected_remoting_name(mozconfig_text: str) -> str:
    """Mirror Firefox 156's derivation of MOZ_APP_REMOTINGNAME from the mozconfig.

    The real chain, for a desktop-Linux browser build, verified against the
    pinned 156.0 source (not from memory):
      * moz_app_basename (build/moz.configure/init.configure:1273-1279):
        --with-app-basename, else "Firefox" (non-Android).
      * moz_app_name (js/moz.configure:28-34): --with-app-name, else
        moz_app_basename.lower().
      * update_channel (build/moz.configure/init.configure:1193-1197):
        --enable-update-channel lowercased, else "default".
      * moz_app_remotingname (toolkit/moz.configure:3365-3371): an explicit
        MOZ_APP_REMOTINGNAME wins; else moz_app_name when the channel is
        "release"; else "<moz_app_name>-<channel>".
    nsAppRunner.cpp:5112 then does g_set_prgname(remotingName), which is the
    X11 WM_CLASS / Wayland app id the desktop entry must name.

    Modelling the basename fallback matters: dropping only --with-app-name
    from THIS mozconfig still yields "openbook" (from --with-app-basename=
    OpenBook), so asserting a "firefox" fallback there would be a false
    failure. Drift that does change the name -- a non-release channel, losing
    both name options, or an explicit override -- is what this catches.
    Android/js-standalone branches are irrelevant to the linux-x64 preview.
    """
    basename, app_name, channel, explicit = "Firefox", None, "default", None
    for raw in mozconfig_text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if m := re.match(r"ac_add_options\s+--with-app-basename=(\S+)", line):
            basename = m.group(1)
        if m := (re.match(r"ac_add_options\s+--with-app-name=(\S+)", line)
                 or re.match(r"export\s+MOZ_APP_NAME=(\S+)", line)):
            app_name = m.group(1)
        if m := re.match(r"ac_add_options\s+--enable-update-channel=(\S*)", line):
            channel = m.group(1).lower() or "default"
        if m := re.match(r"export\s+MOZ_APP_REMOTINGNAME=(\S+)", line):
            explicit = m.group(1)
    if explicit:
        return explicit
    name = app_name or basename.lower()
    return name if channel == "release" else f"{name}-{channel}"


def render_desktop() -> str:
    # Same substitution build/scripts/package.sh applies when installing the entry.
    return DESKTOP.read_text(encoding="utf-8").replace(
        "@VERSION@", VERSION.read_text(encoding="utf-8").strip())


def test_desktop_entry() -> None:
    text = render_desktop()
    d = parse_desktop(text)
    check(d.get("Type") == "Application", "Type must be Application")
    check(d.get("Terminal") == "false", "Terminal must be false (no terminal on launch)")
    check(d.get("Exec", "").startswith("/usr/bin/openbook"),
          "Exec must launch the installed /usr/bin/openbook, not a source script")
    check("build.sh" not in text and "/mach" not in text and "npm " not in text,
          "desktop entry must not reference a dev/build script")
    remoting = expected_remoting_name(MOZCONFIG.read_text(encoding="utf-8"))
    check(remoting == "openbook",
          f"{MOZCONFIG.relative_to(ROOT)} must produce the remoting name 'openbook' "
          f"(--with-app-name=openbook + --enable-update-channel=release); it produces {remoting!r}")
    check(d.get("StartupWMClass") == remoting,
          f"StartupWMClass={d.get('StartupWMClass')!r} must equal the MOZ_APP_REMOTINGNAME the "
          f"mozconfig produces ({remoting!r}); otherwise the dock/taskbar shows a generic icon")
    check(d.get("Icon") == "openbook", "Icon must be the themed name 'openbook'")
    mime = d.get("MimeType", "")
    check("x-scheme-handler/http" in mime and "x-scheme-handler/https" in mime and "text/html" in mime,
          "MimeType must declare http/https/html handlers")
    check("mailto" not in mime, "must NOT register mailto (feature not implemented)")
    check("new-private-window" in text and "new-window" in text,
          "must expose New Window + New Private Window actions")


def test_startupwmclass_matches_built_browser() -> None:
    """Corroborate the mozconfig-derived name against a REAL build when one is
    available: application.ini's RemotingName is what nsAppRunner.cpp hands to
    g_set_prgname (Firefox 156 toolkit/xre/nsAppRunner.cpp:5112), i.e. the X11
    WM_CLASS / Wayland app id the running browser actually reports. This is
    corroboration, not a substitute: test_desktop_entry's mozconfig derivation
    above always runs, so a source-only checkout still catches drift.
    """
    ini = os.environ.get("OPENBOOK_APPLICATION_INI")
    if not ini or not Path(ini).is_file():
        note("OPENBOOK_APPLICATION_INI not set to a built application.ini — "
             "StartupWMClass verified against the mozconfig derivation only "
             "(set it to <objdir>/dist/bin/application.ini to corroborate against a real build)")
        return
    remoting = parse_desktop(Path(ini).read_text(encoding="utf-8")).get("RemotingName")
    wmclass = parse_desktop(render_desktop()).get("StartupWMClass")
    check(remoting == wmclass,
          f"the built browser reports RemotingName={remoting!r} (application.ini -> "
          f"g_set_prgname -> WM_CLASS) but the desktop entry declares "
          f"StartupWMClass={wmclass!r}; the dock/taskbar would show a generic icon")
    note(f"StartupWMClass corroborated against a real build: RemotingName={remoting!r} ({ini})")


def test_desktop_file_validate() -> None:
    tool = shutil.which("desktop-file-validate")
    if not tool:
        skip("desktop-file-validate not installed — spec validation of the rendered "
             "entry NOT RUN (install desktop-file-utils to run it)")
        return
    with tempfile.TemporaryDirectory() as d:
        rendered = Path(d, "openbook.desktop")
        rendered.write_text(render_desktop(), encoding="utf-8")
        cp = subprocess.run([tool, str(rendered)], capture_output=True, text=True)
        check(cp.returncode == 0 and not cp.stdout.strip() and not cp.stderr.strip(),
              f"desktop-file-validate must accept the rendered entry; rc={cp.returncode} "
              f"{cp.stdout}{cp.stderr}")
        note(f"desktop-file-validate ran on the rendered entry: rc={cp.returncode}")


# -------------------------------------------------------------------- launcher

# An ABSOLUTE interpreter path and an absolute `id`: one test deliberately runs
# the launcher with PATH stripped, and a "#!/usr/bin/env bash" fake browser would
# then fail to start for that reason instead of the one under test. The gate
# already requires bash to run the launcher at all.
FAKE_BROWSER = (
    "#!/bin/bash\n"
    # Each argv entry as a NUL-terminated record (spaces/newlines preserved),
    # plus the uid the fake browser actually ran as (privilege-drop evidence).
    'printf "%s\\0" "$@" > "$OPENBOOK_ARGS_OUT"\n'
    '/usr/bin/id -u > "$OPENBOOK_ARGS_OUT.uid"\n'
)

TRICKY_ARGS_TEMPLATE = [
    "hello world",
    "café ünïcode 中文",
    "https://example.com/path?a=1&b=2#frag",
    "/tmp/some file.html",
    "$(touch {pwned})",       # must NOT execute
    "; touch {pwned}",        # must NOT execute
    "`id`",
    "a" * 4000,               # long URL
]


class Fixture:
    """A fake browser binary + output slots that an unprivileged uid can use."""

    def __init__(self, tmp: str, reachable_by_other_uid: bool = False):
        self.dir = Path(tmp)
        self.fake_bin = self.dir / "openbook"
        self.fake_bin.write_text(FAKE_BROWSER)
        os.chmod(self.fake_bin, 0o755)
        self.out = self.dir / "out"
        self.out.mkdir()
        self.pwned = self.out / "pwned"
        self.tricky = [a.format(pwned=self.pwned) for a in TRICKY_ARGS_TEMPLATE]
        if reachable_by_other_uid:
            # The dropped-privilege process must traverse the fixture and write
            # its records (TemporaryDirectory is 0700 for the creator).
            os.chmod(self.dir, 0o755)
            os.chmod(self.out, 0o1777)

    def outfile(self, name: str) -> Path:
        return self.out / name


def run_launcher(args: list[str], fake_bin: Path, outfile: Path,
                 env_extra: dict[str, str] | None = None,
                 prefix: list[str] | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["OPENBOOK_BIN_OVERRIDE"] = str(fake_bin)
    env["OPENBOOK_ARGS_OUT"] = str(outfile)
    if env_extra:
        env.update(env_extra)
    cmd = [*(prefix or []), "bash", str(LAUNCHER), *args]
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


def recorded_args(outfile: Path) -> list[str]:
    return [g.decode("utf-8") for g in outfile.read_bytes().split(b"\0")[:-1]]


def assert_pass_through(fx: Fixture, expected_uid: int, prefix: list[str] | None,
                        env_extra: dict[str, str] | None, label: str) -> None:
    outfile = fx.outfile(f"argv-{label}.txt")
    cp = run_launcher(fx.tricky, fx.fake_bin, outfile, env_extra=env_extra, prefix=prefix)
    check(cp.returncode == 0,
          f"[{label}] launcher should exec the fake binary; rc={cp.returncode} {cp.stderr.strip()}")
    check(not fx.pwned.exists(), f"[{label}] command-injection attempt in an argument MUST NOT execute")
    if not outfile.exists():
        check(False, f"[{label}] fake browser never ran (no argv record); stderr: {cp.stderr.strip()}")
        return
    got = recorded_args(outfile)
    check(got == fx.tricky, f"[{label}] args must be passed verbatim; got {got!r}")
    uid_file = Path(str(outfile) + ".uid")
    ran_as = uid_file.read_text().strip() if uid_file.exists() else "<unknown>"
    check(ran_as == str(expected_uid),
          f"[{label}] fake browser must run as uid {expected_uid}, ran as {ran_as}")


def assert_refusal(fx: Fixture, prefix: list[str] | None, env_extra: dict[str, str] | None,
                   label: str) -> None:
    """Refusal contract: non-zero, a clear message, and the browser NOT started.
    The output file is asserted ABSENT — never read (tester6 / OB6-16)."""
    outfile = fx.outfile(f"argv-{label}.txt")
    cp = run_launcher(["https://x"], fx.fake_bin, outfile, env_extra=env_extra, prefix=prefix)
    check(cp.returncode != 0, f"[{label}] root launch must be refused (non-zero); rc={cp.returncode}")
    check(REFUSAL_TEXT in cp.stderr and "OPENBOOK_ALLOW_ROOT" in cp.stderr,
          f"[{label}] refusal must print a clear message naming the override; stderr={cp.stderr!r}")
    check(not outfile.exists(), f"[{label}] refused launch must NOT start the browser")


def assert_missing_binary_fails_closed(fx: Fixture, prefix: list[str] | None, label: str) -> None:
    cp = run_launcher(["https://x"], fx.dir / "nonexistent", fx.outfile(f"argv-{label}.txt"),
                      prefix=prefix)
    check(cp.returncode != 0, f"[{label}] missing installed binary must fail (not silently succeed)")


def test_launcher_static_guards() -> None:
    text = LAUNCHER.read_text(encoding="utf-8")
    code = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    check(REFUSAL_TEXT in text and "OPENBOOK_ALLOW_ROOT" in text,
          "launcher must refuse to run as root by default")
    check(re.search(r"(?m)^\s*eval\b", text) is None, "launcher must not invoke eval")
    check('exec "$OPENBOOK_BIN" "$@"' in text, "launcher must exec with quoted \"$@\" (no interpolation)")
    check(any(re.search(r"\$\(\s*id -u", ln) for ln in code),
          "launcher must decide root on the kernel's effective uid via id -u")
    check(not any("EUID" in ln for ln in code),
          "launcher must not consult bash's $EUID: bash imports a pre-set EUID from the "
          "environment, so `env EUID=1000` would let real root bypass the refusal")


def test_launcher_fails_closed_when_identity_unknown() -> None:
    """Deciding on the kernel's uid means `id -u` can fail (a broken PATH, no
    coreutils) or answer with something that is not a uid. The launcher must
    then refuse — fail closed — but say why ACCURATELY: telling an ordinary
    user they are root would send them looking for a privilege problem they do
    not have, and a raw bash diagnostic ("not: unbound variable") tells them
    nothing at all. Mode-independent: this is uid-agnostic.

    The non-numeric case is specifically a `[[ "$euid" -eq 0 ]]` hazard: [[ -eq ]]
    evaluates its operands ARITHMETICALLY, so a non-numeric value is evaluated as
    a bare word (a variable name) and under `set -u` aborts the script with bash's
    own "unbound variable" error. It still fails closed, but the user sees a shell
    stack trace instead of the launcher's message.
    """
    with tempfile.TemporaryDirectory() as d:
        fx = Fixture(d)
        outfile = fx.outfile("argv-noid.txt")
        env = os.environ.copy()
        env.update(PATH="/nonexistent", OPENBOOK_BIN_OVERRIDE=str(fx.fake_bin),
                   OPENBOOK_ARGS_OUT=str(outfile))
        bash = shutil.which("bash") or "/bin/bash"   # absolute: PATH is stripped
        cp = subprocess.run([bash, str(LAUNCHER), "https://x"], env=env,
                            capture_output=True, text=True)
        check(cp.returncode != 0,
              f"an undeterminable user id must fail closed; rc={cp.returncode}")
        check("cannot determine the current user id" in cp.stderr,
              f"the refusal must name the real reason (id -u failed); stderr={cp.stderr!r}")
        check(REFUSAL_TEXT not in cp.stderr,
              f"with the uid undeterminable the launcher must not assert a privilege level "
              f"it could not read; stderr={cp.stderr!r}")
        check(not outfile.exists(), "a fail-closed refusal must NOT start the browser")

    # `id` present but answering with something that is not a uid.
    with tempfile.TemporaryDirectory() as d:
        fx = Fixture(d)
        outfile = fx.outfile("argv-badid.txt")
        shim = fx.dir / "bin"
        shim.mkdir()
        (shim / "id").write_text("#!/bin/bash\necho 'not-a-number'\n")
        os.chmod(shim / "id", 0o755)
        env = os.environ.copy()
        env.update(PATH=f"{shim}:{env.get('PATH', '')}",
                   OPENBOOK_BIN_OVERRIDE=str(fx.fake_bin), OPENBOOK_ARGS_OUT=str(outfile))
        bash = shutil.which("bash") or "/bin/bash"
        cp = subprocess.run([bash, str(LAUNCHER), "https://x"], env=env,
                            capture_output=True, text=True)
        check(cp.returncode != 0,
              f"a non-numeric `id -u` answer must fail closed; rc={cp.returncode}")
        check("cannot determine the current user id" in cp.stderr,
              f"a non-numeric uid must produce the launcher's OWN diagnostic, not bash's; "
              f"stderr={cp.stderr!r}")
        check("unbound variable" not in cp.stderr,
              f"the launcher must validate the uid before an arithmetic comparison; a raw bash "
              f"'unbound variable' abort is not a usable message; stderr={cp.stderr!r}")
        check(not outfile.exists(), "a non-numeric-uid refusal must NOT start the browser")


# ------------------------------------------------------------ ordinary user

def test_ordinary_user_pass_through() -> None:
    me = os.geteuid()
    with tempfile.TemporaryDirectory() as d:
        fx = Fixture(d)
        assert_pass_through(fx, me, None, None, "user-direct")
        assert_missing_binary_fails_closed(fx, None, "user-direct")
        # A stray EUID=0 in the environment must not lock an ordinary user out:
        # the decision belongs to the kernel, not to an inherited variable.
        assert_pass_through(fx, me, None, {"EUID": "0"}, "user-env-EUID=0")


def test_ordinary_user_root_refusal() -> None:
    fakeroot = shutil.which("fakeroot")
    if not fakeroot:
        note("fakeroot not installed — root refusal verified STATICALLY only "
             "(test_launcher_static_guards); install fakeroot for the dynamic check")
        return
    prefix = [fakeroot, "--"]
    with tempfile.TemporaryDirectory() as d:
        fx = Fixture(d)
        assert_refusal(fx, prefix, None, "fakeroot")
        # Real defect (tester6 round): with geteuid()==0 an inherited EUID=1000
        # must NOT bypass the refusal.
        assert_refusal(fx, prefix, {"EUID": "1000"}, "fakeroot-env-EUID=1000")
        # The documented explicit override is honoured and still passes args verbatim.
        assert_pass_through(fx, 0, prefix, {"OPENBOOK_ALLOW_ROOT": "1"}, "fakeroot-allow-root")
        note("root refusal exercised dynamically under fakeroot (geteuid()->0 for the launcher)")


# ---------------------------------------------------------------------- root

def find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for d in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        p = Path(d, name)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


def unprivileged_target() -> pwd.struct_passwd | None:
    candidates = [os.environ.get("OPENBOOK_TEST_UNPRIV_USER"), os.environ.get("SUDO_USER"), "nobody"]
    for name in [c for c in candidates if c]:
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            continue
        if pw.pw_uid != 0:
            return pw
    return None


def drop_prefix(pw: pwd.struct_passwd) -> tuple[str, list[str]] | None:
    """Command prefix that runs `bash <launcher> args...` as pw with args intact
    (no shell string is built from the arguments in any variant)."""
    if p := find_tool("setpriv"):
        return "setpriv", [p, f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--clear-groups", "--"]
    if p := find_tool("runuser"):
        return "runuser", [p, "-u", pw.pw_name, "--"]
    if p := find_tool("su"):
        # su -c passes the trailing words as $0 $1... of the shell it starts.
        return "su", [p, "-s", "/bin/bash", "-c", 'exec "$0" "$@"', pw.pw_name]
    return None


def test_root_refusal_as_real_root() -> None:
    with tempfile.TemporaryDirectory() as d:
        fx = Fixture(d)
        assert_refusal(fx, None, None, "root-direct")
        # Real defect (tester6 round): an inherited EUID=<non-zero> must NOT let
        # real root bypass the refusal.
        assert_refusal(fx, None, {"EUID": "1000"}, "root-env-EUID=1000")


def test_root_pass_through_as_dropped_user() -> None:
    pw = unprivileged_target()
    if pw is None:
        check(False, "PREREQUISITE: running as root but no unprivileged account exists "
                     "(tried OPENBOOK_TEST_UNPRIV_USER, SUDO_USER, nobody). Create one, set "
                     "OPENBOOK_TEST_UNPRIV_USER=<user>, or run this gate as an ordinary user.")
        return
    drop = drop_prefix(pw)
    if drop is None:
        check(False, "PREREQUISITE: running as root but none of setpriv / runuser / su is "
                     "available to drop to an unprivileged user; install util-linux or run "
                     "this gate as an ordinary user.")
        return
    tool, prefix = drop
    print(f"  mode: root — pass-through checks run as {pw.pw_name} (uid {pw.pw_uid}) via {tool}")
    with tempfile.TemporaryDirectory() as d:
        fx = Fixture(d, reachable_by_other_uid=True)
        assert_pass_through(fx, pw.pw_uid, prefix, None, f"dropped-{tool}")
        assert_missing_binary_fails_closed(fx, prefix, f"dropped-{tool}")


def main() -> int:
    test_desktop_entry()
    test_startupwmclass_matches_built_browser()
    test_desktop_file_validate()
    test_launcher_static_guards()
    test_launcher_fails_closed_when_identity_unknown()
    if "FAKEROOTKEY" in os.environ:
        # Under fakeroot geteuid() and every uid change are simulated, so both
        # the "real root refusal" and the "dropped to an unprivileged user"
        # evidence would be fabricated. Refuse loudly rather than report a pass.
        check(False, "this gate is running under fakeroot (FAKEROOTKEY set): its root/"
                     "privilege-drop evidence would be simulated. Run it as an ordinary "
                     "user (it uses fakeroot internally) or as real root.")
    elif os.geteuid() == 0:
        test_root_refusal_as_real_root()
        test_root_pass_through_as_dropped_user()
    else:
        print(f"  mode: ordinary user (uid {os.geteuid()})")
        test_ordinary_user_pass_through()
        test_ordinary_user_root_refusal()
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} of {CHECKS} checks", file=sys.stderr)
        return 1
    if SKIPPED:
        print(f"\nBLOCKED: {CHECKS} checks passed, but {len(SKIPPED)} required check(s) could not run: "
              + "; ".join(SKIPPED) + " (exit 77: not a pass)", file=sys.stderr)
        return 77
    print(f"OK: desktop entry + launcher arg-safety — {CHECKS} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
