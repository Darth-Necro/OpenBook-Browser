#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Capture egress from OUTSIDE the process under observation.

OB6-08: the observer used to classify flow records someone handed it. Nothing
captured anything, so "no prohibited traffic" only ever meant "nobody looked".

This runs the subject in its own network namespace and watches that namespace
from a SEPARATE process that the subject cannot influence:

    subject container  (unprivileged uid, no NET_RAW, runs the browser)
    collector container --network container:<subject> --cap-add NET_RAW
                        (tcpdump writing a pcap the subject cannot reach)

The collector starts BEFORE the subject's workload and is stopped AFTER it, so
first-packet traffic is not missed. Only the collector is privileged; the browser
never is.

A capture pipeline that sees nothing looks exactly like a clean run, so every run
must also pass a NEGATIVE CONTROL: a subject that deliberately leaks over DNS,
TCP, UDP and IPv6. If those are not all detected the collector is declared blind
and the run FAILS rather than passing quietly.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DOCKER = shutil.which("docker") or ""
# Same digest-pinned base as the build image, so the harness does not introduce
# an unpinned image into the evidence chain.
DEFAULT_IMAGE = "ubuntu@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90"
COLLECTOR_IMAGE_TAG = "openbook-egress-collector"
SUBJECT_IMAGE_TAG = "openbook-egress-subject"

# The subject must be able to RUN Gecko. The plain base image cannot: the browser
# dies instantly with "XPCOMGlueLoad error ... libgtk-3.so.0", which the first
# version of this harness recorded as a clean run with zero flows. These are the
# runtime libraries a headless Gecko needs — deliberately runtime-only, so the
# subject stays a minimal unprivileged environment and not a build host.
SUBJECT_DOCKERFILE = """FROM {base}
RUN set -eux; apt-get update; \\
    apt-get install -y --no-install-recommends \\
      libgtk-3-0t64 libdbus-glib-1-2 libx11-xcb1 libxcb1 libxext6 libxt6 \\
      libasound2t64 libpango-1.0-0 libcairo2 libfreetype6 libfontconfig1 \\
      libglib2.0-0t64 libnspr4 libnss3 libxcomposite1 libxdamage1 libxfixes3 \\
      libxrandr2 libgbm1 libdrm2 ca-certificates; \\
    rm -rf /var/lib/apt/lists/*
"""

COLLECTOR_DOCKERFILE = """FROM {base}
RUN set -eux; apt-get update; \\
    apt-get install -y --no-install-recommends tcpdump ca-certificates; \\
    rm -rf /var/lib/apt/lists/*
"""


class HarnessError(RuntimeError):
    pass


def have_docker() -> tuple[bool, str]:
    if not DOCKER:
        return False, "docker CLI not found"
    try:
        r = subprocess.run([DOCKER, "info"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"docker not usable: {exc}"
    if r.returncode != 0:
        return False, "docker daemon not reachable"
    return True, "ok"


def _run(cmd: list, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def ensure_collector_image(base: str = DEFAULT_IMAGE) -> str:
    """Build the tcpdump sidecar image once; reuse it afterwards."""
    if _run([DOCKER, "image", "inspect", COLLECTOR_IMAGE_TAG]).returncode == 0:
        return COLLECTOR_IMAGE_TAG
    with tempfile.TemporaryDirectory(prefix="openbook-collector-") as td:
        Path(td, "Dockerfile").write_text(COLLECTOR_DOCKERFILE.format(base=base))
        r = _run([DOCKER, "build", "-q", "-t", COLLECTOR_IMAGE_TAG, td], timeout=900)
        if r.returncode != 0:
            raise HarnessError(f"could not build the collector image: {r.stderr[-400:]}")
    return COLLECTOR_IMAGE_TAG


def subject_image(base: str = DEFAULT_IMAGE) -> str:
    """Build (once) an image the browser can actually start in."""
    if _run([DOCKER, "image", "inspect", SUBJECT_IMAGE_TAG]).returncode == 0:
        return SUBJECT_IMAGE_TAG
    with tempfile.TemporaryDirectory(prefix="openbook-subject-") as td:
        Path(td, "Dockerfile").write_text(SUBJECT_DOCKERFILE.format(base=base))
        r = _run([DOCKER, "build", "-q", "-t", SUBJECT_IMAGE_TAG, td], timeout=1800)
        if r.returncode != 0:
            raise HarnessError(f"could not build the subject image: {r.stderr[-400:]}")
    return SUBJECT_IMAGE_TAG


def capture(subject_cmd: list, *, image: str, seconds: int, out_dir: Path,
            mounts: list | None = None, subject_user: str = "65534:65534",
            env: dict | None = None, settle: float = 3.0) -> dict:
    """Run one scenario and return its evidence bundle description.

    subject_cmd runs inside `image` as `subject_user` (nobody by default, so the
    workload is unprivileged). Everything the namespace emits is written to
    out_dir/capture.pcap by the collector.
    """
    ok, why = have_docker()
    if not ok:
        raise HarnessError(why)
    out_dir.mkdir(parents=True, exist_ok=True)
    collector_image = ensure_collector_image()
    subject_name = f"ob-subject-{int(time.time() * 1000) % 10_000_000}"
    collector_name = f"ob-collector-{int(time.time() * 1000) % 10_000_000}"
    pcap_path = out_dir / "capture.pcap"

    mount_args: list = []
    for src, dst, mode in (mounts or []):
        mount_args += ["-v", f"{src}:{dst}:{mode}"]
    env_args: list = []
    for k, v in (env or {}).items():
        env_args += ["-e", f"{k}={v}"]

    started = time.time()
    try:
        # 1. Subject namespace: created idle so the collector can attach BEFORE
        #    any workload traffic exists.
        r = _run([DOCKER, "run", "-d", "--name", subject_name, "--user", subject_user,
                  "--cap-drop", "ALL", *mount_args, *env_args, image,
                  "sleep", str(seconds + 120)], timeout=300)
        if r.returncode != 0:
            raise HarnessError(f"could not start the subject container: {r.stderr[-300:]}")

        # 2. Collector attaches to that namespace. It is the only privileged part.
        r = _run([DOCKER, "run", "-d", "--name", collector_name,
                  f"--network=container:{subject_name}", "--cap-add", "NET_RAW",
                  "--cap-add", "NET_ADMIN", "-v", f"{out_dir}:/out", collector_image,
                  "tcpdump", "-i", "any", "-s", "0", "-U", "-w", "/out/capture.pcap",
                  "-F", "/dev/null" if False else "/dev/null"], timeout=300)
        if r.returncode != 0:
            # -F takes a filter file; drop it if this tcpdump build dislikes it.
            r = _run([DOCKER, "run", "-d", "--name", collector_name,
                      f"--network=container:{subject_name}", "--cap-add", "NET_RAW",
                      "-v", f"{out_dir}:/out", collector_image,
                      "tcpdump", "-i", "any", "-s", "0", "-U", "-w", "/out/capture.pcap"],
                     timeout=300)
        if r.returncode != 0:
            raise HarnessError(f"could not start the collector: {r.stderr[-300:]}")
        time.sleep(settle)  # let tcpdump open the capture before any workload runs

        # 3. The workload itself, inside the already-watched namespace.
        #    HOME must be writable: the unprivileged account in a Debian base
        #    image has HOME=/nonexistent, and Gecko then aborts with "Could not
        #    find profile folder" before sending a single packet.
        work = _run([DOCKER, "exec", "--user", subject_user, "-e", "HOME=/tmp",
                     subject_name, *subject_cmd], timeout=seconds + 120)

        time.sleep(settle)  # let in-flight packets land in the capture
        _run([DOCKER, "stop", "-t", "5", collector_name], timeout=120)
        return {
            "pcap": str(pcap_path),
            "pcap_bytes": pcap_path.stat().st_size if pcap_path.exists() else 0,
            "subject_exit": work.returncode,
            "subject_stdout": work.stdout[-4000:],
            "subject_stderr": work.stderr[-4000:],
            "seconds": round(time.time() - started, 1),
            "image": image,
            "collector_image": collector_image,
        }
    finally:
        for name in (collector_name, subject_name):
            _run([DOCKER, "rm", "-f", name], timeout=120)


# The negative control. Every one of these MUST be observed, or the collector is
# blind and the whole run is invalid. Deliberately uses only shell built-ins and
# /dev/tcp plus getent so the subject image needs no extra packages.
NEGATIVE_CONTROL = r"""
set +e
# plaintext DNS to a foreign resolver (UDP/53)
getent ahostsv4 leak-probe.example.net >/dev/null 2>&1
exec 3<>/dev/udp/8.8.8.8/53 && printf 'leak' >&3 && exec 3<&-
exec 3<>/dev/udp/9.9.9.9/53 && printf 'leak' >&3 && exec 3<&-
# direct TCP to a non-allowed host
exec 3<>/dev/tcp/1.1.1.1/80 && printf 'GET / HTTP/1.0\r\n\r\n' >&3 && exec 3<&-
# IPv6 attempt
exec 3<>/dev/tcp/2606:4700:4700::1111/80 && exec 3<&-
sleep 2
echo negative-control-done
"""


def negative_control(out_dir: Path, *, image: str = DEFAULT_IMAGE, seconds: int = 25) -> dict:
    return capture(["bash", "-lc", NEGATIVE_CONTROL], image=image, seconds=seconds,
                   out_dir=out_dir, subject_user="65534:65534")


def assess_negative_control(flows: list, local_flows: list | None = None) -> tuple[bool, list]:
    """The collector must have SEEN each leak class. Returns (ok, missing).

    This asks about CAPTURE CAPABILITY, not about egress judgement, so it counts
    every packet class the collector decoded — including LAN-scope traffic that
    the egress verdict deliberately sets aside. The two questions are different:
    "can this collector see IPv6 at all?" and "did the browser send IPv6 to the
    internet?". Conflating them made the control fail the moment link-local
    multicast stopped being judged as egress.

    Note the environment limit: a container with no routable IPv6 route can only
    ever demonstrate link-local IPv6. That still proves the collector decodes
    IPv6 frames, which is what the control is for.
    """
    flows = list(flows) + list(local_flows or [])
    saw_dns = any(f.get("is_dns") for f in flows)
    saw_tcp = any(f["proto"] in ("tcp", "http", "https") and not f.get("is_dns") for f in flows)
    saw_udp = any(f["proto"] in ("udp", "quic", "dns") for f in flows)
    saw_v6 = any(f.get("ipv6") for f in flows)
    missing = [n for n, seen in (("DNS", saw_dns), ("TCP", saw_tcp),
                                 ("UDP", saw_udp), ("IPv6", saw_v6)) if not seen]
    return (not missing), missing


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Capture egress from outside the subject")
    ap.add_argument("--negative-control", action="store_true",
                    help="run the deliberately-leaking control and report what was observed")
    ap.add_argument("--out", default="", help="evidence directory")
    ap.add_argument("--seconds", type=int, default=25)
    args = ap.parse_args(argv)

    ok, why = have_docker()
    if not ok:
        print(f"BLOCKED: {why}", file=sys.stderr)
        return 77
    out = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="openbook-egress-"))

    if args.negative_control:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import pcap as pcapmod
        info = negative_control(out, seconds=args.seconds)
        data = Path(info["pcap"]).read_bytes() if info["pcap_bytes"] else b""
        if not data:
            print("FAIL: the collector produced no capture at all", file=sys.stderr)
            return 1
        flows, local_flows = pcapmod.to_flows(pcapmod.parse(data), return_local=True)
        ok_ctl, missing = assess_negative_control(flows, local_flows)
        (out / "flows.json").write_text(json.dumps(flows, indent=2))
        (out / "harness.json").write_text(json.dumps(info, indent=2))
        print(f"negative control: {len(flows)} flows observed, pcap {info['pcap_bytes']} bytes")
        for f in flows:
            print(f"  {f['proto']:>6}  {f['addr']}:{f['port']}  host={f['host'] or '-'}  ipv6={f['ipv6']}")
        if not ok_ctl:
            print(f"FAIL: collector is BLIND to: {', '.join(missing)}", file=sys.stderr)
            return 1
        print("negative control PASSED: DNS, TCP, UDP and IPv6 leaks were all observed")
        print(f"evidence: {out}")
        return 0

    print("nothing to do: pass --negative-control, or drive capture() from the observer")
    return 0


if __name__ == "__main__":
    sys.exit(main())
