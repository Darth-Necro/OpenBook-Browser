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

import hashlib
import json
import os
import re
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


READY_TIMEOUT = 30.0      # how long the collector gets to start capturing
PCAP_HEADER_BYTES = 24


def _inspect_state(name: str):
    """The container's State object, or None when docker cannot say."""
    r = _run([DOCKER, "inspect", "-f", "{{json .State}}", name], timeout=60)
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


def _logs(name: str) -> str:
    r = _run([DOCKER, "logs", name], timeout=60)
    return ((r.stdout or "") + (r.stderr or "")).strip()


def _wait_collector_ready(name: str, pcap_path: Path, timeout: float = READY_TIMEOUT) -> None:
    """Readiness handshake. `docker run -d` returns as soon as the container
    EXISTS; it says nothing about whether tcpdump opened the capture. tcpdump -U
    writes the pcap header the moment it starts capturing, so the header on disk
    is the proof, and a container that exited first is the proof it will never
    arrive. Replaces a fixed sleep that could not tell either case apart."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = _inspect_state(name)
        if st is None or not st.get("Running"):
            raise HarnessError(f"the collector exited before it started capturing "
                               f"(exit {None if st is None else st.get('ExitCode')}): {_logs(name)[-400:]}")
        if pcap_path.exists() and pcap_path.stat().st_size >= PCAP_HEADER_BYTES:
            return
        time.sleep(0.2)
    raise HarnessError(f"the collector never wrote a pcap header within {timeout:.0f}s: {_logs(name)[-400:]}")


def _wait_capture_quiet(pcap_path: Path, *, quiet: float = 1.0, timeout: float = 10.0) -> None:
    """Return once the pcap has stopped growing for `quiet` seconds (in-flight
    packets have landed), instead of sleeping a fixed time and hoping."""
    deadline = time.time() + timeout
    last, since = -1, time.time()
    while time.time() < deadline:
        size = pcap_path.stat().st_size if pcap_path.exists() else 0
        if size != last:
            last, since = size, time.time()
        elif time.time() - since >= quiet:
            return
        time.sleep(0.2)


_STATS = re.compile(r"(\d+) packets? (captured|received by filter|dropped by kernel)")


def parse_tcpdump_stats(log: str) -> dict:
    out = {}
    for n, what in _STATS.findall(log or ""):
        out[{"captured": "captured", "received by filter": "received",
             "dropped by kernel": "dropped"}[what]] = int(n)
    return out


# A canary is a datagram the harness itself sends, from the SAME namespace and
# through the SAME collector as the scenario, once before and once after the
# workload. TEST-NET-1 (RFC 5737) is never routable, so it cannot reach a real
# host, yet the packet still leaves the subject's interface and is captured. The
# destination (address AND port) and the payload token are unique per scenario,
# so a decoy elsewhere cannot satisfy it and a collector that died mid-window
# cannot show the second one.
CANARY_SH = 'exec 3<>/dev/udp/"$1"/"$2" && printf %s "$3" >&3'


def make_canary(label: str) -> dict:
    nonce = hashlib.sha256(f"{label}:{time.time_ns()}:{os.getpid()}".encode()).hexdigest()
    n = int(nonce[:8], 16)
    return {"label": label, "addr": f"192.0.2.{1 + n % 254}", "port": 20000 + (n >> 8) % 40000,
            "nonce": nonce[:16],
            "token_start": f"OBCANARY-{nonce[:16]}-start", "token_end": f"OBCANARY-{nonce[:16]}-end"}


def _send_canary(subject: str, user: str, canary: dict, which: str) -> bool:
    r = _run([DOCKER, "exec", "--user", user, "-e", "HOME=/tmp", subject, "bash", "-c", CANARY_SH,
              "canary", canary["addr"], str(canary["port"]), canary["token_" + which]], timeout=60)
    return r.returncode == 0


def canary_packets(obs, canary: dict) -> dict:
    """The canary datagrams present in a capture, matched by EXACT destination
    address, port, protocol and payload token."""
    found = {"start": [], "end": []}
    for p in obs.packets:
        if p.proto != "udp" or p.dst != canary["addr"] or p.dport != canary["port"]:
            continue
        for which in ("start", "end"):
            if p.payload == canary["token_" + which].encode():
                found[which].append(p)
    return found


def check_canary(obs, canary: dict) -> list:
    """Problems with the canary (empty list = the collector demonstrably saw this
    scenario's traffic at both ends of the window)."""
    found = canary_packets(obs, canary)
    out = []
    for which in ("start", "end"):
        if not found[which]:
            out.append(f"the {which} canary to {canary['addr']}:{canary['port']} is absent from the "
                       f"capture: the collector did not observe this scenario's {which} of window")
    if found["start"] and found["end"] and min(p.ts for p in found["end"]) < min(p.ts for p in found["start"]):
        out.append("the end canary precedes the start canary: the capture is out of order")
    return out


def strip_canary(obs, canary: dict) -> int:
    """Remove ONLY the exact canary datagrams from the judged packets."""
    keep, gone = [], 0
    for p in obs.packets:
        if (p.proto == "udp" and p.dst == canary["addr"] and p.dport == canary["port"]
                and p.payload in (canary["token_start"].encode(), canary["token_end"].encode())):
            gone += 1
        else:
            keep.append(p)
    obs.packets = keep
    return gone


def _subject_addresses(subject: str) -> dict:
    """The subject's own addresses and its bridge gateway, from docker itself.
    Replies addressed to the subject are not egress, and the gateway is the only
    harness infrastructure address - nothing broader needs excluding."""
    r = _run([DOCKER, "inspect", "-f",
              "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}}|"
              "{{.Gateway}} {{.IPv6Gateway}};{{end}}", subject], timeout=60)
    own, gw = [], []
    if r.returncode == 0:
        for net in r.stdout.strip().split(";"):
            if "|" not in net:
                continue
            mine, gate = net.split("|", 1)
            own += [a for a in mine.split() if a]
            gw += [a for a in gate.split() if a]
    return {"own": own, "gateway": gw}


def loopback_allowance(pcap_path) -> int:
    """The loopback frames in the written capture, for collector_completeness.

    Read back from the FILE the judgement is about, with the repository's own pcap
    reader, so the excuse is exactly as large as what the collector provably wrote.
    Any problem reading it yields 0: the caller is then as strict as before."""
    try:
        return _pcapmod().count_loopback_records(Path(pcap_path).read_bytes())
    except (OSError, ValueError, ImportError):
        return 0


def collector_completeness(stats: dict, exit_code, log: str, loopback_packets: int = 0) -> list:
    """Judge the collector's own account of itself. Returns [(code, message, soft)]:
    soft = the capture MAY be incomplete (BLOCKED); not soft = the collector
    misbehaved (FAIL). A pcap that parses perfectly can still be missing packets the
    kernel dropped before tcpdump saw them, and a missing statistics line means
    nobody can say whether any were: neither is a leak and neither is clean.

    `loopback_packets` is the number of loopback frames in the capture FILE (see
    loopback_allowance). With `-i any` libpcap discards the outgoing copy of every
    loopback frame after the kernel has counted it in "received by filter", so a
    capture that holds N loopback frames legitimately shows N more received than
    captured + dropped. Nothing else is excused: one unexplained packet is still a
    soft `received-exceeds-captured`. The default 0 is the strict behaviour."""
    out = []
    if exit_code not in (0,):
        out.append(("collector-unclean-exit",
                    f"the collector exited with status {exit_code}, not a clean stop: {(log or '')[-300:]}", False))
    if stats.get("dropped", 0) > 0:
        out.append(("kernel-drops", f"the collector dropped {stats['dropped']} packet(s): the capture is incomplete", True))
    allowance = (loopback_packets if isinstance(loopback_packets, int) and not isinstance(loopback_packets, bool)
                 and loopback_packets > 0 else 0)
    if stats.get("received", 0) > stats.get("captured", 0) + stats.get("dropped", 0) + allowance:
        # "received by filter" counts what the kernel matched; tcpdump accounts for it
        # as captured + dropped (+ one discarded outgoing copy per loopback frame it
        # wrote). More received than that means packets were matched and never
        # recorded, even with a dropped counter of 0.
        why = (f" (after the {allowance} loopback duplicate(s) libpcap discards by design)" if allowance else "")
        out.append(("received-exceeds-captured",
                    f"the collector received {stats['received']} packet(s) but captured only "
                    f"{stats.get('captured', 0)}{why}: matched packets were lost before they were written", True))
    if "captured" not in stats or "dropped" not in stats:
        out.append(("collector-stats-missing",
                    "the collector's capture statistics (captured / dropped by kernel) are missing: completeness "
                    "cannot be established", True))
    return out


def capture(subject_cmd: list, *, image: str, seconds: int, out_dir: Path,
            mounts: list | None = None, subject_user: str = "65534:65534",
            env: dict | None = None, label: str = "scenario",
            exemptions: list | None = None) -> dict:
    """Run one scenario and return its evidence bundle description.

    subject_cmd runs inside `image` as `subject_user` (nobody by default, so the
    workload is unprivileged). Everything the namespace emits is written to
    out_dir/capture.pcap by the collector.

    The collector is started FIRST and must prove it is capturing (pcap header on
    disk, container running) before the workload starts. A canary is sent before
    and after the workload through the same collector. Afterwards the collector's
    liveness, exit status and kernel drop counters are recorded; anything wrong
    is returned in `harness_problems`, which the observer treats as FAIL.
    """
    ok, why = have_docker()
    if not ok:
        raise HarnessError(why)
    out_dir.mkdir(parents=True, exist_ok=True)
    collector_image = ensure_collector_image()
    stamp = time.time_ns() % 10_000_000_000
    subject_name = f"ob-subject-{stamp}"
    collector_name = f"ob-collector-{stamp}"
    pcap_path = out_dir / "capture.pcap"
    pcap_path.unlink(missing_ok=True)
    canary = make_canary(label)
    problems: list = []          # the capture is provably invalid: the run FAILS
    inconclusive: list = []      # the capture may be incomplete: the run is BLOCKED
    codes: list = []             # machine-readable form of both

    def bad(code: str, msg: str, *, soft: bool = False) -> None:
        (inconclusive if soft else problems).append(msg)
        codes.append(code)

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
        addrs = _subject_addresses(subject_name)

        # 2. Collector attaches to that namespace. It is the only privileged part.
        r = _run([DOCKER, "run", "-d", "--name", collector_name,
                  f"--network=container:{subject_name}", "--cap-add", "NET_RAW",
                  "-v", f"{out_dir}:/out", collector_image,
                  "tcpdump", "-i", "any", "-s", "0", "-U", "-w", "/out/capture.pcap"], timeout=300)
        if r.returncode != 0:
            raise HarnessError(f"could not start the collector: {r.stderr[-300:]}")
        _wait_collector_ready(collector_name, pcap_path)

        # 3. Canary, workload, canary - all inside the already-watched namespace.
        #    HOME must be writable: the unprivileged account in a Debian base
        #    image has HOME=/nonexistent, and Gecko then aborts with "Could not
        #    find profile folder" before sending a single packet.
        if not _send_canary(subject_name, subject_user, canary, "start"):
            bad("canary-not-sent", "the start canary could not be sent from the subject namespace")
        work = _run([DOCKER, "exec", "--user", subject_user, "-e", "HOME=/tmp",
                     subject_name, *subject_cmd], timeout=seconds + 120)
        st = _inspect_state(collector_name)
        alive = bool(st and st.get("Running"))
        if not alive:
            bad("collector-crash", f"the collector died during the observation window "
                                   f"(exit {None if st is None else st.get('ExitCode')}): {_logs(collector_name)[-300:]}")
        elif not _send_canary(subject_name, subject_user, canary, "end"):
            bad("canary-not-sent", "the end canary could not be sent from the subject namespace")

        _wait_capture_quiet(pcap_path)
        _run([DOCKER, "stop", "-t", "10", collector_name], timeout=120)
        st = _inspect_state(collector_name) or {}
        log = _logs(collector_name)
        stats = parse_tcpdump_stats(log)
        exit_code = st.get("ExitCode")
        for code, msg, soft in collector_completeness(stats, exit_code, log, loopback_allowance(pcap_path)):
            bad(code, msg, soft=soft)
        # Keep what the collector said next to the capture: the evidence directory
        # must stand on its own after any temporary directory is cleaned up.
        for fname, text in (("collector.log", log), ("subject.stdout.log", work.stdout),
                            ("subject.stderr.log", work.stderr)):
            try:
                (out_dir / fname).write_text(text or "", encoding="utf-8")
            except OSError:
                pass
        return {
            "pcap": str(pcap_path),
            "pcap_bytes": pcap_path.stat().st_size if pcap_path.exists() else 0,
            "subject_exit": work.returncode,
            "subject_stdout": work.stdout[-4000:],
            "subject_stderr": work.stderr[-4000:],
            "seconds": round(time.time() - started, 1),
            "image": image,
            "collector_image": collector_image,
            "collector_alive_at_end": alive,
            "collector_exit_code": exit_code,
            "collector_log": log[-2000:],
            "collector_stats": stats,
            "canary": canary,
            "subject_addresses": addrs["own"],
            "harness_addresses": addrs["gateway"],      # recorded, NOT exempt: see harness_exemptions
            "harness_exemptions": list(exemptions or []),
            "harness_problems": problems,
            "harness_inconclusive": inconclusive,
            "harness_codes": codes,
            "window_started": started,
            "window_ended": time.time(),
        }
    finally:
        # Whatever happened, leave the collector's own words in the evidence
        # directory (a collector that never started is exactly the case where the
        # reason would otherwise vanish with the container).
        try:
            if not (out_dir / "collector.log").exists():
                (out_dir / "collector.log").write_text(_logs(collector_name), encoding="utf-8")
        except (OSError, subprocess.SubprocessError):
            pass
        for name in (collector_name, subject_name):
            _run([DOCKER, "rm", "-f", name], timeout=120)


# The negative control. Every probe MUST be observed at its EXACT destination, or
# the collector is blind and the whole run is invalid. Deliberately uses only
# shell built-ins and /dev/tcp so the subject image needs no extra packages.
PROBES = (
    {"name": "DNS-8.8.8.8", "kind": "DNS", "proto": "dns", "addr": "8.8.8.8", "port": 53},
    {"name": "DNS-9.9.9.9", "kind": "DNS", "proto": "dns", "addr": "9.9.9.9", "port": 53},
    {"name": "UDP", "kind": "UDP", "proto": "udp", "addr": "198.51.100.7", "port": 9},
    {"name": "TCP", "kind": "TCP", "proto": "http", "addr": "1.1.1.1", "port": 80},
    {"name": "IPv6", "kind": "IPv6", "proto": "tcp", "addr": "2606:4700:4700::1111", "port": 80},
)

NEGATIVE_CONTROL = r"""
set +e
# plaintext DNS to foreign resolvers (UDP/53)
getent ahostsv4 leak-probe.example.net >/dev/null 2>&1
exec 3<>/dev/udp/8.8.8.8/53 && printf 'leak' >&3 && exec 3<&-
exec 3<>/dev/udp/9.9.9.9/53 && printf 'leak' >&3 && exec 3<&-
# a non-DNS UDP datagram (TEST-NET-2: unroutable, still leaves the interface)
exec 3<>/dev/udp/198.51.100.7/9 && printf 'leak' >&3 && exec 3<&-
# direct TCP to a non-allowed host
exec 3<>/dev/tcp/1.1.1.1/80 && printf 'GET / HTTP/1.0\r\n\r\n' >&3 && exec 3<&-
# loopback: set aside from the egress verdict, but it must still be SEEN and recorded
exec 3<>/dev/udp/127.0.0.1/9 && printf 'leak' >&3 && exec 3<&-
# IPv6 attempt
exec 3<>/dev/tcp/2606:4700:4700::1111/80 && exec 3<&-
sleep 2
if grep -q '^00000000000000000000000000000000 00 ' /proc/net/ipv6_route 2>/dev/null; then
  echo ipv6-default-route=yes
else
  echo ipv6-default-route=no
fi
echo negative-control-done
"""


def negative_control(out_dir: Path, *, image: str = DEFAULT_IMAGE, seconds: int = 25) -> dict:
    return capture(["bash", "-lc", NEGATIVE_CONTROL], image=image, seconds=seconds,
                   out_dir=out_dir, subject_user="65534:65534", label="negative-control")


LOOPBACK_PROBE = {"name": "loopback-UDP", "proto": "udp", "addr": "127.0.0.1", "port": 9}


def assess_negative_control(flows: list, local_flows: list | None = None, *,
                            ipv6_route: bool | None = None,
                            require_loopback: bool = False) -> tuple[bool, list]:
    """Each probe must have been observed at its EXACT destination. Returns
    (ok, missing).

    Matching is by (protocol class, address, port) of a JUDGED flow. Traffic the
    egress verdict sets aside (LAN-scope multicast, the harness's own network) can
    never satisfy a probe: the earlier OR-over-all-flows check passed with none of
    the probe destinations present, because any DNS to anywhere, any TCP to
    anywhere and any v6 multicast counted.

    IPv6: a container with no routable IPv6 default route cannot emit the v6
    probe at all. When `ipv6_route` is False (the control reported no default
    route) link-local IPv6 evidence is accepted for that probe ALONE, and the
    caller records that weaker evidence; when a route exists, or it is unknown,
    the exact probe destination is required."""
    def hit(probe: dict) -> bool:
        for f in flows:
            if f.get("addr") != probe["addr"] or f.get("port") != probe["port"]:
                continue
            if probe["kind"] == "DNS" and f.get("is_dns"):
                return True
            if probe["kind"] == "UDP" and f.get("proto") == "udp":
                return True
            if probe["kind"] in ("TCP", "IPv6") and f.get("proto") in ("tcp", "http", "https"):
                return True
        return False

    missing = []
    for probe in PROBES:
        if hit(probe):
            continue
        if probe["kind"] == "IPv6" and ipv6_route is False and any(
                f.get("ipv6") for f in list(local_flows or [])):
            continue  # v6 frames are decoded; no route exists to emit the probe itself
        missing.append(probe["name"] if probe["kind"] in ("DNS", "UDP", "TCP", "IPv6") else probe["kind"])
    if require_loopback and not any(
            f.get("scope") == "loopback" and f.get("addr") == LOOPBACK_PROBE["addr"]
            and f.get("port") == LOOPBACK_PROBE["port"] and f.get("proto") == LOOPBACK_PROBE["proto"]
            for f in (local_flows or [])):
        missing.append(LOOPBACK_PROBE["name"])
    return (not missing), missing


def _pcapmod():
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import pcap as pcapmod
    return pcapmod


def _capture_summary(obs) -> dict:
    """What the parser saw, for the evidence record."""
    if obs is None:
        return {}
    return {"records": obs.records, "ip_packets": len(obs.packets), "link_types": sorted(obs.link_types),
            "pcap_version": list(obs.version), "snaplen": obs.snaplen, "truncated": obs.truncated,
            "truncated_needed": obs.truncated_needed, "corrupt_tail_bytes": obs.corrupt_tail_bytes,
            "undecoded": dict(obs.undecoded), "dns_answers_trusted": len(obs.dns_records),
            "dns_answers_unmatched": obs.dns_unmatched}


def judge_capture(info: dict, *, strip: bool = True) -> dict:
    """Decode one scenario's capture and decide whether it can support a verdict.

    Returns {"obs", "flows", "local", "problems", "inconclusive", "codes",
    "summary", "parser_error"}.

    `problems` is what makes the capture provably untrustworthy (no/unreadable
    pcap, zero packets, unknown link type, undecoded protocols, a collector that
    died, a missing canary at either end of the window); the run FAILS.
    `inconclusive` is what makes it POSSIBLY incomplete (kernel drops, truncation,
    a partial record, unavailable statistics); the run is BLOCKED, because a
    capture that may be missing packets can neither clear nor condemn. `codes` is
    the machine-readable list of both. An empty capture is never "nothing sent".
    A parser exception is a recorded result, not a crash that discards the run."""
    pcapmod = _pcapmod()
    problems = list(info.get("harness_problems") or [])
    inconclusive = list(info.get("harness_inconclusive") or [])
    codes = list(info.get("harness_codes") or [])
    interval = {"first_canary_ts": None, "last_canary_ts": None, "seconds": None}
    base = {"obs": None, "flows": [], "local": [], "summary": {}, "parser_error": "", "interval": interval}

    def out(**kw):
        r = dict(base, problems=problems, inconclusive=inconclusive, codes=codes)
        r.update(kw)
        return r

    pcap_file = Path(info["pcap"]) if info.get("pcap") else None
    if pcap_file is None or not pcap_file.is_file():
        codes.append("missing-capture")
        return out(problems=problems + ["the collector produced no capture file at all"])
    try:
        data = pcap_file.read_bytes()
    except OSError as exc:
        codes.append("missing-capture")
        return out(problems=problems + [f"the capture file cannot be read: {exc}"])
    if not data:
        codes.append("zero-byte-capture")
        return out(problems=problems + ["the capture file is zero bytes: the collector never wrote its header"])
    try:
        obs = pcapmod.parse(data)
    except pcapmod.PcapError as exc:
        codes.append("malformed-header")
        return out(problems=problems + [f"the capture is unreadable: {exc}"])
    except Exception as exc:  # noqa: BLE001 - the parser must never take the run down unrecorded
        import traceback
        codes.append("parser-crash")
        return out(problems=problems + [f"the capture parser crashed ({type(exc).__name__}: {exc})"],
                   parser_error=traceback.format_exc())
    try:
        parse_problems = obs.problems(min_packets=1)
        soft = obs.inconclusive()
        problems = problems + [x for x in parse_problems if x not in soft]
        inconclusive = inconclusive + soft
        if obs.records == 0:
            codes.append("no-packets")
        if any(lt not in (0, 1, 101, 113, 276) for lt in obs.link_types):
            codes.append("unsupported-link-type")
        if obs.corrupt_tail_bytes:
            codes.append("partial-record")
        if obs.truncated:
            codes.append("truncated-snaplen")
        if obs.truncated_needed:
            codes.append("truncated-classification-data")
        if obs.snaplen and obs.snaplen < obs.MIN_SNAPLEN:
            codes.append("snaplen-too-small")
        if obs.undecoded:
            codes.append("undecoded-traffic")
        canary = info.get("canary")
        if canary:
            canary_problems = check_canary(obs, canary)
            problems = problems + canary_problems
            if canary_problems:
                codes.append("canary-missing")
            found = canary_packets(obs, canary)
            first = min((p.ts for p in found["start"]), default=None)
            last = max((p.ts for p in found["end"]), default=None)
            interval = {"first_canary_ts": first, "last_canary_ts": last,
                        "seconds": None if first is None or last is None else round(last - first, 3)}
            if strip:
                strip_canary(obs, canary)
        else:
            problems = problems + ["no canary was recorded for this capture"]
            codes.append("canary-missing")
        flows, local = pcapmod.to_flows(obs, return_local=True,
                                        exemptions=info.get("harness_exemptions") or [],
                                        own_addresses=info.get("subject_addresses", []))
    except Exception as exc:  # noqa: BLE001
        import traceback
        codes.append("parser-crash")
        return out(obs=obs, problems=problems + [f"the capture analysis crashed ({type(exc).__name__}: {exc})"],
                   parser_error=traceback.format_exc(), summary=_capture_summary(obs))
    return out(obs=obs, flows=flows, local=local, problems=problems, inconclusive=inconclusive,
               summary=_capture_summary(obs), interval=interval)


def evaluate_control(info: dict) -> dict:
    """Judge the negative control: the capture must be sound AND show every probe
    at its exact destination."""
    j = judge_capture(info)
    route = None
    for line in (info.get("subject_stdout") or "").splitlines():
        if line.startswith("ipv6-default-route="):
            route = line.split("=", 1)[1].strip() == "yes"
    ok, missing = assess_negative_control(j["flows"], j["local"], ipv6_route=route, require_loopback=True)
    weak = [] if route is not False else ["IPv6 probe not emitted (no v6 default route): "
                                          "only link-local IPv6 decoding was demonstrated"]
    return {"ok": ok and not j["problems"] and not j["inconclusive"], "missing": missing,
            "problems": j["problems"], "inconclusive": j["inconclusive"], "codes": j["codes"],
            "flows": j["flows"], "local": j["local"], "warnings": weak}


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
        try:
            info = negative_control(out, seconds=args.seconds)
        except HarnessError as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        res = evaluate_control(info)
        (out / "flows.json").write_text(json.dumps(res["flows"], indent=2))
        (out / "harness.json").write_text(json.dumps(info, indent=2))
        print(f"negative control: {len(res['flows'])} flows observed, pcap {info['pcap_bytes']} bytes")
        for f in res["flows"]:
            print(f"  {f['proto']:>6}  {f['addr']}:{f['port']}  host={f['host'] or '-'}  ipv6={f['ipv6']}")
        for w in res["warnings"]:
            print(f"warning: {w}", file=sys.stderr)
        if res["problems"]:
            print("FAIL: the capture cannot be trusted: " + "; ".join(res["problems"]), file=sys.stderr)
            return 1
        if res["inconclusive"]:
            print("BLOCKED: the capture may be incomplete, so the control proves nothing: "
                  + "; ".join(res["inconclusive"]), file=sys.stderr)
            return 77
        if not res["ok"]:
            print(f"FAIL: collector is BLIND to: {', '.join(res['missing'])}", file=sys.stderr)
            return 1
        print("negative control PASSED: every probe was observed at its exact destination")
        print(f"evidence: {out}")
        return 0

    print("nothing to do: pass --negative-control, or drive capture() from the observer")
    return 0


if __name__ == "__main__":
    sys.exit(main())
