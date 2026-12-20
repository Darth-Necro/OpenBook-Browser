#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Mutation check for the egress detectors: break each one, prove a test notices.

A regression that still passes with its detector deleted tests nothing. For each
detector this copies the capture pipeline into a scratch tree, applies ONE
deliberate defect (an exact, unique text replacement - a mutation that no longer
applies is itself a failure, so the table cannot rot silently), runs the fast
regression suites against the copy, and requires them to FAIL. The un-mutated copy
must pass first (the control), so a failure means the defect was noticed and not
that the harness is broken.

The working tree is never modified; mutations exist only in the scratch copy.

    python3 tests/leak/test_detector_mutations.py            # fast suites (a few seconds each)
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SUITES = ("test_capture_validity.py", "test_capture_parser.py", "test_driven_scenarios_logic.py")

PCAP = "capture/pcap.py"
HARN = "capture/harness.py"
OBS = "netns_egress_observer.py"
LIB = "../lib/result_contract.py"
DRIV = "capture/driven.py"

# (detector, file, exact old text, replacement)
MUTATIONS = [
    ("empty capture (zero packets)", PCAP, "        if self.records == 0:\n            out.append(\"capture holds zero packets", "        if False:\n            out.append(\"capture holds zero packets"),
    ("empty capture (decoded < min)", PCAP, "        elif len(self.packets) < min_packets:", "        elif False:"),
    ("canary absent at either end", HARN, "        if not found[which]:\n            out.append(f\"the {which} canary", "        if False:\n            out.append(f\"the {which} canary"),
    ("canary exact destination", HARN, "        if p.proto != \"udp\" or p.dst != canary[\"addr\"] or p.dport != canary[\"port\"]:\n            continue\n        for which",
     "        if p.proto != \"udp\":\n            continue\n        for which"),
    ("unsupported link type", PCAP, "        unknown = sorted(lt for lt in self.link_types if lt not in known)", "        unknown = []"),
    ("snaplen truncation", PCAP, "        if self.truncated:\n            out.append(f\"{self.truncated} packet(s) truncated", "        if False:\n            out.append(f\"{self.truncated} packet(s) truncated"),
    ("snaplen declared too small", PCAP, "        if self.snaplen and self.snaplen < self.MIN_SNAPLEN:", "        if False:"),
    ("partial packet record", PCAP, "        if self.corrupt_tail_bytes:\n            out.append(f\"{self.corrupt_tail_bytes} byte(s) at the end", "        if False:\n            out.append(f\"{self.corrupt_tail_bytes} byte(s) at the end"),
    ("kernel drops", HARN, "    if stats.get(\"dropped\", 0) > 0:\n        out.append((\"kernel-drops\"", "    if False:\n        out.append((\"kernel-drops\""),
    ("collector statistics missing", HARN, "    if \"captured\" not in stats or \"dropped\" not in stats:", "    if False:"),
    ("undecoded protocols", PCAP, "        for why, n in sorted(self.undecoded.items()):\n            out.append", "        for why, n in []:\n            out.append"),
    ("per-connection judgment (endpoint-wide names)", PCAP, "        for host in _conn_names(obs, c, remote, is_dns or c.other):",
     "        for host in (sorted(obs.sni.get((c.resp_addr, c.resp_port)) or ()) or _conn_names(obs, c, remote, is_dns or c.other)):"),
    ("port reuse starts a new connection", PCAP, "                if pure_syn and (c.established or c.closed):\n                    c = None", "                pass"),
    ("hello without SNI stays unnamed", PCAP, "    if c.hello_seen:\n        return [\"\"]", "    if False:\n        return [\"\"]"),
    ("responder cannot name a connection", PCAP, "        else:\n            c.resp_packets += 1\n", "        else:\n            c.resp_packets += 1\n            c.names.update(p.sni)\n"),
    ("DNS answer must precede the connection / TTL", PCAP, "if a.addr == remote and a.ts <= c.first_ts <= a.ts + a.ttl}", "if a.addr == remote}"),
    ("DNS answer needs a matching query", PCAP, "                        if asked is None or asked > ts:", "                        if False:"),
    ("DNS answer owner must follow the question", PCAP, "    return [(addr, ttl) for owner, addr, ttl in msg.answers if owner in reach]", "    return [(addr, ttl) for owner, addr, ttl in msg.answers]"),
    ("DNS pointers must go backwards", PCAP, "            if target >= o:", "            if False:"),
    ("DNS pointer budget", PCAP, "            if jumps > MAX_DNS_JUMPS:", "            if jumps > 10 ** 9 and False:"),
    ("DNS name length bound", PCAP, "        if total > MAX_DNS_NAME:", "        if False:"),
    ("DNS record-count bound", PCAP, "    if qdcount > MAX_DNS_RECORDS or ancount > MAX_DNS_RECORDS:", "    if False:"),
    ("blanket 172.x exemption", PCAP, "        why = (\"harness-exemption\" if rule else", "        why = (\"harness-exemption\" if (rule or remote.startswith(\"172.\")) else"),
    ("exemption pins port and protocol", PCAP, "                    and r[\"proto\"] == c.proto and r[\"addr\"] == remote\n                    and (c.other or r[\"port\"] == rport)):",
     "                    and r[\"addr\"] == remote):"),
    ("exemption refuses CIDR / wildcard", PCAP, "    if \"/\" in rule[\"addr\"] or \"*\" in rule[\"addr\"]:\n        raise ValueError(f\"exemption address must be one exact address, not {rule['addr']!r}\")\n    ipaddress.ip_address(rule[\"addr\"])\n",
     "    pass\n"),
    ("parser crash is a recorded result", HARN, "    except Exception as exc:  # noqa: BLE001 - the parser must never take the run down unrecorded", "    except KeyError as exc:  # mutated"),
    ("BLOCKED verdict for incomplete capture", OBS, "    elif inconclusive:\n        verdict = \"BLOCKED\"", "    elif inconclusive:\n        verdict = \"PASS\""),
    ("FAIL dominates BLOCKED", OBS, "    if bad or problems or not subject_ok or not completed:\n        verdict = \"FAIL\"", "    if (problems or not subject_ok or not completed) and not inconclusive:\n        verdict = \"FAIL\""),
    ("exit 77 for a BLOCKED observation", OBS, "        return finish(\"BLOCKED\", SKIP_EXIT,\n                      (\"scenarios that cannot run on this host: \"", "        return finish(\"BLOCKED\", 0,\n                      (\"scenarios that cannot run on this host: \""),
    ("browser must report completion", OBS, "    completed = launch[\"status\"] == \"completed\"", "    completed = True"),
    ("negative control exact destination", HARN, "            if f.get(\"addr\") != probe[\"addr\"] or f.get(\"port\") != probe[\"port\"]:\n                continue", "            pass"),
    ("result contract: PASS needs an assertion", LIB, "            if not a.get(\"executed\"):", "            if False:"),
    ("result contract: required control cannot SKIP", LIB, "        if st == SKIP and c.get(\"required\"):", "        if False:"),
    ("result contract: empty set is not a pass", LIB, "    if PASS not in statuses:\n        return EXIT_BLOCKED", "    if False:\n        return EXIT_BLOCKED"),
    # the driven scenarios (ADR-0069)
    ("driven: a flow the classifier refuses does not fail the scenario", OBS, "    bad = [v for v in verdicts if v[\"verdict\"] not in (\"allowed\", \"control\")]", "    bad = []"),
    ("driven: a failing check does not fail the scenario", OBS, "    if bad or problems or summary == driven.FAIL:", "    if bad or problems:"),
    ("driven: a blocked check does not block the scenario", OBS, "    elif inconclusive or summary == driven.BLOCKED:", "    elif inconclusive:"),
    ("driven: missing prerequisites do not block the run", OBS, "        blocked = True\n        for scen in DRIVEN_SCENARIOS:\n            results[\"not_run\"].append(", "        for scen in DRIVEN_SCENARIOS:\n            results[\"not_run\"].append("),
    ("driven: a driver that dies is not a failure", OBS, "                failed = True\n                results[\"scenarios\"][scen[\"id\"]] = {\"verdict\": \"FAIL\"", "                results[\"scenarios\"][scen[\"id\"]] = {\"verdict\": \"FAIL\""),
    ("driven: a flow outside every phase is judged as normal browsing", DRIV, "modes = [UNCONFIGURED]                      # outside every phase", "modes = [NORMAL]                      # outside every phase"),
    ("driven: proxy mode stamps every flow as proxied", DRIV, "f[\"via_proxy\"] = hit", "f[\"via_proxy\"] = True"),
    ("driven: a control datagram nobody saw passes", DRIV, "ok = bool(seen) and (fixture is None or bool(fixture))", "ok = True"),
    ("driven: no attempt at the start-up block passes", DRIV, "    out.append(chk(\"block-in-force-at-start\", BLOCKED,\n", "    out.append(chk(\"block-in-force-at-start\", PASS,\n"),
    ("driven: the extension crash window is not sampled", DRIV, "for n in (\"disabled\", \"enabled\", \"crashed\", \"recovered\")", "for n in (\"disabled\", \"enabled\", \"recovered\")"),
    ("driven: contact before the consent prompt is not counted", DRIV, "before = [e for e in contact if e[\"ts\"] < horizon]", "before = []"),
]


def stage(dst: Path) -> None:
    (dst / "tests" / "leak").mkdir(parents=True)
    (dst / "tests" / "lib").mkdir(parents=True)
    (dst / "tests" / "acceptance").mkdir()
    (dst / "release").mkdir()
    for f in (HERE / "capture").glob("*.py"):
        (dst / "tests" / "leak" / "capture").mkdir(exist_ok=True)
        shutil.copy(f, dst / "tests" / "leak" / "capture" / f.name)
    for f in HERE.glob("*.py"):
        shutil.copy(f, dst / "tests" / "leak" / f.name)
    # The observer imports the driven-scenario layer (ADR-0069), and that imports the acceptance fixtures.
    for f in (ROOT / "tests" / "acceptance").glob("*.py"):
        shutil.copy(f, dst / "tests" / "acceptance" / f.name)
    shutil.copy(ROOT / "tests" / "lib" / "result_contract.py", dst / "tests" / "lib" / "result_contract.py")
    shutil.copy(ROOT / "release" / "egress-policy.json", dst / "release" / "egress-policy.json")


def run_suites(tree: Path) -> tuple:
    """(all_passed, first failing suite, seconds)."""
    t0 = time.time()
    for suite in SUITES:
        try:
            r = subprocess.run([sys.executable, "-I", "-B", str(tree / "tests" / "leak" / suite)],
                               capture_output=True, text=True, timeout=180, cwd=str(tree))
        except subprocess.TimeoutExpired:
            return False, suite + " (timeout)", time.time() - t0
        if r.returncode != 0:
            return False, suite, time.time() - t0
    return True, "", time.time() - t0


def main() -> int:
    only = [a for a in sys.argv[1:] if not a.startswith("-")]
    bad = []
    with tempfile.TemporaryDirectory(prefix="ob-mutation-") as t:
        base = Path(t) / "base"
        stage(base)
        ok, which, secs = run_suites(base)
        print(f"control (no mutation): {'passes' if ok else 'FAILS in ' + which} ({secs:.1f}s)")
        if not ok:
            print("FAIL: the un-mutated copy does not pass, so no mutation result would mean anything", file=sys.stderr)
            return 1
        n = 0
        for i, (name, rel, old, new) in enumerate(MUTATIONS):
            if only and not any(o in name for o in only):
                continue
            tree = Path(t) / f"m{i}"
            shutil.copytree(base, tree)
            target = (tree / "tests" / "leak" / rel).resolve()
            text = target.read_text(encoding="utf-8")
            if text.count(old) != 1:
                print(f"  STALE : {name}: the mutation target occurs {text.count(old)}x in {rel} (must be exactly 1)")
                bad.append(name)
                continue
            target.write_text(text.replace(old, new), encoding="utf-8")
            passed, which, secs = run_suites(tree)
            n += 1
            if passed:
                print(f"  SURVIVED: {name}  <- no test notices this detector being broken")
                bad.append(name)
            else:
                print(f"  killed  : {name}  (by {which}, {secs:.1f}s)")
            shutil.rmtree(tree)
    print(f"\n{n} mutations run, {len(bad)} survived or stale")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
