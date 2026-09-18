#!/usr/bin/env python3
"""Does the BUILT OpenBook browser actually read every pref openbook.cfg sets?

usage: realbuild_check.py <dist/bin> <shipped_files.txt> <cfg-to-test>

A pref name is accepted if it is (1) declared in the pref defaults the build
ships, or (2) present in some other shipped file (a JS module or libxul.so) —
a runtime-created pref with a real consumer. Anything else is DEAD: the shipped
browser contains the name nowhere, so the lockPref/defaultPref is a silent no-op.

OpenBook's OWN installed config layer is EXCLUDED from the corpus. Without that
exclusion the check is circular: the build installs openbook.cfg into dist/bin,
so every pref would "find itself" and every dead pref would read as alive.
"""
import re, sys, os, subprocess
D, SHIPPED, CFG = sys.argv[1], sys.argv[2], sys.argv[3]
SELF = ("openbook.cfg", "autoconfig.js", "policies.json", "openbook-build-provenance.json")

# Real Firefox 156 prefs whose CONSUMER is compiled out of an OpenBook build, so
# the name legitimately appears in no shipped file. Each needs a reason.
COMPILED_OUT = {
    "app.update.background.scheduling.enabled":
        "read by toolkit/mozapps/update/BackgroundUpdate.sys.mjs, which "
        "toolkit/mozapps/update/moz.build ships only when MOZ_UPDATE_AGENT is "
        "set. OpenBook builds --disable-updater, so the background update agent "
        "is compiled out entirely - a stronger guarantee than the pref. The lock "
        "is kept as belt-and-braces for a build that re-enables the updater.",
}

src = open(CFG, encoding="utf-8").read()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ""))
sys.path.insert(0, "tests/privacy-regression")
from cfgparse import strip_js_comments
names = sorted(set(m[1] for m in re.findall(
    r'\b(lockPref|defaultPref|pref|clearPref)\s*\(\s*"([^"]+)"', strip_js_comments(src))))

shipped = [l.strip() for l in open(SHIPPED) if l.strip()
           and os.path.basename(l.strip()) not in SELF]
excluded = sum(1 for l in open(SHIPPED) if l.strip() and os.path.basename(l.strip()) in SELF)

declared = set()
for f in ("greprefs.js", "browser/defaults/preferences/firefox.js",
          "defaults/pref/PdfJsDefaultPrefs.js"):
    p = os.path.join(D, f)
    if os.path.exists(p):
        declared |= set(re.findall(r'\b(?:sticky_)?pref\s*\(\s*"([^"]+)"',
                                   open(p, encoding="utf-8", errors="replace").read()))

rest = [n for n in names if n not in declared]
found = set()
if rest:
    pats = sum([["-e", n] for n in rest], [])
    for i in range(0, len(shipped), 400):
        r = subprocess.run(["grep", "-haoF"] + pats + shipped[i:i+400],
                           capture_output=True, text=True)
        found |= set(r.stdout.split())
dead = [n for n in rest if n not in found and n not in COMPILED_OUT]
exempt = [n for n in rest if n not in found and n in COMPILED_OUT]

print(f"cfg under test                              : {CFG}")
print(f"shipped files searched                      : {len(shipped)}")
print(f"  (OpenBook's own config layer excluded)    : {excluded}")
print(f"pref names set by the cfg                   : {len(names)}")
print(f"  declared in the built pref defaults       : {len(names)-len(rest)}")
print(f"  runtime-created, found in a shipped file  : {len(rest)-len(dead)}")
print(f"  compiled out of this build (documented)   : {len(exempt)}")
print(f"  DEAD (present in NO shipped file)         : {len(dead)}\n")
for n in exempt:
    print(f"COMPILED OUT (not dead): {n}\n  reason: {COMPILED_OUT[n]}\n")
if dead:
    print("DEAD PREFS - these calls are SILENT NO-OPS in the built browser:")
    for n in dead: print("  DEAD  " + n)
else:
    print("NONE DEAD - every pref the cfg sets exists in the built browser.")
sys.exit(1 if dead else 0)
