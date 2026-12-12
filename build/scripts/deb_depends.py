#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Derive the .deb `Depends:` value from the staged browser payload (stdlib only).

Why this exists. The control file used to carry a hand-written, six-entry Depends
line that no one derived from the browser. In a clean Ubuntu 24.04 (noble) system
it pulled in the GTK stack but NOT libasound2t64 or libx11-xcb1, which libxul.so
lists as DT_NEEDED, so a graphical installer produced a package whose browser dies
at load time ("libasound.so.2: cannot open shared object file"), while it also
carried libdbus-glib-1-2, which Firefox 162 no longer uses. A person cannot fix a
missing library from a graphical installer, so the list has to come from the bytes
that ship, the same way dpkg-shlibdeps does it.

What it does. It reads the dynamic section of EVERY ELF file under the staged
install root (no code is executed; the ELF structures are parsed with bounds
checks), collects the DT_NEEDED sonames, removes the ones the payload provides
itself (libxul.so, libnspr4.so, ...), and maps each remaining soname to the distro
package(s) that ship it, from the table below. A soname that is NOT in the table is
an error: the table is the reviewed list of what this package may depend on, and a
library nobody reviewed must stop the build, not be silently dropped. Minimum
versions come from the symbol versions the payload requires:

  * libc6        >= the highest GLIBC_x.y requested from glibc's sonames;
  * libstdc++6   >= the package version that introduced the highest GLIBCXX_/CXXABI_
                   node requested (the table is the libstdc++6 symbols file of
                   Ubuntu 24.04's libstdc++6 14.2.0, the data dpkg-shlibdeps uses).

Names. Ubuntu 24.04 and Debian 13 renamed many libraries for the 64-bit time_t
transition (libasound2 -> libasound2t64, libgtk-3-0 -> libgtk-3-0t64, ...); the new
package Provides the old name only as a VIRTUAL package, and libasound2 has two
providers there, which GDebi cannot resolve. So each renamed library is written as
`new-name | old-name`: apt, PackageKit and GDebi all pick the real package that
exists on the system.

Exit: 0 ok (Depends on stdout); 2 usage; 6 refused (diagnostics on stderr).
"""
from __future__ import annotations

import argparse
import os
import re
import struct
import sys

# ---- ELF reading ------------------------------------------------------------

PT_LOAD, PT_DYNAMIC = 1, 2
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME = 0, 1, 5, 10, 14
DT_VERNEED, DT_VERNEEDNUM = 0x6FFFFFFE, 0x6FFFFFFF
EM_X86_64 = 0x3E
MAX_PHNUM = 128
MAX_DYNAMIC_BYTES = 1 << 20
MAX_STRTAB_BYTES = 64 << 20
MAX_VERNEED = 4096


class ElfError(Exception):
    pass


class ElfInfo:
    __slots__ = ("path", "needed", "soname", "verneed")

    def __init__(self, path: str):
        self.path = path
        self.needed: list[str] = []
        self.soname: str | None = None
        # soname of the library the versions are requested from -> version names
        self.verneed: dict[str, set[str]] = {}


def _cstr(blob: bytes, off: int) -> str:
    if off < 0 or off >= len(blob):
        raise ElfError(f"string offset {off} outside the string table")
    end = blob.find(b"\0", off)
    if end < 0:
        raise ElfError("unterminated string in the string table")
    return blob[off:end].decode("ascii", "replace")


def parse_elf(path: str) -> ElfInfo | None:
    """None when `path` is not an ELF file; ElfError when it is one but unreadable."""
    try:
        fh = open(path, "rb")
    except OSError as e:
        raise ElfError(f"cannot read {path}: {e}")
    with fh:
        size = os.fstat(fh.fileno()).st_size
        hdr = fh.read(64)
        if hdr[:4] != b"\x7fELF":
            return None
        if len(hdr) < 64 or hdr[4] != 2 or hdr[5] != 1:
            raise ElfError("not a 64-bit little-endian ELF")
        if struct.unpack_from("<H", hdr, 18)[0] != EM_X86_64:
            raise ElfError("not an x86-64 ELF")
        e_phoff, = struct.unpack_from("<Q", hdr, 32)
        e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 54)
        info = ElfInfo(path)
        if e_phnum == 0:
            return info
        if e_phentsize != 56 or e_phnum > MAX_PHNUM or e_phoff + e_phnum * 56 > size:
            raise ElfError("corrupt program header table")
        fh.seek(e_phoff)
        ph = fh.read(e_phnum * 56)
        loads: list[tuple[int, int, int]] = []
        dyn: tuple[int, int] | None = None
        for i in range(e_phnum):
            p_type, _flags, p_off, p_vaddr, _pa, p_filesz, _memsz, _al = struct.unpack_from("<IIQQQQQQ", ph, i * 56)
            if p_type == PT_LOAD:
                loads.append((p_vaddr, p_off, p_filesz))
            elif p_type == PT_DYNAMIC:
                dyn = (p_off, p_filesz)
        if dyn is None:
            return info                                   # statically linked: nothing needed

        def v2o(vaddr: int) -> int:
            for va, off, fsz in loads:
                if va <= vaddr < va + fsz:
                    return off + (vaddr - va)
            raise ElfError(f"virtual address {vaddr:#x} is not in any loadable segment")

        d_off, d_size = dyn
        if d_size > MAX_DYNAMIC_BYTES or d_off + d_size > size:
            raise ElfError("corrupt dynamic section")
        fh.seek(d_off)
        dbytes = fh.read(d_size)
        tags: dict[int, list[int]] = {}
        for i in range(0, len(dbytes) - 15, 16):
            tag, val = struct.unpack_from("<qQ", dbytes, i)
            if tag == DT_NULL:
                break
            tags.setdefault(tag, []).append(val)
        if DT_STRTAB not in tags or DT_STRSZ not in tags:
            if tags.get(DT_NEEDED):
                raise ElfError("DT_NEEDED without a string table")
            return info
        strsz = tags[DT_STRSZ][0]
        s_off = v2o(tags[DT_STRTAB][0])
        if strsz > MAX_STRTAB_BYTES or s_off + strsz > size:
            raise ElfError("corrupt string table")
        fh.seek(s_off)
        strtab = fh.read(strsz)
        info.needed = [_cstr(strtab, v) for v in tags.get(DT_NEEDED, [])]
        if tags.get(DT_SONAME):
            info.soname = _cstr(strtab, tags[DT_SONAME][0])
        if tags.get(DT_VERNEED) and tags.get(DT_VERNEEDNUM):
            num = tags[DT_VERNEEDNUM][0]
            if num > MAX_VERNEED:
                raise ElfError("implausible DT_VERNEEDNUM")
            vn_off = v2o(tags[DT_VERNEED][0])
            for _ in range(num):
                if vn_off + 16 > size:
                    raise ElfError("version-needs entry past the end of the file")
                fh.seek(vn_off)
                vn = fh.read(16)
                _ver, cnt, vn_file, vn_aux, vn_next = struct.unpack("<HHIII", vn)
                lib = _cstr(strtab, vn_file)
                names = info.verneed.setdefault(lib, set())
                aux_off = vn_off + vn_aux
                for _a in range(cnt):
                    if aux_off + 16 > size:
                        raise ElfError("version-needs auxiliary entry past the end of the file")
                    fh.seek(aux_off)
                    _h, _fl, _oth, vna_name, vna_next = struct.unpack("<IHHII", fh.read(16))
                    names.add(_cstr(strtab, vna_name))
                    if not vna_next:
                        break
                    aux_off += vna_next
                if not vn_next:
                    break
                vn_off += vn_next
        return info


# ---- the reviewed table -----------------------------------------------------

# glibc's own sonames: one package, versioned by the GLIBC_x.y nodes below.
GLIBC_SONAMES = frozenset({
    "libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1", "libresolv.so.2",
    "libutil.so.1", "libanl.so.1", "ld-linux-x86-64.so.2",
})

# soname -> the dependency that provides it, newest name first. Each entry was checked
# against the Ubuntu 24.04 archive (apt-cache show: the t64 packages Provide the old name)
# and against the DT_NEEDED lists of Mozilla's official Firefox 162.0 linux-x86_64 build.
SONAME_PACKAGES: dict[str, str] = {
    "libstdc++.so.6": "libstdc++6",
    "libgcc_s.so.1": "libgcc-s1",
    "libatomic.so.1": "libatomic1",
    "libcrypt.so.1": "libcrypt1",
    # X11
    "libX11.so.6": "libx11-6", "libX11-xcb.so.1": "libx11-xcb1", "libxcb.so.1": "libxcb1",
    "libxcb-shm.so.0": "libxcb-shm0", "libXext.so.6": "libxext6", "libXcomposite.so.1": "libxcomposite1",
    "libXdamage.so.1": "libxdamage1", "libXfixes.so.3": "libxfixes3", "libXrandr.so.2": "libxrandr2",
    "libXrender.so.1": "libxrender1", "libXcursor.so.1": "libxcursor1", "libXi.so.6": "libxi6",
    "libXtst.so.6": "libxtst6", "libXinerama.so.1": "libxinerama1", "libXss.so.1": "libxss1",
    "libXt.so.6": "libxt6t64 | libxt6", "libSM.so.6": "libsm6", "libICE.so.6": "libice6",
    "libxkbcommon.so.0": "libxkbcommon0", "libxkbcommon-x11.so.0": "libxkbcommon-x11-0",
    # Wayland / graphics
    "libwayland-client.so.0": "libwayland-client0", "libwayland-egl.so.1": "libwayland-egl1",
    "libwayland-cursor.so.0": "libwayland-cursor0", "libEGL.so.1": "libegl1", "libGL.so.1": "libgl1",
    "libGLESv2.so.2": "libgles2", "libgbm.so.1": "libgbm1", "libdrm.so.2": "libdrm2",
    "libepoxy.so.0": "libepoxy0", "libva.so.2": "libva2", "libva-drm.so.2": "libva-drm2",
    "libva-x11.so.2": "libva-x11-2",
    # GTK and friends
    "libgtk-3.so.0": "libgtk-3-0t64 | libgtk-3-0", "libgdk-3.so.0": "libgtk-3-0t64 | libgtk-3-0",
    "libatk-1.0.so.0": "libatk1.0-0t64 | libatk1.0-0",
    "libatk-bridge-2.0.so.0": "libatk-bridge2.0-0t64 | libatk-bridge2.0-0",
    "libpango-1.0.so.0": "libpango-1.0-0", "libpangocairo-1.0.so.0": "libpangocairo-1.0-0",
    "libpangoft2-1.0.so.0": "libpangoft2-1.0-0", "libcairo.so.2": "libcairo2",
    "libcairo-gobject.so.2": "libcairo-gobject2",
    "libgdk_pixbuf-2.0.so.0": "libgdk-pixbuf-2.0-0 | libgdk-pixbuf2.0-0",
    "libharfbuzz.so.0": "libharfbuzz0b", "libfreetype.so.6": "libfreetype6",
    "libfontconfig.so.1": "libfontconfig1",
    # GLib / D-Bus
    "libglib-2.0.so.0": "libglib2.0-0t64 | libglib2.0-0", "libgobject-2.0.so.0": "libglib2.0-0t64 | libglib2.0-0",
    "libgio-2.0.so.0": "libglib2.0-0t64 | libglib2.0-0", "libgmodule-2.0.so.0": "libglib2.0-0t64 | libglib2.0-0",
    "libgthread-2.0.so.0": "libglib2.0-0t64 | libglib2.0-0",
    "libdbus-1.so.3": "libdbus-1-3", "libdbus-glib-1.so.2": "libdbus-glib-1-2",
    # audio and misc
    "libasound.so.2": "libasound2t64 | libasound2", "libpulse.so.0": "libpulse0",
    "libpulse-simple.so.0": "libpulse0", "libudev.so.1": "libudev1", "libnotify.so.4": "libnotify4",
    "libcups.so.2": "libcups2t64 | libcups2", "libpci.so.3": "libpci3", "libz.so.1": "zlib1g",
    "libpng16.so.16": "libpng16-16t64 | libpng16-16", "libffi.so.8": "libffi8",
}

# Minimum libstdc++6 package version that defines each version node, from Ubuntu 24.04's
# libstdc++6 14.2.0-4ubuntu2~24.04.1 symbols file (the data dpkg-shlibdeps reads).
LIBSTDCXX_NODE_MINVER: dict[str, str] = {
    "CXXABI_TM_1": "4.7", "CXXABI_1.3": "4.1.1", "CXXABI_1.3.1": "4.1.1", "CXXABI_1.3.2": "4.3",
    "CXXABI_1.3.3": "4.3", "CXXABI_1.3.4": "4.3", "CXXABI_1.3.5": "4.3", "CXXABI_1.3.6": "4.3",
    "CXXABI_1.3.7": "4.3", "CXXABI_1.3.8": "4.3", "CXXABI_1.3.9": "5", "CXXABI_1.3.10": "6",
    "CXXABI_1.3.11": "10.2", "CXXABI_1.3.12": "9", "CXXABI_1.3.13": "11", "CXXABI_1.3.14": "13",
    "CXXABI_1.3.15": "14", "CXXABI_FLOAT128": "5",
    "GLIBCXX_3.4": "4.1.1", "GLIBCXX_3.4.1": "4.1.1", "GLIBCXX_3.4.2": "4.1.1", "GLIBCXX_3.4.3": "4.1.1",
    "GLIBCXX_3.4.4": "4.1.1", "GLIBCXX_3.4.5": "4.1.1", "GLIBCXX_3.4.6": "4.1.1", "GLIBCXX_3.4.7": "4.1.1",
    "GLIBCXX_3.4.8": "4.1.1", "GLIBCXX_3.4.9": "4.2.1", "GLIBCXX_3.4.10": "4.3", "GLIBCXX_3.4.11": "4.4",
    "GLIBCXX_3.4.12": "4.4", "GLIBCXX_3.4.13": "4.4.2", "GLIBCXX_3.4.14": "4.5", "GLIBCXX_3.4.15": "4.6",
    "GLIBCXX_3.4.16": "4.6", "GLIBCXX_3.4.17": "4.7", "GLIBCXX_3.4.18": "4.8", "GLIBCXX_3.4.19": "4.8",
    "GLIBCXX_3.4.20": "4.9", "GLIBCXX_3.4.21": "5.2", "GLIBCXX_3.4.22": "6", "GLIBCXX_3.4.23": "10.2",
    "GLIBCXX_3.4.24": "7", "GLIBCXX_3.4.25": "8", "GLIBCXX_3.4.26": "9", "GLIBCXX_3.4.27": "9.1",
    "GLIBCXX_3.4.28": "10.2", "GLIBCXX_3.4.29": "11", "GLIBCXX_3.4.30": "12", "GLIBCXX_3.4.31": "13",
    "GLIBCXX_3.4.32": "13.1", "GLIBCXX_3.4.33": "14",
}

_GLIBC_NODE = re.compile(r"^GLIBC_(\d+(?:\.\d+)*)$")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.+-]+$")


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("."))


# ---- derivation -------------------------------------------------------------

class Derivation:
    def __init__(self) -> None:
        self.depends: list[str] = []
        self.explain: list[str] = []
        self.errors: list[str] = []


def payload_elfs(root: str) -> list[ElfInfo]:
    out: list[ElfInfo] = []
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns.sort()
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            info = parse_elf(p)
            if info is not None:
                out.append(info)
    return out


def derive(root: str) -> Derivation:
    d = Derivation()
    try:
        elfs = payload_elfs(root)
    except ElfError as e:
        d.errors.append(str(e))
        return d
    if not elfs:
        d.errors.append(f"no ELF file under {root}: nothing to derive dependencies from")
        return d
    provided = {os.path.basename(e.path) for e in elfs} | {e.soname for e in elfs if e.soname}
    needers: dict[str, list[str]] = {}
    for e in elfs:
        for so in e.needed:
            if so not in provided:
                needers.setdefault(so, []).append(os.path.relpath(e.path, root))
    glibc_max: tuple[int, ...] | None = None
    cxx_max: str | None = None
    wanted: dict[str, list[str]] = {}
    for so, users in sorted(needers.items()):
        if not _SAFE_NAME.match(so):
            d.errors.append(f"refusing a DT_NEEDED name with unexpected characters: {so!r}")
            continue
        if so in GLIBC_SONAMES:
            alt = "libc6"
        elif so in SONAME_PACKAGES:
            alt = SONAME_PACKAGES[so]
        else:
            d.errors.append(
                f"{so} is needed by {', '.join(sorted(set(users))[:3])} but is not in the reviewed table in "
                f"build/scripts/deb_depends.py: add the package that provides it (checked against the "
                f"target distro) or stop shipping what needs it")
            continue
        wanted.setdefault(alt, []).append(so)
    if "libc6" not in wanted:
        d.errors.append("no ELF file links against glibc: this is not a normal dynamically linked browser payload")
    for e in elfs:
        for lib, names in e.verneed.items():
            for n in names:
                if lib in GLIBC_SONAMES:
                    m = _GLIBC_NODE.match(n)
                    if m:
                        v = tuple(int(x) for x in m.group(1).split("."))
                        glibc_max = v if glibc_max is None or v > glibc_max else glibc_max
                elif lib == "libstdc++.so.6" and n.startswith(("GLIBCXX_", "CXXABI_")):
                    mv = LIBSTDCXX_NODE_MINVER.get(n)
                    if mv is None:
                        d.errors.append(f"{lib} node {n} (needed by {os.path.relpath(e.path, root)}) is not in the "
                                        f"libstdc++6 version table in build/scripts/deb_depends.py")
                    elif cxx_max is None or _vkey(mv) > _vkey(cxx_max):
                        cxx_max = mv
    deps: list[str] = []
    for key in sorted(wanted):
        rendered = key
        if key == "libc6" and glibc_max:
            rendered = f"libc6 (>= {'.'.join(map(str, glibc_max))})"
        elif key == "libstdc++6" and cxx_max:
            rendered = f"libstdc++6 (>= {cxx_max})"
        deps.append(rendered)
        d.explain.append(f"{rendered}  <-  {', '.join(sorted(set(wanted[key])))}")
    d.depends = deps
    return d


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Derive the .deb Depends value from a staged install root")
    ap.add_argument("--root", required=True, help="the staged install root (usr/lib/openbook in the package)")
    ap.add_argument("--explain", action="store_true", help="print which soname produced each dependency")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    try:
        d = derive(a.root)
    except ElfError as e:
        print(f"deb_depends: {e}", file=sys.stderr)
        return 6
    if d.errors:
        print("deb_depends: REFUSED:", file=sys.stderr)
        for e in d.errors:
            print(f"  - {e}", file=sys.stderr)
        return 6
    if a.explain:
        for line in d.explain:
            print(f"deb_depends: {line}", file=sys.stderr)
    print(", ".join(d.depends))
    return 0


if __name__ == "__main__":
    sys.exit(main())
