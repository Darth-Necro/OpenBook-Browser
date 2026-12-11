# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — REPRODUCIBLE build image (Build Plan §5/§8/§10).
#
# This is the image a distrustful user rebuilds from to verify the published
# binary corresponds to the pinned source (the Tor/LibreWolf trust model). It is
# stricter than build.linux.Dockerfile: everything is pinned, and the build is
# driven with SOURCE_DATE_EPOCH so timestamps are deterministic.
#
# Determinism contract (all four must hold for a bit-for-bit rebuild):
#   1. BASE IMAGE PINNED BY DIGEST (not a moving tag).
#   2. TOOLCHAIN VERSIONS PINNED (Rust, clang/LLVM, Node, Python) — exact, not "latest".
#   3. PINNED + VERIFIED SOURCE (build/scripts/fetch-verify-upstream.sh checks the
#      Firefox 162.0 SHA-256 manifest + detached signature, fail-hard).
#   4. SOURCE_DATE_EPOCH exported to the published value, and packaging normalized
#      (sorted entries, fixed uid/gid/perms/timestamps).
#
# Verify workflow (see tests/repro/README.md):
#   docker build -f build/docker/repro.Dockerfile -t openbook-repro .
#   docker run --rm -e SOURCE_DATE_EPOCH=<published> -v "$PWD/out:/out" openbook-repro
#   python3 tests/repro/repro_diff.py ./out/<artifact> ./published/<artifact>
#   ci/repro-diff.sh ./out/<artifact> ./published/<artifact>

# --- pinned base (BY DIGEST) ------------------------------------------------
# A reproducible build REQUIRES a digest pin; a tag like "24.04" moves and breaks
# determinism. Pinned to a real ubuntu:24.04 index digest below.
# tests/repro/test_docker_base_pinned.py asserts BASE_IMAGE is in digest form
# (contains '@sha256:' with 64 hex, and is NOT the all-zeros placeholder) and
# runs in CI (ci.yml python-gates). Refresh when intentionally bumping the base:
#   docker inspect --format='{{index .RepoDigests 0}}' ubuntu:24.04
ARG BASE_IMAGE=ubuntu@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90
FROM ${BASE_IMAGE}

# --- pinned toolchain versions (exact) + installer checksums ----------------
# Every toolchain is fetched by EXACT version and verified against a pinned
# sha256 before it runs — no `curl | bash` of an unpinned installer (which would
# undermine the determinism this image exists to provide). Node is pinned to the
# same major (22) the release workflow builds the extension XPIs with, so a
# clean-room rebuild matches the published artifacts.
# 1.95.0 is Firefox 162.0's MINIMUM_RUST_VERSION (python/mozboot/mozboot/util.py,
# verified 162.0 source, 2026-12-10). This image has not been rebuilt with it yet.
ARG RUST_VERSION=1.95.0
ARG RUSTUP_VERSION=1.27.1
ARG RUSTUP_SHA256=6aeece6993e902708983b209d04c0d1dbb14ebb405ddb87def578d41f920f56d
ARG NODE_VERSION=22.11.0
ARG NODE_SHA256=83bf07dd343002a26211cf1fcd46a9d9534219aad42ee02847816940bf610a72
# The Firefox source pin this image is built to reproduce. Keep in lockstep with
# build/scripts/fetch-verify-upstream.sh and ci/mfsa-track.sh.
# OB-01: bumped from 145.0.2 → 156.0 (2026-09-10); 156.0 → 162.0 (2026-12-10).
ARG FIREFOX_PIN=162.0

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TZ=UTC \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONHASHSEED=0 \
    CARGO_HOME=/opt/cargo \
    RUSTUP_HOME=/opt/rustup \
    PATH=/opt/cargo/bin:/usr/local/bin:/usr/bin:/bin \
    # Deterministic linker/archiver behavior helps reproducibility.
    LC_COLLATE=C

# Pin apt to a snapshot for reproducibility where the registry supports it. In
# the absence of a pinned apt snapshot mirror, the digest-pinned base + the
# explicit package set below is the determinism floor; a v2 hardening step is to
# point apt at snapshot.ubuntu.com at a fixed timestamp.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl \
      build-essential clang lld llvm pkg-config \
      python3 python3-venv \
      git \
      zip unzip xz-utils zstd \
      libgtk-3-dev libdbus-glib-1-dev libasound2-dev libpulse-dev \
      libx11-xcb-dev libxt-dev m4 nasm yasm \
      faketime \
      ; \
    rm -rf /var/lib/apt/lists/*

# Node.js: exact version, checksum-verified official tarball (no NodeSource
# curl|bash). Installed into /usr/local so `node`/`npm` are on PATH.
RUN set -eux; \
    curl --proto '=https' --tlsv1.2 -fsSLo /tmp/node.tar.xz \
      "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz"; \
    echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
        --exclude=CHANGELOG.md --exclude=LICENSE --exclude=README.md; \
    rm -f /tmp/node.tar.xz; \
    node --version; npm --version

# Rust: checksum-verified rustup-init BINARY (pinned rustup version), then the
# exact pinned toolchain (minimal profile). No `curl | sh` of an unpinned script.
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/bin:$PATH
RUN set -eux; \
    curl --proto '=https' --tlsv1.2 -fsSLo /tmp/rustup-init \
      "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init"; \
    echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal \
       --default-toolchain "${RUST_VERSION}"; \
    rm -f /tmp/rustup-init; \
    rustc --version; cargo --version

# SOURCE_DATE_EPOCH: callers MUST pass -e SOURCE_DATE_EPOCH=<published value> at
# run time so timestamps match the release. We default it to the deterministic
# sentinel 0 only so an un-parametrized build is still internally reproducible;
# a real release uses the upstream release commit time.
ENV SOURCE_DATE_EPOCH=0

WORKDIR /src

# The build/package steps run via the repo scripts so the recipe stays in one
# place (build/scripts/build.sh, package.sh) under SOURCE_DATE_EPOCH. This image
# ships NO secrets and NO signing keys; signing is a separate, HSM-backed step.

CMD ["bash", "-lc", "echo 'OpenBook reproducible build image (Firefox '\"$FIREFOX_PIN\"'). Pass -e SOURCE_DATE_EPOCH and mount the repo at /src; build via build/scripts/build.sh then package.sh.'"]
