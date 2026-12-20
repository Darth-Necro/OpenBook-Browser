# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — Linux build image (Build Plan §8/§9).
#
# Pinned-toolchain image for building OpenBook (a Firefox 162.0.1 fork) on Linux
# x86_64. This is the *build* image used by build/scripts/build.sh; for a
# bit-for-bit reproducible release image see repro.Dockerfile, which is stricter
# (digest-pinned base + exact toolchain versions + SOURCE_DATE_EPOCH discipline).
#
# Pin policy: the base image is referenced BY DIGEST (not a moving tag) so the
# image is deterministic. Replace the digest below when intentionally bumping the
# base; record the bump in docs/DECISIONS.md. Toolchain versions are pinned too.
#
# Build context is the repo root:
#   docker build -f build/docker/build.linux.Dockerfile -t openbook-build-linux .
#
# Then build inside it (mounting the repo), e.g.:
#   docker run --rm -v "$PWD:/src" -w /src openbook-build-linux \
#     build/scripts/build.sh --target linux-x64
#
# Firefox build requirements (firefox-source-docs): 64-bit host, >= 30 GB free
# disk, 8 GB+ RAM, Python 3.9+, the mach build system. Ensure the Docker host has
# the disk/RAM headroom; a full (non-artifact) build compiles for hours.

# --- pinned base ------------------------------------------------------------
# Ubuntu 24.04 LTS, pinned BY DIGEST (not the moving "24.04" tag) so the image is
# deterministic. tests/repro/test_docker_base_pinned.py asserts this default is
# digest-pinned (and not the all-zeros placeholder); it runs in CI (ci.yml
# python-gates), so a regression to a floating tag fails the build. Refresh the
# digest when intentionally bumping the base and record it in docs/DECISIONS.md:
#   docker inspect --format='{{index .RepoDigests 0}}' ubuntu:24.04
ARG BASE_IMAGE=ubuntu@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90
FROM ${BASE_IMAGE}

# Make apt non-interactive and builds reproducible-friendly.
ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    CARGO_HOME=/opt/cargo \
    RUSTUP_HOME=/opt/rustup \
    PATH=/opt/cargo/bin:/usr/local/bin:/usr/bin:/bin

# --- pinned toolchain versions + installer checksums ------------------------
# Bump deliberately; these are the contract. RUST_VERSION must satisfy the
# crates' rust-version (>= 1.89, vault-host uses std::fs::File::lock()) AND
# upstream Firefox 162.0.1's minimum (python/mozboot/mozboot/util.py:
# MINIMUM_RUST_VERSION = "1.95.0" — read from the verified 162.0.1 source on
# 2026-12-20, where that file is byte-identical to 162.0's;
# build/moz.configure/rust.configure rejects anything older, as it
# rejected 1.89.0 when the 156.0 minimum was 1.90.0). NOTE: this image has NOT
# been rebuilt for the 162.0.1 pin — the value is read from source. Every
# toolchain is fetched by EXACT version and sha256-verified before it runs — no
# `curl | bash` of an unpinned installer. Node major (22) matches the release
# workflow that builds the extension XPIs.
ARG RUST_VERSION=1.95.0
ARG RUSTUP_VERSION=1.27.1
ARG RUSTUP_SHA256=6aeece6993e902708983b209d04c0d1dbb14ebb405ddb87def578d41f920f56d
ARG NODE_VERSION=22.11.0
ARG NODE_SHA256=83bf07dd343002a26211cf1fcd46a9d9534219aad42ee02847816940bf610a72

# --- OS build dependencies --------------------------------------------------
# mach bootstrap pulls most Gecko build deps, but the base set below is needed to
# bootstrap, run mach, build the Rust native host, and build the TS extensions.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl wget gnupg \
      build-essential clang lld llvm pkg-config \
      python3 python3-pip python3-venv \
      git mercurial \
      zip unzip xz-utils zstd \
      libgtk-3-dev libdbus-glib-1-dev libasound2-dev libpulse-dev \
      libx11-xcb-dev libxt-dev m4 nasm yasm \
      librsvg2-bin \
      ; \
    rm -rf /var/lib/apt/lists/*

# --- Node.js (for web-ext / extension builds) -------------------------------
# Exact version, checksum-verified official tarball (no NodeSource curl|bash).
RUN set -eux; \
    curl --proto '=https' --tlsv1.2 -fsSLo /tmp/node.tar.xz \
      "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz"; \
    echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
        --exclude=CHANGELOG.md --exclude=LICENSE --exclude=README.md; \
    rm -f /tmp/node.tar.xz; \
    node --version; npm --version

# --- Rust toolchain (pinned) ------------------------------------------------
# Checksum-verified rustup-init binary (pinned rustup version), then the exact
# pinned toolchain. No `curl | sh` of an unpinned installer script.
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

# Optional CycloneDX SBOM generator for ci/sbom.sh (best-effort; pinned).
# Kept in the build image so the SBOM step has a real CycloneDX backend.
RUN set -eux; \
    cargo install cargo-cyclonedx --version 0.5.7 --locked || \
    echo "WARN: cargo-cyclonedx install skipped; ci/sbom.sh will fall back to cargo metadata"

WORKDIR /src

# Non-root build user is recommended; the actual UID mapping is set at run time
# (-u "$(id -u):$(id -g)") so output files are owned by the invoking user. The
# image itself ships no secrets and no signing keys (keys live in HSM only).

CMD ["bash", "-lc", "echo 'OpenBook Linux build image. Mount the repo at /src and invoke build/scripts/build.sh.'"]
