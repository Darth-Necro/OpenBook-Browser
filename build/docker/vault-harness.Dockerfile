# SPDX-License-Identifier: MPL-2.0
#
# OpenBook vault-host DISPOSABLE test harness (Build Plan §5.4, §12 Phase 2).
#
# This image exists so the DESTRUCTIVE cryptographic-lockout / erasure tests run
# in a throwaway container against synthetic temp data only. It must NEVER be run
# against real user data or a real Firefox profile, and never bind-mount a real
# profile into the container. The crate's tests already use OS tempdirs; this
# container is the isolation boundary the build plan requires for destructive
# work.
#
# Build & run (from the repo root):
#   docker build -f build/docker/vault-harness.Dockerfile -t openbook-vault-harness .
#   docker run --rm openbook-vault-harness
#
# It builds and tests ONLY the default features (software fallback): no TPM /
# Secure Enclave system libraries are installed, matching the offline-of-hardware
# default build contract.

# Pinned to the SAME compiler as .github/workflows/experimental.yml (1.90.0).
# It was rust:1.83, which cannot build this crate at all. Observed failure on
# rust:1.83-slim:
#
#   error: failed to parse manifest at .../block-buffer-0.12.1/Cargo.toml
#   Caused by: feature `edition2024` is required ... not stabilized in this
#   version of Cargo (1.83.0)
#
# — i.e. it died resolving dependencies before reaching vault-host's own code,
# which then needs 1.89+ anyway (std::fs::File::lock). So `docker build` exited
# 101 on every run and the destructive lockout/erasure tests this container
# exists to isolate were NEVER executed by anyone who followed this file.
#
# Pin policy: referenced BY DIGEST (not the moving "1.90-slim" tag), matching
# build.linux.Dockerfile / repro.Dockerfile. This is the one Dockerfile in the
# repo that ran the destructive crypto-lockout/erasure test suite from a
# floating tag with no CI check on it (test_docker_base_pinned.py's
# DOCKERFILES list did not include this file); tests/repro/test_docker_base_pinned.py
# now asserts this default is digest-pinned too. Refresh the digest when
# intentionally bumping the base and record it in docs/DECISIONS.md:
#   docker inspect --format='{{index .RepoDigests 0}}' rust:1.90-slim
#
# RUST_VERSION exists so the pinned toolchain version is asserted in real,
# non-comment Dockerfile syntax that tests/release/test_ci_workflows.py's
# AUDIT-k can check without trusting a comment (this repo's own standard: a
# comment claiming a property is not the property). AUDIT-k fails if this
# drifts from the toolchain .github/workflows/experimental.yml uses to
# build/test vault-host.
#
# A digest cannot be derived from a tag at Dockerfile-syntax time, so
# RUST_VERSION cannot itself select BASE_IMAGE — but leaving it at that would
# make it purely decorative: a maintainer could refresh BASE_IMAGE's digest to
# a different Rust release (a registry mirror change, a manual `docker
# inspect` mistake) and AUDIT-k would keep passing on the stale text while the
# real image silently drifted. The toolchain-version check below closes that
# gap by asserting RUST_VERSION against the ACTUAL rustc in the resolved
# image, failing the build (not just the doc gate) on a mismatch.
ARG RUST_VERSION=1.90-slim
ARG BASE_IMAGE=rust@sha256:7fa728f3678acf5980d5db70960cf8491aff9411976789086676bdf0c19db39e
FROM ${BASE_IMAGE}

# ARGs declared before FROM do not carry into the build stage; redeclare to
# use it below (https://docs.docker.com/reference/dockerfile/#understand-how-arg-and-from-interact).
ARG RUST_VERSION

# Enforce, not just assert, that BASE_IMAGE's actual toolchain matches the
# declared RUST_VERSION (major.minor; the tag's "-slim"/"-bookworm"/etc. flavor
# suffix is stripped before comparing, and the patch version is intentionally
# not pinned here — that's BASE_IMAGE's job via the digest).
RUN set -eu; \
    expected="${RUST_VERSION%-*}"; \
    actual="$(rustc --version | cut -d' ' -f2)"; \
    case "$actual" in \
      "$expected".*) echo "toolchain check OK: rustc $actual matches declared RUST_VERSION=$RUST_VERSION" ;; \
      *) echo "toolchain mismatch: BASE_IMAGE resolves to rustc $actual, but RUST_VERSION=$RUST_VERSION declares $expected.x — update RUST_VERSION (and the comment above pinning it to experimental.yml) or fix BASE_IMAGE" >&2; exit 1 ;; \
    esac

# No network access is needed at runtime; the build downloads crates. Keep the
# image minimal. (pkg-config/libssl are not required by the default feature set.)
WORKDIR /opt/openbook

# Copy only what the vault-host crate needs to build and test. We copy the whole
# crate dir; the fuzz/ subdir is a separate crate and is not built here.
COPY native/vault-host/ ./native/vault-host/

# Build then test with default features (software fallback only). Fetching crates
# happens here; the test run is fully offline of any TPM.
#
# `--locked`: native/vault-host/Cargo.lock IS committed (a comment here used to
# say otherwise and justify omitting it; that was stale — every other Rust
# invocation in the repo, including .github/workflows/experimental.yml and
# build/scripts/package-components.sh, already enforces --locked). Without it,
# this was the one Rust build path in the repo that could silently re-resolve
# to a different semver-compatible dependency version than the committed
# lockfile pins, on the exact container that builds and runs the vault crate's
# destructive crypto/lockout tests.
RUN cargo build --locked --manifest-path native/vault-host/Cargo.toml

# Default command runs the test suite, also --locked (see above).
CMD ["cargo", "test", "--locked", "--manifest-path", "native/vault-host/Cargo.toml"]
