#!/bin/sh
# Combined line coverage for httpd-rs: Rust unit tests plus the end-to-end
# conformance suite.
#
# The server and test binaries are built with -C instrument-coverage into
# target/cov, the Python suite drives the real binary (Apache is only used for
# differential checks), and llvm-profdata/llvm-cov merge all profiles.
set -eu

cd "$(dirname "$0")/.."

SYSROOT="$(rustc --print sysroot)"
HOST="$(rustc -vV | awk '/^host:/ {print $2}')"
LLVM_BIN="$SYSROOT/lib/rustlib/$HOST/bin"
PROFILE_DIR="${PROFILE_DIR:-/tmp/vapcov}"
export COVERAGE_TARGET_DIR="${COVERAGE_TARGET_DIR:-target/cov}"

if [ ! -x "$LLVM_BIN/llvm-profdata" ] || [ ! -x "$LLVM_BIN/llvm-cov" ]; then
    echo "coverage: missing llvm-tools-preview for $(rustc --version)" >&2
    echo "coverage: install it with: rustup component add llvm-tools-preview" >&2
    exit 1
fi
if ! command -v apache2 >/dev/null 2>&1; then
    echo "coverage: Apache is required for the configuration differential corpus" >&2
    exit 1
fi
if ! command -v nginx >/dev/null 2>&1; then
    echo "coverage: nginx is required for the nginx differential corpus" >&2
    exit 1
fi

rm -rf "$COVERAGE_TARGET_DIR" "$PROFILE_DIR"
mkdir -p "$PROFILE_DIR"
chmod 777 "$PROFILE_DIR"

COVERAGE_RUSTFLAGS="-C instrument-coverage -C llvm-args=-runtime-counter-relocation"
# ThinLTO rewrites coverage-instrumented Rust functions after their profile
# hashes and source mappings have been emitted. Rust 1.99 then reports those
# functions as mismatched and may discard their counters. Production releases
# retain ThinLTO; the semantically equivalent coverage build disables it so
# the measurement itself is stable.
export CARGO_PROFILE_RELEASE_LTO=false
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1

CARGO_TARGET_DIR="$COVERAGE_TARGET_DIR" RUSTFLAGS="$COVERAGE_RUSTFLAGS" \
    cargo build --release -p httpd-rs

CARGO_TARGET_DIR="$COVERAGE_TARGET_DIR" RUSTFLAGS="$COVERAGE_RUSTFLAGS" \
LLVM_PROFILE_FILE="$PROFILE_DIR/unit-%p-%m%c.profraw" \
    cargo test -p httpd-rs --features fault-injection -- --test-threads=1

# FastCGI's transport tests share the full harness with fork- and
# descriptor-isolation tests. Collect them once in an isolated process as well
# so their counters do not depend on whole-suite process teardown scheduling.
CARGO_TARGET_DIR="$COVERAGE_TARGET_DIR" RUSTFLAGS="$COVERAGE_RUSTFLAGS" \
LLVM_PROFILE_FILE="$PROFILE_DIR/unit-%p-%m%c.profraw" \
    cargo test -p httpd-rs --features fault-injection \
        fastcgi::tests:: -- --test-threads=1

HTTPD_RS="$COVERAGE_TARGET_DIR/release/httpd-rs" \
LLVM_PROFILE_FILE="$PROFILE_DIR/httpd-rs-%p-%m%c.profraw" \
PYTHONDONTWRITEBYTECODE=1 \
    python3 tests/config_grammar.py

HTTPD_RS="$COVERAGE_TARGET_DIR/release/httpd-rs" \
LLVM_PROFILE_FILE="$PROFILE_DIR/httpd-rs-%p-%m%c.profraw" \
PYTHONDONTWRITEBYTECODE=1 \
    python3 tests/config_validity.py

HTTPD_RS="$COVERAGE_TARGET_DIR/release/httpd-rs" \
LLVM_PROFILE_FILE="$PROFILE_DIR/httpd-rs-%p-%m%c.profraw" \
PYTHONDONTWRITEBYTECODE=1 \
    python3 tests/config_semantics.py --random 128 --seed 2469 \
        --stateful 128 --stateful-seed 1818

HTTPD_RS="$COVERAGE_TARGET_DIR/release/httpd-rs" \
LLVM_PROFILE_FILE="$PROFILE_DIR/httpd-rs-%p-%m%c.profraw" \
PYTHONDONTWRITEBYTECODE=1 \
    python3 tests/vhost_semantics.py

HTTPD_RS="$COVERAGE_TARGET_DIR/release/httpd-rs" \
LLVM_PROFILE_FILE="$PROFILE_DIR/httpd-rs-%p-%m%c.profraw" \
PYTHONDONTWRITEBYTECODE=1 \
    python3 tests/conformance.py

HTTPD_RS="$COVERAGE_TARGET_DIR/release/httpd-rs" \
LLVM_PROFILE_FILE="$PROFILE_DIR/httpd-rs-%p-%m%c.profraw" \
PYTHONDONTWRITEBYTECODE=1 \
    python3 tests/adversarial_regressions.py

HTTPD_RS_BIN="$COVERAGE_TARGET_DIR/release/httpd-rs" \
LLVM_PROFILE_FILE="$PROFILE_DIR/httpd-rs-%p-%m%c.profraw" \
PYTHONDONTWRITEBYTECODE=1 \
    python3 tests/nginx_differential.py

# The post-processor groups raw profiles by exact binary build id before
# exporting LCOV. This avoids Rust symbol collisions between the release
# daemon, unit harnesses, integration tests, build scripts and proc macros.
SECURITY_COVERAGE_PROFILE="$PROFILE_DIR/all.profdata" \
    python3 tests/security_coverage.py --check
