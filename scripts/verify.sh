#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/bin/identity-policy-as-code"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
expect_exit() { local e="$1"; shift; local o s; o="$("$@" 2>&1)" && s=0 || s=$?; [ "$s" -ne "$e" ] && { printf '%s\n' "$o" >&2; fail "expected $e got $s: $*"; } || true; }
[ -x "$BIN" ] || fail "missing $BIN (run make build)"
h="$("$BIN" --help)" || fail "--help failed"
case "$h" in *"check <plan.json>"*) ;; *) fail "--help missing usage";; esac
case "$h" in *"Usage: sbcl"*) fail "intercepted by runtime";; esac
expect_exit 0 "$BIN" --help
[ "$h" = "$("$BIN" -h)" ] || fail "-h differs"
expect_exit 2 "$BIN"
expect_exit 2 "$BIN" no-such-command
expect_exit 0 "$BIN" check "$ROOT/fixtures/clean.tfplan.json" --quiet
expect_exit 1 "$BIN" check "$ROOT/fixtures/vulnerable.tfplan.json" --quiet
expect_exit 1 "$BIN" check "$ROOT/fixtures/missing-sections.tfplan.json" --quiet
expect_exit 2 "$BIN" check "$WORK/missing.json" --quiet
expect_exit 0 "$BIN" verify "$ROOT/tests/parity-vectors.json" --quiet
printf 'OK: pure SBCL smoke passed\n'
