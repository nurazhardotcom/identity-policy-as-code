#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LISP="${LISP:-sbcl}"
if [[ -n "${XDG_DATA_DIRS:-}" ]]; then
  sanitized=""
  IFS=':' read -r -a entries <<< "$XDG_DATA_DIRS"
  for entry in "${entries[@]}"; do
    [[ "$entry" == /* ]] || continue
    if [[ -n "$sanitized" ]]; then sanitized="$sanitized:$entry"; else sanitized="$entry"; fi
  done
  export XDG_DATA_DIRS="${sanitized:-/usr/local/share:/usr/share}"
fi
cd "$ROOT"
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT/lisp/\") :ignore-inherited-configuration)"
exec "$LISP" --no-userinit --non-interactive --disable-debugger \
  --eval '(require :asdf)' \
  --eval '(push (truename "lisp/") asdf:*central-registry*)' \
  --eval '(setf asdf:*compile-file-warnings-behaviour* :error)' \
  --eval '(asdf:load-system "identity-policy-as-code/tests" :force t)' \
  --eval '(asdf:test-system "identity-policy-as-code")'
