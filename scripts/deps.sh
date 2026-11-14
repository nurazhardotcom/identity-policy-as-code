#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LISP="${LISP:-sbcl}"
cd "$ROOT"
exec "$LISP" --no-userinit --non-interactive --disable-debugger \
  --eval '(require :asdf)' \
  --eval '(push (truename "lisp/") asdf:*central-registry*)' \
  --eval '(asdf:load-asd (merge-pathnames "lisp/identity-policy-as-code.asd" (uiop:getcwd)))' \
  --eval '(dolist (name (list "identity-policy-as-code" "identity-policy-as-code/tests")) (dolist (d (asdf:system-depends-on (asdf:find-system name))) (unless (string= d "identity-policy-as-code") (error "~a external dep ~a" name d))))' \
  --eval '(format t "OK: zero external deps~%")'
