# Changelog

## [0.2.0] - 2026-11-14

### Changed
- Pure zero-dependency Common Lisp (SBCL) implementation under `lisp/`.
- CLI returns exit codes instead of quitting; only the saved-image entry calls `uiop:quit`.
- SEXP emitter no longer splits strings; decision reports sort violations.
- Empty JSON objects stay missing (fail closed as absent sections).

### Removed
- Legacy multi-runtime service and script surface.

## [0.1.0] - 2026-08-29

Initial release.
