# ARCHITECTURE — identity-policy-as-code (pure SBCL)

Pure zero-dependency Common Lisp (SBCL). One runtime, one implementation.

## Repository layout

```text
lisp/
├── identity-policy-as-code.asd   systems + test system definitions
├── build.lisp                    image dump -> ../bin/identity-policy-as-code
├── src/                          library sources
└── test/                         self-contained test suite
fixtures/                         Terraform-plan JSON fixtures
tests/parity-vectors.json         expected deny sets (SBCL engine parity)
policy/iam_guard.rego             reference Rego specification (read-only)
scripts/
├── test.sh                       fail-closed test gate
├── verify.sh                     binary smoke test (exit codes 0/1/2)
└── deps.sh                       asserts zero external ASDF dependencies
```

## Component map

```text
plan JSON ──parse──▶ lisp/src/json.lisp ──normalize──▶ lisp/src/plan.lisp
                                                        │ contract + convenience shape
                                                        ▼
                                              lisp/src/policy.lisp (deny set)
                                                        │ Rule 1 wildcard action
                                                        │ Rule 2 wildcard resource
                                                        │ Rule 3 attached inline policy
                                                        │ Rule 0 absent/null sections fail closed
                                                        ▼
                                              lisp/src/report.lisp (JSON | sexp)
                                                        ▼
                                              lisp/src/cli.lisp (exit 0/1/2)
```

## Modules

| File | Responsibility |
|---|---|
| `lisp/src/json.lisp` | Zero-dependency JSON parser plus deterministic sorted-key emitter |
| `lisp/src/plan.lisp` | Normalize full contract and single-request convenience shape; fail closed |
| `lisp/src/policy.lisp` | Pure deny-set evaluation over normalized input (Rego `iam.guard` port) |
| `lisp/src/report.lisp` | Decision record plus parity-vector verification report |
| `lisp/src/cli.lisp` | Command parsing, dispatch, exit codes; `main` never conflates unreadable with clean |

## Trust and failure model

- The CLI returns an exit code; only the saved-image `main` calls `uiop:quit`.
- Usage and runtime errors signal `cli-exit` with code 2 and never allow.
- A missing or null required section is a denial, never a clean verdict.
- Duplicate findings collapse to one message (Rego set semantics, sorted).
- Empty lists are valid and mean "none of that kind".
- The saved image is built with `:save-runtime-options t`; flags such as
  `--help` reach the application instead of the SBCL runtime.
- `lisp/build.lisp` resolves `:toplevel` with `find-symbol` after the system
  loads and strips relative `XDG_DATA_DIRS` entries rejected by ASDF.

## Data contracts

- Input: `{role_permissions, inline_policies}` or the documented
  single-request convenience shape.
- Decision: `allowed` bool, `denied` inverse, `policy` string,
  `source` label, `violations` canonical sorted deny set.
- Booleans: `t` → JSON `true`, `:false` → JSON `false`, `nil` → JSON `null`,
  `#()` → `[]`.
- Exit codes: `0` allow, `1` deny, `2` usage or runtime error.

## Build and test

```bash
make test     # scripts/test.sh: forced compile, warnings are errors
make build    # sbcl --no-userinit --script lisp/build.lisp
make smoke    # build + scripts/verify.sh
make verify   # test + smoke (what CI runs)
make deps     # asserts zero external ASDF dependencies
```
