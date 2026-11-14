# identity-policy-as-code

Deterministic IAM deny-set gate over normalized Terraform-plan JSON, pure zero-dependency Common Lisp (SBCL).

[![CI](https://github.com/nurazhardotcom/identity-policy-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/nurazhardotcom/identity-policy-as-code/actions/workflows/ci.yml)

## Quickstart

Requires SBCL only. No third-party systems.

```bash
make verify   # test + build + smoke (what CI runs)
./bin/identity-policy-as-code check fixtures/vulnerable.tfplan.json; echo $?
./bin/identity-policy-as-code check fixtures/clean.tfplan.json
./bin/identity-policy-as-code verify tests/parity-vectors.json
```

## Commands

```bash
identity-policy-as-code check <plan.json> [--format json|sexp] [--quiet] [--source LABEL]
identity-policy-as-code check -                  # plan on stdin
identity-policy-as-code verify [vectors.json]    # replay parity vectors
identity-policy-as-code explain <plan.json>      # human-readable verdict
identity-policy-as-code self-test                # built-in checks, no fixtures
identity-policy-as-code version
identity-policy-as-code help
```

Exit codes: `0` allow, `1` policy deny, `2` usage or runtime error.
A path that cannot be read or parsed exits `2`, never `0`.

## Input contract

```jsonc
{
  "role_permissions": [ { "role": "...", "actions": ["..."], "resources": ["..."] } ],
  "inline_policies":  [ { "principal": "...", "attached": false } ]
}
```

Denied: bare `"*"` actions, bare `"*"` resources, `attached: true` inline
policies, and absent or `null` required sections. Empty lists (`[]`) are
valid and mean "none of that kind". A single-request convenience shape
(`role`/`actions`/`resources`, `principal`/`inline_attached`) is also
accepted; empty or incomplete convenience objects fail closed to null
sections. Duplicate findings collapse to one message (sorted set).

## Layout

`lisp/identity-policy-as-code.asd`, `lisp/build.lisp`, `lisp/src/*.lisp`,
`lisp/test/*.lisp`, `fixtures/*.tfplan.json`, `tests/parity-vectors.json`,
`policy/iam_guard.rego` (reference specification, read-only).
`bin/identity-policy-as-code` is build output and never committed.

## Build and test

```bash
make test     # scripts/test.sh: forced compile, warnings are errors
make build    # sbcl --no-userinit --script lisp/build.lisp
make smoke    # build + scripts/verify.sh
make verify   # test + smoke
make deps     # asserts zero external ASDF dependencies
```

## License

MIT — see [LICENSE](LICENSE).
