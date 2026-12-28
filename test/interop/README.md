<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: Apache-2.0
-->

# Interoperability

These tests use the client with other implementations of OAuth 2.0 and OpenID Connect. Each directory has the tests with
one of them, and a README with what to know about it.

| Directory                                    | Tests with                                     | Needs                      |
| -------------------------------------------- | ---------------------------------------------- | -------------------------- |
| [oauth2-provider](oauth2-provider/README.md) | The OAuth 2.0 Framework of Authelia            | Nothing                    |
| [conformance](conformance/README.md)         | The conformance suite of the OpenID Foundation | Linux, Docker and Chromium |

## Running the tests

```shell
test/interop/run.sh                   # all of them, except for the conformance suite
test/interop/run.sh oauth2-provider   # those of one directory
test/interop/oauth2-provider/run.sh   # the same, and it takes the flags of go test
test/interop/conformance/run.sh       # the conformance suite
```

The conformance suite takes several minutes, so it is only run by hand. Run it before each release.

This directory is a Go module of its own, so the library never depends on the provider, and `go test ./...` in the root
of the repository doesn't run these tests. Within this module, they don't run with `go test -short`. Without it, they
fail if something they need is missing.

`internal/relyingparty` has copies of the logout handlers in `example_test.go`, so that these tests also cover the
examples. A test, which also runs with `-short`, fails when the copies are out of date.
