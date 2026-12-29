<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: Apache-2.0
-->

# OpenID Foundation conformance suite

`TestConformance` runs the relying party plans of the
[conformance suite](https://gitlab.com/openid/conformance-suite) of the OpenID Foundation with a real browser. It needs
Linux, Docker and Chromium, and takes several minutes, so it is run by hand and not in CI. Run it before each release:

```shell
test/interop/conformance/run.sh
```

This starts the suite, which takes up to a minute, runs all of the plans and stops the suite. `CONFORMANCE_PLANS` can
name some of the plans, which are the names of the subtests:

```shell
CONFORMANCE_PLANS=Basic,Config test/interop/conformance/run.sh
```

The log of each module is at <https://localhost.emobix.co.uk:8443> until the suite stops. To read the logs after a run,
start the suite first with `run.sh up`, and stop it later with `run.sh down`.

It shows that the library behaves as the plans ask, and is not a certification: that is for an application, with its own
pages.

`compose.yml` has the version of the suite, which is 5.3.6.

## Dynamic client registration

Each plan of OpenID Connect also runs with `Dynamic` before its name, such as `DynamicBasic`. The application then has no
client, and each module registers one with `Register`.

- The module for discovery, `discovery-openid-config`, registers none, as the suite ends it when the metadata is read.
- In `idtoken-sig-none` the suite registers `none` as the algorithm of ID Tokens, which `Registration.Apply` refuses. The
  application then continues with RS256, so that the ID Token without a signature is refused too.

`RequiredDynamic` is the certification plan for a dynamic RP. Each of its requests has a `request_uri`, at which the
application serves the request object. It also finds the issuer with WebFinger, and sends a request object without a
signature, which `NewUnsignedRequestObjects` is for. The other plans are the ordinary ones with a registered client.

## FAPI

These plans use the options `WithRequireFAPI1Advanced` and `WithRequireFAPI2`, for the plain profile with OpenID
Connect. The application also calls the API of the suite with its token:

| Plan                       | Client authentication | Tokens bound with | Request           | Response        |
| -------------------------- | --------------------- | ----------------- | ----------------- | --------------- |
| `FAPI1Advanced`            | `private_key_jwt`     | Mutual TLS        | Signed            | `code id_token` |
| `FAPI1AdvancedPushed`      | Mutual TLS            | Mutual TLS        | Signed and pushed | `code id_token` |
| `FAPI1AdvancedJARM`        | `private_key_jwt`     | Mutual TLS        | Signed            | Signed `code`   |
| `FAPI2SecurityProfileDPoP` | `private_key_jwt`     | DPoP              | Pushed            | `code`          |
| `FAPI2SecurityProfileMTLS` | Mutual TLS            | Mutual TLS        | Pushed            | `code`          |
| `FAPI2MessageSigning`      | `private_key_jwt`     | DPoP              | Signed and pushed | Signed `code`   |

## Settings

The application in the test sets these, as the suite does not do what they are about. None of it is a violation. The FAPI
2.0 plans need none of them, and those of FAPI 1.0 only `AllowMissingIssuerParameter` and, unless the request is pushed,
`AllowUndeclaredPKCE`:

| Setting                       | Why                                                                                                                                                                                |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AllowMissingIssuerParameter` | Its authorization responses have no `iss` parameter, which is from [RFC 9207](https://datatracker.ietf.org/doc/html/rfc9207) and not from OpenID Connect                           |
| `AllowUndeclaredPKCE`         | Its metadata has no `code_challenge_methods_supported`, which [RFC 8414 Section 2](https://datatracker.ietf.org/doc/html/rfc8414#section-2) makes optional                         |
| `AllowUntypedLogoutTokens`    | Its Logout Tokens have no `typ` of `logout+jwt`, which [Back-Channel Logout Section 2.4](https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken) only recommends |

## Violations

- **The suite:** its page for a front-channel logout asks for `?iss=https://...&amp;sid=...`, with `&amp;` instead
  of `&`. The request then has no `sid`, although
  [Front-Channel Logout Section 2](https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout) says that
  `iss` and `sid` come together. The library answers it with 400, and the session of the application stays. The test
  expects that, and no setting changes it.
- **The suite:** some of the client IDs which it registers have a space, which
  [RFC 6749 Appendix A.1](https://datatracker.ietf.org/doc/html/rfc6749#appendix-A.1) allows. Its frame for the session
  then always answers `changed`, although the session state after the last space of the message is right, see
  [Session Management Section 3.1](https://openid.net/specs/openid-connect-session-1_0.html#RPiframe). The application
  registers again when it gets such an ID in `session-management`.

## Results which are not "passed"

- `idtoken-sig-none` is `SKIPPED`, as the library refuses an ID Token without a signature.
- `rp-frontchannel-rpinitlogout` is `REVIEW`, as the suite leaves the result to a person.
