<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: Apache-2.0
-->

# OAuth 2.0 Client

<p align="center">
  <a href="https://pkg.go.dev/authelia.com/client/oauth2"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Reference" src="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/oauth2-client/actions/workflows/go.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fauthelia%2Foauth2-client%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=dark&size=sm&variant=outline"><img alt="Build" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fauthelia%2Foauth2-client%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/oauth2-client/tags"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fauthelia%2Foauth2-client.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=dark&size=sm&variant=outline"><img alt="GitHub Tag" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fauthelia%2Foauth2-client.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/oauth2-client/blob/master/go.mod"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fauthelia%2Foauth2-client.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Version" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fauthelia%2Foauth2-client.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://codecov.io/gh/authelia/oauth2-client"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fauthelia%2Foauth2-client.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=dark&size=sm&variant=outline"><img alt="Codecov" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fauthelia%2Foauth2-client.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/authelia/oauth2-client"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fauthelia%2Foauth2-client.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=dark&size=sm&variant=outline"><img alt="OpenSSF Scorecard" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fauthelia%2Foauth2-client.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/authelia/oauth2-client/license.svg?logo=apache&logoColor=%23d22128&mode=dark&size=sm&variant=outline"><img alt="License" src="https://shieldcn.dev/github/authelia/oauth2-client/license.svg?logo=apache&logoColor=%23d22128&mode=light&size=sm&variant=outline"></picture></a>
</p>

<p align="center">
  <img src=".github/assets/gopher.svg" alt="A Go gopher in front of a shield, holding up a golden token key and presenting an ID token badge" width="280">
</p>

This library is an OAuth 2.0 client and OpenID Connect 1.0 relying party for Go, written for
[Authelia](https://github.com/authelia/authelia) to sign users in through other identity providers. It provides the
requests, response validation, client authentication, token refresh, and logout, and leaves storage, sessions, and
cookies to the application. The server side is the [OAuth 2.0 Framework](https://github.com/authelia/oauth2-provider).

## Installation

```shell
go get authelia.com/client/oauth2
```

The API may change until v1.0.0: before then a minor version, such as v0.2.0, may have breaking changes, and a patch
version has none.

## Usage

A login has three steps. `Authorize` gives the URL to redirect the browser to, and a state to store:

```go
client, err := oauth2.NewClient(oauth2.Config{
	Issuer:   "https://idp.example.com",
	ClientID: "example-client",
	Auth:     oauth2.ClientSecretBasic(secret),
	Scopes:   []string{oauth2.ScopeOpenID, oauth2.ScopeProfile, oauth2.ScopeEmail},
})

request, err := client.Authorize(ctx, "https://app.example.com/callback")
```

When the browser comes back, `ReadCallback` reads the response, and `Exchange` validates it and gets the tokens:

```go
response, err := client.ReadCallback(r)

// Look only among the logins which this browser started, and delete the one which is found.
state, ok := logins.take(w, r, response.State())

result, err := response.Exchange(ctx, state)
```

The client authentication method is always explicit, and is never detected unless `ClientSecretTryBoth` is chosen. For a
server which does not use `net/http`, such as fasthttp, `ReadCallbackValues` takes the parameters as `url.Values`.

## Documentation

The official documentation of this library is its [Go package
documentation](https://pkg.go.dev/authelia.com/client/oauth2). This README is only an overview. The package
documentation says what the application must do to use the library safely, so read it first. It is written in the
source, mostly in [doc.go](doc.go), and `go doc -all authelia.com/client/oauth2` prints that of the version which a
project uses.

The code has a comment at the lines which meet a requirement of the OWASP Application Security Verification Standard
(ASVS) or of the specifications. [Finding where a requirement is
met](https://pkg.go.dev/authelia.com/client/oauth2#hdr-Finding_where_a_requirement_is_met) says how to search for them,
to assist an audit.

### Examples

The complete [examples](example_test.go) are:

| Example                           | Shows                                                                      |
| --------------------------------- | -------------------------------------------------------------------------- |
| `Example_login`                   | An OpenID Connect login of a web application                               |
| `Example_initiatedLogin`          | A login which the server or another site starts                            |
| `Example_registration`            | The registration of a client, which is stored and used again               |
| `Example_oauth2`                  | A login with a server which has no ID Token, such as GitHub                |
| `Example_telegram`                | A login with Telegram, which has no UserInfo endpoint                      |
| `Example_tokenSource`             | An API client which refreshes its tokens                                   |
| `ExampleWithClaims`               | A new authentication of the same end user, and a request for single claims |
| `ExampleResult_ClaimLocations`    | Whether a claim should be in the ID Token or the UserInfo                  |
| `ExampleWithHybridFlow`           | A login with the Hybrid Flow                                               |
| `ExampleCallbackFragment`         | The response of such a login in the fragment of the URL                    |
| `ExampleWithAuthorizationDetails` | A payment which the end user approves, with Rich Authorization Requests    |
| `ExampleWithRequestReference`     | A signed request which the server fetches from the application             |
| `Example_deviceFlow`              | A command line login with the device flow                                  |
| `Example_clientCredentials`       | A service which acts for itself                                            |
| `Example_resourceServer`          | A resource server which introspects tokens                                 |
| `Example_dpop`                    | Tokens which are bound to a key                                            |
| `Example_mutualTLS`               | Client authentication with a certificate                                   |
| `Example_logout`                  | A logout which the application starts                                      |
| `Example_backChannelLogout`       | A logout which the server reports                                          |
| `Example_frontChannelLogout`      | A logout which the server reports through the browser                      |
| `Example_sessionManagement`       | A page which notices a logout at the server                                |

## Interoperability

The library is tested with the [OAuth 2.0 Framework](https://github.com/authelia/oauth2-provider), and with the relying
party plans of the OpenID Foundation conformance suite. That is not a certification. The
[interoperability documentation](test/interop/README.md) has what is tested, and the settings which it needs.

## Go Version Support Policy

This library officially supports only the latest minor version of go. Older versions of go are not supported and are not
tested. This rule applies at the time of a published release.

This library is intended to be used with [Go Toolchains](https://go.dev/doc/toolchain) as indicated by the `toolchain`
directive in the `go.mod`. Go's own [compatibility promise](https://go.dev/doc/go1compat) usually makes upgrading the
toolchain painless.

This library handles a critical element of security in dependent projects, so we prefer security over backwards
compatibility wherever the two conflict.

## Feature Support

The tables are about the client side of each specification.

Legend: ✅ supported, 🟡 partially supported, ❌ not supported.

The Draft column names the revision implemented for a specification which is still a draft, or the latest revision when
it is not supported. It is empty for a published specification. A draft may change or be replaced before it is
finalized, so support for one may change in any release.

### OAuth 2.0

| Specification                                                                                                                     | Status | Draft      | Notes                                                                                                                                                                                                                    |
| --------------------------------------------------------------------------------------------------------------------------------- | :----: | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [RFC 6749: The OAuth 2.0 Authorization Framework](https://datatracker.ietf.org/doc/html/rfc6749)                                  |   ✅   |            | Authorization Code, Client Credentials, Resource Owner Password Credentials, and Refresh Token grants; the Implicit grant only as the flow of OpenID Connect, and RFC 9700 says that the password grant MUST NOT be used |
| [RFC 6750: Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)                                                     |   ✅   |            | The `Authorization` header only                                                                                                                                                                                          |
| [OAuth 2.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18)                                                       |   ✅   | `draft-18` | What it asks of a client; what it leaves out of OAuth 2.0 is only used when chosen                                                                                                                                       |
| [RFC 7009: Token Revocation](https://datatracker.ietf.org/doc/html/rfc7009)                                                       |   ✅   |            |                                                                                                                                                                                                                          |
| [RFC 7033: WebFinger](https://datatracker.ietf.org/doc/html/rfc7033)                                                              |   🟡   |            | Only to find the issuer of an end user                                                                                                                                                                                   |
| [RFC 7521: Assertion Framework for Client Authentication and Authorization Grants](https://datatracker.ietf.org/doc/html/rfc7521) |   ✅   |            | Through the RFC 7523 JWT profile                                                                                                                                                                                         |
| [RFC 7523: JWT Profile for Client Authentication and Authorization Grants](https://datatracker.ietf.org/doc/html/rfc7523)         |   ✅   |            | `client_secret_jwt`, `private_key_jwt`, and the JWT bearer grant                                                                                                                                                         |
| [RFC 7591: Dynamic Client Registration Protocol](https://datatracker.ietf.org/doc/html/rfc7591)                                   |   ✅   |            | `Register`, with an initial access token and a software statement; the metadata which was registered is applied to the configuration                                                                                     |
| [RFC 7636: Proof Key for Code Exchange (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)                                     |   ✅   |            | Always sent, and always with `S256`; a server which does not say that it supports it is refused unless the configuration allows it                                                                                       |
| [RFC 7662: Token Introspection](https://datatracker.ietf.org/doc/html/rfc7662)                                                    |   ✅   |            | Whether an active token is enough for a request is left to the application                                                                                                                                               |
| [RFC 8252: OAuth 2.0 for Native Apps](https://datatracker.ietf.org/doc/html/rfc8252)                                              |   🟡   |            | Accepts loopback and private-use redirect URIs; opening the browser and listening for the response are left to the application                                                                                           |
| [RFC 8414: Authorization Server Metadata](https://datatracker.ietf.org/doc/html/rfc8414)                                          |   ✅   |            | Cached and renewed in the background, and can be set or overridden in the configuration; signed metadata is not read                                                                                                     |
| [RFC 8628: Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)                                             |   ✅   |            | `acr_values` and `max_age`, which it does not define, can be sent and are checked in the ID Token when required                                                                                                          |
| [RFC 8705: Mutual-TLS Client Authentication and Certificate-Bound Access Tokens](https://datatracker.ietf.org/doc/html/rfc8705)   |   ✅   |            | `tls_client_auth` and `self_signed_tls_client_auth`, and endpoint aliases                                                                                                                                                |
| [RFC 8707: Resource Indicators](https://datatracker.ietf.org/doc/html/rfc8707)                                                    |   ✅   |            |                                                                                                                                                                                                                          |
| [RFC 9101: JWT-Secured Authorization Request (JAR)](https://datatracker.ietf.org/doc/html/rfc9101)                                |   ✅   |            | Signed and optionally encrypted, by value, through PAR, or by a `request_uri` at which the application serves it; unsigned ones only when chosen                                                                         |
| [RFC 9126: Pushed Authorization Requests (PAR)](https://datatracker.ietf.org/doc/html/rfc9126)                                    |   ✅   |            | Used when the server requires it, or always or per request when chosen                                                                                                                                                   |
| [RFC 9207: Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207)                             |   ✅   |            | Checked when present, and required unless the configuration allows a server which does not advertise it to leave it out                                                                                                  |
| [RFC 9396: Rich Authorization Requests](https://datatracker.ietf.org/doc/html/rfc9396)                                            |   ✅   |            | Requested in every flow, narrowed with a refresh but not with the exchange of a code, and read from tokens and introspection; what they mean is left to the application                                                  |
| [RFC 9449: Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)                               |   ✅   |            | Token, UserInfo and API requests, with authorization code binding and server nonces                                                                                                                                      |
| [RFC 9470: Step Up Authentication Challenge Protocol](https://datatracker.ietf.org/doc/html/rfc9470)                              |   ✅   |            | The challenge of an API is read and can be requested; sending the end user to sign in again is left to the application                                                                                                   |
| [RFC 9700: Best Current Practice for OAuth 2.0 Security](https://datatracker.ietf.org/doc/html/rfc9700)                           |   ✅   |            | What it asks of a client; the password grant and access tokens in the authorization response only when chosen                                                                                                            |
| [RFC 9701: JWT Response for Token Introspection](https://datatracker.ietf.org/doc/html/rfc9701)                                   |   ✅   |            | Signed and optionally encrypted                                                                                                                                                                                          |
| [RFC 10070: Updates to JWT Client Authentication and Authorization Grants](https://datatracker.ietf.org/doc/html/rfc10070)        |   ✅   |            | The issuer is the audience of a client assertion, with an opt-out                                                                                                                                                        |
| [JWT Secured Authorization Response Mode (JARM)](https://openid.net/specs/oauth-v2-jarm.html)                                     |   ✅   |            | `jwt`, `query.jwt` and `form_post.jwt`, signed and optionally encrypted                                                                                                                                                  |
| [Multiple Response Type Encoding Practices](https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html)                   |   🟡   |            | `code`, `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token`, all but `code` with a form post or fragment; no `none`                                                                    |
| [Form Post Response Mode](https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html)                                     |   ✅   |            |                                                                                                                                                                                                                          |
| [Refresh Token and Authorization Expiration](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-refresh-token-expiration-03)  |   ✅   | `draft-03` | Reported with the tokens and in introspection; asking for a new login in time is left to the application                                                                                                                 |
| [FAPI 1.0 Part 1: Baseline](https://openid.net/specs/openid-financial-api-part-1-1_0.html)                                        |   ✅   |            | With the settings which the [package documentation](doc.go) lists, which `RequireFAPI1Baseline` checks                                                                                                                   |
| [FAPI 1.0 Part 2: Advanced](https://openid.net/specs/openid-financial-api-part-2-1_0.html)                                        |   ✅   |            | With the settings which the [package documentation](doc.go) lists, which `RequireFAPI1Advanced` checks                                                                                                                   |
| [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)                                        |   ✅   |            | With the settings which the [package documentation](doc.go) lists, which `RequireFAPI2` checks                                                                                                                           |
| [FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html)                                          |   ✅   |            | As the FAPI 2.0 Security Profile, with signed requests, responses and introspection                                                                                                                                      |

### OpenID Connect 1.0

| Specification                                                                                                                                            | Status | Draft      | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| -------------------------------------------------------------------------------------------------------------------------------------------------------- | :----: | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)                                                                         |   ✅   |            | The Authorization Code, Implicit and Hybrid flows, the latter two with a form post or fragment, the `claims` parameter, ID Token validation, UserInfo and refresh; `HS*` signatures of ID Tokens and encryption with the client secret must be chosen; the request of a login which a third party initiates is read, and its endpoint is left to the application; the optional aggregated and distributed claims and Self-Issued OpenID Providers are not implemented |
| [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)                                                               |   ✅   |            | Provider metadata, and the issuer of an identifier which the end user typed                                                                                                                                                                                                                                                                                                                                                                                           |
| [OpenID Connect Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0.html)                                          |   ✅   |            | Registration, and not the reading of a registration                                                                                                                                                                                                                                                                                                                                                                                                                   |
| [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)                                                   |   ✅   |            |                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)                                                   |   ✅   |            | Ending the sessions is left to the application; the [package documentation](doc.go) names two departures                                                                                                                                                                                                                                                                                                                                                              |
| [OpenID Connect Front-Channel Logout 1.0](https://openid.net/specs/openid-connect-frontchannel-1_0.html)                                                 |   ✅   |            | The request is read; ending the sessions is left to the application, and the browser may block the frame                                                                                                                                                                                                                                                                                                                                                              |
| [OpenID Connect Session Management 1.0](https://openid.net/specs/openid-connect-session-1_0.html)                                                        |   ✅   |            | `SessionCheck` has what the page needs, whose script is that of the application; many browsers block the cookie which the server needs                                                                                                                                                                                                                                                                                                                                |
| [Initiating User Registration via OpenID Connect 1.0](https://openid.net/specs/openid-connect-prompt-create-1_0.html)                                    |   ✅   |            | `PromptCreate`, checked when the server lists the values which it supports                                                                                                                                                                                                                                                                                                                                                                                            |
| [OpenID Connect EAP ACR Values 1.0](https://openid.net/specs/openid-connect-eap-acr-values-1_0.html)                                                     |   ✅   |            | The `phr` and `phrh` values; the `pop` method is only read                                                                                                                                                                                                                                                                                                                                                                                                            |
| [OpenID Connect Core Error Code `unmet_authentication_requirements`](https://openid.net/specs/openid-connect-unmet-authentication-requirements-1_0.html) |   ✅   |            | Reported as `ErrAuthenticationUnmet`                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| [OpenID Connect Token Hash Algorithm Implementer's Guide 1.0](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html)                    |   ✅   | `draft-00` | `at_hash`, `c_hash` and `s_hash` with each supported signing algorithm                                                                                                                                                                                                                                                                                                                                                                                                |
| [OpenID Connect for Identity Assurance Claims Registration 1.0](https://openid.net/specs/openid-connect-4-ida-claims-1_0.html)                           |   ✅   |            | Each claim has a method of `Claims`; the `verified_claims` of OpenID Connect for Identity Assurance are not implemented                                                                                                                                                                                                                                                                                                                                               |

### JOSE

Through [JOSE for Go](https://github.com/authelia/jose-provider).

| Specification                                                                                           | Status | Draft      | Notes                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------- | :----: | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [RFC 7515: JSON Web Signature (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)                     |   ✅   |            | `RS`, `PS` and `ES` with 256, 384 and 512, `EdDSA`, `Ed25519` and `ML-DSA`; `HS*` only for `client_secret_jwt` and, when chosen, ID Tokens and Logout Tokens                               |
| [RFC 7516: JSON Web Encryption (JWE)](https://datatracker.ietf.org/doc/html/rfc7516)                    |   ✅   |            | `RSA-OAEP` with SHA-1, 256, 384 and 512, `ECDH-ES` with and without key wrapping, and HPKE; `A*KW`, `A*GCMKW` and `dir` only with the client secret, when chosen; no `RSA1_5` or passwords |
| [RFC 7517: JSON Web Key (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)                           |   ✅   |            |                                                                                                                                                                                            |
| [RFC 7518: JSON Web Algorithms (JWA)](https://datatracker.ietf.org/doc/html/rfc7518)                    |   🟡   |            | Those of the rows for JWS and JWE; no `none`, `RSA1_5` or `PBES2`                                                                                                                          |
| [RFC 7519: JSON Web Token (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)                         |   ✅   |            |                                                                                                                                                                                            |
| [RFC 7638: JSON Web Key (JWK) Thumbprint](https://datatracker.ietf.org/doc/html/rfc7638)                |   ✅   |            | For DPoP keys                                                                                                                                                                              |
| [RFC 8037: CFRG Elliptic Curve Signatures in JOSE](https://datatracker.ietf.org/doc/html/rfc8037)       |   🟡   |            | Ed25519 signatures and X25519 key agreement; no Ed448 or X448                                                                                                                              |
| [RFC 9864: Fully-Specified Algorithms for JOSE and COSE](https://datatracker.ietf.org/doc/html/rfc9864) |   🟡   |            | The `Ed25519` identifier; no `Ed448`                                                                                                                                                       |
| [RFC 9964: ML-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/html/rfc9964)                     |   ✅   |            | `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`                                                                                                                                                   |
| [HPKE with JOSE](https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22)                 |   🟡   | `draft-22` | `HPKE-0` to `HPKE-4` and `HPKE-7`, and with `-KE` except `HPKE-4-KE`; no X448                                                                                                              |
| [Post-Quantum HPKE with JOSE](https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02)     |   🟡   | `draft-02` | `HPKE-8-KE`, `HPKE-9-KE`, `HPKE-10-KE`, `HPKE-12-KE` and `HPKE-13-KE`; no integrated encryption                                                                                            |

### Not Yet Supported: Drafts

| Specification                                                                                                                      | Status | Draft      | Notes |
| ---------------------------------------------------------------------------------------------------------------------------------- | :----: | ---------- | ----- |
| [Attestation-Based Client Authentication](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12) |   ❌   | `draft-12` |       |
| [SD-JWT-based Verifiable Digital Credentials (SD-JWT VC)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28)     |   ❌   | `draft-28` |       |

### Not Yet Supported: Published

| Specification                                                                                                                                                           | Status | Draft | Notes |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----: | ----- | ----- |
| [RFC 8693: Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)                                                                                               |   ❌   |       |       |
| [RFC 9728: Protected Resource Metadata](https://datatracker.ietf.org/doc/html/rfc9728)                                                                                  |   ❌   |       |       |
| [RFC 9901: Selective Disclosure for JWTs (SD-JWT)](https://datatracker.ietf.org/doc/html/rfc9901)                                                                       |   ❌   |       |       |
| [OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html) |   ❌   |       |       |
| [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html)                                                                                            |   ❌   |       |       |
| [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)                                              |   ❌   |       |       |
| [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)                                                          |   ❌   |       |       |

## Development

- `scripts/lint.sh` runs the linters.
- `test/interop/run.sh` runs the [interoperability tests](test/interop/README.md) with the OAuth 2.0 Framework.
- `test/interop/conformance/run.sh` runs the [conformance suite](test/interop/conformance/README.md), which needs Linux,
  Docker and Chromium.

## License

[Apache-2.0](LICENSE)

## Thanks

The mascot is based on the Go gopher, designed by [Renée French](https://reneefrench.blogspot.com/) and licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
