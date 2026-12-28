<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: Apache-2.0
-->

# OAuth 2.0 Framework

[authelia.com/provider/oauth2](https://github.com/authelia/oauth2-provider) is the server side of OAuth 2.0 and OpenID
Connect which Authelia uses. It runs in the process of the tests, so nothing else has to be installed. `go.mod` in the
directory above has its version.

## What is tested

The library is the client, and the provider the authorization server:

- **Logins** with the Authorization Code, Implicit and Hybrid Flows, each response mode, pushed authorization requests,
  signed and encrypted request objects and responses, claims requests, step-up authentication, resources, and Rich
  Authorization Requests.
- **Client authentication** with every method, and ID Tokens and other JWTs which are encrypted or signed with the
  client secret.
- **Client registration** with an initial access token, and a login with the client for each authentication method.
- **Tokens** bound to a key with DPoP or mutual TLS, their refresh, revocation and introspection, and the UserInfo.
- **Other grants:** the device flow, client credentials, JWT bearer, and the password of the end user.
- **Logouts** which the client starts, back-channel and front-channel logouts, and session management.
- **Metadata** which is obtained with [resilient](https://github.com/go-resilient/resilient) as the HTTP client.

## Settings

The provider needs no opt-in setting of the library when it is configured to do what the specifications recommend. One
option of the provider calls for one:

- With `DisableAuthorizationServerIdentification` it leaves out the `iss` parameter of the authorization response, which
  the library asks for by default. `Config.AllowMissingIssuerParameter` accepts such a response. This isn't a violation:
  [RFC 9207 Section 2.4](https://datatracker.ietf.org/doc/html/rfc9207#section-2.4) leaves it to local policy.

No violation of a specification by either side is known.
