// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/base64"
	"fmt"
	"strings"
)

type idTokenHintOption string

func (h idTokenHintOption) applyAuthorize(o *authorizeOptions) error {
	return h.applyAuthentication(&o.authentication)
}

func (h idTokenHintOption) applyDeviceAuthorize(o *deviceAuthorizeOptions) error {
	return h.applyAuthentication(&o.authentication)
}

func (h idTokenHintOption) applyAuthentication(o *authentication) error {
	o.parameters[paramIDTokenHint] = string(h)

	return h.check()
}

func (h idTokenHintOption) applyEndSession(o *endSessionOptions) error {
	o.idTokenHint = string(h)

	return h.check()
}

func (h idTokenHintOption) check() error {
	if h == "" {
		return fmt.Errorf("%w: the %s parameter is empty", ErrOptionInvalid, paramIDTokenHint)
	}

	return nil
}

// WithIDTokenHint sends an ID Token which the server issued earlier, normally IDToken.Raw of a [Result], as the
// 'id_token_hint' parameter. An empty one is refused. A server should accept an expired one, also that of a refresh, and the
// newest is the best, as a server refuses a hint whose key it has removed.
//
// For a sign-in, [Client.Authorize] and [Client.DeviceAuthorize], it says who must sign in. The server must not answer with
// tokens of another end user (OpenID Connect Core 1.0 Section 3.1.2.2), and the flow fails with [ErrClaimInvalid] when the
// 'sub' claim of the new ID Token is not that of the hint. It should be given with [PromptNone]. It requires the
// 'openid' scope, and must be a signed ID Token of the issuer of the client which has a 'sub' claim, else it is
// [ErrOptionInvalid]. Its signature and the other claims are not checked, so it must come from where the application stores
// it, not from the browser. The device authorization flow has no specification for it, so a server may ignore it there.
//
// For a logout, [Client.EndSession], it says whose session to end, and the library does not check it. OpenID Connect
// RP-Initiated Logout only recommends the hint. Without it the server must ask the end user, and may not send the browser
// back to the redirect URI.
//
// The hint is in the URL, so it reaches the history of the browser and the logs of the server and of what is between.
// IDToken.Raw is the token after decryption, so an encrypted ID Token shows there what the encryption was to hide. For a
// sign-in, [WithPAR] keeps it out of the URL, and LogoutRequest.FormFields does for a logout.
func WithIDTokenHint(raw string) EndUserOption {
	return idTokenHintOption(raw)
}

func hintSubject(raw, issuer string) (string, error) {
	parts := strings.Split(raw, ".")
	// OpenID Connect Core 1.0 Section 3.1.2.1: the hint must be the decrypted ID Token, so an encrypted one is refused.
	if len(parts) != 3 {
		return "", fmt.Errorf("%w: the %s parameter must be a signed id token which is not encrypted", ErrOptionInvalid, paramIDTokenHint)
	}

	var claims Claims

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err == nil {
		claims, err = parseClaims(payload)
	}

	switch {
	case err != nil:
		return "", fmt.Errorf("%w: the %s parameter is not an id token", ErrOptionInvalid, paramIDTokenHint)
	// OpenID Connect Core 1.0 Section 3.1.2.2: the hint must be an ID Token of the issuer which receives it.
	case claims.Issuer() != issuer:
		return "", fmt.Errorf("%w: the %s parameter is an id token of another issuer", ErrOptionInvalid, paramIDTokenHint)
	case claims.Subject() == "":
		return "", fmt.Errorf("%w: the %s parameter is an id token without a sub", ErrOptionInvalid, paramIDTokenHint)
	}

	return claims.Subject(), nil
}
