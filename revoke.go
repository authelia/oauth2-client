// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// TokenTypeHint says what kind of token is being revoked or introspected, so that the server can find it sooner. It is
// not [Token.TokenType], which is 'Bearer' or 'DPoP'. An empty hint sends none.
type TokenTypeHint string

const (
	// TokenTypeHintAccessToken is the hint for an access token.
	TokenTypeHintAccessToken TokenTypeHint = "access_token"

	// TokenTypeHintRefreshToken is the hint for a refresh token.
	TokenTypeHintRefreshToken TokenTypeHint = "refresh_token"
)

// RevokeOption changes one call of [Client.Revoke]. There are none yet.
type RevokeOption func(*revokeOptions) error

type revokeOptions struct{}

// Revoke revokes a token at the revocation endpoint, following RFC 7009. Status 200 is success, and the body is ignored.
// The server also answers so for a token which it does not know.
//
// To sign an end user out, revoke the refresh token when there is one, as the server SHOULD then invalidate the access
// tokens of the same grant too.
//
// The method of [Config.Auth] is compared with those which the metadata lists for this endpoint, else with those of the
// token endpoint, and one which is not listed is [ErrMetadataUnsupported]. The lists can be corrected in Config.Metadata,
// where both lists empty but not nil turn this check off. The metadata has
// other requirements which stop this method, although it does not need them: see "Checks of the metadata" in the
// documentation of the package.
//
// An empty token is [ErrOptionInvalid]. An authorization server without a revocation endpoint is [ErrEndpointMissing],
// and one which is not secure is [ErrURLInsecure]. Any other response is a [ServerError], after which the token must be
// assumed to still work.
func (c *Client) Revoke(ctx context.Context, token string, hint TokenTypeHint, opts ...RevokeOption) error {
	options := &revokeOptions{}

	for _, opt := range opts {
		if err := opt(options); err != nil {
			return err
		}
	}

	form, err := tokenForm(token, hint)
	if err != nil {
		return err
	}

	resolved, err := c.resolve(ctx)
	if err != nil {
		return err
	}

	endpoint := resolved.endpoint(EndpointRevocation)
	if err = c.checkEndpoint(EndpointRevocation, endpoint); err != nil {
		return err
	}

	response, err := c.postForm(ctx, resolved, EndpointRevocation, endpoint, form, limitRevocation, nil)

	switch {
	case isRevoked(err):
		return nil
	case err != nil:
		return err
	case response.Status != http.StatusOK:
		return withUnread(newServerError(EndpointRevocation, response), response)
	}

	return nil
}

func tokenForm(token string, hint TokenTypeHint) (url.Values, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: the token is empty", ErrOptionInvalid)
	}

	form := url.Values{paramToken: {token}}

	if hint != "" {
		form.Set(paramTokenTypeHint, string(hint))
	}

	return form, nil
}

type revokedError struct {
	err error
}

// Error implements the error interface.
func (e *revokedError) Error() string {
	return e.err.Error()
}

// Unwrap returns the underlying error.
func (e *revokedError) Unwrap() error {
	return e.err
}

func isRevoked(err error) bool {
	_, ok := errors.AsType[*revokedError](err)

	return ok
}
