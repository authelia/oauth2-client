// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"net/url"
	"slices"
)

// ClientCredentials requests a token for the client itself, as defined by RFC 6749 Section 4.4.
//
// There is no end user, so the 'openid' scope is refused with [ErrOptionInvalid], also when it is one of [Config.Scopes],
// in which case [WithScopes] gives the scopes of this grant. An ID Token in the response is ignored. The grant is
// only for confidential clients, so a client with [NoClientSecret] is refused with [ErrConfigInvalid].
func (c *Client) ClientCredentials(ctx context.Context, opts ...GrantOption) (*Result, error) {
	// OAuth 2.0 Section 4.4, OAuth 2.1 Section 4.2: only a confidential client can use this grant.
	if slices.Contains(c.config.Auth.Methods(), methodNone) {
		return nil, fmt.Errorf("%w: the client credentials grant requires a confidential client", ErrConfigInvalid)
	}

	options, err := c.newGrantOptions(opts)
	if err != nil {
		return nil, err
	}

	if hasOpenID(options.scopes) {
		return nil, fmt.Errorf("%w: the client credentials grant cannot have the openid scope", ErrOptionInvalid)
	}

	return c.sendGrant(ctx, options, url.Values{paramGrantType: {grantTypeClientCredentials}})
}

// Password requests a token with the username and password of the end user, as defined by RFC 6749 Section 4.3. Neither
// may be empty. With the 'openid' scope an ID Token in the response is validated, but none is required.
//
// Warning: RFC 9700 Section 2.4 says that this grant MUST NOT be used. It exposes the credentials of the end user to the
// client, and does not work with multiple factors of authentication. Use [Client.Authorize] or the device authorization
// grant instead.
func (c *Client) Password(ctx context.Context, username, password string, opts ...GrantOption) (*Result, error) {
	// ASVS v5.0.0-10.4.4: this grant is not allowed. Nothing in the library uses it, only a caller.
	if c.config.RequireFAPI2 {
		return nil, fmt.Errorf("%w: Config.RequireFAPI2 does not allow the password grant (Section 5.3.2.1)", ErrOptionInvalid)
	}

	// RFC 6749 Section 3.2 treats an empty parameter as an absent one.
	if username == "" || password == "" {
		return nil, fmt.Errorf("%w: the username and password are required", ErrOptionInvalid)
	}

	options, err := c.newGrantOptions(opts)
	if err != nil {
		return nil, err
	}

	return c.sendGrant(ctx, options, url.Values{
		paramGrantType: {grantTypePassword},
		paramUsername:  {username},
		paramPassword:  {password},
	})
}

// JWTBearer requests a token with a JWT assertion, as defined by RFC 7523 Section 2.1. [Client.SignAssertion] makes one.
// With the 'openid' scope an ID Token in the response is validated, but none is required.
//
// The client authenticates as at every endpoint. RFC 7523 Section 3.1 permits a server to require no authentication, for
// which [NoClientSecret] sends only the client ID. For a server which must not be sent even that, implement a [ClientAuth]
// whose Methods returns none and whose Authenticate adds nothing. It is then used at every endpoint of the [Client].
func (c *Client) JWTBearer(ctx context.Context, assertion string, opts ...GrantOption) (*Result, error) {
	if assertion == "" {
		return nil, fmt.Errorf("%w: the assertion is required", ErrOptionInvalid)
	}

	options, err := c.newGrantOptions(opts)
	if err != nil {
		return nil, err
	}

	return c.sendGrant(ctx, options, url.Values{paramGrantType: {grantTypeJWTBearer}, paramAssertion: {assertion}})
}

func (c *Client) sendGrant(ctx context.Context, options *grantOptions, form url.Values) (*Result, error) {
	resolved, key, err := c.prepareGrant(ctx, hasOpenID(options.scopes), options.details, c.newLoginKey)
	if err != nil {
		return nil, err
	}

	return c.grantResult(ctx, resolved, options, options.grantForm(form), false, key)
}
