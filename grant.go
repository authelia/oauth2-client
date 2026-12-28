// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// GrantOption changes one request of a grant which does not send the end user to the authorization endpoint.
type GrantOption interface {
	DeviceAuthorizeOption

	applyGrant(o *grantOptions) error
}

type grantOptions struct {
	access

	parameters map[string]string

	required  requirements
	requested time.Time
}

func (c *Client) defaultGrantOptions() *grantOptions {
	return &grantOptions{scopes: slices.Clone(c.config.Scopes), parameters: map[string]string{}}
}

func (c *Client) newGrantOptions(opts []GrantOption) (*grantOptions, error) {
	options := c.defaultGrantOptions()

	for _, opt := range opts {
		if err := opt.applyGrant(options); err != nil {
			return nil, err
		}
	}

	return options, nil
}

func (o *grantOptions) grantForm(form url.Values) url.Values {
	if len(o.scopes) > 0 {
		form.Set(paramScope, strings.Join(o.scopes, " "))
	}

	if len(o.resources) > 0 {
		form[paramResource] = slices.Clone(o.resources)
	}

	if value := authorizationDetailsParameter(o.details); value != "" {
		form.Set(paramAuthorizationDetails, value)
	}

	addParameters(form, o.parameters)

	return form
}

func addParameters(form url.Values, parameters map[string]string) {
	for name, value := range parameters {
		if value != "" {
			form.Set(name, value)
		}
	}
}

func (c *Client) requestToken(ctx context.Context, resolved *resolvedMetadata, form url.Values, requested []string, key *DPoPKey) (*Token, string, error) {
	response, err := c.postForm(ctx, resolved, EndpointToken, resolved.endpoint(EndpointToken), form, limitToken, key)
	if err != nil {
		return nil, "", err
	}

	// The time is made UTC, which also removes the monotonic reading, so that a stored Result is equal to the original.
	binding := tokenBinding{thumbprint: key.Thumbprint(), allowUnbound: c.config.AllowUnboundTokens, allowMissing: c.config.AllowMissingTokenType}

	token, idToken, err := parseTokenResponse(response, requested, c.config.Clock().UTC(), binding)
	if err != nil {
		return nil, "", withUnread(err, response)
	}

	return token, idToken, nil
}

type dpopKeyFunc func(ctx context.Context, resolved *resolvedMetadata) (*DPoPKey, error)

func (c *Client) prepareGrant(ctx context.Context, openID bool, details []AuthorizationDetail, keyOf dpopKeyFunc) (*resolvedMetadata, *DPoPKey, error) {
	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, nil, err
	}

	if resolved.tokenAuthErr != nil {
		return nil, nil, resolved.tokenAuthErr
	}

	if openID {
		if err = cmp.Or(resolved.idTokenAlgErr, c.checkIDTokenEncryption(resolved.metadata), resolved.idTokenKeysErr); err != nil {
			return nil, nil, err
		}
	}

	if err = checkAuthorizationDetails(resolved.metadata, details); err != nil {
		return nil, nil, err
	}

	var key *DPoPKey

	// The key comes after what the metadata does not support, and before the keys. A missing token endpoint, which is
	// reported below, needs none.
	endpoint := resolved.endpoint(EndpointToken)
	if endpoint != "" {
		if key, err = keyOf(ctx, resolved); err != nil {
			return nil, nil, err
		}
	}

	if openID {
		if err = c.loadIDTokenKeys(ctx, resolved); err != nil {
			return nil, nil, err
		}
	}

	if endpoint == "" {
		return nil, nil, fmt.Errorf("%w: there is no token endpoint", ErrEndpointMissing)
	}

	if openID {
		if err = c.prepareDecryption(ctx, c.config.IDTokenEncryption); err != nil {
			return nil, nil, err
		}
	}

	return resolved, key, nil
}

func (c *Client) grantResult(ctx context.Context, resolved *resolvedMetadata, options *grantOptions, form url.Values, idTokenRequired bool, key *DPoPKey) (*Result, error) {
	token, idToken, err := c.requestToken(ctx, resolved, form, options.scopes, key)
	if err != nil {
		return nil, err
	}

	result := &Result{
		Issuer:        c.config.Issuer,
		ClientID:      c.config.ClientID,
		Token:         *token,
		Scopes:        slices.Clone(options.scopes),
		GrantedScopes: slices.Clone(token.Scopes),
		Resources:     slices.Clone(options.resources),

		GrantedAuthorizationDetails: slices.Clone(token.AuthorizationDetails),
	}
	result.setVersion()

	switch {
	case !hasOpenID(options.scopes):
		return result, nil
	case idToken == "" && idTokenRequired:
		return nil, fmt.Errorf("%w: the token response has none", ErrIDTokenMissing)
	case idToken == "":
		return result, nil
	}

	// OpenID Connect Core 1.0 Section 2: these grants send no nonce, so an ID Token which has one answers another login.
	validation := options.required.idTokenOptions(IDTokenOptions{SkipNonce: true, noNonce: true, AccessToken: token.AccessToken, direct: true}, options.requested)

	if result.IDToken, err = c.ValidateIDToken(ctx, idToken, validation); err != nil {
		return nil, err
	}

	result.setAuthentication(options.required.acr)

	return result, nil
}

func (c *Client) checkEndpoint(endpoint Endpoint, value string) error {
	if value == "" {
		return fmt.Errorf("%w: there is no %s endpoint", ErrEndpointMissing, endpoint)
	}

	return checkURL(string(endpoint)+"_endpoint", value, c.config.AllowInsecureLoopback)
}
