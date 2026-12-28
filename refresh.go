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
)

// RefreshOption changes one call of [Client.Refresh].
type RefreshOption interface {
	applyRefresh(o *refreshOptions) error
}

type refreshOptions struct {
	access

	parameters map[string]string
}

// ResultOption is an option of [Client.ResultFromRefreshToken].
type ResultOption func(*Result)

// WithResultScopes sets the scopes which were requested, in place of [Config.Scopes]. Without any it changes nothing.
func WithResultScopes(scopes ...string) ResultOption {
	return func(result *Result) {
		if requested := splitScopes(scopes); requested != nil {
			result.Scopes = requested
		}
	}
}

// WithResultRequiredACR requires the authentication of the end user to have one of these Authentication Context Class
// References, as [WithRequiredACR] did in the request which gave the refresh token. Each value may be a space delimited
// list, and without any it changes nothing. It requires the 'openid' scope.
//
// The first refresh must then return an ID Token whose 'acr' is one of them, else it fails with [ErrACRUnmet], and later
// ones are checked as [Client.Refresh] says.
//
// Warning: OpenID Connect Core 1.0 Section 12.2 lets a server return no ID Token for a refresh. The first refresh always
// fails with such a server, after the refresh token was sent and may be spent. Do not use the option there.
func WithResultRequiredACR(values ...string) ResultOption {
	values = splitScopes(values)

	return func(result *Result) {
		if len(values) > 0 {
			result.RequiredACR = slices.Clone(values)
		}
	}
}

// WithResultDPoPThumbprint sets the [DPoPKey.Thumbprint] of the key which the refresh token is bound to, so that it is
// refreshed with a proof of that key, from [Config.DPoP]. An empty thumbprint changes nothing.
func WithResultDPoPThumbprint(thumbprint string) ResultOption {
	return func(result *Result) {
		if thumbprint != "" {
			result.Token.DPoPThumbprint = thumbprint
		}
	}
}

// ResultFromRefreshToken returns a [Result] of this client for a refresh token which was obtained elsewhere, so that
// [Client.Refresh] can use it. The scopes are those which were requested, and are [Config.Scopes] without
// [WithResultScopes].
//
// What was granted is not known, so Token.Scopes is nil. There is no earlier ID Token, so the first one which a refresh
// returns gets only the ordinary checks and that of [WithResultRequiredACR]: the caller must compare its subject with the
// one expected. An ID Token is ignored unless the scopes include 'openid'.
//
// A refresh token which is bound to a DPoP key needs [WithResultDPoPThumbprint]. Without it the result is refreshed
// without a proof, also with [Config.DPoP], as nothing in the refresh token shows that it was bound.
//
// An application which stores a token by its parts must store the thumbprint too, and set Token.DPoPThumbprint and
// Version when it builds the result again. A result whose token has the type 'DPoP' and no thumbprint is refused, but one
// with a 'Bearer' token does not show that it was bound.
func (c *Client) ResultFromRefreshToken(refreshToken string, opts ...ResultOption) *Result {
	result := &Result{
		Issuer:   c.config.Issuer,
		ClientID: c.config.ClientID,
		Token:    Token{RefreshToken: refreshToken},
		Scopes:   slices.Clone(c.config.Scopes),
	}

	for _, opt := range opts {
		opt(result)
	}

	result.setVersion()

	return result
}

// Refresh exchanges the refresh token of the result for new tokens, as defined by RFC 6749 Section 6, and returns a new
// result. The result which is given is not changed, and the two share nothing.
//
// Warning: a server which rotates refresh tokens accepts each one once. The caller must store the new result, and after
// an error which follows the request the old refresh token may be spent, so that the end user has to sign in again. That
// includes an ID Token which fails validation, which returns an error and no tokens. It also includes cancelling ctx once
// the request has been sent, which can lose a rotated token. A caller whose ctx may be cancelled, such as that of an
// incoming HTTP request, should pass one made with [context.WithoutCancel] and then [context.WithTimeout].
//
// Everything which can be checked first is: the result must be one of this client, and a token of type 'DPoP' must have
// its thumbprint, else [ErrResultInvalid], and have a refresh token, else [ErrRefreshTokenMissing]. An ID Token of the
// result must have the issuer in 'iss', a subject and the client ID in 'aud', and a result without one must have no
// Nonce, AuthTime, ACR or AMR, and no RequiredACR unless its scopes include 'openid', else [ErrResultInvalid]. A caller which keeps only the refresh token uses
// [Client.ResultFromRefreshToken]. When the result has an ID Token or its scopes include 'openid', the metadata must have
// a usable algorithm and keys for an ID Token, and the keys are loaded before the refresh token is sent, as are the
// decryption keys with [Config.IDTokenEncryption], so that keys which cannot be obtained, [ErrKeysUnavailable], do not
// spend it.
//
// A scope of [WithScopes] must be one of GrantedScopes when that is not nil, else [ErrOptionInvalid], see
// [Config.AllowUngrantedScopes].
//
// With Token.DPoPThumbprint the request has a DPoP proof of the key of that thumbprint, which is obtained from
// [Config.DPoP] before the keys above. A missing or other key is [ErrDPoPKeyMissing], a failure to obtain it is
// [ErrKeysUnavailable], and an algorithm which the metadata does not advertise is [ErrMetadataUnsupported]. Without a
// thumbprint there is no proof, whatever is configured.
//
// The request is sent once, so a timeout or a server error is not tried again. The exceptions may send the refresh token
// again: [ClientSecretTryBoth], with its second method when the first is rejected, and a request with a DPoP proof which
// the server asks to have with a nonce, RFC 9449 Section 8, with that nonce. An error response is a [ServerError].
//
// In the new result:
//
//   - The refresh token is the old one when the response has none.
//   - Token.RefreshTokenExpiry and Token.AuthorizationExpiry are those of the response. When it has no refresh token, one
//     which it does not have is the old one.
//   - Token.DPoPThumbprint is that of the key of the proof. Token.TokenType must be 'DPoP' then, or may be 'Bearer' with
//     [Config.AllowUnboundTokens], and must be 'Bearer' without a proof, else [ErrResponseInvalid]. The refresh token
//     has then been sent, see [Config.DPoP] and [Config.AllowUnboundTokens].
//   - Token.Scopes are those of the response, else those of [WithScopes], else GrantedScopes, which may be nil,
//     as RFC 6749 Sections 5.1 and 6 treat an omitted scope.
//   - GrantedScopes is unchanged. When it is nil, a refresh which sends no scopes, resources or other parameters
//     sets it from the scope of the response, if it has one.
//   - Token.AuthorizationDetails are those of the response, and nil when it has none: they are then not known.
//     GrantedAuthorizationDetails is unchanged, and is set as GrantedScopes is.
//   - The ID Token is the old one when the response has none, and may then have expired. A new one passes
//     [Client.ValidateIDToken] without requiring a nonce. When there is an earlier one, the 'iss', 'sub' and 'aud' claims
//     must also equal its own, a 'nonce' must be Result.Nonce unless that is empty, and an 'auth_time' must be
//     Result.AuthTime when both are present, as OpenID Connect Core 1.0 Section 12.2 requires. An 'acr' must be one
//     of Result.RequiredACR when both are present, else the error is also [ErrACRUnmet]. Each of these is
//     [ErrAuthenticationChanged]: the end user has to sign in again, and the result must not be used any more. When there is
//     no earlier ID Token and Result.RequiredACR is set, the response must have one with such an 'acr'. The max_age of the authorization request is not checked
//     again, as a refresh is no new authentication.
//   - An ID Token is ignored when the result has none and its scopes do not include 'openid', as [Client.Callback]
//     ignores one.
//   - Nonce, Scopes, Resources and RequiredACR are unchanged, as are AuthTime, ACR and AMR, except that a result without
//     an ID Token takes them from the one it receives.
func (c *Client) Refresh(ctx context.Context, result *Result, opts ...RefreshOption) (*Result, error) {
	if err := c.checkResult(result); err != nil {
		return nil, err
	}

	options := &refreshOptions{parameters: map[string]string{}}

	for _, opt := range opts {
		if err := opt.applyRefresh(options); err != nil {
			return nil, err
		}
	}

	if result.Token.RefreshToken == "" {
		return nil, ErrRefreshTokenMissing
	}

	if err := c.checkDPoPConfigured(result.Token.DPoPThumbprint); err != nil {
		return nil, err
	}

	if err := c.checkGrantedScopes(result.GrantedScopes, options.scopes); err != nil {
		return nil, err
	}

	// This too is checked first, as otherwise it would only be found once the refresh token is spent.
	if err := c.checkOriginalAuthentication(result); err != nil {
		return nil, err
	}

	openID := result.IDToken != nil || hasOpenID(result.Scopes)

	token, idToken, err := c.exchangeRefreshToken(ctx, result, options, openID)
	if err != nil {
		return nil, err
	}

	refreshed := refreshedResult(result, options, token)

	if result.IDToken != nil {
		err = c.setRefreshedIDToken(ctx, result, refreshed, idToken)
	} else if openID {
		err = c.setFirstIDToken(ctx, refreshed, idToken)
	}

	if err != nil {
		return nil, err
	}

	return refreshed, nil
}

func (c *Client) setRefreshedIDToken(ctx context.Context, result, refreshed *Result, raw string) error {
	// OpenID Connect Core 1.0 Section 12.2: a refresh response need not have an ID Token.
	if raw == "" {
		return nil
	}

	options := IDTokenOptions{SkipNonce: true, AccessToken: refreshed.Token.AccessToken, direct: true}

	idToken, err := c.validateIDToken(ctx, raw, options, func(claims Claims) error {
		if err := checkRefreshedClaims(result, claims); err != nil {
			return fmt.Errorf("%w: %w", ErrAuthenticationChanged, err)
		}

		return nil
	})
	if err != nil {
		return err
	}

	refreshed.IDToken = idToken

	return nil
}

func (c *Client) setFirstIDToken(ctx context.Context, refreshed *Result, raw string) error {
	required := refreshed.RequiredACR

	if raw == "" {
		if len(required) > 0 {
			return &unmetError{err: fmt.Errorf("%w: an acr is required", ErrIDTokenMissing), reason: ErrACRUnmet}
		}

		return nil
	}

	options := IDTokenOptions{SkipNonce: true, AccessToken: refreshed.Token.AccessToken, RequiredACR: required, direct: true}

	idToken, err := c.ValidateIDToken(ctx, raw, options)
	if err != nil {
		return err
	}

	refreshed.IDToken = idToken
	refreshed.setAuthentication(required)

	return nil
}

func refreshedResult(result *Result, options *refreshOptions, token *Token) *Result {
	refreshed := result.clone()
	refreshed.Token, refreshed.AuthorizationToken = *token, nil
	// OAuth 2.0 Section 6, OAuth 2.1 Section 4.3.2: a new refresh token replaces the old one.
	refreshed.Token.RefreshToken = cmp.Or(token.RefreshToken, result.Token.RefreshToken)

	// A server need not repeat what it said of a refresh token which stays valid. One which issues a new token must say it
	// again, so an absent value is then unknown.
	if token.RefreshToken == "" {
		refreshed.Token.RefreshTokenExpiry = cmp.Or(token.RefreshTokenExpiry, result.Token.RefreshTokenExpiry)
		refreshed.Token.AuthorizationExpiry = cmp.Or(token.AuthorizationExpiry, result.Token.AuthorizationExpiry)
	}

	// Only a request which narrows nothing shows the original grant. Without a scope in the response Token.Scopes is nil, as
	// is Token.AuthorizationDetails without those.
	if options.scopes == nil && options.resources == nil && options.details == nil && len(options.parameters) == 0 && len(result.Resources) == 0 {
		if result.GrantedScopes == nil {
			refreshed.GrantedScopes = slices.Clone(token.Scopes)
		}

		if result.GrantedAuthorizationDetails == nil {
			refreshed.GrantedAuthorizationDetails = slices.Clone(token.AuthorizationDetails)
		}
	}

	// The version is that of the content, which the new token may have changed.
	refreshed.setVersion()

	return refreshed
}

func (c *Client) exchangeRefreshToken(ctx context.Context, result *Result, options *refreshOptions, openID bool) (token *Token, idToken string, err error) {
	resolved, key, err := c.prepareGrant(ctx, openID, options.details, func(ctx context.Context, resolved *resolvedMetadata) (*DPoPKey, error) {
		return c.storedKey(ctx, resolved, result.Token.DPoPThumbprint)
	})
	if err != nil {
		return nil, "", err
	}

	form := url.Values{
		paramGrantType:    {grantTypeRefreshToken},
		paramRefreshToken: {result.Token.RefreshToken},
	}

	// The scopes which the response does not name are those which were asked for, else those of the original grant.
	// OAuth 2.0 Section 6, OAuth 2.1 Section 4.3.1: a refresh without a scope is for those of the original grant.
	granted := result.GrantedScopes

	if options.scopes != nil {
		form.Set(paramScope, strings.Join(options.scopes, " "))

		granted = options.scopes
	}

	resources := options.resources
	if resources == nil {
		resources = result.Resources
	}

	if len(resources) > 0 {
		form[paramResource] = resources
	}

	if value := authorizationDetailsParameter(options.details); value != "" {
		form.Set(paramAuthorizationDetails, value)
	}

	addParameters(form, options.parameters)

	return c.requestToken(ctx, resolved, form, granted, key)
}

func (c *Client) checkGrantedScopes(granted, scopes []string) error {
	if granted == nil || c.config.AllowUngrantedScopes {
		return nil
	}

	// OAuth 2.0 Section 6, OAuth 2.1 Section 4.3.1: a scope which was not originally granted is not requested.
	if slices.ContainsFunc(scopes, func(scope string) bool { return !slices.Contains(granted, scope) }) {
		return fmt.Errorf("%w: a refresh cannot ask for a scope which was not granted, without Config.AllowUngrantedScopes", ErrOptionInvalid)
	}

	return nil
}

func (c *Client) checkOriginalAuthentication(result *Result) error {
	var reason string

	switch {
	case result.IDToken == nil:
		switch {
		case result.Nonce != "" || result.AuthTime != nil || result.ACR != "" || result.AMR != nil:
			reason = "it has a nonce, auth_time, acr or amr and no id token"
		case len(result.RequiredACR) > 0 && !hasOpenID(result.Scopes):
			reason = "a required acr requires the openid scope"
		default:
			return nil
		}
	case result.IDToken.Claims.Issuer() != c.config.Issuer:
		reason = "the 'iss' claim of its id token is not the issuer"
	case result.IDToken.Claims.Subject() == "":
		reason = "its id token has no 'sub' claim"
	default:
		if audience, ok := result.IDToken.Claims.Audience(); ok && slices.Contains(audience, c.config.ClientID) {
			return nil
		}

		reason = "the 'aud' claim of its id token does not have the client id"
	}

	return fmt.Errorf("%w: %s", ErrResultInvalid, reason)
}

func checkRefreshedClaims(result *Result, claims Claims) error {
	earlier := result.IDToken.Claims

	// ASVS v5.0.0-10.5.2: a refresh cannot change the end user.
	for _, name := range []string{claimIssuer, ClaimSubject} {
		// OpenID Connect Core 1.0 Section 12.2: the 'iss' and 'sub' claims must be those of the original ID Token.
		if claims.String(name) != earlier.String(name) {
			return claimError(name, reasonChanged)
		}
	}

	// OpenID Connect Core 1.0 Section 12.2: the 'aud' claim must be that of the original ID Token.
	if !sameAudience(earlier, claims) {
		return claimError(claimAudience, reasonChanged)
	}

	if _, present := claims[ClaimAuthTime]; present && result.AuthTime != nil {
		// OpenID Connect Core 1.0 Section 12.2: an 'auth_time' claim must be the time of the original authentication.
		if seconds := authTime(claims); seconds == nil || *seconds != *result.AuthTime {
			return claimError(ClaimAuthTime, reasonChanged)
		}
	}

	// It need not be repeated, but one which breaks the requirement is not that of the original authentication.
	if claims[ClaimACR] != nil {
		if err := checkACR(claims, result.RequiredACR); err != nil {
			return err
		}
	}

	if _, present := claims[claimNonce]; present {
		// OpenID Connect Core 1.0 Section 12.2: a nonce claim, when there is one, must be the nonce of the original
		// login if that is known.
		return checkNonce(claims, result.Nonce)
	}

	return nil
}

func sameAudience(a, b Claims) bool {
	set := func(claims Claims) []string {
		audience, _ := claims.Audience()
		slices.Sort(audience)

		return slices.Compact(audience)
	}

	return slices.Equal(set(a), set(b))
}
