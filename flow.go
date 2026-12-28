// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ImplicitResponseType is the 'response_type' of the Implicit Flow, see [WithImplicitFlow].
type ImplicitResponseType string

const (
	// ImplicitIDToken asks for an ID Token.
	ImplicitIDToken ImplicitResponseType = "id_token"

	// ImplicitIDTokenToken asks for an ID Token and an access token.
	ImplicitIDTokenToken ImplicitResponseType = "id_token token"
)

// HybridResponseType is the 'response_type' of the Hybrid Flow, see [WithHybridFlow].
type HybridResponseType string

const (
	// HybridCodeIDToken asks for a code and an ID Token.
	HybridCodeIDToken HybridResponseType = "code id_token"

	// HybridCodeToken asks for a code and an access token.
	HybridCodeToken HybridResponseType = "code token"

	// HybridCodeIDTokenToken asks for a code, an ID Token and an access token.
	HybridCodeIDTokenToken HybridResponseType = "code id_token token"
)

type flow struct {
	code    bool
	idToken bool
	token   bool
}

func (f flow) codeOnly() bool {
	return !f.idToken && !f.token
}

func (f flow) defaultMode() ResponseMode {
	if f.codeOnly() {
		// OAuth 2.0 Multiple Response Types 1.0 Section 2.1: the default response mode of 'code' is the query.
		return ResponseModeQuery
	}

	// OAuth 2.0 Multiple Response Types 1.0 Section 5: the default response mode of the other response types is the
	// fragment.
	return ResponseModeFragment
}

// WithImplicitFlow uses the Implicit Flow of OpenID Connect Core 1.0 Section 3.2 instead of the Authorization Code Flow:
// the authorization response has the ID Token, and with [ImplicitIDTokenToken] an access token, and the token endpoint is
// not used. Only the constants of this package are accepted. The last of this and [WithHybridFlow] wins.
//
// The scopes must include 'openid'. The response is delivered with [ResponseModeFormPost], or with
// [ResponseModeFormPostJWT] when [Config.ResponseMode] is a signed one, as the query must not have tokens. With
// [ResponseModeFragment], in [WithResponseMode] or [Config.ResponseMode], a page of the application has to send it the
// response, see [CallbackFragment]. Another [WithResponseMode] is [ErrOptionInvalid]. A form post comes from the site of the
// server, so a cookie which finds the [State] needs 'SameSite=None'. The redirect URI must not use the 'http' scheme,
// except with a loopback host, whatever [Config.AllowInsecureRedirectURI] says.
//
// The tokens of the [Result] are those of the response. With [ImplicitIDToken] its Token is empty, so it signs the end user
// in and can do nothing else, and a request for claims of the UserInfo endpoint is [ErrOptionInvalid]. There is never a
// refresh token.
//
// RFC 9700 Section 2.1.2 says that a client should not ask for an access token this way, as it can leak and cannot be
// bound to a key. So [ImplicitIDTokenToken] with [Config.DPoP] is [ErrOptionInvalid] without [Config.AllowUnboundTokens].
func WithImplicitFlow(responseType ImplicitResponseType) AuthorizeOption {
	return flowOption(string(responseType), string(ImplicitIDToken), string(ImplicitIDTokenToken))
}

// WithHybridFlow uses the Hybrid Flow of OpenID Connect Core 1.0 Section 3.3 instead of the Authorization Code Flow: the
// authorization response has an ID Token, an access token or both beside the code, which is exchanged as usual. Only the
// constants of this package are accepted. The last of this and [WithImplicitFlow] wins.
//
// The scopes, the response mode and the redirect URI are as [WithImplicitFlow] says.
//
// An ID Token of the authorization response is validated before the code is sent, and shows that the code, and the access
// token beside it, are those which were issued with it. The ID Token of the token endpoint must then be about the same end
// user. It is the one in the [Result] and the one which must meet the requirements, such as that of [WithRequiredACR], as
// the first may have fewer claims. An access token of the authorization response is Result.AuthorizationToken.
//
// What [WithImplicitFlow] says of access tokens applies to [HybridCodeToken] and [HybridCodeIDTokenToken]. With
// [HybridCodeToken] nothing shows that the access token was issued to this client.
func WithHybridFlow(responseType HybridResponseType) AuthorizeOption {
	return flowOption(string(responseType), string(HybridCodeIDToken), string(HybridCodeToken), string(HybridCodeIDTokenToken))
}

func flowOption(responseType string, accepted ...string) AuthorizeOption {
	return authorizeOption(func(o *authorizeOptions) error {
		// OpenID Connect Core 1.0 Section 3: each flow only allows its own response types.
		if responseType != "" && !slices.Contains(accepted, responseType) {
			return fmt.Errorf("%w: the %s parameter of this flow must be %s", ErrOptionInvalid, paramResponseType, quoteList(accepted, " or "))
		}

		o.responseType = responseType

		return nil
	})
}

func (o *authorizeOptions) settleFlow(config Config, redirectURI string) error {
	flow := flows[o.responseType]

	switch {
	// OAuth 2.0 Section 3.1.2.1, OAuth 2.1 Section 1.5, RFC 9700 Section 2.6: a code is not sent to an 'http' URI, except
	// on a loopback host.
	case flow.codeOnly() && !config.AllowInsecureRedirectURI && !isProtectedRedirect(redirectURI):
		return fmt.Errorf("%w: the redirect uri must not use the http scheme, except with a loopback host, without Config.AllowInsecureRedirectURI", ErrOptionInvalid)
	case flow.codeOnly():
		return nil
	// OpenID Connect Core 1.0 Section 3.1.2.1: these flows return an ID Token, so the openid scope is required.
	case !o.openID():
		return fmt.Errorf("%w: the implicit and hybrid flows need the %s scope", ErrOptionInvalid, ScopeOpenID)
	// OpenID Connect Core 1.0 Section 3.2.2.1: the redirect URI must not use the http scheme, except with a loopback
	// host.
	// RFC 9700 Section 2.6, OAuth 2.1 Section 1.5: a response with tokens is not sent to an 'http' URI, except on a
	// loopback host.
	case !isProtectedRedirect(redirectURI):
		return fmt.Errorf("%w: the redirect uri of the implicit and hybrid flows must not use the http scheme, except with a loopback host", ErrOptionInvalid)
	// ASVS v5.0.0-10.4.4: an access token in the response is not allowed. It is only requested when the caller chooses it.
	// RFC 9700 Section 2.1.2: an access token which cannot be bound to the key is not requested in the response.
	case flow.token && config.DPoP != nil && !config.AllowUnboundTokens:
		return fmt.Errorf("%w: an access token of the authorization response cannot be bound with Config.DPoP, which needs Config.AllowUnboundTokens",
			ErrOptionInvalid)
	case o.responseMode == ResponseModeFragment:
		return nil
	// OAuth 2.0 Multiple Response Types 1.0 Section 5: the query is refused for a response which has more than a code.
	// RFC 9700 Section 4.3.2: a response with tokens is never delivered in the query.
	case o.responseModeGiven && o.responseMode.delivery() != ResponseModeFormPost:
		return fmt.Errorf("%w: the implicit and hybrid flows need the %s, %s or %s response mode",
			ErrOptionInvalid, ResponseModeFormPost, ResponseModeFormPostJWT, ResponseModeFragment)
	case o.responseMode.signed():
		o.responseMode = ResponseModeFormPostJWT
	default:
		// OAuth 2.0 Multiple Response Types 1.0 Section 7: tokens must not be in the query, so a form post is requested
		// instead of it.
		o.responseMode = ResponseModeFormPost
	}

	return nil
}

func isProtectedRedirect(redirectURI string) bool {
	parsed, err := url.Parse(redirectURI)

	return err == nil && (parsed.Scheme != schemeHTTP || isLoopbackHost(parsed.Hostname()))
}

func checkResponseType(metadata Metadata, responseType string) error {
	if flows[responseType].codeOnly() || len(metadata.ResponseTypesSupported) == 0 {
		return nil
	}

	// OAuth 2.0 Multiple Response Types 1.0 Section 1.2: the order of the values of a response type does not matter.
	wanted := slices.Sorted(strings.FieldsSeq(responseType))

	if slices.ContainsFunc(metadata.ResponseTypesSupported, func(listed string) bool {
		return slices.Equal(slices.Sorted(strings.FieldsSeq(listed)), wanted)
	}) {
		return nil
	}

	return notAdvertised("response type", metadata.ResponseTypesSupported, responseType)
}

type authorizationAnswer struct {
	code    string
	idToken string
	token   *Token

	sessionState string
}

func (c *Client) readAnswer(state State, parameters url.Values) (answer authorizationAnswer, err error) {
	flow := state.flow()

	answer.sessionState = readSessionState(parameters)

	if flow.code {
		// OpenID Connect Core 1.0 Section 3.3.2.5: a response of the Hybrid Flow without a code is refused.
		// OAuth 2.0 Multiple Response Types 1.0 Section 5: a response type with 'code' must return a code.
		if answer.code = parameters.Get(paramCode); answer.code == "" {
			return answer, ErrCodeMissing
		}
	}

	if flow.idToken {
		// OpenID Connect Core 1.0 Section 3.2.2.5: a response without the ID Token which was requested is refused.
		// OAuth 2.0 Multiple Response Types 1.0 Section 3: a response type with 'id_token' must return an ID Token.
		if answer.idToken = parameters.Get(paramIDToken); answer.idToken == "" {
			return answer, fmt.Errorf("%w: the authorization response has none", ErrIDTokenMissing)
		}
	}

	if flow.token {
		answer.token, err = parseAuthorizationToken(parameters, state.Scopes, c.config.Clock().UTC())
	}

	return answer, err
}

func checkAnswerParameters(state State, parameters url.Values) error {
	if state.flow().codeOnly() {
		return nil
	}

	for _, name := range answerParameters {
		switch values, ok := parameters[name]; {
		// OAuth 2.0 Section 3.1, OAuth 2.1 Section 3.1: a repeated parameter is refused.
		case len(values) > 1:
			return fmt.Errorf("%w: %s", ErrParameterRepeated, name)
		case ok && len(values) == 0:
			return fmt.Errorf("%w: the %s of the authorization response is invalid", ErrResponseInvalid, name)
		}
	}

	return nil
}

func parseAuthorizationToken(parameters url.Values, requested []string, now time.Time) (*Token, error) {
	token := &Token{
		AccessToken: parameters.Get(paramAccessToken),
		TokenType:   parameters.Get(paramTokenType),
		Scopes:      slices.Clone(requested),
	}

	invalid := ""

	expiry, ok := parseExpiry(parameters.Get(paramExpiresIn), now)

	switch {
	// OAuth 2.0 Multiple Response Types 1.0 Section 5: a response type with 'token' must return an access token.
	case token.AccessToken == "":
		invalid = paramAccessToken
	// OpenID Connect Core 1.0 Section 3.2.2.5: the 'token_type' of the authorization response must be Bearer, in any
	// case.
	// OAuth 2.0 Section 7.1: an access token of a type which is not known is refused.
	case !strings.EqualFold(token.TokenType, tokenTypeBearer):
		invalid = paramTokenType
	case !ok:
		invalid = paramExpiresIn
	}

	if invalid != "" {
		return nil, fmt.Errorf("%w: the %s of the authorization response is missing or invalid", ErrResponseInvalid, invalid)
	}

	token.Expiry = expiry

	// OAuth 2.0 Section 4.2.2: without a scope in the response it is the one which was requested.
	if scope := parameters.Get(paramScope); scope != "" {
		token.Scopes = strings.Fields(scope)
	}

	return token, nil
}

func (c *Client) validateAnswer(ctx context.Context, state State, answer authorizationAnswer) (*IDToken, error) {
	if answer.idToken == "" {
		return nil, nil
	}

	options := IDTokenOptions{Nonce: state.Nonce, State: state.State, RequiredSubject: state.RequiredSubject}
	if !state.flow().code {
		options = state.requirements().idTokenOptions(options, state.CreatedAt)
	}

	options.answer = &answer

	return c.ValidateIDToken(ctx, answer.idToken, options)
}

func checkAnswerHashes(claims Claims, alg SigningAlg, answer *authorizationAnswer) error {
	if answer.token != nil {
		// OpenID Connect Core 1.0 Section 3.2.2.9: the access token of the authorization response must match the
		// 'at_hash' of the ID Token.
		if err := checkTokenHash(claims, claimAccessTokenHash, alg, answer.token.AccessToken); err != nil {
			return err
		}
	}

	if answer.code == "" {
		return nil
	}

	// OpenID Connect Core 1.0 Section 3.3.2.10: the code must match the 'c_hash' of the ID Token, which must be there.
	return checkTokenHash(claims, claimCodeHash, alg, answer.code)
}
