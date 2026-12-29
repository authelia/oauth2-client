// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"authelia.com/provider/jose"
)

// AuthorizationRequest is an authorization request which is ready to be made.
//
// The URL has the 'state' and 'nonce' values, so this is redacted when it is formatted or is itself the value which is
// logged. A struct, slice or map which has one must not be logged with a JSON handler.
type AuthorizationRequest struct {
	// URL is the URL to redirect the browser of the end user to.
	URL string

	// State is what the caller must store to handle the response.
	State State
}

// Format implements [fmt.Formatter], writing the output of [AuthorizationRequest.String] for every verb.
func (r AuthorizationRequest) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, r.String())
}

// LogValue implements [slog.LogValuer] with the output of [AuthorizationRequest.String].
func (r AuthorizationRequest) LogValue() slog.Value {
	return slog.StringValue(r.String())
}

// String implements [fmt.Stringer]. The URL is without its query, so that it is safe to log.
func (r AuthorizationRequest) String() string {
	return "AuthorizationRequest{url: " + SanitizeServerText(redactURL(r.URL)) + ", state: " + r.State.String() + "}"
}

// GoString implements [fmt.GoStringer] with the output of [AuthorizationRequest.String].
func (r AuthorizationRequest) GoString() string {
	return r.String()
}

// Authorize starts an authorization code flow with PKCE, which is an OpenID Connect authentication when the scopes
// include 'openid'. [WithImplicitFlow] and [WithHybridFlow] start the other flows of OpenID Connect. The redirect URI must
// be absolute and have no fragment, and its query must have no parameter of an authorization response, such as 'state'.
//
// The caller redirects the browser to the URL of the result, and stores its State for the response. The request is pushed
// to the server first with [WithPAR], [Config.RequirePAR] or when the metadata requires it.
//
// In a signed response mode, such as [ResponseModeQueryJWT], the metadata must have a usable signing algorithm and
// keys, and support [Config.AuthorizationEncryption] when that is set. The keys are not fetched here. When that is set
// and the mode of this request is not a signed one, the request is refused with [ErrOptionInvalid].
//
// With [Config.DPoP] a new key is asked for, unless the flow has no code, after the checks and once the key which
// encrypts a request object is known. Its thumbprint is in State.DPoPThumbprint, and is sent as 'dpop_jkt', which binds
// the code to the key (RFC 9449 Section 10). A pushed request has no proof beside it. An algorithm of the key which the
// metadata does not advertise is [ErrMetadataUnsupported], no key is [ErrDPoPKeyMissing], and a failure to obtain it is
// [ErrKeysUnavailable].
//
// With [Config.RequestObjects] the parameters are sent in a signed request object, and the query of the URL or the pushed
// request has only what must be beside it. With [WithRequestReference] the object is published first, unless the request is
// pushed.
func (c *Client) Authorize(ctx context.Context, redirectURI string, opts ...AuthorizeOption) (*AuthorizationRequest, error) {
	if err := checkRedirectURI(redirectURI); err != nil {
		return nil, err
	}

	options, err := newAuthorizeOptions(c.config, redirectURI, opts)
	if err != nil {
		return nil, err
	}

	// This is the only load, also for a pushed request, so that the request does not mix two documents. The callback uses
	// the metadata which is then the newest.
	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}

	metadata := resolved.metadata
	// ASVS v5.0.0-10.4.13: the request is pushed when the server requires it or the caller chooses it.
	pushed := options.par || c.config.RequirePAR || isTrue(metadata.RequirePushedAuthorizationRequests)

	if err = checkAuthorize(resolved, options, pushed); err != nil {
		return nil, err
	}

	if err = c.checkProtections(resolved, redirectURI, options, pushed); err != nil {
		return nil, err
	}

	if err = options.requestACR(isTrue(metadata.ClaimsParameterSupported)); err != nil {
		return nil, err
	}

	endpoint, query, err := parseEndpoint(EndpointAuthorization, resolved.endpoint(EndpointAuthorization))
	if err != nil {
		return nil, err
	}

	state, encrypter, err := c.loginState(ctx, resolved, redirectURI, options)
	if err != nil {
		return nil, err
	}

	parameters := authorizationParameters(state, options)

	if c.config.RequestObjects != nil {
		// ASVS v5.0.0-10.4.15: the end user cannot change what is signed.
		if parameters, err = c.requestObjectParameters(ctx, state, parameters, query, encrypter, pushed); err != nil {
			return nil, err
		}
	}

	if pushed {
		if parameters, err = c.pushAuthorization(ctx, resolved, parameters); err != nil {
			return nil, err
		}
	}

	// The parameters of the endpoint are kept, and those which are set here replace them. Its response mode is not kept, as
	// it is only set here when it is not the default, and the callback refuses any mode but that of the state.
	query.Del(paramResponseMode)
	// OAuth 2.0 Section 3.1, OAuth 2.1 Section 3.1: the query of the endpoint is kept, and no parameter is sent twice.
	maps.Copy(query, parameters)
	// ASVS v5.0.0-1.2.2: every parameter is encoded for the URL.
	// OpenID Connect Core 1.0 Section 13.1: the parameters are added to the query string form encoded.
	endpoint.RawQuery = query.Encode()

	return &AuthorizationRequest{URL: endpoint.String(), State: state}, nil
}

func (c *Client) loginState(ctx context.Context, resolved *resolvedMetadata, redirectURI string, options *authorizeOptions) (State, jose.Encrypter, error) {
	encrypter, err := c.requestObjectEncrypter(ctx, resolved)
	if err != nil {
		return State{}, nil, err
	}

	var key *DPoPKey

	// Only a code is bound to the key, and exchanged with it.
	if flows[options.responseType].code {
		if key, err = c.newLoginKey(ctx, resolved); err != nil {
			return State{}, nil, err
		}
	}

	issuerRequired := c.requiresIssuer() || isTrue(resolved.metadata.AuthorizationResponseIssParameterSupported)

	state, err := c.newState(redirectURI, options, issuerRequired, key)

	return state, encrypter, err
}

func checkAuthorize(resolved *resolvedMetadata, options *authorizeOptions, pushed bool) error {
	metadata := resolved.metadata

	switch {
	case resolved.endpoint(EndpointAuthorization) == "":
		return fmt.Errorf("%w: there is no authorization endpoint", ErrEndpointMissing)
	case flows[options.responseType].code && resolved.endpoint(EndpointToken) == "":
		return fmt.Errorf("%w: there is no token endpoint", ErrEndpointMissing)
	case pushed && resolved.endpoint(EndpointPAR) == "":
		return fmt.Errorf("%w: there is no pushed authorization request endpoint", ErrEndpointMissing)
	case options.responseMode != flows[options.responseType].defaultMode() && !advertises(metadata.ResponseModesSupported, string(options.responseMode)):
		return notAdvertised("response mode", metadata.ResponseModesSupported, string(options.responseMode))
	}

	if err := checkResponseType(metadata, options.responseType); err != nil {
		return err
	}

	if !options.openID() {
		return nil
	}

	// The scopes of the configuration may not have had 'openid', in which case these were not returned on resolution.
	if resolved.idTokenAlgErr != nil {
		return resolved.idTokenAlgErr
	}

	return resolved.idTokenKeysErr
}

func (c *Client) checkReplacedProtections(options *authorizeOptions) error {
	switch {
	case c.config.SharedRedirectURI && !checksIssuer(c.config, options.responseMode):
		return fmt.Errorf("%w: Config.SharedRedirectURI needs a signed response mode with Config.AllowMissingIssuerParameter", ErrOptionInvalid)
	// OpenID Connect Core 1.0 Section 3.2.2.1 and OpenID Connect Core 1.0 Section 3.3.2.1 require the nonce of these flows,
	// except for that of 'code token', for which it is refused too.
	case c.config.DisableNonce && !flows[options.responseType].codeOnly():
		return fmt.Errorf("%w: Config.DisableNonce only allows the authorization code flow", ErrOptionInvalid)
	default:
		return nil
	}
}

func (c *Client) checkProtections(resolved *resolvedMetadata, redirectURI string, options *authorizeOptions, pushed bool) error {
	if err := c.checkFAPIRequest(redirectURI, options); err != nil {
		return err
	}

	if err := c.checkReplacedProtections(options); err != nil {
		return err
	}

	if resolved.tokenAuthErr != nil {
		return resolved.tokenAuthErr
	}

	// A list without 'S256' has failed the resolution.
	// ASVS v5.0.0-10.4.6: a server which does not say that it checks the code verifier is refused by default.
	// RFC 9700 Section 4.7.1, OAuth 2.1 Section 7.10: a server which does not say that it supports PKCE is refused.
	if !c.config.AllowUndeclaredPKCE && flows[options.responseType].code && len(resolved.metadata.CodeChallengeMethodsSupported) == 0 {
		return fmt.Errorf("%w: there is no list of code challenge methods, which must have '%s' unless Config.AllowUndeclaredPKCE is set", ErrMetadataUnsupported, challengeMethodS256)
	}

	// The end user is not sent to sign in for an ID Token which would be refused.
	if options.openID() {
		if err := c.checkIDTokenEncryption(resolved.metadata); err != nil {
			return err
		}
	}

	if options.responseMode.signed() {
		if err := c.checkSignedResponse(resolved); err != nil {
			return err
		}
	}

	if err := checkAuthorizationDetails(resolved.metadata, options.details); err != nil {
		return err
	}

	for prompt := range strings.FieldsSeq(options.parameters[paramPrompt]) {
		// Initiating User Registration via OpenID Connect 1.0 Section 4.2: a prompt value which the server does not
		// list is refused.
		if !advertises(resolved.metadata.PromptValuesSupported, prompt) {
			return notAdvertised("prompt", resolved.metadata.PromptValuesSupported, prompt)
		}
	}

	return c.checkRequestObjects(resolved, pushed)
}

func checkRedirectURI(redirectURI string) error {
	parsed, err := url.Parse(redirectURI)

	// OAuth 2.0 Section 3.1.2, OAuth 2.1 Section 2.3: the redirect URI must be absolute and have no fragment.
	if err != nil || !isAbsoluteURI(redirectURI) {
		return fmt.Errorf("%w: the redirect uri must be an absolute uri without a fragment", ErrOptionInvalid)
	}

	query := parsed.Query()

	// OAuth 2.1 Section 2.3: the query of the redirect URI has no parameter which is defined for the response.
	for _, name := range append(slices.Clone(singleParameters), paramSessionState) {
		if query.Has(name) {
			return fmt.Errorf("%w: the query of the redirect uri must not have the %s parameter, which is one of the response", ErrOptionInvalid, name)
		}
	}

	return nil
}

func parseEndpoint(name Endpoint, value string) (*url.URL, url.Values, error) {
	endpoint, err := url.Parse(value)
	if err == nil {
		var query url.Values

		if query, err = url.ParseQuery(endpoint.RawQuery); err == nil {
			return endpoint, query, nil
		}
	}

	// The error is not included as it may quote the URL.
	return nil, nil, fmt.Errorf("%w: the %s endpoint cannot be parsed", ErrMetadataUnsupported, name)
}

func authorizationParameters(state State, options *authorizeOptions) url.Values {
	given := maps.Clone(options.parameters)

	// OpenID Connect Core 1.0 Section 3.1.2.1: the required 'response_type' is always sent, and is code by default.
	given[paramResponseType] = cmp.Or(state.ResponseType, responseTypeCode)
	given[paramClientID] = state.ClientID
	// OAuth 2.0 Section 3.1.2.3, OAuth 2.1 Section 2.3.2: the redirect URI is always sent.
	given[paramRedirectURI] = state.RedirectURI
	// ASVS v5.0.0-10.2.3: only the scopes which the caller chose are requested, and none is added.
	given[paramScope] = strings.Join(state.Scopes, " ")
	// OpenID Connect Core 1.0 Section 3.1.2.1: the recommended state is always sent.
	given[paramState] = state.State
	given[paramNonce] = state.Nonce

	if state.flow().code {
		// ASVS v5.0.0-10.4.6: PKCE is always used with a code, and never with 'plain'.
		// RFC 7636 Section 4.2, OAuth 2.1 Section 4.1.1: the code challenge is the SHA-256 hash of the code verifier.
		challenge := sha256.Sum256([]byte(state.CodeVerifier))

		given[paramCodeChallenge] = base64.RawURLEncoding.EncodeToString(challenge[:])
		// RFC 7636 Section 7.2, OAuth 2.1 Section 7.5.2: the method is always 'S256', and never 'plain'.
		given[paramCodeChallengeMethod] = challengeMethodS256
	}

	// It is empty without DPoP, and then not sent.
	given[paramDPoPJKT] = state.DPoPThumbprint

	given[paramAuthorizationDetails] = authorizationDetailsParameter(options.details)

	// Every server uses the default without being asked, and it is not recommended to ask for it (OAuth 2.0 Multiple Response
	// Type Encoding Practices Section 2.1).
	if state.ResponseMode != state.flow().defaultMode() {
		given[paramResponseMode] = string(state.ResponseMode)
	}

	parameters := url.Values{}

	for name, value := range given {
		// OAuth 2.0 Section 3.1, OAuth 2.1 Section 3.1: a parameter without a value is not sent.
		if value != "" {
			parameters.Set(name, value)
		}
	}

	if len(state.Resources) > 0 {
		parameters[paramResource] = slices.Clone(state.Resources)
	}

	return parameters
}

func (c *Client) pushAuthorization(ctx context.Context, resolved *resolvedMetadata, parameters url.Values) (url.Values, error) {
	response, err := c.postForm(ctx, resolved, EndpointPAR, resolved.endpoint(EndpointPAR), parameters, limitPAR, nil)
	if err != nil {
		return nil, err
	}

	members, err := parseMembers(response)

	// RFC 9126 Section 2.2 requires 201, and some servers send 200.
	if (response.Status != http.StatusOK && response.Status != http.StatusCreated) || members[paramError] != nil {
		return nil, newServerError(EndpointPAR, response)
	}

	// The reason is not included as it may quote the body.
	if err != nil {
		return nil, fmt.Errorf("%w: the pushed authorization response cannot be parsed", ErrResponseInvalid)
	}

	requestURI, _ := members[paramRequestURI].(string)
	if requestURI == "" {
		return nil, fmt.Errorf("%w: the pushed authorization response has no request_uri", ErrResponseInvalid)
	}

	return url.Values{paramClientID: {c.config.ClientID}, paramRequestURI: {requestURI}}, nil
}
