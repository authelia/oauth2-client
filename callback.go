// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// CallbackOption changes one call of [Client.Callback] or [AuthorizationResponse.Exchange]. There are none yet.
type CallbackOption func(*callbackOptions) error

type callbackOptions struct{}

// Callback finishes the authorization which [Client.Authorize] started. The state is that of the request, the parameters
// are those of the response, and the mode is the way they were delivered, [ResponseModeQuery],
// [ResponseModeFormPost] or [ResponseModeFragment]; [CallbackParameters] returns both for a [http.Request], and
// [CallbackFragment] for a fragment. An application which finds the state
// by the 'state' parameter uses [Client.ReadCallback] instead. An empty parameter is treated as an
// absent one, though it counts as a repetition.
//
// The caller must have got the state from where it bound it to the browser, and must delete it before this call, as
// nothing here prevents it from being used again. When clients for several issuers share a redirect URI,
// [Config.SharedRedirectURI] must be set, and [Clients.ForState] finds the client of the state.
//
// The response mode of the state decides what is accepted, not the configuration. In a signed mode, [ResponseModeJWT],
// [ResponseModeQueryJWT] or [ResponseModeFormPostJWT], only the 'response' parameter is read: the others are ignored,
// repeated ones included, and the parameters of the steps after step 7 are the claims of the JWT inside it. A response
// without it is refused, also an error, as anyone can send one.
//
// These checks are made in order, and the error is that of the first which fails:
//
//  1. The state is complete and is that of this client and issuer, else [ErrStateInvalid], and it has not expired, else
//     [ErrStateExpired]. A state without the 'openid' scope which has a nonce or a requirement of the ID Token is not
//     complete, nor is one with that scope and no nonce, unless State.NonceDisabled and [Config.DisableNonce] are both set,
//     and nor is one whose version is not that of its content, as [State] says. Then a state with a
//     DPoPThumbprint has a [Config.DPoP], else [ErrDPoPKeyMissing]; nothing has been requested at this point.
//  2. The mode is the way the response mode of the state is delivered, else [ErrResponseModeMismatch]. 'jwt' and
//     'query.jwt' are delivered in the query, and 'form_post.jwt' in a form post.
//  3. Signed modes only: there is one 'response' parameter, else [ErrParameterRepeated] when there are more and
//     [ErrResponseInvalid] when there is none.
//  4. Signed modes only: with [Config.AuthorizationEncryption] the response is decrypted, else [ErrDecryptionFailed],
//     or [ErrKeysUnavailable] when the decryption keys cannot be obtained. The metadata then has a usable algorithm and
//     keys, else [ErrMetadataUnsupported] or [ErrEndpointMissing]. The response is signed with
//     [Config.AuthorizationSigningAlg], or the algorithm selected from the metadata, by a key of the authorization
//     server, else [ErrSignatureInvalid] or [ErrKeyNotFound], or [ErrKeysUnavailable] when those keys cannot be
//     obtained. A response which cannot be decrypted or verified, and a payload which is not a JSON object, is also
//     [ErrResponseInvalid].
//  5. Signed modes only: it is not another kind of token, else [ErrClaimInvalid].
//  6. Signed modes only: the 'iss' claim is the issuer, else [ErrIssuerMismatch], also when it is absent. Then 'aud'
//     contains the client ID, 'exp' has not passed, and 'nbf', when present, is not in the future, the last two with
//     [Config.Leeway], else [ErrClaimInvalid].
//  7. Signed modes only: the claims which are parameters are strings or null, or for 'expires_in' a number, else
//     [ErrResponseInvalid]. Other claims are ignored, as are those which only another flow has.
//  8. In the other modes no protocol parameter is repeated, else [ErrParameterRepeated].
//  9. The 'state' parameter is that of the state, else [ErrStateMismatch].
//  10. The 'iss' parameter is the issuer when it is present, else [ErrIssuerMismatch], and is present when the state
//     requires it or [Config.AllowMissingIssuerParameter] is not set, else [ErrIssuerMissing].
//  11. The response is not an error, else a [ServerError] of [EndpointAuthorization].
//  12. The response has what the State.ResponseType asks for, and the rest is ignored: a code, else [ErrCodeMissing], and
//     in the other flows an ID Token, else [ErrIDTokenMissing], and a Bearer access token, else [ErrResponseInvalid].
//     That ID Token passes [Client.ValidateIDToken] with the nonce of the state, and its 'at_hash' and 'c_hash' are those
//     of the access token and of the code beside it, else [ErrClaimInvalid]. So is an 's_hash' which is not that of the
//     'state', or which is absent with [Config.RequireStateHash]. In the Implicit Flow it also meets the requirements of
//     the state as in step 14, which ends the flow.
//  13. The code is exchanged for the tokens, and is sent no more than once, except for the second method of
//     [ClientSecretTryBoth] and for a DPoP proof which the server asks to have with a nonce, RFC 9449 Section 8, when
//     the request is repeated with that nonce. With State.DPoPThumbprint the request has a proof of the key of that
//     thumbprint, which is obtained after the checks of the metadata, else the code is not sent and the error is
//     [ErrDPoPKeyMissing], [ErrKeysUnavailable] when obtaining it fails, or [ErrMetadataUnsupported] for an algorithm
//     which the metadata does not advertise. Without it there is no proof, whatever is configured. The token_type is
//     then as [Client.Refresh] says. It is not sent when the 'openid' scope was requested and the metadata has no
//     usable algorithm or keys for an ID Token, which is [ErrMetadataUnsupported] or [ErrEndpointMissing], nor with
//     [Config.IDTokenEncryption] when the decryption keys cannot be obtained, [ErrKeysUnavailable].
//  14. When the 'openid' scope was requested there is an ID Token, else [ErrIDTokenMissing], which passes
//     [Client.ValidateIDToken] with the nonce and requirements of the state, and has no nonce with
//     State.NonceDisabled. An 's_hash', when present, is that of the 'state'. In the Hybrid Flow its 'sub' is that of
//     the ID Token of step 12, if any, else [ErrClaimInvalid]. An end user who may meet a requirement by signing in
//     again is [ErrAuthenticationUnmet], as is an error response of step 11 which says so.
//
// Metadata which is not yet known is obtained before a signed response is verified, and otherwise before the code is
// sent, which can fail with [ErrDiscoveryFailed]. An error which is that and also [ErrIssuerMismatch] is about the
// discovery document, not the response.
//
// An ID Token in the response to a request without the 'openid' scope is ignored, as there is no nonce to bind it to the
// request, and Result.IDToken is nil.
//
// No result is returned with an error.
func (c *Client) Callback(ctx context.Context, state State, mode ResponseMode, parameters url.Values, opts ...CallbackOption) (*Result, error) {
	if err := c.checkCallback(state, mode, opts); err != nil {
		return nil, err
	}

	// Nothing outside the signed response is used from here on.
	if state.ResponseMode.signed() {
		var err error

		if parameters, err = c.openAuthorizationResponse(ctx, state.ResponseMode, parameters); err != nil {
			return nil, err
		}
	}

	return c.finishCallback(ctx, state, parameters)
}

func (c *Client) checkCallback(state State, mode ResponseMode, opts []CallbackOption) error {
	options := &callbackOptions{}

	for _, opt := range opts {
		if err := opt(options); err != nil {
			return err
		}
	}

	if err := c.checkState(state); err != nil {
		return err
	}

	// This needs nothing of the server, so a state which cannot be completed is refused before anything is requested.
	if err := c.checkDPoPConfigured(state.DPoPThumbprint); err != nil {
		return err
	}

	// OpenID Connect Core 1.0 Section 3.1.2.5: the response must have come in the response mode of the request.
	// OAuth 2.0 Multiple Response Types 1.0 Section 2.1: a response is only accepted by the response mode of the
	// request.
	if mode != state.ResponseMode.delivery() {
		return ErrResponseModeMismatch
	}

	return nil
}

func (c *Client) finishCallback(ctx context.Context, state State, parameters url.Values) (*Result, error) {
	answer, err := c.checkResponse(state, parameters)
	if err != nil {
		return nil, err
	}

	// The code is not sent when what is beside it shows that it is not that of this request.
	first, err := c.validateAnswer(ctx, state, answer)
	if err != nil {
		return nil, err
	}

	if !state.flow().code {
		result := c.newResult(state, answer.token)
		result.setSignIn(state, first)
		result.SessionState = answer.sessionState

		return result, nil
	}

	token, idToken, err := c.exchangeCode(ctx, state, answer.code)
	if err != nil {
		return nil, err
	}

	result := c.newResult(state, token)
	result.AuthorizationToken = answer.token

	if !requestedOpenID(state) {
		return result, nil
	}

	// OpenID Connect Core 1.0 Section 3.1.3.3: a token response of an OpenID Connect login must have an ID Token.
	if idToken == "" {
		return nil, fmt.Errorf("%w: the token response has none", ErrIDTokenMissing)
	}

	// ASVS v5.0.0-10.5.1: the ID Token must have the nonce of the request, or none when the request had none.
	validation := state.requirements().idTokenOptions(IDTokenOptions{
		Nonce: state.Nonce, SkipNonce: state.NonceDisabled, noNonce: state.NonceDisabled, AccessToken: token.AccessToken, State: state.State, direct: true,
	}, state.CreatedAt)

	validated, err := c.ValidateIDToken(ctx, idToken, validation)
	if err != nil {
		return nil, err
	}

	// OpenID Connect Core 1.0 Section 3.3.3.6. Both have the issuer of the configuration.
	if first != nil && first.Claims.Subject() != validated.Claims.Subject() {
		return nil, refusedIDToken(claimError(ClaimSubject, "is not that of the id token of the authorization response"))
	}

	result.setSignIn(state, validated)
	result.SessionState = answer.sessionState

	return result, nil
}

func (c *Client) newResult(state State, token *Token) *Result {
	result := &Result{
		Issuer:    c.config.Issuer,
		ClientID:  c.config.ClientID,
		Scopes:    slices.Clone(state.Scopes),
		Resources: slices.Clone(state.Resources),

		RequestedClaims: state.RequestedClaims.clone(),
	}

	if token != nil {
		result.Token = *token
		result.GrantedScopes = slices.Clone(token.Scopes)
		result.GrantedAuthorizationDetails = slices.Clone(token.AuthorizationDetails)
	}

	result.setVersion()

	return result
}

func (r *Result) setSignIn(state State, idToken *IDToken) {
	r.IDToken, r.Nonce = idToken, state.Nonce
	r.setAuthentication(state.RequiredACR)
}

func authTime(claims Claims) *int64 {
	authenticated, ok := claims.Time(ClaimAuthTime)
	if !ok {
		return nil
	}

	seconds := authenticated.Unix()

	return &seconds
}

func requestedOpenID(state State) bool {
	return hasOpenID(state.Scopes)
}

func hasOpenID(scopes []string) bool {
	return slices.Contains(splitScopes(scopes), ScopeOpenID)
}

func hasIDTokenRequirement(state State) bool {
	return state.Nonce != "" || state.NonceDisabled || state.requirements().any()
}

func (c *Client) checkState(state State) error {
	var reason string

	switch {
	case state.Version != state.formatVersion():
		reason = reasonVersion
	// ASVS v5.0.0-10.1.2: a response is only accepted for a request of this client to this server, until it expires.
	// RFC 9700 Section 4.4.2, OAuth 2.1 Section 2.3.4: a response is only processed for the issuer which the request
	// was sent to.
	case state.Issuer != c.config.Issuer:
		reason = reasonIssuer
	case state.ClientID != c.config.ClientID:
		reason = reasonClient
	case !state.requirements().valid():
		reason = reasonMaxAge
	case state.flow() == flow{}:
		reason = "the response type is not supported"
	case !state.hasValues():
		reason = reasonValue
	case state.CreatedAt.IsZero() || state.ExpiresAt.IsZero():
		// A zero creation time would disable the check of the 'auth_time' claim.
		reason = reasonTime
	case !c.validNonce(state):
		reason = "the nonce is missing, or is disabled in only one of the state and the configuration"
	case !requestedOpenID(state) && (hasIDTokenRequirement(state) || !state.flow().codeOnly()):
		// The scopes have been lost, and with them the validation of the ID Token.
		reason = reasonNoOpenID
	case !c.config.Clock().Before(state.ExpiresAt):
		return ErrStateExpired
	default:
		return nil
	}

	return fmt.Errorf("%w: %s", ErrStateInvalid, reason)
}

func (c *Client) validNonce(state State) bool {
	// ASVS v5.0.0-10.5.1: a login has no nonce only when it began without one, and the configuration still says so.
	if state.NonceDisabled {
		return state.Nonce == "" && c.config.DisableNonce && state.flow().codeOnly()
	}

	return state.Nonce != "" || !requestedOpenID(state)
}

func (c *Client) requiresIssuer() bool {
	return !c.config.AllowMissingIssuerParameter || c.config.SharedRedirectURI
}

func checkSingleParameters(parameters url.Values) error {
	// ASVS v5.0.0-15.3.7: a repeated parameter is refused, and not chosen from.
	for _, name := range singleParameters {
		// OAuth 2.0 Section 3.1, OAuth 2.1 Section 3.1: a repeated parameter is refused.
		if len(parameters[name]) > 1 {
			return fmt.Errorf("%w: %s", ErrParameterRepeated, name)
		}
	}

	return nil
}

func (c *Client) checkResponse(state State, parameters url.Values) (answer authorizationAnswer, err error) {
	if err = cmp.Or(checkSingleParameters(parameters), checkAnswerParameters(state, parameters)); err != nil {
		return answer, err
	}

	// ASVS v5.0.0-10.2.1: the 'state' is always checked, before the code is sent.
	// OpenID Connect Core 1.0 Section 3.1.2.7: the state of the response must be that of the request.
	// OAuth 2.0 Section 10.12, OAuth 2.1 Section 2.3.3: the 'state' must be that of the request.
	if subtle.ConstantTimeCompare([]byte(parameters.Get(paramState)), []byte(state.State)) != 1 {
		return answer, ErrStateMismatch
	}

	// RFC 9207 Section 2.4 applies this to error responses too.
	// ASVS v5.0.0-10.2.2: the 'iss' parameter is required by default and always checked, against a mix-up attack.
	switch issuer := parameters.Get(paramIssuer); {
	case issuer == "" && (state.IssuerRequired || c.requiresIssuer()):
		return answer, ErrIssuerMissing
	// RFC 9700 Section 4.4.2.1, OAuth 2.1 Section 7.15.1: a response of another issuer ends the flow.
	case issuer != "" && issuer != c.config.Issuer:
		return answer, ErrIssuerMismatch
	}

	// OpenID Connect Core 1.0 Section 3.1.2.6: an error response is returned as an error, after its state was checked.
	// OAuth 2.0 Section 4.1.2.1, OAuth 2.1 Section 4.1.2.1: an error response ends the flow, and no code is sent.
	if parameters.Get(paramError) != "" {
		serverError := &ServerError{
			Endpoint:    EndpointAuthorization,
			Code:        SanitizeServerText(parameters.Get(paramError)),
			Description: SanitizeServerText(parameters.Get(paramErrorDescription)),
			URI:         SanitizeServerText(parameters.Get(paramErrorURI)),
			Hint:        SanitizeServerText(parameters.Get(paramErrorHint)),
		}

		if requestedOpenID(state) {
			// OpenID Connect Session Management 1.0 Section 2: an error response should have a session state too, which
			// is read.
			serverError.SessionState = readSessionState(parameters)
		}

		return answer, serverError
	}

	return c.readAnswer(state, parameters)
}

func (c *Client) exchangeCode(ctx context.Context, state State, code string) (token *Token, idToken string, err error) {
	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, "", err
	}

	// The code is not spent when the ID Token which it would give could not be validated.
	if requestedOpenID(state) {
		if err = cmp.Or(resolved.idTokenAlgErr, c.checkIDTokenEncryption(resolved.metadata), resolved.idTokenKeysErr); err != nil {
			return nil, "", err
		}
	}

	if resolved.endpoint(EndpointToken) == "" {
		return nil, "", fmt.Errorf("%w: there is no token endpoint", ErrEndpointMissing)
	}

	// A code can be used once, so the key of its proof and the keys which read the response to it are obtained first.
	key, err := c.storedKey(ctx, resolved, state.DPoPThumbprint)
	if err != nil {
		return nil, "", err
	}

	if requestedOpenID(state) {
		if err = c.prepareDecryption(ctx, c.config.IDTokenEncryption); err != nil {
			return nil, "", err
		}
	}

	// ASVS v5.0.0-10.4.6: the code is only sent with the code verifier of the request.
	// OpenID Connect Core 1.0 Section 3.1.3.1: the code is exchanged with the 'authorization_code' grant.
	form := url.Values{
		paramGrantType: {grantTypeAuthorizationCode},
		paramCode:      {code},
		// OAuth 2.0 Section 4.1.3: the redirect URI is exactly that of the authorization request.
		paramRedirectURI: {state.RedirectURI},
		// RFC 7636 Section 4.5, OAuth 2.1 Section 4.1.3: the code verifier of the request is sent with the code.
		paramCodeVerifier: {state.CodeVerifier},
	}

	if len(state.Resources) > 0 {
		form[paramResource] = slices.Clone(state.Resources)
	}

	return c.requestToken(ctx, resolved, form, state.Scopes, key)
}

// CallbackParameters returns the parameters of an authorization response and the response mode which delivered them, for
// [Client.Callback]. A GET has the query response mode, and only its query is read. A POST has the form post response
// mode, also for a signed response mode; its content type must be 'application/x-www-form-urlencoded', and only its
// body is read, which may be at most 64 KiB, else [ErrResponseTooLarge]. Any other method, content type or a response
// which cannot be read or parsed is [ErrResponseInvalid].
//
// The body of a POST is read here, so nothing must have read it before. A framework which has already parsed the body
// leaves nothing to read, and the caller must then give its parameters to [Client.Callback] itself, without those of the
// query.
func CallbackParameters(r *http.Request) (ResponseMode, url.Values, error) {
	// ASVS v5.0.0-15.3.7: the query and the body are never merged.
	switch r.Method {
	case http.MethodGet:
		return parseCallback(ResponseModeQuery, r.URL.RawQuery)
	// OAuth 2.0 Form Post Response Mode 1.0 Section 2: the parameters are read from the body of a POST.
	case http.MethodPost:
		body, err := readFormPost(r)
		if err != nil {
			return "", nil, err
		}

		return parseCallback(ResponseModeFormPost, body)
	default:
		return "", nil, fmt.Errorf("%w: the method of the authorization response must be GET or POST", ErrResponseInvalid)
	}
}

// CallbackFragment returns the parameters of an authorization response which was delivered in the fragment of the redirect
// URI, and [ResponseModeFragment], for [Client.Callback] or [Client.ReadCallbackValues]. The fragment is as the browser has
// it, 'location.hash' in a script: still encoded, with or without the '#' before it. One which is larger than 64 KiB is
// [ErrResponseTooLarge], and one which cannot be parsed, or is a whole URL, is [ErrResponseInvalid].
//
// The browser does not send a fragment, so a page of the application at the redirect URI does, see "Responses in the
// fragment" in the package documentation.
func CallbackFragment(fragment string) (ResponseMode, url.Values, error) {
	if int64(len(fragment)) > limitCallback {
		return "", nil, fmt.Errorf("%w: the limit is %d bytes", ErrResponseTooLarge, limitCallback)
	}

	fragment = strings.TrimPrefix(fragment, "#")

	// A fragment cannot have another, so this is a URL, whose first parameter would be lost.
	if strings.Contains(fragment, "#") {
		return "", nil, fmt.Errorf("%w: the fragment has a '#'", ErrResponseInvalid)
	}

	// OpenID Connect Core 1.0 Section 3.2.2.7: the parameters are read from the fragment which the browser passed on.
	return parseCallback(ResponseModeFragment, fragment)
}

func readFormPost(r *http.Request) (string, error) {
	// OAuth 2.0 Form Post Response Mode 1.0 Section 2: the body must have the encoding of a form.
	if !isForm(r) {
		return "", fmt.Errorf("%w: the content type of the authorization response must be %s", ErrResponseInvalid, contentTypeForm)
	}

	body, err := readFormBody(r)
	if err != nil {
		return "", fmt.Errorf("%w: the authorization response cannot be read: %w", ErrResponseInvalid, err)
	}

	if int64(len(body)) > limitCallback {
		return "", fmt.Errorf("%w: the limit is %d bytes", ErrResponseTooLarge, limitCallback)
	}

	return string(body), nil
}

func isForm(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get(headerContentType))

	return err == nil && mediaType == contentTypeForm
}

func readFormBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, limitCallback+1))
	if err != nil {
		return nil, &redactedError{err: err}
	}

	return body, nil
}

func parseCallback(mode ResponseMode, encoded string) (ResponseMode, url.Values, error) {
	// RFC 9207 Section 2.4: the 'iss' parameter is decoded before it is compared.
	parameters, err := url.ParseQuery(encoded)
	if err != nil {
		// The error is not included as it may quote a parameter.
		return "", nil, fmt.Errorf("%w: the authorization response cannot be parsed", ErrResponseInvalid)
	}

	return mode, parameters, nil
}
