// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

var (
	// ErrConfigInvalid is returned when the client configuration is invalid.
	ErrConfigInvalid = errors.New("the client configuration is invalid")

	// ErrOptionInvalid is returned when an option is invalid or cannot be used with the request.
	ErrOptionInvalid = errors.New("the option is invalid")

	// ErrIdentifierInvalid is returned by [DiscoverIssuer] when what the end user typed is not an identifier.
	ErrIdentifierInvalid = errors.New("the identifier is invalid")

	// ErrDiscoveryFailed is returned when the authorization server metadata, or an issuer, cannot be discovered.
	ErrDiscoveryFailed = errors.New("the discovery of the authorization server metadata failed")

	// ErrMetadataUnsupported is returned when the authorization server metadata does not support what is required.
	ErrMetadataUnsupported = errors.New("the authorization server metadata does not support the requirement")

	// ErrEndpointMissing is returned when a required endpoint is not known.
	ErrEndpointMissing = errors.New("the endpoint is missing")

	// ErrURLInsecure is returned when a URL does not use a secure scheme.
	ErrURLInsecure = errors.New("the url is not secure")

	// ErrRedirectRefused is returned when a HTTP redirect is not followed.
	ErrRedirectRefused = errors.New("the redirect was refused")

	// ErrResponseInvalid is returned when a response from the server is invalid.
	ErrResponseInvalid = errors.New("the response is invalid")

	// ErrResponseTooLarge is returned when a successful response from the server, or the body of a callback, logout
	// or login initiation request, exceeds the size limit.
	ErrResponseTooLarge = errors.New("the response is too large")

	// ErrStateInvalid is returned when the flow state, or the [LogoutState] of a logout, is invalid.
	ErrStateInvalid = errors.New("the state is invalid")

	// ErrStateExpired is returned when the flow state, or the [LogoutState] of a logout, has expired.
	ErrStateExpired = errors.New("the state has expired")

	// ErrStateMismatch is returned when the state of the authorization response does not match the flow state, or that of
	// the return from a logout does not match its [LogoutState].
	ErrStateMismatch = errors.New("the state does not match")

	// ErrResponseModeMismatch is returned when the authorization response was not delivered using the expected response
	// mode.
	ErrResponseModeMismatch = errors.New("the response mode does not match")

	// ErrParameterRepeated is returned when a response parameter is included more than once.
	ErrParameterRepeated = errors.New("a parameter is repeated")

	// ErrIssuerMismatch is returned when an issuer is not the expected issuer. It is that of an authorization response,
	// unless the error is also [ErrDiscoveryFailed], when it is that of the discovery document.
	ErrIssuerMismatch = errors.New("the issuer does not match")

	// ErrIssuerMissing is returned when a required issuer is absent. For a server which does not send the 'iss' parameter
	// see [Config.AllowMissingIssuerParameter].
	ErrIssuerMissing = errors.New("the issuer is missing")

	// ErrCodeMissing is returned when the authorization response has no authorization code.
	ErrCodeMissing = errors.New("the authorization code is missing")

	// ErrIDTokenMissing is returned when a response has no ID Token but one is required, as by [Client.Callback] and the
	// device authorization flow, and when a result without one is given to [Client.UserInfo].
	ErrIDTokenMissing = errors.New("the id token is missing")

	// ErrSignatureInvalid is returned when the signature of a token cannot be verified. The token is an ID Token, a Logout
	// Token, or a signed authorization, UserInfo or introspection response.
	ErrSignatureInvalid = errors.New("the token signature is invalid")

	// ErrKeyNotFound is returned when the authorization server has no key for what is needed of it: none which may have
	// signed a token, or none which can encrypt a request object.
	ErrKeyNotFound = errors.New("the key of the authorization server was not found")

	// ErrKeysUnavailable is returned when keys which are needed cannot be obtained: the keys of the authorization server,
	// the decryption keys, or a DPoP key, whose [DPoPKeys] failed. The message of the error says which. It says nothing
	// about a token or a stored login, so trying again later may help.
	ErrKeysUnavailable = errors.New("a key could not be obtained")

	// ErrDecryptionFailed is returned when a token or response which must be encrypted is not a compact JWE with exactly
	// the configured algorithms, or cannot be decrypted with any of the decryption keys. It never says why.
	ErrDecryptionFailed = errors.New("the token could not be decrypted")

	// ErrClaimInvalid is returned when a claim of a token is invalid.
	ErrClaimInvalid = errors.New("a token claim is invalid")

	// ErrAuthenticationUnmet is returned when the authentication of the end user does not meet what was required of it, so
	// that asking them to sign in again may help. It is also [ErrACRUnmet] or [ErrAuthenticationTooOld] when the ID Token
	// shows that, which is then [ErrClaimInvalid] too, and is a [ServerError] when the server says so with the error
	// 'unmet_authentication_requirements' or 'insufficient_user_authentication'. A caller which asks again must limit how often, as the outcome may be the same.
	ErrAuthenticationUnmet = errors.New("the authentication does not meet the requirements")

	// ErrACRUnmet is the [ErrAuthenticationUnmet] of an ID Token whose 'acr' claim is not one of those required.
	ErrACRUnmet = errors.New("the authentication context class is not one of those required")

	// ErrAuthenticationTooOld is the [ErrAuthenticationUnmet] of an ID Token whose 'auth_time' claim is before the earliest
	// which is accepted, by [WithMaxAge] or because [PromptLogin] asked for a new login. A token without a claim which
	// is required is only [ErrClaimInvalid], as the server had to include it.
	ErrAuthenticationTooOld = errors.New("the authentication is too old")

	// ErrAuthenticationChanged is returned when a refresh returns an ID Token which is not of the original authentication:
	// its issuer, subject, audience, authentication time or nonce is another, or its 'acr' is not one of those required. It
	// is also [ErrClaimInvalid]. The end user has to sign in again, and the stored [Result] must not be used any more.
	ErrAuthenticationChanged = errors.New("the authentication is not the original one")

	// ErrUserInfoSubjectMismatch is returned when the subject of a UserInfo response is not the subject of the ID Token.
	ErrUserInfoSubjectMismatch = errors.New("the userinfo subject does not match the id token subject")

	// ErrResultInvalid is returned when a result cannot be used for the operation.
	ErrResultInvalid = errors.New("the result is invalid")

	// ErrRefreshTokenMissing is returned when a refresh is required and there is no refresh token.
	ErrRefreshTokenMissing = errors.New("the refresh token is missing")

	// ErrDPoPKeyMissing is returned when there is no DPoP key for what is needed: no keys are configured, the key is
	// nil, or it is not the one which was asked for, also when an opaque signer has changed its key. It is also
	// returned for a token of type 'DPoP' which does not name its key, see [NewHTTPClient]. A failure to obtain the key is
	// [ErrKeysUnavailable] instead.
	ErrDPoPKeyMissing = errors.New("the dpop key is missing")

	// ErrLoginInitiationInvalid is returned when a request to start a login, which [LoginInitiationFromRequest] and
	// [LoginInitiationFromValues] read, is refused.
	ErrLoginInitiationInvalid = errors.New("the login initiation is invalid")

	// ErrFrontChannelLogoutInvalid is returned when a front-channel logout request, which [FrontChannelLogoutFromRequest]
	// and [FrontChannelLogoutFromValues] read, is refused.
	ErrFrontChannelLogoutInvalid = errors.New("the front-channel logout is invalid")

	// ErrSessionStateInvalid is returned by [Client.SessionCheck] for a session state which is empty or cannot be one.
	ErrSessionStateInvalid = errors.New("the session state is missing or invalid")

	// ErrLogoutTokenInvalid is returned when a Logout Token, or the request which should have one, is refused. Sending it
	// again would not help, so the server is answered with status 400, and with 503 for every other error of
	// [Client.BackChannelLogout], such as that of a key which is not known yet or of a decryption which failed.
	ErrLogoutTokenInvalid = errors.New("the logout token is invalid")

	// ErrDeviceInvalid is returned when a device authorization cannot be used.
	ErrDeviceInvalid = errors.New("the device authorization is invalid")

	// ErrDeviceExpired is returned when a device authorization has expired.
	ErrDeviceExpired = errors.New("the device authorization has expired")

	// ErrDeviceDenied is returned when the end user or the authorization server denied a device authorization.
	ErrDeviceDenied = errors.New("the device authorization was denied")
)

var errFlightAborted = errors.New("the shared work did not complete")

var errAuthorizationDetail = errors.New("an authorization detail must be a json object with a type")

var errClaimsEncoding = fmt.Errorf("%w: the required acr cannot be encoded in the %s parameter", ErrOptionInvalid, paramClaims)

var errUndecryptable error = undecryptableError{}

var errUnnamedKey error = unnamedKeyError{}

// Endpoint identifies the endpoint an error relates to.
type Endpoint string

const (
	// EndpointDiscovery is the metadata discovery endpoint.
	EndpointDiscovery Endpoint = "discovery"

	// EndpointWebFinger is the WebFinger endpoint of a host which end users type.
	EndpointWebFinger Endpoint = "webfinger"

	// EndpointJWKS is the JSON Web Key Set endpoint.
	EndpointJWKS Endpoint = "jwks"

	// EndpointAuthorization is the authorization endpoint.
	EndpointAuthorization Endpoint = "authorization"

	// EndpointPAR is the pushed authorization request endpoint.
	EndpointPAR Endpoint = "pushed_authorization_request"

	// EndpointToken is the token endpoint.
	EndpointToken Endpoint = "token"

	// EndpointUserInfo is the UserInfo endpoint.
	EndpointUserInfo Endpoint = "userinfo"

	// EndpointDeviceAuthorization is the device authorization endpoint.
	EndpointDeviceAuthorization Endpoint = "device_authorization"

	// EndpointRevocation is the revocation endpoint.
	EndpointRevocation Endpoint = "revocation"

	// EndpointIntrospection is the introspection endpoint.
	EndpointIntrospection Endpoint = "introspection"

	// EndpointEndSession is the end session endpoint, which the browser of the end user is sent to.
	EndpointEndSession Endpoint = "end_session"

	// EndpointRegistration is the client registration endpoint.
	EndpointRegistration Endpoint = "registration"
)

// ServerError is an error response returned by the authorization server.
type ServerError struct {
	// Endpoint is the endpoint which returned the error.
	Endpoint Endpoint

	// StatusCode is the HTTP status code, or 0 for an authorization response.
	StatusCode int

	// Code is the sanitized 'error' value.
	Code string

	// Description is the sanitized 'error_description' value.
	Description string

	// URI is the sanitized 'error_uri' value.
	URI string

	// Hint is the sanitized 'error_hint' value.
	Hint string

	// SessionState is the 'session_state' parameter of an authorization response which is an error, the login state of the
	// browser at the server, for [Client.SessionCheck]: a page can watch for someone who signs in there. It is empty when the
	// server sent none, or one which cannot be used, and without the 'openid' scope. The message of the error does not have it.
	SessionState string

	// StepUp is what the UserInfo endpoint requires of the authentication of the end user, when the Code is
	// 'insufficient_user_authentication' and the response says it as [ReadStepUpChallenge] describes. It is for [WithStepUp].
	StepUp *StepUpChallenge
}

// Error implements the error interface.
func (e *ServerError) Error() (message string) {
	builder := &strings.Builder{}

	builder.WriteString("the " + string(e.Endpoint) + " endpoint returned an error response")

	if e.StatusCode != 0 {
		builder.WriteString(" with status code " + strconv.Itoa(e.StatusCode))
	}

	separator := ": "

	for _, field := range []struct{ name, value string }{
		{"error", e.Code},
		{"description", e.Description},
		{"uri", e.URI},
		{"hint", e.Hint},
	} {
		if field.value == "" {
			continue
		}

		builder.WriteString(separator + field.name + " '" + field.value + "'")

		separator = ", "
	}

	return builder.String()
}

// Is reports whether the error is [ErrAuthenticationUnmet], which those of the codes 'unmet_authentication_requirements' and
// 'insufficient_user_authentication' are.
func (e *ServerError) Is(target error) bool {
	// OpenID Connect Core Error Code unmet_authentication_requirements Section 1: the code is reported as an
	// authentication which did not meet the request.
	return target == ErrAuthenticationUnmet &&
		(e.Code == errorUnmetAuthenticationRequirements || e.Code == errorInsufficientUserAuthentication)
}

type unmetError struct {
	err, reason error
}

// Error implements the error interface.
func (e *unmetError) Error() string {
	return e.err.Error()
}

// Unwrap returns the errors which this is.
func (e *unmetError) Unwrap() []error {
	return []error{e.err, e.reason, ErrAuthenticationUnmet}
}

// SanitizeServerText makes text supplied by a server safe to include in errors and logs. It removes control and format
// characters, which include those that change the direction of text, and line and paragraph separators. It truncates the
// result to 256 runes, appending '...' when it does.
func SanitizeServerText(value string) (sanitized string) {
	// ASVS v5.0.0-16.4.1: text of a server cannot forge a line of a log.
	// OAuth 2.0 Section 10.14, OAuth 2.1 Section 7.12: text which was received is sanitized.
	sanitized = strings.Map(func(r rune) rune {
		if isUnsafeRune(r) {
			return -1
		}

		return r
	}, value)

	var count int

	for i := range sanitized {
		if count == maxServerTextRunes {
			return sanitized[:i] + "..."
		}

		count++
	}

	return sanitized
}

func isUnsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}
