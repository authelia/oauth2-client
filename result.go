// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
)

func formatVersion(features ...bool) int {
	version := 1

	for i, has := range features {
		if has {
			version += 1 << i
		}
	}

	return version
}

// Result is the outcome of an authorization. The caller may store it and use it in another process, so its JSON form is
// stable.
//
// Warning: a Result marshals its secrets and the claims of the end user to JSON, so that it can be stored. It is redacted
// when it is formatted or is itself the value which is logged, but a struct, slice or map which has one must not be logged
// with a JSON handler.
type Result struct {
	// Version is the version of this format, which is that of the content: 1, plus 1 when Token has a DPoPThumbprint, plus 2
	// with a RequiredACR. A result with another is refused, so a release which does not know one of them, or a result which
	// has lost it, does not go on without it.
	Version int `json:"version"`

	// Issuer is the issuer identifier of the authorization server which issued the tokens.
	Issuer string `json:"issuer"`

	// ClientID is the identifier of the client which the tokens were issued to.
	ClientID string `json:"client_id"`

	// Token is the tokens. It is empty after an Implicit Flow with [ImplicitIDToken].
	Token Token `json:"token"`

	// AuthorizationToken is the access token which the authorization endpoint returned beside the code, in the Hybrid Flow
	// with [HybridCodeToken] or [HybridCodeIDTokenToken], and is nil otherwise. It is another than Token, or the same. No
	// method uses it, and a refresh does not renew it, so the result of one has none.
	AuthorizationToken *Token `json:"authorization_token,omitempty"`

	// IDToken is the validated ID Token, which is nil unless the 'openid' scope was requested. It is also nil for a result
	// of [Client.ResultFromRefreshToken] until a refresh returns one.
	IDToken *IDToken `json:"id_token,omitempty"`

	// Nonce is the nonce of the authorization request, which is empty when there was none or it is not known.
	Nonce string `json:"nonce,omitempty"`

	// SessionState is the 'session_state' parameter of the authorization response, the login state of the end user at the
	// server, for [Client.SessionCheck]. A refresh does not change it. It is empty when the server sent none, or one which
	// cannot be used, and without the 'openid' scope.
	SessionState string `json:"session_state,omitempty"`

	// AuthTime is the 'auth_time' claim of the ID Token, when the end user was originally authenticated, in seconds since
	// the Unix epoch. It can be long before the sign-in at the application, when the server had a session.
	//
	// It is nil when the claim is absent, which a server may do unless [WithMaxAge] or an Essential Claim asks for it. The
	// time is then unknown: do not take the time of the callback for it without accepting that the end user may have been
	// authenticated long before. It is also nil for a claim which is not a number, with [Config.AllowInvalidAuthTime].
	AuthTime *int64 `json:"auth_time,omitempty"`

	// ACR is the 'acr' claim of the ID Token of the original authentication, the authentication context class which it
	// satisfied. A refresh does not change it, as it is no new authentication. It is empty when the claim is absent.
	ACR string `json:"acr,omitempty"`

	// AMR is the 'amr' claim of the ID Token of the original authentication, the methods which it used, as [Claims.AMR]
	// returns it. A refresh does not change it. It is nil when the claim is absent or malformed.
	AMR []string `json:"amr,omitzero"`

	// RequiredACR are the Authentication Context Class References one of which was required, which an ID Token of a refresh
	// must not contradict. It is empty when there was no requirement.
	RequiredACR []string `json:"required_acr,omitempty"`

	// Scopes are the scopes which were requested. Those which were granted are in Token.Scopes.
	Scopes []string `json:"scopes,omitempty"`

	// RequestedClaims are the claims which the 'claims' parameter of the login requested, for [Result.ClaimLocations].
	RequestedClaims RequestedClaims `json:"requested_claims,omitzero"`

	// GrantedScopes are the scopes of the original grant, which a refresh without [WithScopes] asks for. It is
	// empty when none was granted, and nil when that is not known.
	GrantedScopes []string `json:"granted_scopes,omitzero"`

	// Resources are the resource indicators which were requested.
	Resources []string `json:"resources,omitempty"`

	// GrantedAuthorizationDetails are the authorization details of the original grant, from which
	// [WithAuthorizationDetails] chooses. Those of the access token are in Token.AuthorizationDetails. It is empty
	// when none was granted, and nil when the server did not say.
	GrantedAuthorizationDetails []AuthorizationDetail `json:"granted_authorization_details,omitzero"`
}

// Format implements [fmt.Formatter], writing the output of [Result.String] for every verb, so that no verb prints the
// tokens, nonce or claims.
func (r Result) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, r.String())
}

// LogValue implements [slog.LogValuer] with the output of [Result.String]. A JSON handler would otherwise write every
// field.
func (r Result) LogValue() slog.Value {
	return slog.StringValue(r.String())
}

// String implements [fmt.Stringer]. It has only the issuer, client ID, requested and granted scopes and what
// [Token.String] and [IDToken.String] have, so that it is safe to log.
func (r Result) String() string {
	idToken := noValue
	if r.IDToken != nil {
		idToken = r.IDToken.String()
	}

	return "Result{issuer: " + SanitizeServerText(r.Issuer) + ", client_id: " + SanitizeServerText(r.ClientID) +
		", scopes: [" + SanitizeServerText(strings.Join(r.Scopes, " ")) + "]" +
		", granted_scopes: [" + SanitizeServerText(strings.Join(r.GrantedScopes, " ")) + "]" +
		", token: " + r.Token.String() + ", id_token: " + idToken + "}"
}

// GoString implements [fmt.GoStringer] with the output of [Result.String].
func (r Result) GoString() string {
	return r.String()
}

func (r *Result) clone() *Result {
	if r == nil {
		return nil
	}

	cloned := *r
	cloned.Token = *r.Token.clone()
	cloned.AuthorizationToken = r.AuthorizationToken.clone()
	cloned.IDToken = r.IDToken.clone()
	cloned.AuthTime = clonePointer(r.AuthTime)
	cloned.AMR = slices.Clone(r.AMR)
	cloned.RequiredACR = slices.Clone(r.RequiredACR)
	cloned.RequestedClaims = r.RequestedClaims.clone()
	cloned.GrantedAuthorizationDetails = slices.Clone(r.GrantedAuthorizationDetails)
	cloned.Scopes = slices.Clone(r.Scopes)
	cloned.GrantedScopes = slices.Clone(r.GrantedScopes)
	cloned.Resources = slices.Clone(r.Resources)

	return &cloned
}

func clonePointer[T any](value *T) *T {
	if value == nil {
		return nil
	}

	cloned := *value

	return &cloned
}

func (r *Result) setAuthentication(requiredACR []string) {
	claims := r.IDToken.Claims

	r.AuthTime, r.ACR, r.AMR = authTime(claims), claims.ACR(), claims.AMR()
	r.RequiredACR = slices.Clone(requiredACR)
	r.setVersion()
}

func (r Result) formatVersion() int {
	return formatVersion(r.Token.DPoPThumbprint != "", len(r.RequiredACR) > 0)
}

func (r *Result) setVersion() {
	r.Version = r.formatVersion()
}

func (c *Client) checkResult(result *Result) error {
	var reason string

	switch {
	case result == nil:
		reason = reasonNone
	case result.Token.DPoPThumbprint == "" && strings.EqualFold(result.Token.TokenType, tokenTypeDPoP):
		// This is before the version, which such a result may have too, to say what is missing.
		reason = "the dpop thumbprint of its token is missing"
	case result.Version != result.formatVersion():
		reason = reasonVersion
	// ASVS v5.0.0-10.1.1: a token is only sent to the server which issued it.
	// OAuth 2.0 Section 10.4, OAuth 2.1 Section 4.3: a refresh token is only sent to the server which issued it.
	case result.Issuer != c.config.Issuer:
		reason = reasonIssuer
	case result.ClientID != c.config.ClientID:
		reason = reasonClient
	default:
		return nil
	}

	return fmt.Errorf("%w: %s", ErrResultInvalid, reason)
}
