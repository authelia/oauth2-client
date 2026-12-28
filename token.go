// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Token is the tokens issued by the token endpoint.
//
// Warning: a Token marshals its secrets to JSON, so that it can be stored. It is redacted when it is formatted or is
// itself the value which is logged, but a struct, slice or map which has one must not be logged with a JSON handler.
type Token struct {
	// AccessToken is the access token.
	AccessToken string `json:"access_token"`

	// TokenType is the type of the access token, which is 'Bearer' or 'DPoP', in any case.
	TokenType string `json:"token_type"`

	// RefreshToken is the refresh token, which may be empty.
	RefreshToken string `json:"refresh_token,omitempty"`

	// Expiry is when the access token expires. It is zero when unknown.
	Expiry time.Time `json:"expiry,omitzero"`

	// RefreshTokenExpiry is when the refresh token expires unless it is used before, the 'refresh_token_timeout' of the
	// response. AuthorizationExpiry is when the authorization of the end user ends, so that only a new login helps, its
	// 'authorization_expires_in'. They are defined by draft-ietf-oauth-refresh-token-expiration-03, and may change with it.
	//
	// Each is zero when the server did not say, which does not mean that there is no limit. A server may end either
	// earlier, so a failed refresh must be handled whatever they are. This package does not act on them: they let an
	// application ask for a new login in time. After a refresh see [Client.Refresh].
	RefreshTokenExpiry  time.Time `json:"refresh_token_expiry,omitzero"`
	AuthorizationExpiry time.Time `json:"authorization_expiry,omitzero"`

	// Scopes are the scopes which were granted. It is empty when none was, and nil when that is not known. A string is split
	// on spaces, as RFC 6749 Section 3.3 delimits it, so a server which uses commas, as GitHub does, gives one element.
	Scopes []string `json:"scopes,omitzero"`

	// AuthorizationDetails are the authorization details which the access token has, RFC 9396 Section 7. They may differ from
	// what was requested: the end user may have granted less, and the server may have added to them, such as the accounts
	// which the end user chose. It is empty when there are none, and nil when the server did not say.
	AuthorizationDetails []AuthorizationDetail `json:"authorization_details,omitzero"`

	// Extra are the members of the response which the library does not know.
	Extra map[string]any `json:"extra,omitempty"`

	// DPoPThumbprint is the [DPoPKey.Thumbprint] of the key with whose proof the tokens were requested, DPoP of RFC 9449,
	// and is empty for tokens which were requested without one. The access token is bound to the key when TokenType is
	// 'DPoP', and the refresh token may be bound to it even when TokenType is 'Bearer', see [Config.AllowUnboundTokens]. So
	// a refresh always uses that key. It is not a secret.
	//
	// An application which stores a token by its parts must store this too. A [Result] whose token has the type 'DPoP' and
	// no thumbprint is [ErrResultInvalid].
	DPoPThumbprint string `json:"dpop_thumbprint,omitempty"`
}

func (t *Token) clone() *Token {
	if t == nil {
		return nil
	}

	cloned := *t
	cloned.Scopes = slices.Clone(t.Scopes)
	cloned.AuthorizationDetails = slices.Clone(t.AuthorizationDetails)
	cloned.Extra, _ = cloneValue(t.Extra).(map[string]any)

	return &cloned
}

// Format implements [fmt.Formatter], writing the output of [Token.String] for every verb, so that no verb prints the
// tokens or the Extra members.
func (t Token) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, t.String())
}

// LogValue implements [slog.LogValuer] with the output of [Token.String]. A JSON handler would otherwise write every
// field.
func (t Token) LogValue() slog.Value {
	return slog.StringValue(t.String())
}

// String implements [fmt.Stringer]. It has only the type, expiry and scopes, so that it is safe to log.
func (t Token) String() string {
	expiry := "unknown"
	if !t.Expiry.IsZero() {
		expiry = t.Expiry.Format(time.RFC3339)
	}

	// ASVS v5.0.0-16.2.5: no token is logged.
	return "Token{type: " + SanitizeServerText(t.TokenType) + ", expiry: " + expiry +
		", scopes: [" + SanitizeServerText(strings.Join(t.Scopes, " ")) + "]}"
}

// GoString implements [fmt.GoStringer] with the output of [Token.String].
func (t Token) GoString() string {
	return t.String()
}

type tokenBinding struct {
	thumbprint string

	allowUnbound bool

	allowMissing bool
}

func (b tokenBinding) check(tokenType string) error {
	bearer, expected := strings.EqualFold(tokenType, tokenTypeBearer), tokenTypeBearer

	if b.thumbprint != "" {
		bearer, expected = bearer && b.allowUnbound, tokenTypeDPoP
	}

	// OpenID Connect Core 1.0 Section 3.1.3.3: the 'token_type' must be Bearer, in any case, or DPoP when a proof was
	// sent.
	// OAuth 2.0 Section 7.1, OAuth 2.1 Section 3.2.3: only a known token type is accepted, in any case.
	if bearer || (b.thumbprint != "" && strings.EqualFold(tokenType, tokenTypeDPoP)) {
		return nil
	}

	return fmt.Errorf("%w: the token_type of the token response is not %s", ErrResponseInvalid, expected)
}

func parseTokenResponse(resp *httpResponse, requested []string, now time.Time, binding tokenBinding) (token *Token, idToken string, err error) {
	members, err := parseMembers(resp)

	// A status which is not successful, or an error member at any status, is an error response.
	// OAuth 2.0 Section 5.2, OAuth 2.1 Section 3.2.4: an error response gives no tokens.
	if resp.Status/100 != 2 || members[paramError] != nil {
		return nil, "", newServerError(EndpointToken, resp)
	}

	// The reason is not included as it may quote the body.
	if err != nil {
		return nil, "", fmt.Errorf("%w: the token response cannot be parsed", ErrResponseInvalid)
	}

	// An error member which is null is not one of the Extra members.
	delete(members, paramError)

	details, err := responseAuthorizationDetails(resp, members)
	if err != nil {
		return nil, "", err
	}

	// OAuth 2.0 Section 5.1, OAuth 2.1 Section 3.2.3: without a scope in the response it is the one which was
	// requested.
	token = &Token{TokenType: tokenTypeBearer, Scopes: slices.Clone(requested), AuthorizationDetails: details, DPoPThumbprint: binding.thumbprint}

	if idToken, err = token.apply(members, now, binding); err != nil {
		return nil, "", err
	}

	return token, idToken, nil
}

func responseAuthorizationDetails(resp *httpResponse, members map[string]any) ([]AuthorizationDetail, error) {
	value := members[paramAuthorizationDetails]
	delete(members, paramAuthorizationDetails)

	if value == nil {
		return nil, nil
	}

	details, ok := memberAuthorizationDetails(resp.Body)
	if !ok {
		return nil, fmt.Errorf("%w: the %s of the token response is invalid", ErrResponseInvalid, paramAuthorizationDetails)
	}

	return details, nil
}

func (t *Token) apply(members map[string]any, now time.Time, binding tokenBinding) (idToken string, err error) {
	// The known members which must be strings, without those which are null.
	texts := map[string]string{}

	for name, value := range members {
		ok := true

		switch name {
		case paramAccessToken, paramTokenType, paramRefreshToken, paramIDToken:
			if value != nil {
				texts[name], ok = value.(string)
			}
		case paramScope:
			if value != nil {
				t.Scopes, ok = parseScopes(value)
			}
		case paramExpiresIn:
			t.Expiry, ok = parseExpiry(value, now)
		case paramRefreshTokenTimeout:
			t.RefreshTokenExpiry = parseDeadline(value, now)
		case paramAuthorizationExpiresIn:
			t.AuthorizationExpiry = parseDeadline(value, now)
		default:
			if t.Extra == nil {
				t.Extra = map[string]any{}
			}

			// OpenID Connect Core 1.0 Section 3.1.3.3: a response parameter which is not known is kept, and is not an
			// error.
			// OAuth 2.0 Section 5.1, OAuth 2.1 Section 3.2.3: a member which is not known is not acted on, and is only
			// kept for the caller.
			t.Extra[name] = value
		}

		if !ok {
			return "", fmt.Errorf("%w: the %s of the token response is invalid", ErrResponseInvalid, name)
		}
	}

	if tokenType, ok := texts[paramTokenType]; ok {
		t.TokenType = tokenType
	} else if !binding.allowMissing {
		// OAuth 2.0 Section 5.1, OAuth 2.1 Section 3.2.3: the 'token_type' is required.
		return "", fmt.Errorf("%w: the token response has no token_type, which needs Config.AllowMissingTokenType", ErrResponseInvalid)
	}

	if err = binding.check(t.TokenType); err != nil {
		return "", err
	}

	t.AccessToken, t.RefreshToken = texts[paramAccessToken], texts[paramRefreshToken]
	// OAuth 2.0 Section 5.1, OAuth 2.1 Section 3.2.3: a response without an access token is refused.
	if t.AccessToken == "" {
		return "", fmt.Errorf("%w: the token response has no access_token", ErrResponseInvalid)
	}

	return texts[paramIDToken], nil
}

func parseScopes(value any) (scopes []string, ok bool) {
	switch v := value.(type) {
	case string:
		return strings.Fields(v), true
	case []any:
		scopes = make([]string, len(v))

		for i, item := range v {
			if scopes[i], ok = item.(string); !ok {
				return nil, false
			}
		}

		return scopes, true
	default:
		return nil, false
	}
}

func parseExpiry(value any, now time.Time) (expiry time.Time, ok bool) {
	seconds, ok := parseSeconds(value)
	if !ok {
		return expiry, false
	}

	// This is written so that a value which is not a number is unknown.
	if seconds > 0 {
		expiry = now.Add(time.Duration(min(seconds, math.MaxInt32) * float64(time.Second)))
	}

	return expiry, true
}

func parseDeadline(value any, now time.Time) time.Time {
	if value == nil || value == "" {
		return time.Time{}
	}

	seconds, ok := parseSeconds(value)

	// This is written so that a value which is not a number is unknown.
	if !ok || !(seconds >= 0) {
		return time.Time{}
	}

	return now.Add(time.Duration(min(seconds, maxDeadlineSeconds) * float64(time.Second)))
}

func parseSeconds(value any) (seconds float64, ok bool) {
	switch v := value.(type) {
	case nil:
		return 0, true
	case float64:
		return v, true
	case string:
		// A form encoded response can have the parameter without a value.
		if v == "" {
			return 0, true
		}

		seconds, err := strconv.ParseFloat(v, 64)

		return seconds, err == nil
	default:
		return 0, false
	}
}

func parseMembers(resp *httpResponse) (map[string]any, error) {
	mediaType := resp.mediaType()

	if mediaType == contentTypeForm || (mediaType == contentTypeText && !bytes.HasPrefix(bytes.TrimSpace(resp.Body), []byte("{"))) {
		return parseFormMembers(resp.Body)
	}

	var members map[string]any

	// This package matches member names exactly and refuses duplicates.
	// OAuth 2.0 Section 3.2, OAuth 2.1 Section 3.2: a repeated member is refused.
	if err := json.Unmarshal(resp.Body, &members); err != nil {
		return nil, err
	}

	if members == nil {
		return nil, ErrResponseInvalid
	}

	return members, nil
}

func parseFormMembers(body []byte) (map[string]any, error) {
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, err
	}

	members := make(map[string]any, len(values))

	for name, value := range values {
		// OAuth 2.0 Section 3.2, OAuth 2.1 Section 3.2: a repeated parameter is refused.
		if len(value) != 1 {
			return nil, ErrParameterRepeated
		}

		members[name] = value[0]
	}

	return members, nil
}

func newServerError(endpoint Endpoint, resp *httpResponse) *ServerError {
	members, _ := parseMembers(resp)

	text := func(name string) string {
		value, _ := members[name].(string)

		return SanitizeServerText(value)
	}

	return &ServerError{
		Endpoint:    endpoint,
		StatusCode:  resp.Status,
		Code:        text(paramError),
		Description: text(paramErrorDescription),
		URI:         text(paramErrorURI),
		Hint:        text(paramErrorHint),
	}
}
