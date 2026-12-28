// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/tinylib/msgp/msgp"
)

// State is what must be known about an authorization request to accept its response. The caller stores it after
// [Client.Authorize] and gives it back with the response, which may be to another process, so its JSON form is stable.
//
// Its MessagePack form is stable too and about half the size, for a store with little space such as a cookie or a cache. It
// is that of [State.MarshalMsg], and a type which is encoded by code of github.com/tinylib/msgp can have a State in it.
//
// The library cannot enforce that a State is used only once. The caller must bind it to the browser which the request is
// for, for example with a cookie or a server side session, and delete it before it handles the callback.
//
// Warning: a State marshals its secrets to JSON and MessagePack, so that it can be stored. It is redacted when it is formatted or is
// itself the value which is logged, but a struct, slice or map which has one must not be logged with a JSON handler.
type State struct {
	// Version is the version of this format, which is that of the content: 1, plus 1 with a DPoPThumbprint, plus 2 with
	// a ResponseMode which is a signed one, such as [ResponseModeQueryJWT], plus 4 with a RequiredACR, plus 8 with a
	// MaxAge, plus 16 with AuthTimeRequired, plus 32 with a RequiredSubject, plus 64 with a ResponseType, plus 128 with
	// NonceDisabled and plus 256 with LoginRequested. So it is 2 with only the first, 3 with only the second and 4 with
	// both. A state with another is refused, so a release which does not know one of them, or a state which has lost or
	// gained one, does not go on.
	Version int `json:"version"`

	// Issuer is the issuer identifier of the authorization server which the request was made to.
	Issuer string `json:"issuer"`

	// ClientID is the identifier of the client which made the request.
	ClientID string `json:"client_id"`

	// RedirectURI is the redirect URI of the request.
	RedirectURI string `json:"redirect_uri"`

	// State is the value of the 'state' parameter.
	State string `json:"state"`

	// Nonce is the value of the 'nonce' parameter, which is empty unless the scopes include 'openid', and with
	// NonceDisabled.
	Nonce string `json:"nonce,omitempty"`

	// NonceDisabled reports that the scopes include 'openid' and that no 'nonce' was sent, as [Config.DisableNonce] was set.
	// Without it a State which should have a Nonce and has none is refused.
	NonceDisabled bool `json:"nonce_disabled,omitzero"`

	// ResponseType is the 'response_type' of the request, such as [ImplicitIDToken] or [HybridCodeIDToken], which says what
	// the response must have. It is empty for the Authorization Code Flow.
	ResponseType string `json:"response_type,omitempty"`

	// CodeVerifier is the PKCE code verifier, which is empty when the ResponseType has no code.
	CodeVerifier string `json:"code_verifier,omitempty"`

	// Scopes are the scopes which were requested.
	Scopes []string `json:"scopes,omitempty"`

	// Resources are the resource indicators which were requested.
	Resources []string `json:"resources,omitempty"`

	// ResponseMode is the response mode of the request, which says how the response is expected to be delivered and
	// whether it must be signed.
	ResponseMode ResponseMode `json:"response_mode"`

	// IssuerRequired reports that the response must have the 'iss' parameter.
	IssuerRequired bool `json:"issuer_required,omitempty"`

	// RequiredACR are the Authentication Context Class References one of which the ID Token must have. It is empty when
	// there is no requirement.
	RequiredACR []string `json:"required_acr,omitempty"`

	// MaxAge is the maximum age in seconds of the authentication of the end user, or nil when none was requested.
	MaxAge *int64 `json:"max_age,omitempty"`

	// AuthTimeRequired reports that the ID Token must have the 'auth_time' claim, as the 'claims' parameter requested it as
	// an Essential Claim.
	AuthTimeRequired bool `json:"auth_time_required,omitzero"`

	// LoginRequested reports that the 'prompt' parameter had [PromptLogin] and the scopes include 'openid', so that an
	// 'auth_time' claim from before the request is refused, unless [Config.AllowIgnoredLoginPrompt] is set.
	LoginRequested bool `json:"login_requested,omitzero"`

	// RequiredSubject is the 'sub' claim which the ID Token must have, as the 'claims' parameter requested that value or
	// the 'id_token_hint' has it. It is empty when there is no requirement.
	RequiredSubject string `json:"required_subject,omitempty"`

	// RequestedClaims are the claims of the 'claims' parameter of the request, for [Result.ClaimLocations].
	RequestedClaims RequestedClaims `json:"requested_claims,omitzero"`

	// CreatedAt is when the request was made.
	CreatedAt time.Time `json:"created_at"`

	// ExpiresAt is when the response is no longer accepted.
	ExpiresAt time.Time `json:"expires_at"`

	// DPoPThumbprint is the [DPoPKey.Thumbprint] of the key to which the code is bound, DPoP of RFC 9449, and with which
	// it is exchanged, or is empty without [Config.DPoP]. It is not a secret.
	DPoPThumbprint string `json:"dpop_thumbprint,omitempty"`
}

// Format implements [fmt.Formatter], writing the output of [State.String] for every verb, so that no verb prints the
// state, nonce or code verifier.
func (s State) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, s.String())
}

// LogValue implements [slog.LogValuer] with the output of [State.String]. A JSON handler would otherwise write every
// field.
func (s State) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// String implements [fmt.Stringer]. It has only the issuer, client ID, expiry and scopes, so that it is safe to log.
func (s State) String() string {
	// ASVS v5.0.0-16.2.5: no secret is logged.
	return "State{issuer: " + SanitizeServerText(s.Issuer) + ", client_id: " + SanitizeServerText(s.ClientID) +
		", expires_at: " + s.ExpiresAt.Format(time.RFC3339) +
		", scopes: [" + SanitizeServerText(strings.Join(s.Scopes, " ")) + "]}"
}

// GoString implements [fmt.GoStringer] with the output of [State.String].
func (s State) GoString() string {
	return s.String()
}

// MarshalMsg implements [msgp.Marshaler], appending the MessagePack form to b. It has the secrets, and is not encrypted.
//
// A time has the precision of a nanosecond and becomes UTC. One which is not zero and is before the year 1678 or after 2262
// is [ErrStateInvalid].
func (s State) MarshalMsg(b []byte) ([]byte, error) {
	message, err := newStateMessage(s)
	if err != nil {
		return b, err
	}

	return message.MarshalMsg(b)
}

// UnmarshalMsg implements [msgp.Unmarshaler], replacing the whole State with that of [State.MarshalMsg] at the start of b
// and returning the bytes after it. The State is not changed when it fails, which is [ErrStateInvalid]. As with JSON,
// whether the State is one which the client accepts is only checked when it is used.
func (s *State) UnmarshalMsg(b []byte) ([]byte, error) {
	message := stateMessage{}

	rest, err := message.UnmarshalMsg(b)
	if err != nil {
		return b, fmt.Errorf("%w: %w", ErrStateInvalid, err)
	}

	state, err := message.state()
	if err != nil {
		return b, err
	}

	*s = state

	return rest, nil
}

// EncodeMsg implements [msgp.Encodable], writing what [State.MarshalMsg] returns.
func (s State) EncodeMsg(writer *msgp.Writer) error {
	message, err := newStateMessage(s)
	if err != nil {
		return err
	}

	return message.EncodeMsg(writer)
}

// DecodeMsg implements [msgp.Decodable], reading what [State.UnmarshalMsg] does. A failure to read is returned as it is.
func (s *State) DecodeMsg(reader *msgp.Reader) error {
	message := stateMessage{}

	if err := message.DecodeMsg(reader); err != nil {
		return err
	}

	state, err := message.state()
	if err != nil {
		return err
	}

	*s = state

	return nil
}

// Msgsize implements [msgp.Sizer] with an upper bound of the size of the MessagePack form.
func (s State) Msgsize() int {
	message, err := newStateMessage(s)
	if err != nil {
		return 0
	}

	return message.Msgsize()
}

func (s State) formatVersion() int {
	return formatVersion(s.DPoPThumbprint != "", s.ResponseMode.signed(), len(s.RequiredACR) > 0, s.MaxAge != nil,
		s.AuthTimeRequired, s.RequiredSubject != "", s.ResponseType != "", s.NonceDisabled, s.LoginRequested)
}

func (s State) hasValues() bool {
	return !slices.Contains([]string{s.State, s.RedirectURI, string(s.ResponseMode)}, "") && (s.CodeVerifier != "" || !s.flow().code)
}

func (s State) flow() flow {
	return flows[s.ResponseType]
}

func (s State) requirements() requirements {
	return requirements{acr: s.RequiredACR, maxAge: s.MaxAge, authTime: s.AuthTimeRequired, subject: s.RequiredSubject, login: s.LoginRequested}
}

func (c *Client) newState(redirectURI string, options *authorizeOptions, issuerRequired bool, key *DPoPKey) (state State, err error) {
	// The time is made UTC, which also removes the monotonic reading, so that a stored State is equal to the original.
	now := c.config.Clock().UTC()

	state = State{
		// RFC 9700 Section 4.4.2, OAuth 2.1 Section 7.15: the issuer which the request is sent to is stored with it.
		Issuer:   c.config.Issuer,
		ClientID: c.config.ClientID,
		// RFC 8252 Section 8.10: the redirect URI of the request is stored with it.
		RedirectURI:      redirectURI,
		Scopes:           options.scopes,
		Resources:        options.resources,
		ResponseMode:     options.responseMode,
		ResponseType:     options.responseType,
		IssuerRequired:   issuerRequired,
		RequiredACR:      options.required.acr,
		MaxAge:           options.required.maxAge,
		AuthTimeRequired: options.required.authTime,
		LoginRequested:   options.required.login,
		RequiredSubject:  options.required.subject,
		RequestedClaims:  options.requested,
		CreatedAt:        now,
		ExpiresAt:        now.Add(c.config.StateLifetime),
		DPoPThumbprint:   key.Thumbprint(),
		NonceDisabled:    options.openID() && c.config.DisableNonce,
	}
	state.Version = state.formatVersion()

	// ASVS v5.0.0-10.2.1: each request has a 'state' of its own, against cross-site request forgery.
	// OAuth 2.0 Section 10.12, OAuth 2.1 Section 2.3.3: each request has a random 'state', against cross-site request
	// forgery.
	if state.State, err = c.randomValue(); err != nil {
		return State{}, err
	}

	if options.openID() && !state.NonceDisabled {
		// ASVS v5.0.0-10.5.1: each authentication request has a 'nonce' of its own, against a replay of an ID Token.
		// OpenID Connect Core 1.0 Section 15.5.2: each request has a random nonce of its own, kept in the state of the
		// login.
		// RFC 9700 Section 2.1.1, OAuth 2.1 Section 7.5.1.1: each request has a new 'nonce'.
		if state.Nonce, err = c.randomValue(); err != nil {
			return State{}, err
		}
	}

	if state.flow().code {
		// ASVS v5.0.0-10.1.2: each request has a PKCE code verifier of its own, which only its State has.
		// RFC 7636 Section 4.1, OAuth 2.1 Section 7.5.1.1: each request has a new code verifier.
		if state.CodeVerifier, err = c.randomValue(); err != nil {
			return State{}, err
		}
	}

	return state, nil
}

func (c *Client) randomValue() (string, error) {
	// ASVS v5.0.0-11.5.1: 256 random bits, of which 128 are required.
	// OpenID Connect Core 1.0 Section 3.1.2.1: the nonce has 256 random bits, so it cannot be guessed.
	// RFC 7636 Section 7.1, OAuth 2.1 Section 4.1.1: a value has 32 random octets, which are 43 characters once
	// encoded.
	value := make([]byte, randomBytes)

	if _, err := io.ReadFull(c.config.Rand, value); err != nil {
		return "", fmt.Errorf("failed to read random data: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(value), nil
}

var (
	_ msgp.Marshaler   = State{}
	_ msgp.Unmarshaler = (*State)(nil)
	_ msgp.Encodable   = State{}
	_ msgp.Decodable   = (*State)(nil)
	_ msgp.Sizer       = State{}
)
