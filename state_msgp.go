// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/base64"
	"fmt"
	"time"
)

//go:generate go run github.com/tinylib/msgp@v1.6.5 -unexported -tests=false -o state_msgp_gen.go

//msgp:limit arrays:65536 maps:64 marshal:true

type stateMessage struct {
	Version          int      `msg:"V"`
	Issuer           string   `msg:"I,omitempty"`
	ClientID         string   `msg:"C,omitempty"`
	RedirectURI      string   `msg:"U,omitempty"`
	State            []byte   `msg:"S,omitempty"`
	StateText        string   `msg:"s,omitempty"`
	Nonce            []byte   `msg:"N,omitempty"`
	NonceText        string   `msg:"n,omitempty"`
	NonceDisabled    bool     `msg:"D,omitempty"`
	ResponseType     string   `msg:"T,omitempty"`
	CodeVerifier     []byte   `msg:"P,omitempty"`
	CodeVerifierText string   `msg:"p,omitempty"`
	Scopes           []string `msg:"O,omitempty"`
	Resources        []string `msg:"R,omitempty"`
	ResponseMode     string   `msg:"M,omitempty"`
	IssuerRequired   bool     `msg:"Q,omitempty"`
	RequiredACR      []string `msg:"A,omitempty"`
	MaxAge           *int64   `msg:"G,omitempty"`
	AuthTimeRequired bool     `msg:"H,omitempty"`
	LoginRequested   bool     `msg:"L,omitempty"`
	RequiredSubject  string   `msg:"B,omitempty"`
	RequestedIDToken []string `msg:"E,omitempty"`
	RequestedInfo    []string `msg:"F,omitempty"`
	CreatedAt        *int64   `msg:"X,omitempty"`
	ExpiresAt        *int64   `msg:"Y,omitempty"`
	Thumbprint       []byte   `msg:"Z,omitempty"`
	ThumbprintText   string   `msg:"z,omitempty"`
}

func newStateMessage(s State) (message *stateMessage, err error) {
	message = &stateMessage{
		Version:          s.Version,
		Issuer:           s.Issuer,
		ClientID:         s.ClientID,
		RedirectURI:      s.RedirectURI,
		NonceDisabled:    s.NonceDisabled,
		ResponseType:     s.ResponseType,
		Scopes:           s.Scopes,
		Resources:        s.Resources,
		ResponseMode:     string(s.ResponseMode),
		IssuerRequired:   s.IssuerRequired,
		RequiredACR:      s.RequiredACR,
		MaxAge:           s.MaxAge,
		AuthTimeRequired: s.AuthTimeRequired,
		LoginRequested:   s.LoginRequested,
		RequiredSubject:  s.RequiredSubject,
		RequestedIDToken: s.RequestedClaims.IDToken,
		RequestedInfo:    s.RequestedClaims.UserInfo,
	}

	message.State, message.StateText = packBase64(s.State)
	message.Nonce, message.NonceText = packBase64(s.Nonce)
	message.CodeVerifier, message.CodeVerifierText = packBase64(s.CodeVerifier)
	message.Thumbprint, message.ThumbprintText = packBase64(s.DPoPThumbprint)

	if message.CreatedAt, err = packTime(s.CreatedAt); err != nil {
		return nil, err
	}

	if message.ExpiresAt, err = packTime(s.ExpiresAt); err != nil {
		return nil, err
	}

	return message, nil
}

func (m *stateMessage) state() (s State, err error) {
	s = State{
		Version:          m.Version,
		Issuer:           m.Issuer,
		ClientID:         m.ClientID,
		RedirectURI:      m.RedirectURI,
		NonceDisabled:    m.NonceDisabled,
		ResponseType:     m.ResponseType,
		Scopes:           m.Scopes,
		Resources:        m.Resources,
		ResponseMode:     ResponseMode(m.ResponseMode),
		IssuerRequired:   m.IssuerRequired,
		RequiredACR:      m.RequiredACR,
		MaxAge:           m.MaxAge,
		AuthTimeRequired: m.AuthTimeRequired,
		LoginRequested:   m.LoginRequested,
		RequiredSubject:  m.RequiredSubject,
		RequestedClaims:  RequestedClaims{IDToken: m.RequestedIDToken, UserInfo: m.RequestedInfo},
		CreatedAt:        unpackTime(m.CreatedAt),
		ExpiresAt:        unpackTime(m.ExpiresAt),
	}

	for _, value := range []struct {
		to   *string
		raw  []byte
		text string
	}{
		{&s.State, m.State, m.StateText},
		{&s.Nonce, m.Nonce, m.NonceText},
		{&s.CodeVerifier, m.CodeVerifier, m.CodeVerifierText},
		{&s.DPoPThumbprint, m.Thumbprint, m.ThumbprintText},
	} {
		if len(value.raw) != 0 && value.text != "" {
			return State{}, fmt.Errorf("%w: a value has two forms", ErrStateInvalid)
		}

		*value.to = value.text + base64.RawURLEncoding.EncodeToString(value.raw)
	}

	return s, nil
}

func packBase64(value string) (raw []byte, text string) {
	// The decoder ignores line breaks and unused bits, so only a value which is encoded to the same again is packed. The
	// random values and the thumbprint have this length, and a longer one could exceed the limit of the generated code.
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != randomBytes || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, value
	}

	return raw, ""
}

func packTime(value time.Time) (*int64, error) {
	if value.IsZero() {
		return nil, nil
	}

	nanoseconds := value.UnixNano()

	if !time.Unix(0, nanoseconds).Equal(value) {
		return nil, fmt.Errorf("%w: a time is out of range", ErrStateInvalid)
	}

	return &nanoseconds, nil
}

func unpackTime(nanoseconds *int64) time.Time {
	if nanoseconds == nil {
		return time.Time{}
	}

	return time.Unix(0, *nanoseconds).UTC()
}
