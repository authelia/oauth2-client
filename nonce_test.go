// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDisableNonceConfig(t *testing.T) {
	config := newTestProvider(t).config()
	config.DisableNonce, config.AllowUndeclaredPKCE = true, true

	_, err := NewClient(config)
	require.ErrorIs(t, err, ErrConfigInvalid)
	assert.ErrorContains(t, err, "DisableNonce")
}

func TestDisableNonceAuthorize(t *testing.T) {
	testCases := []struct {
		name     string
		scopes   []string
		opts     []AuthorizeOption
		disabled bool
		expected error
	}{
		{name: "ShouldSendNoNonce", scopes: []string{ScopeOpenID}, disabled: true},
		{name: "ShouldNotRecordItWithoutOpenID", scopes: []string{"profile"}},
		{name: "ShouldRefuseAnImplicitFlow", scopes: []string{ScopeOpenID}, opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, expected: ErrOptionInvalid},
		{name: "ShouldRefuseAHybridFlow", scopes: []string{ScopeOpenID}, opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, expected: ErrOptionInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, nil, func(c *Config) {
				withoutNonce(c)

				c.Scopes = tc.scopes
			})

			if tc.expected != nil {
				_, err := test.client.Authorize(t.Context(), testRedirectURI, tc.opts...)
				require.ErrorIs(t, err, tc.expected)

				return
			}

			request, query := test.authorize(t, tc.opts...)

			assert.Equal(t, tc.disabled, request.State.NonceDisabled)
			assert.Empty(t, request.State.Nonce)
			assert.False(t, query.Has(paramNonce))
			assert.NotEmpty(t, query.Get(paramState))
			assert.NotEmpty(t, query.Get(paramCodeChallenge))
		})
	}
}

func TestDisableNonceCallback(t *testing.T) {
	withNonce := func(c *Config) { c.DisableNonce = false }

	testCases := []struct {
		name     string
		start    func(*Config)
		finish   func(*Config)
		change   func(*State)
		claims   map[string]any
		expected error
		sent     bool
	}{
		{name: "ShouldAcceptAnIDTokenWithoutANonce", claims: map[string]any{claimNonce: nil}, sent: true},
		{name: "ShouldAcceptAnEmptyNonce", claims: map[string]any{claimNonce: ""}, sent: true},
		{name: "ShouldAcceptANullNonce", claims: map[string]any{claimNonce: jsonNull}, sent: true},
		{name: "ShouldRefuseANonceWhichWasNotSent", claims: map[string]any{claimNonce: "secret"}, expected: ErrClaimInvalid, sent: true},
		{name: "ShouldRefuseANonceOfAWrongType", claims: map[string]any{claimNonce: 1}, expected: ErrClaimInvalid, sent: true},
		{name: "ShouldRefuseAStateWhichDoesNotSayThatItIsDisabled", change: func(s *State) { s.NonceDisabled = false }, expected: ErrStateInvalid},
		{name: "ShouldRefuseAStateOfTheOtherVersionWhichDoesNotSaySo", change: func(s *State) {
			s.NonceDisabled = false
			s.Version = s.formatVersion()
		}, expected: ErrStateInvalid},
		{name: "ShouldRefuseAStateWithANonceToo", change: func(s *State) { s.Nonce = testNonce }, expected: ErrStateInvalid},
		{name: "ShouldRefuseAStateWithoutOpenID", change: func(s *State) { s.Scopes = nil }, expected: ErrStateInvalid},
		{name: "ShouldRefuseTheStateWhenItIsNoLongerDisabled", finish: withNonce, expected: ErrStateInvalid},
		{name: "ShouldRefuseAStateWhichLostItsNonce", start: withNonce, change: func(s *State) { s.Nonce = "" }, expected: ErrStateInvalid},
		{name: "ShouldRefuseAStateWhichLostItsNonceAndGainedTheMark", start: withNonce, change: func(s *State) { s.Nonce, s.NonceDisabled = "", true }, expected: ErrStateInvalid},
		{name: "ShouldStillCheckTheNonceOfAnEarlierLogin", start: withNonce, claims: map[string]any{claimNonce: "secret"}, expected: ErrClaimInvalid, sent: true},
		{name: "ShouldStillRequireTheNonceOfAnEarlierLogin", start: withNonce, claims: map[string]any{claimNonce: nil}, expected: ErrClaimInvalid, sent: true},
		{name: "ShouldFinishAnEarlierLogin", start: withNonce, sent: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, func(c *Config) {
				withoutNonce(c)

				if tc.start != nil {
					tc.start(c)
				}
			})

			state := reload(t, test.authorize(t))
			test.respond(http.StatusOK, test.tokens(t, state, tc.claims))

			config := test.client.config
			withoutNonce(&config)

			if tc.finish != nil {
				tc.finish(&config)
			}

			if tc.change != nil {
				tc.change(&state)
			}

			result, err := newTestClient(t, config).Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

			assert.Equal(t, tc.sent, len(test.token.used()) == 1)

			if tc.expected != nil {
				require.ErrorIs(t, err, tc.expected)
				assert.NotContains(t, err.Error(), "secret")
				assert.Nil(t, result)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, state.Nonce, result.Nonce)
			assert.Equal(t, "john", result.IDToken.Claims.Subject())
		})
	}
}

func withoutNonce(c *Config) {
	c.DisableNonce, c.AllowUndeclaredPKCE = true, false
	c.Metadata.CodeChallengeMethodsSupported = []string{challengeMethodS256}
}
