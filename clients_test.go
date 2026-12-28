// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClients(t *testing.T) {
	keys := newTestKeys(t)

	first := newIDTokenClient(t, keys, nil)
	otherID := newIDTokenClient(t, keys, func(c *Config) { c.ClientID = "other" })
	otherIssuer := newIDTokenClient(t, keys, func(c *Config) { c.Issuer = "https://other.example.com" })

	endpoints := func(id, authorization, token string) *Client {
		return newIDTokenClient(t, keys, func(c *Config) {
			c.ClientID, c.Metadata.AuthorizationEndpoint, c.Metadata.TokenEndpoint = id, authorization, token
		})
	}

	const authorization, token = "https://op.example.com/authorize", "https://op.example.com/token"

	testCases := []struct {
		name     string
		have     []*Client
		expected error
	}{
		{name: "ShouldAcceptNone"},
		{name: "ShouldAcceptOne", have: []*Client{first}},
		{name: "ShouldAcceptAnotherClientID", have: []*Client{first, otherID}},
		{name: "ShouldAcceptAnotherIssuer", have: []*Client{first, otherIssuer}},
		{name: "ShouldAcceptTheSameEndpoints", have: []*Client{endpoints("a", authorization, token), endpoints("b", authorization, token)}},
		{name: "ShouldRefuseAnotherAuthorizationEndpoint", have: []*Client{endpoints("a", authorization, token), endpoints("b", authorization+"2", token)}, expected: ErrConfigInvalid},
		{name: "ShouldRefuseAnotherTokenEndpoint", have: []*Client{endpoints("a", authorization, token), endpoints("b", authorization, token+"2")}, expected: ErrConfigInvalid},
		{name: "ShouldRefuseATokenEndpointOfOnlyOne", have: []*Client{endpoints("a", authorization, ""), endpoints("b", authorization, token)}, expected: ErrConfigInvalid},
		{name: "ShouldRefuseNil", have: []*Client{first, nil}, expected: ErrConfigInvalid},
		{name: "ShouldRefuseTheSameClient", have: []*Client{first, first}, expected: ErrConfigInvalid},
		{name: "ShouldRefuseTheSameIssuerAndClientID", have: []*Client{first, newIDTokenClient(t, keys, nil)}, expected: ErrConfigInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			clients, err := NewClients(tc.have...)

			if tc.expected != nil {
				require.ErrorIs(t, err, tc.expected)
				assert.Nil(t, clients)

				return
			}

			require.NoError(t, err)

			for _, expected := range tc.have {
				actual, ok := clients.Get(expected.config.Issuer, expected.config.ClientID)

				assert.True(t, ok)
				assert.Same(t, expected, actual)
			}

			_, ok := clients.Get(testIDTokenIssuer+"/", "client")
			assert.False(t, ok)
		})
	}
}

func TestClientsForState(t *testing.T) {
	first, second := newCallbackTest(t, nil), newCallbackTest(t, nil)

	clients, err := NewClients(first.client, second.client)
	require.NoError(t, err)

	t.Run("ShouldFinishTheLoginOfEachClient", func(t *testing.T) {
		for _, test := range []callbackTest{first, second} {
			state := test.authorize(t)
			test.respond(http.StatusOK, test.tokens(t, state, nil))

			client, err := clients.ForState(state)
			require.NoError(t, err)
			assert.Same(t, test.client, client)

			result, err := client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
			require.NoError(t, err)
			assert.Equal(t, test.provider.URL, result.Issuer)
		}
	})

	testCases := []struct {
		name string
		have State
	}{
		{name: "ShouldRefuseAnEmptyState"},
		{name: "ShouldRefuseAnotherIssuer", have: State{Issuer: "https://secret.example.com", ClientID: "client"}},
		{name: "ShouldRefuseAnotherClientID", have: State{Issuer: first.provider.URL, ClientID: "secret"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := clients.ForState(tc.have)

			require.ErrorIs(t, err, ErrStateInvalid)
			assert.NotContains(t, err.Error(), "secret")
			assert.Nil(t, client)
		})
	}
}

func TestClientsBackChannelLogout(t *testing.T) {
	keys := newTestKeys(t)

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	otherKeys := testKeys{rsa: otherKey, ecdsa: keys.ecdsa, ed25519: keys.ed25519}

	trusted := func(c *Config) {
		c.TrustedAudiences, c.LogoutReplay = []string{"client", "second", "third"}, &spyReplay{}
	}

	first := newIDTokenClient(t, keys, trusted)
	second := newIDTokenClient(t, keys, func(c *Config) {
		trusted(c)

		c.ClientID = "second"
	})
	other := newIDTokenClient(t, otherKeys, func(c *Config) { c.Issuer = "https://other.example.com" })

	clients, err := NewClients(first, second, other)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     string
		expected *Client
		err      error
	}{
		{name: "ShouldChooseTheClient", have: signLogoutToken(t, keys, jwtTypeLogout, nil), expected: first},
		{name: "ShouldChooseByTheAudience", have: signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimAudience: "second"}), expected: second},
		{name: "ShouldChooseByTheIssuer", have: signLogoutToken(t, otherKeys, jwtTypeLogout, map[string]any{claimIssuer: "https://other.example.com"}), expected: other},
		{name: "ShouldIgnoreAnAudienceWithoutAClient", have: signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimAudience: []string{"third", "second"}}), expected: second},
		{name: "ShouldIgnoreARepeatedAudience", have: signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimAudience: []string{"second", "second"}}), expected: second},
		{name: "ShouldRefuseSeveralClients", have: signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimAudience: []string{"client", "second"}}), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAnotherIssuer", have: signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimIssuer: "secret"}), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAnotherAudience", have: signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimAudience: "secret"}), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseWhatIsNotAToken", have: "secret", err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseTheKeyOfAnotherIssuer", have: signLogoutToken(t, otherKeys, jwtTypeLogout, nil), expected: first, err: ErrSignatureInvalid},
		{name: "ShouldRefuseAnotherType", have: signLogoutToken(t, keys, nil, nil), expected: first, err: ErrLogoutTokenInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := clients.ForLogoutToken(tc.have)
			assert.Same(t, tc.expected, client)

			if tc.expected == nil {
				require.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}

			sessions := &endedSessions{}
			err = clients.BackChannelLogout(t.Context(), tc.have, sessions.end)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.NotContains(t, err.Error(), "secret")
				assert.Empty(t, sessions.tokens)

				return
			}

			require.NoError(t, err)
			require.Len(t, sessions.tokens, 1)
			assert.Equal(t, tc.expected.config.Issuer, sessions.tokens[0].Issuer)
		})
	}
}

func TestSharedRedirectURI(t *testing.T) {
	testCases := []struct {
		name     string
		allow    bool
		mode     ResponseMode
		opts     []AuthorizeOption
		config   error
		expected error
	}{
		{name: "ShouldAcceptARequiredIssuer"},
		{name: "ShouldRefuseAMissingIssuer", allow: true, config: ErrConfigInvalid},
		{name: "ShouldRefuseAMissingIssuerInAFormPost", allow: true, mode: ResponseModeFormPost, config: ErrConfigInvalid},
		{name: "ShouldAcceptASignedResponse", allow: true, mode: ResponseModeQueryJWT},
		{name: "ShouldRefuseARequestWithoutASignedResponse", allow: true, mode: ResponseModeQueryJWT, opts: []AuthorizeOption{WithResponseMode(ResponseModeQuery)}, expected: ErrOptionInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)
			config := provider.config()
			config.SharedRedirectURI, config.AllowMissingIssuerParameter, config.ResponseMode = true, tc.allow, tc.mode

			client, err := NewClient(config)
			require.ErrorIs(t, err, tc.config)

			if tc.config != nil {
				return
			}

			request, err := client.Authorize(t.Context(), testRedirectURI, tc.opts...)
			require.ErrorIs(t, err, tc.expected)

			if tc.expected == nil {
				assert.True(t, request.State.IssuerRequired)
			}
		})
	}

	t.Run("ShouldRefuseAResponseWithoutTheIssuerToAnEarlierState", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)

		require.False(t, state.IssuerRequired)

		config := test.client.config
		config.SharedRedirectURI, config.ResponseMode = true, ResponseModeQueryJWT

		_, err := newTestClient(t, config).Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

		require.ErrorIs(t, err, ErrIssuerMissing)
		assert.Zero(t, test.token.used())
	})
}
