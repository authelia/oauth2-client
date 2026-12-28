// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClient(t *testing.T) {
	const insecure = "http://idp.example.com/endpoint"

	testCases := []struct {
		name     string
		modify   func(config *Config)
		insecure bool
		message  string
	}{
		{name: "ShouldRefuseNoIssuer", modify: func(c *Config) { c.Issuer = "" }},
		{name: "ShouldRefuseNoClientID", modify: func(c *Config) { c.ClientID = "" }},
		{name: "ShouldRefuseNoAuth", modify: func(c *Config) { c.Auth = nil }, message: "client authentication method"},
		{name: "ShouldRefuseHTTPIssuer", modify: func(c *Config) { c.Issuer = "http://idp.example.com" }, insecure: true},
		{name: "ShouldRefuseIssuerWithQuery", modify: func(c *Config) { c.Issuer += "?tenant=a" }},
		{name: "ShouldRefuseIssuerWithEmptyQuery", modify: func(c *Config) { c.Issuer += "?" }},
		{name: "ShouldRefuseIssuerWithFragment", modify: func(c *Config) { c.Issuer += "#a" }},
		{name: "ShouldRefuseIssuerWithEmptyFragment", modify: func(c *Config) { c.Issuer += "#" }},
		{name: "ShouldRefuseDifferentMetadataIssuer", modify: func(c *Config) { c.Metadata.Issuer = c.Issuer + "/" }},
		{name: "ShouldRefuseUnsupportedIDTokenSigningAlg", modify: func(c *Config) { c.IDTokenSigningAlg = algHS256 }},
		{name: "ShouldRefuseUnsupportedUserInfoSigningAlg", modify: func(c *Config) { c.UserInfoSigningAlg = algNone }},
		{name: "ShouldRefuseUnsupportedPermittedSigningAlg", modify: func(c *Config) { c.PermittedSigningAlgs = []SigningAlg{algRS256, algHS256} }},
		{name: "ShouldRefuseUnknownDiscoveryMode", modify: func(c *Config) { c.Discovery = DiscoveryDisabled + 1 }},
		{name: "ShouldRefuseNegativeDiscoveryMode", modify: func(c *Config) { c.Discovery = -1 }},
		{name: "ShouldRefuseUnknownResponseMode", modify: func(c *Config) { c.ResponseMode = "unknown" }},
		{name: "ShouldRefuseAFragmentOfTheTokenEndpoint", modify: func(c *Config) { c.Metadata.TokenEndpoint = "https://idp.example.com/token#a" }, message: metadataTokenEndpoint},
		{name: "ShouldRefuseInsecureAuthorizationEndpoint", modify: func(c *Config) { c.Metadata.AuthorizationEndpoint = insecure }, insecure: true},
		{name: "ShouldRefuseInsecureTokenEndpoint", modify: func(c *Config) { c.Metadata.TokenEndpoint = insecure }, insecure: true},
		{name: "ShouldRefuseInsecureUserInfoEndpoint", modify: func(c *Config) { c.Metadata.UserInfoEndpoint = insecure }, insecure: true},
		{name: "ShouldRefuseInsecureJWKSURI", modify: func(c *Config) { c.Metadata.JWKSURI = insecure }, insecure: true},
		{name: "ShouldRefuseInsecurePAREndpoint", modify: func(c *Config) { c.Metadata.PushedAuthorizationRequestEndpoint = insecure }, insecure: true},
		{name: "ShouldRefuseLoopbackWithoutOption", modify: func(c *Config) { c.Issuer = "http://127.0.0.1" }, insecure: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{Issuer: "https://idp.example.com", ClientID: "client", Auth: NoClientSecret()}
			tc.modify(&config)

			client, err := NewClient(config)

			assert.Nil(t, client)
			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Equal(t, tc.insecure, errors.Is(err, ErrURLInsecure))
			assert.Contains(t, err.Error(), tc.message)
		})
	}
}

func TestNewClientShouldNotMakeRequests(t *testing.T) {
	provider := newTestProvider(t)

	client, err := NewClient(provider.config())
	require.NoError(t, err)
	require.NotNil(t, client)

	assert.Zero(t, provider.calls.Load())
}

func TestNewClientShouldAllowInsecureLoopback(t *testing.T) {
	_, err := NewClient(Config{
		Issuer:                "http://127.0.0.1:9091",
		ClientID:              "client",
		Auth:                  NoClientSecret(),
		Metadata:              Metadata{TokenEndpoint: "http://localhost/token"},
		AllowInsecureLoopback: true,
	})

	assert.NoError(t, err)
}

func TestNewClientShouldApplyDefaults(t *testing.T) {
	client, err := NewClient(Config{Issuer: "https://idp.example.com", ClientID: "client", Auth: NoClientSecret()})
	require.NoError(t, err)

	assert.Equal(t, DiscoveryAuto, client.config.Discovery)
	assert.Equal(t, ResponseModeQuery, client.config.ResponseMode)
	assert.Equal(t, []SigningAlg{algES256, algES384, algES512, algPS256, algPS384, algPS512, algRS256, algRS384, algRS512, algEdDSA, algEd25519, algMLDSA44, algMLDSA65, algMLDSA87}, client.config.PermittedSigningAlgs)
	assert.Equal(t, 10*time.Minute, client.config.StateLifetime)
	assert.Equal(t, time.Minute, client.config.Leeway)
	assert.WithinDuration(t, time.Now(), client.config.Clock(), time.Minute)
	assert.Equal(t, rand.Reader, client.config.Rand)
	assert.Nil(t, client.config.Keys)
}

func TestNewClientShouldTakeANegativeLeewayAsZero(t *testing.T) {
	keys := newTestKeys(t)
	now := testNow.Unix()

	testCases := []struct {
		name     string
		leeway   time.Duration
		expected time.Duration
		outcome  error
	}{
		{name: "ShouldTakeANegativeLeewayAsZero", leeway: -1, expected: 0, outcome: ErrClaimInvalid},
		{name: "ShouldTakeALongNegativeLeewayAsZero", leeway: -time.Hour, expected: 0, outcome: ErrClaimInvalid},
		{name: "ShouldTakeZeroAsTheDefault", leeway: 0, expected: time.Minute},
		{name: "ShouldKeepAPositiveLeeway", leeway: time.Second, expected: time.Second, outcome: ErrClaimInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newIDTokenClient(t, keys, func(c *Config) { c.Leeway = tc.leeway })
			assert.Equal(t, tc.expected, client.config.Leeway)

			_, err := client.ValidateIDToken(t.Context(), signIDToken(t, keys.rsa, algRS256, testClaims(map[string]any{claimIssuedAt: now + 30})), IDTokenOptions{Nonce: testNonce})
			require.ErrorIs(t, err, tc.outcome)
		})
	}

	t.Run("ShouldJudgeTheTimesWithoutLeeway", func(t *testing.T) {
		testCases := []struct {
			name    string
			changes map[string]any
			outcome error
		}{
			{name: "ShouldAcceptTheTimesOfNow", changes: map[string]any{claimIssuedAt: now, claimNotBefore: now, claimExpiry: now + 1}},
			{name: "ShouldRefuseAnExpiryOfNow", changes: map[string]any{claimExpiry: now}, outcome: ErrClaimInvalid},
			{name: "ShouldRefuseANotBeforeAfterNow", changes: map[string]any{claimNotBefore: now + 1}, outcome: ErrClaimInvalid},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				client := newIDTokenClient(t, keys, func(c *Config) { c.Leeway = -1 })

				_, err := client.ValidateIDToken(t.Context(), signIDToken(t, keys.rsa, algRS256, testClaims(tc.changes)), IDTokenOptions{Nonce: testNonce})
				require.ErrorIs(t, err, tc.outcome)
			})
		}
	})
}

func TestNewClientShouldSplitTheScopes(t *testing.T) {
	client, err := NewClient(Config{
		Issuer: "https://idp.example.com", ClientID: "client", Auth: NoClientSecret(), Scopes: []string{"openid profile", " email"},
	})
	require.NoError(t, err)

	assert.Equal(t, []string{ScopeOpenID, "profile", "email"}, client.config.Scopes)
	assert.Equal(t, []string{ScopeOpenID, "profile", "email"}, client.ResultFromRefreshToken(testRefresh).Scopes)
}

func TestNewClientShouldCopySlices(t *testing.T) {
	config := Config{
		Issuer:               "https://idp.example.com",
		ClientID:             "client",
		Auth:                 NoClientSecret(),
		Scopes:               []string{ScopeOpenID},
		PermittedSigningAlgs: []SigningAlg{algRS256},
		Metadata:             Metadata{ScopesSupported: []string{ScopeOpenID}},
	}

	client, err := NewClient(config)
	require.NoError(t, err)

	config.Scopes[0], config.PermittedSigningAlgs[0], config.Metadata.ScopesSupported[0] = "a", "b", "c"

	assert.Equal(t, []string{ScopeOpenID}, client.config.Scopes)
	assert.Equal(t, []SigningAlg{algRS256}, client.config.PermittedSigningAlgs)
	assert.Equal(t, []string{ScopeOpenID}, client.config.Metadata.ScopesSupported)
}
