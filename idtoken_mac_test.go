// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestNewIDTokenMAC(t *testing.T) {
	testCases := []struct {
		name   string
		alg    SigningAlg
		length int
		err    string
	}{
		{name: "ShouldAcceptHS256", alg: SigningAlgHS256, length: 32},
		{name: "ShouldAcceptHS384", alg: SigningAlgHS384, length: 48},
		{name: "ShouldAcceptHS512", alg: SigningAlgHS512, length: 64},
		{name: "ShouldRefuseAShortSecretForHS256", alg: SigningAlgHS256, length: 31, err: "32 bytes"},
		{name: "ShouldRefuseAShortSecretForHS384", alg: SigningAlgHS384, length: 47, err: "48 bytes"},
		{name: "ShouldRefuseAShortSecretForHS512", alg: SigningAlgHS512, length: 63, err: "64 bytes"},
		{name: "ShouldRefuseNoSecret", alg: SigningAlgHS256, err: "32 bytes"},
		{name: "ShouldRefuseAnAsymmetricAlgorithm", alg: SigningAlgRS256, length: 64, err: "HS256, HS384 or HS512"},
		{name: "ShouldRefuseNone", alg: algNone, length: 64, err: "HS256, HS384 or HS512"},
		{name: "ShouldRefuseNoAlgorithm", length: 64, err: "HS256, HS384 or HS512"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			secret := testAuthSecret[:tc.length]

			mac, err := NewIDTokenMAC(secret, tc.alg)
			if tc.err == "" {
				require.NoError(t, err)
				assert.NotContains(t, fmt.Sprintf("%v %+v %#v", mac, mac, *mac), secret)

				return
			}

			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.ErrorContains(t, err, tc.err)
			assert.Nil(t, mac)

			if secret != "" {
				assert.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func TestIDTokenMACConfig(t *testing.T) {
	testCases := []struct {
		name    string
		modify  func(*Config)
		message string
	}{
		{name: "ShouldAcceptASecret", modify: func(*Config) {}},
		{name: "ShouldAcceptAnotherMethodOfAConfidentialClient", modify: func(c *Config) { c.Auth = SelfSignedTLSClientAuth() }},
		{name: "ShouldRefuseAPublicClient", modify: func(c *Config) { c.Auth = NoClientSecret() }, message: "public client"},
		{name: "ShouldRefuseAnotherAlgorithm", modify: func(c *Config) { c.IDTokenSigningAlg = algRS256 }, message: "IDTokenSigningAlg"},
		{name: "ShouldRefuseTrustedAudiences", modify: func(c *Config) { c.TrustedAudiences = []string{"other"} }, message: "TrustedAudiences"},
		{name: "ShouldRefuseOneWhichWasNotMade", modify: func(c *Config) { c.IDTokenMAC = &IDTokenMAC{} }, message: "NewIDTokenMAC"},
		{name: "ShouldSayWhatAcceptsTheAlgorithm", modify: func(c *Config) { c.IDTokenMAC, c.IDTokenSigningAlg = nil, algHS256 }, message: "NewIDTokenMAC"},
		{name: "ShouldNotPermitTheAlgorithm", modify: func(c *Config) { c.PermittedSigningAlgs = []SigningAlg{algHS256} }, message: "not supported"},
		{name: "ShouldNotSignUserInfo", modify: func(c *Config) { c.UserInfoSigningAlg = algHS256 }, message: "not supported"},
		{name: "ShouldNotSignAuthorizationResponses", modify: func(c *Config) { c.AuthorizationSigningAlg = algHS256 }, message: "not supported"},
		{name: "ShouldNotSignIntrospection", modify: func(c *Config) { c.IntrospectionSigningAlg = algHS256 }, message: "not supported"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newTestProvider(t).config()
			withMAC(t, algHS256)(&config)

			if config.HTTPClient == nil {
				config.HTTPClient = http.DefaultClient
			}

			tc.modify(&config)

			_, err := NewClient(config)
			if tc.message == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.ErrorContains(t, err, tc.message)
		})
	}
}

func TestIDTokenMACMetadata(t *testing.T) {
	provider := newTestProvider(t)

	serveMetadata(provider, map[string]any{metadataIDTokenSigningAlgValuesSupported: []string{algRS256, algHS256}, metadataJWKSURI: nil})

	config := provider.config()
	withMAC(t, algHS256)(&config)

	config.Keys = nil

	client := newTestClient(t, config)
	_, err := client.Authorize(t.Context(), testRedirectURI)
	require.NoError(t, err)
	require.NoError(t, client.PreloadKeys(t.Context()))

	config.IDTokenMAC = nil
	_, err = newTestClient(t, config).Authorize(t.Context(), testRedirectURI)
	require.ErrorIs(t, err, ErrEndpointMissing)

	serveMetadata(provider, map[string]any{metadataIDTokenSigningAlgValuesSupported: []string{algRS256}})
	withMAC(t, algHS256)(&config)
	_, err = newTestClient(t, config).Authorize(t.Context(), testRedirectURI)
	require.ErrorIs(t, err, ErrMetadataUnsupported)
	assert.ErrorContains(t, err, "'HS256' is not advertised")

	serveMetadata(provider, map[string]any{metadataIDTokenSigningAlgValuesSupported: []string{algHS256}})

	config.IDTokenMAC = nil
	_, err = newTestClient(t, config).Authorize(t.Context(), testRedirectURI)
	require.ErrorIs(t, err, ErrMetadataUnsupported)
}

func TestValidateIDTokenMAC(t *testing.T) {
	keys, secret := newTestKeys(t), []byte(testAuthSecret)

	for _, alg := range []SigningAlg{algHS256, algHS384, algHS512} {
		t.Run("ShouldAccept"+string(alg), func(t *testing.T) {
			client := newIDTokenClient(t, keys, withMAC(t, alg))

			hash := map[SigningAlg]string{algHS256: algRS256, algHS384: algRS384, algHS512: algRS512}[alg]
			expected, ok := tokenHash(SigningAlg(hash), testAccessToken)
			require.True(t, ok)

			opts := IDTokenOptions{Nonce: testNonce, AccessToken: testAccessToken}

			token, err := client.ValidateIDToken(t.Context(), signIDToken(t, secret, alg, testClaims(map[string]any{claimAccessTokenHash: expected})), opts)
			require.NoError(t, err)
			assert.Equal(t, "john", token.Claims.Subject())

			_, err = client.ValidateIDToken(t.Context(), signIDToken(t, jose.JSONWebKey{Key: secret, KeyID: "any"}, alg, testClaims(nil)), opts)
			require.NoError(t, err)

			_, err = client.ValidateIDToken(t.Context(), signIDToken(t, secret, alg, testClaims(map[string]any{claimAccessTokenHash: testAccessHash + "x"})), opts)
			require.ErrorIs(t, err, ErrClaimInvalid)
		})
	}

	valid := signIDToken(t, secret, algHS256, testClaims(nil))

	testCases := []struct {
		name string
		raw  string
		err  error
	}{
		{"ShouldRefuseAnotherSecret", signIDToken(t, []byte(strings.Repeat("x", 64)), algHS256, testClaims(nil)), ErrSignatureInvalid},
		{"ShouldRefuseAnotherMACAlgorithm", signIDToken(t, secret, algHS512, testClaims(nil)), ErrSignatureInvalid},
		{"ShouldRefuseAKeyOfTheServer", signIDToken(t, keys.rsa, algRS256, testClaims(nil)), ErrSignatureInvalid},
		{"ShouldRefuseAChangedToken", valid[:len(valid)-4] + "AAAA", ErrSignatureInvalid},
		{"ShouldRefuseNoSignature", valid[:strings.LastIndex(valid, ".")+1], ErrSignatureInvalid},
		{"ShouldRefuseSeveralAudiences", signIDToken(t, secret, algHS256, testClaims(map[string]any{claimAudience: []string{"client", "other"}, claimAuthorizedParty: "client"})), ErrClaimInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newIDTokenClient(t, keys, withMAC(t, algHS256)).ValidateIDToken(t.Context(), tc.raw, IDTokenOptions{Nonce: testNonce})
			require.ErrorIs(t, err, tc.err)
			assert.NotContains(t, err.Error(), testAuthSecret)
		})
	}

	t.Run("ShouldNotBeAcceptedWithoutTheSetting", func(t *testing.T) {
		symmetric := StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: secret, Algorithm: algHS256}}})
		client := newIDTokenClient(t, keys, func(c *Config) { c.Auth, c.Keys = ClientSecretBasic(testAuthSecret), symmetric })

		_, err := client.ValidateIDToken(t.Context(), valid, IDTokenOptions{Nonce: testNonce})
		require.ErrorIs(t, err, ErrSignatureInvalid)
	})
}

func TestIDTokenMACFlows(t *testing.T) {
	sign := func(t *testing.T, test callbackTest, state State, changes map[string]any) string {
		t.Helper()

		return signIDToken(t, []byte(testAuthSecret), algHS256, test.claims(state, changes))
	}

	t.Run("ShouldSignInAndRefresh", func(t *testing.T) {
		test := newCallbackTest(t, withMAC(t, algHS256))
		state := test.authorize(t)

		tokens := test.tokens(t, state, nil)
		tokens[paramIDToken] = sign(t, test, state, nil)
		test.respond(http.StatusOK, tokens)

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)
		assert.Equal(t, "john", result.IDToken.Claims.Subject())

		_, err = test.client.Refresh(t.Context(), result)
		require.NoError(t, err)
	})

	t.Run("ShouldSignInWithTheHybridFlow", func(t *testing.T) {
		test := newFlowTest(t, withMAC(t, algHS256))
		state := test.authorize(t, WithHybridFlow(HybridCodeIDToken))

		tokens := test.tokens(t, state, nil)
		tokens[paramIDToken] = sign(t, test.callbackTest, state, nil)
		test.respond(http.StatusOK, tokens)

		parameters := test.response(t, state, nil)
		parameters.Set(paramIDToken, sign(t, test.callbackTest, state, map[string]any{claimAccessTokenHash: nil, claimCodeHash: testTokenHash(t, testCode)}))

		_, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, parameters)
		require.NoError(t, err)
	})

	t.Run("ShouldSignInWithAGrant", func(t *testing.T) {
		test := newCallbackTest(t, withMAC(t, algHS256))

		tokens := test.tokens(t, State{}, nil)
		tokens[paramIDToken] = sign(t, test, State{}, map[string]any{claimNonce: nil})
		test.respond(http.StatusOK, tokens)

		result, err := test.client.Password(t.Context(), "john", "password")
		require.NoError(t, err)
		assert.Equal(t, "john", result.IDToken.Claims.Subject())
	})
}

func TestBackChannelLogoutMAC(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name    string
		changes map[string]any
		key     any
		alg     SigningAlg
		err     bool
	}{
		{name: "ShouldAcceptTheSecret", key: []byte(testAuthSecret), alg: algHS256},
		{name: "ShouldRefuseAnotherSecret", key: []byte(strings.Repeat("x", 64)), alg: algHS256, err: true},
		{name: "ShouldRefuseAKeyOfTheServer", key: keys.rsa, alg: algRS256, err: true},
		{name: "ShouldRefuseSeveralAudiences", changes: map[string]any{claimAudience: []string{"client", "other"}}, key: []byte(testAuthSecret), alg: algHS256, err: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(testLogoutClaims(tc.changes))
			require.NoError(t, err)

			sessions := &endedSessions{}
			err = newIDTokenClient(t, keys, withMAC(t, algHS256)).BackChannelLogout(t.Context(), signPayload(t, tc.key, tc.alg, jwtTypeLogout, payload), sessions.end)

			if tc.err {
				require.ErrorIs(t, err, ErrLogoutTokenInvalid)
				assert.Empty(t, sessions.tokens)

				return
			}

			require.NoError(t, err)
			assert.Len(t, sessions.tokens, 1)
		})
	}
}

func withMAC(t *testing.T, alg SigningAlg) func(*Config) {
	t.Helper()

	mac, err := NewIDTokenMAC(testAuthSecret, alg)
	require.NoError(t, err)

	return func(c *Config) {
		c.Auth, c.IDTokenMAC = ClientSecretBasic(testAuthSecret), mac
		c.Keys = keySourceFunc(func(context.Context, string, bool) (*jose.JSONWebKeySet, error) { return nil, assert.AnError })
	}
}
