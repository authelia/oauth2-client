// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientCredentials(t *testing.T) {
	t.Run("ShouldSendTheFormWithBasic", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Scopes = []string{"a b"} }, grantedMembers)

		result, err := test.client.ClientCredentials(t.Context(), WithResources(testResourceA))
		require.NoError(t, err)

		assert.Equal(t, testAccessToken, result.Token.AccessToken)
		assert.Empty(t, result.Token.RefreshToken)
		assert.Equal(t, []string{"a", "b"}, result.GrantedScopes)

		require.Len(t, test.token.requests, 1)
		assert.Equal(t, url.Values{
			paramGrantType: {grantTypeClientCredentials}, paramScope: {"a b"}, paramResource: {testResourceA},
		}, test.token.requests[0].form)
		assert.Equal(t, testBasicHeader, test.token.requests[0].header.Get(headerAuthorization))
	})

	t.Run("ShouldSendTheFormWithTryBoth", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Scopes, c.Auth = nil, ClientSecretTryBoth(testSecret) }, nil)
		test.token.responses = []http.HandlerFunc{respondInvalidClient, serveJSON(http.StatusOK, grantedMembers)}

		_, err := test.client.ClientCredentials(t.Context())
		require.NoError(t, err)

		require.Len(t, test.token.requests, 2)
		assert.Equal(t, url.Values{paramGrantType: {grantTypeClientCredentials}}, test.token.requests[0].form)
		assert.Equal(t, testBasicHeader, test.token.requests[0].header.Get(headerAuthorization))
		assert.Equal(t, url.Values{
			paramGrantType: {grantTypeClientCredentials}, paramClientID: {"client"}, paramClientSecret: {testSecret},
		}, test.token.requests[1].form)
	})

	t.Run("ShouldIgnoreAnIDToken", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Scopes = nil }, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: "not-a-jwt"})

		result, err := test.client.ClientCredentials(t.Context())
		require.NoError(t, err)

		assert.Nil(t, result.IDToken)
	})

	t.Run("ShouldRefuseTheOpenIDScope", func(t *testing.T) {
		test := newGrantTest(t, nil, grantedMembers)

		for _, opts := range [][]GrantOption{nil, {WithScopes("a openid")}} {
			result, err := test.client.ClientCredentials(t.Context(), opts...)

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.Nil(t, result)
		}

		assert.Zero(t, test.provider.calls.Load())

		_, err := test.client.ClientCredentials(t.Context(), WithScopes("a"))
		require.NoError(t, err)
		require.Len(t, test.token.requests, 1)
		assert.Equal(t, "a", test.token.requests[0].form.Get(paramScope))
	})

	t.Run("ShouldRefuseAPublicClient", func(t *testing.T) {
		for _, auth := range []ClientAuth{NoClientSecret(), authFunc(nil)} {
			test := newGrantTest(t, func(c *Config) { c.Scopes, c.Auth = nil, auth }, grantedMembers)

			result, err := test.client.ClientCredentials(t.Context())

			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Nil(t, result)
			assert.Zero(t, test.provider.calls.Load())
		}
	})

	t.Run("ShouldRefuseAnInvalidOption", func(t *testing.T) {
		test := newGrantTest(t, nil, grantedMembers)

		_, err := test.client.ClientCredentials(t.Context(), WithParameter(paramGrantType, grantTypePassword))

		require.ErrorIs(t, err, ErrOptionInvalid)
		assert.Zero(t, test.provider.calls.Load())
	})
}

func TestPassword(t *testing.T) {
	t.Run("ShouldSendTheForm", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Scopes = []string{"a"} }, grantedMembers)

		result, err := test.client.Password(t.Context(), testUsername, testPassword, WithParameter(paramAudience, "api"))
		require.NoError(t, err)

		assert.Equal(t, testAccessToken, result.Token.AccessToken)

		require.Len(t, test.token.requests, 1)
		assert.Equal(t, url.Values{
			paramGrantType: {grantTypePassword}, paramUsername: {testUsername}, paramPassword: {testPassword}, paramScope: {"a"},
			paramAudience: {"api"},
		}, test.token.requests[0].form)
		assert.Equal(t, testBasicHeader, test.token.requests[0].header.Get(headerAuthorization))
	})

	testCases := []struct{ name, username, password string }{
		{"ShouldRefuseAnEmptyUsername", "", testPassword},
		{"ShouldRefuseAnEmptyPassword", testUsername, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newGrantTest(t, nil, grantedMembers)

			result, err := test.client.Password(t.Context(), tc.username, tc.password)

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.Nil(t, result)
			assert.NotContains(t, err.Error(), testUsername)
			assert.NotContains(t, err.Error(), testPassword)
			assert.Zero(t, test.provider.calls.Load())
		})
	}

	t.Run("ShouldValidateAnIDToken", func(t *testing.T) {
		test := newGrantTest(t, nil, nil)
		test.token.responses = []http.HandlerFunc{serveJSON(http.StatusOK, map[string]any{
			paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: test.idToken(t, nil),
		})}

		result, err := test.client.Password(t.Context(), testUsername, testPassword)
		require.NoError(t, err)

		require.NotNil(t, result.IDToken)
		assert.Equal(t, "john", result.IDToken.Claims.Subject())
	})

	t.Run("ShouldRefuseAnInvalidIDToken", func(t *testing.T) {
		test := newGrantTest(t, nil, nil)
		test.token.responses = []http.HandlerFunc{serveJSON(http.StatusOK, map[string]any{
			paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: test.idToken(t, map[string]any{claimAudience: "other"}),
		})}

		result, err := test.client.Password(t.Context(), testUsername, testPassword)

		require.ErrorIs(t, err, ErrClaimInvalid)
		assert.Nil(t, result)
	})

	t.Run("ShouldNotRequireAnIDToken", func(t *testing.T) {
		test := newGrantTest(t, nil, grantedMembers)

		result, err := test.client.Password(t.Context(), testUsername, testPassword)
		require.NoError(t, err)

		assert.Nil(t, result.IDToken)
	})

	t.Run("ShouldNotSendThePasswordWithoutKeys", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Keys = nil }, grantedMembers)
		test.provider.handle("/jwks", serveJSON(http.StatusServiceUnavailable, map[string]any{}))

		_, err := test.client.Password(t.Context(), testUsername, testPassword)

		require.ErrorIs(t, err, ErrKeysUnavailable)
		assert.Empty(t, test.token.requests)
	})

	t.Run("ShouldReturnAServerError", func(t *testing.T) {
		test := newGrantTest(t, nil, nil)
		test.token.responses = []http.HandlerFunc{respondInvalidGrant}

		result, err := test.client.Password(t.Context(), testUsername, testPassword)

		var server *ServerError

		require.ErrorAs(t, err, &server)
		assert.Equal(t, errorInvalidGrant, server.Code)
		assert.Nil(t, result)
		assert.NotContains(t, err.Error(), testUsername)
		assert.NotContains(t, err.Error(), testPassword)
		assert.Len(t, test.token.requests, 1)
	})
}

func TestJWTBearer(t *testing.T) {
	t.Run("ShouldSendTheForm", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Scopes = []string{"a"} }, grantedMembers)

		result, err := test.client.JWTBearer(t.Context(), testAssertion, WithResources(testResourceA))
		require.NoError(t, err)

		assert.Equal(t, testAccessToken, result.Token.AccessToken)

		require.Len(t, test.token.requests, 1)
		assert.Equal(t, url.Values{
			paramGrantType: {grantTypeJWTBearer}, paramAssertion: {testAssertion}, paramScope: {"a"},
			paramResource: {testResourceA},
		}, test.token.requests[0].form)
		assert.Equal(t, testBasicHeader, test.token.requests[0].header.Get(headerAuthorization))
	})

	t.Run("ShouldRefuseAnEmptyAssertion", func(t *testing.T) {
		test := newGrantTest(t, nil, grantedMembers)

		result, err := test.client.JWTBearer(t.Context(), "")

		require.ErrorIs(t, err, ErrOptionInvalid)
		assert.Nil(t, result)
		assert.Zero(t, test.provider.calls.Load())
	})

	t.Run("ShouldNotRequireAnIDToken", func(t *testing.T) {
		test := newGrantTest(t, nil, grantedMembers)

		result, err := test.client.JWTBearer(t.Context(), testAssertion)
		require.NoError(t, err)

		assert.Nil(t, result.IDToken)
	})

	t.Run("ShouldValidateAnIDToken", func(t *testing.T) {
		test := newGrantTest(t, nil, nil)
		test.token.responses = []http.HandlerFunc{serveJSON(http.StatusOK, map[string]any{
			paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: test.idToken(t, nil),
		})}

		result, err := test.client.JWTBearer(t.Context(), testAssertion)
		require.NoError(t, err)

		require.NotNil(t, result.IDToken)
	})

	t.Run("ShouldIdentifyAPublicClient", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Scopes, c.Auth = nil, NoClientSecret() }, grantedMembers)

		_, err := test.client.JWTBearer(t.Context(), testAssertion)
		require.NoError(t, err)

		require.Len(t, test.token.requests, 1)
		assert.Equal(t, url.Values{
			paramGrantType: {grantTypeJWTBearer}, paramAssertion: {testAssertion}, paramClientID: {"client"},
		}, test.token.requests[0].form)
		assert.Empty(t, test.token.requests[0].header.Get(headerAuthorization))
	})

	t.Run("ShouldNotHaveTheAssertionInAnError", func(t *testing.T) {
		testCases := []struct {
			name    string
			respond http.HandlerFunc
		}{
			{"ShouldNotHaveItInAServerError", respondInvalidGrant},
			{"ShouldNotHaveItInAnErrorPage", serveContent(http.StatusBadGateway, "text/html", testAssertion)},
			{"ShouldNotHaveItInAnUnusableResponse", serveContent(http.StatusOK, contentTypeJSON, testAssertion)},
			{"ShouldNotHaveItInAFailureOfTheRequest", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newGrantTest(t, nil, nil)
				test.token.responses = []http.HandlerFunc{tc.respond}

				_, err := test.client.JWTBearer(t.Context(), testAssertion)

				require.Error(t, err)
				assert.NotContains(t, err.Error(), testAssertion)
				assert.NotEmpty(t, test.token.requests)
			})
		}
	})
}
