// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"maps"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGrantOptions(t *testing.T) {
	configured := func(t *testing.T) *Client {
		t.Helper()

		config := newTestProvider(t).config()
		config.Scopes = []string{"openid profile"}

		return newTestClient(t, config)
	}

	testCases := []struct {
		name     string
		opts     []GrantOption
		expected url.Values
	}{
		{"ShouldDefaultToTheConfiguredScopes", nil, url.Values{paramScope: {"openid profile"}}},
		{"ShouldSplitTheScopesOnWhiteSpace", []GrantOption{WithScopes(" a  b\tc", "d\n")}, url.Values{paramScope: {"a b c d"}}},
		{"ShouldUseTheLastScopes", []GrantOption{WithScopes("a"), WithScopes("b")}, url.Values{paramScope: {"b"}}},
		{"ShouldSendNoScope", []GrantOption{WithScopes()}, url.Values{}},
		{
			"ShouldAccumulateTheResources",
			[]GrantOption{WithScopes(), WithResources(testResourceA, ""), WithResources(testResourceB)},
			url.Values{paramResource: {testResourceA, testResourceB}},
		},
		{
			"ShouldSendTheParameters",
			[]GrantOption{WithScopes(), WithParameter(paramAudience, "a"), WithParameter(paramACRValues, "gold")},
			url.Values{paramAudience: {"a"}, paramACRValues: {"gold"}},
		},
		{"ShouldSendNothingForAnEmptyValue", []GrantOption{WithScopes(), WithParameter(paramAudience, "")}, url.Values{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			options, err := configured(t).newGrantOptions(tc.opts)
			require.NoError(t, err)

			expected := url.Values{paramGrantType: {grantTypeClientCredentials}}
			maps.Copy(expected, tc.expected)

			assert.Equal(t, expected, options.grantForm(url.Values{paramGrantType: {grantTypeClientCredentials}}))
		})
	}

	t.Run("ShouldRefuseARelativeResource", func(t *testing.T) {
		for _, resource := range []string{"/api", "https://a.example.com/#secret-value"} {
			_, err := configured(t).newGrantOptions([]GrantOption{WithResources(resource)})

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.Contains(t, err.Error(), "resource")
			assert.NotContains(t, err.Error(), resource)
		}
	})

	for _, name := range refusedGrantParameters {
		t.Run("ShouldRefuseTheParameter_"+name, func(t *testing.T) {
			for _, value := range []string{"secret-value", ""} {
				_, err := configured(t).newGrantOptions([]GrantOption{WithParameter(name, value)})

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.Contains(t, err.Error(), "the "+name+" parameter")
				assert.NotContains(t, err.Error(), "secret-value")
			}
		})
	}

	t.Run("ShouldRefuseAParameterWithoutAName", func(t *testing.T) {
		_, err := configured(t).newGrantOptions([]GrantOption{WithParameter("", "secret-value")})

		require.ErrorIs(t, err, ErrOptionInvalid)
		assert.NotContains(t, err.Error(), "secret-value")
	})

	t.Run("ShouldNotShareTheSlicesOfTheCaller", func(t *testing.T) {
		client := configured(t)
		scopes, resources := []string{"a"}, []string{testResourceA}
		opts := []GrantOption{WithScopes(scopes...), WithResources(resources...)}
		scopes[0], resources[0] = "b", testResourceB

		options, err := client.newGrantOptions(opts)
		require.NoError(t, err)

		assert.Equal(t, []string{"a"}, options.scopes)
		assert.Equal(t, []string{testResourceA}, options.resources)

		options, err = client.newGrantOptions(nil)
		require.NoError(t, err)

		options.scopes[0] = "changed"

		assert.Equal(t, []string{ScopeOpenID, "profile"}, client.config.Scopes)
	})
}

func TestGrantResult(t *testing.T) {
	t.Run("ShouldSendTheFormAndReturnAResult", func(t *testing.T) {
		test := newGrantTest(t, nil, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramExpiresIn: 60, paramScope: "a"})

		result, err := test.grant(t, false, WithScopes("a", "b"), WithResources(testResourceA, testResourceB),
			WithParameter(paramAudience, "api"))
		require.NoError(t, err)

		assert.Equal(t, &Result{
			Version:  1,
			Issuer:   test.provider.URL,
			ClientID: "client",
			Token: Token{
				AccessToken: testAccessToken, TokenType: tokenTypeBearer, Expiry: testNow.Add(time.Minute), Scopes: []string{"a"},
			},
			Scopes:        []string{"a", "b"},
			GrantedScopes: []string{"a"},
			Resources:     []string{testResourceA, testResourceB},
		}, result)

		require.Len(t, test.token.requests, 1)
		assert.Equal(t, url.Values{
			paramGrantType: {grantTypeClientCredentials},
			paramScope:     {"a b"},
			paramResource:  {testResourceA, testResourceB},
			paramAudience:  {"api"},
		}, test.token.requests[0].form)
	})

	t.Run("ShouldGrantTheRequestedScopesWithoutAScope", func(t *testing.T) {
		test := newGrantTest(t, nil, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})

		result, err := test.grant(t, false, WithScopes("a b"))
		require.NoError(t, err)

		assert.Equal(t, []string{"a", "b"}, result.Token.Scopes)
		assert.Equal(t, []string{"a", "b"}, result.GrantedScopes)
	})

	t.Run("ShouldReturnAServerError", func(t *testing.T) {
		test := newGrantTest(t, nil, nil)
		test.token.responses = []http.HandlerFunc{respondInvalidGrant}

		result, err := test.grant(t, false)

		var server *ServerError

		require.ErrorAs(t, err, &server)
		assert.Equal(t, http.StatusBadRequest, server.StatusCode)
		assert.Equal(t, errorInvalidGrant, server.Code)
		assert.Nil(t, result)
	})

	t.Run("ShouldRequireAnIDTokenWhenAsked", func(t *testing.T) {
		test := newGrantTest(t, nil, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})

		result, err := test.grant(t, true)

		require.ErrorIs(t, err, ErrIDTokenMissing)
		assert.Nil(t, result)
	})

	t.Run("ShouldPermitNoIDTokenWhenItIsNotRequired", func(t *testing.T) {
		test := newGrantTest(t, nil, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})

		result, err := test.grant(t, false)
		require.NoError(t, err)

		assert.Nil(t, result.IDToken)
		assert.Nil(t, result.AuthTime)
	})

	t.Run("ShouldValidateAnIDTokenWithoutANonce", func(t *testing.T) {
		test := newGrantTest(t, nil, nil)
		authenticated := testNow.Unix() - 30
		test.token.responses = []http.HandlerFunc{serveJSON(http.StatusOK, map[string]any{
			paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: test.idToken(t, map[string]any{ClaimAuthTime: authenticated}),
		})}

		for _, required := range []bool{true, false} {
			result, err := test.grant(t, required)
			require.NoError(t, err)

			require.NotNil(t, result.IDToken)
			assert.Equal(t, "john", result.IDToken.Claims.Subject())
			assert.Equal(t, &authenticated, result.AuthTime)
			assert.Empty(t, result.Nonce)
		}
	})

	testCases := []struct {
		name    string
		changes map[string]any
	}{
		{"ShouldRefuseAnIDTokenForAnotherClient", map[string]any{claimAudience: "other"}},
		{"ShouldRefuseTheNonceOfAnotherLogin", map[string]any{claimNonce: "other"}},
		{"ShouldRefuseAnIDTokenOfAnotherAccessToken", map[string]any{claimAccessTokenHash: "AAAAAAAAAAAAAAAAAAAAAA"}},
	}

	for _, refused := range testCases {
		t.Run(refused.name, func(t *testing.T) {
			test := newGrantTest(t, nil, nil)
			test.token.responses = []http.HandlerFunc{serveJSON(http.StatusOK, map[string]any{
				paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: test.idToken(t, refused.changes),
			})}

			result, err := test.grant(t, false)

			require.ErrorIs(t, err, ErrClaimInvalid)
			assert.Nil(t, result)
		})
	}

	t.Run("ShouldIgnoreAnIDTokenWithoutOpenID", func(t *testing.T) {
		test := newGrantTest(t, nil, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: "not-a-jwt"})

		result, err := test.grant(t, true, WithScopes("a"))
		require.NoError(t, err)

		assert.Nil(t, result.IDToken)
	})

	t.Run("ShouldNotSendTheRequestWithoutKeys", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Keys = nil }, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})
		test.provider.handle("/jwks", serveJSON(http.StatusServiceUnavailable, map[string]any{}))

		_, err := test.grant(t, false)

		require.ErrorIs(t, err, ErrKeysUnavailable)
		assert.Empty(t, test.token.requests)

		_, err = test.grant(t, false, WithScopes("a"))
		require.NoError(t, err)
	})
}

func TestPrepareGrant(t *testing.T) {
	prepare := func(t *testing.T, openID bool, modify func(map[string]any)) error {
		t.Helper()

		provider := newTestProvider(t)
		metadata := provider.metadata()
		modify(metadata)
		provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, metadata))

		config := provider.config()
		config.Scopes = nil

		client := newTestClient(t, config)

		_, _, err := client.prepareGrant(t.Context(), openID, nil, client.newLoginKey)

		return err
	}

	testCases := []struct {
		name     string
		openID   bool
		modify   func(map[string]any)
		expected error
	}{
		{"ShouldRefuseNoTokenEndpoint", false, func(m map[string]any) { delete(m, metadataTokenEndpoint) }, ErrEndpointMissing},
		{"ShouldRefuseNoUsableAlgorithm", true, func(m map[string]any) { m[metadataIDTokenSigningAlgValuesSupported] = []string{algHS256} }, ErrMetadataUnsupported},
		{"ShouldRefuseNoKeys", true, func(m map[string]any) { delete(m, metadataJWKSURI) }, ErrEndpointMissing},
		{"ShouldNotNeedKeysWithoutOpenID", false, func(m map[string]any) { delete(m, metadataJWKSURI) }, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, prepare(t, tc.openID, tc.modify), tc.expected)
		})
	}
}

func TestCheckEndpoint(t *testing.T) {
	testCases := []struct {
		name     string
		value    string
		loopback bool
		expected error
	}{
		{"ShouldAcceptASecureURL", "https://idp.example.com/revoke", false, nil},
		{"ShouldAcceptAPermittedLoopbackURL", "http://127.0.0.1/revoke", true, nil},
		{"ShouldRefuseNoURL", "", false, ErrEndpointMissing},
		{"ShouldRefuseAnInsecureURL", "http://idp.example.com/revoke", true, ErrURLInsecure},
		{"ShouldRefuseALoopbackURL", "http://127.0.0.1/revoke", false, ErrURLInsecure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newTestProvider(t).config()
			config.AllowInsecureLoopback = tc.loopback

			err := newTestClient(t, config).checkEndpoint(EndpointRevocation, tc.value)

			require.ErrorIs(t, err, tc.expected)

			if tc.expected != nil {
				assert.Contains(t, err.Error(), "revocation")
			}
		})
	}
}

type grantTest struct {
	client   *Client
	provider *testProvider
	token    *testEndpoint
	keys     testKeys
}

func newGrantTest(t *testing.T, configure func(*Config), members map[string]any) grantTest {
	t.Helper()

	test := grantTest{provider: newTestProvider(t), keys: newTestKeys(t)}
	test.token = &testEndpoint{responses: []http.HandlerFunc{serveJSON(http.StatusOK, members)}}
	test.provider.handle("/token", test.token.ServeHTTP)

	config := test.provider.config()
	config.Keys = testPublicKeys(test.keys)

	if configure != nil {
		configure(&config)
	}

	test.client = newTestClient(t, config)

	return test
}

func (g grantTest) idToken(t *testing.T, changes map[string]any) string {
	t.Helper()

	claims := testClaims(map[string]any{claimIssuer: g.provider.URL, claimAccessTokenHash: testAccessHash})
	delete(claims, paramNonce)

	maps.Copy(claims, changes)

	return signIDToken(t, g.keys.rsa, algRS256, claims)
}

func (g grantTest) grant(t *testing.T, idTokenRequired bool, opts ...GrantOption) (*Result, error) {
	t.Helper()

	options, err := g.client.newGrantOptions(opts)
	require.NoError(t, err)

	resolved, key, err := g.client.prepareGrant(t.Context(), hasOpenID(options.scopes), options.details, g.client.newLoginKey)
	if err != nil {
		return nil, err
	}

	form := options.grantForm(url.Values{paramGrantType: {grantTypeClientCredentials}})

	return g.client.grantResult(t.Context(), resolved, options, form, idTokenRequired, key)
}
