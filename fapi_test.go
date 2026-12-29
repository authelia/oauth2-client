// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClientFAPI(t *testing.T) {
	keys := newTestKeys(t)

	endpoint := "https://idp.example.com/endpoint"

	assertion := func(key any, alg SigningAlg, opts ...AssertionOption) func(*Config) {
		auth, err := PrivateKeyJWT(key, alg, "", opts...)
		require.NoError(t, err)

		return func(c *Config) { c.Auth = auth }
	}

	objects := func(key any, alg SigningAlg) func(*Config) {
		requests, err := NewRequestObjects(key, alg, "")
		require.NoError(t, err)

		return func(c *Config) { c.RequestObjects = requests }
	}

	mac, err := NewIDTokenMAC(testSecret+testSecret+testSecret, algHS256)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     func(config *Config)
		expected []string
	}{
		{name: "ShouldAcceptTheProfile"},
		// FAPI 2.0 Security Profile Section 5.3.3.1.
		{name: "ShouldAcceptMutualTLS", have: func(c *Config) { c.Auth, c.HTTPClient, c.DPoP = TLSClientAuth(), &http.Client{}, nil }},
		{name: "ShouldAcceptASelfSignedCertificate", have: func(c *Config) { c.Auth, c.HTTPClient, c.DPoP = SelfSignedTLSClientAuth(), &http.Client{}, nil }},
		{name: "ShouldAcceptUnboundDPoPTokensWithMutualTLS", have: func(c *Config) { c.MutualTLS, c.HTTPClient, c.AllowUnboundTokens = true, &http.Client{}, true }},
		{name: "ShouldRefuseASecret", have: func(c *Config) { c.Auth = ClientSecretBasic(testSecret) }, expected: []string{"Config.Auth"}},
		{name: "ShouldRefuseAPublicClient", have: func(c *Config) { c.Auth = NoClientSecret() }, expected: []string{"Config.Auth"}},
		{name: "ShouldRefuseAnAuthenticationWithoutAMethod", have: func(c *Config) { c.Auth = testFAPIAuth{} }, expected: []string{"Config.Auth"}},
		{name: "ShouldRefuseTheTokenEndpointAudience", have: assertion(keys.ecdsa, algES256, WithTokenEndpointAudience()), expected: []string{"Config.Auth"}},
		{name: "ShouldRefuseUnboundTokens", have: func(c *Config) { c.DPoP = nil }, expected: []string{"Config.DPoP"}},
		{name: "ShouldRefuseToAllowUnboundTokens", have: func(c *Config) { c.AllowUnboundTokens = true }, expected: []string{"Config.DPoP"}},
		{name: "ShouldRefuseNoDiscovery", have: func(c *Config) { c.Discovery = DiscoveryDisabled }, expected: []string{"Config.Metadata"}},
		{name: "ShouldRefuseAConfiguredEndpoint", have: func(c *Config) { c.Metadata.TokenEndpoint = endpoint }, expected: []string{"Config.Metadata"}},
		{name: "ShouldRefuseAConfiguredOperation", have: func(c *Config) { c.Metadata.RevocationEndpoint = endpoint }, expected: []string{"Config.Metadata"}},
		{name: "ShouldRefuseAConfiguredAlias", have: func(c *Config) { c.Metadata.MTLSEndpointAliases.TokenEndpoint = endpoint }, expected: []string{"Config.Metadata"}},
		{name: "ShouldRefuseAConfiguredAliasOfAnOperation", have: func(c *Config) { c.Metadata.MTLSEndpointAliases.RevocationEndpoint = endpoint }, expected: []string{"Config.Metadata"}},
		{name: "ShouldAcceptAConfiguredList", have: func(c *Config) { c.Metadata.ScopesSupported = []string{"a"} }},
		// FAPI 2.0 Security Profile Section 5.3.3.2.
		{name: "ShouldRefuseNoPAR", have: func(c *Config) { c.RequirePAR = false }, expected: []string{"Config.RequirePAR"}},
		{name: "ShouldRefuseNoIssuerParameter", have: func(c *Config) { c.AllowMissingIssuerParameter = true }, expected: []string{"Config.AllowMissingIssuerParameter"}},
		{name: "ShouldRefuseAnInsecureRedirectURI", have: func(c *Config) { c.AllowInsecureRedirectURI = true }, expected: []string{"Config.AllowInsecureRedirectURI"}},
		{name: "ShouldAcceptASignedResponse", have: func(c *Config) { c.AllowMissingIssuerParameter, c.ResponseMode = true, ResponseModeJWT }},
		// FAPI 2.0 Security Profile Section 5.4.1.
		{name: "ShouldAcceptEdDSA", have: func(c *Config) { c.IDTokenSigningAlg, c.UserInfoSigningAlg = SigningAlgEdDSA, SigningAlgEd25519 }},
		{name: "ShouldAcceptPS256", have: assertion(keys.rsa, SigningAlgPS256)},
		{name: "ShouldRefuseAnotherAlgorithmOfTheAssertion", have: assertion(keys.rsa, algRS256), expected: []string{"signing algorithm"}},
		{name: "ShouldRefuseAnotherAlgorithmOfTheRequestObject", have: objects(keys.rsa, algRS256), expected: []string{"signing algorithm"}},
		{name: "ShouldAcceptARequestObject", have: objects(keys.ecdsa, algES256)},
		{name: "ShouldRefuseAnotherPermittedAlgorithm", have: func(c *Config) { c.PermittedSigningAlgs = []SigningAlg{algES256, algRS256} }, expected: []string{"signing algorithm"}},
		{name: "ShouldRefuseAnotherAlgorithmOfTheIDToken", have: func(c *Config) { c.IDTokenSigningAlg = algRS256 }, expected: []string{"signing algorithm"}},
		{name: "ShouldRefuseAnotherAlgorithmOfTheResponse", have: func(c *Config) { c.AuthorizationSigningAlg = algRS256 }, expected: []string{"signing algorithm"}},
		{name: "ShouldRefuseAnotherAlgorithmOfUserInfo", have: func(c *Config) { c.UserInfoSigningAlg = algRS256 }, expected: []string{"signing algorithm"}},
		{name: "ShouldRefuseAnotherAlgorithmOfTheIntrospection", have: func(c *Config) { c.IntrospectionSigningAlg = algRS256 }, expected: []string{"signing algorithm"}},
		{name: "ShouldRefuseTheClientSecretForIDTokens", have: func(c *Config) { c.IDTokenMAC = mac }, expected: []string{"signing algorithm"}},

		{
			name: "ShouldNameEverythingWhichIsWrong",
			have: func(c *Config) {
				c.Auth, c.DPoP, c.Discovery = ClientSecretBasic(testSecret), nil, DiscoveryDisabled
				c.RequirePAR, c.AllowMissingIssuerParameter, c.UserInfoSigningAlg = false, true, algRS256
			},
			expected: []string{"Config.Auth", "Config.DPoP", "Config.Metadata", "Config.RequirePAR", "Config.AllowMissingIssuerParameter", "signing algorithm"},
		},
		{
			name: "ShouldCheckNothingWithoutTheSetting",
			have: func(c *Config) { *c = Config{Issuer: c.Issuer, ClientID: c.ClientID, Auth: NoClientSecret()} },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{Issuer: "https://idp.example.com", ClientID: "client"}
			withFAPI(t, keys)(&config)

			if tc.have != nil {
				tc.have(&config)
			}

			client, err := NewClient(config)

			if tc.expected == nil {
				require.NoError(t, err)

				return
			}

			assert.Nil(t, client)
			require.ErrorIs(t, err, ErrConfigInvalid)

			for _, expected := range tc.expected {
				assert.ErrorContains(t, err, expected)
			}
		})
	}
}

func TestNewClientFAPI1Baseline(t *testing.T) {
	keys := newTestKeys(t)

	private, err := PrivateKeyJWT(keys.rsa, algRS256, "key")
	require.NoError(t, err)

	secret, err := ClientSecretJWT(testSecret+testSecret+testSecret, algHS256)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     func(config *Config)
		expected []string
	}{
		// FAPI 1.0 Part 1: Baseline Section 5.2.2.
		{name: "ShouldAcceptAPublicClient"},
		{name: "ShouldAcceptAPrivateKey", have: func(c *Config) { c.Auth = private }},
		{name: "ShouldAcceptASecretWhichSigns", have: func(c *Config) { c.Auth = secret }},
		{name: "ShouldAcceptMutualTLS", have: func(c *Config) { c.Auth = TLSClientAuth() }},
		{name: "ShouldAcceptASelfSignedCertificate", have: func(c *Config) { c.Auth = SelfSignedTLSClientAuth() }},
		{name: "ShouldRefuseASecretInAHeader", have: func(c *Config) { c.Auth = ClientSecretBasic(testSecret) }, expected: []string{"Config.Auth"}},
		{name: "ShouldRefuseASecretInTheBody", have: func(c *Config) { c.Auth = ClientSecretPost(testSecret) }, expected: []string{"Config.Auth"}},
		{name: "ShouldRefuseAnAuthenticationWithoutAMethod", have: func(c *Config) { c.Auth = testFAPIAuth{} }, expected: []string{"Config.Auth"}},
		{name: "ShouldRefuseAnInsecureRedirectURI", have: func(c *Config) { c.AllowInsecureRedirectURI = true }, expected: []string{"Config.AllowInsecureRedirectURI"}},
		// FAPI 1.0 Part 1: Baseline Section 5.2.3.
		{name: "ShouldRefuseNoDiscovery", have: func(c *Config) { c.Discovery = DiscoveryDisabled }, expected: []string{"Config.Metadata"}},
		{name: "ShouldRefuseASharedRedirectURI", have: func(c *Config) { c.SharedRedirectURI = true }, expected: []string{"Config.SharedRedirectURI"}},
		{name: "ShouldRefuseNoNonce", have: func(c *Config) { c.DisableNonce = true }, expected: []string{"Config.DisableNonce"}},
		{name: "ShouldAcceptRS256", have: func(c *Config) { c.IDTokenSigningAlg = algRS256 }},
		{name: "ShouldAcceptAdvancedToo", have: withFAPI1Advanced(t, keys)},
		{name: "ShouldCheckAdvancedToo", have: func(c *Config) { c.RequireFAPI1Advanced = true }, expected: []string{"Part 2: Advanced", "Config.MutualTLS"}},
		{
			name: "ShouldNameEverythingWhichIsWrong",
			have: func(c *Config) {
				c.Auth, c.SharedRedirectURI, c.DisableNonce = ClientSecretBasic(testSecret), true, true
			},
			expected: []string{"Part 1: Baseline", "Config.Auth", "Config.SharedRedirectURI", "Config.DisableNonce"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{
				Issuer: "https://idp.example.com", ClientID: "client", Auth: NoClientSecret(), HTTPClient: &http.Client{}, RequireFAPI1Baseline: true,
			}

			if tc.have != nil {
				tc.have(&config)
			}

			client, err := NewClient(config)

			if tc.expected == nil {
				require.NoError(t, err)
				assert.Equal(t, config.RequireFAPI1Advanced, client.config.RequireStateHash)
				assert.Equal(t, !config.RequireFAPI1Advanced, slices.Contains(client.config.PermittedSigningAlgs, algRS256))

				return
			}

			assert.Nil(t, client)
			require.ErrorIs(t, err, ErrConfigInvalid)

			for _, expected := range tc.expected {
				assert.ErrorContains(t, err, expected)
			}
		})
	}
}

func TestNewClientFAPI1Advanced(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name     string
		have     func(config *Config)
		expected []string
	}{
		{name: "ShouldAcceptTheProfile"},
		{name: "ShouldAcceptBothProfiles", have: func(c *Config) { c.RequireFAPI2, c.RequirePAR = true, true }},
		{name: "ShouldCheckTheOtherProfileToo", have: func(c *Config) { c.RequireFAPI2 = true }, expected: []string{"FAPI 2.0", "Config.RequirePAR"}},
		// FAPI 1.0 Part 2: Advanced Section 5.2.2.
		{name: "ShouldAcceptMutualTLS", have: func(c *Config) { c.Auth, c.MutualTLS = TLSClientAuth(), false }},
		{name: "ShouldRefuseASecret", have: func(c *Config) { c.Auth = ClientSecretBasic(testSecret) }, expected: []string{"Config.Auth"}},
		{name: "ShouldRefuseAPublicClient", have: func(c *Config) { c.Auth = NoClientSecret() }, expected: []string{"Config.Auth"}},
		// FAPI 1.0 Part 2: Advanced Section 5.2.3.
		{name: "ShouldRefuseDPoPInsteadOfMutualTLS", have: func(c *Config) {
			c.MutualTLS, c.DPoP = false, StaticDPoPKey(newTestDPoPKey(t, keys.ecdsa, algES256))
		}, expected: []string{"Config.MutualTLS"}},
		{name: "ShouldRefuseUnsignedRequests", have: func(c *Config) { c.RequestObjects = nil }, expected: []string{"Config.RequestObjects"}},
		// FAPI 1.0 Part 1: Baseline Section 5.2.3.
		{name: "ShouldRefuseNoDiscovery", have: func(c *Config) { c.Discovery = DiscoveryDisabled }, expected: []string{"Config.Metadata"}},
		{name: "ShouldRefuseASharedRedirectURI", have: func(c *Config) { c.SharedRedirectURI = true }, expected: []string{"Config.SharedRedirectURI"}},
		{name: "ShouldRefuseNoNonce", have: func(c *Config) { c.DisableNonce = true }, expected: []string{"Config.DisableNonce"}},
		{name: "ShouldRefuseAnInsecureRedirectURI", have: func(c *Config) { c.AllowInsecureRedirectURI = true }, expected: []string{"Config.AllowInsecureRedirectURI"}},
		// FAPI 1.0 Part 2: Advanced Section 8.6.
		{name: "ShouldAcceptPS256", have: func(c *Config) { c.IDTokenSigningAlg = SigningAlgPS256 }},
		{name: "ShouldRefuseEdDSA", have: func(c *Config) { c.IDTokenSigningAlg = SigningAlgEdDSA }, expected: []string{"signing algorithm"}},
		{name: "ShouldRefuseRS256", have: func(c *Config) { c.PermittedSigningAlgs = []SigningAlg{algRS256} }, expected: []string{"signing algorithm"}},
		{
			name:     "ShouldNameEverythingWhichIsWrong",
			have:     func(c *Config) { c.Auth, c.MutualTLS, c.RequestObjects = NoClientSecret(), false, nil },
			expected: []string{"FAPI 1.0", "Config.Auth", "Config.MutualTLS", "Config.RequestObjects"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{Issuer: "https://idp.example.com", ClientID: "client", HTTPClient: &http.Client{}}
			withFAPI1Advanced(t, keys)(&config)

			if tc.have != nil {
				tc.have(&config)
			}

			client, err := NewClient(config)

			if tc.expected == nil {
				require.NoError(t, err)
				assert.True(t, client.config.RequireStateHash)
				assert.Equal(t, []SigningAlg{SigningAlgPS256, SigningAlgES256}, client.config.PermittedSigningAlgs)

				return
			}

			assert.Nil(t, client)
			require.ErrorIs(t, err, ErrConfigInvalid)

			for _, expected := range tc.expected {
				assert.ErrorContains(t, err, expected)
			}
		})
	}
}

func TestClientOptions(t *testing.T) {
	testCases := []struct {
		name     string
		have     []ClientOption
		expected string
	}{
		{name: "ShouldRequireNothing"},
		{name: "ShouldRequireFAPI1Baseline", have: []ClientOption{WithRequireFAPI1Baseline()}, expected: "FAPI 1.0 Part 1: Baseline"},
		{name: "ShouldRequireFAPI1Advanced", have: []ClientOption{WithRequireFAPI1Advanced()}, expected: "FAPI 1.0 Part 2: Advanced"},
		{name: "ShouldRequireFAPI2", have: []ClientOption{WithRequireFAPI2()}, expected: "the FAPI 2.0 Security Profile"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{Issuer: "https://idp.example.com", ClientID: "client", Auth: ClientSecretBasic(testSecret)}

			_, err := NewClient(config, tc.have...)
			assert.False(t, config.RequireFAPI1Baseline)
			assert.False(t, config.RequireFAPI1Advanced)
			assert.False(t, config.RequireFAPI2)

			if tc.expected == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestFAPI1BaselineRequests(t *testing.T) {
	testCases := []struct {
		name        string
		configure   func(*Config)
		redirectURI string
		have        []AuthorizeOption
		err         error
	}{
		{name: "ShouldAcceptTheCodeFlow"},
		{name: "ShouldAcceptTheCodeFlowWithoutOpenID", have: []AuthorizeOption{WithScopes("accounts")}},
		{name: "ShouldAcceptTheHybridFlow", have: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}},
		{name: "ShouldRefuseTheImplicitFlow", have: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, err: ErrOptionInvalid},
		{name: "ShouldRefuseAPrivateUseScheme", redirectURI: "com.example.app:/cb", err: ErrOptionInvalid},
		{name: "ShouldRefuseALoopbackRedirect", redirectURI: "http://127.0.0.1/cb", err: ErrOptionInvalid},
		{
			name:        "ShouldAcceptALoopbackRedirectInTests",
			configure:   func(c *Config) { c.AllowInsecureLoopback = true },
			redirectURI: "http://127.0.0.1/cb",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newFAPI1BaselineTest(t, tc.configure)

			request, err := test.client.Authorize(t.Context(), cmp.Or(tc.redirectURI, testRedirectURI), tc.have...)
			require.ErrorIs(t, err, tc.err)

			if tc.err != nil {
				assert.ErrorContains(t, err, "RequireFAPI1Baseline")

				return
			}

			// FAPI 1.0 Part 1: Baseline Section 5.2.3.
			query := queryOf(t, request.URL)
			assert.Equal(t, challengeMethodS256, query.Get(paramCodeChallengeMethod))
			assert.NotEmpty(t, query.Get(paramCodeChallenge))
			assert.NotEmpty(t, query.Get(paramState))
			assert.Equal(t, slices.Contains(request.State.Scopes, ScopeOpenID), query.Has(paramNonce))
		})
	}

	t.Run("ShouldRefuseThePasswordGrant", func(t *testing.T) {
		_, err := newFAPI1BaselineTest(t, nil).client.Password(t.Context(), "john", testSecret)
		require.ErrorIs(t, err, ErrOptionInvalid)
		assert.ErrorContains(t, err, "RequireFAPI1Baseline")
	})
}

func TestFAPI1AdvancedRequests(t *testing.T) {
	keys := newTestKeys(t)

	hybrid, signed := WithHybridFlow(HybridCodeIDToken), WithResponseMode(ResponseModeJWT)

	testCases := []struct {
		name        string
		configure   func(*Config)
		redirectURI string
		have        []AuthorizeOption
		err         error
	}{
		{name: "ShouldAcceptTheHybridFlow", have: []AuthorizeOption{hybrid}},
		{name: "ShouldAcceptTheHybridFlowInAFragment", have: []AuthorizeOption{hybrid, WithResponseMode(ResponseModeFragment)}},
		{name: "ShouldAcceptASignedCodeResponse", have: []AuthorizeOption{signed}},
		{name: "ShouldAcceptASignedCodeResponseWithoutOpenID", have: []AuthorizeOption{signed, WithScopes("accounts")}},
		{name: "ShouldRefuseAnUnsignedCodeResponse", err: ErrOptionInvalid},
		{name: "ShouldRefuseAnotherSignedResponseMode", have: []AuthorizeOption{WithResponseMode(ResponseModeQueryJWT)}, err: ErrOptionInvalid},
		{name: "ShouldRefuseTheImplicitFlow", have: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, err: ErrOptionInvalid},
		{name: "ShouldRefuseAnAccessTokenInTheResponse", have: []AuthorizeOption{WithHybridFlow(HybridCodeIDTokenToken)}, err: ErrOptionInvalid},
		{name: "ShouldRefuseAPrivateUseScheme", redirectURI: "com.example.app:/cb", have: []AuthorizeOption{signed}, err: ErrOptionInvalid},
		{name: "ShouldRefuseALoopbackRedirect", redirectURI: "http://127.0.0.1/cb", have: []AuthorizeOption{signed}, err: ErrOptionInvalid},
		{
			name:        "ShouldAcceptALoopbackRedirectInTests",
			configure:   func(c *Config) { c.AllowInsecureLoopback = true },
			redirectURI: "http://127.0.0.1/cb",
			have:        []AuthorizeOption{signed},
		},
		{
			name:      "ShouldRefuseADPoPKeyOfAnotherAlgorithm",
			configure: func(c *Config) { c.DPoP = StaticDPoPKey(newTestDPoPKey(t, keys.rsa, algRS256)) },
			have:      []AuthorizeOption{signed},
			err:       ErrConfigInvalid,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newFAPI1AdvancedTest(t, keys, tc.configure)

			request, err := test.client.Authorize(t.Context(), cmp.Or(tc.redirectURI, testRedirectURI), tc.have...)
			require.ErrorIs(t, err, tc.err)

			if tc.err != nil {
				return
			}

			// FAPI 1.0 Part 2: Advanced Section 5.2.3.
			query := queryOf(t, request.URL)
			assert.NotEmpty(t, query.Get(paramRequest))
			assert.Equal(t, "client", query.Get(paramClientID))
			assert.Equal(t, cmp.Or(request.State.ResponseType, responseTypeCode), query.Get(paramResponseType))
			assert.Equal(t, strings.Join(request.State.Scopes, " "), query.Get(paramScope))
		})
	}

	t.Run("ShouldRefuseThePasswordGrant", func(t *testing.T) {
		_, err := newFAPI1AdvancedTest(t, keys, nil).client.Password(t.Context(), "john", testSecret)
		require.ErrorIs(t, err, ErrOptionInvalid)
		assert.ErrorContains(t, err, "RequireFAPI1Advanced")
	})
}

func TestFAPIRequests(t *testing.T) {
	keys := newTestKeys(t)

	authorize := func(opts ...AuthorizeOption) func(*testing.T, *Client) error {
		return func(t *testing.T, client *Client) error {
			t.Helper()

			_, err := client.Authorize(t.Context(), testRedirectURI, opts...)

			return err
		}
	}

	testCases := []struct {
		name      string
		configure func(*Config)
		have      func(*testing.T, *Client) error
		err       error
	}{
		{name: "ShouldAcceptALogin", have: authorize()},
		{name: "ShouldRefuseAnImplicitFlow", configure: withoutDPoP, have: authorize(WithImplicitFlow(ImplicitIDToken)), err: ErrOptionInvalid},
		{name: "ShouldRefuseAHybridFlow", configure: withoutDPoP, have: authorize(WithHybridFlow(HybridCodeIDToken)), err: ErrOptionInvalid},
		{
			name:      "ShouldRefuseAnUnsignedResponseWithoutTheIssuerParameter",
			configure: func(c *Config) { c.AllowMissingIssuerParameter, c.ResponseMode = true, ResponseModeQueryJWT },
			have:      authorize(WithResponseMode(ResponseModeQuery)),
			err:       ErrOptionInvalid,
		},
		{
			name:      "ShouldRefuseADPoPKeyOfAnotherAlgorithm",
			configure: func(c *Config) { c.DPoP = StaticDPoPKey(newTestDPoPKey(t, keys.rsa, algRS256)) },
			have:      authorize(),
			err:       ErrConfigInvalid,
		},
		{
			// FAPI 2.0 Security Profile Section 5.3.2.1.
			name: "ShouldRefuseThePasswordGrant",
			have: func(t *testing.T, client *Client) error {
				t.Helper()

				_, err := client.Password(t.Context(), "john", testSecret)

				return err
			},
			err: ErrOptionInvalid,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, func(_ *testProvider, m map[string]any) {
				m[metadataIDTokenSigningAlgValuesSupported] = []string{algRS256, algES256}
			}, func(c *Config) {
				withFAPI(t, keys)(c)

				if tc.configure != nil {
					tc.configure(c)
				}
			})

			require.ErrorIs(t, tc.have(t, test.client), tc.err)

			if tc.err == nil {
				assert.Len(t, test.par.requests, 1)
			} else {
				assert.Empty(t, test.par.requests)
			}
		})
	}

	t.Run("ShouldSelectAnAlgorithmOfTheProfile", func(t *testing.T) {
		test := newAuthorizeTest(t, func(_ *testProvider, m map[string]any) {
			m[metadataIDTokenSigningAlgValuesSupported] = []string{algRS256, algES256}
		}, withFAPI(t, keys))

		resolved, err := test.client.resolve(t.Context())
		require.NoError(t, err)
		assert.EqualValues(t, algES256, resolved.idTokenAlg)
	})
}

func newFAPI1BaselineTest(t *testing.T, configure func(*Config)) authorizeTest {
	t.Helper()

	return newAuthorizeTest(t, nil, func(c *Config) {
		c.RequireFAPI1Baseline, c.Auth = true, NoClientSecret()

		if configure != nil {
			configure(c)
		}
	})
}

func newFAPI1AdvancedTest(t *testing.T, keys testKeys, configure func(*Config)) authorizeTest {
	t.Helper()

	return newAuthorizeTest(t, func(_ *testProvider, m map[string]any) {
		m[metadataIDTokenSigningAlgValuesSupported] = []string{algRS256, algES256}
		m[metadataAuthorizationSigningAlgValuesSupported] = []string{algRS256, algES256}
	}, func(c *Config) {
		withFAPI1Advanced(t, keys)(c)

		if configure != nil {
			configure(c)
		}
	})
}

type testFAPIAuth struct {
	noClientSecret
}

func (testFAPIAuth) Methods() []string {
	return nil
}

func withoutDPoP(c *Config) {
	c.DPoP, c.MutualTLS = nil, true
}

func withFAPI(t *testing.T, keys testKeys) func(*Config) {
	t.Helper()

	auth, err := PrivateKeyJWT(keys.ecdsa, algES256, "key")
	require.NoError(t, err)

	key := newTestDPoPKey(t, keys.ecdsa, algES256)

	return func(c *Config) {
		c.RequireFAPI2, c.RequirePAR, c.AllowMissingIssuerParameter = true, true, false
		c.Auth, c.DPoP = auth, StaticDPoPKey(key)
	}
}

func withFAPI1Advanced(t *testing.T, keys testKeys) func(*Config) {
	t.Helper()

	auth, err := PrivateKeyJWT(keys.ecdsa, algES256, "key")
	require.NoError(t, err)

	requests, err := NewRequestObjects(keys.ecdsa, algES256, "key")
	require.NoError(t, err)

	return func(c *Config) {
		c.RequireFAPI1Advanced, c.MutualTLS = true, true
		c.Auth, c.RequestObjects = auth, requests
	}
}
