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
