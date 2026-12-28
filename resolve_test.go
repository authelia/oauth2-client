// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestDiscoveryURL(t *testing.T) {
	testCases := []struct {
		name     string
		issuer   string
		mode     DiscoveryMode
		expected string
	}{
		{name: "ShouldAppendForOpenID", issuer: "https://a", mode: DiscoveryOpenID, expected: "https://a/.well-known/openid-configuration"},
		{name: "ShouldTrimSlashForOpenID", issuer: "https://a/", mode: DiscoveryOpenID, expected: "https://a/.well-known/openid-configuration"},
		{name: "ShouldAppendAfterPathForOpenID", issuer: "https://a/t", mode: DiscoveryOpenID, expected: "https://a/t/.well-known/openid-configuration"},
		{name: "ShouldInsertForOAuth2", issuer: "https://a", mode: DiscoveryOAuth2, expected: "https://a/.well-known/oauth-authorization-server"},
		{name: "ShouldTrimSlashForOAuth2", issuer: "https://a/", mode: DiscoveryOAuth2, expected: "https://a/.well-known/oauth-authorization-server"},
		{name: "ShouldInsertBeforePathForOAuth2", issuer: "https://a/t", mode: DiscoveryOAuth2, expected: "https://a/.well-known/oauth-authorization-server/t"},
		{name: "ShouldKeepEscapedPathForOAuth2", issuer: "https://a:8443/t%2Fu/", mode: DiscoveryOAuth2, expected: "https://a:8443/.well-known/oauth-authorization-server/t%2Fu"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := discoveryURL(tc.issuer, tc.mode)

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestResolveShouldSelectDiscoveryMode(t *testing.T) {
	const oauth2Path = wellKnownOAuth2

	testCases := []struct {
		name     string
		mode     DiscoveryMode
		scopes   []string
		expected string
	}{
		{name: "ShouldUseOpenIDWithScope", scopes: []string{ScopeOpenID}, expected: wellKnownOpenID},
		{name: "ShouldUseOpenIDWithScopeInAList", scopes: []string{"openid profile"}, expected: wellKnownOpenID},
		{name: "ShouldUseOAuth2WithoutScope", expected: oauth2Path},
		{name: "ShouldUseConfiguredOpenID", mode: DiscoveryOpenID, expected: wellKnownOpenID},
		{name: "ShouldUseConfiguredOAuth2", mode: DiscoveryOAuth2, scopes: []string{ScopeOpenID}, expected: oauth2Path},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)

			var requested []string

			for _, path := range []string{wellKnownOpenID, oauth2Path} {
				provider.handle(path, func(w http.ResponseWriter, r *http.Request) {
					requested = append(requested, r.Method+" "+r.URL.Path)

					serveJSON(http.StatusOK, provider.metadata())(w, r)
				})
			}

			config := provider.config()
			config.Discovery, config.Scopes = tc.mode, tc.scopes

			_, err := newTestClient(t, config).Resolve(t.Context())

			require.NoError(t, err)
			assert.Equal(t, []string{"GET " + tc.expected}, requested)
		})
	}
}

func TestResolve(t *testing.T) {
	t.Run("ShouldCacheSuccess", func(t *testing.T) {
		provider := newTestProvider(t)
		client := newTestClient(t, provider.config())

		for range 2 {
			metadata, err := client.Resolve(t.Context())

			require.NoError(t, err)
			assert.Equal(t, provider.URL, metadata.Issuer)
			assert.Equal(t, provider.URL+"/token", metadata.TokenEndpoint)
		}

		assert.Equal(t, int64(1), provider.calls.Load())
	})

	t.Run("ShouldReturnCopy", func(t *testing.T) {
		provider := newTestProvider(t)
		serveMetadata(provider, map[string]any{metadataScopesSupported: []string{ScopeOpenID}})

		client := newTestClient(t, provider.config())

		first, err := client.Resolve(t.Context())
		require.NoError(t, err)

		first.TokenEndpoint, first.ScopesSupported[0] = "changed", "changed"

		second, err := client.Resolve(t.Context())
		require.NoError(t, err)

		assert.Equal(t, provider.URL+"/token", second.TokenEndpoint)
		assert.Equal(t, []string{ScopeOpenID}, second.ScopesSupported)
	})

	t.Run("ShouldRetryAfterFailure", func(t *testing.T) {
		provider := newTestProvider(t)
		provider.handle(wellKnownOpenID, serveJSON(http.StatusInternalServerError, nil))

		client := newTestClient(t, provider.config())

		_, err := client.Resolve(t.Context())

		var serverError *ServerError

		require.ErrorIs(t, err, ErrDiscoveryFailed)
		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, EndpointDiscovery, serverError.Endpoint)
		assert.Equal(t, http.StatusInternalServerError, serverError.StatusCode)

		serveMetadata(provider, nil)

		_, err = client.Resolve(t.Context())
		require.NoError(t, err)
	})

	t.Run("ShouldMakeNoRequestWhenDisabled", func(t *testing.T) {
		provider := newTestProvider(t)

		config := provider.config()
		config.Discovery = DiscoveryDisabled
		config.Metadata = Metadata{TokenEndpoint: provider.URL + "/token", JWKSURI: provider.URL + "/jwks"}

		metadata, err := newTestClient(t, config).Resolve(t.Context())

		require.NoError(t, err)
		assert.Equal(t, provider.URL, metadata.Issuer)
		assert.Equal(t, provider.URL+"/token", metadata.TokenEndpoint)
		assert.Empty(t, metadata.AuthorizationEndpoint)
		assert.Zero(t, provider.calls.Load())
	})

	t.Run("ShouldOverrideIndividually", func(t *testing.T) {
		provider := newTestProvider(t)
		serveMetadata(provider, map[string]any{
			metadataTokenEndpoint:                      "http://idp.example.com/replaced",
			metadataCodeChallengeMethodsSupported:      []string{"plain"},
			metadataScopesSupported:                    []string{ScopeOpenID},
			metadataRequirePushedAuthorizationRequests: true,
			metadataPAREndpoint:                        provider.URL + "/par",
		})

		config := provider.config()
		config.Metadata = Metadata{
			TokenEndpoint:                              provider.URL + "/other",
			CodeChallengeMethodsSupported:              []string{},
			AuthorizationResponseIssParameterSupported: new(true),
		}

		metadata, err := newTestClient(t, config).Resolve(t.Context())
		require.NoError(t, err)

		assert.Equal(t, provider.URL+"/other", metadata.TokenEndpoint)
		assert.Equal(t, provider.URL+"/authorize", metadata.AuthorizationEndpoint)
		assert.Equal(t, []string{ScopeOpenID}, metadata.ScopesSupported)
		assert.Empty(t, metadata.CodeChallengeMethodsSupported)
		assert.Equal(t, new(true), metadata.RequirePushedAuthorizationRequests)
		assert.Equal(t, new(true), metadata.AuthorizationResponseIssParameterSupported)
	})

	t.Run("ShouldAllowMissingEndpoints", func(t *testing.T) {
		provider := newTestProvider(t)
		serveMetadata(provider, map[string]any{metadataAuthorizationEndpoint: nil, metadataTokenEndpoint: nil, metadataUserInfoEndpoint: nil})

		_, err := newTestClient(t, provider.config()).Resolve(t.Context())
		require.NoError(t, err)
	})

	t.Run("ShouldIgnoreOtherMembers", func(t *testing.T) {
		provider := newTestProvider(t)
		serveMetadata(provider, map[string]any{metadataSubjectTypesSupported: 1, "unknown": map[string]any{"a": true}, "Token_Endpoint": 1})

		metadata, err := newTestClient(t, provider.config()).Resolve(t.Context())
		require.NoError(t, err)
		assert.Equal(t, provider.URL+"/token", metadata.TokenEndpoint)
	})

	t.Run("ShouldAllowInsecureLoopback", func(t *testing.T) {
		server := newPlainTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			serveJSON(http.StatusOK, map[string]any{metadataIssuer: "http://" + r.Host, metadataTokenEndpoint: "http://" + r.Host + "/token"})(w, r)
		})

		client := newTestClient(t, Config{Issuer: server.URL, ClientID: "client", Auth: NoClientSecret(), AllowInsecureLoopback: true})

		_, err := client.Resolve(t.Context())
		require.NoError(t, err)
	})
}

func TestResolveFailures(t *testing.T) {
	raw := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}

	testCases := []struct {
		name    string
		changes map[string]any
		handler http.HandlerFunc
		errs    []error
	}{
		{name: "ShouldRefuseIssuerWithTrailingSlash", changes: map[string]any{metadataIssuer: "/"}, errs: []error{ErrDiscoveryFailed, ErrIssuerMismatch}},
		{name: "ShouldRefuseMissingIssuer", changes: map[string]any{metadataIssuer: nil}, errs: []error{ErrDiscoveryFailed, ErrIssuerMismatch}},
		{name: "ShouldRefuseAFragmentOfTheAuthorizationEndpoint", changes: map[string]any{metadataAuthorizationEndpoint: "https://a/b#c"}, errs: []error{ErrDiscoveryFailed, ErrMetadataUnsupported}},
		{name: "ShouldRefuseAnEmptyFragmentOfTheTokenEndpoint", changes: map[string]any{metadataTokenEndpoint: "https://a/b#"}, errs: []error{ErrDiscoveryFailed, ErrMetadataUnsupported}},
		{name: "ShouldRefuseInsecureAuthorizationEndpoint", changes: map[string]any{metadataAuthorizationEndpoint: "http://a/b"}, errs: []error{ErrDiscoveryFailed, ErrURLInsecure}},
		{name: "ShouldRefuseInsecureTokenEndpoint", changes: map[string]any{metadataTokenEndpoint: "http://a/b"}, errs: []error{ErrDiscoveryFailed, ErrURLInsecure}},
		{name: "ShouldRefuseInsecureUserInfoEndpoint", changes: map[string]any{metadataUserInfoEndpoint: "http://a/b"}, errs: []error{ErrDiscoveryFailed, ErrURLInsecure}},
		{name: "ShouldRefuseInsecureJWKSURI", changes: map[string]any{metadataJWKSURI: "http://a/b"}, errs: []error{ErrDiscoveryFailed, ErrURLInsecure}},
		{name: "ShouldRefuseInsecurePAREndpoint", changes: map[string]any{metadataPAREndpoint: "/par"}, errs: []error{ErrDiscoveryFailed, ErrURLInsecure}},
		{name: "ShouldRefuseOtherStatus", handler: raw(http.StatusMultipleChoices, "{}"), errs: []error{ErrDiscoveryFailed}},
		{name: "ShouldRefuseInvalidJSON", handler: raw(http.StatusOK, "<html>"+testSecret), errs: []error{ErrDiscoveryFailed, ErrResponseInvalid}},
		{name: "ShouldRefuseArray", handler: raw(http.StatusOK, "[]"), errs: []error{ErrDiscoveryFailed, ErrResponseInvalid}},
		{name: "ShouldRefuseAnIssuerOfTheWrongType", changes: map[string]any{metadataIssuer: 1}, errs: []error{ErrDiscoveryFailed, ErrIssuerMismatch}},
		{name: "ShouldRefuseDuplicateMember", handler: raw(http.StatusOK, `{"issuer":"a","issuer":"b"}`), errs: []error{ErrDiscoveryFailed, ErrResponseInvalid}},
		{name: "ShouldRefuseLargeDocument", handler: raw(http.StatusOK, string(make([]byte, limitDiscovery+1))), errs: []error{ErrDiscoveryFailed, ErrResponseTooLarge}},
		{name: "ShouldRefuseInsecureRedirect", handler: http.RedirectHandler("http://a/b", http.StatusFound).ServeHTTP, errs: []error{ErrDiscoveryFailed, ErrRedirectRefused}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)

			if tc.changes[metadataIssuer] == "/" {
				tc.changes[metadataIssuer] = provider.URL + "/"
			}

			serveMetadata(provider, tc.changes)

			if tc.handler != nil {
				provider.handle(wellKnownOpenID, tc.handler)
			}

			metadata, err := newTestClient(t, provider.config()).Resolve(t.Context())

			assert.Nil(t, metadata)

			for _, target := range tc.errs {
				assert.ErrorIs(t, err, target)
			}

			assert.NotContains(t, err.Error(), testSecret)
		})
	}
}

func TestResolveMalformedMembers(t *testing.T) {
	lists := []string{
		metadataAuthorizationSigningAlgValuesSupported, metadataIDTokenEncryptionAlgValuesSupported,
		metadataRequestObjectSigningAlgValuesSupported, metadataScopesSupported, metadataUserInfoSigningAlgValuesSupported,
		metadataDPoPSigningAlgValuesSupported, metadataIntrospectionSigningAlgValuesSupported,
		metadataRefreshTokenExpirationTypesSupported, metadataAuthorizationDetailsTypesSupported,
		metadataPromptValuesSupported, metadataResponseTypesSupported,
	}

	requirements := map[string]func(*Metadata, *bool){
		metadataRequirePushedAuthorizationRequests:         func(m *Metadata, v *bool) { m.RequirePushedAuthorizationRequests = v },
		metadataAuthorizationResponseIssParameterSupported: func(m *Metadata, v *bool) { m.AuthorizationResponseIssParameterSupported = v },
		metadataRequireSignedRequestObject:                 func(m *Metadata, v *bool) { m.RequireSignedRequestObject = v },
	}

	resolve := func(t *testing.T, changes map[string]any, configure func(*Config)) (*Metadata, error) {
		t.Helper()

		provider := newTestProvider(t)
		serveMetadata(provider, changes)

		config := provider.config()
		if configure != nil {
			configure(&config)
		}

		return newTestClient(t, config).Resolve(t.Context())
	}

	t.Run("ShouldIgnoreAListWhichIsNotNeeded", func(t *testing.T) {
		for _, member := range lists {
			for _, value := range []any{"a", 1, true, map[string]any{}, []any{algRS256, 1}} {
				_, err := resolve(t, map[string]any{member: value}, nil)
				require.NoError(t, err, "%s %v", member, value)
			}
		}
	})

	t.Run("ShouldRefuseAListWhichIsNeeded", func(t *testing.T) {
		for member, configure := range map[string]func(*Config){
			metadataCodeChallengeMethodsSupported:     nil,
			metadataTokenEndpointAuthMethodsSupported: nil,
			metadataIDTokenSigningAlgValuesSupported:  nil,
			metadataUserInfoSigningAlgValuesSupported: func(c *Config) { c.UserInfoSigningAlg = algRS256 },
			metadataResponseModesSupported:            func(c *Config) { c.ResponseMode = ResponseModeFormPost },
		} {
			_, err := resolve(t, map[string]any{member: "S256"}, configure)
			require.ErrorIs(t, err, ErrMetadataUnsupported, member)
		}
	})

	t.Run("ShouldPreferAConfiguredList", func(t *testing.T) {
		metadata, err := resolve(t, map[string]any{metadataCodeChallengeMethodsSupported: 1}, func(c *Config) {
			c.Metadata.CodeChallengeMethodsSupported = []string{challengeMethodS256}
		})
		require.NoError(t, err)

		assert.Equal(t, []string{challengeMethodS256}, metadata.CodeChallengeMethodsSupported)
	})

	t.Run("ShouldShowIt", func(t *testing.T) {
		metadata, err := resolve(t, map[string]any{metadataScopesSupported: 1, metadataUserInfoEndpoint: []string{"a"}}, nil)
		require.NoError(t, err)

		assert.Equal(t, []string{malformedValue}, metadata.ScopesSupported)
		assert.Empty(t, metadata.UserInfoEndpoint)
	})

	t.Run("ShouldNeedTheKeysOnlyWithOpenID", func(t *testing.T) {
		_, err := resolve(t, map[string]any{metadataJWKSURI: 1}, nil)
		require.ErrorIs(t, err, ErrEndpointMissing)

		_, err = resolve(t, map[string]any{metadataJWKSURI: 1}, func(c *Config) { c.Scopes, c.Discovery = nil, DiscoveryOpenID })
		require.NoError(t, err)
	})

	t.Run("ShouldRefuseARequirementUnlessItIsConfigured", func(t *testing.T) {
		for member, set := range requirements {
			for _, value := range []any{"true", 1, []any{}} {
				_, err := resolve(t, map[string]any{member: value}, nil)

				require.ErrorIs(t, err, ErrDiscoveryFailed, member)
				require.ErrorIs(t, err, ErrResponseInvalid)
				require.ErrorContains(t, err, member)

				_, err = resolve(t, map[string]any{member: value}, func(c *Config) { set(&c.Metadata, new(false)) })
				require.NoError(t, err, member)
			}
		}
	})
}

func TestResolveShouldOverrideRequirements(t *testing.T) {
	advertised := map[string]any{
		metadataRequirePushedAuthorizationRequests:         true,
		metadataAuthorizationResponseIssParameterSupported: true,
		metadataRequireSignedRequestObject:                 true,
	}

	provider := newTestProvider(t)
	serveMetadata(provider, advertised)

	config := provider.config()

	_, err := newTestClient(t, config).Resolve(t.Context())
	require.ErrorIs(t, err, ErrEndpointMissing)

	config.Metadata.RequirePushedAuthorizationRequests = new(false)
	config.Metadata.AuthorizationResponseIssParameterSupported = new(false)

	_, err = newTestClient(t, config).Authorize(t.Context(), testRedirectURI)
	require.ErrorIs(t, err, ErrMetadataUnsupported)

	config.Metadata.RequireSignedRequestObject = new(false)
	client := newTestClient(t, config)

	*config.Metadata.RequireSignedRequestObject = true

	request, err := client.Authorize(t.Context(), testRedirectURI)
	require.NoError(t, err)

	assert.False(t, request.State.IssuerRequired)
}

func TestResolveShouldNameWhatIsNotAdvertised(t *testing.T) {
	testCases := []struct {
		name      string
		changes   map[string]any
		configure func(*Config)
		expected  string
	}{
		{
			name:     "ShouldNameTheValues",
			changes:  map[string]any{metadataCodeChallengeMethodsSupported: []string{"plain", "a\nb"}},
			expected: "the code challenge method 'S256' is not advertised, only 'plain', 'ab'",
		},
		{
			name:      "ShouldNameEachAlternative",
			changes:   map[string]any{metadataTokenEndpointAuthMethodsSupported: []string{methodPrivateKeyJWT}},
			configure: func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) },
			expected:  "the client authentication method 'client_secret_basic' or 'client_secret_post' is not advertised, only 'private_key_jwt'",
		},
		{
			name:      "ShouldNameTheConfiguredAlgorithm",
			changes:   map[string]any{metadataIDTokenSigningAlgValuesSupported: []string{algRS256}},
			configure: func(c *Config) { c.IDTokenSigningAlg = algES256 },
			expected:  "the id token signing algorithm 'ES256' is not advertised, only 'RS256'",
		},
		{
			name:     "ShouldNameTheAlgorithmsWhichAreNotUsable",
			changes:  map[string]any{metadataIDTokenSigningAlgValuesSupported: []string{algHS256}},
			expected: "there is no usable id token signing algorithm, only 'HS256'",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)
			serveMetadata(provider, tc.changes)

			config := provider.config()
			if tc.configure != nil {
				tc.configure(&config)
			}

			_, err := newTestClient(t, config).Resolve(t.Context())

			require.ErrorIs(t, err, ErrMetadataUnsupported)
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestMetadataLifetime(t *testing.T) {
	header := func(pairs ...string) http.Header {
		result := http.Header{}

		for i := 0; i < len(pairs); i += 2 {
			result.Add(pairs[i], pairs[i+1])
		}

		return result
	}

	at := func(offset time.Duration) string { return testNow.Add(offset).Format(http.TimeFormat) }

	testCases := []struct {
		name     string
		header   http.Header
		limit    time.Duration
		expected time.Duration
	}{
		{name: "ShouldBeTheLimitWithoutAHeader", expected: 24 * time.Hour},
		{name: "ShouldBeTheLimitWithOtherDirectives", header: header(headerCacheControl, "public, stale-if-error=60"), expected: 24 * time.Hour},
		{name: "ShouldUseTheMaximumAge", header: header(headerCacheControl, "public, Max-Age=3600"), expected: time.Hour},
		{name: "ShouldReadAQuotedMaximumAge", header: header(headerCacheControl, `max-age="3600"`), expected: time.Hour},
		{name: "ShouldReadASecondHeader", header: header(headerCacheControl, "public", headerCacheControl, "max-age=3600"), expected: time.Hour},
		{name: "ShouldSubtractTheAge", header: header(headerCacheControl, "max-age=3600", headerAge, "600"), expected: 50 * time.Minute},
		{name: "ShouldNotIgnoreAnAgeWhichIsTooLarge", header: header(headerCacheControl, "max-age=7200", headerAge, "4294967296"), expected: 5 * time.Minute},
		{name: "ShouldIgnoreAnInvalidAge", header: header(headerCacheControl, "max-age=3600", headerAge, "-5"), expected: time.Hour},
		{name: "ShouldNotExceedTheLimit", header: header(headerCacheControl, "max-age=31536000"), expected: 24 * time.Hour},
		{name: "ShouldNotOverflow", header: header(headerCacheControl, "max-age=99999999999999999999999"), expected: 24 * time.Hour},
		{name: "ShouldNotGoBelowTheMinimum", header: header(headerCacheControl, "max-age=1"), expected: 5 * time.Minute},
		{name: "ShouldUseTheMinimumForNoStore", header: header(headerCacheControl, "max-age=3600, no-store"), expected: 5 * time.Minute},
		{name: "ShouldUseTheMinimumForNoCache", header: header(headerCacheControl, "no-cache"), expected: 5 * time.Minute},
		{name: "ShouldUseTheMinimumForAnInvalidMaximumAge", header: header(headerCacheControl, "max-age=soon"), expected: 5 * time.Minute},
		{name: "ShouldPreferAShorterLimitToTheMinimum", header: header(headerCacheControl, "no-store"), limit: time.Second, expected: time.Second},
		{name: "ShouldUseExpires", header: header(headerExpires, at(2*time.Hour)), expected: 2 * time.Hour},
		{name: "ShouldCompareExpiresWithTheDate", header: header(headerExpires, at(2*time.Hour), headerDate, at(time.Hour)), expected: time.Hour},
		{name: "ShouldPreferTheMaximumAgeToExpires", header: header(headerExpires, at(2*time.Hour), headerCacheControl, "max-age=3600"), expected: time.Hour},
		{name: "ShouldUseTheMinimumForAnInvalidExpires", header: header(headerExpires, "0"), expected: 5 * time.Minute},
		{name: "ShouldNotOverflowForAnOldExpires", header: header(headerExpires, "Mon, 01 Jan 0001 00:00:00 GMT", headerAge, "4294967295"), expected: 5 * time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, metadataLifetime(tc.header, testNow, cmp.Or(tc.limit, defaultMetadataLifetime)))
		})
	}
}

func TestResolveShouldRefresh(t *testing.T) {
	type refreshTest struct {
		provider *testProvider
		client   *Client
		now      atomic.Int64
	}

	setup := func(t *testing.T, configure func(*Config)) *refreshTest {
		t.Helper()

		test := &refreshTest{provider: newTestProvider(t)}

		config := test.provider.config()
		config.Clock = func() time.Time { return testNow.Add(time.Duration(test.now.Load())) }

		if configure != nil {
			configure(&config)
		}

		test.client = newTestClient(t, config)

		return test
	}

	at := func(t *testing.T, test *refreshTest, offset time.Duration, calls int64) *resolvedMetadata {
		t.Helper()

		test.now.Store(int64(offset))

		_, err := test.client.resolve(t.Context())
		require.NoError(t, err)

		waitForDiscovery(test.client)
		require.Equal(t, calls, test.provider.calls.Load())

		return test.client.resolved.Load().resolved
	}

	t.Run("ShouldRefreshAfterTheLifetime", func(t *testing.T) {
		test := setup(t, nil)

		at(t, test, 0, 1)
		serveMetadata(test.provider, map[string]any{metadataTokenEndpoint: test.provider.URL + "/new"})

		assert.Equal(t, test.provider.URL+"/token", at(t, test, 24*time.Hour-1, 1).metadata.TokenEndpoint)
		assert.Equal(t, test.provider.URL+"/new", at(t, test, 24*time.Hour, 2).metadata.TokenEndpoint)
		at(t, test, 48*time.Hour-1, 2)
	})

	t.Run("ShouldKeepAnUnchangedDocument", func(t *testing.T) {
		test := setup(t, nil)

		first := at(t, test, 0, 1)

		test.now.Store(int64(time.Hour))
		require.NoError(t, test.client.RefreshMetadata(t.Context()))

		assert.Same(t, first, at(t, test, 25*time.Hour-1, 2))
		assert.Same(t, first, at(t, test, 25*time.Hour, 3))
	})

	t.Run("ShouldUseTheHeaderOfTheServer", func(t *testing.T) {
		test := setup(t, nil)
		document := serveJSON(http.StatusOK, test.provider.metadata())

		test.provider.handle(wellKnownOpenID, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, cacheNoCache, r.Header.Get(headerCacheControl))
			w.Header().Set(headerCacheControl, "max-age=600")
			document(w, r)
		})

		at(t, test, 0, 1)
		at(t, test, 10*time.Minute-1, 1)
		at(t, test, 10*time.Minute, 2)
	})

	t.Run("ShouldUseTheConfiguredLifetime", func(t *testing.T) {
		test := setup(t, func(c *Config) { c.MetadataLifetime = time.Minute })

		at(t, test, 0, 1)
		at(t, test, time.Minute, 2)
	})

	t.Run("ShouldNotRefreshWithoutALifetime", func(t *testing.T) {
		test := setup(t, func(c *Config) { c.MetadataLifetime = -1 })

		at(t, test, 0, 1)
		at(t, test, 1000*time.Hour, 1)
	})

	t.Run("ShouldNotRequestWhenDisabled", func(t *testing.T) {
		test := setup(t, func(c *Config) {
			c.Discovery, c.Metadata.JWKSURI = DiscoveryDisabled, c.Issuer+"/jwks"
		})

		at(t, test, 0, 0)
		at(t, test, 1000*time.Hour, 0)
	})

	t.Run("ShouldKeepTheMetadataWhenItFails", func(t *testing.T) {
		testCases := []struct {
			name    string
			handler http.HandlerFunc
		}{
			{name: "Unavailable", handler: serveJSON(http.StatusServiceUnavailable, nil)},
			{name: "AnotherIssuer", handler: serveJSON(http.StatusOK, map[string]any{metadataIssuer: "https://other.example.com"})},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := setup(t, nil)
				first := at(t, test, 0, 1)
				working := serveJSON(http.StatusOK, test.provider.metadata())

				test.provider.handle(wellKnownOpenID, tc.handler)

				assert.Same(t, first, at(t, test, 24*time.Hour, 2))
				assert.Same(t, first, at(t, test, 24*time.Hour+time.Minute-1, 2))
				assert.Same(t, first, at(t, test, 24*time.Hour+2*time.Minute, 3))

				test.provider.handle(wellKnownOpenID, working)
				assert.Same(t, first, at(t, test, 24*time.Hour+4*time.Minute, 4))
				at(t, test, 48*time.Hour, 4)
			})
		}
	})

	t.Run("ShouldNotShortenTheLifetimeWhenAnEarlyRefreshFails", func(t *testing.T) {
		test := setup(t, nil)

		at(t, test, 0, 1)
		test.provider.handle(wellKnownOpenID, serveJSON(http.StatusServiceUnavailable, nil))
		require.ErrorIs(t, test.client.RefreshMetadata(t.Context()), ErrDiscoveryFailed)

		at(t, test, 24*time.Hour-1, 2)
	})

	t.Run("ShouldShareTheRefresh", func(t *testing.T) {
		test := setup(t, nil)

		at(t, test, 0, 1)
		test.now.Store(int64(24 * time.Hour))

		var group sync.WaitGroup

		for range 20 {
			group.Go(func() {
				_, err := test.client.resolve(t.Context())
				assert.NoError(t, err)
			})
		}

		group.Wait()
		waitForDiscovery(test.client)
		assert.Equal(t, int64(2), test.provider.calls.Load())
	})

	t.Run("ShouldNotWaitForTheRefresh", func(t *testing.T) {
		test := setup(t, nil)
		first := at(t, test, 0, 1)
		document := serveJSON(http.StatusOK, test.provider.metadata())
		release := make(chan struct{})

		test.provider.handle(wellKnownOpenID, func(w http.ResponseWriter, r *http.Request) {
			<-release
			document(w, r)
		})
		test.now.Store(int64(24 * time.Hour))

		ended, cancel := context.WithCancel(t.Context())
		cancel()

		for _, ctx := range []context.Context{t.Context(), ended} {
			resolved, err := test.client.resolve(ctx)
			require.NoError(t, err)
			assert.Same(t, first, resolved)
		}

		close(release)
		at(t, test, 48*time.Hour-1, 2)
	})

	t.Run("ShouldCountTheRetryFromTheEndOfTheAttempt", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := newTestClient(t, Config{
				Issuer:   "https://issuer.example",
				ClientID: "client",
				Auth:     NoClientSecret(),
				FetchClient: doerFunc(func(*http.Request) (*http.Response, error) {
					time.Sleep(20 * time.Second)
					return nil, errors.New("down")
				}),
				Clock: time.Now,
			})
			client.resolved.Store(&knownMetadata{resolved: &resolvedMetadata{}, document: []byte("{}"), expires: time.Now()})

			_, err := client.resolve(t.Context())
			require.NoError(t, err)
			waitForDiscovery(client)

			assert.Equal(t, time.Now().Add(time.Minute), client.resolved.Load().expires)
			assert.Equal(t, []byte("{}"), client.resolved.Load().document)
		})
	})
}

func TestFetchClient(t *testing.T) {
	t.Run("ShouldFetchTheMetadataAndTheKeysOnly", func(t *testing.T) {
		var paths []string

		test := newUserInfoTest(t, func(c *Config) {
			client := c.HTTPClient

			c.Keys, c.UserInfoSigningAlg = nil, algRS256
			c.FetchClient = doerFunc(func(req *http.Request) (*http.Response, error) {
				paths = append(paths, req.URL.Path)

				return client.Do(req)
			})
		})
		test.provider.handle("/jwks", serveJSON(http.StatusOK, map[string]any{"keys": []any{}}))
		test.userInfo.responses = []http.HandlerFunc{serveContent(http.StatusOK, contentTypeJWT, signIDToken(t, newTestKeys(t).rsa, algRS256, map[string]any{ClaimSubject: "john"}))}

		_, err := test.client.UserInfo(t.Context(), test.result)

		require.ErrorIs(t, err, ErrResponseInvalid)
		assert.Equal(t, []string{wellKnownOpenID, "/jwks"}, slices.Compact(paths))
		assert.Len(t, test.userInfo.requests, 1)
	})

	t.Run("ShouldApplyTheRedirectRulesToAnHTTPClient", func(t *testing.T) {
		provider := newTestProvider(t)
		provider.handle(wellKnownOpenID, http.RedirectHandler("http://a.example/b", http.StatusFound).ServeHTTP)

		config := provider.config()
		config.HTTPClient, config.FetchClient = nil, provider.Client()

		_, err := newTestClient(t, config).Resolve(t.Context())
		require.ErrorIs(t, err, ErrRedirectRefused)
	})

	t.Run("ShouldRefuseAnAnswerFromAnInsecureURL", func(t *testing.T) {
		provider := newTestProvider(t)
		body := &closeRecorder{Reader: strings.NewReader("{}")}

		config := provider.config()
		config.FetchClient = doerFunc(func(req *http.Request) (*http.Response, error) {
			elsewhere := req.Clone(req.Context())
			elsewhere.URL.Scheme, elsewhere.URL.Host = schemeHTTP, "a.example"

			return &http.Response{StatusCode: http.StatusOK, Body: body, Request: elsewhere}, nil
		})

		_, err := newTestClient(t, config).Resolve(t.Context())

		require.ErrorIs(t, err, ErrRedirectRefused)
		require.ErrorIs(t, err, ErrURLInsecure)
		assert.True(t, body.closed)
	})

	t.Run("ShouldNotQuoteTheErrorOfTheClient", func(t *testing.T) {
		provider := newTestProvider(t)

		config := provider.config()
		config.FetchClient = doerFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New(testSecret) })

		_, err := newTestClient(t, config).Resolve(t.Context())

		require.ErrorIs(t, err, ErrDiscoveryFailed)
		assert.NotContains(t, err.Error(), testSecret)
	})

	t.Run("ShouldAcceptANilHTTPClient", func(t *testing.T) {
		assert.IsType(t, &http.Client{}, newFetchingClient((*http.Client)(nil), false))
		assert.IsType(t, &http.Client{}, newFetchingClient(nil, false))
	})
}

func TestResolveCapabilities(t *testing.T) {
	assertion := func(t *testing.T) ClientAuth {
		t.Helper()

		auth, err := ClientSecretJWT(testSecret+testSecret+testSecret, algHS256)
		require.NoError(t, err)

		return auth
	}

	testCases := []struct {
		name     string
		config   func(t *testing.T, config *Config)
		member   string
		excluded []string
	}{
		{name: "IDTokenSigningAlg", config: func(_ *testing.T, c *Config) { c.IDTokenSigningAlg = algES256 }, member: metadataIDTokenSigningAlgValuesSupported, excluded: []string{algRS256}},
		{name: "CodeChallengeMethod", member: metadataCodeChallengeMethodsSupported, excluded: []string{"plain"}},
		{name: "AuthMethod", member: metadataTokenEndpointAuthMethodsSupported, excluded: []string{methodClientSecretPost}},
		{name: "AuthSigningAlg", config: func(t *testing.T, c *Config) { c.Auth = assertion(t) }, member: metadataTokenEndpointAuthSigningAlgValuesSupported, excluded: []string{algRS256}},
		{name: "UserInfoSigningAlg", config: func(_ *testing.T, c *Config) { c.UserInfoSigningAlg = algRS256 }, member: metadataUserInfoSigningAlgValuesSupported, excluded: []string{algES256}},
		{name: "ResponseMode", config: func(_ *testing.T, c *Config) { c.ResponseMode = ResponseModeFormPost }, member: metadataResponseModesSupported, excluded: []string{"query", "fragment"}},
	}

	for _, tc := range testCases {
		for _, list := range []struct {
			name  string
			value any
			err   error
		}{
			{name: "ShouldPassWhenAbsent"},
			{name: "ShouldPassWhenEmpty", value: []string{}},
			{name: "ShouldFailWhenExcluded", value: tc.excluded, err: ErrMetadataUnsupported},
		} {
			t.Run(list.name+tc.name, func(t *testing.T) {
				provider := newTestProvider(t)
				serveMetadata(provider, map[string]any{tc.member: list.value})

				config := provider.config()
				if tc.config != nil {
					tc.config(t, &config)
				}

				_, err := newTestClient(t, config).Resolve(t.Context())

				assert.ErrorIs(t, err, list.err)
			})
		}
	}
}

func TestResolveRequirements(t *testing.T) {
	testCases := []struct {
		name    string
		config  func(config *Config)
		changes map[string]any
		err     error
	}{
		{name: "ShouldPassTryBothWithPost", config: func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) }, changes: map[string]any{metadataTokenEndpointAuthMethodsSupported: []string{methodClientSecretPost}}},
		{name: "ShouldPassTryBothWithBasic", config: func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) }, changes: map[string]any{metadataTokenEndpointAuthMethodsSupported: []string{methodClientSecretBasic}}},
		{name: "ShouldPassQueryNotListed", changes: map[string]any{metadataResponseModesSupported: []string{string(ResponseModeFormPost)}}},
		{name: "ShouldRefuseConfiguredPARWithoutEndpoint", config: func(c *Config) { c.RequirePAR = true }, err: ErrEndpointMissing},
		{name: "ShouldRefuseRequiredPARWithoutEndpoint", changes: map[string]any{metadataRequirePushedAuthorizationRequests: true}, err: ErrEndpointMissing},
		{name: "ShouldRefuseOpenIDWithoutKeys", changes: map[string]any{metadataJWKSURI: nil}, err: ErrEndpointMissing},
		{name: "ShouldRefuseOpenIDInAListWithoutKeys", config: func(c *Config) { c.Scopes = []string{"profile openid"} }, changes: map[string]any{metadataJWKSURI: nil}, err: ErrEndpointMissing},
		{name: "ShouldPassOpenIDWithConfiguredKeys", config: func(c *Config) { c.Keys = staticTestKeys{} }, changes: map[string]any{metadataJWKSURI: nil}},
		{name: "ShouldPassOAuth2WithoutKeys", config: func(c *Config) { c.Scopes, c.Discovery = nil, DiscoveryOpenID }, changes: map[string]any{metadataJWKSURI: nil}},
		{name: "ShouldPassOAuth2WithoutUsableAlg", config: func(c *Config) { c.Scopes, c.Discovery = nil, DiscoveryOpenID }, changes: map[string]any{metadataIDTokenSigningAlgValuesSupported: []string{algHS256}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)
			serveMetadata(provider, tc.changes)

			config := provider.config()
			if tc.config != nil {
				tc.config(&config)
			}

			_, err := newTestClient(t, config).Resolve(t.Context())

			assert.ErrorIs(t, err, tc.err)
		})
	}
}

func TestResolveShouldRecordForLaterUse(t *testing.T) {
	provider := newTestProvider(t)
	serveMetadata(provider, map[string]any{metadataJWKSURI: nil, metadataIDTokenSigningAlgValuesSupported: []string{algHS256}})

	config := provider.config()
	config.Scopes, config.Discovery = nil, DiscoveryOpenID

	resolved, err := newTestClient(t, config).resolve(t.Context())
	require.NoError(t, err)

	assert.Empty(t, resolved.idTokenAlg)
	assert.ErrorIs(t, resolved.idTokenAlgErr, ErrMetadataUnsupported)
	assert.ErrorIs(t, resolved.keysErr, ErrEndpointMissing)
}

func TestResolveSigningAlg(t *testing.T) {
	authelia := []SigningAlg{algES256, algES384, algES512, algPS256, algPS384, algPS512, algRS256, algRS384, algRS512}

	testCases := []struct {
		name       string
		configured SigningAlg
		permitted  []SigningAlg
		advertised []string
		expected   SigningAlg
		err        error
	}{
		{name: "ShouldDefaultToRS256", advertised: []string{}, expected: algRS256},
		{name: "ShouldPreferRS256", advertised: []string{algES256, algRS256}, expected: algRS256},
		{name: "ShouldUseFirstAdvertised", advertised: []string{algEdDSA, algES256}, expected: algEdDSA},
		{name: "ShouldSkipNotPermitted", permitted: authelia, advertised: []string{algEdDSA, algES256}, expected: algES256},
		{name: "ShouldRefuseUnsupported", advertised: []string{algHS256}, err: ErrMetadataUnsupported},
		{name: "ShouldRefuseNothingAdvertisedWithoutRS256", permitted: []SigningAlg{algES256}, err: ErrMetadataUnsupported},
		{name: "ShouldNotUseRS256WhenNotPermitted", permitted: []SigningAlg{algES256}, advertised: []string{algRS256, algES256}, expected: algES256},
		{name: "ShouldUseConfiguredNotPermitted", configured: algPS256, permitted: []SigningAlg{algES256}, advertised: []string{algRS256, algPS256}, expected: algPS256},
		{name: "ShouldUseConfiguredWhenNothingAdvertised", configured: algES512, expected: algES512},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)
			serveMetadata(provider, map[string]any{metadataIDTokenSigningAlgValuesSupported: tc.advertised})

			config := provider.config()
			config.IDTokenSigningAlg, config.PermittedSigningAlgs = tc.configured, tc.permitted

			resolved, err := newTestClient(t, config).resolve(t.Context())

			require.ErrorIs(t, err, tc.err)

			if tc.err == nil {
				assert.Equal(t, tc.expected, resolved.idTokenAlg)
				assert.NoError(t, resolved.idTokenAlgErr)
				assert.NoError(t, resolved.keysErr)
			}
		})
	}
}

func TestRefreshMetadata(t *testing.T) {
	provider := newTestProvider(t)
	client := newTestClient(t, provider.config())

	require.NoError(t, client.RefreshMetadata(t.Context()))

	serveMetadata(provider, map[string]any{metadataTokenEndpoint: provider.URL + "/new"})
	require.NoError(t, client.RefreshMetadata(t.Context()))

	provider.handle(wellKnownOpenID, serveJSON(http.StatusInternalServerError, nil))
	require.ErrorIs(t, client.RefreshMetadata(t.Context()), ErrDiscoveryFailed)

	metadata, err := client.Resolve(t.Context())
	require.NoError(t, err)

	assert.Equal(t, provider.URL+"/new", metadata.TokenEndpoint)
	assert.Equal(t, int64(3), provider.calls.Load())
}

func TestResolveConcurrent(t *testing.T) {
	testCases := []struct {
		name   string
		status int
		err    error
	}{
		{name: "ShouldShareSuccess", status: http.StatusOK},
		{name: "ShouldShareFailure", status: http.StatusInternalServerError, err: ErrDiscoveryFailed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)
			provider.handle(wellKnownOpenID, serveJSON(tc.status, provider.metadata()))

			client, release := blockingClient(t, provider)
			results := resolveConcurrently(t, client, 20)

			close(release)

			for range 20 {
				assert.ErrorIs(t, <-results, tc.err)
			}

			assert.Equal(t, int64(1), provider.calls.Load())
		})
	}

	t.Run("ShouldReturnCancelledWaiter", func(t *testing.T) {
		provider := newTestProvider(t)

		client, release := blockingClient(t, provider)
		results := resolveConcurrently(t, client, 1)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := client.Resolve(ctx)
		require.ErrorIs(t, err, context.Canceled)

		close(release)

		require.NoError(t, <-results)
		assert.Equal(t, int64(1), provider.calls.Load())
	})
}

func TestResolveShouldSurviveTransportPanic(t *testing.T) {
	config := Config{
		Issuer:     "https://idp.example.com",
		ClientID:   "client",
		Auth:       NoClientSecret(),
		HTTPClient: &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) { panic("transport") })},
	}

	_, err := newTestClient(t, config).Resolve(t.Context())

	require.ErrorIs(t, err, ErrDiscoveryFailed)
}

func TestResolvedMetadataEndpoint(t *testing.T) {
	resolved := &resolvedMetadata{metadata: Metadata{
		AuthorizationEndpoint:              "authorization",
		TokenEndpoint:                      "token",
		UserInfoEndpoint:                   "userinfo",
		PushedAuthorizationRequestEndpoint: "par",
		DeviceAuthorizationEndpoint:        "device",
		RevocationEndpoint:                 "revocation",
		IntrospectionEndpoint:              "introspection",
		RegistrationEndpoint:               "registration",
		JWKSURI:                            "jwks",
	}}

	testCases := []struct {
		name     string
		endpoint Endpoint
		expected string
	}{
		{name: "ShouldReturnTheAuthorizationEndpoint", endpoint: EndpointAuthorization, expected: "authorization"},
		{name: "ShouldReturnTheTokenEndpoint", endpoint: EndpointToken, expected: "token"},
		{name: "ShouldReturnTheUserInfoEndpoint", endpoint: EndpointUserInfo, expected: "userinfo"},
		{name: "ShouldReturnThePushedAuthorizationRequestEndpoint", endpoint: EndpointPAR, expected: "par"},
		{name: "ShouldReturnTheDeviceAuthorizationEndpoint", endpoint: EndpointDeviceAuthorization, expected: "device"},
		{name: "ShouldReturnTheRevocationEndpoint", endpoint: EndpointRevocation, expected: "revocation"},
		{name: "ShouldReturnTheIntrospectionEndpoint", endpoint: EndpointIntrospection, expected: "introspection"},
		{name: "ShouldReturnTheRegistrationEndpoint", endpoint: EndpointRegistration, expected: "registration"},
		{name: "ShouldReturnNoURLForDiscovery", endpoint: EndpointDiscovery},
		{name: "ShouldReturnNoURLForTheKeys", endpoint: EndpointJWKS},
		{name: "ShouldReturnNoURLForAnUnknownValue", endpoint: Endpoint("unknown")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, resolved.endpoint(tc.endpoint))
		})
	}
}

type staticTestKeys struct{}

func (staticTestKeys) Keys(context.Context, string, bool) (*jose.JSONWebKeySet, error) {
	return &jose.JSONWebKeySet{}, nil
}

func newTestClient(t *testing.T, config Config) *Client {
	t.Helper()

	client, err := NewClient(config)
	require.NoError(t, err)

	return client
}

func serveMetadata(provider *testProvider, changes map[string]any) {
	document := provider.metadata()

	maps.Copy(document, changes)
	maps.DeleteFunc(document, func(_ string, value any) bool { return value == nil })

	provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))
}

func resolveConcurrently(t *testing.T, client *Client, n int) <-chan error {
	t.Helper()

	waiting := make(chan struct{}, n)
	results := make(chan error, n)

	for range n {
		ctx := &waitingContext{Context: t.Context(), waiting: waiting}

		go func() {
			_, err := client.Resolve(ctx)
			results <- err
		}()
	}

	for range n {
		<-waiting
	}

	return results
}

func blockingClient(t *testing.T, provider *testProvider) (client *Client, release chan struct{}) {
	t.Helper()

	release = make(chan struct{})

	handler := provider.handlers[wellKnownOpenID]

	provider.handle(wellKnownOpenID, func(w http.ResponseWriter, r *http.Request) {
		<-release
		handler(w, r)
	})

	return newTestClient(t, provider.config()), release
}

func waitForDiscovery(client *Client) {
	client.discovery.mu.Lock()
	call := client.discovery.call
	client.discovery.mu.Unlock()

	if call != nil {
		<-call.done
	}
}

type doerFunc func(req *http.Request) (*http.Response, error)

func (f doerFunc) Do(req *http.Request) (*http.Response, error) {
	return f(req)
}
