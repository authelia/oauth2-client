// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRevocationRulesShouldLeaveTheOtherEndpoints(t *testing.T) {
	client, provider, _ := newTestPostClient(t, ClientSecretBasic(testSecret), serveTruncated(http.StatusCreated))

	_, err := postTestForm(t, client, provider.URL+"/token")

	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestOperationsShouldNotJudgeTheBodiesOfTheTransport(t *testing.T) {
	operations := []struct {
		name string
		call func(context.Context, *Client) error
	}{
		{"Revoke", func(ctx context.Context, c *Client) error { return c.Revoke(ctx, testToken, "") }},
		{"Introspect", func(ctx context.Context, c *Client) error {
			_, err := c.Introspect(ctx, testToken, "")

			return err
		}},
	}

	for _, operation := range operations {
		testCases := []struct {
			name    string
			respond http.HandlerFunc
		}{
			{"ShouldFailForACutOffSuccess", serveTruncated(http.StatusOK)},
			{"ShouldFailForALargeSuccess", serveBody(http.StatusOK, strings.Repeat("a", 1<<20+1))},
			{"ShouldFailForACutOffCreated", serveTruncated(http.StatusCreated)},
		}

		for _, tc := range testCases {
			t.Run(operation.name+tc.name, func(t *testing.T) {
				test := newNestedTest(t, ClientSecretBasic(testSecret), tc.respond)

				err := operation.call(t.Context(), test.client)

				var serverError *ServerError

				require.Error(t, err)
				assert.False(t, errors.As(err, &serverError), "the endpoint did not answer")
				assert.Zero(t, test.provider.calls.Load())
			})
		}

		t.Run(operation.name+"ShouldRememberNoMethod", func(t *testing.T) {
			test := newNestedTest(t, ClientSecretTryBoth(testSecret), serveTruncated(http.StatusOK), respondToken)

			require.Error(t, operation.call(t.Context(), test.client))
			require.NoError(t, operation.call(t.Context(), test.client))

			assert.Equal(t, []string{"other", methodClientSecretPost}, test.endpoint.used())
		})
	}
}

func TestOperationsShouldDependOnTheWholeMetadata(t *testing.T) {
	operations := map[string]func(context.Context, *Client) error{
		"Revoke": func(ctx context.Context, client *Client) error { return client.Revoke(ctx, testToken, "") },
		"Introspect": func(ctx context.Context, client *Client) error {
			_, err := client.Introspect(ctx, testToken, "")

			return err
		},
		"ClientCredentials": func(ctx context.Context, client *Client) error {
			_, err := client.ClientCredentials(ctx, WithScopes("a"))

			return err
		},
	}

	testCases := []struct {
		name      string
		changes   map[string]any
		configure func(*Metadata)
		err       error
	}{
		{
			name:      "TheMethodsOfTheTokenEndpoint",
			changes:   map[string]any{metadataTokenEndpointAuthMethodsSupported: []string{methodPrivateKeyJWT}},
			configure: func(m *Metadata) { m.TokenEndpointAuthMethodsSupported = []string{} },
			err:       ErrMetadataUnsupported,
		},
		{
			name:      "TheCodeChallengeMethods",
			changes:   map[string]any{metadataCodeChallengeMethodsSupported: []string{"plain"}},
			configure: func(m *Metadata) { m.CodeChallengeMethodsSupported = []string{} },
			err:       ErrMetadataUnsupported,
		},
		{
			name:      "ThePushedAuthorizationRequestEndpoint",
			changes:   map[string]any{metadataRequirePushedAuthorizationRequests: true},
			configure: func(m *Metadata) { m.PushedAuthorizationRequestEndpoint = "https://unused.example/par" },
			err:       ErrEndpointMissing,
		},
	}

	for _, tc := range testCases {
		for name, operate := range operations {
			respond := serveJSON(http.StatusOK, map[string]any{claimActive: false, paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})

			t.Run(name+"ShouldBeRefusedFor"+tc.name, func(t *testing.T) {
				test := newOperationTest(t, nil, tc.changes, respond)
				test.provider.handle("/token", test.endpoint.ServeHTTP)

				require.ErrorIs(t, operate(t.Context(), test.client), tc.err)
				assert.Empty(t, test.endpoint.requests)
			})

			t.Run(name+"ShouldBeAllowedByTheConfigurationFor"+tc.name, func(t *testing.T) {
				test := newOperationTest(t, func(c *Config) { tc.configure(&c.Metadata) }, tc.changes, respond)
				test.provider.handle("/token", test.endpoint.ServeHTTP)

				require.NoError(t, operate(t.Context(), test.client))
				require.Len(t, test.endpoint.requests, 1)
				assert.Equal(t, methodClientSecretBasic, test.endpoint.requests[0].used())
			})
		}
	}
}

func TestOperationsShouldUseTheMethodsOfTheirEndpoint(t *testing.T) {
	const (
		revoke     = "revoke"
		introspect = "introspect"
		grant      = "grant"
		authorize  = "authorize"
	)

	operations := map[string]func(context.Context, *Client) error{
		revoke: func(ctx context.Context, client *Client) error { return client.Revoke(ctx, testToken, "") },
		introspect: func(ctx context.Context, client *Client) error {
			_, err := client.Introspect(ctx, testToken, "")

			return err
		},
		grant: func(ctx context.Context, client *Client) error {
			_, err := client.ClientCredentials(ctx, WithScopes("a"))

			return err
		},
		authorize: func(ctx context.Context, client *Client) error {
			_, err := client.Authorize(ctx, testRedirectURI)

			return err
		},
	}

	basic, other := []string{methodClientSecretBasic}, []string{methodPrivateKeyJWT}

	testCases := []struct {
		name     string
		have     map[string]any
		auth     func(t *testing.T) ClientAuth
		expected []string
	}{
		{name: "ShouldAllowAllWithoutLists", expected: []string{revoke, introspect, grant, authorize}},
		{
			name:     "ShouldUseTheListOfTheTokenEndpointWithoutTheirOwn",
			have:     map[string]any{metadataTokenEndpointAuthMethodsSupported: basic},
			expected: []string{revoke, introspect, grant, authorize},
		},
		{name: "ShouldRefuseAllWithoutTheMethodInTheListOfTheTokenEndpoint", have: map[string]any{metadataTokenEndpointAuthMethodsSupported: other}},
		{
			name:     "ShouldRefuseOnlyTheRevocation",
			have:     map[string]any{metadataRevocationEndpointAuthMethods: other},
			expected: []string{introspect, grant, authorize},
		},
		{
			name:     "ShouldRefuseOnlyTheIntrospection",
			have:     map[string]any{metadataIntrospectionEndpointAuthMethods: other},
			expected: []string{revoke, grant, authorize},
		},
		{
			name:     "ShouldAllowOnlyTheRevocation",
			have:     map[string]any{metadataTokenEndpointAuthMethodsSupported: other, metadataRevocationEndpointAuthMethods: basic},
			expected: []string{revoke},
		},
		{
			name:     "ShouldAllowOnlyTheIntrospection",
			have:     map[string]any{metadataTokenEndpointAuthMethodsSupported: other, metadataIntrospectionEndpointAuthMethods: basic},
			expected: []string{introspect},
		},
		{
			name: "ShouldUseTheAlgorithmsOfTheEndpoint",
			have: map[string]any{
				metadataRevocationEndpointAuthMethods: []string{methodClientSecretJWT}, metadataRevocationEndpointAuthSigningAlgs: []string{algRS256},
				metadataIntrospectionEndpointAuthMethods: []string{methodClientSecretJWT}, metadataIntrospectionEndpointAuthSigningAlgs: []string{algHS256},
			},
			auth: func(t *testing.T) ClientAuth {
				t.Helper()

				auth, err := ClientSecretJWT(strings.Repeat("s", 32), algHS256)
				require.NoError(t, err)

				return auth
			},
			expected: []string{introspect, grant, authorize},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for name, operate := range operations {
				test := newOperationTest(t, func(c *Config) {
					if tc.auth != nil {
						c.Auth = tc.auth(t)
					}
				}, tc.have, serveJSON(http.StatusOK, map[string]any{claimActive: false, paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer}))
				test.provider.handle("/token", test.endpoint.ServeHTTP)

				err := operate(t.Context(), test.client)

				if slices.Contains(tc.expected, name) {
					require.NoError(t, err, name)

					continue
				}

				require.ErrorIs(t, err, ErrMetadataUnsupported, name)
				assert.Empty(t, test.endpoint.requests, name)
			}
		})
	}
}

func TestRevoke(t *testing.T) {
	var (
		revoked  = serveBody(http.StatusOK, "")
		tooLarge = serveBody(http.StatusOK, strings.Repeat("a", 64<<10+1))
	)

	t.Run("ShouldSendTheToken", func(t *testing.T) {
		testCases := []struct {
			name string
			hint TokenTypeHint
			form url.Values
		}{
			{"ShouldSendNoHint", "", url.Values{paramToken: {testToken}}},
			{"ShouldSendTheAccessTokenHint", TokenTypeHintAccessToken, url.Values{paramToken: {testToken}, paramTokenTypeHint: {string(TokenTypeHintAccessToken)}}},
			{"ShouldSendTheRefreshTokenHint", TokenTypeHintRefreshToken, url.Values{paramToken: {testToken}, paramTokenTypeHint: {string(TokenTypeHintRefreshToken)}}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newOperationTest(t, nil, map[string]any{metadataTokenEndpoint: nil}, revoked)

				require.NoError(t, test.client.Revoke(t.Context(), testToken, tc.hint))

				require.Len(t, test.endpoint.requests, 1)
				request := test.endpoint.requests[0]

				assert.Equal(t, http.MethodPost, request.method)
				assert.Equal(t, tc.form, request.form)
				assert.Equal(t, methodClientSecretBasic, request.used())
				assert.Equal(t, contentTypeJSON, request.header.Get(headerAccept))
				assert.Equal(t, contentTypeForm, request.header.Get(headerContentType))
			})
		}
	})

	t.Run("ShouldSucceedForStatus200Alone", func(t *testing.T) {
		testCases := []struct {
			name    string
			respond http.HandlerFunc
		}{
			{"ShouldAcceptAnEmptyBody", revoked},
			{"ShouldAcceptAPage", serveContent(http.StatusOK, "text/html", "<html>ok</html>")},
			{"ShouldAcceptAnErrorMember", respondWithError(http.StatusOK, errorInvalidClient)},
			{"ShouldAcceptABodyOfTheLimit", serveBody(http.StatusOK, strings.Repeat("a", 64<<10))},
			{"ShouldAcceptABodyWhichIsTooLarge", tooLarge},
			{"ShouldAcceptABodyWhichCannotBeRead", serveTruncated(http.StatusOK)},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newOperationTest(t, nil, nil, tc.respond)

				assert.NoError(t, test.client.Revoke(t.Context(), testToken, ""))
				assert.Len(t, test.endpoint.requests, 1)
			})
		}
	})

	t.Run("ShouldReturnAServerError", func(t *testing.T) {
		testCases := []struct {
			name    string
			respond http.HandlerFunc
			status  int
			code    string
		}{
			{"ShouldRefuseStatusCreated", serveBody(http.StatusCreated, ""), http.StatusCreated, ""},
			{"ShouldRefuseNoContent", serveBody(http.StatusNoContent, ""), http.StatusNoContent, ""},
			{"ShouldRefuseAnUnsupportedType", respondWithError(http.StatusBadRequest, errorUnsupportedTokenType), http.StatusBadRequest, errorUnsupportedTokenType},
			{"ShouldRefuseAnUnavailableService", serveBody(http.StatusServiceUnavailable, ""), http.StatusServiceUnavailable, ""},
			{"ShouldRefuseAnErrorWhichIsTooLarge", serveBody(http.StatusServiceUnavailable, strings.Repeat("a", 64<<10+1)), http.StatusServiceUnavailable, ""},
			{"ShouldRefuseAnErrorWhichCannotBeRead", serveTruncated(http.StatusBadRequest), http.StatusBadRequest, ""},
			{"ShouldRefuseStatusCreatedWithABodyWhichIsTooLarge", serveBody(http.StatusCreated, strings.Repeat("a", 64<<10+1)), http.StatusCreated, ""},
			{"ShouldRefuseStatusAcceptedWithABodyWhichCannotBeRead", serveTruncated(http.StatusAccepted), http.StatusAccepted, ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newOperationTest(t, nil, nil, tc.respond)

				err := test.client.Revoke(t.Context(), testToken, "")

				var serverError *ServerError

				require.ErrorAs(t, err, &serverError)
				assert.Equal(t, &ServerError{Endpoint: EndpointRevocation, StatusCode: tc.status, Code: tc.code}, serverError)
				assert.NotContains(t, err.Error(), testToken)

				if strings.HasSuffix(tc.name, "CannotBeRead") {
					assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
				}
			})
		}
	})

	t.Run("ShouldSendNothing", func(t *testing.T) {
		plain := newPlainTestServer(t, serveBody(http.StatusOK, ""))
		failure := errors.New("option failure")

		testCases := []struct {
			name     string
			changes  map[string]any
			token    string
			opts     []RevokeOption
			expected error
		}{
			{"ShouldRefuseAnEmptyToken", nil, "", nil, ErrOptionInvalid},
			{"ShouldRefuseAFailedOption", nil, testToken, []RevokeOption{func(*revokeOptions) error { return failure }}, failure},
			{"ShouldRefuseAnInsecureEndpoint", map[string]any{metadataRevocationEndpoint: plain.URL}, testToken, nil, ErrURLInsecure},
			{"ShouldRefuseNoEndpoint", map[string]any{metadataRevocationEndpoint: nil}, testToken, nil, ErrEndpointMissing},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newOperationTest(t, nil, tc.changes, revoked)

				err := test.client.Revoke(t.Context(), tc.token, "", tc.opts...)

				require.ErrorIs(t, err, tc.expected)
				assert.NotContains(t, err.Error(), testToken)
				assert.Empty(t, test.endpoint.requests)
				assert.Zero(t, plain.calls.Load())
			})
		}
	})

	t.Run("ShouldTryBothMethods", func(t *testing.T) {
		tryBoth := func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) }

		testCases := []struct {
			name     string
			rejected http.HandlerFunc
			success  http.HandlerFunc
		}{
			{"ShouldRememberAfterAnEmptyBody", respondUnauthorized, revoked},
			{"ShouldRememberAfterAnErrorMember", respondUnauthorized, respondWithError(http.StatusOK, errorInvalidClient)},
			{"ShouldRememberAfterABodyWhichIsTooLarge", respondUnauthorized, tooLarge},
			{"ShouldRememberAfterABodyWhichCannotBeRead", respondInvalidClient, serveTruncated(http.StatusOK)},
			{"ShouldSucceedAfterARejectionWhichCannotBeRead", serveTruncated(http.StatusUnauthorized), tooLarge},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newOperationTest(t, tryBoth, nil, tc.rejected, tc.success)

				for range 3 {
					require.NoError(t, test.client.Revoke(t.Context(), testToken, ""))
				}

				assert.Equal(t, []string{
					methodClientSecretBasic, methodClientSecretPost, methodClientSecretPost, methodClientSecretPost,
				}, test.endpoint.used())
			})
		}

		t.Run("ShouldKeepTheMethodAfterStatus200WithInvalidClient", func(t *testing.T) {
			test := newOperationTest(t, tryBoth, nil, revoked, respondWithError(http.StatusOK, errorInvalidClient))

			for range 3 {
				require.NoError(t, test.client.Revoke(t.Context(), testToken, ""))
			}

			assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretBasic, methodClientSecretBasic}, test.endpoint.used())
		})

		t.Run("ShouldReturnBothRejections", func(t *testing.T) {
			test := newOperationTest(t, tryBoth, nil, respondUnauthorized)

			var serverError *ServerError

			require.ErrorAs(t, test.client.Revoke(t.Context(), testToken, ""), &serverError)
			assert.Equal(t, http.StatusUnauthorized, serverError.StatusCode)
			assert.Len(t, test.endpoint.requests, 2)
		})
	})
}

type operationTest struct {
	provider *testProvider
	endpoint *testEndpoint
	client   *Client
}

func newOperationTest(t *testing.T, configure func(*Config), changes map[string]any, responses ...http.HandlerFunc) operationTest {
	t.Helper()

	provider := newTestProvider(t)
	endpoint := &testEndpoint{responses: responses}

	metadata := provider.metadata()
	metadata[metadataRevocationEndpoint] = provider.URL + "/revoke"
	metadata[metadataIntrospectionEndpoint] = provider.URL + "/introspect"

	for name, value := range changes {
		if value == nil {
			delete(metadata, name)
		} else {
			metadata[name] = value
		}
	}

	provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, metadata))
	provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, metadata))
	provider.handle("/revoke", endpoint.ServeHTTP)
	provider.handle("/introspect", endpoint.ServeHTTP)

	config := provider.config()

	if configure != nil {
		configure(&config)
	}

	return operationTest{provider: provider, endpoint: endpoint, client: newTestClient(t, config)}
}

func serveTruncated(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "a")
	}
}

func newNestedTest(t *testing.T, auth ClientAuth, responses ...http.HandlerFunc) operationTest {
	t.Helper()

	other := newTestProvider(t)
	token := &testEndpoint{responses: responses}
	other.handle("/token", token.ServeHTTP)

	otherConfig := other.config()
	otherConfig.Scopes = nil
	otherClient := newTestClient(t, otherConfig)

	source := otherClient.GrantTokenSource(func(ctx context.Context) (*Result, error) {
		return otherClient.ClientCredentials(ctx)
	})

	provider := newTestProvider(t)
	endpoint := &testEndpoint{responses: []http.HandlerFunc{wantsMethod(methodClientSecretPost, serveJSON(http.StatusOK, map[string]any{claimActive: true}))}}
	provider.handle("/revoke", endpoint.ServeHTTP)
	provider.handle("/introspect", endpoint.ServeHTTP)

	config := provider.config()
	config.Auth = auth
	config.Discovery = DiscoveryDisabled
	config.Scopes = nil
	config.Metadata = Metadata{RevocationEndpoint: provider.URL + "/revoke", IntrospectionEndpoint: provider.URL + "/introspect"}
	config.HTTPClient = NewHTTPClient(source, WithBaseHTTPClient(provider.Client()))

	return operationTest{provider: provider, endpoint: endpoint, client: newTestClient(t, config)}
}
