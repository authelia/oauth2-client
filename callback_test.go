// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCallback(t *testing.T) {
	t.Run("ShouldSignInWithOpenID", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t, WithScopes(ScopeOpenID, "profile"), WithResources(testResourceA, testResourceB))

		test.respond(http.StatusOK, test.tokens(t, state, map[string]any{ClaimAuthTime: testNow.Unix() - 30}))

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)

		authTime := testNow.Unix() - 30

		assert.Equal(t, 1, result.Version)
		assert.Equal(t, test.provider.URL, result.Issuer)
		assert.Equal(t, "client", result.ClientID)
		assert.Equal(t, Token{
			AccessToken:  testAccessToken,
			TokenType:    tokenTypeBearer,
			RefreshToken: testRefresh,
			Expiry:       testNow.Add(time.Hour),
			Scopes:       []string{ScopeOpenID, "profile"},
		}, result.Token)
		require.NotNil(t, result.IDToken)
		assert.Equal(t, "john", result.IDToken.Claims.Subject())
		assert.Equal(t, state.Nonce, result.Nonce)
		assert.Equal(t, &authTime, result.AuthTime)
		assert.Equal(t, []string{ScopeOpenID, "profile"}, result.Scopes)
		assert.Equal(t, []string{testResourceA, testResourceB}, result.Resources)

		require.Len(t, test.token.requests, 1)
		assert.Equal(t, http.MethodPost, test.token.requests[0].method)
		assert.Equal(t, url.Values{
			paramGrantType:    {grantTypeAuthorizationCode},
			paramCode:         {testCode},
			paramRedirectURI:  {testRedirectURI},
			paramCodeVerifier: {state.CodeVerifier},
			paramResource:     {testResourceA, testResourceB},
		}, test.token.requests[0].form)
		assert.Equal(t, []string{methodClientSecretBasic}, test.token.used())
	})

	t.Run("ShouldAuthorizeWithPlainOAuth2", func(t *testing.T) {
		test := newCallbackTest(t, func(c *Config) { c.Scopes = []string{"repo"} })
		state := test.authorize(t)

		test.respond(http.StatusOK, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: "not-a-jwt"})

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)

		assert.Nil(t, result.IDToken)
		assert.Empty(t, result.Nonce)
		assert.Nil(t, result.AuthTime)
		assert.Equal(t, []string{"repo"}, result.Scopes)
		assert.Equal(t, []string{"repo"}, result.Token.Scopes)
		assert.Nil(t, result.Resources)
		assert.Equal(t, url.Values{
			paramGrantType:    {grantTypeAuthorizationCode},
			paramCode:         {testCode},
			paramRedirectURI:  {testRedirectURI},
			paramCodeVerifier: {state.CodeVerifier},
		}, test.token.requests[0].form)
	})

	t.Run("ShouldSignInWithStaticEndpoints", func(t *testing.T) {
		provider := newTestProvider(t)
		token := &testEndpoint{responses: []http.HandlerFunc{
			serveContent(http.StatusOK, contentTypeForm, "access_token="+testAccessToken+"&scope=repo%2Cgist&token_type=bearer"),
		}}
		api := &testEndpoint{responses: []http.HandlerFunc{serveJSON(http.StatusOK, map[string]any{"id": 1})}}
		unwanted := &testEndpoint{responses: []http.HandlerFunc{http.NotFound}}

		provider.handle("/token", token.ServeHTTP)
		provider.handle("/user", api.ServeHTTP)

		for _, path := range []string{wellKnownOpenID, wellKnownOAuth2, "/jwks"} {
			provider.handle(path, unwanted.ServeHTTP)
		}

		config := provider.config()
		config.Scopes = []string{"repo", "gist"}
		config.Discovery = DiscoveryDisabled
		config.Metadata = Metadata{
			AuthorizationEndpoint: provider.URL + "/authorize",
			TokenEndpoint:         provider.URL + "/token",
		}

		client, err := NewClient(config)
		require.NoError(t, err)

		request, err := client.Authorize(t.Context(), testRedirectURI)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(request.URL, provider.URL+"/authorize?"))
		assert.Empty(t, request.State.Nonce)

		result, err := client.Callback(t.Context(), request.State, ResponseModeQuery, callbackValues(request.State))
		require.NoError(t, err)

		assert.Nil(t, result.IDToken)
		assert.Equal(t, testAccessToken, result.Token.AccessToken)
		assert.Equal(t, []string{"repo,gist"}, result.Token.Scopes)
		require.Len(t, token.requests, 1)
		assert.Equal(t, testCode, token.requests[0].form.Get(paramCode))

		httpClient := NewHTTPClient(StaticTokenSource(&result.Token), WithBaseHTTPClient(provider.Client()))

		apiRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, provider.URL+"/user", nil)
		require.NoError(t, err)

		response, err := httpClient.Do(apiRequest)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())

		require.Len(t, api.requests, 1)
		assert.Equal(t, "Bearer "+testAccessToken, api.requests[0].header.Get(headerAuthorization))
		assert.Empty(t, unwanted.requests)
	})

	t.Run("ShouldAcceptAFormPost", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t, WithResponseMode(ResponseModeFormPost))

		test.respond(http.StatusOK, test.tokens(t, state, nil))

		values := callbackValues(state)
		values.Set(paramIssuer, test.provider.URL)
		values.Add(paramSessionState, "a")
		values.Add(paramSessionState, "b")

		result, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, values)
		require.NoError(t, err)
		assert.NotNil(t, result.IDToken)
		assert.Empty(t, result.SessionState)
	})

	t.Run("ShouldSatisfyTheRequirementsOfTheState", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t, WithMaxAge(time.Minute), WithRequiredACR("gold"))

		state.CreatedAt = testNow.Add(-time.Hour)
		authTime := state.CreatedAt.Unix() - 60

		test.respond(http.StatusOK, test.tokens(t, state, map[string]any{ClaimAuthTime: authTime, ClaimACR: "gold"}))

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)
		assert.Equal(t, &authTime, result.AuthTime)
	})

	testCases := []struct {
		name     string
		authTime int64
		expected error
	}{
		{name: "ShouldAcceptAnAuthenticationInTheEarliestSecond", authTime: testNow.Unix() - 60},
		{name: "ShouldRefuseAnAuthenticationInTheSecondBefore", authTime: testNow.Unix() - 61, expected: ErrClaimInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, func(c *Config) {
				c.Leeway = -1
				c.Clock = func() time.Time { return testNow.Add(999 * time.Millisecond) }
			})
			state := test.authorize(t, WithMaxAge(time.Minute))

			test.respond(http.StatusOK, test.tokens(t, state, map[string]any{ClaimAuthTime: tc.authTime}))

			_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
			require.ErrorIs(t, err, tc.expected)
		})
	}

	t.Run("ShouldApplyAnOption", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)
		failure := errors.New("option failure")

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state),
			func(*callbackOptions) error { return failure })

		assert.ErrorIs(t, err, failure)
		assert.Nil(t, result)
		assert.Zero(t, test.token.used())
	})

	t.Run("ShouldRefuse", func(t *testing.T) {
		set := func(name string, values ...string) func(*State, *ResponseMode, url.Values) {
			return func(_ *State, _ *ResponseMode, v url.Values) { v[name] = values }
		}

		modify := func(change func(*State)) func(*State, *ResponseMode, url.Values) {
			return func(s *State, _ *ResponseMode, _ url.Values) { change(s) }
		}

		age := func(seconds int64) func(*State, *ResponseMode, url.Values) {
			return modify(func(s *State) { s.MaxAge = &seconds })
		}

		lost := func(change func(*State)) func(*State, *ResponseMode, url.Values) {
			return modify(func(s *State) {
				s.Scopes, s.Nonce = nil, ""
				change(s)
			})
		}

		testCases := []struct {
			name     string
			change   func(state *State, mode *ResponseMode, values url.Values)
			expected error
		}{
			{"ShouldRefuseAStateOfAnotherVersion", modify(func(s *State) { s.Version = 2 }), ErrStateInvalid},
			{"ShouldRefuseAStateOfAnotherIssuer", modify(func(s *State) { s.Issuer += "/other" }), ErrStateInvalid},
			{"ShouldRefuseAStateOfAnotherClient", modify(func(s *State) { s.ClientID = "other" }), ErrStateInvalid},
			{"ShouldRefuseANegativeMaxAge", age(-1), ErrStateInvalid},
			{"ShouldRefuseAMaxAgeTooLarge", age(math.MaxInt32 + 1), ErrStateInvalid},
			{"ShouldRefuseAStateWithoutState", func(s *State, _ *ResponseMode, v url.Values) { s.State = ""; v.Del(paramState) }, ErrStateInvalid},
			{"ShouldRefuseAStateWithoutCodeVerifier", modify(func(s *State) { s.CodeVerifier = "" }), ErrStateInvalid},
			{"ShouldRefuseAStateWithoutRedirectURI", modify(func(s *State) { s.RedirectURI = "" }), ErrStateInvalid},
			{"ShouldRefuseAStateWithoutResponseMode", modify(func(s *State) { s.ResponseMode = "" }), ErrStateInvalid},
			{"ShouldRefuseAStateWithoutCreationTime", func(s *State, _ *ResponseMode, _ url.Values) {
				zero := int64(0)
				s.CreatedAt, s.MaxAge = time.Time{}, &zero
			}, ErrStateInvalid},
			{"ShouldRefuseAStateWithoutExpiry", modify(func(s *State) { s.ExpiresAt = time.Time{} }), ErrStateInvalid},
			{"ShouldRefuseAStateWithoutNonce", modify(func(s *State) { s.Nonce = "" }), ErrStateInvalid},
			{"ShouldRefuseANonceWithoutOpenID", lost(func(s *State) { s.Nonce = testNonce }), ErrStateInvalid},
			{"ShouldRefuseAMaxAgeWithoutOpenID", lost(func(s *State) { s.MaxAge = new(int64(60)) }), ErrStateInvalid},
			{"ShouldRefuseARequiredACRWithoutOpenID", lost(func(s *State) { s.RequiredACR = []string{"gold"} }), ErrStateInvalid},
			{"ShouldRefuseAnExpiredState", modify(func(s *State) { s.ExpiresAt = testNow }), ErrStateExpired},
			{"ShouldRefuseAnotherResponseMode", func(_ *State, m *ResponseMode, _ url.Values) { *m = ResponseModeFormPost }, ErrResponseModeMismatch},
			{"ShouldRefuseAnUnknownResponseMode", func(_ *State, m *ResponseMode, _ url.Values) { *m = "" }, ErrResponseModeMismatch},
			{"ShouldRefuseARepeatedCode", set(paramCode, testCode, testCode), ErrParameterRepeated},
			{"ShouldRefuseARepeatedState", func(s *State, _ *ResponseMode, v url.Values) { v.Add(paramState, s.State) }, ErrParameterRepeated},
			{"ShouldRefuseARepeatedEmptyIssuer", set(paramIssuer, "", ""), ErrParameterRepeated},
			{"ShouldRefuseARepeatedError", set(paramError, "a", "b"), ErrParameterRepeated},
			{"ShouldRefuseARepeatedErrorDescription", set(paramErrorDescription, "a", "b"), ErrParameterRepeated},
			{"ShouldRefuseARepeatedErrorURI", set(paramErrorURI, "a", "b"), ErrParameterRepeated},
			{"ShouldRefuseARepeatedErrorHint", set(paramErrorHint, "a", "b"), ErrParameterRepeated},
			{"ShouldRefuseARepeatedResponse", set(paramResponse, "a", "b"), ErrParameterRepeated},
			{"ShouldRefuseAnotherState", set(paramState, "other"), ErrStateMismatch},
			{"ShouldRefuseAMissingState", set(paramState), ErrStateMismatch},
			{"ShouldRefuseAnEmptyState", set(paramState, ""), ErrStateMismatch},
			{"ShouldRefuseAnErrorWithAnotherState", func(_ *State, _ *ResponseMode, v url.Values) {
				v.Set(paramState, "other")
				v.Set(paramError, errorAccessDenied)
			}, ErrStateMismatch},
			{"ShouldRefuseAnotherIssuer", set(paramIssuer, "https://other.example.com"), ErrIssuerMismatch},
			{"ShouldRefuseAMissingIssuer", modify(func(s *State) { s.IssuerRequired = true }), ErrIssuerMissing},
			{"ShouldRefuseAnEmptyIssuer", func(s *State, _ *ResponseMode, v url.Values) { s.IssuerRequired = true; v.Set(paramIssuer, "") }, ErrIssuerMissing},
			{"ShouldRefuseAMissingCode", set(paramCode), ErrCodeMissing},
			{"ShouldRefuseAnEmptyCode", set(paramCode, ""), ErrCodeMissing},
		}

		for _, testCase := range testCases {
			t.Run(testCase.name, func(t *testing.T) {
				test := newCallbackTest(t, nil)
				state := test.authorize(t)

				test.respond(http.StatusOK, test.tokens(t, state, nil))

				mode, values := ResponseModeQuery, callbackValues(state)
				original := state

				testCase.change(&state, &mode, values)

				result, err := test.client.Callback(t.Context(), state, mode, values)

				require.ErrorIs(t, err, testCase.expected)
				assert.Nil(t, result)
				assert.Zero(t, test.token.used())
				assertNoSecrets(t, err, original)
			})
		}
	})

	t.Run("ShouldReturnTheErrorOfTheAuthorizationServer", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, url.Values{
			paramState:            {state.State},
			paramCode:             {testCode},
			paramError:            {errorAccessDenied},
			paramErrorDescription: {"the user\r\nsaid no"},
			paramErrorURI:         {"https://idp.example.com/\x00errors"},
			paramErrorHint:        {strings.Repeat("h", 300)},
		})

		var serverError *ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, &ServerError{
			Endpoint:    EndpointAuthorization,
			Code:        errorAccessDenied,
			Description: "the usersaid no",
			URI:         "https://idp.example.com/errors",
			Hint:        strings.Repeat("h", 256) + "...",
		}, serverError)
		assert.Nil(t, result)
		assert.Zero(t, test.token.used())
		assertNoSecrets(t, err, state)
	})

	t.Run("ShouldRefuseTheResponseOfTheExchange", func(t *testing.T) {
		testCases := []struct {
			name     string
			options  []AuthorizeOption
			status   int
			changes  map[string]any
			members  map[string]any
			expected error
		}{
			{name: "ShouldRefuseAMissingIDToken", status: http.StatusOK, members: map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer}, expected: ErrIDTokenMissing},
			{name: "ShouldRefuseAnotherNonce", changes: map[string]any{claimNonce: "other"}, expected: ErrClaimInvalid},
			{name: "ShouldRefuseAnotherAccessTokenHash", changes: map[string]any{claimAccessTokenHash: "other"}, expected: ErrClaimInvalid},
			{name: "ShouldRefuseAnOldAuthentication", options: []AuthorizeOption{WithMaxAge(time.Minute)}, changes: map[string]any{ClaimAuthTime: testNow.Unix() - 3600}, expected: ErrClaimInvalid},
			{name: "ShouldRefuseAMissingAuthTime", options: []AuthorizeOption{WithMaxAge(time.Minute)}, expected: ErrClaimInvalid},
			{name: "ShouldRefuseAnotherACR", options: []AuthorizeOption{WithRequiredACR("gold")}, changes: map[string]any{ClaimACR: "tin"}, expected: ErrClaimInvalid},
			{name: "ShouldRefuseAnotherTokenType", status: http.StatusOK, members: map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeDPoP}, expected: ErrResponseInvalid},
			{name: "ShouldRefuseAResponseWithoutAccessToken", status: http.StatusOK, members: map[string]any{}, expected: ErrResponseInvalid},
		}

		for _, testCase := range testCases {
			t.Run(testCase.name, func(t *testing.T) {
				test := newCallbackTest(t, nil)
				state := test.authorize(t, testCase.options...)

				if testCase.members != nil {
					test.respond(testCase.status, testCase.members)
				} else {
					test.respond(http.StatusOK, test.tokens(t, state, testCase.changes))
				}

				result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

				require.ErrorIs(t, err, testCase.expected)
				assert.Nil(t, result)
				assert.Len(t, test.token.used(), 1)
				assertNoSecrets(t, err, state)
			})
		}
	})

	t.Run("ShouldSendTheCodeOnce", func(t *testing.T) {
		for name, status := range map[string]int{errorInvalidGrant: http.StatusBadRequest, errorTemporarilyUnavailable: http.StatusServiceUnavailable} {
			test := newCallbackTest(t, nil)
			state := test.authorize(t)

			test.respond(status, map[string]any{paramError: name})

			result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

			var serverError *ServerError

			require.ErrorAs(t, err, &serverError, name)
			assert.Equal(t, EndpointToken, serverError.Endpoint)
			assert.Equal(t, name, serverError.Code)
			assert.Nil(t, result)
			assert.Len(t, test.token.used(), 1, name)
		}
	})

	t.Run("ShouldNotSpendTheCodeWhenTheIDTokenCannotBeValidated", func(t *testing.T) {
		for name, testCase := range map[string]struct {
			change   func(metadata map[string]any)
			expected error
		}{
			"Keys":      {func(m map[string]any) { delete(m, metadataJWKSURI) }, ErrEndpointMissing},
			"Algorithm": {func(m map[string]any) { m[metadataIDTokenSigningAlgValuesSupported] = []string{algHS256} }, ErrMetadataUnsupported},
		} {
			test := newCallbackTest(t, func(c *Config) { c.Scopes, c.Keys = nil, nil })
			state := test.authorize(t, WithScopes(ScopeOpenID))

			metadata := test.provider.metadata()
			testCase.change(metadata)
			test.provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, metadata))
			require.NoError(t, test.client.RefreshMetadata(t.Context()), name)

			result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

			assert.ErrorIs(t, err, testCase.expected, name)
			assert.Nil(t, result, name)
			assert.Zero(t, test.token.used(), name)
		}
	})

	t.Run("ShouldTryBothSecretMethodsWithTheSameCode", func(t *testing.T) {
		test := newCallbackTest(t, func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) })
		state := test.authorize(t)

		test.token.responses = []http.HandlerFunc{respondInvalidClient, serveJSON(http.StatusOK, test.tokens(t, state, nil))}

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)
		assert.NotNil(t, result.IDToken)

		assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost}, test.token.used())
		require.Len(t, test.token.requests, 2)

		for _, request := range test.token.requests {
			assert.Equal(t, []string{testCode}, request.form[paramCode])
		}
	})

	t.Run("ShouldRefuseAProviderWithoutATokenEndpoint", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)

		metadata := test.provider.metadata()
		delete(metadata, metadataTokenEndpoint)

		test.provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, metadata))
		require.NoError(t, test.client.RefreshMetadata(t.Context()))

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

		assert.ErrorIs(t, err, ErrEndpointMissing)
		assert.Nil(t, result)
	})
}

func TestCallbackOrder(t *testing.T) {
	test := newCallbackTest(t, nil)
	state := test.authorize(t)
	valid := state

	state.Version = 2
	state.ExpiresAt = testNow

	mode := ResponseModeFormPost
	values := url.Values{paramState: {"other"}, paramIssuer: {"https://other.example.com"}, paramError: {errorAccessDenied, "again"}}

	var serverError *ServerError

	test.respond(http.StatusOK, test.tokens(t, valid, map[string]any{claimNonce: "other"}))

	steps := []struct {
		name      string
		check     func(err error) bool
		fix       func()
		exchanges int
	}{
		{"ShouldRefuseTheState", is(ErrStateInvalid), func() { state.Version = 1 }, 0},
		{"ShouldRefuseTheExpiry", is(ErrStateExpired), func() { state.ExpiresAt = valid.ExpiresAt }, 0},
		{"ShouldRefuseTheMode", is(ErrResponseModeMismatch), func() { mode = ResponseModeQuery }, 0},
		{"ShouldRefuseTheRepetition", is(ErrParameterRepeated), func() { values.Set(paramError, errorAccessDenied) }, 0},
		{"ShouldRefuseTheStateParameter", is(ErrStateMismatch), func() { values.Set(paramState, valid.State) }, 0},
		{"ShouldRefuseTheIssuer", is(ErrIssuerMismatch), func() { values.Set(paramIssuer, test.provider.URL) }, 0},
		{"ShouldReturnTheError", func(err error) bool { return errors.As(err, &serverError) }, func() { values.Del(paramError) }, 0},
		{"ShouldRefuseTheCode", is(ErrCodeMissing), func() { values.Set(paramCode, testCode) }, 0},
		{"ShouldRefuseTheIDToken", is(ErrClaimInvalid), func() { test.respond(http.StatusOK, test.tokens(t, valid, nil)) }, 1},
	}

	for _, step := range steps {
		result, err := test.client.Callback(t.Context(), state, mode, values)

		require.Truef(t, step.check(err), "%s: %v", step.name, err)
		assert.Nil(t, result, step.name)
		assert.Len(t, test.token.used(), step.exchanges, step.name)

		step.fix()
	}

	result, err := test.client.Callback(t.Context(), state, mode, values)
	require.NoError(t, err)
	assert.NotNil(t, result)
}

func TestCallbackIssuer(t *testing.T) {
	t.Run("ShouldNotReportTheErrorOfAnotherIssuer", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery,
			url.Values{paramState: {state.State}, paramError: {errorAccessDenied}, paramIssuer: {"https://other.example.com"}})

		var serverError *ServerError

		assert.ErrorIs(t, err, ErrIssuerMismatch)
		assert.False(t, errors.As(err, &serverError))
	})

	t.Run("ShouldRequireTheIssuerOfAnError", func(t *testing.T) {
		test := newCallbackTest(t, func(c *Config) { c.AllowMissingIssuerParameter = false })
		state := test.authorize(t)

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery,
			url.Values{paramState: {state.State}, paramError: {errorAccessDenied}})

		assert.ErrorIs(t, err, ErrIssuerMissing)
	})

	t.Run("ShouldRequireTheIssuerWhenOnlyTheConfigurationDoes", func(t *testing.T) {
		test := newCallbackTest(t, func(c *Config) { c.AllowMissingIssuerParameter = false })
		state := test.authorize(t)

		state.IssuerRequired = false

		test.respond(http.StatusOK, test.tokens(t, state, nil))

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

		assert.ErrorIs(t, err, ErrIssuerMissing)
		assert.Nil(t, result)
		assert.Zero(t, test.token.used())
	})

	t.Run("ShouldPassWithoutAnIssuerWhichIsNotRequired", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)

		test.respond(http.StatusOK, test.tokens(t, state, nil))

		assert.False(t, state.IssuerRequired)

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		assert.NoError(t, err)
	})
}

func TestCallbackAfterRestart(t *testing.T) {
	test := newCallbackTest(t, nil)
	state := test.authorize(t, WithMaxAge(time.Minute), WithRequiredACR("gold"), WithResources(testResourceA))

	stored, err := json.Marshal(state)
	require.NoError(t, err)

	var loaded State

	require.NoError(t, json.Unmarshal(stored, &loaded))

	config := test.provider.config()
	config.Keys = testPublicKeys(test.keys)

	restarted, err := NewClient(config)
	require.NoError(t, err)

	test.respond(http.StatusOK, test.tokens(t, state, map[string]any{ClaimAuthTime: testNow.Unix(), ClaimACR: "gold"}))

	result, err := restarted.Callback(t.Context(), loaded, ResponseModeQuery, callbackValues(state))
	require.NoError(t, err)

	assert.Equal(t, "john", result.IDToken.Claims.Subject())
	assert.Equal(t, []string{testResourceA}, result.Resources)
}

func TestCallbackParameters(t *testing.T) {
	const form = contentTypeForm

	body := func(size int) string {
		return "code=" + strings.Repeat("a", size-len("code="))
	}

	testCases := []struct {
		name        string
		method      string
		target      string
		contentType string
		body        io.Reader
		mode        ResponseMode
		values      url.Values
		expected    error
	}{
		{name: "ShouldReadTheQuery", method: http.MethodGet, target: "/cb?code=a&state=b&state=c", mode: ResponseModeQuery, values: url.Values{paramCode: {"a"}, paramState: {"b", "c"}}},
		{name: "ShouldIgnoreTheBodyOfAGet", method: http.MethodGet, target: "/cb?code=a", contentType: form, body: strings.NewReader("state=b"), mode: ResponseModeQuery, values: url.Values{paramCode: {"a"}}},
		{name: "ShouldReadTheBody", method: http.MethodPost, target: "/cb", contentType: form, body: strings.NewReader("code=a&state=b"), mode: ResponseModeFormPost, values: url.Values{paramCode: {"a"}, paramState: {"b"}}},
		{name: "ShouldIgnoreTheQueryOfAPost", method: http.MethodPost, target: "/cb?state=query&error=x", contentType: form + "; charset=UTF-8", body: strings.NewReader("code=a"), mode: ResponseModeFormPost, values: url.Values{paramCode: {"a"}}},
		{name: "ShouldReadABodyAtTheLimit", method: http.MethodPost, target: "/cb", contentType: form, body: strings.NewReader(body(64 << 10)), mode: ResponseModeFormPost, values: url.Values{paramCode: {strings.Repeat("a", 64<<10-5)}}},
		{name: "ShouldRefuseABodyOverTheLimit", method: http.MethodPost, target: "/cb", contentType: form, body: strings.NewReader(body(64<<10 + 1)), expected: ErrResponseTooLarge},
		{name: "ShouldRefuseAnotherContentType", method: http.MethodPost, target: "/cb", contentType: contentTypeText, body: strings.NewReader("code=a"), expected: ErrResponseInvalid},
		{name: "ShouldRefuseNoContentType", method: http.MethodPost, target: "/cb", body: strings.NewReader("code=a"), expected: ErrResponseInvalid},
		{name: "ShouldRefuseAQueryWhichCannotBeParsed", method: http.MethodGet, target: "/cb?code=secret-value%zz", expected: ErrResponseInvalid},
		{name: "ShouldRefuseABodyWhichCannotBeParsed", method: http.MethodPost, target: "/cb", contentType: form, body: strings.NewReader("code=secret-value;a=b"), expected: ErrResponseInvalid},
		{name: "ShouldRefuseABodyWhichCannotBeRead", method: http.MethodPost, target: "/cb", contentType: form, body: iotest.ErrReader(io.ErrUnexpectedEOF), expected: ErrResponseInvalid},
		{name: "ShouldRefuseAnotherMethod", method: http.MethodPut, target: "/cb?code=a", contentType: form, body: strings.NewReader("code=a"), expected: ErrResponseInvalid},
		{name: "ShouldRefuseAHead", method: http.MethodHead, target: "/cb?code=a", expected: ErrResponseInvalid},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			request := httptest.NewRequest(testCase.method, testCase.target, testCase.body)

			if testCase.contentType != "" {
				request.Header.Set(headerContentType, testCase.contentType)
			}

			mode, values, err := CallbackParameters(request)

			if testCase.expected != nil {
				require.ErrorIs(t, err, testCase.expected)
				assert.NotContains(t, err.Error(), "secret-value")
				assert.Empty(t, mode)
				assert.Nil(t, values)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, testCase.mode, mode)
			assert.Equal(t, testCase.values, values)
		})
	}

	t.Run("ShouldReadAPostWithoutABody", func(t *testing.T) {
		request := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: "/cb"}, Header: http.Header{headerContentType: {form}}}

		mode, values, err := CallbackParameters(request)
		require.NoError(t, err)
		assert.Equal(t, ResponseModeFormPost, mode)
		assert.Empty(t, values)
	})
}

func FuzzCallback(f *testing.F) {
	const issuer = "https://idp.example.com"

	state := State{
		Version:      1,
		Issuer:       issuer,
		ClientID:     "client",
		RedirectURI:  testRedirectURI,
		State:        "expected-state",
		CodeVerifier: "verifier",
		ResponseMode: ResponseModeQuery,
		CreatedAt:    testNow,
		ExpiresAt:    testNow.Add(time.Minute),
	}

	transport := roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{headerContentType: {contentTypeJSON}},
			Body:       io.NopCloser(bytes.NewBufferString(`{"access_token":"at","token_type":"Bearer"}`)),
		}, nil
	})

	client, err := NewClient(Config{
		Issuer:     issuer,
		ClientID:   "client",
		Auth:       NoClientSecret(),
		Discovery:  DiscoveryDisabled,
		Metadata:   Metadata{TokenEndpoint: issuer + "/token"},
		HTTPClient: &http.Client{Transport: transport},
		Clock:      func() time.Time { return testNow },
	})
	require.NoError(f, err)

	for _, seed := range []string{
		"", "code=a&state=expected-state", "code=a&state=other", "code=a", "state=expected-state",
		"error=access_denied&state=expected-state", "code=a&state=expected-state&iss=https%3A%2F%2Fother.example.com",
		"code=a&code=b&state=expected-state", "state=%zz&code=a", "code=a&state=&state=expected-state",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, query string) {
		values, _ := url.ParseQuery(query)
		original := maps.Clone(values)

		result, err := client.Callback(t.Context(), state, ResponseModeQuery, values)

		assert.Equal(t, original, values)

		if err != nil {
			assert.Nil(t, result)

			return
		}

		assert.Equal(t, []string{state.State}, values[paramState])
		assert.NotEmpty(t, values.Get(paramCode))
		assert.Empty(t, values.Get(paramError))
		assert.Contains(t, []string{"", issuer}, values.Get(paramIssuer))
	})
}

type callbackTest struct {
	client   *Client
	provider *testProvider
	token    *testEndpoint
	keys     testKeys
}

func newCallbackTest(t *testing.T, configure func(*Config)) callbackTest {
	t.Helper()

	test := callbackTest{provider: newTestProvider(t), token: &testEndpoint{responses: []http.HandlerFunc{respondToken}}, keys: newTestKeys(t)}

	test.provider.handle("/token", test.token.ServeHTTP)

	config := test.provider.config()
	config.Keys = testPublicKeys(test.keys)

	if configure != nil {
		configure(&config)
	}

	var err error

	test.client, err = NewClient(config)
	require.NoError(t, err)

	return test
}

func (c callbackTest) authorize(t *testing.T, opts ...AuthorizeOption) State {
	t.Helper()

	request, err := c.client.Authorize(t.Context(), testRedirectURI, opts...)
	require.NoError(t, err)

	return request.State
}

func (c callbackTest) claims(state State, changes map[string]any) map[string]any {
	claims := testClaims(map[string]any{claimIssuer: c.provider.URL, claimNonce: state.Nonce, claimAccessTokenHash: testAccessHash})

	for name, value := range changes {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}

	return claims
}

func (c callbackTest) tokens(t *testing.T, state State, changes map[string]any) map[string]any {
	t.Helper()

	return map[string]any{
		paramAccessToken:  testAccessToken,
		paramTokenType:    tokenTypeBearer,
		paramRefreshToken: testRefresh,
		paramExpiresIn:    3600,
		paramIDToken:      signIDToken(t, c.keys.rsa, algRS256, c.claims(state, changes)),
	}
}

func (c callbackTest) respond(status int, members map[string]any) {
	c.token.mu.Lock()
	defer c.token.mu.Unlock()

	c.token.responses = []http.HandlerFunc{serveJSON(status, members)}
}

func callbackValues(state State) url.Values {
	return url.Values{paramCode: {testCode}, paramState: {state.State}}
}

func assertNoSecrets(t *testing.T, err error, state State) {
	t.Helper()

	for _, secret := range []string{testCode, testAccessToken, testRefresh, testSecret, state.State, state.Nonce, state.CodeVerifier} {
		if secret != "" {
			assert.NotContains(t, err.Error(), secret)
		}
	}
}

func is(target error) func(error) bool {
	return func(err error) bool { return errors.Is(err, target) }
}
