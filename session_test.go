// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/v2"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionState(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		opts     []AuthorizeOption
		expected string
	}{
		// OpenID Connect Session Management 1.0 Section 2.
		{name: "ShouldKeepTheSessionState", have: []string{"abc.def"}, expected: "abc.def"},
		{name: "ShouldIgnoreASpace", have: []string{"abc def"}},
		{name: "ShouldIgnoreARepetition", have: []string{"abc", "abc"}},
		{name: "ShouldAcceptNone"},
		{name: "ShouldAcceptAnEmptyOne", have: []string{""}},

		{name: "ShouldKeepThatOfTheImplicitFlow", have: []string{"abc.def"}, opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, expected: "abc.def"},
		{name: "ShouldKeepThatOfTheHybridFlow", have: []string{"abc.def"}, opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDTokenToken)}, expected: "abc.def"},
		{name: "ShouldIgnoreItWithoutOpenID", have: []string{"abc.def"}, opts: []AuthorizeOption{WithScopes("email")}},
	}

	for _, tc := range testCases {
		for _, read := range []bool{false, true} {
			name := tc.name + "WithCallback"
			if read {
				name = tc.name + "WithReadCallbackValues"
			}

			t.Run(name, func(t *testing.T) {
				test := newFlowTest(t, nil)
				state := test.authorize(t, tc.opts...)
				test.respond(http.StatusOK, test.tokens(t, state, nil))

				parameters := test.response(t, state, nil)
				if tc.have != nil {
					parameters[paramSessionState] = tc.have
				}

				var (
					result *Result
					err    error
				)

				if read {
					var response *AuthorizationResponse

					response, err = test.client.ReadCallbackValues(t.Context(), state.ResponseMode, parameters)
					require.NoError(t, err)

					result, err = response.Exchange(t.Context(), state)
				} else {
					result, err = test.client.Callback(t.Context(), state, state.ResponseMode, parameters)
				}

				require.NoError(t, err)
				assert.Equal(t, tc.expected, result.SessionState)
				require.NoError(t, test.client.checkResult(result))
			})
		}
	}

	t.Run("ShouldReadASignedResponse", func(t *testing.T) {
		testCases := []struct {
			name     string
			have     any
			expected string
		}{
			{name: "ShouldKeepAString", have: "abc.def", expected: "abc.def"},
			{name: "ShouldIgnoreAnotherType", have: 1},
			{name: "ShouldIgnoreNull"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)
				test.respond(http.StatusOK, test.tokens(t, state, nil))

				response := responseValues(test.response(t, state, map[string]any{paramSessionState: tc.have}))
				response.Set(paramSessionState, "outside")

				result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, response)
				require.NoError(t, err)
				assert.Equal(t, tc.expected, result.SessionState)
			})
		}
	})

	t.Run("ShouldKeepItAcrossARefresh", func(t *testing.T) {
		test := newFlowTest(t, nil)
		state := test.authorize(t)
		test.respond(http.StatusOK, test.tokens(t, state, map[string]any{}))

		parameters := callbackValues(state)
		parameters.Set(paramSessionState, "abc.def")

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, parameters)
		require.NoError(t, err)

		result.Token.RefreshToken = "refresh"

		test.respond(http.StatusOK, map[string]any{paramAccessToken: "refreshed", paramTokenType: tokenTypeBearer})

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)
		assert.Equal(t, "abc.def", refreshed.SessionState)

		data, err := json.Marshal(refreshed)
		require.NoError(t, err)

		var stored Result

		require.NoError(t, json.Unmarshal(data, &stored))
		assert.Equal(t, "abc.def", stored.SessionState)
	})
}

func TestSessionStateOfAnError(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		opts     []AuthorizeOption
		expected string
	}{
		// OpenID Connect Session Management 1.0 Section 2: it SHOULD also be in the Authentication Error Response.
		{name: "ShouldKeepTheSessionState", have: []string{"secret.state"}, opts: []AuthorizeOption{WithPrompt(PromptNone)}, expected: "secret.state"},
		{name: "ShouldKeepThatOfTheHybridFlow", have: []string{"secret.state"}, opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, expected: "secret.state"},
		{name: "ShouldAcceptNone"},
		{name: "ShouldIgnoreARepetition", have: []string{"a", "b"}},
		{name: "ShouldIgnoreItWithoutOpenID", have: []string{"secret.state"}, opts: []AuthorizeOption{WithScopes("email")}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, nil)
			state := test.authorize(t, tc.opts...)

			parameters := url.Values{paramState: {state.State}, paramError: {"login_required"}}
			if tc.have != nil {
				parameters[paramSessionState] = tc.have
			}

			response, err := test.client.ReadCallbackValues(t.Context(), state.ResponseMode, parameters)
			require.NoError(t, err)

			_, err = response.Exchange(t.Context(), state)

			var serverError *ServerError

			require.ErrorAs(t, err, &serverError)
			assert.Equal(t, "login_required", serverError.Code)
			assert.Equal(t, tc.expected, serverError.SessionState)
			assert.NotContains(t, err.Error(), "secret")
		})
	}
}

func TestSessionCheck(t *testing.T) {
	const iframe = "https://server.example.com/check?a=b"

	testCases := []struct {
		name       string
		discovered any
		configured string
		have       string
		expected   *SessionCheck
		err        error
	}{
		// OpenID Connect Session Management 1.0 Section 3.1: Client ID + " " + Session State.
		{name: "ShouldReturnTheMessage", have: "abc.def", discovered: iframe, expected: &SessionCheck{IframeURL: iframe, Message: "client abc.def"}},
		{name: "ShouldPreferTheConfiguration", have: "abc.def", discovered: "https://other.example.com", configured: iframe, expected: &SessionCheck{IframeURL: iframe, Message: "client abc.def"}},
		{name: "ShouldNeedAnIframe", have: "abc.def", err: ErrEndpointMissing},
		{name: "ShouldTreatAnotherTypeAsAbsent", have: "abc.def", discovered: 1, err: ErrEndpointMissing},
		{name: "ShouldRefuseAnInsecureIframe", have: "abc.def", discovered: "http://server.example.com/check", err: ErrURLInsecure},
		{name: "ShouldNeedASessionState", discovered: iframe, err: ErrSessionStateInvalid},
		{name: "ShouldRefuseASpace", discovered: iframe, have: "abc def", err: ErrSessionStateInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, func(_ *testProvider, m map[string]any) {
				if tc.discovered != nil {
					m[metadataCheckSessionIframe] = tc.discovered
				}
			}, func(c *Config) { c.Metadata.CheckSessionIframe = tc.configured })

			actual, err := test.client.SessionCheck(t.Context(), tc.have)
			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.expected, actual)
		})
	}

	t.Run("ShouldRefuseAnInsecureConfiguration", func(t *testing.T) {
		_, err := NewClient(Config{Issuer: testIDTokenIssuer, ClientID: "client", Auth: NoClientSecret(), Metadata: Metadata{CheckSessionIframe: "http://server.example.com"}})
		require.ErrorIs(t, err, ErrURLInsecure)
	})

	t.Run("ShouldMarshalForAScript", func(t *testing.T) {
		data, err := json.Marshal(SessionCheck{IframeURL: iframe, Message: "client abc.def"})
		require.NoError(t, err)
		assert.JSONEq(t, `{"iframe_url":"https://server.example.com/check?a=b","message":"client abc.def"}`, string(data))
	})
}
