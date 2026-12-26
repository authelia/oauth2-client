// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadCallback(t *testing.T) {
	testCases := []struct {
		name string
		mode ResponseMode
	}{
		{"ShouldReadTheQuery", ResponseModeQuery},
		{"ShouldReadTheFormPost", ResponseModeFormPost},
		{"ShouldReadASignedQuery", ResponseModeQueryJWT},
		{"ShouldReadASignedFormPost", ResponseModeFormPostJWT},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, state := newSignedResponseTest(t, tc.mode, nil)

			values := callbackValues(state)
			if tc.mode.signed() {
				values = responseValues(test.response(t, state, nil))
				values.Set(paramState, "outside")
			}

			request := httptest.NewRequest(http.MethodGet, "/cb?"+values.Encode(), nil)
			if tc.mode.delivery() == ResponseModeFormPost {
				request = httptest.NewRequest(http.MethodPost, "/cb?state=query", strings.NewReader(values.Encode()))
				request.Header.Set(headerContentType, contentTypeForm)
			}

			response, err := test.client.ReadCallback(request)
			require.NoError(t, err)
			assert.Equal(t, state.State, response.State())
			assert.Empty(t, test.tokenForms())

			result, err := response.Exchange(t.Context(), state)
			require.NoError(t, err)
			assert.Equal(t, testAccessToken, result.Token.AccessToken)
			assert.Equal(t, "john", result.IDToken.Claims.Subject())

			expected, err := test.client.Callback(t.Context(), state, tc.mode.delivery(), values)
			require.NoError(t, err)
			assert.Equal(t, expected, result)
		})
	}

	t.Run("ShouldUseTheContextOfTheRequest", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) { c.Keys = nil })
		values := responseValues(test.response(t, state, nil))

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := test.client.ReadCallback(httptest.NewRequestWithContext(ctx, http.MethodGet, "/cb?"+values.Encode(), nil))
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("ShouldRefuseARequestWhichIsNotAResponse", func(t *testing.T) {
		response, err := newCallbackTest(t, nil).client.ReadCallback(httptest.NewRequest(http.MethodPut, "/cb", nil))

		require.ErrorIs(t, err, ErrResponseInvalid)
		assert.Nil(t, response)
	})
}

func TestReadCallbackValues(t *testing.T) {
	testCases := []struct {
		name     string
		mode     ResponseMode
		values   func(t *testing.T, test callbackTest, state State) url.Values
		expected error
	}{
		{"ShouldRefuseAnotherMode", ResponseModeQueryJWT, func(_ *testing.T, _ callbackTest, state State) url.Values { return callbackValues(state) }, ErrResponseModeMismatch},
		{"ShouldRefuseNoMode", "", func(_ *testing.T, _ callbackTest, state State) url.Values { return callbackValues(state) }, ErrResponseModeMismatch},
		{"ShouldRefuseNoParameters", ResponseModeQuery, func(*testing.T, callbackTest, State) url.Values { return nil }, ErrStateMismatch},
		{"ShouldRefuseAnEmptyState", ResponseModeQuery, func(*testing.T, callbackTest, State) url.Values {
			return url.Values{paramCode: {testCode}, paramState: {""}}
		}, ErrStateMismatch},
		{"ShouldRefuseARepeatedState", ResponseModeQuery, func(_ *testing.T, _ callbackTest, state State) url.Values {
			return url.Values{paramCode: {testCode}, paramState: {state.State, state.State}}
		}, ErrParameterRepeated},
		{"ShouldRefuseRepeatedEmptyResponses", ResponseModeQuery, func(_ *testing.T, _ callbackTest, state State) url.Values {
			return url.Values{paramCode: {testCode}, paramState: {state.State}, paramResponse: {"", ""}}
		}, ErrParameterRepeated},
		{"ShouldRefuseRepeatedResponses", ResponseModeQuery, func(t *testing.T, test callbackTest, state State) url.Values {
			t.Helper()

			signed := test.response(t, state, nil)

			return url.Values{paramResponse: {signed, signed}}
		}, ErrParameterRepeated},
		{"ShouldRefuseASignedResponseWithoutAState", ResponseModeQuery, func(t *testing.T, test callbackTest, state State) url.Values {
			t.Helper()

			return responseValues(test.response(t, state, map[string]any{paramState: nil}))
		}, ErrStateMismatch},
		{"ShouldRefuseAnotherIssuer", ResponseModeQuery, func(t *testing.T, test callbackTest, state State) url.Values {
			t.Helper()

			return responseValues(test.response(t, state, map[string]any{claimIssuer: "https://other.example.com"}))
		}, ErrIssuerMismatch},
		{"ShouldRefuseAnExpiredResponse", ResponseModeQuery, func(t *testing.T, test callbackTest, state State) url.Values {
			t.Helper()

			return responseValues(test.response(t, state, map[string]any{claimExpiry: testNow.Add(-time.Hour).Unix()}))
		}, ErrClaimInvalid},
		{"ShouldRefuseAnotherKey", ResponseModeQuery, func(t *testing.T, test callbackTest, state State) url.Values {
			t.Helper()

			return responseValues(signIDToken(t, newTestKeys(t).ecdsa, algES256, test.responseClaims(state, nil)))
		}, ErrSignatureInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

			response, err := test.client.ReadCallbackValues(t.Context(), tc.mode, tc.values(t, test, state))

			require.ErrorIs(t, err, tc.expected)
			assertNoSecrets(t, err, state)
			assert.Nil(t, response)
			assert.Empty(t, response.State())
		})
	}

	t.Run("ShouldNotShareTheValues", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)
		values := callbackValues(state)

		response, err := test.client.ReadCallbackValues(t.Context(), ResponseModeQuery, values)
		require.NoError(t, err)

		values[paramState][0] = "changed"

		assert.Equal(t, state.State, response.State())
	})
}

func TestAuthorizationResponseExchange(t *testing.T) {
	testCases := []struct {
		name     string
		mode     ResponseMode
		delivery ResponseMode
		signed   bool
		values   url.Values
		state    func(state *State)
		expected error
	}{
		{name: "ShouldRefuseAnotherState", mode: ResponseModeQuery, delivery: ResponseModeQuery, state: func(state *State) { state.State = "other" }, expected: ErrStateMismatch},
		{name: "ShouldRefuseAnExpiredState", mode: ResponseModeQuery, delivery: ResponseModeQuery, state: func(state *State) { state.ExpiresAt = testNow }, expected: ErrStateExpired},
		{name: "ShouldRefuseAnIncompleteState", mode: ResponseModeQuery, delivery: ResponseModeQuery, state: func(state *State) { state.CodeVerifier = "" }, expected: ErrStateInvalid},
		{name: "ShouldRefuseAnotherDelivery", mode: ResponseModeQuery, delivery: ResponseModeFormPost, expected: ErrResponseModeMismatch},
		{name: "ShouldRefuseAnUnsignedResponseToASignedMode", mode: ResponseModeQueryJWT, delivery: ResponseModeQuery, expected: ErrResponseInvalid},
		{name: "ShouldRefuseASignedResponseToAnotherMode", mode: ResponseModeQuery, delivery: ResponseModeQuery, signed: true, expected: ErrResponseInvalid},
		{name: "ShouldRefuseAnotherIssuer", mode: ResponseModeQuery, delivery: ResponseModeQuery, values: url.Values{paramIssuer: {"https://other.example.com"}}, expected: ErrIssuerMismatch},
		{name: "ShouldRefuseNoCode", mode: ResponseModeQuery, delivery: ResponseModeQuery, values: url.Values{paramCode: nil}, expected: ErrCodeMissing},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, state := newSignedResponseTest(t, tc.mode, nil)

			values := callbackValues(state)
			if tc.signed {
				values = responseValues(test.response(t, state, nil))
			}

			maps.Copy(values, tc.values)

			response, err := test.client.ReadCallbackValues(t.Context(), tc.delivery, values)
			require.NoError(t, err)

			original := state

			if tc.state != nil {
				tc.state(&state)
			}

			result, err := response.Exchange(t.Context(), state)

			require.ErrorIs(t, err, tc.expected)
			assertNoSecrets(t, err, original)
			assert.Nil(t, result)
			assert.Empty(t, test.tokenForms(), "the code must not be sent")
		})
	}

	t.Run("ShouldReportAnErrorOfTheServer", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)

		response, err := test.client.ReadCallbackValues(t.Context(), ResponseModeQuery, url.Values{paramError: {"access_denied"}, paramState: {state.State}})
		require.NoError(t, err)
		assert.Equal(t, state.State, response.State())

		_, err = response.Exchange(t.Context(), state)

		var serverError *ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, "access_denied", serverError.Code)
	})

	t.Run("ShouldRefuseNoResponse", func(t *testing.T) {
		for _, response := range []*AuthorizationResponse{nil, {}} {
			assert.Empty(t, response.State())

			_, err := response.Exchange(t.Context(), State{})
			require.ErrorIs(t, err, ErrResponseInvalid)
		}
	})

	t.Run("ShouldPrintNoSecret", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)

		response, err := test.client.ReadCallbackValues(t.Context(), ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)

		output := &strings.Builder{}
		slog.New(slog.NewJSONHandler(output, nil)).Info("response", "pointer", response, "value", *response)

		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d"} {
			_, _ = fmt.Fprintf(output, verb+verb, response, *response)
		}

		assert.Contains(t, output.String(), "AuthorizationResponse{redacted}")
		assert.NotContains(t, output.String(), testCode)
		assert.NotContains(t, output.String(), state.State)
	})
}
