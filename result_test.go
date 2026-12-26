// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResult(t *testing.T) {
	t.Run("ShouldSurviveJSON", func(t *testing.T) {
		for name, result := range map[string]*Result{
			"OpenID": newTestResult(t, nil, WithResources(testResourceA)),
			"OAuth2": newTestResult(t, func(c *Config) { c.Scopes = nil }),
			"SystemClock": newTestResult(t, func(c *Config) {
				c.Clock = time.Now
				c.Leeway = 100 * 365 * 24 * time.Hour
			}),
		} {
			stored, err := json.Marshal(result)
			require.NoError(t, err, name)

			var loaded Result

			require.NoError(t, json.Unmarshal(stored, &loaded), name)
			assert.Equal(t, *result, loaded, name)
		}
	})

	t.Run("ShouldKeepZeroAndEmptyValuesInJSON", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t)

		members := test.tokens(t, state, map[string]any{ClaimAuthTime: 0})
		members[paramScope] = ""

		test.respond(http.StatusOK, members)

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)

		stored, err := json.Marshal(result)
		require.NoError(t, err)

		var loaded Result

		require.NoError(t, json.Unmarshal(stored, &loaded))

		assert.Equal(t, new(int64(0)), loaded.AuthTime)
		assert.Equal(t, []string{}, loaded.Token.Scopes)
		assert.Equal(t, []string{}, loaded.GrantedScopes)
		assert.Equal(t, *result, loaded)
	})

	t.Run("ShouldKeepItsJSONNames", func(t *testing.T) {
		authTime := int64(1)

		stored, err := json.Marshal(Result{
			Version:   1,
			Issuer:    "i",
			ClientID:  "c",
			Token:     Token{AccessToken: "a", TokenType: tokenTypeBearer},
			IDToken:   &IDToken{Raw: "r", Claims: Claims{}},
			Nonce:     "n",
			AuthTime:  &authTime,
			Scopes:    []string{"s"},
			Resources: []string{"u"},

			GrantedScopes: []string{"g"},

			ACR:         "gold",
			AMR:         []string{},
			RequiredACR: []string{"gold"},
		})
		require.NoError(t, err)

		assert.JSONEq(t, `{"version":1,"issuer":"i","client_id":"c","token":{"access_token":"a","token_type":"Bearer"},`+
			`"id_token":{"raw":"r","claims":{}},"nonce":"n","auth_time":1,"acr":"gold","amr":[],"required_acr":["gold"],"scopes":["s"],"granted_scopes":["g"],"resources":["u"]}`, string(stored))
	})

	t.Run("ShouldPrintNoSecret", func(t *testing.T) {
		result := newTestResult(t, nil)

		require.NotEmpty(t, result.Nonce)
		require.Equal(t, "secret-extra", result.Token.Extra[paramDeviceSecret])

		buffer := &bytes.Buffer{}
		logger := slog.New(slog.NewJSONHandler(buffer, nil))
		logger.Info("result", "value", *result)
		logger.Info("result", "pointer", result)

		verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%d"}
		outputs := append(make([]string, 0, 2+2*len(verbs)), buffer.String())

		for _, verb := range verbs {
			outputs = append(outputs, fmt.Sprintf(verb, *result), fmt.Sprintf(verb, result))
		}

		for _, output := range outputs {
			assert.Contains(t, output, "Result{issuer: ")
			assert.Contains(t, output, "client_id: client")
			assert.Contains(t, output, "sub: john")
			assert.Contains(t, output, "granted_scopes: [openid]")

			for _, secret := range []string{testAccessToken, testRefresh, result.Nonce, result.IDToken.Raw, "secret-extra", "secret-email"} {
				assert.NotContains(t, output, secret)
			}
		}
	})

	t.Run("ShouldPrintAResultWithoutAnIDToken", func(t *testing.T) {
		assert.Contains(t, fmt.Sprint(Result{}), "id_token: none")
		assert.Equal(t, Result{}.String(), Result{}.GoString())
	})
}

func newTestResult(t *testing.T, configure func(*Config), opts ...AuthorizeOption) *Result {
	t.Helper()

	test := newCallbackTest(t, configure)
	state := test.authorize(t, opts...)

	members := test.tokens(t, state, map[string]any{ClaimAuthTime: testNow.Unix(), "email": "secret-email"})
	members[paramDeviceSecret] = "secret-extra"

	test.respond(http.StatusOK, members)

	result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
	require.NoError(t, err)

	return result
}
