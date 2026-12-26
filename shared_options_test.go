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

func TestSharedOptions(t *testing.T) {
	access := []AccessOption{
		WithScopes("a b", "c"), WithResources("https://a.example"), WithParameter(paramResource, "https://b.example"),
		WithAuthorizationDetails(map[string]any{"type": "a"}), WithParameter(paramAuthorizationDetails, `[{"type":"b"}]`), WithParameter(paramAudience, "api"),
	}

	expected := url.Values{
		paramScope: {"a b c"}, paramResource: {"https://a.example", "https://b.example"},
		paramAuthorizationDetails: {`[{"type":"a"},{"type":"b"}]`}, paramAudience: {"api"},
	}

	contains := func(t *testing.T, actual url.Values) {
		t.Helper()

		for name, values := range expected {
			assert.Equal(t, values, actual[name], name)
		}
	}

	t.Run("ShouldBeSentByAuthorize", func(t *testing.T) {
		_, query := newAuthorizeTest(t, nil, nil).authorize(t, optionsAs[AuthorizeOption](access)...)
		contains(t, query)
	})

	t.Run("ShouldBeSentByAGrant", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) { c.Auth = ClientSecretBasic(testSecret) }, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})

		_, err := test.client.ClientCredentials(t.Context(), optionsAs[GrantOption](access)...)
		require.NoError(t, err)
		contains(t, test.token.requests[0].form)
	})

	t.Run("ShouldBeSentByDeviceAuthorize", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, nil, serveContent(http.StatusOK, contentTypeJSON,
			`{"device_code":"d","user_code":"u","verification_uri":"https://issuer.example/verify","expires_in":60}`))

		_, err := test.client.DeviceAuthorize(t.Context(), append(optionsAs[DeviceAuthorizeOption](access), WithUILocales("fr-CA", "fr"))...)
		require.NoError(t, err)
		contains(t, test.device.requests[0].form)
		assert.Equal(t, "fr-CA fr", test.device.requests[0].form.Get(paramUILocales))
	})

	t.Run("ShouldBeSentByRefresh", func(t *testing.T) {
		test := newRefreshTest(t, func(c *Config) { c.Scopes = []string{"a", "b", "c"} })
		test.respond(http.StatusOK, map[string]any{paramAccessToken: testNewAccessToken, paramTokenType: tokenTypeBearer})

		_, err := test.client.Refresh(t.Context(), test.client.ResultFromRefreshToken(testRefresh), optionsAs[RefreshOption](access)...)
		require.NoError(t, err)
		contains(t, test.token.requests[0].form)
	})

	t.Run("ShouldBeSentByEndSession", func(t *testing.T) {
		_, query := newAuthorizeTest(t, func(p *testProvider, m map[string]any) { m["end_session_endpoint"] = p.URL + "/logout" }, nil).
			endSession(t, WithUILocales("fr-CA", "fr"), WithParameter(paramLogoutHint, "jane"), WithParameter(paramIDTokenHint, "hint"))

		assert.Equal(t, url.Values{paramClientID: {"client"}, paramUILocales: {"fr-CA fr"}, paramLogoutHint: {"jane"}, paramIDTokenHint: {"hint"}}, query)
	})
}

func optionsAs[T any](options []AccessOption) []T {
	converted := make([]T, len(options))
	for i, option := range options {
		converted[i] = any(option).(T)
	}

	return converted
}
