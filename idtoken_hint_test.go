// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithIDTokenHintForASignIn(t *testing.T) {
	testCases := []struct {
		name    string
		subject string
		opts    func(hint string) []AuthorizeOption
		err     error
	}{
		{name: "ShouldAcceptTheSameEndUser", subject: "john"},
		{name: "ShouldRefuseAnotherEndUser", subject: "jane", err: ErrClaimInvalid},
		{
			name: "ShouldRefuseAnotherEndUserWithTheParameter", subject: "jane", err: ErrClaimInvalid,
			opts: func(hint string) []AuthorizeOption {
				return []AuthorizeOption{WithParameter(paramIDTokenHint, hint)}
			},
		},
		{
			name: "ShouldAcceptTheSameSubjectInTheClaims", subject: "john",
			opts: func(hint string) []AuthorizeOption {
				return []AuthorizeOption{WithIDTokenHint(hint), WithClaims(ClaimsRequest{IDToken: map[string]ClaimRequest{ClaimSubject: {Value: "john"}}})}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, nil)
			hint := testHint(t, map[string]any{claimIssuer: test.client.config.Issuer, ClaimSubject: "john", claimExpiry: 1})

			opts := []AuthorizeOption{WithIDTokenHint(hint)}
			if tc.opts != nil {
				opts = tc.opts(hint)
			}

			state := reload(t, test.authorize(t, opts...))
			assert.Equal(t, "john", state.RequiredSubject)

			test.respond(http.StatusOK, test.tokens(t, state, map[string]any{ClaimSubject: tc.subject}))

			_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

			if tc.err == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tc.err)
			assert.ErrorContains(t, err, "'sub' claim")
		})
	}

	t.Run("ShouldSendTheHint", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)
		hint := testHint(t, map[string]any{claimIssuer: test.client.config.Issuer, ClaimSubject: "john"})

		_, query := test.authorize(t, WithIDTokenHint("replaced"), WithIDTokenHint(hint))
		assert.Equal(t, []string{hint}, query[paramIDTokenHint])
	})

	t.Run("ShouldNotSendAnEmptyParameter", func(t *testing.T) {
		request, query := newAuthorizeTest(t, nil, nil).authorize(t, WithParameter(paramIDTokenHint, ""))
		assert.False(t, query.Has(paramIDTokenHint))
		assert.Empty(t, request.State.RequiredSubject)
	})

	t.Run("ShouldRequireTheEndUserOfADevice", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, func(c *Config) { c.Scopes = []string{ScopeOpenID} }, serveContent(http.StatusOK, contentTypeJSON,
			`{"device_code":"d","user_code":"u","verification_uri":"https://issuer.example/verify","expires_in":60}`))
		hint := testHint(t, map[string]any{claimIssuer: test.client.config.Issuer, ClaimSubject: "john"})

		device, err := test.client.DeviceAuthorize(t.Context(), WithIDTokenHint(hint))
		require.NoError(t, err)
		assert.Equal(t, hint, test.device.requests[0].form.Get(paramIDTokenHint))
		assert.Equal(t, "john", device.RequiredSubject)
	})

	t.Run("ShouldRefuseAnUnusableHint", func(t *testing.T) {
		testCases := []struct {
			name  string
			build func(issuer string) []AuthorizeOption
		}{
			{name: "ShouldRefuseAnEmptyHint", build: func(string) []AuthorizeOption { return []AuthorizeOption{WithIDTokenHint("")} }},
			{name: "ShouldRefuseAnotherFormat", build: func(string) []AuthorizeOption { return []AuthorizeOption{WithIDTokenHint("secret-value")} }},
			{name: "ShouldRefuseAnEncryptedToken", build: func(issuer string) []AuthorizeOption {
				return []AuthorizeOption{WithIDTokenHint(testHint(t, map[string]any{claimIssuer: issuer, ClaimSubject: "secret-value"}) + ".a.b")}
			}},
			{name: "ShouldRefuseAPayloadWhichIsNotBase64", build: func(string) []AuthorizeOption { return []AuthorizeOption{WithIDTokenHint("a.secret-value!.c")} }},
			{name: "ShouldRefuseAPayloadWhichIsNotJSON", build: func(string) []AuthorizeOption {
				return []AuthorizeOption{WithIDTokenHint("a." + base64.RawURLEncoding.EncodeToString([]byte("secret-value")) + ".c")}
			}},
			{name: "ShouldRefuseAHintWithoutASubject", build: func(issuer string) []AuthorizeOption {
				return []AuthorizeOption{WithIDTokenHint(testHint(t, map[string]any{claimIssuer: issuer, "a": "secret-value"}))}
			}},
			{name: "ShouldRefuseAHintOfAnotherIssuer", build: func(string) []AuthorizeOption {
				return []AuthorizeOption{WithIDTokenHint(testHint(t, map[string]any{claimIssuer: "https://secret-value.example", ClaimSubject: "john"}))}
			}},
			{name: "ShouldRefuseAnotherSubjectInTheClaims", build: func(issuer string) []AuthorizeOption {
				return []AuthorizeOption{
					WithIDTokenHint(testHint(t, map[string]any{claimIssuer: issuer, ClaimSubject: "secret-value"})),
					WithClaims(ClaimsRequest{IDToken: map[string]ClaimRequest{ClaimSubject: {Value: "john"}}}),
				}
			}},
			{name: "ShouldRefuseItWithoutOpenID", build: func(issuer string) []AuthorizeOption {
				return []AuthorizeOption{WithScopes("profile"), WithIDTokenHint(testHint(t, map[string]any{claimIssuer: issuer, ClaimSubject: "secret-value"}))}
			}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newAuthorizeTest(t, nil, nil)

				_, err := test.client.Authorize(t.Context(), testRedirectURI, tc.build(test.client.config.Issuer)...)
				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.NotContains(t, err.Error(), "secret-value")
				assert.Zero(t, test.provider.calls.Load())
			})
		}
	})
}

func testHint(t *testing.T, claims map[string]any) string {
	t.Helper()

	return "e30." + base64.RawURLEncoding.EncodeToString(mustMarshal(t, claims)) + ".c2ln"
}
