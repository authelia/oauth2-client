// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestAuthorizationDetailsLogin(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name    string
		objects bool
		opts    []rp.AuthorizeOption
	}{
		{name: "ShouldSendThemInTheURL"},
		{name: "ShouldPushThem", opts: []rp.AuthorizeOption{rp.WithPAR()}},
		{name: "ShouldSignThem", objects: true},
		{name: "ShouldPushThemSigned", objects: true, opts: []rp.AuthorizeOption{rp.WithPAR()}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				p      *testProvider
				client *rp.Client
			)

			if tc.objects {
				provider, auth, key := requestObjectSetup(t, rp.Encryption{})
				p, client = provider, newClient(t, provider, auth, withRequestObjects(t, key))
			} else {
				p, client = newBasicProvider(t)
			}

			p.enableAuthorizationDetails(p.registration(t))

			result := login(t, p, client, append(tc.opts, rp.WithAuthorizationDetails(accountInformation("list", "read")))...)

			assert.JSONEq(t, `[`+accountJSON(`"list","read"`)+`]`, detailsJSON(t, result.Token.AuthorizationDetails))
			assert.Contains(t, detailsJSON(t, result.Token.AuthorizationDetails), `:`+detailAccount)
			assert.Equal(t, result.Token.AuthorizationDetails, result.GrantedAuthorizationDetails)

			narrowed, err := client.Refresh(t.Context(), result, rp.WithAuthorizationDetails(accountInformation("read")))
			require.NoError(t, err)
			assert.JSONEq(t, `[`+accountJSON(`"read"`)+`]`, detailsJSON(t, narrowed.Token.AuthorizationDetails))
			assert.Equal(t, result.GrantedAuthorizationDetails, narrowed.GrantedAuthorizationDetails)

			answer, err := client.Introspect(t.Context(), narrowed.Token.AccessToken, rp.TokenTypeHintAccessToken)
			require.NoError(t, err)
			assert.Equal(t, narrowed.Token.AuthorizationDetails, answer.AuthorizationDetails)

			again, err := client.Refresh(t.Context(), narrowed, rp.WithAuthorizationDetails(result.GrantedAuthorizationDetails...))
			require.NoError(t, err)
			assert.Equal(t, result.Token.AuthorizationDetails, again.Token.AuthorizationDetails)

			_, err = client.Refresh(t.Context(), again, rp.WithAuthorizationDetails(accountInformation("delete")))
			requireInvalidDetails(t, err)
		})
	}
}

func TestAuthorizationDetailsGrants(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t)
	p.enableAuthorizationDetails(p.registration(t))

	t.Run("ShouldRequestThemWithClientCredentials", func(t *testing.T) {
		result, err := client.ClientCredentials(t.Context(), rp.WithScopes(), rp.WithAuthorizationDetails(accountInformation("read")))
		require.NoError(t, err)
		assert.JSONEq(t, `[{"type":"`+detailType+`","actions":["read"]}]`, detailsJSON(t, result.Token.AuthorizationDetails))
	})

	t.Run("ShouldRequestThemForADevice", func(t *testing.T) {
		device, err := client.DeviceAuthorize(t.Context(), rp.WithAuthorizationDetails(accountInformation("read")))
		require.NoError(t, err)

		decide(t, p, device, decisionApprove)

		result, err := client.DeviceWait(t.Context(), device)
		require.NoError(t, err)
		assert.JSONEq(t, `[`+accountJSON(`"read"`)+`]`, detailsJSON(t, result.Token.AuthorizationDetails))
	})
}

func TestUnsupportedAuthorizationDetails(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t, func(c *rp.Config) { c.Metadata.AuthorizationDetailsTypesSupported = []string{} })
	p.enableAuthorizationDetails(p.registration(t))

	state, mode, parameters := authorize(t, p, client, rp.WithAuthorizationDetails(rp.AuthorizationDetailFields{Type: "other"}))

	_, err := client.Callback(t.Context(), state, mode, parameters)
	requireInvalidDetails(t, err)
}

func accountInformation(actions ...string) rp.AuthorizationDetailFields {
	return rp.AuthorizationDetailFields{Type: detailType, Actions: actions}
}

func accountJSON(actions string) string {
	return `{"type":"` + detailType + `","actions":[` + actions + `],"account":` + detailAccount + `}`
}

func detailsJSON(t *testing.T, details []rp.AuthorizationDetail) string {
	t.Helper()

	data, err := json.Marshal(details)
	require.NoError(t, err)
	assert.Contains(t, string(data), detailType)

	return string(data)
}

func requireInvalidDetails(t *testing.T, err error) {
	t.Helper()

	var serverError *rp.ServerError

	require.ErrorAs(t, err, &serverError)
	require.Equal(t, "invalid_authorization_details", serverError.Code)
}
