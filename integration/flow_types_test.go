// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"maps"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"
)

func TestImplicitAndHybridFlows(t *testing.T) {
	for _, tc := range []struct {
		responseType string
		opt          rp.AuthorizeOption
	}{
		{string(rp.ImplicitIDToken), rp.WithImplicitFlow(rp.ImplicitIDToken)},
		{string(rp.ImplicitIDTokenToken), rp.WithImplicitFlow(rp.ImplicitIDTokenToken)},
		{string(rp.HybridCodeIDToken), rp.WithHybridFlow(rp.HybridCodeIDToken)},
		{string(rp.HybridCodeToken), rp.WithHybridFlow(rp.HybridCodeToken)},
		{string(rp.HybridCodeIDTokenToken), rp.WithHybridFlow(rp.HybridCodeIDTokenToken)},
	} {
		for _, pushed := range []bool{false, true} {
			name := "Should_" + tc.responseType
			opts := []rp.AuthorizeOption{tc.opt, rp.WithMaxAge(time.Minute)}

			if pushed {
				name += "_Pushed"

				opts = append(opts, rp.WithPAR())
			}

			t.Run(name, func(t *testing.T) {
				p, client := newFlowProvider(t, tc.responseType)

				has := map[string]bool{}
				for value := range strings.FieldsSeq(tc.responseType) {
					has[value] = true
				}

				state, mode, parameters := authorize(t, p, client, opts...)
				assert.Equal(t, rp.ResponseModeFormPost, mode)
				assert.Equal(t, has[responseTypeCode], parameters.Has(paramCode))
				assert.Equal(t, has[paramIDToken], parameters.Has(paramIDToken))
				assert.Equal(t, has[responseTypeToken], parameters.Has(paramAccessToken))

				result, err := client.Callback(t.Context(), state, mode, parameters)
				require.NoError(t, err)
				assert.Equal(t, subject, result.IDToken.Claims.Subject())

				tokens := []*rp.Token{result.AuthorizationToken}
				if result.Token.AccessToken != "" {
					tokens = append(tokens, &result.Token)
				}

				assert.Equal(t, has[responseTypeToken] && has[responseTypeCode], result.AuthorizationToken != nil)
				assert.Equal(t, has[responseTypeToken] || has[responseTypeCode], result.Token.AccessToken != "")

				if result.Token.AccessToken != "" {
					_, err = client.UserInfo(t.Context(), result)
					require.NoError(t, err)
				}

				for _, token := range tokens {
					if token == nil {
						continue
					}

					introspection, err := client.Introspect(t.Context(), token.AccessToken, rp.TokenTypeHintAccessToken)
					require.NoError(t, err)
					assert.True(t, introspection.Active)
				}
			})
		}
	}
}

func TestHybridFlowShouldRefuseWhatWasExchanged(t *testing.T) {
	responseType := string(rp.HybridCodeIDTokenToken)

	testCases := []struct {
		name      string
		parameter string
	}{{name: "ShouldRefuseAnotherCode", parameter: paramCode}, {name: "ShouldRefuseAnotherToken", parameter: paramAccessToken}, {name: "ShouldRefuseAnotherIDToken", parameter: paramIDToken}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newFlowProvider(t, responseType)

			_, _, others := authorize(t, p, client, rp.WithHybridFlow(rp.HybridCodeIDTokenToken))
			state, mode, parameters := authorize(t, p, client, rp.WithHybridFlow(rp.HybridCodeIDTokenToken))

			mixed := url.Values{}
			maps.Copy(mixed, parameters)

			mixed[tc.parameter] = others[tc.parameter]

			_, err := client.Callback(t.Context(), state, mode, mixed)
			require.ErrorIs(t, err, rp.ErrClaimInvalid)
			assert.Empty(t, p.received(pathToken))

			_, err = client.Callback(t.Context(), state, mode, parameters)
			require.NoError(t, err)
		})
	}
}

func newFlowProvider(t *testing.T, responseType string) (*testProvider, *rp.Client) {
	t.Helper()

	secret := randomSecret(t)

	registration := newRegistration(secret, methodClientSecretBasic)
	registration.ResponseTypes = []string{responseType}
	registration.GrantTypes = append(registration.GrantTypes, grantTypeImplicit)

	p := newSecurityProvider(t, registration)

	return p, newClient(t, p, rp.ClientSecretBasic(secret))
}
