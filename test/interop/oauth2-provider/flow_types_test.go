// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestImplicitAndHybridFlows(t *testing.T) {
	interop.SkipShort(t)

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

func TestFragmentFlows(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name     string
		have     string
		opt      rp.AuthorizeOption
		expected string
	}{
		{name: "ShouldSignInWithAnIDToken", have: string(rp.ImplicitIDToken), opt: rp.WithImplicitFlow(rp.ImplicitIDToken)},
		{name: "ShouldSignInWithAnIDTokenAndAToken", have: string(rp.ImplicitIDTokenToken), opt: rp.WithImplicitFlow(rp.ImplicitIDTokenToken)},
		{name: "ShouldSignInWithACodeAndAnIDToken", have: string(rp.HybridCodeIDToken), opt: rp.WithHybridFlow(rp.HybridCodeIDToken)},
		{name: "ShouldSignInWithACodeAndAToken", have: string(rp.HybridCodeToken), opt: rp.WithHybridFlow(rp.HybridCodeToken)},
		{name: "ShouldSignInWithAll", have: string(rp.HybridCodeIDTokenToken), opt: rp.WithHybridFlow(rp.HybridCodeIDTokenToken)},
		{name: "ShouldReportAnError", have: string(rp.ImplicitIDToken), opt: rp.WithHybridFlow(rp.HybridCodeIDToken), expected: "unsupported_response_type"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newFlowProvider(t, tc.have)

			request, err := client.Authorize(t.Context(), redirectURI, tc.opt, rp.WithResponseMode(rp.ResponseModeFragment))
			require.NoError(t, err)

			agent := browser{Client: &http.Client{
				Transport:     p.server.Client().Transport,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}}

			response, _ := agent.send(t, http.MethodGet, request.URL, nil)

			location, fragment, ok := strings.Cut(response.Header.Get("Location"), "#")
			require.True(t, ok, "%s", location)
			assert.Equal(t, redirectURI, location)

			mode, parameters, err := rp.CallbackFragment(fragment)
			require.NoError(t, err)

			answer, err := client.ReadCallbackValues(t.Context(), mode, parameters)
			require.NoError(t, err)

			result, err := answer.Exchange(t.Context(), request.State)

			if tc.expected != "" {
				var serverError *rp.ServerError

				require.ErrorAs(t, err, &serverError)
				assert.Equal(t, tc.expected, serverError.Code)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, subject, result.IDToken.Claims.Subject())
		})
	}
}

func TestHybridFlowShouldRefuseWhatWasExchanged(t *testing.T) {
	interop.SkipShort(t)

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

	secret := interop.RandomSecret(t)

	registration := newRegistration(secret, methodClientSecretBasic)
	registration.ResponseTypes = []string{responseType}
	registration.GrantTypes = append(registration.GrantTypes, grantTypeImplicit)

	p := newSecurityProvider(t, registration)

	return p, newClient(t, p, rp.ClientSecretBasic(secret))
}
