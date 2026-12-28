// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"crypto/rand"
	"crypto/rsa"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestResponseTypes(t *testing.T) {
	assert.Equal(t, []ImplicitResponseType{"id_token", "id_token token"}, []ImplicitResponseType{ImplicitIDToken, ImplicitIDTokenToken})
	assert.Equal(t, []HybridResponseType{"code id_token", "code token", "code id_token token"},
		[]HybridResponseType{HybridCodeIDToken, HybridCodeToken, HybridCodeIDTokenToken})
}

func TestAuthorizeFlow(t *testing.T) {
	testCases := []struct {
		name         string
		opts         []AuthorizeOption
		document     map[string]any
		configure    func(*Config)
		responseType string
		mode         ResponseMode
		unsent       bool
		pkce         bool
		err          error
		message      string
	}{
		{name: "ShouldRequestAnIDToken", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, responseType: "id_token", mode: ResponseModeFormPost},
		{name: "ShouldRequestAnIDTokenAndAToken", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDTokenToken)}, responseType: "id_token token", mode: ResponseModeFormPost},
		{name: "ShouldRequestACodeAndAnIDToken", opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, responseType: "code id_token", mode: ResponseModeFormPost, pkce: true},
		{name: "ShouldRequestACodeAndAToken", opts: []AuthorizeOption{WithHybridFlow(HybridCodeToken)}, responseType: "code token", mode: ResponseModeFormPost, pkce: true},
		{name: "ShouldRequestAll", opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDTokenToken)}, responseType: "code id_token token", mode: ResponseModeFormPost, pkce: true},
		{name: "ShouldUseTheLastFlow", opts: []AuthorizeOption{WithHybridFlow(HybridCodeToken), WithImplicitFlow(ImplicitIDToken)}, responseType: "id_token", mode: ResponseModeFormPost},
		{name: "ShouldSendNothingForAnEmptyImplicitFlow", opts: []AuthorizeOption{WithImplicitFlow("")}, responseType: "code", pkce: true},
		{name: "ShouldSendNothingForAnEmptyHybridFlow", opts: []AuthorizeOption{WithHybridFlow("")}, responseType: "code", pkce: true},
		{name: "ShouldKeepASignedResponse", opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, configure: func(c *Config) { c.ResponseMode = ResponseModeQueryJWT }, responseType: "code id_token", mode: ResponseModeFormPostJWT, pkce: true},
		{name: "ShouldKeepTheDefaultSignedResponse", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, configure: func(c *Config) { c.ResponseMode = ResponseModeJWT }, responseType: "id_token", mode: ResponseModeFormPostJWT},
		{name: "ShouldAcceptTheFormPostMode", opts: []AuthorizeOption{WithResponseMode(ResponseModeFormPost), WithImplicitFlow(ImplicitIDToken)}, responseType: "id_token", mode: ResponseModeFormPost},
		{name: "ShouldAcceptTheSignedFormPostMode", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithResponseMode(ResponseModeFormPostJWT)}, responseType: "id_token", mode: ResponseModeFormPostJWT},
		{name: "ShouldAcceptAnEmptyMode", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithResponseMode("")}, responseType: "id_token", mode: ResponseModeFormPost},
		{name: "ShouldAcceptAnotherOrder", opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, document: map[string]any{metadataResponseTypesSupported: []string{"code", "id_token code"}}, responseType: "code id_token", mode: ResponseModeFormPost, pkce: true},
		{name: "ShouldNotNeedATokenEndpoint", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, document: map[string]any{metadataTokenEndpoint: nil}, responseType: "id_token", mode: ResponseModeFormPost},
		{name: "ShouldTurnTheMetadataCheckOff", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, document: map[string]any{metadataResponseTypesSupported: []string{"code"}}, configure: func(c *Config) { c.Metadata.ResponseTypesSupported = []string{} }, responseType: "id_token", mode: ResponseModeFormPost},

		// OAuth 2.0 Multiple Response Type Encoding Practices Section 2.1: the default is NOT RECOMMENDED as a value.
		{name: "ShouldNotSendTheFragmentModeOfTheImplicitFlow", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithResponseMode(ResponseModeFragment)}, responseType: "id_token", mode: ResponseModeFragment, unsent: true},
		{name: "ShouldNotSendTheFragmentModeOfTheHybridFlow", opts: []AuthorizeOption{WithResponseMode(ResponseModeFragment), WithHybridFlow(HybridCodeIDToken)}, responseType: "code id_token", mode: ResponseModeFragment, unsent: true, pkce: true},
		{name: "ShouldKeepTheFragmentModeOfTheConfiguration", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}, configure: func(c *Config) { c.ResponseMode = ResponseModeFragment }, responseType: "id_token", mode: ResponseModeFragment, unsent: true},
		{name: "ShouldNotNeedTheFragmentModeToBeListed", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithResponseMode(ResponseModeFragment)}, document: map[string]any{metadataResponseModesSupported: []string{"query"}}, responseType: "id_token", mode: ResponseModeFragment, unsent: true},
		{name: "ShouldSendTheFragmentModeOfTheCodeFlow", opts: []AuthorizeOption{WithResponseMode(ResponseModeFragment)}, responseType: "code", mode: ResponseModeFragment, pkce: true},
		{name: "ShouldNeedTheFragmentModeOfTheCodeFlowToBeListed", opts: []AuthorizeOption{WithResponseMode(ResponseModeFragment)}, document: map[string]any{metadataResponseModesSupported: []string{"query"}}, err: ErrMetadataUnsupported, message: "response mode"},

		{name: "ShouldRefuseAHybridTypeForTheImplicitFlow", opts: []AuthorizeOption{WithImplicitFlow("code id_token")}, err: ErrOptionInvalid, message: "response_type"},
		{name: "ShouldRefuseTheTokenType", opts: []AuthorizeOption{WithImplicitFlow("token")}, err: ErrOptionInvalid, message: "response_type"},
		{name: "ShouldRefuseAnImplicitTypeForTheHybridFlow", opts: []AuthorizeOption{WithHybridFlow("id_token")}, err: ErrOptionInvalid, message: "response_type"},
		{name: "ShouldRefuseTheCodeType", opts: []AuthorizeOption{WithHybridFlow("code")}, err: ErrOptionInvalid, message: "response_type"},
		{name: "ShouldRefuseAnotherOrder", opts: []AuthorizeOption{WithHybridFlow("id_token code")}, err: ErrOptionInvalid, message: "response_type"},
		{name: "ShouldRefuseTheParameter", opts: []AuthorizeOption{WithParameter(paramResponseType, "id_token")}, err: ErrOptionInvalid},
		{name: "ShouldRefuseTheQuery", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithResponseMode(ResponseModeQuery)}, err: ErrOptionInvalid, message: "form_post"},
		{name: "ShouldRefuseTheSignedQuery", opts: []AuthorizeOption{WithResponseMode(ResponseModeQueryJWT), WithHybridFlow(HybridCodeIDToken)}, err: ErrOptionInvalid, message: "form_post"},
		{name: "ShouldRefuseTheSignedDefault", opts: []AuthorizeOption{WithResponseMode(ResponseModeJWT), WithHybridFlow(HybridCodeIDToken)}, err: ErrOptionInvalid, message: "form_post"},
		{name: "ShouldRefuseTheImplicitFlowWithoutOpenID", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithScopes("email")}, err: ErrOptionInvalid, message: "openid"},
		{name: "ShouldRefuseTheHybridFlowWithoutOpenID", opts: []AuthorizeOption{WithHybridFlow(HybridCodeToken), WithScopes("email")}, err: ErrOptionInvalid, message: "openid"},
		{name: "ShouldRefuseATypeWhichIsNotListed", opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, document: map[string]any{metadataResponseTypesSupported: []string{"code", "id_token"}}, err: ErrMetadataUnsupported, message: "response type"},
		{name: "ShouldRefuseAModeWhichIsNotListed", opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, document: map[string]any{metadataResponseModesSupported: []string{"query", "fragment"}}, err: ErrMetadataUnsupported, message: "response mode"},
		{name: "ShouldNeedATokenEndpointForACode", opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, document: map[string]any{metadataTokenEndpoint: nil}, err: ErrEndpointMissing},
		{name: "ShouldRefuseATokenWhichDPoPCannotBind", opts: []AuthorizeOption{WithHybridFlow(HybridCodeToken)}, configure: withFlowDPoP(t, false), err: ErrOptionInvalid, message: "DPoP"},
		{name: "ShouldRefuseAnImplicitTokenWhichDPoPCannotBind", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDTokenToken)}, configure: withFlowDPoP(t, false), err: ErrOptionInvalid, message: "DPoP"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, func(_ *testProvider, m map[string]any) {
				for name, value := range tc.document {
					if value == nil {
						delete(m, name)
					} else {
						m[name] = value
					}
				}
			}, tc.configure)

			if tc.err != nil {
				_, err := test.client.Authorize(t.Context(), testRedirectURI, tc.opts...)
				require.ErrorIs(t, err, tc.err)
				assert.ErrorContains(t, err, tc.message)

				return
			}

			request, query := test.authorize(t, tc.opts...)

			assert.Equal(t, tc.responseType, query.Get(paramResponseType))
			assert.Equal(t, tc.mode != "" && !tc.unsent, query.Has(paramResponseMode))
			assert.Equal(t, cmp.Or(tc.mode, ResponseModeQuery), request.State.ResponseMode)
			assert.NotEmpty(t, query.Get(paramNonce))
			assert.Equal(t, tc.pkce, query.Has(paramCodeChallenge))
			assert.Equal(t, tc.pkce, query.Has(paramCodeChallengeMethod))
			assert.Equal(t, tc.pkce, request.State.CodeVerifier != "")
		})
	}
}

func TestAuthorizeFlowRedirectURI(t *testing.T) {
	const insecure = "http://rp.example.com/callback"

	test := newAuthorizeTest(t, nil, nil)
	allowed := newAuthorizeTest(t, nil, func(c *Config) { c.AllowInsecureRedirectURI = true })

	for _, opt := range []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithHybridFlow(HybridCodeIDToken), WithScopes(ScopeOpenID), WithScopes("api")} {
		_, err := test.client.Authorize(t.Context(), insecure, opt)
		require.ErrorIs(t, err, ErrOptionInvalid)
		assert.ErrorContains(t, err, "redirect")

		for _, uri := range []string{"http://localhost:8080/callback", "http://127.0.0.1/callback", "http://[::1]:8080/callback", "com.example.app:/callback"} {
			_, err = test.client.Authorize(t.Context(), uri, opt)
			require.NoError(t, err)
		}
	}

	_, err := allowed.client.Authorize(t.Context(), insecure)
	require.NoError(t, err)

	_, err = allowed.client.Authorize(t.Context(), insecure, WithImplicitFlow(ImplicitIDToken))
	require.ErrorIs(t, err, ErrOptionInvalid)
}

func TestAuthorizeFlowWithDPoP(t *testing.T) {
	testCases := []struct {
		name  string
		opt   AuthorizeOption
		allow bool
		bound bool
	}{
		{name: "ShouldNotNeedAKeyWithoutACode", opt: WithImplicitFlow(ImplicitIDToken)},
		{name: "ShouldNotNeedAKeyForAnUnboundToken", opt: WithImplicitFlow(ImplicitIDTokenToken), allow: true},
		{name: "ShouldBindACode", opt: WithHybridFlow(HybridCodeIDToken), bound: true},
		{name: "ShouldBindACodeBesideAnUnboundToken", opt: WithHybridFlow(HybridCodeIDTokenToken), allow: true, bound: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			request, query := newAuthorizeTest(t, nil, withFlowDPoP(t, tc.allow)).authorize(t, tc.opt)

			assert.Equal(t, tc.bound, query.Has(paramDPoPJKT))
			assert.Equal(t, tc.bound, request.State.DPoPThumbprint != "")
		})
	}
}

func TestAuthorizeFlowWithProtections(t *testing.T) {
	t.Run("ShouldPushTheRequest", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)

		_, query := test.authorize(t, WithHybridFlow(HybridCodeIDToken), WithPAR())
		assert.False(t, query.Has(paramResponseType))
		require.Len(t, test.par.requests, 1)
		assert.Equal(t, "code id_token", test.par.requests[0].form.Get(paramResponseType))
		assert.Equal(t, "form_post", test.par.requests[0].form.Get(paramResponseMode))
	})

	t.Run("ShouldSignTheRequest", func(t *testing.T) {
		_, query := newRequestObjectTest(t, nil, nil).authorize(t, WithImplicitFlow(ImplicitIDToken))
		assert.Equal(t, "id_token", query.Get(paramResponseType))
		assert.NotEmpty(t, query.Get(paramRequest))
	})
}

func TestImplicitCallback(t *testing.T) {
	for _, responseType := range []ImplicitResponseType{ImplicitIDToken, ImplicitIDTokenToken} {
		t.Run("ShouldSignInWith_"+string(responseType), func(t *testing.T) {
			test := newFlowTest(t, nil)
			state := test.authorize(t, WithImplicitFlow(responseType), WithMaxAge(time.Hour), WithRequiredACR("gold"))

			result, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, test.response(t, state, map[string]any{ClaimAuthTime: testNow.Unix() - 30, ClaimACR: "gold"}))
			require.NoError(t, err)

			assert.Empty(t, test.token.requests)
			assert.Equal(t, "john", result.IDToken.Claims.Subject())
			assert.Equal(t, state.Nonce, result.Nonce)
			assert.Equal(t, "gold", result.ACR)
			assert.Equal(t, []string{"gold"}, result.RequiredACR)
			assert.NotNil(t, result.AuthTime)
			assert.Nil(t, result.AuthorizationToken)
			require.NoError(t, test.client.checkResult(result))

			if responseType == ImplicitIDToken {
				assert.Equal(t, Token{}, result.Token)
				assert.Nil(t, result.GrantedScopes)

				_, err = test.client.UserInfo(t.Context(), result)
				require.ErrorIs(t, err, ErrResultInvalid)

				return
			}

			assert.Equal(t, Token{AccessToken: testFrontToken, TokenType: "bearer", Expiry: testNow.Add(time.Minute), Scopes: []string{ScopeOpenID}}, result.Token)
			assert.Equal(t, []string{ScopeOpenID}, result.GrantedScopes)
		})
	}

	t.Run("ShouldEnforceTheRequirements", func(t *testing.T) {
		test := newFlowTest(t, nil)
		state := test.authorize(t, WithImplicitFlow(ImplicitIDToken), WithRequiredACR("gold"))

		_, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, test.response(t, state, map[string]any{ClaimACR: "silver"}))
		require.ErrorIs(t, err, ErrACRUnmet)
	})
}

func TestHybridCallback(t *testing.T) {
	for _, responseType := range []HybridResponseType{HybridCodeIDToken, HybridCodeToken, HybridCodeIDTokenToken} {
		t.Run("ShouldSignInWith_"+string(responseType), func(t *testing.T) {
			test := newFlowTest(t, nil)
			state := test.authorize(t, WithHybridFlow(responseType), WithRequiredACR("gold"))
			test.respond(http.StatusOK, test.tokens(t, state, map[string]any{ClaimACR: "gold", "from": "token"}))

			result, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, test.response(t, state, nil))
			require.NoError(t, err)

			require.Len(t, test.token.requests, 1)
			assert.Equal(t, testCode, test.token.requests[0].form.Get(paramCode))
			assert.Equal(t, state.CodeVerifier, test.token.requests[0].form.Get(paramCodeVerifier))
			assert.Equal(t, testAccessToken, result.Token.AccessToken)
			assert.Equal(t, "token", result.IDToken.Claims.String("from"))
			assert.Equal(t, "gold", result.ACR)

			if responseType == HybridCodeIDToken {
				assert.Nil(t, result.AuthorizationToken)

				return
			}

			expected := &Token{AccessToken: testFrontToken, TokenType: "bearer", Expiry: testNow.Add(time.Minute), Scopes: []string{ScopeOpenID}}
			assert.Equal(t, expected, result.AuthorizationToken)

			cloned := result.clone()
			assert.Equal(t, result, cloned)
			assert.NotSame(t, result.AuthorizationToken, cloned.AuthorizationToken)

			test.respond(http.StatusOK, map[string]any{paramAccessToken: "refreshed", paramTokenType: tokenTypeBearer})

			refreshed, err := test.client.Refresh(t.Context(), result)
			require.NoError(t, err)
			assert.Nil(t, refreshed.AuthorizationToken)
			assert.NotNil(t, result.AuthorizationToken)
		})
	}

	t.Run("ShouldRefuseAnotherSubject", func(t *testing.T) {
		test := newFlowTest(t, nil)
		state := test.authorize(t, WithHybridFlow(HybridCodeIDToken))
		test.respond(http.StatusOK, test.tokens(t, state, map[string]any{ClaimSubject: "jane"}))

		_, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, test.response(t, state, nil))
		require.ErrorIs(t, err, ErrClaimInvalid)
		assert.ErrorContains(t, err, "'sub' claim")
		assert.NotContains(t, err.Error(), "jane")
	})

	t.Run("ShouldRequireTheIDTokenOfTheTokenEndpoint", func(t *testing.T) {
		test := newFlowTest(t, nil)
		state := test.authorize(t, WithHybridFlow(HybridCodeIDToken))
		test.respond(http.StatusOK, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})

		_, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, test.response(t, state, nil))
		require.ErrorIs(t, err, ErrIDTokenMissing)
	})
}

func TestHybridCallbackShouldUseRotatedKeys(t *testing.T) {
	testCases := []struct {
		name     string
		rotate   func(t *testing.T, keys testKeys) http.HandlerFunc
		expected int64
		err      error
	}{
		{
			name: "ShouldFetchTheKeysOfTheIDTokenOfTheTokenEndpointAtOnce",
			rotate: func(t *testing.T, keys testKeys) http.HandlerFunc {
				t.Helper()

				return serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.rsa.Public()}}})
			},
			expected: 2,
		},
		{
			name: "ShouldReportKeysWhichCannotBeFetched",
			rotate: func(*testing.T, testKeys) http.HandlerFunc {
				return serveJSON(http.StatusInternalServerError, map[string]any{})
			},
			expected: 2,
			err:      ErrKeysUnavailable,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var fetched atomic.Int64

			test := newFlowTest(t, func(c *Config) { c.Keys = nil })
			serve := func(handler http.HandlerFunc) {
				test.provider.handle("/jwks", func(w http.ResponseWriter, r *http.Request) {
					fetched.Add(1)
					handler(w, r)
				})
			}

			serve(serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: test.keys.rsa.Public()}}}))

			state := test.authorize(t, WithHybridFlow(HybridCodeIDToken))
			response := test.response(t, state, nil)

			rotated, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)

			test.keys.rsa = rotated
			answer := serveJSON(http.StatusOK, test.tokens(t, state, nil))

			test.provider.handle("/token", func(w http.ResponseWriter, r *http.Request) {
				serve(tc.rotate(t, test.keys))
				answer(w, r)
			})

			_, err = test.client.Callback(t.Context(), state, ResponseModeFormPost, response)
			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.expected, fetched.Load())
		})
	}
}

func TestFragmentCallback(t *testing.T) {
	testCases := []struct {
		name string
		have AuthorizeOption
	}{
		{name: "ShouldSignInWithAnIDToken", have: WithImplicitFlow(ImplicitIDToken)},
		{name: "ShouldSignInWithAnIDTokenAndAToken", have: WithImplicitFlow(ImplicitIDTokenToken)},
		{name: "ShouldSignInWithACodeAndAnIDToken", have: WithHybridFlow(HybridCodeIDToken)},
		{name: "ShouldSignInWithACodeAndAToken", have: WithHybridFlow(HybridCodeToken)},
		{name: "ShouldSignInWithAll", have: WithHybridFlow(HybridCodeIDTokenToken)},
		{name: "ShouldSignInWithACode", have: WithImplicitFlow("")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newFlowTest(t, nil)
			state := test.authorize(t, tc.have, WithResponseMode(ResponseModeFragment))
			test.respond(http.StatusOK, test.tokens(t, state, nil))

			mode, parameters, err := CallbackFragment("#" + test.response(t, state, nil).Encode())
			require.NoError(t, err)

			response, err := test.client.ReadCallbackValues(t.Context(), mode, parameters)
			require.NoError(t, err)
			assert.Equal(t, state.State, response.State())

			result, err := response.Exchange(t.Context(), state)
			require.NoError(t, err)
			assert.Equal(t, "john", result.IDToken.Claims.Subject())
		})
	}

	t.Run("ShouldReportAnError", func(t *testing.T) {
		test := newFlowTest(t, nil)
		state := test.authorize(t, WithImplicitFlow(ImplicitIDToken), WithResponseMode(ResponseModeFragment))

		mode, parameters, err := CallbackFragment("#error=login_required&state=" + state.State)
		require.NoError(t, err)

		_, err = test.client.Callback(t.Context(), state, mode, parameters)

		var serverError *ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, "login_required", serverError.Code)
	})

	t.Run("ShouldRefuseAFragmentWhichWasNotAskedFor", func(t *testing.T) {
		test := newFlowTest(t, nil)
		state := test.authorize(t, WithImplicitFlow(ImplicitIDToken))

		_, err := test.client.Callback(t.Context(), state, ResponseModeFragment, test.response(t, state, nil))
		require.ErrorIs(t, err, ErrResponseModeMismatch)
	})

	t.Run("ShouldRefuseAFormPostInsteadOfAFragment", func(t *testing.T) {
		test := newFlowTest(t, nil)
		state := test.authorize(t, WithImplicitFlow(ImplicitIDToken), WithResponseMode(ResponseModeFragment))

		_, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, test.response(t, state, nil))
		require.ErrorIs(t, err, ErrResponseModeMismatch)
	})
}

func TestCallbackFragment(t *testing.T) {
	// OpenID Connect Core 1.0 Section 3.2.2.5.
	const example = "access_token=SlAV32hkKG&token_type=bearer&id_token=eyJ0.eyJ1c.ZXso&expires_in=3600&state=af0ifjsldkj"

	parsed := url.Values{
		"access_token": {"SlAV32hkKG"}, "token_type": {"bearer"}, "id_token": {"eyJ0.eyJ1c.ZXso"},
		"expires_in": {"3600"}, "state": {"af0ifjsldkj"},
	}

	testCases := []struct {
		name     string
		have     string
		expected url.Values
		err      error
	}{
		{name: "ShouldReadTheExample", have: example, expected: parsed},
		{name: "ShouldReadTheExampleWithItsDelimiter", have: "#" + example, expected: parsed},
		{name: "ShouldDecode", have: "#state=a%2Bb%23c+d", expected: url.Values{"state": {"a+b#c d"}}},
		{name: "ShouldKeepRepetitions", have: "state=a&state=b", expected: url.Values{"state": {"a", "b"}}},
		{name: "ShouldReadNothing", have: "", expected: url.Values{}},
		{name: "ShouldReadOnlyTheDelimiter", have: "#", expected: url.Values{}},
		{name: "ShouldReadUpToTheLimit", have: "#a=" + strings.Repeat("a", 64<<10-3), expected: url.Values{"a": {strings.Repeat("a", 64<<10-3)}}},
		{name: "ShouldRefuseMoreThanTheLimit", have: "#a=" + strings.Repeat("a", 64<<10-2), err: ErrResponseTooLarge},
		{name: "ShouldRefuseAURL", have: "https://client.example.org/cb#" + example, err: ErrResponseInvalid},
		{name: "ShouldRefuseTwoDelimiters", have: "##" + example, err: ErrResponseInvalid},
		{name: "ShouldRefuseWhatCannotBeParsed", have: "#state=secret-state%zz", err: ErrResponseInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mode, actual, err := CallbackFragment(tc.have)
			assert.Equal(t, tc.expected, actual)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.NotContains(t, err.Error(), "secret-")
				assert.NotContains(t, err.Error(), "SlAV32hkKG")
				assert.Empty(t, mode)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, ResponseModeFragment, mode)
		})
	}
}

func TestFlowCallbackShouldRefuse(t *testing.T) {
	implicit, hybrid := WithImplicitFlow(ImplicitIDTokenToken), WithHybridFlow(HybridCodeIDTokenToken)
	set := func(name string, values ...string) func(url.Values) {
		return func(parameters url.Values) {
			if delete(parameters, name); values != nil {
				parameters[name] = values
			}
		}
	}

	testCases := []struct {
		name    string
		opt     AuthorizeOption
		claims  map[string]any
		change  func(url.Values)
		mode    ResponseMode
		err     error
		message string
	}{
		{name: "NoIDToken", opt: implicit, change: set(paramIDToken), err: ErrIDTokenMissing},
		{name: "NoIDTokenBesideACode", opt: hybrid, change: set(paramIDToken), err: ErrIDTokenMissing},
		{name: "NoAccessToken", opt: implicit, change: set(paramAccessToken), err: ErrResponseInvalid, message: "access_token"},
		{name: "NoAccessTokenBesideACode", opt: WithHybridFlow(HybridCodeToken), change: set(paramAccessToken), err: ErrResponseInvalid, message: "access_token"},
		{name: "NoTokenType", opt: implicit, change: set(paramTokenType), err: ErrResponseInvalid, message: "token_type"},
		{name: "AnotherTokenType", opt: implicit, change: set(paramTokenType, "DPoP"), err: ErrResponseInvalid, message: "token_type"},
		{name: "AnInvalidLifetime", opt: implicit, change: set(paramExpiresIn, "soon"), err: ErrResponseInvalid, message: "expires_in"},
		{name: "NoCode", opt: hybrid, change: set(paramCode), err: ErrCodeMissing},
		{name: "ARepeatedIDToken", opt: implicit, change: set(paramIDToken, "a", "b"), err: ErrParameterRepeated, message: "id_token"},
		{name: "ARepeatedAccessToken", opt: hybrid, change: set(paramAccessToken, "a", "a"), err: ErrParameterRepeated, message: "access_token"},
		{name: "AnError", opt: implicit, change: set(paramError, errorUnmetAuthenticationRequirements), err: ErrAuthenticationUnmet},
		{name: "AnotherState", opt: implicit, change: set(paramState, "other"), err: ErrStateMismatch},
		{name: "TheQuery", opt: implicit, mode: ResponseModeQuery, err: ErrResponseModeMismatch},
		{name: "TheFragment", opt: implicit, mode: ResponseModeFragment, err: ErrResponseModeMismatch},
		{name: "AnotherNonce", opt: implicit, claims: map[string]any{claimNonce: "other"}, err: ErrClaimInvalid, message: "'nonce'"},
		{name: "AnotherNonceBesideACode", opt: hybrid, claims: map[string]any{claimNonce: "other"}, err: ErrClaimInvalid, message: "'nonce'"},
		{name: "AnotherAudience", opt: hybrid, claims: map[string]any{claimAudience: "other"}, err: ErrClaimInvalid, message: "'aud'"},
		{name: "NoAccessTokenHash", opt: implicit, claims: map[string]any{claimAccessTokenHash: nil}, err: ErrClaimInvalid, message: "'at_hash'"},
		{name: "AnotherAccessToken", opt: implicit, change: set(paramAccessToken, "injected"), err: ErrClaimInvalid, message: "'at_hash'"},
		{name: "AnotherAccessTokenBesideACode", opt: hybrid, change: set(paramAccessToken, "injected"), err: ErrClaimInvalid, message: "'at_hash'"},
		{name: "NoCodeHash", opt: hybrid, claims: map[string]any{claimCodeHash: nil}, err: ErrClaimInvalid, message: "'c_hash'"},
		{name: "AnEmptyCodeHash", opt: hybrid, claims: map[string]any{claimCodeHash: ""}, err: ErrClaimInvalid, message: "'c_hash'"},
		{name: "AnotherCode", opt: WithHybridFlow(HybridCodeIDToken), change: set(paramCode, "injected"), err: ErrClaimInvalid, message: "'c_hash'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newFlowTest(t, nil)
			state := test.authorize(t, tc.opt)
			parameters := test.response(t, state, tc.claims)

			if tc.change != nil {
				tc.change(parameters)
			}

			mode := tc.mode
			if mode == "" {
				mode = ResponseModeFormPost
			}

			result, err := test.client.Callback(t.Context(), state, mode, parameters)
			require.ErrorIs(t, err, tc.err)
			assert.ErrorContains(t, err, tc.message)
			assert.Nil(t, result)
			assert.Empty(t, test.token.requests)
			assertNoSecrets(t, err, state)
			assert.NotContains(t, err.Error(), testFrontToken)
		})
	}
}

func TestFlowCallbackShouldIgnoreAHashOfWhatIsAbsent(t *testing.T) {
	test := newFlowTest(t, nil)
	state := test.authorize(t, WithHybridFlow(HybridCodeIDToken))
	test.respond(http.StatusOK, test.tokens(t, state, nil))

	_, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, test.response(t, state, map[string]any{claimAccessTokenHash: "unknown"}))
	require.NoError(t, err)
}

func TestFlowStateHash(t *testing.T) {
	code, implicit, hybrid := WithHybridFlow(""), WithImplicitFlow(ImplicitIDToken), WithHybridFlow(HybridCodeIDToken)

	const (
		matching = "matching"
		other    = "other"
	)

	testCases := []struct {
		name    string
		opt     AuthorizeOption
		require bool
		front   string
		direct  string
		err     error
		unsent  bool
	}{
		{name: "ShouldAcceptNoneInTheImplicitFlow", opt: implicit, unsent: true},
		{name: "ShouldAcceptNoneInTheHybridFlow", opt: hybrid},
		{name: "ShouldAcceptAMatchInTheImplicitFlow", opt: implicit, front: matching, unsent: true},
		{name: "ShouldAcceptAMatchInBothIDTokens", opt: hybrid, front: matching, direct: matching},
		{name: "ShouldAcceptAMatchInTheCodeFlow", opt: code, direct: matching},
		{name: "ShouldRefuseAnotherInTheImplicitFlow", opt: implicit, front: other, err: ErrClaimInvalid, unsent: true},
		{name: "ShouldRefuseAnotherBeforeTheCodeIsSent", opt: hybrid, front: other, err: ErrClaimInvalid, unsent: true},
		{name: "ShouldRefuseAnotherOfTheTokenEndpoint", opt: hybrid, front: matching, direct: other, err: ErrClaimInvalid},
		{name: "ShouldRefuseAnotherInTheCodeFlow", opt: code, direct: other, err: ErrClaimInvalid},
		{name: "ShouldRequireItInTheImplicitFlow", opt: implicit, require: true, err: ErrClaimInvalid, unsent: true},
		{name: "ShouldRequireItInTheHybridFlow", opt: hybrid, require: true, err: ErrClaimInvalid, unsent: true},
		{name: "ShouldRefuseAnotherWhenItIsRequired", opt: hybrid, require: true, front: other, err: ErrClaimInvalid, unsent: true},
		{name: "ShouldAcceptAMatchWhenItIsRequired", opt: implicit, require: true, front: matching, unsent: true},
		// FAPI 1.0 Part 2: Advanced Section 5.2.2.1: the ID Token of the token endpoint may omit it.
		{name: "ShouldNotRequireItOfTheTokenEndpoint", opt: hybrid, require: true, front: matching},
		{name: "ShouldNotRequireItInTheCodeFlow", opt: code, require: true},
		{name: "ShouldNotRequireItWithoutAnIDTokenInTheResponse", opt: WithHybridFlow(HybridCodeToken), require: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newFlowTest(t, func(c *Config) { c.RequireStateHash = tc.require })
			state := test.authorize(t, tc.opt)

			claims := func(hash string) map[string]any {
				switch hash {
				case "":
					return nil
				case matching:
					return map[string]any{claimStateHash: testTokenHash(t, state.State)}
				default:
					return map[string]any{claimStateHash: testTokenHash(t, hash)}
				}
			}

			test.respond(http.StatusOK, test.tokens(t, state, claims(tc.direct)))

			result, err := test.client.Callback(t.Context(), state, state.ResponseMode.delivery(), test.response(t, state, claims(tc.front)))
			assert.Equal(t, tc.unsent, len(test.token.requests) == 0)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.ErrorContains(t, err, "'s_hash'")
				assert.Nil(t, result)
				assertNoSecrets(t, err, state)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, result.IDToken)
		})
	}
}

func TestFlowReadCallback(t *testing.T) {
	test := newFlowTest(t, nil)
	state := test.authorize(t, WithHybridFlow(HybridCodeIDTokenToken))
	test.respond(http.StatusOK, test.tokens(t, state, nil))

	response, err := test.client.ReadCallbackValues(t.Context(), ResponseModeFormPost, test.response(t, state, nil))
	require.NoError(t, err)

	result, err := response.Exchange(t.Context(), state)
	require.NoError(t, err)
	assert.Equal(t, testFrontToken, result.AuthorizationToken.AccessToken)

	repeated := test.response(t, state, nil)
	repeated.Add(paramIDToken, "another")

	response, err = test.client.ReadCallbackValues(t.Context(), ResponseModeFormPost, repeated)
	require.NoError(t, err)

	_, err = response.Exchange(t.Context(), state)
	require.ErrorIs(t, err, ErrParameterRepeated)
}

func TestFlowSignedCallback(t *testing.T) {
	testCases := []struct {
		name string

		changes map[string]any
		err     error
	}{
		{name: "ShouldAcceptANumber", changes: map[string]any{paramExpiresIn: 60}},
		{name: "ShouldAcceptAString", changes: map[string]any{paramExpiresIn: "60"}},
		{name: "ShouldAcceptNull", changes: map[string]any{paramScope: jsonNull}},
		{name: "ShouldRefuseAScopeOfAnotherType", changes: map[string]any{paramScope: []string{"a"}}, err: ErrResponseInvalid},
		{name: "ShouldRefuseATokenOfAnotherType", changes: map[string]any{paramAccessToken: 1}, err: ErrResponseInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newFlowTest(t, func(c *Config) { c.ResponseMode = ResponseModeQueryJWT })
			state := test.authorize(t, WithImplicitFlow(ImplicitIDTokenToken))

			claims := map[string]any{claimIssuer: test.provider.URL, claimAudience: "client", claimExpiry: testNow.Add(time.Minute).Unix()}
			for parameter, values := range test.response(t, state, nil) {
				claims[parameter] = values[0]
			}

			maps.Copy(claims, tc.changes)

			result, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, url.Values{paramResponse: {signIDToken(t, test.keys.rsa, algRS256, claims)}})
			require.ErrorIs(t, err, tc.err)

			if tc.err == nil {
				assert.Equal(t, testFrontToken, result.Token.AccessToken)
				assert.Equal(t, testNow.Add(time.Minute), result.Token.Expiry)
			}
		})
	}
}

func TestFlowState(t *testing.T) {
	test := newFlowTest(t, nil)

	testCases := []struct {
		name string

		opt    AuthorizeOption
		modify func(*State)
	}{
		{"ShouldRefuseALostResponseType", WithImplicitFlow(ImplicitIDToken), func(s *State) { s.ResponseType = "" }},
		{"ShouldRefuseAnUnknownResponseType", WithImplicitFlow(ImplicitIDToken), func(s *State) { s.ResponseType = "token" }},
		{"ShouldRefuseALostVerifier", WithHybridFlow(HybridCodeIDToken), func(s *State) { s.CodeVerifier = "" }},
		{"ShouldRefuseLostScopes", WithImplicitFlow(ImplicitIDToken), func(s *State) { s.Scopes, s.Nonce = nil, "" }},
		{"ShouldRefuseALostNonce", WithImplicitFlow(ImplicitIDToken), func(s *State) { s.Nonce = "" }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			state := test.authorize(t, tc.opt)
			parameters := test.response(t, state, nil)
			tc.modify(&state)

			_, err := test.client.Callback(t.Context(), state, ResponseModeFormPost, parameters)
			require.ErrorIs(t, err, ErrStateInvalid)
		})
	}

	assert.Equal(t, 65, test.authorize(t, WithImplicitFlow(ImplicitIDToken)).Version)
	assert.Empty(t, test.authorize(t).ResponseType)
	assert.Equal(t, 1, test.authorize(t).Version)
}

type flowTest struct {
	callbackTest
}

func newFlowTest(t *testing.T, configure func(*Config)) flowTest {
	t.Helper()

	return flowTest{newCallbackTest(t, configure)}
}

func (f flowTest) response(t *testing.T, state State, changes map[string]any) url.Values {
	t.Helper()

	parameters := url.Values{paramState: {state.State}}
	claims := map[string]any{claimAccessTokenHash: nil}

	flow := state.flow()

	if flow.code {
		parameters.Set(paramCode, testCode)
		claims[claimCodeHash] = testTokenHash(t, testCode)
	}

	if flow.token {
		parameters.Set(paramAccessToken, testFrontToken)
		parameters.Set(paramTokenType, "bearer")
		parameters.Set(paramExpiresIn, "60")

		claims[claimAccessTokenHash] = testTokenHash(t, testFrontToken)
	}

	maps.Copy(claims, changes)

	if flow.idToken {
		parameters.Set(paramIDToken, signIDToken(t, f.keys.rsa, algRS256, f.claims(state, claims)))
	}

	return parameters
}

func testTokenHash(t *testing.T, value string) string {
	t.Helper()

	hash, ok := tokenHash(algRS256, value)
	require.True(t, ok)

	return hash
}

func withFlowDPoP(t *testing.T, allowUnbound bool) func(*Config) {
	t.Helper()

	key := newTestDPoPKey(t, newTestKeys(t).ecdsa, algES256)

	return func(c *Config) { c.DPoP, c.AllowUnboundTokens = StaticDPoPKey(key), allowUnbound }
}
