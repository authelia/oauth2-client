// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorize(t *testing.T) {
	t.Run("ShouldRequestAnOAuth2Authorization", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, func(c *Config) { c.Scopes = []string{"profile", "email"} })

		request, query := test.authorize(t)

		parsed, err := url.Parse(request.URL)
		require.NoError(t, err)

		assert.Equal(t, test.provider.URL+"/authorize", parsed.Scheme+"://"+parsed.Host+parsed.Path)
		assert.Empty(t, request.State.Nonce)
		assert.Equal(t, expectedQuery(request.State, "profile email"), query)
		assert.Equal(t, State{
			Version:      1,
			Issuer:       test.provider.URL,
			ClientID:     "client",
			RedirectURI:  testRedirectURI,
			State:        request.State.State,
			CodeVerifier: request.State.CodeVerifier,
			Scopes:       []string{"profile", "email"},
			ResponseMode: ResponseModeQuery,
			CreatedAt:    testNow,
			ExpiresAt:    testNow.Add(10 * time.Minute),
		}, request.State)
		assert.Zero(t, test.par.used())
	})

	t.Run("ShouldRequestAnOpenIDAuthentication", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, func(c *Config) { c.StateLifetime = time.Hour })

		request, query := test.authorize(t)

		assert.NotEmpty(t, request.State.Nonce)
		assert.Equal(t, expectedQuery(request.State, ScopeOpenID), query)
		assert.Equal(t, testNow.Add(time.Hour), request.State.ExpiresAt)
	})

	t.Run("ShouldUseTheConfiguredRandomness", func(t *testing.T) {
		random := make([]byte, 96)
		for i := range random {
			random[i] = byte(i)
		}

		test := newAuthorizeTest(t, nil, func(c *Config) { c.Rand = iotest.OneByteReader(bytes.NewReader(random)) })

		request, _ := test.authorize(t)

		for i, value := range []string{request.State.State, request.State.Nonce, request.State.CodeVerifier} {
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(random[i*32:(i+1)*32]), value)
		}
	})

	t.Run("ShouldFailWhenTheRandomnessIsShort", func(t *testing.T) {
		for _, size := range []int{0, 31, 63, 95} {
			test := newAuthorizeTest(t, nil, func(c *Config) { c.Rand = bytes.NewReader(make([]byte, size)) })

			request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

			require.Error(t, err, size)
			assert.True(t, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF), size)
			assert.Nil(t, request)
			assert.Zero(t, test.par.used())
		}
	})

	t.Run("ShouldShareNoRandomValue", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)

		first, _ := test.authorize(t)
		second, _ := test.authorize(t)

		values := map[string]bool{}

		for _, state := range []State{first.State, second.State} {
			for _, value := range []string{state.State, state.Nonce, state.CodeVerifier} {
				assert.Len(t, value, 43)
				values[value] = true
			}
		}

		assert.Len(t, values, 6)
	})

	t.Run("ShouldRequireTheIssuerParameter", func(t *testing.T) {
		for name, test := range map[string]authorizeTest{
			"Config":   newAuthorizeTest(t, nil, func(c *Config) { c.AllowMissingIssuerParameter = false }),
			"Metadata": newAuthorizeTest(t, func(_ *testProvider, m map[string]any) { m[metadataAuthorizationResponseIssParameterSupported] = true }, nil),
		} {
			request, _ := test.authorize(t)

			assert.True(t, request.State.IssuerRequired, name)
		}
	})

	t.Run("ShouldAcceptAPrivateUseRedirectURI", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)

		request, err := test.client.Authorize(t.Context(), "com.example.app:/callback")
		require.NoError(t, err)

		assert.Equal(t, "com.example.app:/callback", queryOf(t, request.URL).Get(paramRedirectURI))
	})

	t.Run("ShouldSendTheParametersOfTheOptions", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)

		request, query := test.authorize(t,
			WithScopes(ScopeOpenID, scopeOfflineAccess),
			WithACRValues("silver", "bronze"),
			WithRequiredACR("gold"),
			WithMaxAge(2*time.Minute),
			WithPrompt("login", "consent"),
			WithLoginHint("jane@example.com"),
			WithUILocales("en-AU", "de"),
			WithResources("https://api.example.com/", "urn:example:resource"),
			WithResponseMode(ResponseModeFormPost),
			WithParameter(paramDisplay, "popup"),
		)

		expected := expectedQuery(request.State, "openid offline_access")
		expected.Set(paramACRValues, "silver bronze")
		expected.Set(paramMaxAge, "120")
		expected.Set(paramPrompt, "login consent")
		expected.Set(paramLoginHint, "jane@example.com")
		expected.Set(paramUILocales, "en-AU de")
		expected[paramResource] = []string{"https://api.example.com/", "urn:example:resource"}
		expected.Set(paramResponseMode, string(ResponseModeFormPost))
		expected.Set(paramDisplay, "popup")

		assert.Equal(t, expected, query)
		assert.Equal(t, []string{ScopeOpenID, scopeOfflineAccess}, request.State.Scopes)
		assert.Equal(t, []string{"gold"}, request.State.RequiredACR)
		assert.Equal(t, []string{"https://api.example.com/", "urn:example:resource"}, request.State.Resources)
		assert.Equal(t, ResponseModeFormPost, request.State.ResponseMode)
		require.NotNil(t, request.State.MaxAge)
		assert.Equal(t, int64(120), *request.State.MaxAge)
	})

	t.Run("ShouldSendTheBoundsOfMaxAge", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)

		for _, seconds := range []int64{0, math.MaxInt32} {
			request, query := test.authorize(t, WithMaxAge(time.Duration(seconds)*time.Second))

			require.NotNil(t, request.State.MaxAge)
			assert.Equal(t, seconds, *request.State.MaxAge)
			assert.Len(t, query[paramMaxAge], 1)
		}
	})

	t.Run("ShouldSendNothingForEmptyValues", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, func(c *Config) { c.ResponseMode = ResponseModeFormPost })

		request, query := test.authorize(t,
			WithScopes("", ""),
			WithACRValues(),
			WithRequiredACR(""),
			WithPrompt(""),
			WithLoginHint(""),
			WithUILocales(),
			WithResources(""),
			WithResponseMode(""),
		)

		expected := expectedQuery(request.State, "")
		expected.Del(paramScope)

		assert.Equal(t, expected, query)
		assert.Nil(t, request.State.Scopes)
		assert.Nil(t, request.State.Resources)
		assert.Nil(t, request.State.RequiredACR)
		assert.Empty(t, request.State.Nonce)
		assert.Equal(t, ResponseModeQuery, request.State.ResponseMode)
	})

	t.Run("ShouldSendTheConfiguredResponseMode", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, func(c *Config) { c.ResponseMode = ResponseModeFormPost })

		request, query := test.authorize(t)

		assert.Equal(t, string(ResponseModeFormPost), query.Get(paramResponseMode))
		assert.Equal(t, ResponseModeFormPost, request.State.ResponseMode)
	})

	t.Run("ShouldAddANonceWhenTheScopesGainOpenID", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, func(c *Config) { c.Scopes = []string{"profile"} })

		request, query := test.authorize(t, WithScopes("openid profile"))

		assert.NotEmpty(t, request.State.Nonce)
		assert.Equal(t, request.State.Nonce, query.Get(paramNonce))
		assert.Equal(t, []string{ScopeOpenID, "profile"}, request.State.Scopes)
	})
}

func TestAuthorizeShouldKeepEndpointQuery(t *testing.T) {
	document := func(p *testProvider, m map[string]any) {
		m[metadataAuthorizationEndpoint] = p.URL + "/authorize?tenant=a&tenant=b&client_id=other&state=fixed&request_uri=old&response_mode=fragment"
	}

	t.Run("ShouldKeepItWithoutPAR", func(t *testing.T) {
		request, query := newAuthorizeTest(t, document, nil).authorize(t)

		assert.Equal(t, []string{"a", "b"}, query["tenant"])
		assert.Equal(t, []string{"client"}, query[paramClientID])
		assert.Equal(t, []string{request.State.State}, query[paramState])
		assert.Equal(t, []string{"old"}, query[paramRequestURI])
		assert.Empty(t, query[paramResponseMode])
	})

	t.Run("ShouldReplaceTheResponseMode", func(t *testing.T) {
		_, query := newAuthorizeTest(t, document, nil).authorize(t, WithResponseMode(ResponseModeFormPost))

		assert.Equal(t, []string{string(ResponseModeFormPost)}, query[paramResponseMode])
	})

	t.Run("ShouldKeepItWithPAR", func(t *testing.T) {
		test := newAuthorizeTest(t, document, nil)

		_, query := test.authorize(t, WithPAR())

		assert.Equal(t, url.Values{
			"tenant":        {"a", "b"},
			paramClientID:   {"client"},
			paramState:      {"fixed"},
			paramRequestURI: {"urn:example:a b&c"},
		}, query)
		require.Len(t, test.par.requests, 1)
		assert.False(t, test.par.requests[0].form.Has("tenant"))
	})
}

func TestAuthorizationParametersShouldHaveTheCodeChallengeOfTheExampleOfRFC7636(t *testing.T) {
	parameters := authorizationParameters(State{CodeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}, &authorizeOptions{parameters: map[string]string{}})

	assert.Equal(t, []string{"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, parameters[paramCodeChallenge])
	assert.Equal(t, []string{challengeMethodS256}, parameters[paramCodeChallengeMethod])
}

func TestAuthorizeChecks(t *testing.T) {
	profile := func(c *Config) { c.Scopes = []string{"profile"} }
	remove := func(name string) func(*testProvider, map[string]any) {
		return func(_ *testProvider, m map[string]any) { delete(m, name) }
	}
	set := func(name string, value any) func(*testProvider, map[string]any) {
		return func(_ *testProvider, m map[string]any) { m[name] = value }
	}

	testCases := []struct {
		name      string
		document  func(*testProvider, map[string]any)
		configure func(*Config)
		redirect  string
		opts      []AuthorizeOption
		err       error
		message   string
	}{
		{name: "ShouldRequireTheAuthorizationEndpoint", document: remove(metadataAuthorizationEndpoint), err: ErrEndpointMissing, message: "authorization"},
		{name: "ShouldRequireTheTokenEndpoint", document: remove(metadataTokenEndpoint), err: ErrEndpointMissing, message: "token"},
		{name: "ShouldRequireThePAREndpoint", document: remove(metadataPAREndpoint), err: ErrEndpointMissing},
		{name: "ShouldRequireAnAdvertisedResponseMode", document: set(metadataResponseModesSupported, []string{string(ResponseModeQuery)}), opts: []AuthorizeOption{WithResponseMode(ResponseModeFormPost)}, err: ErrMetadataUnsupported, message: "response mode"},
		{name: "ShouldRequireAParsableEndpointQuery", document: func(p *testProvider, m map[string]any) {
			m[metadataAuthorizationEndpoint] = p.URL + "/authorize?a=1;b=2"
		}, err: ErrMetadataUnsupported},
		{name: "ShouldReturnTheRecordedAlgorithmError", document: set(metadataIDTokenSigningAlgValuesSupported, []string{algHS256}), configure: profile, opts: []AuthorizeOption{WithScopes(ScopeOpenID)}, err: ErrMetadataUnsupported, message: "signing algorithm"},
		{name: "ShouldReturnTheRecordedKeyError", document: remove(metadataJWKSURI), configure: profile, opts: []AuthorizeOption{WithScopes(ScopeOpenID)}, err: ErrEndpointMissing, message: metadataJWKSURI},
		{name: "ShouldRefuseMaxAgeWithoutOpenID", configure: profile, opts: []AuthorizeOption{WithMaxAge(time.Minute)}, err: ErrOptionInvalid, message: paramMaxAge},
		{name: "ShouldRefuseRequiredACRWithoutOpenID", configure: profile, opts: []AuthorizeOption{WithRequiredACR("gold")}, err: ErrOptionInvalid, message: ClaimACR},
		{name: "ShouldRefuseRequiredACRWhenOpenIDIsRemoved", opts: []AuthorizeOption{WithRequiredACR("gold"), WithScopes("profile")}, err: ErrOptionInvalid, message: ClaimACR},
		{name: "ShouldRefuseANegativeMaxAge", opts: []AuthorizeOption{WithMaxAge(-time.Second)}, err: ErrOptionInvalid, message: paramMaxAge},
		{name: "ShouldRefuseAFractionalMaxAge", opts: []AuthorizeOption{WithMaxAge(1500 * time.Millisecond)}, err: ErrOptionInvalid, message: paramMaxAge},
		{name: "ShouldRefuseALargeMaxAge", opts: []AuthorizeOption{WithMaxAge((math.MaxInt32 + 1) * time.Second)}, err: ErrOptionInvalid, message: paramMaxAge},
		{name: "ShouldRefuseARelativeResource", opts: []AuthorizeOption{WithResources("/private-api")}, err: ErrOptionInvalid, message: "resource"},
		{name: "ShouldRefuseAResourceWithAFragment", opts: []AuthorizeOption{WithResources("https://api.example.com/#private")}, err: ErrOptionInvalid, message: "resource"},
		{name: "ShouldRefuseAResourceWithAnEmptyFragment", opts: []AuthorizeOption{WithResources("https://api.example.com/private#")}, err: ErrOptionInvalid, message: "resource"},
		{name: "ShouldRefuseAnUnparsableResource", opts: []AuthorizeOption{WithResources("https://private host/%zz")}, err: ErrOptionInvalid, message: "resource"},
		{name: "ShouldRefuseAnUnknownResponseMode", opts: []AuthorizeOption{WithResponseMode("private")}, err: ErrOptionInvalid, message: paramResponseMode},
		{name: "ShouldRefuseABlankRedirectURI", redirect: " ", err: ErrOptionInvalid, message: "redirect"},
		{name: "ShouldRefuseARelativeRedirectURI", redirect: "/private-cb", err: ErrOptionInvalid, message: "redirect"},
		{name: "ShouldRefuseARedirectURIWithAFragment", redirect: testRedirectURI + "#private", err: ErrOptionInvalid, message: "redirect"},
		{name: "ShouldRefuseARedirectURIWithAState", redirect: testRedirectURI + "?a=b&state=private", err: ErrOptionInvalid, message: "state"},
		{name: "ShouldRefuseARedirectURIWithAnEmptyCode", redirect: testRedirectURI + "?code", err: ErrOptionInvalid, message: "code"},
		{name: "ShouldRefuseARedirectURIWithASessionState", redirect: testRedirectURI + "?session_state=private", err: ErrOptionInvalid, message: "session_state"},
		{name: "ShouldRefuseARedirectURIWithAnEmptyFragment", redirect: testRedirectURI + "?private#", err: ErrOptionInvalid, message: "redirect"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, tc.document, func(c *Config) {
				c.Rand = iotest.ErrReader(errors.New("the randomness was read"))

				if tc.configure != nil {
					tc.configure(c)
				}
			})

			redirect := tc.redirect
			if redirect == "" {
				redirect = testRedirectURI
			}

			request, err := test.client.Authorize(t.Context(), redirect, append([]AuthorizeOption{WithPAR()}, tc.opts...)...)

			require.ErrorIs(t, err, tc.err)
			assert.ErrorContains(t, err, tc.message)
			assert.NotContains(t, err.Error(), "private")
			assert.Nil(t, request)
			assert.Zero(t, test.par.used())
		})
	}

	t.Run("ShouldNotReturnTheRecordedErrorWithoutOpenID", func(t *testing.T) {
		test := newAuthorizeTest(t, remove(metadataJWKSURI), profile)

		test.authorize(t)
	})

	t.Run("ShouldSendRequiredACRAsACRValues", func(t *testing.T) {
		request, query := newAuthorizeTest(t, nil, nil).authorize(t, WithRequiredACR("gold", "silver"))

		assert.Equal(t, "gold silver", query.Get(paramACRValues))
		assert.Equal(t, []string{"gold", "silver"}, request.State.RequiredACR)
	})

	t.Run("ShouldSplitRequiredACR", func(t *testing.T) {
		request, query := newAuthorizeTest(t, nil, nil).authorize(t, WithRequiredACR("gold silver", "tin"))

		assert.Equal(t, "gold silver tin", query.Get(paramACRValues))
		assert.Equal(t, []string{"gold", "silver", "tin"}, request.State.RequiredACR)
	})

	t.Run("ShouldResolveTheACRValues", func(t *testing.T) {
		testCases := []struct {
			name string

			opts     []AuthorizeOption
			expected []string
		}{
			{"ShouldPreferACRValuesAfter", []AuthorizeOption{WithRequiredACR("gold"), WithACRValues("bronze")}, []string{"bronze"}},
			{"ShouldPreferACRValuesBefore", []AuthorizeOption{WithACRValues("bronze"), WithRequiredACR("gold")}, []string{"bronze"}},
			{"ShouldPreferTheNamedParameter", []AuthorizeOption{WithRequiredACR("gold"), WithParameter(paramACRValues, "tin")}, []string{"tin"}},
			{"ShouldUseTheLastACRValues", []AuthorizeOption{WithACRValues("bronze"), WithParameter(paramACRValues, "tin"), WithRequiredACR("gold")}, []string{"tin"}},
			{"ShouldKeepRequiredACRWhenEmpty", []AuthorizeOption{WithRequiredACR("gold"), WithACRValues()}, nil},
			{"ShouldKeepRequiredACRWhenBlank", []AuthorizeOption{WithRequiredACR("gold"), WithParameter(paramACRValues, "")}, nil},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				request, query := newAuthorizeTest(t, nil, nil).authorize(t, tc.opts...)

				assert.Equal(t, tc.expected, query[paramACRValues])
				assert.Equal(t, []string{"gold"}, request.State.RequiredACR)
			})
		}
	})
}

func TestAuthorizePKCESupport(t *testing.T) {
	testCases := []struct {
		name      string
		have      any
		configure func(*Config)
		opts      []AuthorizeOption
		err       error
	}{
		{name: "ShouldAcceptAListWithS256", have: []string{"plain", challengeMethodS256}},
		{name: "ShouldRefuseNoList", err: ErrMetadataUnsupported},
		{name: "ShouldRefuseAnEmptyList", have: []string{}, err: ErrMetadataUnsupported},
		{name: "ShouldRefuseAListWithoutS256", have: []string{"plain"}, err: ErrMetadataUnsupported},
		{name: "ShouldRefuseAHybridFlowWithoutTheList", opts: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken)}, err: ErrMetadataUnsupported},
		{name: "ShouldAcceptAFlowWithoutACode", opts: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken)}},
		{name: "ShouldAcceptAConfiguredList", configure: func(c *Config) { c.Metadata.CodeChallengeMethodsSupported = []string{challengeMethodS256} }},
		{name: "ShouldAcceptNoListWhenItIsAllowed", configure: func(c *Config) { c.AllowUndeclaredPKCE = true }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, func(_ *testProvider, m map[string]any) {
				if tc.have != nil {
					m[metadataCodeChallengeMethodsSupported] = tc.have
				}
			}, func(c *Config) {
				c.AllowUndeclaredPKCE = false

				if tc.configure != nil {
					tc.configure(c)
				}
			})

			_, err := test.client.Authorize(t.Context(), testRedirectURI, tc.opts...)
			require.ErrorIs(t, err, tc.err)
		})
	}
}

func TestWithParameter(t *testing.T) {
	for _, name := range []string{
		paramClientAssertion, paramClientAssertionType, paramClientID, paramClientSecret, paramCodeChallenge,
		paramCodeChallengeMethod, paramDPoPJKT, paramNonce, paramRedirectURI, paramRequest, paramRequestURI, paramResponseType, paramScope,
		paramState,
	} {
		t.Run("ShouldRefuse_"+name, func(t *testing.T) {
			test := newAuthorizeTest(t, nil, nil)

			for _, value := range []string{"private-value", ""} {
				_, err := test.client.Authorize(t.Context(), testRedirectURI, WithParameter(name, value))

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.ErrorContains(t, err, name)
				assert.NotContains(t, err.Error(), "private")
			}
		})
	}

	t.Run("ShouldRefuseAnEmptyName", func(t *testing.T) {
		for _, value := range []string{"value", ""} {
			test := newAuthorizeTest(t, nil, nil)

			_, err := test.client.Authorize(t.Context(), testRedirectURI, WithParameter("", value))

			require.ErrorIs(t, err, ErrOptionInvalid)
		}
	})

	t.Run("ShouldSendNothingForAnEmptyValue", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, func(c *Config) { c.ResponseMode = ResponseModeFormPost })

		request, query := test.authorize(t,
			WithLoginHint("jane"), WithMaxAge(time.Minute), WithPrompt("login"),
			WithParameter(paramLoginHint, ""), WithParameter(paramMaxAge, ""), WithParameter(paramPrompt, ""),
			WithParameter(paramACRValues, ""), WithParameter(paramResource, ""), WithParameter(paramResponseMode, ""),
			WithParameter(paramUILocales, ""), WithParameter(paramDisplay, "page"), WithParameter(paramDisplay, ""),
		)

		expected := expectedQuery(request.State, ScopeOpenID)

		assert.Equal(t, expected, query)
		assert.Nil(t, request.State.MaxAge)
		assert.Equal(t, ResponseModeQuery, request.State.ResponseMode)
	})

	t.Run("ShouldActAsTheTypedOption", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)

		request, query := test.authorize(t,
			WithParameter(paramMaxAge, "60"),
			WithPrompt("consent"), WithParameter(paramPrompt, "login"),
			WithParameter(paramResponseMode, string(ResponseModeFormPost)),
			WithResources("urn:example:a"), WithParameter(paramResource, "urn:example:b"),
			WithParameter(paramLoginHint, "first"), WithLoginHint("second"),
			WithParameter(paramUILocales, "fr"),
		)

		require.NotNil(t, request.State.MaxAge)
		assert.Equal(t, int64(60), *request.State.MaxAge)
		assert.Equal(t, []string{"60"}, query[paramMaxAge])
		assert.Equal(t, []string{"login"}, query[paramPrompt])
		assert.Equal(t, []string{string(ResponseModeFormPost)}, query[paramResponseMode])
		assert.Equal(t, ResponseModeFormPost, request.State.ResponseMode)
		assert.Equal(t, []string{"urn:example:a", "urn:example:b"}, query[paramResource])
		assert.Equal(t, []string{"urn:example:a", "urn:example:b"}, request.State.Resources)
		assert.Equal(t, []string{"second"}, query[paramLoginHint])
		assert.Equal(t, []string{"fr"}, query[paramUILocales])
	})

	testCases := []struct {
		name string
		have string
	}{
		{name: paramMaxAge, have: "1.5"}, {name: paramResource, have: "private"}, {name: paramResponseMode, have: "private"},
	}

	for _, tc := range testCases {
		t.Run("ShouldValidate_"+tc.name, func(t *testing.T) {
			_, err := newAuthorizeTest(t, nil, nil).client.Authorize(t.Context(), testRedirectURI, WithParameter(tc.name, tc.have))

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.ErrorContains(t, err, tc.name)
			assert.NotContains(t, err.Error(), "private")
		})
	}

	for _, value := range []string{"-1", "+1", "2147483648", "private"} {
		t.Run("ShouldRefuseMaxAge_"+value, func(t *testing.T) {
			_, err := newAuthorizeTest(t, nil, nil).client.Authorize(t.Context(), testRedirectURI, WithParameter(paramMaxAge, value))

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.NotContains(t, err.Error(), value)
		})
	}
}

func TestAuthorizePAR(t *testing.T) {
	testCases := []struct {
		name string

		document  func(*testProvider, map[string]any)
		configure func(*Config)
		opts      []AuthorizeOption
	}{
		{name: "ShouldPushWithTheOption", opts: []AuthorizeOption{WithPAR()}},
		{name: "ShouldPushWhenConfigured", configure: func(c *Config) { c.RequirePAR = true }},
		{name: "ShouldPushWhenItIsMetadata", document: func(_ *testProvider, m map[string]any) { m[metadataRequirePushedAuthorizationRequests] = true }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, tc.document, tc.configure)

			request, query := test.authorize(t, tc.opts...)

			assert.Equal(t, url.Values{paramClientID: {"client"}, paramRequestURI: {"urn:example:a b&c"}}, query)
			require.Len(t, test.par.requests, 1)
			assert.Equal(t, expectedQuery(request.State, ScopeOpenID), test.par.requests[0].form)
		})
	}

	secretJWT, err := ClientSecretJWT(testAuthSecret, algHS256)
	require.NoError(t, err)

	t.Run("ShouldSendEachParameterOnce", func(t *testing.T) {
		testCases := []struct {
			name string

			auth  ClientAuth
			extra []string
		}{
			{name: "ShouldSendEachParameterOnceWithNone", auth: NoClientSecret()},
			{name: "ShouldSendEachParameterOnceWithBasic", auth: ClientSecretBasic(testSecret)},
			{name: "ShouldSendEachParameterOnceWithPost", auth: ClientSecretPost(testSecret), extra: []string{paramClientSecret}},
			{name: "ShouldSendEachParameterOnceWithTryBoth", auth: ClientSecretTryBoth(testSecret)},
			{name: "ShouldSendEachParameterOnceWithSecretJWT", auth: secretJWT, extra: []string{paramClientAssertion, paramClientAssertionType}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newAuthorizeTest(t, nil, func(c *Config) { c.Auth = tc.auth })

				request, _ := test.authorize(t, WithPAR(), WithResources("urn:example:a", "urn:example:b"))

				require.Len(t, test.par.requests, 1)
				form := test.par.requests[0].form

				for _, added := range tc.extra {
					assert.Len(t, form[added], 1, added)
					form.Del(added)
				}

				expected := expectedQuery(request.State, ScopeOpenID)
				expected[paramResource] = []string{"urn:example:a", "urn:example:b"}

				assert.Equal(t, expected, form)
			})
		}
	})

	t.Run("ShouldAcceptStatusOK", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)
		test.par.responses = []http.HandlerFunc{serveJSON(http.StatusOK, map[string]any{paramRequestURI: "urn:example:ok"})}

		_, query := test.authorize(t, WithPAR())

		assert.Equal(t, "urn:example:ok", query.Get(paramRequestURI))
	})

	t.Run("ShouldAcceptJSONAsPlainText", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)
		test.par.responses = []http.HandlerFunc{serveTyped("text/plain; charset=utf-8", `{"request_uri":"urn:example:text","expires_in":60}`)}

		_, query := test.authorize(t, WithPAR())

		assert.Equal(t, "urn:example:text", query.Get(paramRequestURI))
	})

	t.Run("ShouldReturnTheServerError", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)
		test.par.responses = []http.HandlerFunc{serveJSON(http.StatusBadRequest, map[string]any{paramError: errorInvalidRequest})}

		request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

		var serverError *ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, EndpointPAR, serverError.Endpoint)
		assert.Equal(t, http.StatusBadRequest, serverError.StatusCode)
		assert.Equal(t, errorInvalidRequest, serverError.Code)
		assert.Nil(t, request)
	})

	t.Run("ShouldRefuseAnotherStatus", func(t *testing.T) {
		testCases := []struct {
			name string

			respond http.HandlerFunc
			status  int
		}{
			{"ShouldRefuseStatusAccepted", serveJSON(http.StatusAccepted, map[string]any{paramRequestURI: "urn:example:a"}), http.StatusAccepted},
			{"ShouldRefuseAStatusFound", serveJSON(http.StatusFound, map[string]any{paramRequestURI: "urn:example:a"}), http.StatusFound},
			{"ShouldRefuseAnErrorMember", serveJSON(http.StatusOK, map[string]any{paramError: errorInvalidRequest, paramRequestURI: "urn:example:a"}), http.StatusOK},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newAuthorizeTest(t, nil, nil)
				test.par.responses = []http.HandlerFunc{tc.respond}

				request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

				var serverError *ServerError

				require.ErrorAs(t, err, &serverError)
				assert.Equal(t, tc.status, serverError.StatusCode)
				assert.Nil(t, request)
			})
		}
	})

	t.Run("ShouldRefuseAnInvalidResponse", func(t *testing.T) {
		testCases := []struct {
			name    string
			respond http.HandlerFunc
		}{
			{name: "ShouldRequireARequestURI", respond: serveJSON(http.StatusCreated, map[string]any{paramExpiresIn: 60})},
			{name: "ShouldRefuseAnEmptyRequestURI", respond: serveJSON(http.StatusCreated, map[string]any{paramRequestURI: ""})},
			{name: "ShouldRefuseANumericRequestURI", respond: serveJSON(http.StatusCreated, map[string]any{paramRequestURI: 1})},
			{name: "ShouldRefuseAnUnparsableBody", respond: serveTyped(contentTypeJSON, "private")},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newAuthorizeTest(t, nil, nil)
				test.par.responses = []http.HandlerFunc{tc.respond}

				request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

				require.ErrorIs(t, err, ErrResponseInvalid)
				assert.NotContains(t, err.Error(), "private")
				assert.Nil(t, request)
			})
		}
	})

	t.Run("ShouldKeepTheCauseOfAFailedRequest", func(t *testing.T) {
		failure := errors.New("no key")

		test := newAuthorizeTest(t, nil, func(c *Config) {
			c.Auth = authFunc(func(*AuthRequest) error { return failure })
		})

		request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

		require.ErrorIs(t, err, failure)
		assert.Nil(t, request)
	})

	t.Run("ShouldRequireTheEndpoint", func(t *testing.T) {
		test := newAuthorizeTest(t, func(_ *testProvider, m map[string]any) { delete(m, metadataPAREndpoint) }, nil)

		request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

		require.ErrorIs(t, err, ErrEndpointMissing)
		assert.Nil(t, request)
	})
}

type authorizeTest struct {
	client   *Client
	provider *testProvider
	par      *testEndpoint
}

func newAuthorizeTest(t *testing.T, document func(*testProvider, map[string]any), configure func(*Config)) authorizeTest {
	t.Helper()

	provider := newTestProvider(t)
	par := &testEndpoint{responses: []http.HandlerFunc{respondPushed}}

	metadata := provider.metadata()
	metadata[metadataPAREndpoint] = provider.URL + "/par"

	if document != nil {
		document(provider, metadata)
	}

	provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, metadata))
	provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, metadata))
	provider.handle("/par", par.ServeHTTP)

	config := provider.config()

	if configure != nil {
		configure(&config)
	}

	client, err := NewClient(config)
	require.NoError(t, err)

	return authorizeTest{client: client, provider: provider, par: par}
}

func (a authorizeTest) authorize(t *testing.T, opts ...AuthorizeOption) (*AuthorizationRequest, url.Values) {
	t.Helper()

	request, err := a.client.Authorize(t.Context(), testRedirectURI, opts...)
	require.NoError(t, err)

	return request, queryOf(t, request.URL)
}

func queryOf(t *testing.T, value string) url.Values {
	t.Helper()

	parsed, err := url.Parse(value)
	require.NoError(t, err)

	query, err := url.ParseQuery(parsed.RawQuery)
	require.NoError(t, err)

	return query
}

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func expectedQuery(state State, scope string) url.Values {
	query := url.Values{
		paramResponseType:        {responseTypeCode},
		paramClientID:            {"client"},
		paramRedirectURI:         {testRedirectURI},
		paramScope:               {scope},
		paramState:               {state.State},
		paramCodeChallenge:       {challengeOf(state.CodeVerifier)},
		paramCodeChallengeMethod: {challengeMethodS256},
	}

	if state.Nonce != "" {
		query.Set(paramNonce, state.Nonce)
	}

	return query
}
