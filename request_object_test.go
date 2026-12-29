// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestRequestObject(t *testing.T) {
	expectedHeader := map[string]any{"alg": algES256, "kid": "request-key", "typ": "oauth-authz-req+jwt"}

	random := func(openID bool) *bytes.Reader {
		if openID {
			return requestRandom()
		}

		return bytes.NewReader(slices.Concat(bytes.Repeat([]byte{'s'}, 32), bytes.Repeat([]byte{'v'}, 32), bytes.Repeat([]byte{'j'}, 32)))
	}

	testCases := []struct {
		name   string
		scopes []string
		scope  string
		pushed bool
		outer  []string
	}{
		{name: "ShouldSendByValueWithOpenID", scopes: []string{ScopeOpenID, "profile"}, scope: "openid profile", outer: []string{paramResponseType, paramScope}},
		{name: "ShouldSendByValueWithoutOpenID", scopes: []string{"profile"}, scope: "profile"},
		{name: "ShouldPushWithOpenID", scopes: []string{ScopeOpenID, "profile"}, scope: "openid profile", pushed: true},
		{name: "ShouldPushWithoutOpenID", scopes: []string{"profile"}, scope: "profile", pushed: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reader := random(tc.scopes[0] == ScopeOpenID)
			test := newRequestObjectTest(t, nil, func(c *Config) {
				c.Scopes = tc.scopes
				c.Rand = reader
			})

			var opts []AuthorizeOption
			if tc.pushed {
				opts = append(opts, WithPAR())
			}

			request, query := test.authorize(t, opts...)

			assert.Zero(t, reader.Len())

			sent := query

			if tc.pushed {
				assert.Equal(t, url.Values{paramClientID: {"client"}, paramRequestURI: {"urn:example:a b&c"}}, query)
				require.Len(t, test.par.requests, 1)
				sent = test.par.requests[0].form
			} else {
				assert.Empty(t, test.par.requests)
			}

			expected := url.Values{paramClientID: {"client"}, paramRequest: {sent.Get(paramRequest)}}
			if len(tc.outer) > 0 {
				expected[paramResponseType] = []string{responseTypeCode}
				expected[paramScope] = []string{tc.scope}
			}

			assert.Equal(t, expected, sent)

			header, claims := openRequestObject(t, sent.Get(paramRequest))
			assert.Equal(t, expectedHeader, header)
			assert.Equal(t, expectedClaims(test.provider.URL, request.State, tc.scope), claims)
			assert.NotContains(t, claims, ClaimSubject)
		})
	}

	secretJWT, err := ClientSecretJWT(testAuthSecret, algHS256)
	require.NoError(t, err)

	t.Run("ShouldPushOnlyTheAuthentication", func(t *testing.T) {
		testCases := []struct {
			name string

			auth  ClientAuth
			extra []string
		}{
			{name: "ShouldPushOnlyTheAuthenticationOfNone", auth: NoClientSecret()},
			{name: "ShouldPushOnlyTheAuthenticationOfPost", auth: ClientSecretPost(testSecret), extra: []string{paramClientSecret}},
			{name: "ShouldPushOnlyTheAuthenticationOfSecretJWT", auth: secretJWT, extra: []string{paramClientAssertion, paramClientAssertionType}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newRequestObjectTest(t, nil, func(c *Config) { c.Auth = tc.auth })

				test.authorize(t, WithPAR())

				require.Len(t, test.par.requests, 1)
				form := test.par.requests[0].form
				assert.ElementsMatch(t, append([]string{paramClientID, paramRequest}, tc.extra...), keysOf(form))
			})
		}
	})

	t.Run("ShouldHaveTheTypedParametersAsStrings", func(t *testing.T) {
		test := newRequestObjectTest(t, nil, func(c *Config) { c.Rand = requestRandom() })

		claims, request := claimsOf(t, test, WithMaxAge(5*time.Minute), WithRequiredACR("gold", "silver"), WithPrompt("login", "consent"),
			WithLoginHint("john"), WithUILocales("en"), WithResponseMode(ResponseModeFormPost), WithParameter(paramDisplay, "1"),
			WithParameter("extension", `{"a":1}`))

		expected := expectedClaims(test.provider.URL, request.State, ScopeOpenID)
		expected[paramMaxAge] = json.Number("300")
		expected[paramACRValues] = "gold silver"
		expected[paramPrompt] = "login consent"
		expected[paramLoginHint] = "john"
		expected[paramUILocales] = "en"
		expected[paramResponseMode] = string(ResponseModeFormPost)
		expected[paramDisplay] = "1"
		expected["extension"] = `{"a":1}`

		assert.Equal(t, expected, claims)
	})

	t.Run("ShouldHaveAMaxAgeOfZeroAsANumber", func(t *testing.T) {
		claims, _ := claimsOf(t, newRequestObjectTest(t, nil, nil), WithParameter(paramMaxAge, "000"))

		assert.Equal(t, json.Number("0"), claims[paramMaxAge])
	})

	t.Run("ShouldHaveOneResourceAsAString", func(t *testing.T) {
		claims, _ := claimsOf(t, newRequestObjectTest(t, nil, nil), WithResources("urn:example:a"))

		assert.Equal(t, "urn:example:a", claims[paramResource])
	})

	t.Run("ShouldHaveTwoResourcesAsAnArray", func(t *testing.T) {
		test := newRequestObjectTest(t, nil, nil)

		claims, _ := claimsOf(t, test, WithResources("urn:example:a", "urn:example:b"))

		assert.Equal(t, []any{"urn:example:a", "urn:example:b"}, claims[paramResource])
	})

	t.Run("ShouldEmbedTheJSONParameters", func(t *testing.T) {
		claims, _ := claimsOf(t, newRequestObjectTest(t, nil, nil),
			WithParameter(paramClaims, ` {"id_token": {"acr": {"essential": true}}, "big": 12345678901234567890} `),
			WithParameter(paramAuthorizationDetails, `[{"type":"payment","amount":"<1>"}]`))

		assert.Equal(t, map[string]any{
			paramIDToken: map[string]any{ClaimACR: map[string]any{"essential": true}},
			"big":        json.Number("12345678901234567890"),
		}, claims[paramClaims])
		assert.Equal(t, []any{map[string]any{"type": "payment", "amount": "<1>"}}, claims[paramAuthorizationDetails])
	})

	t.Run("ShouldNotSendEmptyJSONParameters", func(t *testing.T) {
		claims, _ := claimsOf(t, newRequestObjectTest(t, nil, nil), WithParameter(paramClaims, ""), WithParameter(paramAuthorizationDetails, ""))

		assert.NotContains(t, claims, paramClaims)
		assert.NotContains(t, claims, paramAuthorizationDetails)
	})

	for _, name := range []string{paramClaims, paramAuthorizationDetails} {
		testCases := []struct {
			name string
			have string
		}{
			{name: "Truncated", have: `{"private":`},
			{name: "Text", have: "private"},
			{name: "TwoValues", have: `{} {"private":1}`},
			{name: "Repeated", have: `{"private":1,"private":2}`},
		}

		for _, tc := range testCases {
			t.Run("ShouldRefuseInvalid_"+name+"_"+tc.name, func(t *testing.T) {
				test := newRequestObjectTest(t, nil, nil)

				request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR(), WithParameter(name, tc.have))

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.Contains(t, err.Error(), name)
				assert.NotContains(t, err.Error(), "private")
				assert.Nil(t, request)
				assert.Empty(t, test.par.requests)
				assert.Zero(t, test.provider.calls.Load())
			})
		}

		t.Run("ShouldRefuseInvalidWithoutRequestObjects_"+name, func(t *testing.T) {
			_, err := newAuthorizeTest(t, nil, nil).client.Authorize(t.Context(), testRedirectURI, WithParameter(name, `{"a":`))

			require.ErrorIs(t, err, ErrOptionInvalid)
		})
	}

	for _, name := range []string{paramIssuer, ClaimSubject, claimAudience, claimExpiry, claimNotBefore, claimIssuedAt, claimID} {
		testCases := []struct {
			name string
			have string
		}{{name: "Value", have: "private"}, {name: "Empty", have: ""}}

		for _, tc := range testCases {
			t.Run("ShouldRefuseTheParameter_"+name+"_"+tc.name, func(t *testing.T) {
				test := newRequestObjectTest(t, nil, nil)

				request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR(), WithParameter(name, tc.have))

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.Contains(t, err.Error(), name)
				assert.Nil(t, request)
				assert.Empty(t, test.par.requests)
			})
		}

		t.Run("ShouldAllowTheParameterWithoutRequestObjects_"+name, func(t *testing.T) {
			_, query := newAuthorizeTest(t, nil, nil).authorize(t, WithParameter(name, "value"))

			assert.Equal(t, "value", query.Get(name))
		})
	}

	t.Run("ShouldExpireWithTheState", func(t *testing.T) {
		testCases := []struct {
			name string

			lifetime time.Duration
			expected time.Duration
		}{
			{name: "ShouldExpireWithAShortState", lifetime: time.Minute, expected: time.Minute},
			{name: "ShouldExpireWithAStateOfAnHour", lifetime: time.Hour, expected: time.Hour},
			{name: "ShouldExpireWithinAnHourOfALongState", lifetime: 24 * time.Hour, expected: time.Hour},
			{name: "ShouldExpireWithTheDefaultStateExpiry", expected: 10 * time.Minute},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				claims, request := claimsOf(t, newRequestObjectTest(t, nil, func(c *Config) { c.StateLifetime = tc.lifetime }))

				assert.Equal(t, numeric(testNow), claims[claimIssuedAt])
				assert.Equal(t, numeric(testNow), claims[claimNotBefore])
				assert.Equal(t, numeric(testNow.Add(tc.expected)), claims[claimExpiry])

				if tc.lifetime > 0 {
					assert.Equal(t, testNow.Add(tc.lifetime), request.State.ExpiresAt)
				}
			})
		}
	})

	endpointQuery := func(p *testProvider, m map[string]any) {
		m[metadataAuthorizationEndpoint] = p.URL + "/authorize?tenant=a&tenant=b&client_id=other&state=fixed&scope=fixed" +
			"&request=old&request_uri=old&response_mode=fragment"
	}

	t.Run("ShouldKeepTheEndpointQueryOutside", func(t *testing.T) {
		test := newRequestObjectTest(t, endpointQuery, nil)

		_, query := test.authorize(t)

		assert.Equal(t, url.Values{
			"tenant": {"a", "b"}, paramState: {"fixed"}, paramClientID: {"client"}, paramRequest: {query.Get(paramRequest)},
			paramResponseType: {responseTypeCode}, paramScope: {ScopeOpenID},
		}, query)

		_, claims := openRequestObject(t, query.Get(paramRequest))
		assert.NotContains(t, claims, "tenant")
		assert.NotEqual(t, "fixed", claims[paramState])
	})

	t.Run("ShouldKeepTheEndpointQueryOutsideWhenPushed", func(t *testing.T) {
		test := newRequestObjectTest(t, endpointQuery, nil)

		_, query := test.authorize(t, WithPAR(), WithResponseMode(ResponseModeFormPost))

		assert.Equal(t, url.Values{
			"tenant": {"a", "b"}, paramState: {"fixed"}, paramScope: {"fixed"}, paramClientID: {"client"},
			paramRequestURI: {"urn:example:a b&c"},
		}, query)
		require.Len(t, test.par.requests, 1)
		assert.ElementsMatch(t, []string{paramClientID, paramRequest}, keysOf(test.par.requests[0].form))
	})

	t.Run("ShouldHaveTheSameStateAsWithoutAnObject", func(t *testing.T) {
		configure := func(c *Config) { c.Rand = requestRandom() }
		opts := []AuthorizeOption{WithMaxAge(time.Minute), WithResources("urn:example:a"), WithRequiredACR("gold")}

		plain, _ := newAuthorizeTest(t, nil, configure).authorize(t, opts...)
		signed, _ := newRequestObjectTest(t, nil, configure).authorize(t, opts...)

		expected := plain.State
		expected.Issuer = signed.State.Issuer

		assert.Equal(t, expected, signed.State)
	})

	t.Run("ShouldReturnTheFailureOfTheRandomSource", func(t *testing.T) {
		test := newRequestObjectTest(t, nil, func(c *Config) { c.Rand = bytes.NewReader(make([]byte, 96)) })

		request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

		require.ErrorContains(t, err, "request object")
		assert.Nil(t, request)
		assert.Empty(t, test.par.requests)
	})
}

func TestRequestObjectText(t *testing.T) {
	const invalid = "private\xff"

	testCases := []struct {
		name string

		configure func(*Config)
		redirect  string
		opts      []AuthorizeOption
	}{
		{name: "RedirectURI", redirect: "https://client.example.com/" + invalid},
		{name: "Value", opts: []AuthorizeOption{WithParameter("extension", invalid)}},
		{name: "Name", opts: []AuthorizeOption{WithParameter(invalid, "value")}},
		{name: "NameAlone", opts: []AuthorizeOption{WithParameter(invalid, "")}},
		{name: "LoginHint", opts: []AuthorizeOption{WithLoginHint(invalid)}},
		{name: "Prompt", opts: []AuthorizeOption{WithPrompt(invalid)}},
		{name: "UILocales", opts: []AuthorizeOption{WithUILocales(invalid)}},
		{name: "ACRValues", opts: []AuthorizeOption{WithACRValues(invalid)}},
		{name: "RequiredACR", opts: []AuthorizeOption{WithRequiredACR(invalid)}},
		{name: "UnsentACR", opts: []AuthorizeOption{WithRequiredACR(invalid), WithACRValues("gold")}},
		{name: "Scope", opts: []AuthorizeOption{WithScopes(ScopeOpenID, invalid)}},
		{name: "ConfigScope", configure: func(c *Config) { c.Scopes = []string{ScopeOpenID, invalid} }},
		{name: "Resource", opts: []AuthorizeOption{WithResources("urn:" + invalid)}},
		{name: "Claims", opts: []AuthorizeOption{WithParameter(paramClaims, `{"a":"`+invalid+`"}`)}},
		{name: "SecondResource", opts: []AuthorizeOption{WithResources("urn:a", "urn:"+invalid)}},
	}

	for _, tc := range testCases {
		t.Run("ShouldRefuseInvalidUTF8_"+tc.name, func(t *testing.T) {
			test := newRequestObjectTest(t, nil, tc.configure)

			redirect := cmp.Or(tc.redirect, testRedirectURI)

			request, err := test.client.Authorize(t.Context(), redirect, append(tc.opts, WithPAR())...)

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.NotContains(t, err.Error(), "private")
			assert.Nil(t, request)
			assert.Zero(t, test.provider.calls.Load(), "nothing is loaded")
		})
	}

	t.Run("ShouldSendInvalidUTF8WithoutRequestObjects", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)

		request, err := test.client.Authorize(t.Context(), "https://client.example.com/"+invalid,
			WithLoginHint(invalid), WithParameter(invalid, invalid), WithResources("urn:"+invalid))
		require.NoError(t, err)

		query := queryOf(t, request.URL)
		assert.Equal(t, invalid, query.Get(paramLoginHint))
		assert.Equal(t, invalid, query.Get(invalid))
		assert.Equal(t, "urn:"+invalid, query.Get(paramResource))
	})

	t.Run("ShouldNotQuoteInvalidText", func(t *testing.T) {
		testCases := []struct {
			name       string
			parameters url.Values
		}{
			{name: "Value", parameters: url.Values{paramLoginHint: {invalid}}},
			{name: "Name", parameters: url.Values{invalid: {"value"}}},
			{name: "Resource", parameters: url.Values{paramResource: {"urn:a", invalid}}},
			{name: "JSON", parameters: url.Values{paramClaims: {"private"}}},
		}

		for _, tc := range testCases {
			t.Run("ShouldNotQuoteWhatCannotBeEncoded_"+tc.name, func(t *testing.T) {
				client := newRequestObjectTest(t, nil, nil).client

				object, err := client.newRequestObject(State{}, tc.parameters, nil)

				require.Error(t, err)
				assert.NotContains(t, err.Error(), "private")
				assert.NotContains(t, err.Error(), "'p'")
				assert.Empty(t, object)
			})
		}
	})

	reserved := slices.Concat([]string{paramIssuer, ClaimSubject, claimAudience, claimExpiry, claimNotBefore, claimIssuedAt, claimID}, reservedParameters)

	for _, name := range reserved {
		testCases := []struct {
			name    string
			variant string
		}{
			{name: "Upper", variant: strings.ToUpper(name)},
			{name: "Title", variant: strings.ToUpper(name[:1]) + name[1:]},
		}

		for _, tc := range testCases {
			t.Run("ShouldRefuseAnotherCase_"+name+"_"+tc.name, func(t *testing.T) {
				test := newRequestObjectTest(t, nil, nil)

				request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR(), WithParameter(tc.variant, "private"))

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.Contains(t, err.Error(), name)
				assert.NotContains(t, err.Error(), "private")
				assert.Nil(t, request)
				assert.Zero(t, test.provider.calls.Load())
			})

			t.Run("ShouldAllowAnotherCaseWithoutRequestObjects_"+name+"_"+tc.name, func(t *testing.T) {
				_, query := newAuthorizeTest(t, nil, nil).authorize(t, WithParameter(tc.variant, "value"))

				assert.Equal(t, "value", query.Get(tc.variant))
			})
		}
	}

	t.Run("ShouldRefuseAnInvalidMember", func(t *testing.T) {
		testCases := []struct {
			name             string
			parameter, value string
		}{
			{"ClaimsArray", paramClaims, `[{}]`},
			{"ClaimsString", paramClaims, `"private"`},
			{"ClaimsNumber", paramClaims, `1`},
			{"ClaimsNull", paramClaims, `null`},
			{"AuthorizationDetailsObject", paramAuthorizationDetails, `{"type":"private"}`},
			{"AuthorizationDetailsString", paramAuthorizationDetails, ` "private"`},
			{"AuthorizationDetailsNull", paramAuthorizationDetails, `null`},
		}

		for _, tc := range testCases {
			t.Run("ShouldRefuseTheJSON_"+tc.name, func(t *testing.T) {
				test := newRequestObjectTest(t, nil, nil)

				request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR(), WithParameter(tc.parameter, tc.value))

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.Contains(t, err.Error(), tc.parameter)
				assert.NotContains(t, err.Error(), "private")
				assert.Nil(t, request)
				assert.Zero(t, test.provider.calls.Load())
			})

			t.Run("ShouldRefuseTheJSONWithoutRequestObjects_"+tc.name, func(t *testing.T) {
				_, err := newAuthorizeTest(t, nil, nil).client.Authorize(t.Context(), testRedirectURI, WithParameter(tc.parameter, tc.value))

				require.ErrorIs(t, err, ErrOptionInvalid)
			})
		}
	})

	t.Run("ShouldSayThatAKeyWasNotFound", func(t *testing.T) {
		assert.Equal(t, "the key of the authorization server was not found", ErrKeyNotFound.Error())
	})
}

func TestRequestObjectEncryption(t *testing.T) {
	keys := newDecryptionKeys(t)

	private := func(alg string) any {
		if strings.HasPrefix(alg, "RSA") {
			return keys.rsa
		}

		return keys.ecdsa
	}

	for _, alg := range testEncryptionAlgs {
		for _, enc := range testEncryptionEncs {
			t.Run("ShouldSignThenEncrypt_"+alg+"_"+enc, func(t *testing.T) {
				test := newRequestObjectTest(t, nil, nil, WithRequestEncryption(Encryption{Alg: KeyManagementAlg(alg), Enc: ContentEncryptionAlg(enc)}))
				serveKeys(test, jose.JSONWebKey{Key: keys.public(alg), KeyID: "server", Use: "enc"})

				_, query := test.authorize(t)

				header, inner := decryptRequestObject(t, query.Get(paramRequest), alg, enc, private(alg))
				assert.Equal(t, "server", header.KeyID)
				assert.Equal(t, "JWT", header.ExtraHeaders["cty"])

				_, claims := openRequestObject(t, inner)
				assert.Equal(t, query.Get(paramScope), claims[paramScope])
				assert.ElementsMatch(t, []string{paramClientID, paramRequest, paramResponseType, paramScope}, keysOf(query))
			})
		}
	}

	t.Run("ShouldPushAnEncryptedObjectWithTheDefaultContentEncryption", func(t *testing.T) {
		test := newRequestObjectTest(t, nil, func(c *Config) { c.Scopes = []string{"profile"} }, WithRequestEncryption(Encryption{Alg: algECDHES}))
		serveKeys(test, jose.JSONWebKey{Key: keys.ecdsa.Public()})

		test.authorize(t, WithPAR())

		require.Len(t, test.par.requests, 1)
		form := test.par.requests[0].form
		assert.ElementsMatch(t, []string{paramClientID, paramRequest}, keysOf(form))

		header, inner := decryptRequestObject(t, form.Get(paramRequest), algECDHES, encA128CBCHS256, keys.ecdsa)
		assert.Empty(t, header.KeyID)

		_, claims := openRequestObject(t, inner)
		assert.Equal(t, "profile", claims[paramScope])
	})

	short := &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), 511, 1), E: 65537}

	unfit := []jose.JSONWebKey{
		{Key: keys.otherRSA.Public(), KeyID: "signature", Use: "sig"},
		{Key: keys.otherRSA.Public(), KeyID: "algorithm", Algorithm: algRSAOAEP},
		{Key: keys.otherRSA.Public(), KeyID: "operations", KeyOps: []string{"verify"}},
		{Key: keys.otherECDSA.Public(), KeyID: "type"},
		{Key: keys.otherRSA, KeyID: "private"},
		{Key: []byte("0123456789012345678901234567890123456789"), KeyID: "symmetric"},
		{Key: (*rsa.PublicKey)(nil), KeyID: "nil"},
		{Key: &rsa.PublicKey{N: keys.otherRSA.N}, KeyID: "exponent"},
		{Key: short, KeyID: "short"},
		{KeyID: "empty"},
	}

	for _, key := range unfit {
		t.Run("ShouldSkipTheKey_"+key.KeyID, func(t *testing.T) {
			test := newRequestObjectTest(t, nil, nil, WithRequestEncryption(Encryption{Alg: algRSAOAEP256}))
			serveJSONKeys(test, key, jose.JSONWebKey{Key: keys.rsa.Public(), KeyID: "first", Algorithm: algRSAOAEP256},
				jose.JSONWebKey{Key: keys.otherRSA.Public(), KeyID: "second"})

			_, query := test.authorize(t)

			header, _ := decryptRequestObject(t, query.Get(paramRequest), algRSAOAEP256, encA128CBCHS256, keys.rsa)
			assert.Equal(t, "first", header.KeyID)
		})
	}

	keySets := func(asked *[]bool, sets ...*jose.JSONWebKeySet) KeySource {
		return keySourceFunc(func(_ context.Context, _ string, fresh bool) (*jose.JSONWebKeySet, error) {
			*asked = append(*asked, fresh)

			return sets[min(len(*asked), len(sets))-1], nil
		})
	}

	fitting := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.rsa.Public(), KeyID: "new"}}}

	testCases := []struct {
		name string
		sets []*jose.JSONWebKeySet
	}{
		{name: "ShouldAskAgainWhenNoneFits", sets: []*jose.JSONWebKeySet{{Keys: unfit}, fitting}},
		{name: "ShouldAskAgainWithoutASet", sets: []*jose.JSONWebKeySet{nil, fitting}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var asked []bool

			test := newRequestObjectTest(t, nil, func(c *Config) { c.Keys = keySets(&asked, tc.sets...) }, WithRequestEncryption(Encryption{Alg: algRSAOAEP256}))

			_, query := test.authorize(t)

			header, _ := decryptRequestObject(t, query.Get(paramRequest), algRSAOAEP256, encA128CBCHS256, keys.rsa)
			assert.Equal(t, "new", header.KeyID)
			assert.Equal(t, []bool{false, true}, asked)
		})
	}

	t.Run("ShouldRefuseWithoutAKeyAfterAskingAgain", func(t *testing.T) {
		var asked []bool

		test := newRequestObjectTest(t, nil, func(c *Config) { c.Keys = keySets(&asked, &jose.JSONWebKeySet{Keys: unfit}) },
			WithRequestEncryption(Encryption{Alg: algRSAOAEP256}))

		request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR(), WithLoginHint("private"))

		require.ErrorIs(t, err, ErrKeyNotFound)
		assert.NotContains(t, err.Error(), "private")
		assert.Nil(t, request)
		assert.Equal(t, []bool{false, true}, asked)
		assert.Empty(t, test.par.requests)
	})

	errSource := errors.New("the key source is down")

	t.Run("ShouldReturnTheFailureOfTheKeys", func(t *testing.T) {
		testCases := []struct {
			name string

			document  func(*testProvider, map[string]any)
			configure func(*Config)
			err       error
		}{
			{name: "ShouldReturnTheFailureOfTheKeySource",
				configure: func(c *Config) {
					c.Keys = keySourceFunc(func(context.Context, string, bool) (*jose.JSONWebKeySet, error) { return nil, errSource })
				},
				err: ErrKeysUnavailable,
			},
			{name: "ShouldReturnTheFailureToFetchTheKeys", err: ErrKeysUnavailable},
			{name: "ShouldRequireAKeySetWithoutOpenID",
				document:  func(_ *testProvider, m map[string]any) { delete(m, metadataJWKSURI) },
				configure: func(c *Config) { c.Scopes = []string{"profile"} },
				err:       ErrEndpointMissing,
			},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newRequestObjectTest(t, tc.document, tc.configure, WithRequestEncryption(Encryption{Alg: algRSAOAEP}))

				request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, request)
				assert.Empty(t, test.par.requests)
			})
		}
	})

	t.Run("ShouldNotAskForANewDPoPKeyWithoutTheKeyOfTheServer", func(t *testing.T) {
		login, _ := testDPoPKeys(t)

		testCases := []struct {
			name string

			set *jose.JSONWebKeySet
			err error
		}{
			{name: "Unavailable", err: errSource},
			{name: "Unfit", set: &jose.JSONWebKeySet{Keys: unfit}},
			{name: "Fitting", set: fitting},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				var order []string

				store := newTestDPoPStore(login)
				test := newRequestObjectTest(t, nil, func(c *Config) {
					c.DPoP = store
					c.Keys = keySourceFunc(func(context.Context, string, bool) (*jose.JSONWebKeySet, error) {
						order = append(order, store.calls()...)

						return tc.set, tc.err
					})
				}, WithRequestEncryption(Encryption{Alg: algRSAOAEP256}))

				_, err := test.client.Authorize(t.Context(), testRedirectURI)

				assert.Empty(t, order)

				if tc.name == "Fitting" {
					require.NoError(t, err)
					assert.Equal(t, []string{askedForNew}, store.calls())

					return
				}

				require.Error(t, err)
				assert.Empty(t, store.calls())
			})
		}
	})

	t.Run("ShouldNotAskForKeysWithoutEncryption", func(t *testing.T) {
		test := newRequestObjectTest(t, func(_ *testProvider, m map[string]any) { delete(m, metadataJWKSURI) }, func(c *Config) { c.Scopes = []string{"profile"} })

		test.authorize(t)

		assert.Equal(t, int64(1), test.provider.calls.Load())
	})
}

func TestRequestObjectMetadata(t *testing.T) {
	keys := newDecryptionKeys(t)
	encryption := WithRequestEncryption(Encryption{Alg: algRSAOAEP, Enc: encA256GCM})
	members := func(values map[string]any) func(*testProvider, map[string]any) {
		return func(_ *testProvider, m map[string]any) {
			maps.Copy(m, values)
		}
	}

	testCases := []struct {
		name string

		members map[string]any
		plain   bool
		config  func(*Config)
		err     error
		message string
	}{
		{name: "ShouldAcceptAdvertisedAlgorithms", members: map[string]any{
			metadataRequireSignedRequestObject:                true,
			metadataRequestObjectSigningAlgValuesSupported:    []string{algRS256, algES256},
			metadataRequestObjectEncryptionAlgValuesSupported: []string{algRSAOAEP},
			metadataRequestObjectEncryptionEncValuesSupported: []string{encA256GCM},
		}},
		{name: "ShouldAcceptEmptyLists", members: map[string]any{
			metadataRequestObjectSigningAlgValuesSupported:    []string{},
			metadataRequestObjectEncryptionAlgValuesSupported: []string{},
			metadataRequestObjectEncryptionEncValuesSupported: []string{},
		}},
		{name: "ShouldRefuseTheSigningAlgorithm",
			members: map[string]any{metadataRequestObjectSigningAlgValuesSupported: []string{algRS256}},
			err:     ErrMetadataUnsupported, message: "signing",
		},
		{name: "ShouldRefuseTheEncryptionAlg",
			members: map[string]any{metadataRequestObjectEncryptionAlgValuesSupported: []string{algRSAOAEP256}},
			err:     ErrMetadataUnsupported, message: "encryption",
		},
		{name: "ShouldRefuseTheEncryptionEnc",
			members: map[string]any{metadataRequestObjectEncryptionEncValuesSupported: []string{encA128GCM}},
			err:     ErrMetadataUnsupported, message: "encryption",
		},
		{name: "ShouldRequireRequestObjects",
			members: map[string]any{metadataRequireSignedRequestObject: true}, plain: true,
			err: ErrMetadataUnsupported, message: "request object",
		},
		{name: "ShouldRequireRequestObjectsOfTheConfiguredMetadata",
			plain: true, config: func(c *Config) { c.Metadata.RequireSignedRequestObject = new(true) },
			err: ErrMetadataUnsupported, message: "request object",
		},
		{name: "ShouldUseTheConfiguredLists",
			config: func(c *Config) { c.Metadata.RequestObjectSigningAlgValuesSupported = []string{algPS256} },
			err:    ErrMetadataUnsupported, message: "signing",
		},
		{name: "ShouldUseTheConfiguredEncryptionAlgList",
			config: func(c *Config) { c.Metadata.RequestObjectEncryptionAlgValuesSupported = []string{algECDHES} },
			err:    ErrMetadataUnsupported, message: "encryption",
		},
		{name: "ShouldUseTheConfiguredEncryptionEncList",
			config: func(c *Config) { c.Metadata.RequestObjectEncryptionEncValuesSupported = []string{encA128GCM} },
			err:    ErrMetadataUnsupported, message: "encryption",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var test authorizeTest

			if tc.plain {
				test = newAuthorizeTest(t, members(tc.members), tc.config)
			} else {
				test = newRequestObjectTest(t, members(tc.members), tc.config, encryption)
				serveKeys(test, jose.JSONWebKey{Key: keys.rsa.Public()})
			}

			_, err := test.client.Resolve(t.Context())
			require.NoError(t, err)

			calls := test.provider.calls.Load()

			request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR())

			if tc.err == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tc.err)
			assert.Contains(t, err.Error(), tc.message)
			assert.Nil(t, request)
			assert.Equal(t, calls, test.provider.calls.Load(), "nothing is asked of the server")
		})
	}

	t.Run("ShouldReturnACopy", func(t *testing.T) {
		test := newAuthorizeTest(t, members(map[string]any{
			metadataRequireSignedRequestObject:                true,
			metadataRequestObjectSigningAlgValuesSupported:    []string{algES256},
			metadataRequestObjectEncryptionAlgValuesSupported: []string{algECDHES},
			metadataRequestObjectEncryptionEncValuesSupported: []string{encA128GCM},
		}), nil)

		first, err := test.client.Resolve(t.Context())
		require.NoError(t, err)
		assert.Equal(t, new(true), first.RequireSignedRequestObject)

		for _, list := range [][]string{
			first.RequestObjectSigningAlgValuesSupported,
			first.RequestObjectEncryptionAlgValuesSupported,
			first.RequestObjectEncryptionEncValuesSupported,
		} {
			require.Len(t, list, 1)
			list[0] = "changed"
		}

		second, err := test.client.Resolve(t.Context())
		require.NoError(t, err)
		assert.Equal(t, []string{algES256}, second.RequestObjectSigningAlgValuesSupported)
		assert.Equal(t, []string{algECDHES}, second.RequestObjectEncryptionAlgValuesSupported)
		assert.Equal(t, []string{encA128GCM}, second.RequestObjectEncryptionEncValuesSupported)
	})
}

func TestRequestObjectReference(t *testing.T) {
	failure := errors.New("the store is full")

	testCases := []struct {
		name      string
		scopes    []string
		supported any
		opts      []AuthorizeOption
		config    func(*Config)
		url       string
		publish   error
		expected  url.Values
		err       error
	}{
		{name: "ShouldSendTheURL", scopes: []string{ScopeOpenID, "email"}, expected: url.Values{
			paramClientID: {testClientID}, paramRequestURI: {testRequestURI}, paramResponseType: {responseTypeCode}, paramScope: {"openid email"},
		}},
		{name: "ShouldSendOnlyTheURLWithoutOpenID", scopes: []string{"email"}, expected: url.Values{paramClientID: {testClientID}, paramRequestURI: {testRequestURI}}},
		{name: "ShouldSendTheURLWhenItIsSupported", scopes: []string{"email"}, supported: true, expected: url.Values{paramClientID: {testClientID}, paramRequestURI: {testRequestURI}}},
		{name: "ShouldPushTheObject", supported: false, opts: []AuthorizeOption{WithPAR()}},
		{name: "ShouldAcceptALoopbackURLWhenAllowed", scopes: []string{"email"}, url: "http://localhost/request", config: func(c *Config) { c.AllowInsecureLoopback = true },
			expected: url.Values{paramClientID: {testClientID}, paramRequestURI: {"http://localhost/request"}}},
		{name: "ShouldRefuseAServerWithoutSupport", supported: false, err: ErrMetadataUnsupported},
		{name: "ShouldRefuseAnInsecureURL", url: "http://app.example.com/request", err: ErrURLInsecure},
		{name: "ShouldRefuseNoURL", url: "-", err: ErrURLInsecure},
		{name: "ShouldReturnTheErrorOfTheApplication", publish: failure, err: failure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			type key struct{}

			var (
				objects []string
				until   time.Time
			)

			publish := func(ctx context.Context, object string, expires time.Time) (string, error) {
				assert.Equal(t, "value", ctx.Value(key{}))

				objects, until = append(objects, object), expires

				return strings.TrimPrefix(cmp.Or(tc.url, testRequestURI), "-"), tc.publish
			}

			test := newRequestObjectTest(t, func(_ *testProvider, document map[string]any) {
				if tc.supported != nil {
					document["request_uri_parameter_supported"] = tc.supported
				}
			}, func(c *Config) {
				if tc.scopes != nil {
					c.Scopes = tc.scopes
				}

				if tc.config != nil {
					tc.config(c)
				}
			}, WithRequestReference(publish))

			request, err := test.client.Authorize(context.WithValue(t.Context(), key{}, "value"), testRedirectURI, tc.opts...)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)

			if len(tc.opts) > 0 {
				assert.Empty(t, objects)
				require.Len(t, test.par.requests, 1)
				assert.NotEmpty(t, test.par.requests[0].form.Get(paramRequest))
				assert.Empty(t, test.par.requests[0].form.Get(paramRequestURI))

				return
			}

			location, err := url.Parse(request.URL)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, location.Query())

			require.Len(t, objects, 1)

			_, claims := openRequestObject(t, objects[0])
			assert.Equal(t, request.State.State, claims[paramState])
			assert.Equal(t, numeric(until), claims[claimExpiry])
		})
	}
}

func TestUnsignedRequestObjects(t *testing.T) {
	requests, err := NewUnsignedRequestObjects()
	require.NoError(t, err)

	testCases := []struct {
		name    string
		members map[string]any
		err     error
	}{
		{name: "ShouldSendIt"},
		{name: "ShouldSendItWhenItIsAdvertised", members: map[string]any{metadataRequestObjectSigningAlgValuesSupported: []string{algES256, algNone}}},
		{name: "ShouldRefuseWhenItIsNotAdvertised", members: map[string]any{metadataRequestObjectSigningAlgValuesSupported: []string{algES256}}, err: ErrMetadataUnsupported},
		{name: "ShouldRefuseWhenASignatureIsRequired", members: map[string]any{metadataRequireSignedRequestObject: true}, err: ErrMetadataUnsupported},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, func(_ *testProvider, document map[string]any) { maps.Copy(document, tc.members) },
				func(c *Config) { c.RequestObjects, c.Rand = requests, requestRandom() })

			request, err := test.client.Authorize(t.Context(), testRedirectURI)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)

			location, err := url.Parse(request.URL)
			require.NoError(t, err)

			parts := strings.Split(location.Query().Get(paramRequest), ".")
			require.Len(t, parts, 3)
			assert.Empty(t, parts[2])
			assert.Equal(t, map[string]any{"alg": "none", "typ": "oauth-authz-req+jwt"}, decodeObject(t, mustDecode(t, parts[0])))
			assert.Equal(t, expectedClaims(test.provider.URL, request.State, ScopeOpenID), decodeObject(t, mustDecode(t, parts[1])))
		})
	}
}

func TestUnsignedRequestObjectsShouldBeRefused(t *testing.T) {
	_, err := NewUnsignedRequestObjects(WithRequestEncryption(Encryption{Alg: KeyManagementAlgRSAOAEP256}))
	require.ErrorIs(t, err, ErrConfigInvalid)

	requests, err := NewUnsignedRequestObjects()
	require.NoError(t, err)

	for _, option := range []ClientOption{WithRequireFAPI1Advanced(), WithRequireFAPI2()} {
		_, err = NewClient(Config{Issuer: "https://idp.example.com", ClientID: testClientID, Auth: NoClientSecret(), RequestObjects: requests}, option)
		require.ErrorIs(t, err, ErrConfigInvalid)
		assert.ErrorContains(t, err, "every signing algorithm must be")
	}
}

func TestNewRequestObjects(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name string

		key  any
		alg  SigningAlg
		opts []RequestObjectOption
	}{
		{name: "ShouldRefuseHS256", key: []byte(testAuthSecret), alg: algHS256},
		{name: "ShouldRefuseHS384", key: []byte(testAuthSecret), alg: algHS384},
		{name: "ShouldRefuseHS512", key: []byte(testAuthSecret), alg: algHS512},
		{name: "ShouldRefuseNone", key: keys.ecdsa, alg: algNone},
		{name: "ShouldRefuseNoAlgorithm", key: keys.ecdsa},
		{name: "ShouldRefuseAnotherCurve", key: keys.ecdsa, alg: algES384},
		{name: "ShouldRefuseAnotherKeyType", key: keys.rsa, alg: algES256},
		{name: "ShouldRefuseAPublicKey", key: keys.ecdsa.Public(), alg: algES256},
		{name: "ShouldRefuseNoKey", alg: algES256},
		{name: "ShouldRefuseRSA1v15", key: keys.ecdsa, alg: algES256, opts: []RequestObjectOption{WithRequestEncryption(Encryption{Alg: algRSA15})}},
		{name: "ShouldRefuseDirectEncryption", key: keys.ecdsa, alg: algES256, opts: []RequestObjectOption{WithRequestEncryption(Encryption{Alg: "dir"})}},
		{name: "ShouldRefuseAES", key: keys.ecdsa, alg: algES256, opts: []RequestObjectOption{WithRequestEncryption(Encryption{Alg: "A256KW"})}},
		{name: "ShouldRefuseAESGCM", key: keys.ecdsa, alg: algES256, opts: []RequestObjectOption{WithRequestEncryption(Encryption{Alg: "A256GCMKW"})}},
		{name: "ShouldRefusePBES2", key: keys.ecdsa, alg: algES256, opts: []RequestObjectOption{WithRequestEncryption(Encryption{Alg: "PBES2-HS256+A128KW"})}},
		{name: "ShouldRefuseAnUnknownEnc", key: keys.ecdsa, alg: algES256, opts: []RequestObjectOption{WithRequestEncryption(Encryption{Alg: algECDHES, Enc: "A64GCM"})}},
		{name: "ShouldRefuseAnEncWithoutAlg", key: keys.ecdsa, alg: algES256, opts: []RequestObjectOption{WithRequestEncryption(Encryption{Enc: encA128GCM})}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			requests, err := NewRequestObjects(tc.key, tc.alg, "kid", tc.opts...)

			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Nil(t, requests)

			if len(tc.opts) == 0 {
				_, err = PrivateKeyJWT(tc.key, tc.alg, "kid")
				require.ErrorIs(t, err, ErrConfigInvalid)
			}
		})
	}

	t.Run("ShouldSign", func(t *testing.T) {
		testCases := []struct {
			name string

			key any
			alg SigningAlg
		}{
			{name: "ShouldSignWithRS256", key: keys.rsa, alg: algRS256},
			{name: "ShouldSignWithPS256", key: keys.rsa, alg: algPS256},
			{name: "ShouldSignWithEdDSA", key: keys.ed25519, alg: algEdDSA},
			{name: "ShouldSignWithAJWK", key: jose.JSONWebKey{Key: keys.ecdsa}, alg: algES256},
			{name: "ShouldSignWithoutKID", key: keys.ecdsa, alg: algES256},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				requests, err := NewRequestObjects(tc.key, tc.alg, "")
				require.NoError(t, err)

				_, query := newAuthorizeTest(t, nil, func(c *Config) { c.RequestObjects = requests }).authorize(t)

				signed, err := jose.ParseSignedCompact(query.Get(paramRequest), []jose.SignatureAlgorithm{jose.SignatureAlgorithm(tc.alg)})
				require.NoError(t, err)
				assert.Empty(t, signed.Signatures[0].Protected.KeyID)

				var public any

				switch tc.alg {
				case algES256:
					public = keys.ecdsa.Public()
				case algEdDSA:
					public = keys.ed25519.Public()
				default:
					public = keys.rsa.Public()
				}

				_, err = signed.Verify(public)
				require.NoError(t, err)
			})
		}
	})

	t.Run("ShouldNotUseAnOpaqueSignerBeforeARequest", func(t *testing.T) {
		calls := 0

		requests, err := NewRequestObjects(opaqueSigner{public: keys.ecdsa.Public(), calls: &calls}, algES256, "")
		require.NoError(t, err)
		assert.Zero(t, calls)

		test := newAuthorizeTest(t, nil, func(c *Config) { c.RequestObjects = requests })

		request, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR(), WithLoginHint("private"))

		require.ErrorIs(t, err, errDevice)
		assert.NotContains(t, err.Error(), "private")
		assert.Nil(t, request)
		assert.Equal(t, 1, calls)
		assert.Empty(t, test.par.requests)
	})

	t.Run("ShouldRefuseTheZeroValue", func(t *testing.T) {
		config := newTestProvider(t).config()
		config.RequestObjects = &RequestObjects{}

		client, err := NewClient(config)

		require.ErrorIs(t, err, ErrConfigInvalid)
		assert.Nil(t, client)
	})

	t.Run("ShouldBeRedacted", func(t *testing.T) {
		requests := newTestRequestObjects(t, WithRequestEncryption(Encryption{Alg: algECDHES}))
		config := newTestProvider(t).config()
		config.RequestObjects = requests
		secret := keys.ecdsa.D.String() //nolint:staticcheck

		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
			for _, value := range []any{requests, *requests} {
				assert.Equal(t, "[REDACTED]", fmt.Sprintf(verb, value), verb)
			}

			formatted := fmt.Sprintf(verb, config)
			assert.NotContains(t, formatted, secret, verb)
			assert.NotContains(t, formatted, "request-key", verb)
		}

		buffer := &bytes.Buffer{}
		logger := slog.New(slog.NewJSONHandler(buffer, nil))
		logger.Info("log", "value", requests, "copy", *requests)

		assert.Contains(t, buffer.String(), `"value":"[REDACTED]","copy":"[REDACTED]"`)
	})
}

func requestRandom() *bytes.Reader {
	return bytes.NewReader(slices.Concat(
		bytes.Repeat([]byte{'s'}, 32), bytes.Repeat([]byte{'n'}, 32), bytes.Repeat([]byte{'v'}, 32), bytes.Repeat([]byte{'j'}, 32),
	))
}

func newTestRequestObjects(t *testing.T, opts ...RequestObjectOption) *RequestObjects {
	t.Helper()

	requests, err := NewRequestObjects(newTestKeys(t).ecdsa, algES256, "request-key", opts...)
	require.NoError(t, err)

	return requests
}

func newRequestObjectTest(t *testing.T, document func(*testProvider, map[string]any), configure func(*Config), opts ...RequestObjectOption) authorizeTest {
	t.Helper()

	requests := newTestRequestObjects(t, opts...)

	return newAuthorizeTest(t, document, func(c *Config) {
		c.RequestObjects = requests

		if configure != nil {
			configure(c)
		}
	})
}

func openRequestObject(t *testing.T, raw string) (map[string]any, map[string]any) {
	t.Helper()

	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)

	payload, err := signed.Verify(newTestKeys(t).ecdsa.Public())
	require.NoError(t, err)

	encoded, _, _ := strings.Cut(raw, ".")

	return decodeObject(t, mustDecode(t, encoded)), decodeObject(t, payload)
}

func mustDecode(t *testing.T, value string) []byte {
	t.Helper()

	decoded, err := base64.RawURLEncoding.DecodeString(value)
	require.NoError(t, err)

	return decoded
}

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	var object map[string]any

	require.NoError(t, decoder.Decode(&object))

	return object
}

func numeric(value time.Time) json.Number {
	return json.Number(fmt.Sprint(value.Unix()))
}

func expectedClaims(issuer string, state State, scope string) map[string]any {
	claims := map[string]any{
		claimIssuer:              "client",
		claimAudience:            issuer,
		claimIssuedAt:            numeric(testNow),
		claimNotBefore:           numeric(testNow),
		claimExpiry:              numeric(testNow.Add(10 * time.Minute)),
		claimID:                  testJTI,
		paramResponseType:        responseTypeCode,
		paramClientID:            "client",
		paramRedirectURI:         testRedirectURI,
		paramScope:               scope,
		paramState:               state.State,
		paramCodeChallenge:       challengeOf(state.CodeVerifier),
		paramCodeChallengeMethod: challengeMethodS256,
	}

	if state.Nonce != "" {
		claims[claimNonce] = state.Nonce
	}

	return claims
}

func claimsOf(t *testing.T, test authorizeTest, opts ...AuthorizeOption) (map[string]any, *AuthorizationRequest) {
	t.Helper()

	request, query := test.authorize(t, opts...)
	_, claims := openRequestObject(t, query.Get(paramRequest))

	return claims, request
}

func keysOf(values url.Values) []string {
	return slices.Collect(maps.Keys(values))
}

func serveKeys(test authorizeTest, keys ...jose.JSONWebKey) {
	test.provider.handle("/jwks", serveJSON(http.StatusOK, &jose.JSONWebKeySet{Keys: keys}))
}

func decryptRequestObject(t *testing.T, raw, alg, enc string, key any) (jose.Header, string) {
	t.Helper()

	object, err := jose.ParseEncryptedCompact(raw, []jose.KeyAlgorithm{jose.KeyAlgorithm(alg)}, []jose.ContentEncryption{jose.ContentEncryption(enc)})
	require.NoError(t, err)

	plaintext, err := object.Decrypt(key)
	require.NoError(t, err)

	return object.Header, string(plaintext)
}

func serveJSONKeys(test authorizeTest, keys ...jose.JSONWebKey) {
	test.client.keys = StaticKeys(&jose.JSONWebKeySet{Keys: keys})
}

type opaqueSigner struct {
	public any
	calls  *int
}

func (o opaqueSigner) Public() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: o.public, Algorithm: algES256}
}

func (o opaqueSigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.ES256}
}

func (o opaqueSigner) SignPayload([]byte, jose.SignatureAlgorithm) ([]byte, error) {
	*o.calls++

	return nil, errDevice
}
