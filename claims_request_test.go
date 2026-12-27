// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/jsontext"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithClaimsOfUserInfoShouldRequireAnAccessToken(t *testing.T) {
	userInfo := ClaimsRequest{UserInfo: map[string]ClaimRequest{ClaimEmail: {}}}

	testCases := []struct {
		name string
		have []AuthorizeOption
		err  error
	}{
		{name: "ShouldRefuseAnIDTokenAlone", have: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithClaims(userInfo)}, err: ErrOptionInvalid},
		{name: "ShouldRefuseTheParameter", have: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithParameter(paramClaims, `{"userinfo":{"email":null}}`)}, err: ErrOptionInvalid},
		{name: "ShouldAcceptClaimsOfTheIDToken", have: []AuthorizeOption{WithImplicitFlow(ImplicitIDToken), WithClaims(ClaimsRequest{IDToken: userInfo.UserInfo})}},
		{name: "ShouldAcceptAnAccessTokenOfTheResponse", have: []AuthorizeOption{WithImplicitFlow(ImplicitIDTokenToken), WithClaims(userInfo)}},
		{name: "ShouldAcceptACode", have: []AuthorizeOption{WithHybridFlow(HybridCodeIDToken), WithClaims(userInfo)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newAuthorizeTest(t, nil, nil).client.Authorize(t.Context(), testRedirectURI, tc.have...)
			require.ErrorIs(t, err, tc.err)
		})
	}
}

func TestWithClaims(t *testing.T) {
	testCases := []struct {
		name     string
		opts     []AuthorizeOption
		expected string
	}{
		{
			name: "ShouldSendEveryMember",
			opts: []AuthorizeOption{WithClaims(ClaimsRequest{
				UserInfo: map[string]ClaimRequest{"email": {Essential: true}, "family_name#ja-Kana-JP": {}},
				IDToken: map[string]ClaimRequest{
					ClaimACR: {Values: []any{"gold", "silver"}}, ClaimSubject: {Value: "john"}, "n": {Value: jsontext.Value("12345678901234567890")},
					"verified_claims": {Members: map[string]any{"claims": map[string]any{"name": nil}}},
				},
			})},
			expected: `{"id_token":{"acr":{"values":["gold","silver"]},"n":{"value":12345678901234567890},"sub":{"value":"john"},"verified_claims":{"claims":{"name":null}}},` +
				`"userinfo":{"email":{"essential":true},"family_name#ja-Kana-JP":null}}`,
		},
		{name: "ShouldSendAValueWhichIsFalse", opts: []AuthorizeOption{WithClaims(ClaimsRequest{UserInfo: map[string]ClaimRequest{"email_verified": {Value: false}}})}, expected: `{"userinfo":{"email_verified":{"value":false}}}`},
		{name: "ShouldSendNothingWhenEmpty", opts: []AuthorizeOption{WithScopes("profile"), WithClaims(ClaimsRequest{IDToken: map[string]ClaimRequest{}})}},
		{
			name: "ShouldReplaceAnEarlierOne",
			opts: []AuthorizeOption{
				WithParameter(paramClaims, `{"id_token":{"a":null}}`), WithClaims(ClaimsRequest{UserInfo: map[string]ClaimRequest{"b": {}}}),
			},
			expected: `{"userinfo":{"b":null}}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, query := newAuthorizeTest(t, nil, nil).authorize(t, tc.opts...)

			assert.Equal(t, tc.expected, query.Get(paramClaims))
			assert.Equal(t, tc.expected != "", query.Has(paramClaims))
		})
	}

	t.Run("ShouldRequireWhatTheServerMustMeet", func(t *testing.T) {
		request, _ := newAuthorizeTest(t, nil, nil).authorize(t, WithClaims(ClaimsRequest{IDToken: map[string]ClaimRequest{
			ClaimACR: {Essential: true, Values: []any{"gold", "silver"}}, ClaimAuthTime: {Essential: true}, ClaimSubject: {Value: "john"},
		}}))

		assert.Equal(t, []string{"gold", "silver"}, request.State.RequiredACR)
		assert.True(t, request.State.AuthTimeRequired)
		assert.Equal(t, "john", request.State.RequiredSubject)
	})

	t.Run("ShouldBeMergedWithARequiredACR", func(t *testing.T) {
		supported := func(_ *testProvider, m map[string]any) { m[metadataClaimsParameterSupported] = true }

		_, query := newAuthorizeTest(t, supported, nil).authorize(t, WithRequiredACR("gold"), WithClaims(ClaimsRequest{
			UserInfo: map[string]ClaimRequest{"email": {}}, IDToken: map[string]ClaimRequest{ClaimACR: {}},
		}))
		assert.Equal(t, `{"id_token":{"acr":{"essential":true,"values":["gold"]}},"userinfo":{"email":null}}`, query.Get(paramClaims))
	})

	t.Run("ShouldNotChangeAfterwards", func(t *testing.T) {
		claims := map[string]ClaimRequest{"email": {}}
		option := WithClaims(ClaimsRequest{UserInfo: claims})
		claims["phone_number"] = ClaimRequest{}

		_, query := newAuthorizeTest(t, nil, nil).authorize(t, option)
		assert.Equal(t, `{"userinfo":{"email":null}}`, query.Get(paramClaims))
	})

	t.Run("ShouldBeSentForADevice", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, func(c *Config) { c.Scopes = []string{ScopeOpenID} }, serveContent(http.StatusOK, contentTypeJSON,
			`{"device_code":"d","user_code":"u","verification_uri":"https://issuer.example/verify","expires_in":60}`))

		device, err := test.client.DeviceAuthorize(t.Context(), WithClaims(ClaimsRequest{IDToken: map[string]ClaimRequest{ClaimSubject: {Value: "john"}}}))
		require.NoError(t, err)
		assert.Equal(t, `{"id_token":{"sub":{"value":"john"}}}`, test.device.requests[0].form.Get(paramClaims))
		assert.Equal(t, "john", device.RequiredSubject)
	})

	one := func(name string, claim ClaimRequest) ClaimsRequest {
		return ClaimsRequest{IDToken: map[string]ClaimRequest{name: claim}}
	}

	t.Run("ShouldRefuseAnInvalidClaim", func(t *testing.T) {
		testCases := []struct {
			name string
			opts []AuthorizeOption
		}{
			{name: "ShouldRefuseBothValueAndValues", opts: []AuthorizeOption{WithClaims(one("a", ClaimRequest{Value: "secret-value", Values: []any{"b"}}))}},
			{name: "ShouldRefuseValuesWithoutAny", opts: []AuthorizeOption{WithClaims(one(ClaimACR, ClaimRequest{Essential: true, Values: []any{}}))}},
			{name: "ShouldRefuseAMemberWhichHasAField", opts: []AuthorizeOption{WithClaims(one("a", ClaimRequest{Members: map[string]any{"essential": "secret-value"}}))}},
			{name: "ShouldRefuseAClaimWithoutAName", opts: []AuthorizeOption{WithClaims(one("", ClaimRequest{}))}},
			{name: "ShouldRefuseWhatHasNoJSON", opts: []AuthorizeOption{WithClaims(one("a", ClaimRequest{Value: make(chan int)}))}},
			{name: "ShouldRefuseTextWhichIsNotUTF8", opts: []AuthorizeOption{WithClaims(ClaimsRequest{UserInfo: map[string]ClaimRequest{"a": {Value: "secret-value\xff"}}})}},
			{name: "ShouldRefuseAnACRWhichIsNotAString", opts: []AuthorizeOption{WithClaims(one(ClaimACR, ClaimRequest{Value: 5}))}},
			{name: "ShouldRefuseTwoSubjects", opts: []AuthorizeOption{WithClaims(one(ClaimSubject, ClaimRequest{Values: []any{"secret-value", "b"}}))}},
			{name: "ShouldRefuseAnACRInBoth", opts: []AuthorizeOption{WithClaims(one(ClaimACR, ClaimRequest{Value: "gold"})), WithRequiredACR("gold")}},
			{name: "ShouldRefuseItWithoutOpenID", opts: []AuthorizeOption{WithScopes("profile"), WithClaims(ClaimsRequest{UserInfo: map[string]ClaimRequest{"email": {}}})}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newAuthorizeTest(t, nil, nil)

				_, err := test.client.Authorize(t.Context(), testRedirectURI, tc.opts...)
				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.NotContains(t, err.Error(), "secret-value")
				assert.Zero(t, test.provider.calls.Load())
			})
		}
	})
}
