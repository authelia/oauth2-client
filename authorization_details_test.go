// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithAuthorizationDetails(t *testing.T) {
	payment := testPayment{
		Type: testDetailType, Actions: []string{"initiate"}, Locations: []string{},
		Amount: "123.50",
	}

	testCases := []struct {
		name     string
		opts     []AuthorizeOption
		expected string
	}{
		{
			name:     "ShouldSendAStruct",
			opts:     []AuthorizeOption{WithAuthorizationDetails(payment)},
			expected: `[{"type":"payment","locations":[],"actions":["initiate"],"amount":"123.50"}]`,
		},
		{
			name:     "ShouldSendAMap",
			opts:     []AuthorizeOption{WithAuthorizationDetails(map[string]any{"type": testDetailType})},
			expected: `[{"type":"payment"}]`,
		},
		{
			name:     "ShouldSendJSONAsItIs",
			opts:     []AuthorizeOption{WithAuthorizationDetails(jsontext.Value(`{ "type": "payment", "id": 12345678901234567890, "rate": 1.10 }`))},
			expected: `[{"type":"payment","id":12345678901234567890,"rate":1.10}]`,
		},
		{
			name: "ShouldAccumulate",
			opts: []AuthorizeOption{
				WithAuthorizationDetails(map[string]any{"type": "a"}, map[string]any{"type": "a"}), WithParameter(paramAuthorizationDetails, `[{"type":"b"}]`),
			},
			expected: `[{"type":"a"},{"type":"a"},{"type":"b"}]`,
		},
		{name: "ShouldSendNothingForAnEmptyParameter", opts: []AuthorizeOption{WithParameter(paramAuthorizationDetails, "")}},
		{name: "ShouldSendNothingWithoutADetail", opts: []AuthorizeOption{WithAuthorizationDetails([]testPayment{}...)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, query := newAuthorizeTest(t, nil, nil).authorize(t, tc.opts...)

			assert.Equal(t, tc.expected, query.Get(paramAuthorizationDetails))
			assert.Equal(t, tc.expected != "", query.Has(paramAuthorizationDetails))
		})
	}

	t.Run("ShouldNotChangeAfterwards", func(t *testing.T) {
		detail := map[string]any{"type": "a"}
		option := WithAuthorizationDetails(detail)
		detail["type"] = "b"

		_, query := newAuthorizeTest(t, nil, nil).authorize(t, option)
		assert.JSONEq(t, `[{"type":"a"}]`, query.Get(paramAuthorizationDetails))
	})

	t.Run("ShouldRefuseAnInvalidDetail", func(t *testing.T) {
		testCases := []struct {
			name   string
			option AuthorizeOption
		}{
			{name: "ShouldRefuseNoType", option: WithAuthorizationDetails(map[string]any{"secret-value": 1})},
			{name: "ShouldRefuseAnEmptyType", option: WithAuthorizationDetails(map[string]any{"type": "", "a": "secret-value"})},
			{name: "ShouldRefuseAnotherType", option: WithAuthorizationDetails(map[string]any{"type": 5, "a": "secret-value"})},
			{name: "ShouldRefuseAString", option: WithAuthorizationDetails("secret-value")},
			{name: "ShouldRefuseAList", option: WithAuthorizationDetails([]testPayment{payment})},
			{name: "ShouldRefuseNil", option: WithAuthorizationDetails[*testPayment](nil)},
			{name: "ShouldRefuseAZeroDetail", option: WithAuthorizationDetails(AuthorizationDetail{})},
			{name: "ShouldRefuseWhatHasNoJSON", option: WithAuthorizationDetails(map[string]any{"type": "a", "b": make(chan int)})},
			{name: "ShouldRefuseInvalidUTF8", option: WithAuthorizationDetails(map[string]any{"type": "\xff"})},
			{name: "ShouldRefuseARepeatedMember", option: WithAuthorizationDetails(jsontext.Value(`{"type":"a","type":"b"}`))},
			{name: "ShouldRefuseAnObject", option: WithParameter(paramAuthorizationDetails, `{"type":"secret-value"}`)},
			{name: "ShouldRefuseANullParameter", option: WithParameter(paramAuthorizationDetails, `null`)},
			{name: "ShouldRefuseAMalformedValue", option: WithParameter(paramAuthorizationDetails, `[{"type":"secret-value"`)},
			{name: "ShouldRefuseATypelessElement", option: WithParameter(paramAuthorizationDetails, `[{"type":"a"},{"a":"secret-value"}]`)},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newAuthorizeTest(t, nil, nil)

				_, err := test.client.Authorize(t.Context(), testRedirectURI, tc.option)
				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.NotContains(t, err.Error(), "secret-value")
				assert.Zero(t, test.provider.calls.Load())
			})
		}
	})
}

func TestAuthorizationDetailsShouldBeAdvertised(t *testing.T) {
	document := func(_ *testProvider, m map[string]any) {
		m[metadataAuthorizationDetailsTypesSupported] = []string{testDetailType}
	}

	t.Run("ShouldAcceptAnAdvertisedType", func(t *testing.T) {
		newAuthorizeTest(t, document, nil).authorize(t, WithAuthorizationDetails(map[string]any{"type": testDetailType}))
	})

	t.Run("ShouldRefuseAnotherType", func(t *testing.T) {
		test := newAuthorizeTest(t, document, nil)

		_, err := test.client.Authorize(t.Context(), testRedirectURI, WithPAR(),
			WithAuthorizationDetails(map[string]any{"type": testDetailType}, map[string]any{"type": "other"}))
		require.ErrorIs(t, err, ErrMetadataUnsupported)
		assert.ErrorContains(t, err, "'other'")
		assert.Empty(t, test.par.requests)
	})

	t.Run("ShouldNotCheckWithAnEmptyOverride", func(t *testing.T) {
		newAuthorizeTest(t, document, func(c *Config) { c.Metadata.AuthorizationDetailsTypesSupported = []string{} }).
			authorize(t, WithAuthorizationDetails(map[string]any{"type": "other"}))
	})

	t.Run("ShouldRefuseBeforeAGrantIsSent", func(t *testing.T) {
		test := newGrantTest(t, detailsGrant, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})

		_, err := test.client.ClientCredentials(t.Context(), WithAuthorizationDetails(map[string]any{"type": "other"}))
		require.ErrorIs(t, err, ErrMetadataUnsupported)
		assert.Empty(t, test.token.requests)
	})

	t.Run("ShouldRefuseBeforeARefreshIsSent", func(t *testing.T) {
		test := newRefreshTest(t, func(c *Config) { c.Metadata.AuthorizationDetailsTypesSupported = []string{testDetailType} })

		_, err := test.client.Refresh(t.Context(), test.client.ResultFromRefreshToken(testRefresh), WithAuthorizationDetails(map[string]any{"type": "other"}))
		require.ErrorIs(t, err, ErrMetadataUnsupported)
		assert.Empty(t, test.token.requests)
	})
}

func TestTokenAuthorizationDetails(t *testing.T) {
	const enriched = `{"type":"payment","id":12345678901234567890,"accounts":[{"iban":"private-iban"}]}`

	testCases := []struct {
		name     string
		value    string
		expected []string
		err      error
	}{
		{name: "ShouldKeepWhatWasGranted", value: `[` + enriched + `,{"type":"other"}]`, expected: []string{enriched, `{"type":"other"}`}},
		{name: "ShouldKeepAnEmptyArray", value: `[]`, expected: []string{}},
		{name: "ShouldHaveNoneForNull", value: `null`},
		{name: "ShouldRefuseAnObject", value: enriched, err: ErrResponseInvalid},
		{name: "ShouldRefuseAString", value: `"private-iban"`, err: ErrResponseInvalid},
		{name: "ShouldRefuseAnElementWithoutAType", value: `[{"iban":"private-iban"}]`, err: ErrResponseInvalid},
		{name: "ShouldRefuseANullElement", value: `[null]`, err: ErrResponseInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newGrantTest(t, detailsGrant, nil)
			test.token.responses = []http.HandlerFunc{serveContent(http.StatusOK, contentTypeJSON, `{"access_token":"a","token_type":"Bearer","authorization_details":`+tc.value+`}`)}

			result, err := test.client.ClientCredentials(t.Context(), WithAuthorizationDetails(map[string]any{"type": testDetailType}))

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.NotContains(t, err.Error(), "private-iban")

				return
			}

			require.NoError(t, err)
			assert.Equal(t, `[{"type":"payment"}]`, test.token.requests[0].form.Get(paramAuthorizationDetails))
			assert.Equal(t, tc.expected, detailsJSON(t, result.Token.AuthorizationDetails))
			assert.Equal(t, result.Token.AuthorizationDetails, result.GrantedAuthorizationDetails)
			assert.NotContains(t, result.Token.Extra, paramAuthorizationDetails)

			stored, err := json.Marshal(result)
			require.NoError(t, err)

			loaded := &Result{}
			require.NoError(t, json.Unmarshal(stored, loaded))
			assert.Equal(t, result, loaded)

			for _, detail := range result.Token.AuthorizationDetails {
				for name, output := range logged(detail) {
					assert.NotContains(t, output, "private-iban", name)
				}
			}

			for name, output := range logged(result) {
				assert.NotContains(t, output, "private-iban", name)
			}
		})
	}
}

func TestFormEncodedAuthorizationDetails(t *testing.T) {
	test := newGrantTest(t, detailsGrant, nil)
	test.token.responses = []http.HandlerFunc{serveContent(http.StatusOK, contentTypeForm, "access_token=a&token_type=Bearer&authorization_details=%5B%5D")}

	_, err := test.client.ClientCredentials(t.Context())
	require.ErrorIs(t, err, ErrResponseInvalid)
}

func TestAuthorizationDetail(t *testing.T) {
	var detail AuthorizationDetail

	require.NoError(t, json.Unmarshal([]byte(`{"type":"payment","actions":["initiate"],"amount":"5"}`), &detail))

	t.Run("ShouldDecode", func(t *testing.T) {
		var payment testPayment

		require.NoError(t, detail.Decode(&payment))
		assert.Equal(t, testPayment{Type: testDetailType, Actions: []string{"initiate"}, Amount: "5"}, payment)
		assert.Equal(t, testDetailType, detail.Type())
	})

	t.Run("ShouldNotQuoteWhatCannotBeDecoded", func(t *testing.T) {
		err := detail.Decode(&struct {
			Amount int `json:"amount"`
		}{})
		require.ErrorIs(t, err, ErrResponseInvalid)
		assert.NotContains(t, err.Error(), `5`)
	})

	t.Run("ShouldFormatOnlyTheType", func(t *testing.T) {
		assert.Equal(t, `AuthorizationDetail{type: payment}`, fmt.Sprintf("%+v", detail))
		assert.Equal(t, `AuthorizationDetail{type: payment}`, detail.GoString())
	})
}

func TestRefreshAuthorizationDetails(t *testing.T) {
	granted := `[{"type":"payment","actions":["initiate","status"],"id":7}]`
	narrowed := `[{"type":"payment","actions":["status"]}]`

	test := newRefreshTest(t, func(c *Config) { c.Scopes = []string{"api"} })
	respond := func(details any) {
		members := map[string]any{paramAccessToken: testNewAccessToken, paramTokenType: tokenTypeBearer}
		if details != nil {
			members[paramAuthorizationDetails] = details
		}

		test.respond(http.StatusOK, members)
	}

	respond(jsontext.Value(granted))

	original, err := test.client.Refresh(t.Context(), test.client.ResultFromRefreshToken(testRefresh))
	require.NoError(t, err)
	assert.Equal(t, original.Token.AuthorizationDetails, original.GrantedAuthorizationDetails)
	assert.JSONEq(t, granted, string(mustMarshal(t, original.GrantedAuthorizationDetails)))

	respond(jsontext.Value(narrowed))

	narrow, err := test.client.Refresh(t.Context(), original, WithAuthorizationDetails(map[string]any{"type": testDetailType, "actions": []string{"status"}}))
	require.NoError(t, err)
	assert.JSONEq(t, narrowed, string(mustMarshal(t, narrow.Token.AuthorizationDetails)))
	assert.Equal(t, original.GrantedAuthorizationDetails, narrow.GrantedAuthorizationDetails)
	assert.JSONEq(t, narrowed, test.token.requests[len(test.token.requests)-1].form.Get(paramAuthorizationDetails))

	respond(nil)

	unknown, err := test.client.Refresh(t.Context(), narrow)
	require.NoError(t, err)
	assert.Nil(t, unknown.Token.AuthorizationDetails)
	assert.Equal(t, original.GrantedAuthorizationDetails, unknown.GrantedAuthorizationDetails)
	assert.False(t, test.token.requests[len(test.token.requests)-1].form.Has(paramAuthorizationDetails))

	respond(jsontext.Value(granted))

	again, err := test.client.Refresh(t.Context(), narrow, WithAuthorizationDetails(original.GrantedAuthorizationDetails...))
	require.NoError(t, err)
	assert.Equal(t, original.Token.AuthorizationDetails, again.Token.AuthorizationDetails)
	assert.JSONEq(t, granted, test.token.requests[len(test.token.requests)-1].form.Get(paramAuthorizationDetails))

	respond(jsontext.Value(narrowed))

	first, err := test.client.Refresh(t.Context(), test.client.ResultFromRefreshToken(testRefresh), WithAuthorizationDetails(map[string]any{"type": testDetailType}))
	require.NoError(t, err)
	assert.Nil(t, first.GrantedAuthorizationDetails)

	_, err = test.client.Refresh(t.Context(), original, WithAuthorizationDetails("secret-value"))
	require.ErrorIs(t, err, ErrOptionInvalid)

	_, err = test.client.Refresh(t.Context(), original, WithParameter(paramAuthorizationDetails, "{}"))
	require.ErrorIs(t, err, ErrOptionInvalid)
}

func TestResultShouldNotShareAuthorizationDetails(t *testing.T) {
	result := &Result{Token: Token{AuthorizationDetails: make([]AuthorizationDetail, 1)}, GrantedAuthorizationDetails: make([]AuthorizationDetail, 1)}
	cloned := result.clone()

	require.NoError(t, json.Unmarshal([]byte(`{"type":"a"}`), &cloned.Token.AuthorizationDetails[0]))
	require.NoError(t, json.Unmarshal([]byte(`{"type":"a"}`), &cloned.GrantedAuthorizationDetails[0]))

	assert.Empty(t, result.Token.AuthorizationDetails[0].Type())
	assert.Empty(t, result.GrantedAuthorizationDetails[0].Type())
}

func TestIntrospectionAuthorizationDetails(t *testing.T) {
	const detail = `{"type":"payment","id":12345678901234567890}`

	keys := newTestKeys(t)

	testCases := []struct {
		name     string
		signed   bool
		members  string
		expected []string
		err      error
	}{
		{name: "ShouldReadThem", members: `{"active":true,"authorization_details":[` + detail + `]}`, expected: []string{detail}},
		{name: "ShouldReadThemInASignedResponse", signed: true, members: `{"active":true,"authorization_details":[` + detail + `]}`, expected: []string{detail}},
		{name: "ShouldHaveNoneWithoutTheMember", members: `{"active":true}`},
		{name: "ShouldHaveNoneForAnInactiveToken", members: `{"active":false,"authorization_details":[` + detail + `]}`},
		{name: "ShouldRefuseMalformedOnes", members: `{"active":true,"authorization_details":{"type":"payment"}}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseMalformedOnesInASignedResponse", signed: true, members: `{"active":true,"authorization_details":[{}]}`, err: ErrResponseInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)

			config := provider.config()
			config.Keys = testPublicKeys(keys)
			config.Metadata.IntrospectionEndpoint = provider.URL + "/introspect"

			contentType, body := contentTypeJSON, tc.members

			if tc.signed {
				config.IntrospectionSigningAlg = algRS256
				contentType = contentTypeIntrospectionJWT
				body = signPayload(t, keys.rsa, algRS256, jwtTypeIntrospection, mustMarshal(t, map[string]any{
					claimIssuer: provider.URL, claimAudience: "client", claimIssuedAt: testNow.Unix(), claimTokenIntrospection: jsontext.Value(tc.members),
				}))
			}

			provider.handle("/introspect", serveContent(http.StatusOK, contentType, body))

			answer, err := newTestClient(t, config).Introspect(t.Context(), testAccessToken, TokenTypeHintAccessToken)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, detailsJSON(t, answer.AuthorizationDetails))
		})
	}
}

func TestDeviceAuthorizationDetails(t *testing.T) {
	test := newDeviceTest(t, func(c *Config) { c.Metadata.DeviceAuthorizationEndpoint = "https://issuer.example/device" }, replyJSON(http.StatusOK, map[string]any{
		"device_code": "d", "user_code": "u", "verification_uri": "https://issuer.example/verify", paramExpiresIn: int(time.Minute / time.Second),
	}))

	_, err := test.client.DeviceAuthorize(t.Context(), WithAuthorizationDetails(map[string]any{"type": testDetailType}))
	require.NoError(t, err)
	assert.Equal(t, `[{"type":"payment"}]`, test.requests[0].form.Get(paramAuthorizationDetails))
}

type testPayment struct {
	AuthorizationDetailFields

	Amount string `json:"amount,omitempty"`
}

func detailsGrant(c *Config) {
	c.Auth = ClientSecretBasic(testSecret)
	c.Scopes = nil
	c.Metadata.AuthorizationDetailsTypesSupported = []string{testDetailType}
}

func detailsJSON(t *testing.T, details []AuthorizationDetail) []string {
	t.Helper()

	if details == nil {
		return nil
	}

	values := make([]string, len(details))
	for i, detail := range details {
		values[i] = string(mustMarshal(t, detail))
	}

	return values
}

func mustMarshal(t *testing.T, value any) []byte {
	t.Helper()

	data, err := json.Marshal(value)
	require.NoError(t, err)

	return data
}
