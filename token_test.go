// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTokenResponse(t *testing.T) {
	requested := []string{ScopeOpenID, "profile"}

	bearer := func(modify func(token *Token)) *Token {
		token := &Token{AccessToken: "at", TokenType: tokenTypeBearer, Scopes: []string{ScopeOpenID, "profile"}}

		if modify != nil {
			modify(token)
		}

		return token
	}

	expires := func(seconds int64) *Token {
		return bearer(func(token *Token) { token.Expiry = testNow.Add(time.Duration(seconds) * time.Second) })
	}

	testCases := []struct {
		name        string
		status      int
		contentType string
		body        string
		expected    *Token
		idToken     string
		server      *ServerError
		err         error
		binding     tokenBinding
	}{
		{
			name:     "ShouldParseEveryMember",
			body:     `{"access_token":"at","token_type":"Bearer","refresh_token":"rt","id_token":"it","expires_in":3600,"scope":"openid email"}`,
			expected: &Token{AccessToken: "at", TokenType: tokenTypeBearer, RefreshToken: "rt", Expiry: testNow.Add(time.Hour), Scopes: []string{ScopeOpenID, "email"}},
			idToken:  "it",
		},
		{
			name: "ShouldKeepUnknownMembers",
			body: `{"access_token":"at","token_type":"Bearer","example":"value","number":5,"object":{"a":true},"none":null}`,
			expected: bearer(func(token *Token) {
				token.Extra = map[string]any{"example": "value", "number": float64(5), "object": map[string]any{"a": true}, "none": nil}
			}),
		},
		{name: "ShouldAcceptAnyTwoHundredStatus", status: http.StatusCreated, body: `{"access_token":"at","token_type":"Bearer"}`, expected: bearer(nil)},
		{name: "ShouldAcceptLowerCaseTokenType", body: `{"access_token":"at","token_type":"bearer"}`, expected: bearer(func(token *Token) { token.TokenType = "bearer" })},
		{name: "ShouldRecordAbsentTokenTypeAsBearer", binding: tokenBinding{allowMissing: true}, body: `{"access_token":"at"}`, expected: bearer(nil)},
		{name: "ShouldRefuseAbsentTokenType", body: `{"access_token":"at"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseNullTokenType", body: `{"access_token":"at","token_type":null}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseEmptyTokenTypeWhenAbsentIsAllowed", binding: tokenBinding{allowMissing: true}, body: `{"access_token":"at","token_type":""}`, err: ErrResponseInvalid},
		{name: "ShouldTreatNullMembersAsAbsent", binding: tokenBinding{allowMissing: true}, body: `{"access_token":"at","token_type":null,"refresh_token":null,"id_token":null,"expires_in":null,"scope":null,"error":null}`, expected: bearer(nil)},
		{name: "ShouldParseExpiresInNumber", body: `{"access_token":"at","token_type":"Bearer","expires_in":3600}`, expected: expires(3600)},
		{name: "ShouldParseExpiresInString", body: `{"access_token":"at","token_type":"Bearer","expires_in":"3600"}`, expected: expires(3600)},
		{name: "ShouldTreatZeroExpiresInAsUnknown", body: `{"access_token":"at","token_type":"Bearer","expires_in":0}`, expected: bearer(nil)},
		{name: "ShouldTreatNegativeExpiresInAsUnknown", body: `{"access_token":"at","token_type":"Bearer","expires_in":-1}`, expected: bearer(nil)},
		{name: "ShouldTreatNotANumberExpiresInAsUnknown", body: `{"access_token":"at","token_type":"Bearer","expires_in":"NaN"}`, expected: bearer(nil)},
		{name: "ShouldCapExpiresIn", body: `{"access_token":"at","token_type":"Bearer","expires_in":1e300}`, expected: expires(math.MaxInt32)},
		{name: "ShouldCapExpiresInString", body: `{"access_token":"at","token_type":"Bearer","expires_in":"99999999999999999999"}`, expected: expires(math.MaxInt32)},
		{name: "ShouldReportEmptyScope", body: `{"access_token":"at","token_type":"Bearer","scope":""}`, expected: bearer(func(token *Token) { token.Scopes = []string{} })},
		{name: "ShouldAcceptScopeArray", body: `{"access_token":"at","token_type":"Bearer","scope":["openid","email"]}`, expected: bearer(func(token *Token) { token.Scopes = []string{ScopeOpenID, "email"} })},
		{name: "ShouldReportEmptyScopeArray", body: `{"access_token":"at","token_type":"Bearer","scope":[]}`, expected: bearer(func(token *Token) { token.Scopes = []string{} })},
		{
			name:        "ShouldParseFormEncoded",
			contentType: contentTypeForm + "; charset=utf-8",
			body:        "access_token=at&token_type=bearer&expires_in=3600&scope=openid+email&id_token=it&example=value",
			expected: &Token{
				AccessToken: "at", TokenType: "bearer", Expiry: testNow.Add(time.Hour), Scopes: []string{ScopeOpenID, "email"},
				Extra: map[string]any{"example": "value"},
			},
			idToken: "it",
		},
		{name: "ShouldParseAFormWhoseContentTypeHasAMalformedParameter", contentType: contentTypeForm + "; charset", body: "access_token=at&token_type=Bearer", expected: bearer(nil)},
		{name: "ShouldParsePlainTextAsFormEncoded", contentType: contentTypeText, body: "access_token=at&token_type=Bearer", expected: bearer(nil)},
		{name: "ShouldParseAnObjectInPlainTextAsJSON", contentType: "text/plain; charset=utf-8", body: "\r\n {\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":3600}", expected: expires(3600)},
		{name: "ShouldRefuseDuplicateMembersInPlainText", contentType: contentTypeText, body: `{"access_token":"at","token_type":"Bearer","access_token":"other"}`, err: ErrResponseInvalid},
		{name: "ShouldNotParseAnObjectInAFormAsJSON", contentType: contentTypeForm, body: `{"access_token":"at","token_type":"Bearer"}`, err: ErrResponseInvalid},
		{
			name:        "ShouldReturnThePlainTextJSONError",
			status:      http.StatusBadRequest,
			contentType: contentTypeText,
			body:        `{"error":"invalid_grant","error_description":"a b"}`,
			server:      &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusBadRequest, Code: errorInvalidGrant, Description: "a b"},
		},
		{name: "ShouldTreatEmptyExpiresInAsUnknown", body: `{"access_token":"at","token_type":"Bearer","expires_in":""}`, expected: bearer(nil)},
		{name: "ShouldTreatEmptyFormExpiresInAsUnknown", contentType: contentTypeForm, body: "access_token=at&token_type=Bearer&expires_in=", expected: bearer(nil)},
		{name: "ShouldParseUnknownContentTypeAsJSON", contentType: contentTypeJWT, body: `{"access_token":"at","token_type":"Bearer"}`, expected: bearer(nil)},
		{name: "ShouldParseMissingContentTypeAsJSON", contentType: "-", body: `{"access_token":"at","token_type":"Bearer"}`, expected: bearer(nil)},
		{
			name:   "ShouldReturnErrorWithStatusOK",
			body:   `{"error":"bad_verification_code"}`,
			server: &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusOK, Code: "bad_verification_code"},
		},
		{
			name:   "ShouldReturnEveryErrorMember",
			status: http.StatusBadRequest,
			body:   `{"error":"invalid_grant","error_description":"a\nb","error_uri":"https://example.com/e","error_hint":"h\u0000int"}`,
			server: &ServerError{
				Endpoint: EndpointToken, StatusCode: http.StatusBadRequest, Code: errorInvalidGrant,
				Description: "ab", URI: "https://example.com/e", Hint: "hint",
			},
		},
		{
			name:        "ShouldReturnFormEncodedError",
			status:      http.StatusBadRequest,
			contentType: contentTypeForm,
			body:        "error=invalid_grant&error_description=a+b",
			server:      &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusBadRequest, Code: errorInvalidGrant, Description: "a b"},
		},
		{
			name:   "ShouldReturnErrorWhichIsNotAString",
			body:   `{"error":{"message":"no"},"access_token":"at"}`,
			server: &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusOK},
		},
		{
			name:   "ShouldReturnServerErrorForTokensWithErrorStatus",
			status: http.StatusInternalServerError,
			body:   `{"access_token":"at","token_type":"Bearer"}`,
			server: &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusInternalServerError},
		},
		{
			name:   "ShouldReturnServerErrorForRedirect",
			status: http.StatusFound,
			body:   `{"access_token":"at","token_type":"Bearer"}`,
			server: &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusFound},
		},
		{
			name:        "ShouldReturnServerErrorForUnparsedBody",
			status:      http.StatusBadGateway,
			contentType: "text/html",
			body:        "<html>",
			server:      &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusBadGateway},
		},
		{name: "ShouldRefuseUnparsedBody", body: "<html>", err: ErrResponseInvalid},
		{name: "ShouldRefuseUnparsedForm", contentType: contentTypeForm, body: "access_token=%zz&token_type=Bearer", err: ErrResponseInvalid},
		{name: "ShouldRefuseDuplicateMembers", body: `{"access_token":"at","token_type":"Bearer","access_token":"other"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseRepeatedFormMembers", contentType: contentTypeForm, body: "access_token=at&token_type=Bearer&access_token=other", err: ErrResponseInvalid},
		{name: "ShouldRefuseArray", body: `[]`, err: ErrResponseInvalid},
		{name: "ShouldRefuseNull", body: `null`, err: ErrResponseInvalid},
		{name: "ShouldRefuseEmptyBody", body: ``, err: ErrResponseInvalid},
		{name: "ShouldRefuseNoAccessToken", body: `{"token_type":"Bearer"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseEmptyAccessToken", body: `{"access_token":"","token_type":"Bearer"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseAccessTokenWhichIsNotAString", body: `{"access_token":1,"token_type":"Bearer"}`, err: ErrResponseInvalid},
		{name: "ShouldMatchMemberNamesExactly", body: `{"Access_Token":"at"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseDPoPTokenType", body: `{"access_token":"at","token_type":"DPoP"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseEmptyTokenType", body: `{"access_token":"at","token_type":""}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseTokenTypeWhichIsNotAString", body: `{"access_token":"at","token_type":1}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseRefreshTokenWhichIsNotAString", body: `{"access_token":"at","token_type":"Bearer","refresh_token":1}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseIDTokenWhichIsNotAString", body: `{"access_token":"at","token_type":"Bearer","id_token":{}}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseScopeWhichIsNotAString", body: `{"access_token":"at","token_type":"Bearer","scope":5}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseScopeObject", body: `{"access_token":"at","token_type":"Bearer","scope":{"openid":true}}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseScopeArrayWithANumber", body: `{"access_token":"at","token_type":"Bearer","scope":["openid",1]}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseScopeArrayWithANull", body: `{"access_token":"at","token_type":"Bearer","scope":[null]}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseExpiresInWhichIsNotNumeric", body: `{"access_token":"at","token_type":"Bearer","expires_in":"soon"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseExpiresInWhichIsABoolean", body: `{"access_token":"at","token_type":"Bearer","expires_in":true}`, err: ErrResponseInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			status, contentType := tc.status, tc.contentType

			if status == 0 {
				status = http.StatusOK
			}

			switch contentType {
			case "":
				contentType = contentTypeJSON
			case "-":
				contentType = ""
			}

			token, idToken, err := parseTokenResponse(newTestResponse(status, contentType, tc.body), requested, testNow, tc.binding)

			switch {
			case tc.server != nil:
				var server *ServerError

				require.ErrorAs(t, err, &server)
				assert.Equal(t, tc.server, server)
			case tc.err != nil:
				require.ErrorIs(t, err, tc.err)
			default:
				require.NoError(t, err)
			}

			assert.Equal(t, tc.expected, token)
			assert.Equal(t, tc.idToken, idToken)
		})
	}
}

func TestParseTokenResponseShouldNotShareTheRequestedScopes(t *testing.T) {
	requested := []string{ScopeOpenID}

	token, _, err := parseTokenResponse(newTestResponse(http.StatusOK, contentTypeJSON, `{"access_token":"at","token_type":"Bearer"}`), requested, testNow, tokenBinding{})
	require.NoError(t, err)

	requested[0] = "changed"

	assert.Equal(t, []string{ScopeOpenID}, token.Scopes)
}

func TestTokenShouldRedact(t *testing.T) {
	token := Token{
		AccessToken:  "secret-access-token",
		TokenType:    tokenTypeBearer,
		RefreshToken: "secret-refresh-token",
		Expiry:       testNow,
		Scopes:       []string{ScopeOpenID, "profile"},
		Extra:        map[string]any{"hidden": "secret-extra-value"},
	}

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%t", "%f", "%10.2v"} {
		testCases := []struct {
			name string
			have any
		}{{name: "Value", have: token}, {name: "Pointer", have: &token}, {name: "Slice", have: []Token{token}}}

		for _, tc := range testCases {
			t.Run(format+tc.name, func(t *testing.T) {
				output := fmt.Sprintf(format, tc.have)

				assert.NotContains(t, output, "secret-")
				assert.NotContains(t, output, "hidden")
				assert.Contains(t, output, tokenTypeBearer)
				assert.Contains(t, output, "openid profile")
				assert.Contains(t, output, "2026-01-02T03:04:05Z")
			})
		}
	}

	t.Run("ShouldDescribeAnUnknownExpiry", func(t *testing.T) {
		assert.Contains(t, Token{}.String(), "expiry: unknown")
	})
}

func TestTokenShouldRedactFromLogs(t *testing.T) {
	token := Token{
		AccessToken:  "secret-access-token",
		TokenType:    tokenTypeBearer,
		RefreshToken: "secret-refresh-token",
		Expiry:       testNow,
		Scopes:       []string{ScopeOpenID, "profile"},
		Extra:        map[string]any{"hidden": "secret-extra-value"},
	}

	for name, output := range logged(token) {
		t.Run(name, func(t *testing.T) {
			assert.NotContains(t, output, "secret-")
			assert.NotContains(t, output, "hidden")
			assert.Contains(t, output, tokenTypeBearer)
			assert.Contains(t, output, "openid profile")
			assert.Contains(t, output, "2026-01-02T03:04:05Z")
		})
	}
}

func TestTokenShouldMarshalEveryMember(t *testing.T) {
	token := Token{
		AccessToken:  "at",
		TokenType:    tokenTypeBearer,
		RefreshToken: "rt",
		Expiry:       testNow,
		Scopes:       []string{ScopeOpenID},
		Extra:        map[string]any{"example": "value"},
	}

	data, err := json.Marshal(token)
	require.NoError(t, err)

	assert.JSONEq(t, `{"access_token":"at","token_type":"Bearer","refresh_token":"rt","expiry":"2026-01-02T03:04:05Z","scopes":["openid"],"extra":{"example":"value"}}`, string(data))
}

func TestTokenShouldKeepScopesThroughJSON(t *testing.T) {
	testCases := []struct {
		name   string
		scopes []string
	}{
		{"ShouldKeepNoGrantedScope", []string{}},
		{"ShouldKeepUnknownScopes", nil},
		{"ShouldKeepGrantedScopes", []string{ScopeOpenID}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(Token{AccessToken: "at", Scopes: tc.scopes})
			require.NoError(t, err)

			var token Token

			require.NoError(t, json.Unmarshal(data, &token))

			assert.Equal(t, tc.scopes, token.Scopes)
		})
	}
}

func TestTokenDeadlines(t *testing.T) {
	testCases := []struct {
		name     string
		value    any
		expected time.Time
	}{
		{name: "ShouldReadANumber", value: 60, expected: testNow.Add(time.Minute)},
		{name: "ShouldReadAString", value: "60", expected: testNow.Add(time.Minute)},
		{name: "ShouldReadZeroAsNow", value: 0, expected: testNow},
		{name: "ShouldKeepAVeryLongTime", value: 200 * 365 * 24 * 3600, expected: testNow.Add(200 * 365 * 24 * time.Hour)},
		{name: "ShouldLimitTheTime", value: 1e300, expected: testNow.Add(maxDeadlineSeconds * time.Second)},
		{name: "ShouldTreatNullAsUnknown"},
		{name: "ShouldTreatAnEmptyStringAsUnknown", value: ""},
		{name: "ShouldTreatANegativeNumberAsUnknown", value: -1},
		{name: "ShouldTreatNotANumberAsUnknown", value: "NaN"},
		{name: "ShouldTreatTextAsUnknown", value: "soon"},
		{name: "ShouldTreatAnObjectAsUnknown", value: map[string]any{"a": 1}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range []string{paramRefreshTokenTimeout, paramAuthorizationExpiresIn} {
				body, err := json.Marshal(map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, claimActive: true, name: tc.value})
				require.NoError(t, err)

				token, _, err := parseTokenResponse(newTestResponse(http.StatusOK, contentTypeJSON, string(body)), nil, testNow, tokenBinding{})
				require.NoError(t, err)

				expected := &Token{AccessToken: testAccessToken, TokenType: tokenTypeBearer, Extra: map[string]any{claimActive: true}}

				if name == paramRefreshTokenTimeout {
					expected.RefreshTokenExpiry = tc.expected
				} else {
					expected.AuthorizationExpiry = tc.expected
				}

				assert.Equal(t, expected, token)

				var members Claims

				require.NoError(t, json.Unmarshal(body, &members))

				answer, err := newIntrospection(members, testNow)
				require.NoError(t, err)

				assert.Equal(t, expected.RefreshTokenExpiry, answer.RefreshTokenExpiry)
				assert.Equal(t, expected.AuthorizationExpiry, answer.AuthorizationExpiry)
				assert.Contains(t, answer.Claims, name)
			}
		})
	}
}

func FuzzParseTokenResponse(f *testing.F) {
	f.Add(http.StatusOK, contentTypeJSON, []byte(`{"access_token":"at","token_type":"Bearer","expires_in":"3600","scope":"openid"}`))
	f.Add(http.StatusOK, contentTypeForm, []byte("access_token=at&token_type=Bearer&expires_in=3600"))
	f.Add(http.StatusBadRequest, contentTypeJSON, []byte(`{"error":"invalid_grant"}`))
	f.Add(http.StatusOK, "text/plain", []byte("error=a"))
	f.Add(http.StatusOK, "text/plain", []byte(`{"access_token":"at","token_type":"Bearer","expires_in":""}`))

	f.Fuzz(func(t *testing.T, status int, contentType string, body []byte) {
		token, idToken, err := parseTokenResponse(newTestResponse(status, contentType, string(body)), nil, testNow, tokenBinding{})
		if err != nil {
			assert.Nil(t, token)
			assert.Empty(t, idToken)

			return
		}

		require.NotNil(t, token)
		assert.NotEmpty(t, token.AccessToken)
	})
}

func newTestResponse(status int, contentType, body string) *httpResponse {
	return &httpResponse{Status: status, Header: http.Header{headerContentType: {contentType}}, Body: []byte(body)}
}
