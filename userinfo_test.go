// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestUserInfo(t *testing.T) {
	keys := newTestKeys(t)

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	strict := func(c *Config) { c.UserInfoSigningAlg = algRS256 }
	signed := func(c *Config) { c.UserInfoSigningAlg, c.AllowIncompleteUserInfo = algRS256, true }

	jwt := func(claims map[string]any) func(*testing.T, string) http.HandlerFunc {
		return func(t *testing.T, issuer string) http.HandlerFunc {
			if claims[claimIssuer] == "issuer" {
				claims[claimIssuer] = issuer
			}

			return serveContent(http.StatusOK, contentTypeJWT, signIDToken(t, keys.rsa, algRS256, claims))
		}
	}

	raw := func(status int, contentType, body string) func(*testing.T, string) http.HandlerFunc {
		return func(*testing.T, string) http.HandlerFunc { return serveContent(status, contentType, body) }
	}

	plain := func(body string) func(*testing.T, string) http.HandlerFunc {
		return raw(http.StatusOK, contentTypeJSON, body)
	}

	surrounded := func(before, after string) func(*testing.T, string) http.HandlerFunc {
		return func(t *testing.T, _ string) http.HandlerFunc {
			token := signIDToken(t, keys.rsa, algRS256, map[string]any{ClaimSubject: "john", "email": "john@example.com"})

			return serveContent(http.StatusOK, contentTypeJWT, before+token+after)
		}
	}

	t.Run("ShouldReturnTheClaims", func(t *testing.T) {
		testCases := []struct {
			name      string
			configure func(*Config)
			respond   func(*testing.T, string) http.HandlerFunc
			accept    string
			tokenType string
		}{
			{name: "Plain", respond: plain(`{"sub":"john","email":"john@example.com"}`), accept: contentTypeJSON, tokenType: tokenTypeBearer},
			{name: "PlainWithParameters", respond: raw(http.StatusOK, "Application/JSON; charset=utf-8", `{"sub":"john","email":"john@example.com"}`), accept: contentTypeJSON, tokenType: "bearer"},
			{name: "PlainForAnotherIssuer", respond: plain(`{"sub":"john","email":"john@example.com","iss":"other","aud":"other"}`), accept: contentTypeJSON},
			{name: "Signed", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", "email": "john@example.com", claimIssuer: "issuer", claimAudience: "client"}), accept: contentTypeJWT, tokenType: tokenTypeBearer},
			{name: "Strict", configure: strict, respond: jwt(map[string]any{ClaimSubject: "john", "email": "john@example.com", claimIssuer: "issuer", claimAudience: []string{"other", "client"}}), accept: contentTypeJWT},
			{name: "SignedWithSeveralAudiences", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", "email": "john@example.com", claimAudience: []string{"other", "client"}}), accept: contentTypeJWT},
			{name: "SignedWithANewline", configure: signed, respond: surrounded("", "\n"), accept: contentTypeJWT},
			{name: "SignedWithACarriageReturn", configure: signed, respond: surrounded("", "\r\n"), accept: contentTypeJWT},
			{name: "SignedWithSurroundingWhiteSpace", configure: signed, respond: surrounded(" \t", " \n"), accept: contentTypeJWT},
			{name: "SignedWithinTheLifetime", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", "email": "john@example.com", claimExpiry: testNow.Unix() + 1, claimNotBefore: testNow.Unix()}), accept: contentTypeJWT},
			{name: "SignedWithinTheLeeway", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", "email": "john@example.com", claimExpiry: testNow.Unix() - 59, claimNotBefore: testNow.Unix() + 60}), accept: contentTypeJWT},
			{name: "PlainWithAPassedExpiry", respond: plain(`{"sub":"john","email":"john@example.com","exp":1}`), accept: contentTypeJSON},
			{name: "SignedWithoutIssuerAndAudience", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", "email": "john@example.com"}), accept: contentTypeJWT},
		}

		for _, testCase := range testCases {
			t.Run(testCase.name, func(t *testing.T) {
				test := newUserInfoTest(t, testCase.configure)
				test.userInfo.responses = []http.HandlerFunc{testCase.respond(t, test.provider.URL)}
				test.result.Token.TokenType = testCase.tokenType

				info, err := test.client.UserInfo(t.Context(), test.result)
				require.NoError(t, err)

				assert.Equal(t, "john", info.Claims.Subject())
				assert.Equal(t, "john@example.com", info.Claims.String("email"))

				require.Len(t, test.userInfo.requests, 1)
				assert.Equal(t, http.MethodGet, test.userInfo.requests[0].method)
				assert.Equal(t, "Bearer "+testAccessToken, test.userInfo.requests[0].header.Get(headerAuthorization))
				assert.Equal(t, testCase.accept, test.userInfo.requests[0].header.Get(headerAccept))
			})
		}
	})

	typed := func(typ any, claims string) func(*testing.T, string) http.HandlerFunc {
		return func(t *testing.T, _ string) http.HandlerFunc {
			return serveContent(http.StatusOK, contentTypeJWT, signPayload(t, keys.rsa, algRS256, typ, []byte(claims)))
		}
	}

	t.Run("ShouldRefuseATokenOfAnotherKind", func(t *testing.T) {
		testCases := []struct {
			name   string
			typ    any
			claims string
		}{
			{"AccessToken", jwtTypeAccessToken, `{"sub":"john"}`},
			{"AccessTokenMediaType", "application/AT+JWT", `{"sub":"john"}`},
			{"LogoutToken", jwtTypeLogout, `{"sub":"john"}`},
			{"SecurityEventToken", jwtTypeSecurityEvent, `{"sub":"john"}`},
			{"IntrospectionResponse", jwtTypeIntrospection, `{"sub":"john"}`},
			{"LogoutEvent", nil, `{"sub":"john","events":{"http://schemas.openid.net/event/backchannel-logout":{}}}`},
		}

		for _, testCase := range testCases {
			t.Run(testCase.name, func(t *testing.T) {
				test := newUserInfoTest(t, signed)
				test.userInfo.responses = []http.HandlerFunc{typed(testCase.typ, testCase.claims)(t, "")}

				info, err := test.client.UserInfo(t.Context(), test.result)

				require.ErrorIs(t, err, ErrResponseInvalid)
				require.ErrorIs(t, err, ErrClaimInvalid)
				assert.NotContains(t, err.Error(), "id token")
				assert.Nil(t, info)
			})
		}
	})

	t.Run("ShouldAcceptATypeWhichIsNotOfAnotherKind", func(t *testing.T) {
		for _, typ := range []any{nil, "JWT"} {
			test := newUserInfoTest(t, signed)
			test.userInfo.responses = []http.HandlerFunc{typed(typ, `{"sub":"john"}`)(t, "")}

			_, err := test.client.UserInfo(t.Context(), test.result)
			assert.NoError(t, err, typ)
		}
	})

	t.Run("ShouldAcceptTheResultOfACallback", func(t *testing.T) {
		test := newUserInfoTest(t, nil)
		state := test.authorize(t)

		test.respond(http.StatusOK, test.tokens(t, state, nil))
		test.userInfo.responses = []http.HandlerFunc{serveContent(http.StatusOK, contentTypeJSON, `{"sub":"john"}`)}

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)

		_, err = test.client.UserInfo(t.Context(), result)
		assert.NoError(t, err)
	})

	t.Run("ShouldRefuseTheResponse", func(t *testing.T) {
		wrongKey := func(t *testing.T, _ string) http.HandlerFunc {
			return serveContent(http.StatusOK, contentTypeJWT, signIDToken(t, other, algRS256, map[string]any{ClaimSubject: "john"}))
		}

		otherAlg := func(t *testing.T, _ string) http.HandlerFunc {
			return serveContent(http.StatusOK, contentTypeJWT, signIDToken(t, keys.ecdsa, algES256, map[string]any{ClaimSubject: "john"}))
		}

		signedPayload := func(payload string) func(*testing.T, string) http.HandlerFunc {
			return func(t *testing.T, _ string) http.HandlerFunc {
				return serveContent(http.StatusOK, contentTypeJWT, signPayload(t, keys.rsa, algRS256, nil, []byte(payload)))
			}
		}

		testCases := []struct {
			name      string
			configure func(*Config)
			respond   func(*testing.T, string) http.HandlerFunc
			expected  []error
		}{
			{name: "ShouldRefuseAMissingSubject", respond: plain(`{"email":"secret-value"}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseASubjectWhichIsNotAString", respond: plain(`{"sub":1}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnotherSubject", respond: plain(`{"sub":"secret-value"}`), expected: []error{ErrUserInfoSubjectMismatch}},
			{name: "ShouldRefuseASubjectOfAnotherCase", respond: plain(`{"sub":"John"}`), expected: []error{ErrUserInfoSubjectMismatch}},
			{name: "ShouldRefuseASubjectUnderAnotherName", respond: plain(`{"SUB":"john"}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseADuplicateMember", respond: plain(`{"sub":"secret-value","sub":"john"}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseTrailingData", respond: plain(`{"sub":"john"}{}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseNull", respond: plain(`null`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnArray", respond: plain(`["john"]`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnotherContentType", respond: raw(http.StatusOK, "text/html", `{"sub":"john"}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseNoContentType", respond: raw(http.StatusOK, "", `{"sub":"john"}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAJWTWhenPlainIsExpected", respond: jwt(map[string]any{ClaimSubject: "john"}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAJWTAsJSON", respond: raw(http.StatusOK, contentTypeJWT, `{"sub":"john"}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseJSONWhenSignedIsExpected", configure: signed, respond: plain(`{"sub":"john"}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnUnsignedBody", configure: signed, respond: raw(http.StatusOK, contentTypeJWT, `{"sub":"john"}`), expected: []error{ErrResponseInvalid, ErrSignatureInvalid}},
			{name: "ShouldRefuseAnotherKey", configure: signed, respond: wrongKey, expected: []error{ErrResponseInvalid, ErrSignatureInvalid}},
			{name: "ShouldRefuseAnotherAlgorithm", configure: signed, respond: otherAlg, expected: []error{ErrResponseInvalid, ErrSignatureInvalid}},
			{name: "ShouldRefuseAnUnknownKey", configure: func(c *Config) {
				signed(c)
				c.Keys = StaticKeys(&jose.JSONWebKeySet{})
			}, respond: jwt(map[string]any{ClaimSubject: "john"}), expected: []error{ErrResponseInvalid, ErrKeyNotFound}},
			{name: "ShouldRefuseASignedDuplicateMember", configure: signed, respond: signedPayload(`{"sub":"x","sub":"john"}`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseASignedNull", configure: signed, respond: signedPayload(`null`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseASignedMissingSubject", configure: signed, respond: jwt(map[string]any{claimAudience: "client"}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseASignedOtherSubject", configure: signed, respond: jwt(map[string]any{ClaimSubject: "jane"}), expected: []error{ErrUserInfoSubjectMismatch}},
			{name: "ShouldRefuseAPassedExpiry", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", claimExpiry: testNow.Unix() - 60}), expected: []error{ErrResponseInvalid, ErrClaimInvalid}},
			{name: "ShouldRefuseAPassedExpiryWhenStrict", configure: strict, respond: jwt(map[string]any{ClaimSubject: "john", claimIssuer: "issuer", claimAudience: "client", claimExpiry: testNow.Unix() - 60}), expected: []error{ErrResponseInvalid, ErrClaimInvalid}},
			{name: "ShouldRefuseAnExpiryWhichIsNotANumber", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", claimExpiry: "secret-value"}), expected: []error{ErrResponseInvalid, ErrClaimInvalid}},
			{name: "ShouldRefuseANotBeforeInTheFuture", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", claimNotBefore: testNow.Unix() + 61}), expected: []error{ErrResponseInvalid, ErrClaimInvalid}},
			{name: "ShouldRefuseNoIssuer", configure: strict, respond: jwt(map[string]any{ClaimSubject: "john", claimAudience: "client"}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseNoAudience", configure: strict, respond: jwt(map[string]any{ClaimSubject: "john", claimIssuer: "issuer"}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnotherIssuerWhenStrict", configure: strict, respond: jwt(map[string]any{ClaimSubject: "john", claimIssuer: "secret-value", claimAudience: "client"}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnotherAudienceWhenStrict", configure: strict, respond: jwt(map[string]any{ClaimSubject: "john", claimIssuer: "issuer", claimAudience: "secret-value"}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnotherIssuer", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", claimIssuer: "secret-value"}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseANullIssuer", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", claimIssuer: nil}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnIssuerArray", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", claimIssuer: []string{"a"}}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnotherAudience", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", claimAudience: "secret-value"}), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnAudienceWhichIsNotAString", configure: signed, respond: jwt(map[string]any{ClaimSubject: "john", claimAudience: []any{"client", 1}}), expected: []error{ErrResponseInvalid}},
		}

		for _, testCase := range testCases {
			t.Run(testCase.name, func(t *testing.T) {
				test := newUserInfoTest(t, testCase.configure)
				test.userInfo.responses = []http.HandlerFunc{testCase.respond(t, test.provider.URL)}

				info, err := test.client.UserInfo(t.Context(), test.result)

				for _, expected := range testCase.expected {
					require.ErrorIs(t, err, expected)
				}

				assert.Nil(t, info)
				assert.NotContains(t, err.Error(), "secret-value")
				assert.NotContains(t, err.Error(), testAccessToken)
			})
		}
	})

	t.Run("ShouldRefuseTheResult", func(t *testing.T) {
		testCases := []struct {
			name     string
			change   func(*Result)
			expected error
		}{
			{"ShouldRefuseAnotherVersion", func(r *Result) { r.Version = 2 }, ErrResultInvalid},
			{"ShouldRefuseAnotherIssuer", func(r *Result) { r.Issuer += "/other" }, ErrResultInvalid},
			{"ShouldRefuseAnotherClient", func(r *Result) { r.ClientID = "other" }, ErrResultInvalid},
			{"ShouldRefuseAResultWithoutIDToken", func(r *Result) { r.IDToken = nil }, ErrIDTokenMissing},
			{"ShouldRefuseAnotherTokenType", func(r *Result) { r.Token.TokenType = tokenTypeDPoP }, ErrResultInvalid},
			{"ShouldRefuseAnEmptyAccessToken", func(r *Result) { r.Token.AccessToken = "" }, ErrResultInvalid},
			{"ShouldRefuseANilResult", nil, ErrResultInvalid},
		}

		for _, testCase := range testCases {
			t.Run(testCase.name, func(t *testing.T) {
				test := newUserInfoTest(t, nil)

				result := test.result
				if testCase.change == nil {
					result = nil
				} else {
					testCase.change(result)
				}

				info, err := test.client.UserInfo(t.Context(), result)

				require.ErrorIs(t, err, testCase.expected)
				assert.Nil(t, info)
				assert.NotContains(t, err.Error(), testAccessToken)
				assert.Zero(t, test.provider.calls.Load())
			})
		}
	})

	t.Run("ShouldRefuseARedirect", func(t *testing.T) {
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
			test := newUserInfoTest(t, nil)
			test.userInfo.responses = []http.HandlerFunc{http.RedirectHandler(test.provider.URL+"/elsewhere", status).ServeHTTP}
			elsewhere := &testEndpoint{responses: []http.HandlerFunc{serveContent(http.StatusOK, contentTypeJSON, `{"sub":"john"}`)}}
			test.provider.handle("/elsewhere", elsewhere.ServeHTTP)

			info, err := test.client.UserInfo(t.Context(), test.result)

			assert.ErrorIs(t, err, ErrRedirectRefused)
			assert.Nil(t, info)
			assert.Empty(t, elsewhere.requests)
		}
	})

	t.Run("ShouldRefuseAResponseForAnotherURL", func(t *testing.T) {
		test := newUserInfoTest(t, func(c *Config) {
			transport := c.HTTPClient.Transport
			c.HTTPClient = &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				response, err := transport.RoundTrip(req)
				if err == nil && req.URL.Path == "/userinfo" {
					response.Request = req.Clone(req.Context())
					response.Request.URL.Path = "/elsewhere"
				}

				return response, err
			})}
		})

		info, err := test.client.UserInfo(t.Context(), test.result)

		assert.ErrorIs(t, err, ErrRedirectRefused)
		assert.Nil(t, info)
	})

	t.Run("ShouldReturnAServerError", func(t *testing.T) {
		for _, status := range []int{
			http.StatusCreated, http.StatusMultipleChoices, http.StatusFound, http.StatusUnauthorized, http.StatusInternalServerError,
		} {
			test := newUserInfoTest(t, nil)
			test.userInfo.responses = []http.HandlerFunc{serveContent(status, contentTypeJSON, `{"sub":"john","error":"invalid_token"}`)}

			info, err := test.client.UserInfo(t.Context(), test.result)

			var serverError *ServerError

			require.ErrorAs(t, err, &serverError, status)
			assert.Equal(t, &ServerError{Endpoint: EndpointUserInfo, StatusCode: status, Code: errorInvalidToken}, serverError)
			assert.Nil(t, info)
		}
	})

	t.Run("ShouldRefuseALargeResponse", func(t *testing.T) {
		test := newUserInfoTest(t, nil)
		test.userInfo.responses = []http.HandlerFunc{
			serveContent(http.StatusOK, contentTypeJSON, `{"sub":"john","a":"`+strings.Repeat("a", 512<<10)+`"}`),
		}

		_, err := test.client.UserInfo(t.Context(), test.result)
		assert.ErrorIs(t, err, ErrResponseTooLarge)
	})

	t.Run("ShouldRefuseAProviderWithoutAnEndpoint", func(t *testing.T) {
		test := newUserInfoTest(t, nil)

		metadata := test.provider.metadata()
		delete(metadata, metadataUserInfoEndpoint)
		test.provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, metadata))

		info, err := test.client.UserInfo(t.Context(), test.result)

		assert.ErrorIs(t, err, ErrEndpointMissing)
		assert.Nil(t, info)
	})

	t.Run("ShouldNotSendTheTokenWithoutKeysToVerifyTheResponse", func(t *testing.T) {
		test := newUserInfoTest(t, func(c *Config) {
			signed(c)
			c.Scopes, c.Keys = nil, nil
		})

		metadata := test.provider.metadata()
		delete(metadata, metadataJWKSURI)
		test.provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, metadata))

		info, err := test.client.UserInfo(t.Context(), test.result)

		assert.ErrorIs(t, err, ErrEndpointMissing)
		assert.Nil(t, info)
		assert.Empty(t, test.userInfo.requests)
	})

	t.Run("ShouldNotBlameTheResponseForAKeyFailure", func(t *testing.T) {
		failure := errors.New("keys unavailable")
		test := newUserInfoTest(t, func(c *Config) {
			signed(c)
			c.Keys = failingKeys{err: failure}
		})
		test.userInfo.responses = []http.HandlerFunc{jwt(map[string]any{ClaimSubject: "john"})(t, "")}

		_, err := test.client.UserInfo(t.Context(), test.result)

		assert.ErrorIs(t, err, failure)
		assert.ErrorIs(t, err, ErrKeysUnavailable)
		assert.NotErrorIs(t, err, ErrResponseInvalid)
	})

	t.Run("ShouldApplyAnOption", func(t *testing.T) {
		test := newUserInfoTest(t, nil)
		failure := errors.New("option failure")

		info, err := test.client.UserInfo(t.Context(), test.result, func(*userInfoOptions) error { return failure })

		assert.ErrorIs(t, err, failure)
		assert.Nil(t, info)
		assert.Zero(t, test.provider.calls.Load())
	})

	t.Run("ShouldPrintNoClaim", func(t *testing.T) {
		info := UserInfo{Claims: Claims{ClaimSubject: "secret-sub", "email": "secret-email"}}

		buffer := &bytes.Buffer{}
		logger := slog.New(slog.NewJSONHandler(buffer, nil))
		logger.Info("userinfo", "value", info)
		logger.Info("userinfo", "pointer", &info)

		verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%d"}
		outputs := append(make([]string, 0, 2+2*len(verbs)), buffer.String(), info.GoString())

		for _, verb := range verbs {
			outputs = append(outputs, fmt.Sprintf(verb, info), fmt.Sprintf(verb, &info))
		}

		for _, output := range outputs {
			assert.Contains(t, output, "UserInfo{claims: 2}")
			assert.NotContains(t, output, "secret")
		}

		stored, err := json.Marshal(info)
		require.NoError(t, err)
		assert.JSONEq(t, `{"claims":{"sub":"secret-sub","email":"secret-email"}}`, string(stored))
	})
}

func TestUserInfoErrorChallenge(t *testing.T) {
	const expired = `Bearer realm="api", error="invalid_token", error_description="expired", error_uri="https://example.com/e"`

	testCases := []struct {
		name     string
		dpop     bool
		status   int
		headers  []string
		body     string
		expected ServerError
	}{
		{
			name:     "ShouldReadTheHeaderWithoutABody",
			headers:  []string{expired},
			expected: ServerError{Code: errorInvalidToken, Description: "expired", URI: "https://example.com/e"},
		},
		{
			name:     "ShouldReadAnyStatus",
			status:   http.StatusForbidden,
			headers:  []string{`Bearer error=insufficient_scope, scope="profile"`},
			expected: ServerError{Code: "insufficient_scope"},
		},
		{
			name:     "ShouldPreferTheHeaderToAnotherErrorOfTheBody",
			headers:  []string{expired},
			body:     `{"error":"other","error_description":"d","error_uri":"u","error_hint":"h"}`,
			expected: ServerError{Code: errorInvalidToken, Description: "expired", URI: "https://example.com/e"},
		},
		{
			name:     "ShouldAddWhatTheBodySaysOfTheSameError",
			headers:  []string{`Bearer error="invalid_token", error_description="expired"`},
			body:     `{"error":"invalid_token","error_description":"d","error_uri":"u","error_hint":"h"}`,
			expected: ServerError{Code: errorInvalidToken, Description: "expired", URI: "u", Hint: "h"},
		},
		{
			name:     "ShouldReadTheBodyWithoutAnErrorInTheHeader",
			headers:  []string{`Bearer realm="api"`},
			body:     `{"error":"invalid_token"}`,
			expected: ServerError{Code: errorInvalidToken},
		},
		{
			name:     "ShouldPreferTheSchemeOfABearerToken",
			headers:  []string{`DPoP error="a"`, `Bearer error="b"`},
			expected: ServerError{Code: "b"},
		},
		{
			name:     "ShouldPreferTheSchemeOfADPoPToken",
			dpop:     true,
			headers:  []string{`Bearer error="b", DPoP error="a", algs="ES256"`},
			expected: ServerError{Code: "a"},
		},
		{
			name:     "ShouldReadTheOtherSchemeWhenOnlyItHasAnError",
			dpop:     true,
			headers:  []string{`DPoP algs="ES256", Bearer error="b"`},
			expected: ServerError{Code: "b"},
		},
		{name: "ShouldIgnoreAnotherScheme", headers: []string{`Digest error="invalid_token"`}},
		{name: "ShouldIgnoreARepeatedError", headers: []string{`Bearer error="a", error="b"`}},
		{name: "ShouldIgnoreARepeatedDescription", headers: []string{`Bearer error="a", error_description="b", error_description="c"`}},
		{name: "ShouldIgnoreAMalformedHeader", headers: []string{`Bearer error="a`}},
		{
			name:     "ShouldSanitizeTheHeader",
			headers:  []string{"Bearer error=\"a\tb\", error_description=\"c\u202ed\""},
			expected: ServerError{Code: "ab", Description: "cd"},
		},
		{
			name:     "ShouldReadAStepUpChallenge",
			headers:  []string{`Bearer error="insufficient_user_authentication", acr_values="gold silver", max_age=5`},
			body:     `{"error":"insufficient_user_authentication"}`,
			expected: ServerError{Code: errorInsufficientUserAuthentication, StepUp: &StepUpChallenge{ACRValues: []string{"gold", "silver"}, MaxAge: new(5 * time.Second)}},
		},
		{
			name:     "ShouldNotReadAnUnusableStepUpChallenge",
			headers:  []string{`Bearer error="insufficient_user_authentication", max_age="soon"`},
			expected: ServerError{Code: errorInsufficientUserAuthentication},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var test userInfoTest

			if tc.dpop {
				test, _ = newDPoPUserInfoTest(t, nil)
			} else {
				test = newUserInfoTest(t, nil)
			}

			tc.expected.Endpoint, tc.expected.StatusCode = EndpointUserInfo, cmp.Or(tc.status, http.StatusUnauthorized)

			test.userInfo.responses = []http.HandlerFunc{func(w http.ResponseWriter, r *http.Request) {
				for _, header := range tc.headers {
					w.Header().Add(headerWWWAuthenticate, header)
				}

				serveContent(tc.expected.StatusCode, contentTypeJSON, tc.body)(w, r)
			}}

			info, err := test.client.UserInfo(t.Context(), test.result)
			assert.Nil(t, info)

			var serverError *ServerError

			require.ErrorAs(t, err, &serverError)
			assert.Equal(t, &tc.expected, serverError)
			assert.Equal(t, tc.expected.Code == errorInsufficientUserAuthentication, errors.Is(err, ErrAuthenticationUnmet))
		})
	}
}

type failingKeys struct{ err error }

func (f failingKeys) Keys(context.Context, string, bool) (*jose.JSONWebKeySet, error) {
	return nil, f.err
}

type userInfoTest struct {
	callbackTest

	userInfo *testEndpoint
	result   *Result
}

func newUserInfoTest(t *testing.T, configure func(*Config)) userInfoTest {
	t.Helper()

	test := userInfoTest{
		callbackTest: newCallbackTest(t, configure),
		userInfo:     &testEndpoint{responses: []http.HandlerFunc{serveContent(http.StatusOK, contentTypeJSON, `{"sub":"john"}`)}},
	}

	test.provider.handle("/userinfo", test.userInfo.ServeHTTP)

	test.result = &Result{
		Version:  1,
		Issuer:   test.provider.URL,
		ClientID: "client",
		Token:    Token{AccessToken: testAccessToken, TokenType: tokenTypeBearer},
		IDToken:  &IDToken{Claims: Claims{ClaimSubject: "john"}},
	}

	return test
}

func serveContent(status int, contentType string, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(headerContentType, contentType)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}
