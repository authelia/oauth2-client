// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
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

func TestIntrospect(t *testing.T) {
	plain := func(body string) http.HandlerFunc { return serveContent(http.StatusOK, contentTypeJSON, body) }

	t.Run("ShouldReturnAnActiveToken", func(t *testing.T) {
		testCases := []struct {
			name string
			hint TokenTypeHint
			form url.Values
		}{
			{"ShouldSendNoHint", "", url.Values{paramToken: {testToken}}},
			{"ShouldSendAHint", TokenTypeHintAccessToken, url.Values{paramToken: {testToken}, paramTokenTypeHint: {string(TokenTypeHintAccessToken)}}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newOperationTest(t, nil, map[string]any{metadataTokenEndpoint: nil}, serveContent(http.StatusOK,
					"Application/JSON; charset=utf-8", `{"active":true,"sub":"john","iss":"other","aud":["a","b"],`+
						`"scope":"read write","exp":1,"client_id":"other","extension":"value"}`))

				answer, err := test.client.Introspect(t.Context(), testToken, tc.hint)
				require.NoError(t, err)

				assert.True(t, answer.Active)
				assert.Equal(t, []string{"read", "write"}, answer.Scopes())
				assert.Equal(t, "john", answer.Claims.Subject())
				assert.Equal(t, "other", answer.Claims.Issuer())
				assert.Equal(t, "other", answer.Claims.String(paramClientID))
				assert.Equal(t, "value", answer.Claims.String("extension"))

				audience, ok := answer.Claims.Audience()
				assert.True(t, ok)
				assert.Equal(t, []string{"a", "b"}, audience)

				expiry, ok := answer.Claims.Time(claimExpiry)
				assert.True(t, ok)
				assert.Equal(t, int64(1), expiry.Unix())

				assert.NotContains(t, answer.Claims, "active")
				assert.Len(t, answer.Claims, 7)

				require.Len(t, test.endpoint.requests, 1)
				request := test.endpoint.requests[0]

				assert.Equal(t, http.MethodPost, request.method)
				assert.Equal(t, tc.form, request.form)
				assert.Equal(t, contentTypeJSON, request.header.Get(headerAccept))
				assert.Equal(t, methodClientSecretBasic, request.used())
			})
		}
	})

	t.Run("ShouldDropTheMembersOfAnInactiveToken", func(t *testing.T) {
		test := newOperationTest(t, nil, nil, plain(`{"active":false,"sub":"john","scope":"read"}`))

		answer, err := test.client.Introspect(t.Context(), testToken, "")
		require.NoError(t, err)

		assert.Equal(t, &Introspection{}, answer)
		assert.Nil(t, answer.Scopes())
	})

	t.Run("ShouldRefuseTheResponse", func(t *testing.T) {
		testCases := []struct {
			name     string
			respond  http.HandlerFunc
			expected error
		}{
			{"ShouldRefuseNoActive", plain(`{"sub":"secret-value"}`), ErrResponseInvalid},
			{"ShouldRefuseAnActiveString", plain(`{"active":"true"}`), ErrResponseInvalid},
			{"ShouldRefuseANullActive", plain(`{"active":null}`), ErrResponseInvalid},
			{"ShouldRefuseAnActiveOfAnotherCase", plain(`{"Active":true}`), ErrResponseInvalid},
			{"ShouldRefuseADuplicateMember", plain(`{"active":false,"active":true}`), ErrResponseInvalid},
			{"ShouldRefuseANestedDuplicateMember", plain(`{"active":true,"a":{"b":1,"b":2}}`), ErrResponseInvalid},
			{"ShouldRefuseTrailingData", plain(`{"active":true}{}`), ErrResponseInvalid},
			{"ShouldRefuseNull", plain(`null`), ErrResponseInvalid},
			{"ShouldRefuseAnArray", plain(`[true]`), ErrResponseInvalid},
			{"ShouldRefuseAPage", serveContent(http.StatusOK, "text/html", "<html>secret-value</html>"), ErrResponseInvalid},
			{"ShouldRefuseAMalformedContentType", serveContent(http.StatusOK, "application/json; charset", `{"active":true}`), ErrResponseInvalid},
			{"ShouldRefuseNoContentType", serveContent(http.StatusOK, "", `{"active":true}`), ErrResponseInvalid},
			{"ShouldRefuseASignedResponse", serveContent(http.StatusOK, contentTypeIntrospectionJWT, "a.b.c"), ErrResponseInvalid},
			{"ShouldRefuseALargeResponse", plain(`{"active":true,"a":"` + strings.Repeat("a", 512<<10) + `"}`), ErrResponseTooLarge},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newOperationTest(t, nil, nil, tc.respond)

				answer, err := test.client.Introspect(t.Context(), testToken, "")

				require.ErrorIs(t, err, tc.expected)
				assert.Nil(t, answer)
				assert.NotContains(t, err.Error(), "secret-value")
				assert.NotContains(t, err.Error(), testToken)
			})
		}
	})

	t.Run("ShouldReturnAServerError", func(t *testing.T) {
		for _, status := range []int{http.StatusCreated, http.StatusUnauthorized, http.StatusInternalServerError} {
			test := newOperationTest(t, nil, nil, serveJSON(status, map[string]any{claimActive: true, paramError: errorInvalidToken}))

			answer, err := test.client.Introspect(t.Context(), testToken, "")

			var serverError *ServerError

			require.ErrorAs(t, err, &serverError, status)
			assert.Equal(t, &ServerError{Endpoint: EndpointIntrospection, StatusCode: status, Code: errorInvalidToken}, serverError)
			assert.Nil(t, answer)
		}
	})

	t.Run("ShouldReturnAServerErrorForAnErrorMember", func(t *testing.T) {
		testCases := []struct {
			name string
			auth ClientAuth
		}{
			{"Basic", ClientSecretBasic(testSecret)},
			{"TryBoth", ClientSecretTryBoth(testSecret)},
		}

		for _, auth := range testCases {
			for _, tc := range []struct {
				name string
				body string
				code string
			}{
				{"ShouldRefuseAnActiveToken", `{"active":true,"error":"invalid_token"}`, errorInvalidToken},
				{"ShouldRefuseAnInactiveToken", `{"active":false,"error":"invalid_token"}`, errorInvalidToken},
				{"ShouldRefuseARejectedClient", `{"active":true,"error":"invalid_client"}`, errorInvalidClient},
				{"ShouldRefuseAnEmptyError", `{"active":true,"error":""}`, ""},
				{"ShouldRefuseAnErrorWhichIsNotAString", `{"active":true,"error":1}`, ""},
			} {
				t.Run(auth.name+tc.name, func(t *testing.T) {
					test := newOperationTest(t, func(c *Config) { c.Auth = auth.auth }, nil, plain(tc.body))

					answer, err := test.client.Introspect(t.Context(), testToken, "")

					var serverError *ServerError

					require.ErrorAs(t, err, &serverError)
					assert.Equal(t, &ServerError{Endpoint: EndpointIntrospection, StatusCode: http.StatusOK, Code: tc.code}, serverError)
					assert.Nil(t, answer)
				})
			}
		}
	})

	t.Run("ShouldJudgeAnErrorBeforeTheContentType", func(t *testing.T) {
		keys := newTestKeys(t)

		testCases := []struct {
			name string
			alg  SigningAlg
		}{
			{"Plain", ""},
			{"Signed", algRS256},
		}

		for _, expected := range testCases {
			for _, auth := range []struct {
				name string
				auth ClientAuth
			}{
				{"Basic", ClientSecretBasic(testSecret)},
				{"TryBoth", ClientSecretTryBoth(testSecret)},
			} {
				for _, code := range []string{errorInvalidClient, errorInvalidToken} {
					for _, response := range []struct {
						name        string
						contentType string
						body        string
					}{
						{"JSON", contentTypeJSON, `{"active":true,"error":"` + code + `"}`},
						{"NoContentType", "", `{"active":true,"error":"` + code + `"}`},
						{"Form", contentTypeForm, "active=true&error=" + code},
					} {
						t.Run(expected.name+auth.name+response.name+"_"+code, func(t *testing.T) {
							test := newOperationTest(t, func(c *Config) {
								c.Auth = auth.auth
								c.IntrospectionSigningAlg = expected.alg
								c.Keys = testPublicKeys(keys)
							}, nil, serveContent(http.StatusOK, response.contentType, response.body))

							answer, err := test.client.Introspect(t.Context(), testToken, "")

							var serverError *ServerError

							require.ErrorAs(t, err, &serverError)
							assert.Equal(t, &ServerError{Endpoint: EndpointIntrospection, StatusCode: http.StatusOK, Code: code}, serverError)
							assert.NotErrorIs(t, err, ErrResponseInvalid)
							assert.Nil(t, answer)
						})
					}
				}
			}
		}
	})

	t.Run("ShouldAcceptANullError", func(t *testing.T) {
		test := newOperationTest(t, nil, nil, plain(`{"active":true,"error":null}`))

		answer, err := test.client.Introspect(t.Context(), testToken, "")
		require.NoError(t, err)

		assert.True(t, answer.Active)
	})

	t.Run("ShouldReturnAServerErrorForAnotherStatusWhoseBodyIsNotRead", func(t *testing.T) {
		for _, respond := range []http.HandlerFunc{
			serveBody(http.StatusCreated, strings.Repeat("a", 512<<10+1)), serveTruncated(http.StatusCreated),
		} {
			test := newOperationTest(t, nil, nil, respond)

			_, err := test.client.Introspect(t.Context(), testToken, "")

			var serverError *ServerError

			require.ErrorAs(t, err, &serverError)
			assert.Equal(t, &ServerError{Endpoint: EndpointIntrospection, StatusCode: http.StatusCreated}, serverError)
		}
	})

	t.Run("ShouldSendNothing", func(t *testing.T) {
		insecure := newPlainTestServer(t, serveBody(http.StatusOK, ""))
		failure := errors.New("option failure")

		testCases := []struct {
			name     string
			changes  map[string]any
			token    string
			opts     []IntrospectOption
			expected error
		}{
			{"ShouldRefuseAnEmptyToken", nil, "", nil, ErrOptionInvalid},
			{"ShouldRefuseAFailedOption", nil, testToken, []IntrospectOption{func(*introspectOptions) error { return failure }}, failure},
			{"ShouldRefuseAnInsecureEndpoint", map[string]any{metadataIntrospectionEndpoint: insecure.URL}, testToken, nil, ErrURLInsecure},
			{"ShouldRefuseNoEndpoint", map[string]any{metadataIntrospectionEndpoint: nil}, testToken, nil, ErrEndpointMissing},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newOperationTest(t, nil, tc.changes, plain(`{"active":true}`))

				answer, err := test.client.Introspect(t.Context(), tc.token, "", tc.opts...)

				require.ErrorIs(t, err, tc.expected)
				assert.Nil(t, answer)
				assert.Empty(t, test.endpoint.requests)
				assert.Zero(t, insecure.calls.Load())
			})
		}
	})
}

func TestIntrospectionScopes(t *testing.T) {
	testCases := []struct {
		name     string
		claims   Claims
		expected []string
	}{
		{"ShouldHaveNoneWithoutClaims", nil, nil},
		{"ShouldSplitAString", Claims{paramScope: " a  b "}, []string{"a", "b"}},
		{"ShouldHaveNoneOfAnEmptyString", Claims{paramScope: ""}, []string{}},
		{"ShouldAcceptAnArray", Claims{paramScope: []any{"a", "b"}}, []string{"a", "b"}},
		{"ShouldNotReadANumber", Claims{paramScope: 1.0}, nil},
		{"ShouldNotReadAnArrayWithANumber", Claims{paramScope: []any{"a", 1.0}}, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, Introspection{Active: true, Claims: tc.claims}.Scopes())
		})
	}
}

func TestIntrospectionShouldPrintNoClaim(t *testing.T) {
	answer := Introspection{Active: true, Claims: Claims{ClaimSubject: "secret-sub", paramUsername: "secret-name"}}

	buffer := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(buffer, nil))
	logger.Info("introspection", "value", answer)
	logger.Info("introspection", "pointer", &answer)

	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%d"}
	outputs := append(make([]string, 0, 2+2*len(verbs)), buffer.String(), answer.GoString())

	for _, verb := range verbs {
		outputs = append(outputs, fmt.Sprintf(verb, answer), fmt.Sprintf(verb, &answer))
	}

	for _, output := range outputs {
		assert.Contains(t, output, "Introspection{active: true}")
		assert.NotContains(t, output, "secret")
	}

	stored, err := json.Marshal(answer)
	require.NoError(t, err)
	assert.JSONEq(t, `{"active":true,"claims":{"sub":"secret-sub","username":"secret-name"}}`, string(stored))

	stored, err = json.Marshal(Introspection{})
	require.NoError(t, err)
	assert.JSONEq(t, `{"active":false}`, string(stored))
}

func TestIntrospectSigned(t *testing.T) {
	keys := newTestKeys(t)

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	signed := func(c *Config) {
		c.IntrospectionSigningAlg = algRS256
		c.Keys = testPublicKeys(keys)
	}

	token := func(t *testing.T, issuer string, key any, alg SigningAlg, typ any, changes map[string]any) string {
		t.Helper()

		payload, err := json.Marshal(introspectionClaims(issuer, changes))
		require.NoError(t, err)

		return signPayload(t, key, alg, typ, payload)
	}

	respond := func(body string) http.HandlerFunc {
		return serveContent(http.StatusOK, contentTypeIntrospectionJWT, body)
	}

	run := func(t *testing.T, configure func(*Config), build func(issuer string) http.HandlerFunc) (*Introspection, operationTest, error) {
		t.Helper()

		test := newOperationTest(t, configure, nil, nil)
		test.endpoint.responses = []http.HandlerFunc{build(test.provider.URL)}

		answer, err := test.client.Introspect(t.Context(), testToken, "")

		return answer, test, err
	}

	at := func(offset time.Duration) int64 { return testNow.Add(offset).Unix() }

	t.Run("ShouldReturnTheAnswer", func(t *testing.T) {
		testCases := []struct {
			name      string
			configure func(*Config)
			typ       string
			changes   map[string]any
			before    string
			after     string
		}{
			{name: "ShouldAcceptTheClientID"},
			{name: "ShouldAcceptTheConfiguredAudience", configure: func(c *Config) { c.IntrospectionAudience = "https://rs.example.com" }, changes: map[string]any{claimAudience: "https://rs.example.com"}},
			{name: "ShouldAcceptSeveralAudiencesWithoutAzp", changes: map[string]any{claimAudience: []string{"other", "client"}}},
			{name: "ShouldAcceptAMediaTypeAsTheType", typ: "application/Token-Introspection+JWT"},
			{name: "ShouldAcceptSurroundingWhiteSpace", before: " ", after: "\r\n"},
			{name: "ShouldAcceptATimeBeforeTheRequestWithinTheLeeway", changes: map[string]any{claimIssuedAt: at(-time.Minute)}},
			{name: "ShouldAcceptATimeInTheFutureWithinTheLeeway", changes: map[string]any{claimIssuedAt: at(time.Minute)}},
			{name: "ShouldAcceptAnExpiryWithinTheLeeway", changes: map[string]any{claimExpiry: at(-time.Minute + time.Second)}},
			{name: "ShouldAcceptANotBeforeWithinTheLeeway", changes: map[string]any{claimNotBefore: at(time.Minute)}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				typ := tc.typ
				if typ == "" {
					typ = jwtTypeIntrospection
				}

				answer, test, err := run(t, func(c *Config) {
					signed(c)

					if tc.configure != nil {
						tc.configure(c)
					}
				}, func(issuer string) http.HandlerFunc {
					return respond(tc.before + token(t, issuer, keys.rsa, algRS256, typ, tc.changes) + tc.after)
				})
				require.NoError(t, err)

				assert.Equal(t, &Introspection{Active: true, Claims: Claims{ClaimSubject: "john", paramScope: "read"}}, answer)

				require.Len(t, test.endpoint.requests, 1)
				assert.Equal(t, contentTypeIntrospectionJWT, test.endpoint.requests[0].header.Get(headerAccept))
			})
		}
	})

	t.Run("ShouldReturnAnInactiveToken", func(t *testing.T) {
		answer, _, err := run(t, signed, func(issuer string) http.HandlerFunc {
			return respond(token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection,
				map[string]any{claimTokenIntrospection: map[string]any{claimActive: false, ClaimSubject: "john"}}))
		})
		require.NoError(t, err)

		assert.Equal(t, &Introspection{}, answer)
	})

	t.Run("ShouldMeasureTheAgeFromBeforeTheRequest", func(t *testing.T) {
		var offset atomic.Int64

		answer, _, err := run(t, func(c *Config) {
			signed(c)
			c.Clock = func() time.Time { return testNow.Add(time.Duration(offset.Load())) }
		}, func(issuer string) http.HandlerFunc {
			success := respond(token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection, map[string]any{claimIssuedAt: at(-time.Minute)}))

			return func(w http.ResponseWriter, r *http.Request) {
				offset.Store(int64(time.Hour))
				success(w, r)
			}
		})
		require.NoError(t, err)

		assert.True(t, answer.Active)
	})

	t.Run("ShouldCompareTheTimeOfTheRequestInWholeSeconds", func(t *testing.T) {
		testCases := []struct {
			name     string
			leeway   time.Duration
			issued   time.Duration
			expected error
		}{
			{"ShouldAcceptTheSecondOfTheRequest", time.Millisecond, 0, nil},
			{"ShouldRefuseTheSecondBefore", time.Millisecond, -time.Second, ErrClaimInvalid},
			{"ShouldAcceptTheSecondOfTheRequestWithoutALeeway", -1, 0, nil},
			{"ShouldRefuseTheSecondBeforeWithoutALeeway", -1, -time.Second, ErrClaimInvalid},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, err := run(t, func(c *Config) {
					signed(c)
					c.Leeway = tc.leeway
					c.Clock = func() time.Time { return testNow.Add(999 * time.Millisecond) }
				}, func(issuer string) http.HandlerFunc {
					return respond(token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection, map[string]any{claimIssuedAt: at(tc.issued)}))
				})

				require.ErrorIs(t, err, tc.expected)
			})
		}
	})

	t.Run("ShouldCheckTheTimesAfterTheResponse", func(t *testing.T) {
		var offset atomic.Int64

		answer, _, err := run(t, func(c *Config) {
			signed(c)
			c.Clock = func() time.Time { return testNow.Add(time.Duration(offset.Load())) }
		}, func(issuer string) http.HandlerFunc {
			success := respond(token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection, map[string]any{claimExpiry: at(30 * time.Minute)}))

			return func(w http.ResponseWriter, r *http.Request) {
				offset.Store(int64(time.Hour))
				success(w, r)
			}
		})

		require.ErrorIs(t, err, ErrClaimInvalid)
		assert.Contains(t, err.Error(), "'exp' claim")
		assert.Nil(t, answer)
	})

	t.Run("ShouldKeepAnErrorMemberOfASignedResponse", func(t *testing.T) {
		answer, _, err := run(t, signed, func(issuer string) http.HandlerFunc {
			return respond(token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection,
				map[string]any{claimTokenIntrospection: map[string]any{claimActive: true, paramError: "value"}}))
		})
		require.NoError(t, err)

		assert.Equal(t, &Introspection{Active: true, Claims: Claims{paramError: "value"}}, answer)
	})

	type set = map[string]any

	t.Run("ShouldRefuseTheClaims", func(t *testing.T) {
		testCases := []struct {
			name    string
			changes set
			claim   string
		}{
			{"ShouldRefuseNoIssuer", set{claimIssuer: nil}, paramIssuer},
			{"ShouldRefuseAnotherIssuer", set{claimIssuer: "secret-value"}, paramIssuer},
			{"ShouldRefuseAnIssuerArray", set{claimIssuer: []string{"secret-value"}}, paramIssuer},
			{"ShouldRefuseNoAudience", set{claimAudience: nil}, claimAudience},
			{"ShouldRefuseAnotherAudience", set{claimAudience: "secret-value"}, claimAudience},
			{"ShouldRefuseAnAudienceWithANumber", set{claimAudience: []any{"client", 1}}, claimAudience},
			{"ShouldRefuseNoIssuedAt", set{claimIssuedAt: nil}, claimIssuedAt},
			{"ShouldRefuseAnIssuedAtString", set{claimIssuedAt: "secret-value"}, claimIssuedAt},
			{"ShouldRefuseAFutureIssuedAt", set{claimIssuedAt: at(time.Minute + time.Second)}, claimIssuedAt},
			{"ShouldRefuseAnOldIssuedAt", set{claimIssuedAt: at(-time.Minute - time.Second)}, claimIssuedAt},
			{"ShouldRefuseNoIntrospection", set{claimTokenIntrospection: nil, "active": true}, claimTokenIntrospection},
			{"ShouldRefuseAnIntrospectionString", set{claimTokenIntrospection: "secret-value"}, claimTokenIntrospection},
			{"ShouldRefuseNoActive", set{claimTokenIntrospection: set{ClaimSubject: "secret-value"}}, claimTokenIntrospection},
			{"ShouldRefuseAnActiveString", set{claimTokenIntrospection: set{claimActive: "true"}}, claimTokenIntrospection},
			{"ShouldRefuseAPassedExpiry", set{claimExpiry: at(-time.Minute)}, claimExpiry},
			{"ShouldRefuseAnExpiryString", set{claimExpiry: "secret-value"}, claimExpiry},
			{"ShouldRefuseAFutureNotBefore", set{claimNotBefore: at(time.Minute + time.Second)}, claimNotBefore},
			{"ShouldRefuseANotBeforeString", set{claimNotBefore: "secret-value"}, claimNotBefore},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				answer, _, err := run(t, signed, func(issuer string) http.HandlerFunc {
					return respond(token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection, tc.changes))
				})

				require.ErrorIs(t, err, ErrResponseInvalid)
				require.ErrorIs(t, err, ErrClaimInvalid)
				assert.Contains(t, err.Error(), "'"+tc.claim+"' claim")
				assert.NotContains(t, err.Error(), "secret-value")
				assert.Nil(t, answer)
			})
		}

		t.Run("ShouldRefuseTheClientIDWhenAnAudienceIsConfigured", func(t *testing.T) {
			_, _, err := run(t, func(c *Config) {
				signed(c)
				c.IntrospectionAudience = "https://rs.example.com"
			}, func(issuer string) http.HandlerFunc {
				return respond(token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection, nil))
			})

			require.ErrorIs(t, err, ErrClaimInvalid)
		})
	})

	t.Run("ShouldRefuseTheType", func(t *testing.T) {
		for _, typ := range []any{nil, "JWT", jwtTypeAccessToken, "token-introspection", "secret-value"} {
			answer, _, err := run(t, signed, func(issuer string) http.HandlerFunc {
				return respond(token(t, issuer, keys.rsa, algRS256, typ, nil))
			})

			require.ErrorIs(t, err, ErrResponseInvalid, typ)
			require.ErrorIs(t, err, ErrClaimInvalid, typ)
			assert.Contains(t, err.Error(), "'typ'")
			assert.NotContains(t, err.Error(), "secret-value")
			assert.Nil(t, answer)
		}
	})

	t.Run("ShouldRefuseTheResponse", func(t *testing.T) {
		fixed := func(response http.HandlerFunc) func(*testing.T, string) http.HandlerFunc {
			return func(*testing.T, string) http.HandlerFunc { return response }
		}

		signedWith := func(key any, alg SigningAlg) func(*testing.T, string) http.HandlerFunc {
			return func(t *testing.T, issuer string) http.HandlerFunc {
				return respond(token(t, issuer, key, alg, jwtTypeIntrospection, nil))
			}
		}

		payload := func(body string) func(*testing.T, string) http.HandlerFunc {
			return func(t *testing.T, _ string) http.HandlerFunc {
				return respond(signPayload(t, keys.rsa, algRS256, jwtTypeIntrospection, []byte(body)))
			}
		}

		asJSON := func(t *testing.T, issuer string) http.HandlerFunc {
			return serveContent(http.StatusOK, contentTypeJSON, token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection, nil))
		}

		testCases := []struct {
			name      string
			configure func(*Config)
			respond   func(*testing.T, string) http.HandlerFunc
			expected  []error
		}{
			{name: "ShouldRefusePlainJSON", respond: fixed(serveJSON(http.StatusOK, set{claimActive: true})), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseATokenAsJSON", respond: asJSON, expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnUnsignedBody", respond: fixed(respond(`{"active":true}`)), expected: []error{ErrResponseInvalid, ErrSignatureInvalid}},
			{name: "ShouldRefuseAnotherKey", respond: signedWith(other, algRS256), expected: []error{ErrResponseInvalid, ErrSignatureInvalid}},
			{name: "ShouldRefuseAnotherAlgorithm", respond: signedWith(keys.ecdsa, algES256), expected: []error{ErrResponseInvalid, ErrSignatureInvalid}},
			{name: "ShouldRefuseAnUnknownKey", configure: func(c *Config) { c.Keys = StaticKeys(&jose.JSONWebKeySet{}) }, respond: signedWith(keys.rsa, algRS256), expected: []error{ErrResponseInvalid, ErrKeyNotFound}},
			{name: "ShouldRefuseNull", respond: payload(`null`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseAnArray", respond: payload(`["secret-value"]`), expected: []error{ErrResponseInvalid}},
			{name: "ShouldRefuseADuplicateMember", respond: payload(`{"iss":"a","iss":"secret-value"}`), expected: []error{ErrResponseInvalid}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				answer, _, err := run(t, func(c *Config) {
					signed(c)

					if tc.configure != nil {
						tc.configure(c)
					}
				}, func(issuer string) http.HandlerFunc { return tc.respond(t, issuer) })

				for _, expected := range tc.expected {
					require.ErrorIs(t, err, expected)
				}

				assert.NotContains(t, err.Error(), "secret-value")
				assert.NotContains(t, err.Error(), testToken)
				assert.Nil(t, answer)
			})
		}
	})

	t.Run("ShouldReturnTheErrorResponseWhichIsJSON", func(t *testing.T) {
		_, _, err := run(t, signed, func(string) http.HandlerFunc {
			return respondWithError(http.StatusUnauthorized, errorInvalidClient)
		})

		var serverError *ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, &ServerError{Endpoint: EndpointIntrospection, StatusCode: http.StatusUnauthorized, Code: errorInvalidClient}, serverError)
	})

	t.Run("ShouldNotBlameTheResponseForAKeyFailure", func(t *testing.T) {
		failure := errors.New("keys unavailable")

		answer, _, err := run(t, func(c *Config) {
			signed(c)
			c.Keys = keySourceFunc(func(context.Context, string, bool) (*jose.JSONWebKeySet, error) { return nil, failure })
		}, func(issuer string) http.HandlerFunc {
			return respond(token(t, issuer, keys.rsa, algRS256, jwtTypeIntrospection, nil))
		})

		require.ErrorIs(t, err, failure)
		require.ErrorIs(t, err, ErrKeysUnavailable)
		assert.NotErrorIs(t, err, ErrResponseInvalid)
		assert.Nil(t, answer)
	})

	t.Run("ShouldNotSendTheTokenWithoutKeysToVerifyTheResponse", func(t *testing.T) {
		test := newOperationTest(t, func(c *Config) {
			c.IntrospectionSigningAlg = algRS256
			c.Scopes = nil
		}, set{"jwks_uri": nil}, serveJSON(http.StatusOK, set{claimActive: true}))

		_, err := test.client.Introspect(t.Context(), testToken, "")

		require.ErrorIs(t, err, ErrEndpointMissing)
		assert.Empty(t, test.endpoint.requests)
	})

	t.Run("ShouldRefuseAnAlgorithmWhichIsNotAdvertised", func(t *testing.T) {
		test := newOperationTest(t, signed, set{"introspection_signing_alg_values_supported": []string{algES256}},
			serveJSON(http.StatusOK, set{claimActive: true}))

		_, err := test.client.Introspect(t.Context(), testToken, "")

		require.ErrorIs(t, err, ErrMetadataUnsupported)
		assert.Empty(t, test.endpoint.requests)

		_, err = test.client.Authorize(t.Context(), "https://app.example.com/callback")
		assert.NoError(t, err)
	})

	t.Run("ShouldRefuseAnUnsupportedAlgorithm", func(t *testing.T) {
		config := newTestProvider(t).config()
		config.IntrospectionSigningAlg = algHS256

		_, err := NewClient(config)

		assert.ErrorIs(t, err, ErrConfigInvalid)
	})
}

func FuzzIntrospect(f *testing.F) {
	f.Add(http.StatusOK, contentTypeJSON, []byte(`{"active":true,"sub":"john","scope":"a b"}`))
	f.Add(http.StatusOK, contentTypeJSON, []byte(`{"active":false,"sub":"john"}`))
	f.Add(http.StatusOK, contentTypeJSON, []byte(`{"active":"true"}`))
	f.Add(http.StatusOK, contentTypeJSON, []byte(`{"active":false,"active":true}`))
	f.Add(http.StatusOK, contentTypeForm, []byte(`active=true`))
	f.Add(http.StatusOK, contentTypeJSON, []byte(`{"active":true,"error":"invalid_token"}`))
	f.Add(http.StatusOK, contentTypeIntrospectionJWT, []byte(`a.b.c`))
	f.Add(http.StatusUnauthorized, contentTypeJSON, []byte(`{"active":true}`))

	client, err := NewClient(Config{Issuer: "https://issuer.example", ClientID: "client", Auth: NoClientSecret()})
	require.NoError(f, err)

	f.Fuzz(func(t *testing.T, status int, contentType string, body []byte) {
		answer, err := client.readIntrospection(t.Context(), &resolvedMetadata{}, newTestResponse(status, contentType, string(body)), testNow)
		if err != nil {
			assert.Nil(t, answer)

			return
		}

		_ = answer.Scopes()

		if !answer.Active {
			assert.Nil(t, answer.Claims)

			return
		}

		var members map[string]any

		require.NoError(t, jsonv2.Unmarshal(body, &members))
		assert.Equal(t, true, members[claimActive])
		assert.Equal(t, http.StatusOK, status)
		assert.Nil(t, members[paramError])
		assert.NotContains(t, answer.Claims, "active")
	})
}

func introspectionClaims(issuer string, changes map[string]any) map[string]any {
	claims := map[string]any{
		claimIssuer:             issuer,
		claimAudience:           "client",
		claimIssuedAt:           testNow.Unix(),
		claimTokenIntrospection: map[string]any{claimActive: true, ClaimSubject: "john", paramScope: "read"},
	}

	maps.Copy(claims, changes)
	maps.DeleteFunc(claims, func(_ string, value any) bool { return value == nil })

	return claims
}
