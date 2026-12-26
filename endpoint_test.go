// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostForm(t *testing.T) {
	t.Run("ShouldSendAnAuthenticatedForm", func(t *testing.T) {
		client, provider, endpoint := newTestPostClient(t, ClientSecretPost(testSecret), respondToken)
		form := url.Values{paramGrantType: {grantTypeClientCredentials}}

		resolved, err := client.resolve(t.Context())
		require.NoError(t, err)

		response, err := client.postForm(t.Context(), resolved, EndpointToken, provider.URL+"/token", form, limitToken, nil)
		require.NoError(t, err)

		assert.Equal(t, http.StatusOK, response.Status)
		assert.Equal(t, url.Values{paramGrantType: {grantTypeClientCredentials}}, form, "the form of the caller is not modified")

		require.Len(t, endpoint.requests, 1)
		request := endpoint.requests[0]

		assert.Equal(t, http.MethodPost, request.method)
		assert.Equal(t, contentTypeJSON, request.header.Get(headerAccept))
		assert.Equal(t, contentTypeForm, request.header.Get(headerContentType))
		assert.Equal(t, url.Values{paramGrantType: {grantTypeClientCredentials}, paramClientID: {"client"}, paramClientSecret: {testSecret}}, request.form)
	})

	t.Run("ShouldGiveTheAuthenticationTheTokenEndpoint", func(t *testing.T) {
		var seen AuthRequest

		client, provider, _ := newTestPostClient(t, authFunc(func(req *AuthRequest) error {
			seen = *req

			return nil
		}), respondToken)

		_, err := postTestForm(t, client, provider.URL+"/par")
		require.NoError(t, err)

		assert.Equal(t, "client", seen.ClientID)
		assert.Equal(t, provider.URL, seen.Issuer)
		assert.Equal(t, provider.URL+"/token", seen.TokenEndpoint)
		assert.Equal(t, testNow, seen.Now)
		assert.NotNil(t, seen.Rand)
	})

	t.Run("ShouldNotSendWhenTheAuthenticationFails", func(t *testing.T) {
		failure := errors.New("no key")

		client, provider, endpoint := newTestPostClient(t, authFunc(func(*AuthRequest) error { return failure }), respondToken)

		_, err := postTestForm(t, client, provider.URL+"/token")

		require.ErrorIs(t, err, failure)
		assert.Empty(t, endpoint.requests)
	})

	t.Run("ShouldNotFollowARedirect", func(t *testing.T) {
		client, provider, endpoint := newTestPostClient(t, ClientSecretBasic(testSecret), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/par", http.StatusTemporaryRedirect)
		})

		_, err := postTestForm(t, client, provider.URL+"/token")

		require.ErrorIs(t, err, ErrRedirectRefused)
		assert.Len(t, endpoint.requests, 1)
	})

	t.Run("ShouldLimitTheResponse", func(t *testing.T) {
		client, provider, _ := newTestPostClient(t, ClientSecretBasic(testSecret), respondToken)

		resolved, err := client.resolve(t.Context())
		require.NoError(t, err)

		_, err = client.postForm(t.Context(), resolved, EndpointPAR, provider.URL+"/par", url.Values{}, 4, nil)

		require.ErrorIs(t, err, ErrResponseTooLarge)
	})
}

func TestPostFormTryBoth(t *testing.T) {
	testCases := []struct {
		name   string
		reject http.HandlerFunc
	}{
		{"ShouldTryPostAfterStatusUnauthorized", respondUnauthorized},
		{"ShouldTryPostAfterALargeStatusUnauthorized", serveBody(http.StatusUnauthorized, strings.Repeat("a", int(limitToken)+1))},
		{"ShouldTryPostAfterInvalidClient", respondInvalidClient},
		{"ShouldTryPostAfterInvalidClientWithStatusOK", serveJSON(http.StatusOK, map[string]any{paramError: errorInvalidClient})},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), tc.reject, respondToken)

			response, err := postTestForm(t, client, provider.URL+"/token")
			require.NoError(t, err)

			assert.Equal(t, http.StatusOK, response.Status)
			assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost}, endpoint.used())
			assert.Equal(t, url.Values{paramGrantType: {grantTypeClientCredentials}}, endpoint.requests[0].form)
			assert.Empty(t, endpoint.requests[1].header.Get(headerAuthorization))

			_, err = postTestForm(t, client, provider.URL+"/par")
			require.NoError(t, err)

			assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost, methodClientSecretPost}, endpoint.used())
		})
	}

	t.Run("ShouldNotRememberAfterAFailure", func(t *testing.T) {
		testCases := []struct {
			name    string
			status  int
			respond http.HandlerFunc
		}{
			{"ShouldNotRememberAfterInvalidGrant", http.StatusBadRequest, respondInvalidGrant},
			{"ShouldNotRememberAfterInvalidRequest", http.StatusBadRequest, serveJSON(http.StatusBadRequest, map[string]any{paramError: errorInvalidRequest})},
			{"ShouldNotRememberAfterTooManyRequests", http.StatusTooManyRequests, serveJSON(http.StatusTooManyRequests, map[string]any{})},
			{"ShouldNotRememberAfterInternalServerError", http.StatusInternalServerError, serveJSON(http.StatusInternalServerError, map[string]any{})},
			{"ShouldNotRememberAfterAnErrorWithStatusOK", http.StatusOK, serveJSON(http.StatusOK, map[string]any{paramError: "bad_verification_code"})},
			{"ShouldNotRememberAfterServiceUnavailable", http.StatusServiceUnavailable, serveJSON(http.StatusServiceUnavailable, map[string]any{})},
			{"ShouldNotRememberAfterAnHTMLPage", http.StatusOK, serveBody(http.StatusOK, "<html>maintenance</html>")},
			{"ShouldNotRememberAfterAnEmptyBody", http.StatusOK, serveBody(http.StatusOK, "")},
			{"ShouldNotRememberAfterNoContent", http.StatusNoContent, serveBody(http.StatusNoContent, "")},
			{"ShouldNotRememberAfterATruncatedBody", http.StatusOK, serveTyped(contentTypeJSON, `{"access_token":"a`)},
			{"ShouldNotRememberAfterDuplicateMembers", http.StatusOK, serveTyped(contentTypeJSON, `{"error":"invalid_client","error":"invalid_client"}`)},
			{"ShouldNotRememberAfterAnEmptyTextBody", http.StatusOK, serveTyped(contentTypeText, "")},
			{"ShouldNotRememberAfterAMaintenanceMessage", http.StatusOK, serveTyped(contentTypeText, "Service is down for maintenance")},
			{"ShouldNotRememberAfterAnEmptyObject", http.StatusOK, serveTyped(contentTypeJSON, `{}`)},
			{"ShouldNotRememberAfterAnEmptyAccessToken", http.StatusOK, serveTyped(contentTypeJSON, `{"access_token":"","token_type":"Bearer"}`)},
			{"ShouldNotRememberAfterARequestURIWhichIsNotAString", http.StatusOK, serveTyped(contentTypeJSON, `{"request_uri":1}`)},
			{"ShouldNotRememberAfterATokenWithAnError", http.StatusOK, serveTyped(contentTypeJSON, `{"access_token":"at","token_type":"Bearer","error":"invalid_grant"}`)},
		}

		for _, other := range testCases {
			t.Run(other.name, func(t *testing.T) {
				client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), other.respond, respondUnauthorized, respondToken)

				response, err := postTestForm(t, client, provider.URL+"/token")
				require.NoError(t, err)

				assert.Equal(t, other.status, response.Status)
				assert.Equal(t, []string{methodClientSecretBasic}, endpoint.used())
				assert.Nil(t, client.method.Load())

				response, err = postTestForm(t, client, provider.URL+"/token")
				require.NoError(t, err)

				assert.Equal(t, http.StatusOK, response.Status)

				_, err = postTestForm(t, client, provider.URL+"/token")
				require.NoError(t, err)

				assert.Equal(t, []string{
					methodClientSecretBasic,
					methodClientSecretBasic, methodClientSecretPost,
					methodClientSecretPost,
				}, endpoint.used())
			})

			t.Run(other.name+"FromTheSecondMethod", func(t *testing.T) {
				client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondUnauthorized, other.respond)

				response, err := postTestForm(t, client, provider.URL+"/token")
				require.NoError(t, err)

				assert.Equal(t, other.status, response.Status)
				assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost}, endpoint.used())
				assert.Nil(t, client.method.Load())
			})
		}
	})

	t.Run("ShouldRememberAfterASuccess", func(t *testing.T) {
		testCases := []struct {
			name    string
			respond http.HandlerFunc
		}{
			{"ShouldRememberAfterAnAccessToken", respondToken},
			{"ShouldRememberAfterAFormEncodedAccessToken", serveTyped(contentTypeText, "access_token=at&token_type=Bearer")},
			{"ShouldRememberAfterARequestURI", serveJSON(http.StatusCreated, map[string]any{paramRequestURI: "urn:example", paramExpiresIn: 60})},
		}

		for _, success := range testCases {
			t.Run(success.name, func(t *testing.T) {
				client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondUnauthorized, success.respond)

				for range 2 {
					_, err := postTestForm(t, client, provider.URL+"/token")
					require.NoError(t, err)
				}

				assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost, methodClientSecretPost}, endpoint.used())
			})
		}
	})

	t.Run("ShouldForgetTheMethodAfterARejection", func(t *testing.T) {
		testCases := []struct {
			name    string
			status  int
			respond http.HandlerFunc
		}{
			{"ShouldForgetTheMethodAfterStatusUnauthorized", http.StatusUnauthorized, respondUnauthorized},
			{"ShouldForgetTheMethodAfterInvalidClient", http.StatusBadRequest, respondInvalidClient},
		}

		for _, rejection := range testCases {
			t.Run(rejection.name, func(t *testing.T) {
				client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondToken, rejection.respond, rejection.respond, respondToken)

				_, err := postTestForm(t, client, provider.URL+"/token")
				require.NoError(t, err)

				response, err := postTestForm(t, client, provider.URL+"/token")
				require.NoError(t, err)

				assert.Equal(t, rejection.status, response.Status)
				assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretBasic}, endpoint.used())

				for range 2 {
					response, err = postTestForm(t, client, provider.URL+"/token")
					require.NoError(t, err)

					assert.Equal(t, http.StatusOK, response.Status)
				}

				assert.Equal(t, []string{
					methodClientSecretBasic,
					methodClientSecretBasic,
					methodClientSecretBasic, methodClientSecretPost,
					methodClientSecretPost,
				}, endpoint.used())
			})
		}
	})

	t.Run("ShouldKeepTheMethodAfterAnotherFailure", func(t *testing.T) {
		client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondUnauthorized, respondToken,
			respondInvalidGrant, serveJSON(http.StatusServiceUnavailable, map[string]any{}), func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler)
			}, respondToken)

		for range 5 {
			_, _ = postTestForm(t, client, provider.URL+"/token")
		}

		assert.Equal(t, append([]string{methodClientSecretBasic}, slices.Repeat([]string{methodClientSecretPost}, 5)...), endpoint.used())
	})

	t.Run("ShouldNotForgetAMethodWhichReplacedTheRejectedOne", func(t *testing.T) {
		received, release := make(chan struct{}), make(chan struct{})

		client, provider, _ := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondToken, func(w http.ResponseWriter, r *http.Request) {
			close(received)
			<-release
			respondUnauthorized(w, r)
		})

		_, err := postTestForm(t, client, provider.URL+"/token")
		require.NoError(t, err)

		done := make(chan error, 1)

		go func() {
			_, err := postTestForm(t, client, provider.URL+"/token")
			done <- err
		}()

		<-received

		newer := ClientSecretPost(testSecret)
		client.method.Store(&newer)
		close(release)

		require.NoError(t, <-done)
		assert.Same(t, &newer, client.method.Load())
	})

	t.Run("ShouldReturnBothRejections", func(t *testing.T) {
		client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondUnauthorized, respondInvalidClient)

		response, err := postTestForm(t, client, provider.URL+"/token")
		assert.Nil(t, response)

		joined, ok := err.(interface{ Unwrap() []error })
		require.True(t, ok)
		require.Len(t, joined.Unwrap(), 2)

		assert.Equal(t, &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusUnauthorized}, joined.Unwrap()[0])
		assert.Equal(t, &ServerError{Endpoint: EndpointToken, StatusCode: http.StatusBadRequest, Code: errorInvalidClient}, joined.Unwrap()[1])
		assert.NotContains(t, err.Error(), testSecret)
		assert.Len(t, endpoint.requests, 2)

		_, err = postTestForm(t, client, provider.URL+"/token")
		require.Error(t, err)
		assert.Len(t, endpoint.requests, 4)
	})

	t.Run("ShouldReturnTheRejectionAndTheSecondFailure", func(t *testing.T) {
		client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondUnauthorized, func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		})

		_, err := postTestForm(t, client, provider.URL+"/token")

		var server *ServerError

		require.ErrorAs(t, err, &server)
		assert.Equal(t, http.StatusUnauthorized, server.StatusCode)
		assert.Contains(t, err.Error(), "request failed")
		assert.Len(t, endpoint.requests, 2)
	})

	t.Run("ShouldNotTryPostAfterATransportFailure", func(t *testing.T) {
		client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		}, respondToken)

		_, err := postTestForm(t, client, provider.URL+"/token")

		require.Error(t, err)
		assert.Len(t, endpoint.requests, 1)

		assert.Nil(t, client.method.Load())
	})

	t.Run("ShouldAllowConcurrentFirstCalls", func(t *testing.T) {
		client, provider, _ := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondToken)

		var group sync.WaitGroup

		for range 8 {
			group.Go(func() {
				_, err := postTestForm(t, client, provider.URL+"/token")
				assert.NoError(t, err)
			})
		}

		group.Wait()
	})
}

func TestPostFormShouldNotRetryOtherMethods(t *testing.T) {
	testCases := []struct {
		name string
		auth ClientAuth
	}{
		{"ShouldSendBasicOnce", ClientSecretBasic(testSecret)},
		{"ShouldSendPostOnce", ClientSecretPost(testSecret)},
		{"ShouldSendNoSecretOnce", NoClientSecret()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client, provider, endpoint := newTestPostClient(t, tc.auth, respondUnauthorized)

			response, err := postTestForm(t, client, provider.URL+"/token")
			require.NoError(t, err)

			assert.Equal(t, http.StatusUnauthorized, response.Status)
			assert.Len(t, endpoint.requests, 1)
		})
	}
}

func TestPostFormEndpoints(t *testing.T) {
	var (
		pending  = serveJSON(http.StatusBadRequest, map[string]any{paramError: errorAuthorizationPending})
		slowDown = serveJSON(http.StatusBadRequest, map[string]any{paramError: errorSlowDown})
		device   = serveJSON(http.StatusOK, map[string]any{paramDeviceCode: "dc"})
		active   = serveJSON(http.StatusOK, map[string]any{claimActive: true})
		signed   = serveTyped("application/token-introspection+jwt; charset=utf-8", "a.b.c")
	)

	testCases := []struct {
		name     string
		endpoint Endpoint
		respond  http.HandlerFunc
	}{
		{"ShouldRememberAfterADeviceCode", EndpointDeviceAuthorization, device},
		{"ShouldRememberAfterAuthorizationPending", EndpointToken, pending},
		{"ShouldRememberAfterSlowDown", EndpointToken, slowDown},
		{"ShouldRememberAfterAnEmptyRevocation", EndpointRevocation, serveBody(http.StatusOK, "")},
		{"ShouldRememberAfterARevocationWithAPage", EndpointRevocation, serveBody(http.StatusOK, "<html>ok</html>")},
		{"ShouldRememberAfterARevocationWithAnError", EndpointRevocation, respondWithError(http.StatusOK, errorUnsupportedTokenType)},
		{"ShouldRememberAfterAnActiveToken", EndpointIntrospection, active},
		{"ShouldRememberAfterAnInactiveToken", EndpointIntrospection, serveJSON(http.StatusOK, map[string]any{claimActive: false})},
		{"ShouldRememberAfterASignedIntrospection", EndpointIntrospection, signed},
	}

	for _, success := range testCases {
		t.Run(success.name, func(t *testing.T) {
			client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondUnauthorized, success.respond)

			for range 2 {
				_, err := postEndpointForm(t, client, success.endpoint, provider.URL+"/token", limitToken)
				require.NoError(t, err)
			}

			assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost, methodClientSecretPost}, endpoint.used())
		})
	}

	t.Run("ShouldNotRememberAfterAnUnusableResponse", func(t *testing.T) {
		testCases := []struct {
			name     string
			endpoint Endpoint
			respond  http.HandlerFunc
		}{
			{"ShouldNotRememberAfterAnEmptyDeviceCode", EndpointDeviceAuthorization, serveJSON(http.StatusOK, map[string]any{paramDeviceCode: ""})},
			{"ShouldNotRememberAfterADeviceCodeWhichIsNotAString", EndpointDeviceAuthorization, serveJSON(http.StatusOK, map[string]any{paramDeviceCode: 1})},
			{"ShouldNotRememberAfterADeviceCodeWithAnError", EndpointDeviceAuthorization, serveJSON(http.StatusOK, map[string]any{paramDeviceCode: "dc", paramError: "x"})},
			{"ShouldNotRememberAfterAFailedDeviceCode", EndpointDeviceAuthorization, serveJSON(http.StatusBadRequest, map[string]any{paramDeviceCode: "dc"})},
			{"ShouldNotRememberAfterADeviceCodeOfTheTokenEndpoint", EndpointToken, device},
			{"ShouldNotRememberAfterPendingAtAnotherEndpoint", EndpointDeviceAuthorization, pending},
			{"ShouldNotRememberAfterAccessDenied", EndpointToken, respondWithError(http.StatusBadRequest, errorAccessDenied)},
			{"ShouldNotRememberAfterARevocationWithStatusNoContent", EndpointRevocation, serveBody(http.StatusNoContent, "")},
			{"ShouldNotRememberAfterAFailedRevocation", EndpointRevocation, serveBody(http.StatusServiceUnavailable, "")},
			{"ShouldNotRememberAfterAnActiveWhichIsNotABoolean", EndpointIntrospection, serveJSON(http.StatusOK, map[string]any{claimActive: "true"})},
			{"ShouldNotRememberAfterNoActive", EndpointIntrospection, serveJSON(http.StatusOK, map[string]any{})},
			{"ShouldNotRememberAfterActiveWithAnError", EndpointIntrospection, serveJSON(http.StatusOK, map[string]any{claimActive: true, paramError: "x"})},
			{"ShouldNotRememberAfterActiveWithStatusCreated", EndpointIntrospection, serveJSON(http.StatusCreated, map[string]any{claimActive: true})},
			{"ShouldNotRememberAfterAnActiveOfTheTokenEndpoint", EndpointToken, active},
			{"ShouldNotRememberAfterASignedResponseOfTheTokenEndpoint", EndpointToken, signed},
			{"ShouldNotRememberAfterAFailedSignedResponse", EndpointIntrospection, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(headerContentType, contentTypeIntrospectionJWT)
				w.WriteHeader(http.StatusInternalServerError)
			}},
		}

		for _, other := range testCases {
			t.Run(other.name, func(t *testing.T) {
				client, provider, endpoint := newTestPostClient(t, ClientSecretTryBoth(testSecret), other.respond, respondUnauthorized, other.respond)

				_, err := postEndpointForm(t, client, other.endpoint, provider.URL+"/token", limitToken)
				require.NoError(t, err)

				_, err = postEndpointForm(t, client, other.endpoint, provider.URL+"/token", limitToken)
				require.NoError(t, err)

				assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretBasic, methodClientSecretPost}, endpoint.used())
			})
		}
	})

	for _, separate := range []struct {
		endpoint Endpoint
		success  http.HandlerFunc
	}{
		{EndpointRevocation, serveBody(http.StatusOK, "")},
		{EndpointIntrospection, active},
	} {
		t.Run("ShouldKeepTheTokenMethodAfterARejectionAt_"+string(separate.endpoint), func(t *testing.T) {
			client, provider, token := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondToken)
			other := &testEndpoint{responses: []http.HandlerFunc{separate.success, respondUnauthorized}}
			provider.handle("/other", other.ServeHTTP)

			_, err := postEndpointForm(t, client, EndpointToken, provider.URL+"/token", limitToken)
			require.NoError(t, err)

			for range 2 {
				_, err = postEndpointForm(t, client, separate.endpoint, provider.URL+"/other", limitToken)
				require.NoError(t, err)
			}

			_, err = postEndpointForm(t, client, EndpointToken, provider.URL+"/token", limitToken)
			require.NoError(t, err)

			assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretBasic}, token.used())
		})

		t.Run("ShouldAlternateBetweenTheMethodsOfTwoEndpoints_"+string(separate.endpoint), func(t *testing.T) {
			client, provider, _ := newTestPostClient(t, ClientSecretTryBoth(testSecret))
			token := &testEndpoint{responses: []http.HandlerFunc{wantsMethod(methodClientSecretBasic, respondToken)}}
			other := &testEndpoint{responses: []http.HandlerFunc{wantsMethod(methodClientSecretPost, separate.success)}}

			provider.handle("/token", token.ServeHTTP)
			provider.handle("/other", other.ServeHTTP)

			for range 3 {
				response, err := postEndpointForm(t, client, EndpointToken, provider.URL+"/token", limitToken)
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, response.Status)

				response, err = postEndpointForm(t, client, separate.endpoint, provider.URL+"/other", limitToken)
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, response.Status)
			}

			assert.Equal(t, slices.Repeat([]string{methodClientSecretBasic}, 3), token.used())
			assert.Equal(t, []string{
				methodClientSecretBasic, methodClientSecretPost, methodClientSecretPost, methodClientSecretPost,
			}, other.used())
		})
	}
}

func TestPostFormShouldRememberRevocationAndIntrospectionApart(t *testing.T) {
	client, provider, _ := newTestPostClient(t, ClientSecretTryBoth(testSecret))
	revocation := &testEndpoint{responses: []http.HandlerFunc{wantsMethod(methodClientSecretBasic, serveBody(http.StatusOK, ""))}}
	introspection := &testEndpoint{responses: []http.HandlerFunc{
		wantsMethod(methodClientSecretPost, serveJSON(http.StatusOK, map[string]any{claimActive: true})),
	}}

	provider.handle("/revoke", revocation.ServeHTTP)
	provider.handle("/introspect", introspection.ServeHTTP)

	for range 3 {
		response, err := postEndpointForm(t, client, EndpointRevocation, provider.URL+"/revoke", limitToken)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, response.Status)

		response, err = postEndpointForm(t, client, EndpointIntrospection, provider.URL+"/introspect", limitToken)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, response.Status)
	}

	assert.Equal(t, slices.Repeat([]string{methodClientSecretBasic}, 3), revocation.used())
	assert.Equal(t, []string{
		methodClientSecretBasic, methodClientSecretPost, methodClientSecretPost, methodClientSecretPost,
	}, introspection.used())
}

func TestPostFormErrors(t *testing.T) {
	testCases := []struct {
		name    string
		respond http.HandlerFunc
		cause   error
		message string
	}{
		{
			"ShouldKeepTheStatusOfABodyWhichIsTooLarge", serveBody(http.StatusOK, "too large"), ErrResponseTooLarge,
			"the revocation endpoint request failed: the response is too large: the limit is 4 bytes",
		},
		{
			"ShouldKeepTheStatusOfABodyWhichCannotBeRead", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "4")
				_, _ = w.Write([]byte("a"))
			}, io.ErrUnexpectedEOF,
			"the revocation endpoint request failed: failed to read the response body: unexpected EOF",
		},
	}

	for _, unread := range testCases {
		t.Run(unread.name, func(t *testing.T) {
			client, provider, _ := newTestPostClient(t, ClientSecretTryBoth(testSecret), respondUnauthorized, unread.respond)

			_, err := postEndpointForm(t, client, EndpointRevocation, provider.URL+"/token", 4)

			var (
				body   *bodyError
				server *ServerError
			)

			require.ErrorIs(t, err, unread.cause)
			require.ErrorAs(t, err, &body)
			assert.Equal(t, http.StatusOK, body.status)
			assert.Contains(t, err.Error(), unread.message)
			require.ErrorAs(t, err, &server)
			assert.Equal(t, http.StatusUnauthorized, server.StatusCode)
		})
	}

	t.Run("ShouldTellAnAuthenticationFailureApart", func(t *testing.T) {
		cause := &url.Error{Op: "Post", URL: "https://signer.example.com", Err: errors.New("no route")}
		client, provider, _ := newTestPostClient(t, authFunc(func(*AuthRequest) error { return cause }), respondToken)

		_, err := postEndpointForm(t, client, EndpointToken, provider.URL+"/token", limitToken)

		var (
			authentication *authenticationError
			transport      *url.Error
		)

		require.ErrorAs(t, err, &authentication)
		require.ErrorAs(t, err, &transport)
		assert.Same(t, cause, transport)
		assert.Equal(t, "failed to authenticate the token endpoint request: "+cause.Error(), err.Error())
	})
}

type testRequest struct {
	method string
	header http.Header
	form   url.Values
}

func (r testRequest) used() string {
	basic := strings.HasPrefix(r.header.Get(headerAuthorization), "Basic ")
	post := r.form.Has(paramClientSecret)

	switch {
	case basic && !post:
		return methodClientSecretBasic
	case post && !basic:
		return methodClientSecretPost
	default:
		return "other"
	}
}

type testEndpoint struct {
	mu        sync.Mutex
	requests  []testRequest
	responses []http.HandlerFunc
}

func (e *testEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()

	e.mu.Lock()
	e.requests = append(e.requests, testRequest{method: r.Method, header: r.Header.Clone(), form: r.PostForm})
	respond := e.responses[min(len(e.requests), len(e.responses))-1]
	e.mu.Unlock()

	respond(w, r)
}

func (e *testEndpoint) used() (methods []string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, request := range e.requests {
		methods = append(methods, request.used())
	}

	return methods
}

func newTestPostClient(t *testing.T, auth ClientAuth, responses ...http.HandlerFunc) (*Client, *testProvider, *testEndpoint) {
	t.Helper()

	provider := newTestProvider(t)
	endpoint := &testEndpoint{responses: responses}

	provider.handle("/token", endpoint.ServeHTTP)
	provider.handle("/par", endpoint.ServeHTTP)

	config := provider.config()
	config.Auth = auth

	client, err := NewClient(config)
	require.NoError(t, err)

	return client, provider, endpoint
}

func postTestForm(t *testing.T, client *Client, target string) (*httpResponse, error) {
	t.Helper()

	resolved, err := client.resolve(t.Context())
	require.NoError(t, err)

	return client.postForm(t.Context(), resolved, EndpointToken, target, url.Values{paramGrantType: {grantTypeClientCredentials}}, limitToken, nil)
}

type authFunc func(req *AuthRequest) error

func (f authFunc) Methods() []string { return []string{methodNone} }

func (f authFunc) SigningAlg() SigningAlg { return "" }

func (f authFunc) Authenticate(_ context.Context, req *AuthRequest) error { return f(req) }

func serveTyped(contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(headerContentType, contentType)
		_, _ = w.Write([]byte(body))
	}
}

func postEndpointForm(t *testing.T, client *Client, endpoint Endpoint, target string, limit int64) (*httpResponse, error) {
	t.Helper()

	resolved, err := client.resolve(t.Context())
	require.NoError(t, err)

	return client.postForm(t.Context(), resolved, endpoint, target, url.Values{}, limit, nil)
}

func wantsMethod(method string, success http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if (testRequest{header: r.Header, form: r.PostForm}).used() == method {
			success(w, r)

			return
		}

		respondUnauthorized(w, r)
	}
}

func respondWithError(status int, code string) http.HandlerFunc {
	return serveJSON(status, map[string]any{paramError: code})
}
