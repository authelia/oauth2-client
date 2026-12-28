// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestDeviceFlow(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name     string
		public   bool
		run      func(t *testing.T, p *testProvider, client *rp.Client, device *rp.DeviceAuthorization) (*rp.Result, error)
		expected []string
		pending  bool
		errs     []error
	}{
		{
			name: "ShouldWaitWhileTheEndUserHasNotDecided",
			run: func(t *testing.T, p *testProvider, client *rp.Client, device *rp.DeviceAuthorization) (*rp.Result, error) {
				done := waitForDevice(t.Context(), t, p, client, device)

				decide(t, p, device, decisionApprove)

				outcome := <-done

				return outcome.result, outcome.err
			},
			pending: true,
		},
		{
			name: "ShouldStayUsableWhenTheWaitIsCancelled",
			run: func(t *testing.T, p *testProvider, client *rp.Client, device *rp.DeviceAuthorization) (*rp.Result, error) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				done := waitForDevice(ctx, t, p, client, device)

				cancel()

				require.ErrorIs(t, (<-done).err, context.Canceled)

				decide(t, p, device, decisionApprove)

				return client.DeviceWait(t.Context(), device)
			},
			pending: true,
		},
		{
			name: "ShouldReportADenial",
			run: func(t *testing.T, p *testProvider, client *rp.Client, device *rp.DeviceAuthorization) (*rp.Result, error) {
				decide(t, p, device, decisionDeny)

				return client.DeviceWait(t.Context(), device)
			},
			expected: []string{errorAccessDenied},
			errs:     []error{rp.ErrDeviceDenied},
		},
		{
			name:   "ShouldSignInWithAPublicClient",
			public: true,
			run: func(t *testing.T, p *testProvider, client *rp.Client, device *rp.DeviceAuthorization) (*rp.Result, error) {
				decide(t, p, device, decisionApprove)

				return client.DeviceWait(t.Context(), device)
			},
			expected: []string{""},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			secret := interop.RandomSecret(t)
			registration, auth, method := newRegistration(secret, methodClientSecretBasic), rp.ClientSecretBasic(secret), methodClientSecretBasic

			if tc.public {
				registration, auth, method = newPublicRegistration(), rp.NoClientSecret(), methodNone
			}

			p := newProvider(t, registration)

			authorization, err := newClient(t, p, auth).DeviceAuthorize(t.Context())
			require.NoError(t, err)
			assert.Equal(t, int64(1), authorization.Interval)
			assert.Equal(t, p.server.URL+pathDevice, authorization.VerificationURI)

			stored, err := json.Marshal(authorization)
			require.NoError(t, err)

			device := &rp.DeviceAuthorization{}
			require.NoError(t, json.Unmarshal(stored, device))

			client := newClient(t, p, auth)

			result, err := tc.run(t, p, client, device)

			if answered := answers(t, p, pathToken); tc.pending {
				require.GreaterOrEqual(t, len(answered), 2)

				last := len(answered) - 1
				assert.Equal(t, slices.Repeat([]string{errorAuthorizationPending}, last), answered[:last])
				assert.Empty(t, answered[last])
			} else {
				assert.Equal(t, tc.expected, answered)
			}

			for _, request := range append(p.received(pathDeviceAuthorization), p.received(pathToken)...) {
				assert.Equal(t, []string{method}, request.authentication())
			}

			if tc.errs != nil {
				for _, expected := range tc.errs {
					require.ErrorIs(t, err, expected)
				}

				var serverError *rp.ServerError

				require.ErrorAs(t, err, &serverError)
				assert.Equal(t, errorAccessDenied, serverError.Code)
				assert.Nil(t, result)

				return
			}

			require.NoError(t, err)
			requireSignedIn(t, result)
			assert.NotNil(t, result.AuthTime)
			require.NotEmpty(t, result.Token.RefreshToken)

			refreshed, err := client.Refresh(t.Context(), result)
			require.NoError(t, err)
			requireSignedIn(t, refreshed)
		})
	}
}

func TestClientCredentialsGrant(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t)

	options := []rp.GrantOption{rp.WithScopes(apiScope), rp.WithResources(resourceURI)}

	result, err := client.ClientCredentials(t.Context(), options...)
	require.NoError(t, err)
	require.NotEmpty(t, result.Token.AccessToken)
	assert.Empty(t, result.Token.RefreshToken)
	assert.Nil(t, result.IDToken)
	assert.Equal(t, []string{apiScope}, result.GrantedScopes)
	assert.Equal(t, []string{resourceURI}, p.audience(t, result.Token.AccessToken))

	source := client.GrantTokenSource(func(ctx context.Context) (*rp.Result, error) {
		return client.ClientCredentials(ctx, options...)
	})

	first, err := source.Token(t.Context())
	require.NoError(t, err)

	second, err := source.Token(t.Context())
	require.NoError(t, err)
	assert.Equal(t, first.AccessToken, second.AccessToken)
	assert.NotEqual(t, result.Token.AccessToken, first.AccessToken)
	assert.Equal(t, []string{"", ""}, answers(t, p, pathToken), "the source must call the grant once")
}

func TestPasswordGrant(t *testing.T) {
	interop.SkipShort(t)

	t.Run("ShouldIssueATokenWithoutAnIDTokenWhichCanBeRefreshed", func(t *testing.T) {
		_, client := newBasicProvider(t)

		result, err := client.Password(t.Context(), subject, password)
		require.NoError(t, err)
		require.NotEmpty(t, result.Token.AccessToken)
		require.NotEmpty(t, result.Token.RefreshToken)
		assert.Equal(t, []string{scopeOpenID, scopeOfflineAccess}, result.GrantedScopes)
		assert.Nil(t, result.IDToken)

		refreshed, err := client.Refresh(t.Context(), result)
		require.NoError(t, err)
		assert.NotEqual(t, result.Token.AccessToken, refreshed.Token.AccessToken)
		require.NotNil(t, refreshed.IDToken)
		assert.NotEmpty(t, refreshed.IDToken.Claims.Subject())
	})

	t.Run("ShouldReportAWrongPassword", func(t *testing.T) {
		_, client := newBasicProvider(t)

		result, err := client.Password(t.Context(), subject, "wrong")

		var serverError *rp.ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, errorInvalidGrant, serverError.Code)
		assert.Nil(t, result)
	})
}

func TestJWTBearerGrant(t *testing.T) {
	interop.SkipShort(t)

	const external = "external-peter"

	p, client := newBasicProvider(t)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	p.trustAssertions(key.Public(), external)

	assertion, err := client.SignAssertion(rp.AssertionClaims{Subject: external}, key, algES256, "assertion")
	require.NoError(t, err)

	result, err := client.JWTBearer(t.Context(), assertion, rp.WithScopes(scopeOpenID, apiScope))
	require.NoError(t, err)
	require.NotEmpty(t, result.Token.AccessToken)
	assert.Empty(t, result.Token.RefreshToken)
	assert.Nil(t, result.IDToken)
	assert.Equal(t, []string{scopeOpenID, apiScope}, result.GrantedScopes)

	token, err := p.introspect(result.Token.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, subject, token.GetSession().GetSubject())

	_, err = client.JWTBearer(t.Context(), assertion, rp.WithScopes(apiScope))

	var serverError *rp.ServerError

	require.ErrorAs(t, err, &serverError)
	assert.Equal(t, errorInvalidGrant, serverError.Code)
}

func TestRevocation(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name   string
		public bool
		token  func(result *rp.Result) (string, rp.TokenTypeHint)
		works  bool
	}{
		{
			name: "ShouldRevokeARefreshToken",
			token: func(result *rp.Result) (string, rp.TokenTypeHint) {
				return result.Token.RefreshToken, rp.TokenTypeHintRefreshToken
			},
		},
		{
			name:   "ShouldRevokeARefreshTokenOfAPublicClient",
			public: true,
			token: func(result *rp.Result) (string, rp.TokenTypeHint) {
				return result.Token.RefreshToken, rp.TokenTypeHintRefreshToken
			},
		},
		{
			name:  "ShouldSucceedForAnUnknownToken",
			token: func(*rp.Result) (string, rp.TokenTypeHint) { return "unknown", "" },
			works: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			secret := interop.RandomSecret(t)
			registration, auth, method := newRegistration(secret, methodClientSecretBasic), rp.ClientSecretBasic(secret), methodClientSecretBasic

			if tc.public {
				registration, auth, method = newPublicRegistration(), rp.NoClientSecret(), methodNone
			}

			p := newProvider(t, registration)
			client := newClient(t, p, auth)
			result := login(t, p, client)

			token, hint := tc.token(result)
			require.NoError(t, client.Revoke(t.Context(), token, hint))

			requests := p.received(pathRevoke)
			require.Len(t, requests, 1)
			assert.Equal(t, http.StatusOK, requests[0].status)
			assert.Equal(t, []string{method}, requests[0].authentication())
			assert.Equal(t, token, requests[0].form.Get(paramToken))
			assert.Equal(t, string(hint), requests[0].form.Get(paramTokenTypeHint))

			refreshed, err := client.Refresh(t.Context(), result)

			if tc.works {
				require.NoError(t, err)
				requireSignedIn(t, refreshed)

				return
			}

			var serverError *rp.ServerError

			require.ErrorAs(t, err, &serverError)
			assert.Equal(t, errorInvalidGrant, serverError.Code)

			_, err = p.introspect(result.Token.AccessToken)
			require.Error(t, err)
		})
	}
}

func TestIntrospection(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name    string
		alg     string
		revoked bool
	}{
		{name: "ShouldReportAnActiveToken"},
		{name: "ShouldReportARevokedToken", revoked: true},
		{name: "ShouldReportAnActiveTokenInASignedResponse", alg: algRS256},
		{name: "ShouldReportARevokedTokenInASignedResponse", alg: algRS256, revoked: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t, func(config *rp.Config) { config.IntrospectionSigningAlg = rp.SigningAlg(tc.alg) })
			result := login(t, p, client)

			if tc.revoked {
				require.NoError(t, client.Revoke(t.Context(), result.Token.AccessToken, rp.TokenTypeHintAccessToken))
			}

			answer, err := client.Introspect(t.Context(), result.Token.AccessToken, rp.TokenTypeHintAccessToken)
			require.NoError(t, err)

			if tc.revoked {
				assert.False(t, answer.Active)
				assert.Nil(t, answer.Claims)

				return
			}

			assert.True(t, answer.Active)
			assert.Equal(t, subject, answer.Claims.Subject())
			assert.Equal(t, clientID, answer.Claims.String(paramClientID))
			assert.Equal(t, []string{scopeOpenID, scopeOfflineAccess}, answer.Scopes())
		})
	}
}

func TestClientSecretTryBothWithAnotherIntrospectionMethod(t *testing.T) {
	interop.SkipShort(t)

	secret := interop.RandomSecret(t)

	registration := newRegistration(secret, methodClientSecretBasic)
	registration.IntrospectionEndpointAuthMethod = methodClientSecretPost

	p := newProvider(t, registration)
	client := newClient(t, p, rp.ClientSecretTryBoth(secret))
	result := login(t, p, client)

	methods := func(path string) []string {
		var used []string

		for _, request := range p.received(path) {
			used = append(used, request.authentication()...)
		}

		return used
	}

	for range 2 {
		answer, err := client.Introspect(t.Context(), result.Token.AccessToken, "")
		require.NoError(t, err)
		assert.True(t, answer.Active)
	}

	assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost, methodClientSecretPost}, methods(pathIntrospect))

	refreshed, err := client.Refresh(t.Context(), result)
	require.NoError(t, err)
	require.NoError(t, client.Revoke(t.Context(), refreshed.Token.RefreshToken, rp.TokenTypeHintRefreshToken))

	assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretBasic}, methods(pathToken))
	assert.Equal(t, []string{methodClientSecretBasic}, methods(pathRevoke))
}

func decide(t *testing.T, p *testProvider, device *rp.DeviceAuthorization, decision string) {
	t.Helper()

	form := url.Values{paramUserCode: {device.UserCode}, formDecision: {decision}}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, device.VerificationURI, strings.NewReader(form.Encode()))
	require.NoError(t, err)

	req.Header.Set(headerContentType, contentTypeForm)

	response, err := p.server.Client().Do(req)
	require.NoError(t, err)

	defer response.Body.Close()

	require.Equal(t, http.StatusOK, response.StatusCode)
}

func answers(t *testing.T, p *testProvider, path string) []string {
	t.Helper()

	requests := p.received(path)
	codes := make([]string, 0, len(requests))

	for _, request := range requests {
		assert.Equal(t, request.errorCode == "", request.status == http.StatusOK, "%d %s", request.status, request.errorCode)

		codes = append(codes, request.errorCode)
	}

	return codes
}

type waited struct {
	result *rp.Result
	err    error
}

func waitForDevice(ctx context.Context, t *testing.T, p *testProvider, client *rp.Client, device *rp.DeviceAuthorization) <-chan waited {
	t.Helper()

	done := make(chan waited, 1)

	go func() {
		result, err := client.DeviceWait(ctx, device)
		done <- waited{result, err}
	}()

	require.Eventually(t, func() bool { return len(p.received(pathToken)) > 0 }, 10*time.Second, 10*time.Millisecond)

	return done
}
