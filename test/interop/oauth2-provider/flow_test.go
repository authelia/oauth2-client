// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestClientAuthentication(t *testing.T) {
	interop.SkipShort(t)

	type attempt struct {
		method string
		alg    string
		status int
	}

	succeeds := func(method, alg string) []attempt {
		return []attempt{{method, alg, http.StatusOK}, {method, alg, http.StatusOK}}
	}

	testCases := []struct {
		name     string
		setup    func(t *testing.T) (*registration, rp.ClientAuth)
		expected []attempt
	}{
		{
			name: "ShouldAuthenticateWithNone",
			setup: func(*testing.T) (*registration, rp.ClientAuth) {
				return newPublicRegistration(), rp.NoClientSecret()
			},
			expected: succeeds(methodNone, ""),
		},
		{
			name: "ShouldAuthenticateWithClientSecretBasic",
			setup: func(t *testing.T) (*registration, rp.ClientAuth) {
				secret := interop.RandomSecret(t)

				return newRegistration(secret, methodClientSecretBasic), rp.ClientSecretBasic(secret)
			},
			expected: succeeds(methodClientSecretBasic, ""),
		},
		{
			name: "ShouldAuthenticateWithClientSecretPost",
			setup: func(t *testing.T) (*registration, rp.ClientAuth) {
				secret := interop.RandomSecret(t)

				return newRegistration(secret, methodClientSecretPost), rp.ClientSecretPost(secret)
			},
			expected: succeeds(methodClientSecretPost, ""),
		},
		{
			name: "ShouldAuthenticateWithClientSecretJWT",
			setup: func(t *testing.T) (*registration, rp.ClientAuth) {
				secret := interop.RandomSecret(t)

				auth, err := rp.ClientSecretJWT(secret, algHS256)
				require.NoError(t, err)

				return newSecretJWTRegistration(secret), auth
			},
			expected: succeeds(paramClientAssertion, algHS256),
		},
		{
			name: "ShouldAuthenticateWithPrivateKeyJWT",
			setup: func(t *testing.T) (*registration, rp.ClientAuth) {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)

				auth, err := rp.PrivateKeyJWT(key, algES256, "client")
				require.NoError(t, err)

				return newPrivateKeyJWTRegistration(key.Public(), "client"), auth
			},
			expected: succeeds(paramClientAssertion, algES256),
		},
		{
			name: "ShouldTryBasicThenOnlyPostForAClientRegisteredForPost",
			setup: func(t *testing.T) (*registration, rp.ClientAuth) {
				secret := interop.RandomSecret(t)

				return newRegistration(secret, methodClientSecretPost), rp.ClientSecretTryBoth(secret)
			},
			expected: append(
				[]attempt{{methodClientSecretBasic, "", http.StatusUnauthorized}},
				succeeds(methodClientSecretPost, "")...,
			),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			registration, auth := tc.setup(t)
			p := newProvider(t, registration)
			client := newClient(t, p, auth)

			result := login(t, p, client)

			refreshed, err := client.Refresh(t.Context(), result)
			require.NoError(t, err)
			requireSignedIn(t, refreshed)
			assert.NotEqual(t, result.IDToken.Raw, refreshed.IDToken.Raw)

			var actual []attempt

			for _, request := range p.received(pathToken) {
				methods := request.authentication()
				require.Len(t, methods, 1, "one method must be used: %v", methods)

				actual = append(actual, attempt{methods[0], request.assertionAlg(t), request.status})
			}

			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestPAR(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t)

	request, err := client.Authorize(t.Context(), redirectURI, rp.WithPAR())
	require.NoError(t, err)

	authorizationURL, err := url.Parse(request.URL)
	require.NoError(t, err)
	assert.Equal(t, []string{paramClientID, paramRequestURI}, slices.Sorted(maps.Keys(authorizationURL.Query())))

	pushed := p.received(pathPAR)
	require.Len(t, pushed, 1)
	assert.Equal(t, http.StatusCreated, pushed[0].status)
	assert.Equal(t, []string{methodClientSecretBasic}, pushed[0].authentication())
	assert.Equal(t, request.State.State, pushed[0].form.Get(paramState))
	assert.Equal(t, redirectURI, pushed[0].form.Get(paramRedirectURI))

	mode, parameters, err := rp.CallbackParameters(browse(t, p, request.URL))
	require.NoError(t, err)

	result, err := client.Callback(t.Context(), request.State, mode, parameters)
	require.NoError(t, err)
	requireSignedIn(t, result)
}

func TestFormPost(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t, func(config *rp.Config) { config.ResponseMode = rp.ResponseModeFormPost })

	state, mode, parameters := authorize(t, p, client)
	assert.Equal(t, rp.ResponseModeFormPost, mode)
	assert.NotEmpty(t, parameters.Get(paramCode))

	result, err := client.Callback(t.Context(), state, mode, parameters)
	require.NoError(t, err)
	requireSignedIn(t, result)
}

func TestReadCallback(t *testing.T) {
	interop.SkipShort(t)

	for _, mode := range []rp.ResponseMode{rp.ResponseModeQuery, rp.ResponseModeFormPost} {
		t.Run(string(mode), func(t *testing.T) {
			p, client := newBasicProvider(t, func(config *rp.Config) { config.ResponseMode = mode })
			states := map[string]rp.State{}

			for range 2 {
				request, err := client.Authorize(t.Context(), redirectURI)
				require.NoError(t, err)

				states[request.State.State] = request.State

				response, err := client.ReadCallback(browse(t, p, request.URL))
				require.NoError(t, err)
				require.Contains(t, states, response.State())

				result, err := response.Exchange(t.Context(), states[response.State()])
				require.NoError(t, err)
				requireSignedIn(t, result)
			}
		})
	}
}

func TestIssuerParameter(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name      string
		configure func(config *rp.Config)
		advertise bool
		server    func(p *testProvider)
		err       error
	}{
		{
			name:      "ShouldAcceptTheIssuer",
			configure: func(*rp.Config) {},
			advertise: true,
			server:    func(*testProvider) {},
		},
		{
			name:      "ShouldRefuseAnotherIssuer",
			configure: func(*rp.Config) {},
			advertise: true,
			server:    func(p *testProvider) { p.config.Issuer = "https://other.example.test" },
			err:       rp.ErrIssuerMismatch,
		},
		{
			name:      "ShouldRefuseAResponseWithoutTheIssuerWhichTheMetadataPromises",
			configure: func(config *rp.Config) { config.AllowMissingIssuerParameter = true },
			advertise: true,
			server:    func(p *testProvider) { p.config.DisableAuthorizationServerIdentification = true },
			err:       rp.ErrIssuerMissing,
		},
		{
			name:      "ShouldAcceptAResponseWithoutTheIssuerWhenItIsAllowed",
			configure: func(config *rp.Config) { config.AllowMissingIssuerParameter = true },
			server:    func(p *testProvider) { p.config.DisableAuthorizationServerIdentification = true },
		},
		{
			name:      "ShouldRefuseAResponseWithoutTheIssuerByDefault",
			configure: func(*rp.Config) {},
			server:    func(p *testProvider) { p.config.DisableAuthorizationServerIdentification = true },
			err:       rp.ErrIssuerMissing,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t, tc.configure)
			p.advertiseIssuer = tc.advertise

			request, err := client.Authorize(t.Context(), redirectURI)
			require.NoError(t, err)

			tc.server(p)

			mode, parameters, err := rp.CallbackParameters(browse(t, p, request.URL))
			require.NoError(t, err)
			require.NotEmpty(t, parameters.Get(paramCode))

			result, err := client.Callback(t.Context(), request.State, mode, parameters)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, result)
				assert.Empty(t, p.received(pathToken), "the code must not be sent")

				return
			}

			require.NoError(t, err)
			requireSignedIn(t, result)
			assert.Equal(t, !p.config.DisableAuthorizationServerIdentification, parameters.Has(paramIssuer))
		})
	}
}

func TestDisableNonce(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t, func(config *rp.Config) { config.DisableNonce = true })

	request, err := client.Authorize(t.Context(), redirectURI)
	require.NoError(t, err)
	assert.True(t, request.State.NonceDisabled)

	mode, parameters, err := rp.CallbackParameters(browse(t, p, request.URL))
	require.NoError(t, err)

	result, err := client.Callback(t.Context(), request.State, mode, parameters)
	require.NoError(t, err)
	requireSignedIn(t, result)
	assert.Empty(t, result.Nonce)
	assert.NotContains(t, result.IDToken.Claims, claimNonce)
}

func TestResources(t *testing.T) {
	interop.SkipShort(t)

	t.Run("ShouldIssueATokenForTheResource", func(t *testing.T) {
		p, client := newBasicProvider(t)

		result := login(t, p, client, rp.WithResources(resourceURI))

		assert.Equal(t, []string{resourceURI}, p.audience(t, result.Token.AccessToken))

		refreshed, err := client.Refresh(t.Context(), result)
		require.NoError(t, err)
		assert.Equal(t, []string{resourceURI}, p.audience(t, refreshed.Token.AccessToken))

		requests := p.received(pathToken)
		require.Len(t, requests, 2)

		for _, request := range requests {
			assert.Equal(t, []string{resourceURI}, request.form[paramResource])
		}
	})

	t.Run("ShouldRefreshATokenForOneAudience", func(t *testing.T) {
		const first, second = "first-api", "second-api"

		secret := interop.RandomSecret(t)
		registration := newRegistration(secret, methodClientSecretBasic)
		registration.Audience = []string{first, second}

		p := newProvider(t, registration)
		client := newClient(t, p, rp.ClientSecretBasic(secret))

		result := login(t, p, client, rp.WithParameter(paramAudience, first+" "+second))
		assert.Equal(t, []string{first, second}, p.audience(t, result.Token.AccessToken))

		narrowed, err := client.Refresh(t.Context(), result, rp.WithParameter(paramAudience, second))
		require.NoError(t, err)
		assert.Equal(t, []string{second}, p.audience(t, narrowed.Token.AccessToken))
	})

	t.Run("ShouldReportAResourceWhichTheClientMayNotHave", func(t *testing.T) {
		p, client := newBasicProvider(t)

		state, mode, parameters := authorize(t, p, client, rp.WithResources("https://other.example.test"))

		result, err := client.Callback(t.Context(), state, mode, parameters)

		var serverError *rp.ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, errorInvalidTarget, serverError.Code)
		assert.Nil(t, result)
	})
}

func TestRefreshRotation(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t)

	original := login(t, p, client)
	require.NotEmpty(t, original.Token.RefreshToken)

	refreshed, err := client.Refresh(t.Context(), original)
	require.NoError(t, err)
	requireSignedIn(t, refreshed)
	require.NotEmpty(t, refreshed.Token.RefreshToken)
	assert.NotEqual(t, original.Token.RefreshToken, refreshed.Token.RefreshToken)
	assert.NotEqual(t, original.Token.AccessToken, refreshed.Token.AccessToken)
	assert.NotEqual(t, original.IDToken.Raw, refreshed.IDToken.Raw)

	var saved []*rp.Result

	source := client.TokenSource(refreshed, rp.WithRefreshMargin(24*time.Hour), rp.OnRefresh(func(_ context.Context, result *rp.Result) error {
		saved = append(saved, result)

		return nil
	}))

	token, err := source.Token(t.Context())
	require.NoError(t, err)
	require.Len(t, saved, 1)
	requireSignedIn(t, saved[0])
	assert.Equal(t, saved[0].Token.AccessToken, token.AccessToken)
	require.NotEmpty(t, saved[0].Token.RefreshToken)
	assert.NotEqual(t, refreshed.Token.RefreshToken, saved[0].Token.RefreshToken)

	latest, err := client.Refresh(t.Context(), saved[0])
	require.NoError(t, err)
	requireSignedIn(t, latest)

	_, err = client.Refresh(t.Context(), original)

	var serverError *rp.ServerError

	require.ErrorAs(t, err, &serverError)
	assert.Equal(t, errorInvalidGrant, serverError.Code)
}

func TestRefreshTokenExpiry(t *testing.T) {
	interop.SkipShort(t)

	const timeout, maximum = time.Hour, 90 * time.Minute

	testCases := []struct {
		name    string
		maximum time.Duration
		disable bool
	}{
		{name: "ShouldReportBothTimes", maximum: maximum},
		{name: "ShouldReportOnlyTheTimeout"},
		{name: "ShouldReportNothingWithoutSupport", maximum: maximum, disable: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t)
			p.config.RefreshTokenLifespan, p.config.RefreshTokenMaximumLifespan = timeout, tc.maximum
			p.config.DisableRefreshTokenExpirationParameters = tc.disable

			check := func(refresh, authorization time.Time) {
				t.Helper()

				if tc.disable {
					assert.Zero(t, refresh)
				} else {
					assert.WithinDuration(t, time.Now().Add(timeout), refresh, 10*time.Second)
				}

				if tc.disable || tc.maximum == 0 {
					assert.Zero(t, authorization)
				} else {
					assert.WithinDuration(t, time.Now().Add(maximum), authorization, 10*time.Second)
				}
			}

			result := login(t, p, client)
			check(result.Token.RefreshTokenExpiry, result.Token.AuthorizationExpiry)

			refreshed, err := client.Refresh(t.Context(), result)
			require.NoError(t, err)
			check(refreshed.Token.RefreshTokenExpiry, refreshed.Token.AuthorizationExpiry)

			answer, err := client.Introspect(t.Context(), refreshed.Token.RefreshToken, rp.TokenTypeHintRefreshToken)
			require.NoError(t, err)
			require.True(t, answer.Active)
			check(answer.RefreshTokenExpiry, answer.AuthorizationExpiry)
		})
	}
}

func TestUserInfoShouldRequireAnAccessToken(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t)

	result := login(t, p, client)
	result.Token.AccessToken = result.Token.RefreshToken

	userInfo, err := client.UserInfo(t.Context(), result)

	var serverError *rp.ServerError

	require.ErrorAs(t, err, &serverError)
	assert.Equal(t, http.StatusUnauthorized, serverError.StatusCode)
	assert.Nil(t, userInfo)
}

func TestSignedUserInfo(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name string
		alg  string
		key  func(t *testing.T, p *testProvider)
		errs []error
	}{
		{
			name: "ShouldAcceptAPlainResponse",
			key:  func(*testing.T, *testProvider) {},
		},
		{
			name: "ShouldAcceptAResponseSignedByTheProvider",
			alg:  algRS256,
			key:  func(*testing.T, *testProvider) {},
		},
		{
			name: "ShouldRefuseAResponseSignedWithAnotherKey",
			alg:  algRS256,
			key:  func(t *testing.T, p *testProvider) { p.userInfoKey = newRSAKey(t) },
			errs: []error{rp.ErrResponseInvalid, rp.ErrSignatureInvalid},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			secret := interop.RandomSecret(t)

			registration := newRegistration(secret, methodClientSecretBasic)
			registration.UserinfoSignedResponseAlg = tc.alg

			p := newProvider(t, registration)
			tc.key(t, p)

			client := newClient(t, p, rp.ClientSecretBasic(secret), func(config *rp.Config) { config.UserInfoSigningAlg = rp.SigningAlg(tc.alg) })
			result := login(t, p, client)

			userInfo, err := client.UserInfo(t.Context(), result)

			if tc.errs != nil {
				for _, expected := range tc.errs {
					require.ErrorIs(t, err, expected)
				}

				assert.Nil(t, userInfo)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, subject, userInfo.Claims.Subject())

			if tc.alg != "" {
				assert.Equal(t, p.server.URL, userInfo.Claims.Issuer())
			}
		})
	}
}

func newClient(t *testing.T, p *testProvider, auth rp.ClientAuth, options ...func(*rp.Config)) *rp.Client {
	t.Helper()

	config := rp.Config{
		Issuer:     p.server.URL,
		ClientID:   clientID,
		Auth:       auth,
		Scopes:     []string{scopeOpenID, scopeOfflineAccess},
		HTTPClient: p.server.Client(),
	}

	for _, option := range options {
		option(&config)
	}

	client, err := rp.NewClient(config)
	require.NoError(t, err)

	return client
}

func newBasicProvider(t *testing.T, options ...func(*rp.Config)) (*testProvider, *rp.Client) {
	t.Helper()

	secret := interop.RandomSecret(t)
	p := newProvider(t, newRegistration(secret, methodClientSecretBasic))

	return p, newClient(t, p, rp.ClientSecretBasic(secret), options...)
}

func browse(t *testing.T, p *testProvider, authorizationURL string) *http.Request {
	t.Helper()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	browser := &http.Client{
		Transport: p.server.Client().Transport,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(req.URL.String(), redirectURI) {
				return http.ErrUseLastResponse
			}

			return nil
		},
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, authorizationURL, nil)
	require.NoError(t, err)

	response, err := browser.Do(req)
	require.NoError(t, err)

	defer response.Body.Close()

	if location := response.Header.Get("Location"); location != "" {
		require.True(t, strings.HasPrefix(location, redirectURI+"?"), "unexpected redirect: %s", location)

		callback, err := http.NewRequestWithContext(t.Context(), http.MethodGet, location, nil)
		require.NoError(t, err)

		return callback
	}

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode, "%s", body)

	return formPostRequest(t.Context(), t, string(body))
}

func formPostRequest(ctx context.Context, t *testing.T, page string) *http.Request {
	t.Helper()

	var action string

	form := url.Values{}
	tokenizer := html.NewTokenizer(strings.NewReader(page))

	for tokenizer.Next() != html.ErrorToken {
		token := tokenizer.Token()

		attributes := map[string]string{}
		for _, attribute := range token.Attr {
			attributes[attribute.Key] = attribute.Val
		}

		switch token.Data {
		case "form":
			if token.Type == html.StartTagToken {
				require.True(t, strings.EqualFold(attributes["method"], http.MethodPost), "the form must be posted")

				action = attributes["action"]
			}
		case "input":
			if attributes["type"] == "hidden" {
				form.Add(attributes["name"], attributes["value"])
			}
		}
	}

	require.Equal(t, redirectURI, action, "%s", page)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, action, strings.NewReader(form.Encode()))
	require.NoError(t, err)

	req.Header.Set(headerContentType, contentTypeForm)

	return req
}

func authorize(t *testing.T, p *testProvider, client *rp.Client, opts ...rp.AuthorizeOption) (rp.State, rp.ResponseMode, url.Values) {
	t.Helper()

	request, err := client.Authorize(t.Context(), redirectURI, opts...)
	require.NoError(t, err)

	mode, parameters, err := rp.CallbackParameters(browse(t, p, request.URL))
	require.NoError(t, err)

	return request.State, mode, parameters
}

func requireSignedIn(t *testing.T, result *rp.Result) {
	t.Helper()

	require.NotNil(t, result.IDToken)
	require.Equal(t, subject, result.IDToken.Claims.Subject())
	require.NotEmpty(t, result.Token.AccessToken)
}

func login(t *testing.T, p *testProvider, client *rp.Client, opts ...rp.AuthorizeOption) *rp.Result {
	t.Helper()

	state, mode, parameters := authorize(t, p, client, opts...)

	result, err := client.Callback(t.Context(), state, mode, parameters)
	require.NoError(t, err)
	requireSignedIn(t, result)

	return result
}
