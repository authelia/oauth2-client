// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
	"authelia.com/client/oauth2/test/interop/internal/relyingparty"
)

func TestEndSession(t *testing.T) {
	interop.SkipShort(t)

	const (
		returns = iota
		stays
		refuses
	)

	testCases := []struct {
		name         string
		encrypted    bool
		prepare      func(t *testing.T, p *testProvider, a *application, b browser) string
		unregistered bool
		outcome      int
	}{
		{
			name: "ShouldReturnWithTheStateAfterALogoutWithTheHint",
			prepare: func(_ *testing.T, _ *testProvider, _ *application, b browser) string {
				return b.result.IDToken.Raw
			},
			outcome: returns,
		},
		{
			name: "ShouldTakeTheIDTokenOfARefreshAsTheHint",
			prepare: func(t *testing.T, _ *testProvider, a *application, b browser) string {
				refreshed, err := a.client.Refresh(t.Context(), b.result)
				require.NoError(t, err)
				require.NotEqual(t, b.result.IDToken.Raw, refreshed.IDToken.Raw)

				session := a.sessions.Get(b.session)
				session.Result = refreshed
				a.sessions.Set(b.session, session)

				return refreshed.IDToken.Raw
			},
			outcome: returns,
		},
		{
			name:      "ShouldTakeAnIDTokenWhichWasEncryptedAsTheHint",
			encrypted: true,
			prepare: func(t *testing.T, p *testProvider, _ *application, b browser) string {
				arrived, ok := jsonBody(t, p.received(pathToken)[0])[paramIDToken].(string)
				require.True(t, ok)
				require.Len(t, strings.Split(arrived, "."), 5)

				requireJWS(t, b.result.IDToken.Raw)

				return b.result.IDToken.Raw
			},
			outcome: returns,
		},
		{
			name: "ShouldNotBeSentBackWithoutTheHint",
			prepare: func(_ *testing.T, _ *testProvider, a *application, b browser) string {
				session := a.sessions.Get(b.session)
				result := *session.Result
				result.IDToken = nil
				session.Result = &result
				a.sessions.Set(b.session, session)

				return ""
			},
			outcome: stays,
		},
		{
			name: "ShouldNotBeSentBackToAnUnregisteredRedirectURI",
			prepare: func(_ *testing.T, _ *testProvider, _ *application, b browser) string {
				return b.result.IDToken.Raw
			},
			unregistered: true,
			outcome:      refuses,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			secret := interop.RandomSecret(t)
			client := newRegistration(secret, methodClientSecretBasic)

			var options []func(*rp.Config)

			if tc.encrypted {
				var option func(*rp.Config)

				client, option, _ = encryptedRegistration(t, secret)
				options = append(options, option)
			}

			p := newProvider(t, client)
			if tc.encrypted {
				p.advertiseEncryption()
			}

			a := newApplication(t, p, newClient(t, p, rp.ClientSecretBasic(secret), options...), applicationOptions{})
			client.BackChannelLogoutURI = ""

			if tc.unregistered {
				client.PostLogoutRedirectURIs = []string{a.server.URL + "/elsewhere"}
			}

			leaving, staying := a.signIn(t, p), a.signIn(t, p)
			hint := tc.prepare(t, p, a, leaving)
			logged := captureLog(t)

			response, _ := leaving.send(t, http.MethodPost, a.server.URL+pathLogout, nil)
			require.Equal(t, http.StatusSeeOther, response.StatusCode)
			assert.Equal(t, []string{staying.session}, a.sessions.IDs())

			var state rp.LogoutState

			for _, cookie := range response.Cookies() {
				if cookie.Name == relyingparty.LogoutCookie {
					data, err := base64.RawURLEncoding.DecodeString(cookie.Value)
					require.NoError(t, err)
					require.NoError(t, json.Unmarshal(data, &state))

					assert.True(t, cookie.Secure)
					assert.True(t, cookie.HttpOnly)
					assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
				}
			}

			require.NotEmpty(t, state.State)

			response, _ = leaving.send(t, http.MethodGet, response.Header.Get("Location"), nil)

			requests := p.received(pathEndSession)
			require.Len(t, requests, 1)
			assert.Equal(t, clientID, requests[0].query.Get(paramClientID))
			assert.Equal(t, hint, requests[0].query.Get(paramIDTokenHint))
			assert.Equal(t, hint != "", requests[0].query.Has(paramIDTokenHint))
			assert.Equal(t, state.State, requests[0].query.Get(paramState))
			assert.Equal(t, a.server.URL+pathLoggedOut, requests[0].query.Get(paramPostLogoutRedirectURI))
			assert.Empty(t, p.sent())

			switch tc.outcome {
			case stays:
				assert.Equal(t, http.StatusOK, response.StatusCode)
				assert.Empty(t, response.Header.Get("Location"))
			case refuses:
				assert.Equal(t, http.StatusBadRequest, response.StatusCode)
				assert.Equal(t, errorInvalidRequest, requests[0].errorCode)
				assert.Empty(t, response.Header.Get("Location"))
			case returns:
				require.Equal(t, http.StatusSeeOther, response.StatusCode)

				location, err := url.Parse(response.Header.Get("Location"))
				require.NoError(t, err)
				assert.Equal(t, a.server.URL+pathLoggedOut, location.Scheme+"://"+location.Host+location.Path)
				assert.Equal(t, url.Values{paramState: {state.State}}, location.Query())
				require.NoError(t, a.client.EndSessionCallback(state, location.Query()))

				response, body := leaving.send(t, http.MethodGet, location.String(), nil)
				assert.Equal(t, http.StatusOK, response.StatusCode)
				assert.Contains(t, body, "You are signed out")

				cookies := response.Cookies()
				require.Len(t, cookies, 1)
				assert.Equal(t, relyingparty.LogoutCookie, cookies[0].Name)
				assert.Negative(t, cookies[0].MaxAge)

				assert.Empty(t, logged.String())
			}

			assert.Equal(t, []string{staying.session}, a.sessions.IDs())
		})
	}

	t.Run("ShouldCheckTheStateOfAReturn", func(t *testing.T) {
		testCases := []struct {
			name  string
			query string
		}{
			{name: "ShouldCheckTheStateOfAReturnWithAnotherState", query: "?state=another"},
			{name: "ShouldCheckTheStateOfAReturnWithoutOne", query: ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				p, client := newBasicProvider(t)
				a := newApplication(t, p, client, applicationOptions{})
				signedIn := a.signIn(t, p)
				logged := captureLog(t)

				response, _ := signedIn.send(t, http.MethodPost, a.server.URL+pathLogout, nil)
				require.Equal(t, http.StatusSeeOther, response.StatusCode)
				require.Empty(t, logged.String())

				response, body := signedIn.send(t, http.MethodGet, a.server.URL+pathLoggedOut+tc.query, nil)
				assert.Equal(t, http.StatusOK, response.StatusCode)
				assert.Contains(t, body, "You are signed out")
				assert.Contains(t, logged.String(), "the return from the logout is not as expected: "+rp.ErrStateMismatch.Error())
			})
		}
	})

	t.Run("ShouldShowWhoIsSignedInUntilTheLogout", func(t *testing.T) {
		p, client := newBasicProvider(t)
		a := newApplication(t, p, client, applicationOptions{})
		leaving, staying := a.signIn(t, p), a.signIn(t, p)
		signedIn := "You are signed in as " + subject + " of " + p.server.URL + ".\n"

		response, body := leaving.send(t, http.MethodGet, a.server.URL+pathHome, nil)
		assert.Equal(t, signedIn, body)
		assert.Equal(t, "no-store", response.Header.Get("Cache-Control"))

		stored, err := url.Parse(a.server.URL)
		require.NoError(t, err)

		cookies := leaving.Jar.Cookies(stored)

		_, _ = leaving.send(t, http.MethodPost, a.server.URL+pathLogout, nil)

		_, body = leaving.send(t, http.MethodGet, a.server.URL+pathHome, nil)
		assert.Equal(t, "You are not signed in.\n", body)

		leaving.Jar.SetCookies(stored, cookies)

		_, body = leaving.send(t, http.MethodGet, a.server.URL+pathHome, nil)
		assert.Equal(t, "You are not signed in.\n", body)

		_, body = staying.send(t, http.MethodGet, a.server.URL+pathHome, nil)
		assert.Equal(t, signedIn, body)
	})

	t.Run("ShouldNotSendTheIDTokenOfAnotherIssuer", func(t *testing.T) {
		p, client := newBasicProvider(t)
		a := newApplication(t, p, client, applicationOptions{})
		signedIn := a.signIn(t, p)

		session := a.sessions.Get(signedIn.session)
		session.Issuer = "https://other.example.test"
		a.sessions.Set(signedIn.session, session)

		response, body := signedIn.send(t, http.MethodPost, a.server.URL+pathLogout, nil)
		assert.Equal(t, http.StatusOK, response.StatusCode)
		assert.Contains(t, body, "You are signed out")
		assert.Empty(t, response.Header.Get("Location"))
		assert.Empty(t, a.sessions.IDs())
		assert.Empty(t, p.received(pathEndSession))
	})

	t.Run("ShouldNotLogOutForAPostOfAnotherSite", func(t *testing.T) {
		p, client := newBasicProvider(t)
		a := newApplication(t, p, client, applicationOptions{})
		signedIn := a.signIn(t, p)

		response, _ := signedIn.send(t, http.MethodPost, a.server.URL+pathLogout, http.Header{"Sec-Fetch-Site": {"cross-site"}})
		assert.Equal(t, http.StatusForbidden, response.StatusCode)

		response, _ = signedIn.send(t, http.MethodGet, a.server.URL+pathLogout, nil)
		assert.Equal(t, http.StatusMethodNotAllowed, response.StatusCode)

		assert.Equal(t, []string{signedIn.session}, a.sessions.IDs())
		assert.Empty(t, p.received(pathEndSession))
	})
}

func TestEndSessionForm(t *testing.T) {
	interop.SkipShort(t)

	secret := interop.RandomSecret(t)
	p := newProvider(t, newRegistration(secret, methodClientSecretBasic))
	a := newApplication(t, p, newClient(t, p, rp.ClientSecretBasic(secret)), applicationOptions{})
	b := a.signIn(t, p)

	request, err := a.client.EndSession(t.Context(), rp.WithIDTokenHint(b.result.IDToken.Raw), rp.WithPostLogoutRedirect(a.server.URL+pathLoggedOut))
	require.NoError(t, err)

	response, err := b.PostForm(request.FormAction, request.FormFields)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusSeeOther, response.StatusCode)

	requests := p.received(pathEndSession)
	require.Len(t, requests, 1)
	assert.Empty(t, requests[0].query)
	assert.Equal(t, request.FormFields, requests[0].form)

	location, err := response.Location()
	require.NoError(t, err)
	assert.Equal(t, a.server.URL+pathLoggedOut, location.Scheme+"://"+location.Host+location.Path)
	require.NoError(t, a.client.EndSessionCallback(*request.State, location.Query()))
}

func TestBackChannelLogout(t *testing.T) {
	interop.SkipShort(t)

	requireClaims := func(t *testing.T, p *testProvider, token string, b browser) {
		t.Helper()

		assert.Equal(t, jwtTypeLogout, jwtPart(t, token, 0)["typ"])

		claims := requireJWS(t, token)
		assert.Equal(t, p.server.URL, claims[claimIssuer])
		assert.Equal(t, subject, claims[claimSubject])
		assert.Equal(t, []any{clientID}, claims[claimAudience])
		assert.NotEmpty(t, b.result.IDToken.Claims.String(claimSessionID))
		assert.Equal(t, b.result.IDToken.Claims.String(claimSessionID), claims[claimSessionID])
	}

	requireDelivered := func(t *testing.T, p *testProvider, status int) {
		t.Helper()

		results := p.sent()
		require.Len(t, results, 1)
		assert.Equal(t, status, results[0].Status)
		assert.Equal(t, status == http.StatusOK, results[0].Err == nil, "%v", results[0].Err)
	}

	failOnce := func(calls *atomic.Int32) func(*relyingparty.AppSessions) func(context.Context, rp.LogoutToken) error {
		return func(sessions *relyingparty.AppSessions) func(context.Context, rp.LogoutToken) error {
			return func(ctx context.Context, token rp.LogoutToken) error {
				if calls.Add(1) == 1 {
					return errors.New("the database is down")
				}

				return sessions.End(ctx, token)
			}
		}
	}

	t.Run("ShouldEndTheSessionWithTheSidOfTheIDToken", func(t *testing.T) {
		p, client := newBasicProvider(t)
		a := newApplication(t, p, client, applicationOptions{})

		leaving, staying := a.signIn(t, p), a.signIn(t, p)
		require.NotEqual(t, leaving.result.IDToken.Claims.String(claimSessionID), staying.result.IDToken.Claims.String(claimSessionID))

		p.omitSessionID = true
		withoutSID := a.signIn(t, p)
		require.Empty(t, withoutSID.result.IDToken.Claims.String(claimSessionID))

		a.sessions.Set("another-subject", relyingparty.AppSession{Issuer: p.server.URL, Subject: "mary"})
		a.sessions.Set("another-issuer", relyingparty.AppSession{Issuer: "https://other.example.test", Subject: subject})

		logoutAtProvider(t, a, leaving)

		requireClaims(t, p, requireDeliveries(t, a, http.StatusOK), leaving)
		requireDelivered(t, p, http.StatusOK)
		assert.ElementsMatch(t, []string{staying.session, "another-subject", "another-issuer"}, a.sessions.IDs())

		_, body := leaving.send(t, http.MethodGet, a.server.URL+pathHome, nil)
		assert.Equal(t, "You are not signed in.\n", body)
	})

	testCases := []struct {
		name         string
		sid, subject bool
		ended        []string
	}{
		{
			name:  "ShouldEndOnlyTheSessionWithTheSidOfATokenWithoutASubject",
			sid:   true,
			ended: []string{"the-sid"},
		},
		{
			name:    "ShouldEndEverySessionOfTheSubjectOfATokenWithoutASid",
			subject: true,
			ended:   []string{"the-sid", "another-sid", "without-a-sid"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t)
			a := newApplication(t, p, client, applicationOptions{})

			sessions := map[string]relyingparty.AppSession{
				"the-sid":         {Issuer: p.server.URL, Subject: subject, SID: "a-sid"},
				"another-sid":     {Issuer: p.server.URL, Subject: subject, SID: "b-sid"},
				"without-a-sid":   {Issuer: p.server.URL, Subject: subject},
				"without-either":  {Issuer: p.server.URL},
				"another-subject": {Issuer: p.server.URL, Subject: "mary"},
				"another-issuer":  {Issuer: "https://other.example.test", Subject: subject, SID: "a-sid"},
			}

			for id, session := range sessions {
				a.sessions.Set(id, session)
			}

			var sub, sid string

			expected := []string{paramIssuer, claimAudience, claimIssuedAt, claimExpiry, claimID, "events"}

			if tc.subject {
				sub, expected = subject, append(expected, claimSubject)
			}

			if tc.sid {
				sid, expected = "a-sid", append(expected, claimSessionID)
			}

			p.sendLogout(t.Context(), t, sub, sid)

			claims := requireJWS(t, requireDeliveries(t, a, http.StatusOK))
			assert.ElementsMatch(t, expected, slices.Collect(maps.Keys(claims)))
			requireDelivered(t, p, http.StatusOK)

			remaining := slices.DeleteFunc(slices.Collect(maps.Keys(sessions)), func(id string) bool {
				return slices.Contains(tc.ended, id)
			})
			assert.ElementsMatch(t, remaining, a.sessions.IDs())
		})
	}

	t.Run("ShouldDecryptTheLogoutToken", func(t *testing.T) {
		secret := interop.RandomSecret(t)
		registration, option, key := encryptedRegistration(t, secret)

		p := newProvider(t, registration)
		p.advertiseEncryption()

		a := newApplication(t, p, newClient(t, p, rp.ClientSecretBasic(secret), option), applicationOptions{})
		leaving, staying := a.signIn(t, p), a.signIn(t, p)

		logoutAtProvider(t, a, leaving)

		token := requireDeliveries(t, a, http.StatusOK)
		inside := requireJWE(t, token, logoutAlg, logoutEnc, key)
		assert.Equal(t, "JWT", jwtPart(t, token, 0)["cty"])
		assert.Equal(t, p.server.URL, jwtPart(t, token, 0)[paramIssuer])
		requireClaims(t, p, inside, leaving)
		requireDelivered(t, p, http.StatusOK)
		assert.Equal(t, []string{staying.session}, a.sessions.IDs())
	})

	t.Run("ShouldRefuseATokenWhichIsNotEncryptedWhenEncryptionIsRequired", func(t *testing.T) {
		secret := interop.RandomSecret(t)
		registration, option, _ := encryptedRegistration(t, secret)

		p := newProvider(t, registration)
		p.advertiseEncryption()

		a := newApplication(t, p, newClient(t, p, rp.ClientSecretBasic(secret), option), applicationOptions{})
		leaving, staying := a.signIn(t, p), a.signIn(t, p)

		registration.IDTokenEncryptedResponseAlg, registration.IDTokenEncryptedResponseEnc = "", ""

		logoutAtProvider(t, a, leaving)

		requireClaims(t, p, requireDeliveries(t, a, http.StatusBadRequest), leaving)
		requireDelivered(t, p, http.StatusBadRequest)
		assert.ElementsMatch(t, []string{leaving.session, staying.session}, a.sessions.IDs())
	})

	t.Run("ShouldBeSentAgainAfterAFailureWhichIsAnsweredWith503", func(t *testing.T) {
		var calls atomic.Int32

		p, client := newBasicProvider(t)
		a := newApplication(t, p, client, applicationOptions{end: failOnce(&calls)})
		leaving, staying := a.signIn(t, p), a.signIn(t, p)

		logoutAtProvider(t, a, leaving)

		requireClaims(t, p, requireDeliveries(t, a, http.StatusServiceUnavailable, http.StatusOK), leaving)
		requireDelivered(t, p, http.StatusOK)
		assert.Equal(t, int32(2), calls.Load())
		assert.Equal(t, []string{staying.session}, a.sessions.IDs())
	})

	t.Run("ShouldNotBeSentAgainAfterAFailureWhichIsAnsweredWith400", func(t *testing.T) {
		var calls atomic.Int32

		p, client := newBasicProvider(t)
		a := newApplication(t, p, client, applicationOptions{
			end: failOnce(&calls),
			status: func(status int) int {
				if status == http.StatusServiceUnavailable {
					return http.StatusBadRequest
				}

				return status
			},
		})
		leaving, staying := a.signIn(t, p), a.signIn(t, p)

		logoutAtProvider(t, a, leaving)

		requireClaims(t, p, requireDeliveries(t, a, http.StatusBadRequest), leaving)
		requireDelivered(t, p, http.StatusBadRequest)
		assert.Equal(t, int32(1), calls.Load())
		assert.ElementsMatch(t, []string{leaving.session, staying.session}, a.sessions.IDs())
	})

	t.Run("ShouldRefuseTheTokenOfAnotherClient", func(t *testing.T) {
		var calls atomic.Int32

		p, client := newBasicProvider(t)
		a := newApplication(t, p, client, applicationOptions{
			end: func(sessions *relyingparty.AppSessions) func(context.Context, rp.LogoutToken) error {
				return func(ctx context.Context, token rp.LogoutToken) error {
					calls.Add(1)

					return sessions.End(ctx, token)
				}
			},
		})
		leaving, staying := a.signIn(t, p), a.signIn(t, p)

		own, ok := p.store.Clients[clientID].(*registration)
		require.True(t, ok)

		other := newRegistration(interop.RandomSecret(t), methodClientSecretBasic)
		other.ID, other.BackChannelLogoutURI = "another-client", own.BackChannelLogoutURI
		own.BackChannelLogoutURI = ""
		p.store.Clients[other.ID] = other

		logoutAtProvider(t, a, leaving)

		token := requireDeliveries(t, a, http.StatusBadRequest)
		assert.Equal(t, []any{"another-client"}, requireJWS(t, token)[claimAudience])
		assert.Equal(t, leaving.result.IDToken.Claims.String(claimSessionID), requireJWS(t, token)[claimSessionID])
		requireDelivered(t, p, http.StatusBadRequest)
		assert.Zero(t, calls.Load())
		assert.ElementsMatch(t, []string{leaving.session, staying.session}, a.sessions.IDs())
	})
}

type application struct {
	server   *httptest.Server
	client   *rp.Client
	sessions *relyingparty.AppSessions

	mu         sync.Mutex
	deliveries []received
}

type applicationOptions struct {
	end    func(sessions *relyingparty.AppSessions) func(context.Context, rp.LogoutToken) error
	status func(int) int
}

func newApplication(t *testing.T, p *testProvider, client *rp.Client, options applicationOptions) *application {
	t.Helper()

	a := &application{client: client, sessions: &relyingparty.AppSessions{}}

	end := a.sessions.End
	if options.end != nil {
		end = options.end(a.sessions)
	}

	mux := http.NewServeMux()
	a.server = httptest.NewTLSServer(mux)
	t.Cleanup(a.server.Close)

	clients := map[string]*rp.Client{p.server.URL: client}

	mux.HandleFunc("GET "+pathHome+"{$}", relyingparty.Home(a.sessions))
	mux.Handle("POST "+pathLogout, relyingparty.SignOut(clients, a.sessions, a.server.URL+pathLoggedOut))
	mux.HandleFunc("GET "+pathLoggedOut, relyingparty.LoggedOut(clients))
	mux.HandleFunc("GET "+pathWatched, relyingparty.WatchedPage(client, a.sessions))
	mux.HandleFunc("GET "+pathFrontChannelLogout, relyingparty.FrontChannelLogout(end))
	mux.HandleFunc("POST "+pathBackChannelLogout, a.recordDelivery(relyingparty.BackChannelLogout(client, end), options.status))

	registration, ok := p.store.Clients[clientID].(*registration)
	require.True(t, ok)

	registration.PostLogoutRedirectURIs = []string{a.server.URL + pathLoggedOut}
	registration.BackChannelLogoutURI = a.server.URL + pathBackChannelLogout

	p.config.HTTPClient = resilient.New(resilient.WithHTTPClient(a.server.Client()))

	return a
}

func (a *application) recordDelivery(next http.HandlerFunc, status func(int) int) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			rw.WriteHeader(http.StatusInternalServerError)

			return
		}

		req.Body = io.NopCloser(bytes.NewReader(body))
		response := httptest.NewRecorder()

		next(response, req)

		if status != nil {
			response.Code = status(response.Code)
		}

		form, _ := url.ParseQuery(string(body))

		a.mu.Lock()
		a.deliveries = append(a.deliveries, received{
			path: req.URL.Path, form: form, status: response.Code,
			header: req.Header.Clone(), responseHeader: response.Header().Clone(),
		})
		a.mu.Unlock()

		maps.Copy(rw.Header(), response.Header())
		rw.WriteHeader(response.Code)
		_, _ = rw.Write(response.Body.Bytes())
	}
}

func (a *application) delivered() []received {
	a.mu.Lock()
	defer a.mu.Unlock()

	return append([]received(nil), a.deliveries...)
}

type browser struct {
	*http.Client

	session string
	result  *rp.Result
}

func (a *application) signIn(t *testing.T, p *testProvider) browser {
	t.Helper()

	result := login(t, p, a.client)

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	response := httptest.NewRecorder()
	a.sessions.Begin(response, result)

	cookies := response.Result().Cookies()
	require.Len(t, cookies, 1)

	location, err := url.Parse(a.server.URL)
	require.NoError(t, err)

	jar.SetCookies(location, cookies)

	return browser{
		Client: &http.Client{
			Transport:     a.server.Client().Transport,
			Jar:           jar,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		session: cookies[0].Value,
		result:  result,
	}
}

func (b browser) send(t *testing.T, method, target string, header http.Header) (*http.Response, string) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), method, target, nil)
	require.NoError(t, err)

	maps.Copy(req.Header, header)

	response, err := b.Do(req)
	require.NoError(t, err)

	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	return response, string(body)
}

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()

	buffer := &syncBuffer{}
	previous := log.Writer()

	log.SetOutput(buffer)
	t.Cleanup(func() { log.SetOutput(previous) })

	return buffer
}

type syncBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (b *syncBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.text.Write(data)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.text.String()
}

func encryptedRegistration(t *testing.T, secret string) (*registration, func(*rp.Config), *ecdsa.PrivateKey) {
	t.Helper()

	key := newECKey(t)

	client := newRegistration(secret, methodClientSecretBasic)
	client.JSONWebKeys = encryptionKeys(key.Public(), logoutAlg)
	client.IDTokenSignedResponseAlg = algRS256
	client.IDTokenEncryptedResponseAlg, client.IDTokenEncryptedResponseEnc = logoutAlg, logoutEnc

	return client, requireEncryption(key), key
}

func requireEncryption(key *ecdsa.PrivateKey) func(*rp.Config) {
	return func(config *rp.Config) {
		config.DecryptionKeys = rp.StaticDecryptionKeys(encryptionKeys(key, logoutAlg))
		config.IDTokenEncryption = rp.Encryption{Alg: logoutAlg, Enc: logoutEnc}
	}
}

func (p *testProvider) advertiseEncryption() {
	p.metadata[metadataIDTokenEncryptionAlgValuesSupported] = []string{logoutAlg}
	p.metadata[metadataIDTokenEncryptionEncValuesSupported] = []string{logoutEnc}
}

func logoutAtProvider(t *testing.T, a *application, b browser) {
	t.Helper()

	request, err := a.client.EndSession(t.Context(), rp.WithIDTokenHint(b.result.IDToken.Raw))
	require.NoError(t, err)
	require.Nil(t, request.State)

	response, body := b.send(t, http.MethodGet, request.URL, nil)
	require.Equal(t, http.StatusOK, response.StatusCode, "%s", body)
}

func requireDeliveries(t *testing.T, a *application, statuses ...int) string {
	t.Helper()

	deliveries := a.delivered()
	require.Len(t, deliveries, len(statuses))

	token := deliveries[0].form.Get(paramLogoutToken)
	require.NotEmpty(t, token)

	for i, delivery := range deliveries {
		assert.Equal(t, statuses[i], delivery.status)
		assert.Equal(t, token, delivery.form.Get(paramLogoutToken))
		assert.Equal(t, contentTypeForm, delivery.header.Get(headerContentType))
		assert.Equal(t, "no-store", delivery.responseHeader.Get("Cache-Control"))
	}

	return token
}
