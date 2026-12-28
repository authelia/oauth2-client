// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEndSession(t *testing.T) {
	testCases := []struct {
		name     string
		opts     []EndSessionOption
		expected url.Values
		state    bool
	}{
		{
			name:     "ShouldAlwaysSendTheClientID",
			expected: url.Values{paramClientID: {"client"}},
		},
		{
			name:     "ShouldSendTheIDTokenHintAsItIs",
			opts:     []EndSessionOption{WithIDTokenHint(testIDTokenHint)},
			expected: url.Values{paramClientID: {"client"}, paramIDTokenHint: {testIDTokenHint}},
		},
		{
			name:     "ShouldSendTheRedirectURIAsItIs",
			opts:     []EndSessionOption{WithPostLogoutRedirect(testPostLogoutURI)},
			expected: url.Values{paramClientID: {"client"}, paramPostLogoutRedirectURI: {testPostLogoutURI}},
			state:    true,
		},
		{
			name:     "ShouldSendTheOtherParameters",
			opts:     []EndSessionOption{WithParameter(paramLogoutHint, "a user@example.com"), WithParameter(paramUILocales, "fr-CA fr")},
			expected: url.Values{paramClientID: {"client"}, paramLogoutHint: {"a user@example.com"}, paramUILocales: {"fr-CA fr"}},
		},
		{
			name:     "ShouldNotSendAnEmptyParameter",
			opts:     []EndSessionOption{WithParameter(paramUILocales, "")},
			expected: url.Values{paramClientID: {"client"}},
		},
		{
			name: "ShouldUseTheLastOfEachParameter",
			opts: []EndSessionOption{
				WithIDTokenHint("first"), WithIDTokenHint("last"),
				WithPostLogoutRedirect("https://app.example.com/first"), WithPostLogoutRedirect("https://app.example.com/last"),
				WithParameter(paramUILocales, "de"), WithParameter(paramUILocales, "fr"),
				WithParameter(paramLogoutHint, "user"), WithParameter(paramLogoutHint, ""),
			},
			expected: url.Values{
				paramClientID: {"client"}, paramIDTokenHint: {"last"},
				paramPostLogoutRedirectURI: {"https://app.example.com/last"}, paramUILocales: {"fr"},
			},
			state: true,
		},
		{
			name:     "ShouldAcceptARedirectURIOfANativeApplication",
			opts:     []EndSessionOption{WithPostLogoutRedirect("com.example.app:/logged-out")},
			expected: url.Values{paramClientID: {"client"}, paramPostLogoutRedirectURI: {"com.example.app:/logged-out"}},
			state:    true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLogoutTest(t, nil, nil)

			request, query := test.endSession(t, tc.opts...)

			parsed, err := url.Parse(request.URL)
			require.NoError(t, err)
			assert.Equal(t, test.provider.URL+testEndSessionPath, parsed.Scheme+"://"+parsed.Host+parsed.Path)
			assert.Equal(t, test.provider.URL+testEndSessionPath, request.FormAction)
			assert.Equal(t, query, request.FormFields)

			if !tc.state {
				assert.Nil(t, request.State)
				assert.Equal(t, tc.expected, query)

				return
			}

			require.NotNil(t, request.State)
			assert.Len(t, request.State.State, 43)
			assert.Equal(t, LogoutState{
				Version: 1, Issuer: test.provider.URL, ClientID: "client", State: request.State.State,
				ExpiresAt: testNow.Add(10 * time.Minute),
			}, *request.State)

			tc.expected.Set(paramState, request.State.State)
			assert.Equal(t, tc.expected, query)
		})
	}
}

func TestEndSessionForm(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
		url      string
	}{
		{name: "ShouldHaveNoQueryWithoutOne", expected: testEndSessionPath, url: testEndSessionPath + "?client_id=client&id_token_hint=hint"},
		{
			name:     "ShouldKeepTheQueryOfTheEndpointInTheAction",
			have:     "?tenant=a&tenant=b",
			expected: testEndSessionPath + "?tenant=a&tenant=b",
			url:      testEndSessionPath + "?client_id=client&id_token_hint=hint&tenant=a&tenant=b",
		},
		{
			name:     "ShouldRemoveAParameterWhichIsAField",
			have:     "?client_id=other&tenant=a",
			expected: testEndSessionPath + "?tenant=a",
			url:      testEndSessionPath + "?client_id=client&id_token_hint=hint&tenant=a",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLogoutTest(t, func(p *testProvider, m map[string]any) {
				m[metadataEndSessionEndpoint] = p.URL + testEndSessionPath + tc.have
			}, nil)

			request, _ := test.endSession(t, WithIDTokenHint("hint"))

			assert.Equal(t, test.provider.URL+tc.expected, request.FormAction)
			assert.Equal(t, url.Values{paramClientID: {"client"}, paramIDTokenHint: {"hint"}}, request.FormFields)
			assert.Equal(t, test.provider.URL+tc.url, request.URL)
		})
	}
}

func TestEndSessionShouldRefuseAnOption(t *testing.T) {
	testCases := []struct {
		name string
		opt  EndSessionOption
	}{
		{"ShouldRefuseAnEmptyHint", WithIDTokenHint("")},
		{"ShouldRefuseAnEmptyRedirectURI", WithPostLogoutRedirect("")},
		{"ShouldRefuseARelativeRedirectURI", WithPostLogoutRedirect("/secret-path")},
		{"ShouldRefuseARedirectURIWithAFragment", WithPostLogoutRedirect("https://app.example.com/secret-path#")},
		{"ShouldRefuseAnEmptyName", WithParameter("", "secret-value")},
		{"ShouldRefuseTheClientID", WithParameter(paramClientID, "secret-value")},
		{"ShouldRefuseTheRedirectURI", WithParameter(paramPostLogoutRedirectURI, "secret-value")},
		{"ShouldRefuseTheState", WithParameter(paramState, "secret-value")},
		{"ShouldRefuseAReservedNameWithoutAValue", WithParameter(paramState, "")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLogoutTest(t, nil, nil)

			request, err := test.client.EndSession(t.Context(), WithIDTokenHint("secret-hint"), tc.opt)

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.Nil(t, request)
			assert.NotContains(t, err.Error(), "secret-")
			assert.Zero(t, test.provider.calls.Load())
		})
	}
}

func TestEndSessionInsecureRedirect(t *testing.T) {
	const insecure = "http://app.example.com/logged-out"

	testCases := []struct {
		name  string
		auth  ClientAuth
		allow bool
		have  string
		err   error
	}{
		{name: "ShouldRefuseAPublicClient", auth: NoClientSecret(), have: insecure, err: ErrOptionInvalid},
		{name: "ShouldAcceptAPublicClientWhenAllowed", auth: NoClientSecret(), allow: true, have: insecure},
		{name: "ShouldAcceptALoopbackHost", auth: NoClientSecret(), have: "http://127.0.0.1:8080/logged-out"},
		{name: "ShouldAcceptAPrivateUseScheme", auth: NoClientSecret(), have: "com.example.app:/logged-out"},
		{name: "ShouldAcceptAConfidentialClient", auth: ClientSecretBasic(testSecret), have: insecure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLogoutTest(t, nil, func(c *Config) { c.Auth, c.AllowInsecureRedirectURI = tc.auth, tc.allow })

			request, err := test.client.EndSession(t.Context(), WithPostLogoutRedirect(tc.have))
			require.ErrorIs(t, err, tc.err)

			if tc.err != nil {
				assert.Zero(t, test.provider.calls.Load())

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.have, request.FormFields.Get(paramPostLogoutRedirectURI))
		})
	}
}

func TestEndSessionEndpoint(t *testing.T) {
	const query = "?tenant=a&tenant=b&client_id=other&id_token_hint=old&post_logout_redirect_uri=old&state=fixed&ui_locales=de"

	configured := func(endpoint string) func(*Config) {
		return func(c *Config) { c.Metadata.EndSessionEndpoint = endpoint }
	}

	discovered := func(endpoint any) func(*testProvider, map[string]any) {
		return func(_ *testProvider, m map[string]any) { m[metadataEndSessionEndpoint] = endpoint }
	}

	t.Run("ShouldKeepAndReplaceTheQuery", func(t *testing.T) {
		test := newLogoutTest(t, nil, configured("https://idp.example.com:8443/oauth2/end%20session"+query))

		request, actual := test.endSession(t, WithIDTokenHint("hint"), WithPostLogoutRedirect(testPostLogoutURI),
			WithParameter(paramUILocales, "fr"))

		parsed, err := url.Parse(request.URL)
		require.NoError(t, err)
		assert.Equal(t, "idp.example.com:8443", parsed.Host)
		assert.Equal(t, "/oauth2/end%20session", parsed.EscapedPath())
		assert.Equal(t, url.Values{
			"tenant": {"a", "b"}, paramClientID: {"client"}, paramIDTokenHint: {"hint"},
			paramPostLogoutRedirectURI: {testPostLogoutURI}, paramState: {request.State.State}, paramUILocales: {"fr"},
		}, actual)
	})

	t.Run("ShouldKeepWhatIsNotSent", func(t *testing.T) {
		test := newLogoutTest(t, nil, configured("https://idp.example.com/logout"+query))

		request, actual := test.endSession(t)

		assert.Nil(t, request.State)
		assert.Equal(t, url.Values{
			"tenant": {"a", "b"}, paramClientID: {"client"}, paramIDTokenHint: {"old"},
			paramPostLogoutRedirectURI: {"old"}, paramState: {"fixed"}, paramUILocales: {"de"},
		}, actual)
	})

	t.Run("ShouldPreferTheConfiguredEndpoint", func(t *testing.T) {
		test := newLogoutTest(t, nil, configured("https://idp.example.com/logout"))

		request, _ := test.endSession(t)

		assert.Equal(t, "https://idp.example.com/logout?client_id=client", request.URL)
	})

	t.Run("ShouldNotNeedAScope", func(t *testing.T) {
		test := newLogoutTest(t, nil, func(c *Config) { c.Scopes = nil })

		request, _ := test.endSession(t)

		assert.Equal(t, test.provider.URL+testEndSessionPath+"?client_id=client", request.URL)
	})

	t.Run("ShouldNotUseAMutualTLSAlias", func(t *testing.T) {
		test := newLogoutTest(t, func(p *testProvider, m map[string]any) {
			m[metadataMTLSEndpointAliases] = map[string]any{
				metadataEndSessionEndpoint: p.URL + "/mtls/logout", metadataTokenEndpoint: p.URL + "/mtls/token",
			}
		}, func(c *Config) { c.MutualTLS = true })

		request, _ := test.endSession(t)

		assert.Equal(t, test.provider.URL+testEndSessionPath+"?client_id=client", request.URL)
	})

	t.Run("ShouldFailWithoutAnEndpoint", func(t *testing.T) {
		test := newAuthorizeTest(t, nil, nil)

		request, err := test.client.EndSession(t.Context(), WithPostLogoutRedirect(testPostLogoutURI))

		require.ErrorIs(t, err, ErrEndpointMissing)
		assert.Contains(t, err.Error(), "end_session")
		assert.Nil(t, request)
	})

	t.Run("ShouldRefuseADiscoveredInsecureEndpointWithoutStoppingALogin", func(t *testing.T) {
		test := newLogoutTest(t, discovered("http://idp.example.com/secret-path"), nil)

		_, err := test.client.Authorize(t.Context(), testRedirectURI)
		require.NoError(t, err)

		request, err := test.client.EndSession(t.Context(), WithIDTokenHint("secret-hint"))

		require.ErrorIs(t, err, ErrURLInsecure)
		assert.Contains(t, err.Error(), metadataEndSessionEndpoint)
		assert.NotContains(t, err.Error(), "secret-")
		assert.Nil(t, request)
	})

	t.Run("ShouldRefuseAConfiguredInsecureEndpoint", func(t *testing.T) {
		config := newTestProvider(t).config()
		config.Metadata.EndSessionEndpoint = "http://idp.example.com/logout"

		_, err := NewClient(config)

		require.ErrorIs(t, err, ErrConfigInvalid)
		require.ErrorIs(t, err, ErrURLInsecure)
		assert.Contains(t, err.Error(), metadataEndSessionEndpoint)
	})

	t.Run("ShouldRefuseAQueryWhichCannotBeParsed", func(t *testing.T) {
		test := newLogoutTest(t, discovered("https://idp.example.com/secret-path?a=%zz"), nil)

		request, err := test.client.EndSession(t.Context(), WithIDTokenHint("secret-hint"))

		require.ErrorIs(t, err, ErrMetadataUnsupported)
		assert.Contains(t, err.Error(), "the end_session endpoint")
		assert.NotContains(t, err.Error(), "secret-")
		assert.Nil(t, request)
	})

	t.Run("ShouldTreatAMemberOfTheWrongTypeAsAbsent", func(t *testing.T) {
		test := newLogoutTest(t, discovered(1), nil)

		_, err := test.client.EndSession(t.Context())

		require.ErrorIs(t, err, ErrEndpointMissing)

		_, err = test.client.Resolve(t.Context())
		require.NoError(t, err)
	})

	t.Run("ShouldUseTheRegisteredName", func(t *testing.T) {
		data, err := json.Marshal(Metadata{Issuer: "https://idp.example.com", EndSessionEndpoint: "https://idp.example.com/logout"})
		require.NoError(t, err)

		assert.JSONEq(t, `{"issuer":"https://idp.example.com","end_session_endpoint":"https://idp.example.com/logout"}`, string(data))
	})

	t.Run("ShouldResolveTheEndpoint", func(t *testing.T) {
		test := newLogoutTest(t, nil, nil)

		metadata, err := test.client.Resolve(t.Context())
		require.NoError(t, err)

		assert.Equal(t, test.provider.URL+testEndSessionPath, metadata.EndSessionEndpoint)
	})
}

func TestEndSessionState(t *testing.T) {
	t.Run("ShouldUseTheClockInUTCAndTheStateLifetime", func(t *testing.T) {
		test := newLogoutTest(t, nil, func(c *Config) {
			c.Clock = func() time.Time { return testNow.In(time.FixedZone("zone", 3600)) }
			c.StateLifetime = time.Minute
		})

		request, _ := test.endSession(t, WithPostLogoutRedirect(testPostLogoutURI))

		assert.Equal(t, testNow.Add(time.Minute), request.State.ExpiresAt)
	})

	t.Run("ShouldFailWithoutRandomness", func(t *testing.T) {
		errRandom := errors.New("no randomness")
		test := newLogoutTest(t, nil, func(c *Config) { c.Rand = iotest.ErrReader(errRandom) })

		request, err := test.client.EndSession(t.Context(), WithPostLogoutRedirect(testPostLogoutURI))

		require.ErrorIs(t, err, errRandom)
		assert.Nil(t, request)
	})

	t.Run("ShouldNotReadRandomnessWithoutARedirectURI", func(t *testing.T) {
		test := newLogoutTest(t, nil, func(c *Config) { c.Rand = iotest.ErrReader(errors.New("the randomness was read")) })

		test.endSession(t)
	})

	t.Run("ShouldGiveConcurrentCallsDifferentStates", func(t *testing.T) {
		test := newLogoutTest(t, nil, nil)

		var (
			wg     sync.WaitGroup
			mu     sync.Mutex
			states = map[string]bool{}
		)

		for range 20 {
			wg.Go(func() {
				request, err := test.client.EndSession(t.Context(), WithPostLogoutRedirect(testPostLogoutURI))
				if !assert.NoError(t, err) {
					return
				}

				mu.Lock()
				defer mu.Unlock()

				states[request.State.State] = true
			})
		}

		wg.Wait()

		assert.Len(t, states, 20)
	})

	t.Run("ShouldGoThroughJSON", func(t *testing.T) {
		test := newLogoutTest(t, nil, nil)

		request, query := test.endSession(t, WithPostLogoutRedirect(testPostLogoutURI))

		data, err := json.Marshal(request.State)
		require.NoError(t, err)
		assert.JSONEq(t, `{"version":1,"issuer":"`+test.provider.URL+`","client_id":"client","state":"`+
			request.State.State+`","expires_at":"2026-01-02T03:14:05Z"}`, string(data))

		var stored LogoutState

		require.NoError(t, json.Unmarshal(data, &stored))
		assert.Equal(t, *request.State, stored)
		require.NoError(t, test.client.EndSessionCallback(stored, url.Values{paramState: query[paramState]}))
	})
}

func TestEndSessionCallback(t *testing.T) {
	match := url.Values{paramState: {"secret-state"}}
	expired := func(s *LogoutState) { s.ExpiresAt = testNow }

	testCases := []struct {
		name       string
		state      func(*LogoutState)
		parameters url.Values
		err        error
	}{
		{name: "ShouldAcceptTheState", parameters: match},
		{name: "ShouldIgnoreOtherParameters", parameters: url.Values{paramState: {"secret-state"}, paramError: {"a", "b"}, paramIssuer: {"other"}}},
		{name: "ShouldAcceptAStateJustBeforeItExpires", state: func(s *LogoutState) { s.ExpiresAt = testNow.Add(time.Nanosecond) }, parameters: match},
		{name: "ShouldRefuseAnotherState", parameters: url.Values{paramState: {"secret-other"}}, err: ErrStateMismatch},
		{name: "ShouldRefuseAResponseWithoutAState", parameters: url.Values{}, err: ErrStateMismatch},
		{name: "ShouldRefuseNoParameters", err: ErrStateMismatch},
		{name: "ShouldRefuseARepeatedState", parameters: url.Values{paramState: {"secret-state", "secret-state"}}, err: ErrParameterRepeated},
		{name: "ShouldRefuseAnEmptyRepetition", parameters: url.Values{paramState: {"secret-state", ""}}, err: ErrParameterRepeated},
		{name: "ShouldRefuseAnExpiredState", state: expired, parameters: match, err: ErrStateExpired},
		{name: "ShouldRefuseAnotherClient", state: func(s *LogoutState) { s.ClientID = "other" }, parameters: match, err: ErrStateInvalid},
		{name: "ShouldRefuseAnotherIssuer", state: func(s *LogoutState) { s.Issuer = "https://other.example.com" }, parameters: match, err: ErrStateInvalid},
		{name: "ShouldRefuseAnotherVersion", state: func(s *LogoutState) { s.Version = 2 }, parameters: match, err: ErrStateInvalid},
		{name: "ShouldRefuseNoVersion", state: func(s *LogoutState) { s.Version = 0 }, parameters: match, err: ErrStateInvalid},
		{name: "ShouldRefuseAnEmptyStoredState", state: func(s *LogoutState) { s.State = "" }, parameters: url.Values{}, err: ErrStateInvalid},
		{name: "ShouldRefuseAStateWithoutAnExpiry", state: func(s *LogoutState) { s.ExpiresAt = time.Time{} }, parameters: match, err: ErrStateInvalid},
		{
			name:       "ShouldCheckTheStoredStateBeforeTheExpiry",
			state:      func(s *LogoutState) { s.ExpiresAt, s.ClientID = testNow, "other" },
			parameters: match,
			err:        ErrStateInvalid,
		},
		{name: "ShouldCheckTheExpiryBeforeTheParameters", state: expired, parameters: url.Values{paramState: {"a", "b"}}, err: ErrStateExpired},
		{name: "ShouldCheckTheRepetitionBeforeTheValue", parameters: url.Values{paramState: {"a", "b"}}, err: ErrParameterRepeated},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newTestProvider(t).config()
			config.Issuer = "https://issuer.example.com"

			client := newTestClient(t, config)
			state := newTestLogoutState()

			if tc.state != nil {
				tc.state(&state)
			}

			err := client.EndSessionCallback(state, tc.parameters)

			if tc.err == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tc.err)
			assert.NotContains(t, err.Error(), "secret-")
		})
	}
}

func TestEndSessionCallbackShouldRefuseAFailedOption(t *testing.T) {
	config := newTestProvider(t).config()
	config.Issuer = "https://issuer.example.com"
	failure := errors.New("option failure")

	err := newTestClient(t, config).EndSessionCallback(newTestLogoutState(), url.Values{paramState: {"secret-state"}},
		func(*endSessionCallbackOptions) error { return failure })
	assert.ErrorIs(t, err, failure)
}

func TestLogoutStateRedaction(t *testing.T) {
	state := newTestLogoutState()
	request := LogoutRequest{
		URL:   "https://issuer.example.com/logout?state=secret-state&id_token_hint=secret-hint&logout_hint=private-hint",
		State: &state,

		FormAction: "https://issuer.example.com/logout",
		FormFields: url.Values{paramState: {"secret-state"}, paramIDTokenHint: {"secret-hint"}},
	}
	withoutState := LogoutRequest{URL: request.URL, FormFields: request.FormFields}

	values := map[string]any{
		"State": state, "StatePointer": &state, "StateSlice": []LogoutState{state},
		"Request": request, "RequestPointer": &request, "RequestSlice": []LogoutRequest{request},
		"RequestWithoutState": withoutState,
	}

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%t", "%f", "%10.2v"} {
		for name, value := range values {
			t.Run("ShouldRedact"+name+format, func(t *testing.T) {
				output := fmt.Sprintf(format, value)

				assert.NotContains(t, output, "secret-")
				assert.NotContains(t, output, "private-")
				assert.NotContains(t, output, "PANIC")

				assert.Contains(t, output, "https://issuer.example.com")
			})
		}
	}

	testCases := []struct {
		name string
		have any
	}{{name: "State", have: state}, {name: "Request", have: request}, {name: "RequestWithoutState", have: withoutState}}

	for _, tc := range testCases {
		for name, output := range logged(tc.have) {
			t.Run("ShouldRedactFromLogs"+tc.name+name, func(t *testing.T) {
				assert.NotContains(t, output, "secret-")
				assert.NotContains(t, output, "private-")
				assert.NotContains(t, output, "PANIC")
				assert.Contains(t, output, "https://issuer.example.com")
			})
		}
	}

	t.Run("ShouldSayWhatIsSafe", func(t *testing.T) {
		const expected = "LogoutState{issuer: https://issuer.example.com, client_id: client, expires_at: 2026-01-02T03:14:05Z}"

		assert.Equal(t, expected, state.String())
		assert.Equal(t, "LogoutRequest{url: https://issuer.example.com/logout, state: "+expected+"}", request.String())
		assert.Equal(t, "LogoutRequest{url: https://issuer.example.com/logout, state: none}", withoutState.String())
	})

	t.Run("ShouldGiveTheStringFromGoString", func(t *testing.T) {
		for _, value := range []fmt.GoStringer{state, &state, request, &request, withoutState} {
			assert.Equal(t, value.(fmt.Stringer).String(), value.GoString())
		}
	})
}

func newLogoutTest(t *testing.T, document func(*testProvider, map[string]any), configure func(*Config)) authorizeTest {
	t.Helper()

	return newAuthorizeTest(t, func(p *testProvider, m map[string]any) {
		m[metadataEndSessionEndpoint] = p.URL + testEndSessionPath

		if document != nil {
			document(p, m)
		}
	}, configure)
}

func (a authorizeTest) endSession(t *testing.T, opts ...EndSessionOption) (*LogoutRequest, url.Values) {
	t.Helper()

	request, err := a.client.EndSession(t.Context(), opts...)
	require.NoError(t, err)

	return request, queryOf(t, request.URL)
}

func newTestLogoutState() LogoutState {
	return LogoutState{
		Version:   1,
		Issuer:    "https://issuer.example.com",
		ClientID:  "client",
		State:     "secret-state",
		ExpiresAt: testNow.Add(10 * time.Minute),
	}
}
