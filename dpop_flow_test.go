// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestDPoPTokenRequest(t *testing.T) {
	t.Run("ShouldProveEachGrant", func(t *testing.T) {
		key, _ := testDPoPKeys(t)

		testCases := []struct {
			name  string
			grant func(*Client) (*Result, error)
		}{
			{name: "ClientCredentials", grant: func(c *Client) (*Result, error) { return c.ClientCredentials(t.Context()) }},
			{name: "Password", grant: func(c *Client) (*Result, error) { return c.Password(t.Context(), "john", "hunter2") }},
			{name: "JWTBearer", grant: func(c *Client) (*Result, error) { return c.JWTBearer(t.Context(), "assertion") }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				store := newTestDPoPStore(key)
				test := newDPoPFlow(t, func(c *Config) { c.DPoP = store }, dpopTokens(map[string]any{paramTokenType: "dpop"}))

				result, err := tc.grant(test.client)
				require.NoError(t, err)

				require.Len(t, test.token.requests, 1)
				requireProof(t, test.token.requests[0], key, test.provider.URL+"/token")

				assert.Equal(t, []string{askedForNew}, store.calls())
				assert.Equal(t, key.Thumbprint(), result.Token.DPoPThumbprint)
				assert.Equal(t, "dpop", result.Token.TokenType)
				assert.Equal(t, 2, result.Version)
			})
		}
	})

	t.Run("ShouldNotChangeAClientWithoutDPoP", func(t *testing.T) {
		test := newDPoPFlow(t, nil, dpopTokens(map[string]any{paramTokenType: tokenTypeBearer}))

		request, err := test.client.Authorize(t.Context(), testRedirectURI)
		require.NoError(t, err)

		location, err := url.Parse(request.URL)
		require.NoError(t, err)
		assert.NotContains(t, location.Query(), paramDPoPJKT)

		result, err := test.client.ClientCredentials(t.Context())
		require.NoError(t, err)

		assert.Empty(t, test.token.requests[0].header.Values(headerDPoP))

		for name, value := range map[string]any{paramState: request.State, "result": result, paramToken: result.Token} {
			encoded, err := json.Marshal(value)
			require.NoError(t, err)
			assert.NotContains(t, string(encoded), "dpop", name)
		}

		assert.Equal(t, 1, request.State.Version)
		assert.Equal(t, 1, result.Version)
	})

	t.Run("ShouldSendTheThumbprintWithTheAuthorizationRequest", testDPoPAuthorization)

	t.Run("ShouldExchangeAndRefreshWithTheKeyOfTheStoredThumbprint", func(t *testing.T) {
		first, second := testDPoPKeys(t)
		store := newTestDPoPStore(first)
		test := newCallbackTest(t, func(c *Config) { c.DPoP = store })

		state := reload(t, test.authorize(t))

		store.next = second
		store.keys[second.Thumbprint()] = second

		test.respond(http.StatusOK, dpopResponse(t, test, state))

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, url.Values{paramCode: {testCode}, paramState: {state.State}})
		require.NoError(t, err)
		assert.Equal(t, 2, result.Version)
		assert.Equal(t, first.Thumbprint(), result.Token.DPoPThumbprint)

		refreshed, err := test.client.Refresh(t.Context(), reload(t, result))
		require.NoError(t, err)
		assert.Equal(t, 2, refreshed.Version)
		assert.Equal(t, first.Thumbprint(), refreshed.Token.DPoPThumbprint)

		require.Len(t, test.token.requests, 2)

		for _, request := range test.token.requests {
			requireProof(t, request, first, test.provider.URL+"/token")
		}

		assert.Equal(t, []string{askedForNew, first.Thumbprint(), first.Thumbprint()}, store.calls())
	})

	t.Run("ShouldRefreshABoundRefreshTokenFromElsewhere", func(t *testing.T) {
		first, second := testDPoPKeys(t)
		test := newDPoPFlow(t, func(c *Config) { c.DPoP = newTestDPoPStore(second, first) }, dpopTokens(nil))

		result := reload(t, test.boundResult(first))

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)

		requireProof(t, test.token.requests[0], first, test.provider.URL+"/token")
		assert.Equal(t, 2, refreshed.Version)
		assert.Equal(t, first.Thumbprint(), refreshed.Token.DPoPThumbprint)
	})

	t.Run("ShouldRefreshThroughATokenSource", func(t *testing.T) {
		key, _ := testDPoPKeys(t)
		test := newDPoPFlow(t, func(c *Config) { c.DPoP = StaticDPoPKey(key) }, dpopTokens(nil))

		var saved *Result

		source := test.client.TokenSource(test.boundResult(key), OnRefresh(func(_ context.Context, r *Result) error {
			saved = reload(t, r)

			return nil
		}))

		token, err := source.Token(t.Context())
		require.NoError(t, err)

		requireProof(t, test.token.requests[0], key, test.provider.URL+"/token")
		assert.Equal(t, key.Thumbprint(), token.DPoPThumbprint)
		assert.Equal(t, 2, saved.Version)
		assert.Equal(t, key.Thumbprint(), saved.Token.DPoPThumbprint)
	})

	t.Run("ShouldSetTheVersionOfARefreshedResult", func(t *testing.T) {
		old := &Result{Version: 2, Token: Token{DPoPThumbprint: "a"}}
		assert.Equal(t, 1, refreshedResult(old, &refreshOptions{}, &Token{}).Version)

		old = &Result{Version: 1}
		assert.Equal(t, 2, refreshedResult(old, &refreshOptions{}, &Token{DPoPThumbprint: "a"}).Version)
	})

	t.Run("ShouldNotSendADPoPParameterOrProofForADevice", func(t *testing.T) {
		key, _ := testDPoPKeys(t)
		store := newTestDPoPStore(key)
		test := newDPoPFlow(t, func(c *Config) { c.DPoP = store }, dpopTokens(nil))

		device, err := test.client.DeviceAuthorize(t.Context())
		require.NoError(t, err)
		assert.Equal(t, []string{askedForNew}, store.calls())

		require.Len(t, test.device.requests, 1)
		assert.Empty(t, test.device.requests[0].header.Values(headerDPoP))
		assert.NotContains(t, test.device.requests[0].form, paramDPoPJKT)
		assert.Equal(t, key.Thumbprint(), device.DPoPThumbprint)
		assert.Equal(t, 2, device.Version)
	})

	t.Run("ShouldProveEachPoll", func(t *testing.T) {
		first, second := testDPoPKeys(t)

		synctest.Test(t, func(t *testing.T) {
			store := newTestDPoPStore(second, first)
			nonce := replyWith(http.StatusBadRequest, contentTypeJSON, strings.NewReader(`{"error":"use_dpop_nonce"}`), headerDPoPNonce, "nonce-1")
			test := newDeviceTest(t, func(c *Config) { c.DPoP = store }, nonce, replyPending, replyJSON(http.StatusOK, dpopTokens(nil)))

			device := test.device()
			device.DPoPThumbprint = first.Thumbprint()
			device.Version = 2

			result, err := test.client.DeviceWait(t.Context(), reload(t, device))
			require.NoError(t, err)

			assert.Equal(t, first.Thumbprint(), result.Token.DPoPThumbprint)
			assert.Equal(t, 2, result.Version)
			assert.Equal(t, []string{first.Thumbprint()}, store.calls())

			assert.Equal(t, seconds(5, 5, 10), test.times)

			nonces := make([]string, 0, len(test.requests))

			for _, request := range test.requests {
				nonces = append(nonces, requireProof(t, request, first, "https://issuer.example/token").text(claimNonce))
			}

			assert.Equal(t, []string{"", "nonce-1", "nonce-1"}, nonces)
		})
	})

	t.Run("ShouldProveTheAliasOfTheTokenEndpoint", func(t *testing.T) {
		key, _ := testDPoPKeys(t)

		testCases := []struct {
			name string
			call func(*testing.T, dpopFlow) error
		}{
			{name: grantTypeAuthorizationCode, call: func(t *testing.T, test dpopFlow) error {
				request, err := test.client.Authorize(t.Context(), testRedirectURI)
				require.NoError(t, err)

				_, err = test.client.Callback(t.Context(), request.State, ResponseModeQuery, callbackValues(request.State))

				return err
			}},
			{name: grantTypeRefreshToken, call: func(t *testing.T, test dpopFlow) error {
				_, err := test.client.Refresh(t.Context(), test.boundResult(key))

				return err
			}},
			{name: grantTypeDeviceCode, call: func(t *testing.T, test dpopFlow) error {
				device := test.boundDevice(key)
				device.Interval = 1

				_, err := test.client.DeviceWait(t.Context(), device)

				return err
			}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newDPoPFlow(t, func(c *Config) {
					c.DPoP = StaticDPoPKey(key)
					c.MutualTLS = true
					c.Metadata.MTLSEndpointAliases.TokenEndpoint = c.Issuer + "/mtls/token"
				}, dpopTokens(nil))

				alias := &testEndpoint{responses: []http.HandlerFunc{
					respondNonce(http.StatusBadRequest, errorUseDPoPNonce, testNonceValue), serveJSON(http.StatusOK, dpopTokens(nil)),
				}}
				test.provider.handle("/mtls/token", alias.ServeHTTP)

				require.NoError(t, tc.call(t, test))

				requests := alias.requests
				require.Len(t, requests, 2)

				for index, nonce := range []string{"", testNonceValue} {
					assert.Equal(t, tc.name, requests[index].form.Get(paramGrantType))
					assert.Equal(t, nonce, requireProof(t, requests[index], key, test.provider.URL+"/mtls/token").text(claimNonce))
				}

				assert.Empty(t, test.token.used())
			})
		}
	})

	t.Run("ShouldEndADeviceLoginBeforeTheFirstPollWithoutItsKey", func(t *testing.T) {
		key, _ := testDPoPKeys(t)

		synctest.Test(t, func(t *testing.T) {
			store := newTestDPoPStore(key)
			store.err = errDeviceKeys
			test := newDeviceTest(t, func(c *Config) { c.DPoP = store }, replyJSON(http.StatusOK, dpopTokens(nil)))

			device := test.device()
			device.DPoPThumbprint, device.Version = key.Thumbprint(), 2

			started := time.Now()

			_, err := test.client.DeviceWait(t.Context(), device)
			require.ErrorIs(t, err, ErrKeysUnavailable)
			require.ErrorIs(t, err, errDeviceKeys)

			assert.Empty(t, test.times)
			assert.Zero(t, time.Since(started))
			assert.Equal(t, []string{key.Thumbprint()}, store.calls())
		})
	})

	t.Run("ShouldCheckTheTokenType", testDPoPTokenType)

	t.Run("ShouldNotUseAStoredValueWithAnotherKeyOrNone", func(t *testing.T) {
		first, second := testDPoPKeys(t)

		testCases := []struct {
			name string

			keys DPoPKeys
		}{
			{name: "None"},
			{name: "Another", keys: StaticDPoPKey(second)},
			{name: "Unknown", keys: newTestDPoPStore(second)},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newDPoPFlow(t, func(c *Config) { c.DPoP = tc.keys }, dpopTokens(nil))

				if tc.keys != nil {
					_, err := test.client.Resolve(t.Context())
					require.NoError(t, err)
				}

				calls := test.provider.calls.Load()

				state := newDPoPState(test.provider.URL, first)

				_, callback := test.client.Callback(t.Context(), reload(t, state), ResponseModeQuery, url.Values{paramCode: {testCode}, paramState: {state.State}})
				_, refresh := test.client.Refresh(t.Context(), reload(t, test.boundResult(first)))
				_, wait := test.client.DeviceWait(t.Context(), reload(t, test.boundDevice(first)))

				for operation, err := range map[string]error{"Callback": callback, "Refresh": refresh, "DeviceWait": wait} {
					require.ErrorIs(t, err, ErrDPoPKeyMissing, operation)

					if tc.keys == nil {
						assert.ErrorContains(t, err, "Config.DPoP", operation)
					}
				}

				assert.Equal(t, calls, test.provider.calls.Load())
				assert.Zero(t, test.sent())
				assert.Zero(t, test.keys.count.Load())
			})
		}
	})

	t.Run("ShouldRefuseTheWrongVersion", func(t *testing.T) {
		key, _ := testDPoPKeys(t)
		test := newDPoPFlow(t, func(c *Config) { c.DPoP = StaticDPoPKey(key) }, dpopTokens(nil))

		testCases := []struct {
			name string

			version    int
			thumbprint string
		}{
			{name: "VersionOneWithAThumbprint", version: 1, thumbprint: key.Thumbprint()},
			{name: "VersionTwoWithoutAThumbprint", version: 2},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				state := newDPoPState(test.provider.URL, key)
				state.Version, state.DPoPThumbprint = tc.version, tc.thumbprint

				_, err := test.client.Callback(t.Context(), reload(t, state), ResponseModeQuery, url.Values{paramCode: {testCode}, paramState: {state.State}})
				require.ErrorIs(t, err, ErrStateInvalid)

				result := test.boundResult(key)
				result.Version, result.Token.DPoPThumbprint = tc.version, tc.thumbprint

				_, err = test.client.Refresh(t.Context(), reload(t, result))
				require.ErrorIs(t, err, ErrResultInvalid)

				device := test.boundDevice(key)
				device.Version, device.DPoPThumbprint = tc.version, tc.thumbprint

				_, err = test.client.DeviceWait(t.Context(), reload(t, device))
				require.ErrorIs(t, err, ErrDeviceInvalid)

				assert.Zero(t, test.provider.calls.Load())
			})
		}
	})

	t.Run("ShouldNotProveAStoredValueFromBeforeDPoP", testDPoPNotStored)

	t.Run("ShouldObtainTheKeyBeforeAnythingElse", testDPoPKeyFirst)

	t.Run("ShouldRefuseADPoPTokenWithoutItsThumbprint", testDPoPLostThumbprint)

	t.Run("ShouldRefuseASignedResponseStateWithoutDPoPKeysBeforeAnyRequest", func(t *testing.T) {
		first, _ := testDPoPKeys(t)
		test := newDPoPFlow(t, nil, dpopTokens(nil))

		for _, mode := range []ResponseMode{ResponseModeJWT, ResponseModeQueryJWT, ResponseModeFormPostJWT} {
			state := newDPoPState(test.provider.URL, first)
			state.ResponseMode, state.Version = mode, 4

			_, err := test.client.Callback(t.Context(), reload(t, state), mode.delivery(), url.Values{paramResponse: {"not-a-jwt"}})
			require.ErrorIs(t, err, ErrDPoPKeyMissing, mode)
		}

		assert.Zero(t, test.provider.calls.Load())
	})

	t.Run("ShouldNotAskForAKeyWhenTheMetadataRefuses", testDPoPMetadataFirst)

	t.Run("ShouldNotAskForAKeyWhenTheMetadataCannotDoWithoutOne", func(t *testing.T) {
		key, _ := testDPoPKeys(t)
		store := newTestDPoPStore(key)
		test := newDPoPFlow(t, func(c *Config) {
			c.DPoP = store
			c.Metadata.DeviceAuthorizationEndpoint = ""
		}, dpopTokens(nil))

		_, err := test.client.DeviceAuthorize(t.Context())
		require.ErrorIs(t, err, ErrEndpointMissing)
		assert.Empty(t, store.calls())
	})

	t.Run("ShouldAcceptAnAdvertisedAlgorithm", func(t *testing.T) {
		key, _ := testDPoPKeys(t)

		testCases := []struct {
			name string
			algs []string
		}{{name: "Listed", algs: []string{algRS256, algES256}}, {name: "Empty", algs: []string{}}, {name: "Absent", algs: nil}}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newDPoPFlow(t, func(c *Config) {
					c.DPoP = StaticDPoPKey(key)
					c.Metadata.DPoPSigningAlgValuesSupported = tc.algs
				}, dpopTokens(nil))

				_, err := test.client.ClientCredentials(t.Context())
				require.NoError(t, err)
			})
		}
	})

	t.Run("ShouldReadTheAlgorithmsOfTheDiscoveryDocument", func(t *testing.T) {
		key, _ := testDPoPKeys(t)
		test := newDPoPFlow(t, func(c *Config) { c.DPoP = StaticDPoPKey(key) }, dpopTokens(nil))

		document := test.provider.metadata()
		document[metadataDPoPSigningAlgValuesSupported] = []string{algRS256}
		test.provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, document))

		_, err := test.client.ClientCredentials(t.Context())
		require.ErrorIs(t, err, ErrMetadataUnsupported)
		assert.Zero(t, test.sent())

		metadata, err := test.client.Resolve(t.Context())
		require.NoError(t, err)

		metadata.DPoPSigningAlgValuesSupported[0] = "changed"

		again, err := test.client.Resolve(t.Context())
		require.NoError(t, err)
		assert.Equal(t, []string{algRS256}, again.DPoPSigningAlgValuesSupported)
	})

	t.Run("ShouldOnlyAddTheThumbprintToTheJSONOfAToken", func(t *testing.T) {
		encoded, err := json.Marshal(Token{AccessToken: "at", TokenType: tokenTypeBearer})
		require.NoError(t, err)
		assert.JSONEq(t, `{"access_token":"at","token_type":"Bearer"}`, string(encoded))

		encoded, err = json.Marshal(Token{AccessToken: "at", TokenType: tokenTypeDPoP, DPoPThumbprint: "jkt"})
		require.NoError(t, err)
		assert.JSONEq(t, `{"access_token":"at","token_type":"DPoP","dpop_thumbprint":"jkt"}`, string(encoded))
	})
}

type testDPoPStore struct {
	mu    sync.Mutex
	next  *DPoPKey
	keys  map[string]*DPoPKey
	err   error
	asked []string
}

func newTestDPoPStore(next *DPoPKey, others ...*DPoPKey) *testDPoPStore {
	store := &testDPoPStore{next: next, keys: map[string]*DPoPKey{}}

	for _, key := range append(others, next) {
		store.keys[key.Thumbprint()] = key
	}

	return store
}

func (s *testDPoPStore) NewKey(context.Context) (*DPoPKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.asked = append(s.asked, askedForNew)

	if s.err != nil {
		return nil, s.err
	}

	return s.next, nil
}

func (s *testDPoPStore) Key(_ context.Context, thumbprint string) (*DPoPKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.asked = append(s.asked, thumbprint)

	if s.err != nil {
		return nil, s.err
	}

	return s.keys[thumbprint], nil
}

func (s *testDPoPStore) calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.asked...)
}

type countingKeys struct {
	KeySource

	count atomic.Int64
}

func (k *countingKeys) Keys(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error) {
	k.count.Add(1)

	return k.KeySource.Keys(ctx, uri, fresh)
}

func testDPoPKeys(t *testing.T) (first, second *DPoPKey) {
	t.Helper()

	keys := newTestKeys(t)

	return newTestDPoPKey(t, keys.ecdsa, algES256), newTestDPoPKey(t, keys.ed25519, algEdDSA)
}

func requireProof(t *testing.T, request testRequest, key *DPoPKey, target string) testProof {
	t.Helper()

	values := request.header.Values(headerDPoP)
	require.Len(t, values, 1)

	proof := verifyProof(t, values[0])
	assert.Equal(t, key.Thumbprint(), proof.thumbprint)
	assert.Equal(t, http.MethodPost, proof.text(claimHTTPMethod))
	assert.Equal(t, target, proof.text(claimHTTPURI))

	return proof
}

func dpopTokens(changes map[string]any) map[string]any {
	members := map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeDPoP, paramRefreshToken: testRefresh, paramExpiresIn: 3600}

	for name, value := range changes {
		if value == nil {
			delete(members, name)
		} else {
			members[name] = value
		}
	}

	return members
}

func dpopResponse(t *testing.T, test callbackTest, state State) map[string]any {
	t.Helper()

	members := test.tokens(t, state, nil)
	members[paramTokenType] = tokenTypeDPoP

	return members
}

type dpopFlow struct {
	client   *Client
	provider *testProvider
	token    *testEndpoint
	par      *testEndpoint
	device   *testEndpoint
	keys     *countingKeys
}

func newDPoPFlow(t *testing.T, configure func(*Config), members map[string]any) dpopFlow {
	t.Helper()

	test := dpopFlow{
		provider: newTestProvider(t),
		token:    &testEndpoint{responses: []http.HandlerFunc{serveJSON(http.StatusOK, members)}},
		par:      &testEndpoint{responses: []http.HandlerFunc{respondPushed}},
		device:   &testEndpoint{responses: []http.HandlerFunc{serveJSON(http.StatusOK, deviceMembers(nil))}},
		keys:     &countingKeys{KeySource: testPublicKeys(newTestKeys(t))},
	}
	test.provider.handle("/token", test.token.ServeHTTP)
	test.provider.handle("/par", test.par.ServeHTTP)
	test.provider.handle("/device", test.device.ServeHTTP)

	config := test.provider.config()
	config.Scopes = []string{"a"}
	config.Keys = test.keys
	config.Metadata.PushedAuthorizationRequestEndpoint = test.provider.URL + "/par"
	config.Metadata.DeviceAuthorizationEndpoint = test.provider.URL + "/device"

	if configure != nil {
		configure(&config)
	}

	test.client = newTestClient(t, config)

	return test
}

func (f dpopFlow) sent() int {
	return len(f.token.used()) + len(f.par.used()) + len(f.device.used())
}

func (f dpopFlow) boundResult(key *DPoPKey) *Result {
	result := f.client.ResultFromRefreshToken(testRefresh)
	result.Token.DPoPThumbprint = key.Thumbprint()
	result.Version = 2

	return result
}

func (f dpopFlow) boundDevice(key *DPoPKey) *DeviceAuthorization {
	device := newTestDevice(f.provider.URL)
	device.Scopes = []string{"a"}
	device.DPoPThumbprint = key.Thumbprint()
	device.Version = 2

	return device
}

func reload[T any](t *testing.T, value T) (loaded T) {
	t.Helper()

	encoded, err := json.Marshal(value)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(encoded, &loaded))

	return loaded
}

func testDPoPTokenType(t *testing.T) {
	key, _ := testDPoPKeys(t)

	const absent, null = "<absent>", "<null>"

	testCases := []struct {
		name string

		dpop, unbound bool
		missing       bool
		sent          string
		stored        string
		expected      string
	}{
		{name: "DPoP", dpop: true, sent: tokenTypeDPoP, stored: tokenTypeDPoP},
		{name: "DPoPOtherCase", dpop: true, sent: "dPoP", stored: "dPoP"},
		{name: "BearerForDPoP", dpop: true, sent: tokenTypeBearer, expected: tokenTypeDPoP},
		{name: "AbsentForDPoP", dpop: true, missing: true, sent: absent, expected: tokenTypeDPoP},
		{name: "NullForDPoP", dpop: true, missing: true, sent: null, expected: tokenTypeDPoP},
		{name: "OtherForDPoP", dpop: true, sent: "secret-mac", expected: tokenTypeDPoP},
		{name: "EmptyForDPoP", dpop: true, sent: "", expected: tokenTypeDPoP},
		{name: "UnboundDPoP", dpop: true, unbound: true, sent: tokenTypeDPoP, stored: tokenTypeDPoP},
		{name: "UnboundBearer", dpop: true, unbound: true, sent: "bearer", stored: "bearer"},
		{name: "UnboundAbsent", dpop: true, unbound: true, missing: true, sent: absent, stored: tokenTypeBearer},
		{name: "UnboundNull", dpop: true, unbound: true, missing: true, sent: null, stored: tokenTypeBearer},
		{name: "UnboundOther", dpop: true, unbound: true, sent: "secret-mac", expected: tokenTypeDPoP},
		{name: "UnboundEmpty", dpop: true, unbound: true, sent: "", expected: tokenTypeDPoP},
		{name: "Bearer", sent: tokenTypeBearer, stored: tokenTypeBearer},
		{name: "Absent", missing: true, sent: absent, stored: tokenTypeBearer},
		{name: "DPoPWithoutKey", sent: tokenTypeDPoP, expected: tokenTypeBearer},
		{name: "UnboundAlone", unbound: true, sent: tokenTypeDPoP, expected: tokenTypeBearer},
		{name: "OtherWithoutDPoPKeys", sent: "secret-mac", expected: tokenTypeBearer},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			members := dpopTokens(nil)

			switch tc.sent {
			case absent:
				delete(members, paramTokenType)
			case null:
				members[paramTokenType] = nil
			default:
				members[paramTokenType] = tc.sent
			}

			test := newDPoPFlow(t, func(c *Config) {
				c.AllowUnboundTokens, c.AllowMissingTokenType = tc.unbound, tc.missing

				if tc.dpop {
					c.DPoP = StaticDPoPKey(key)
				}
			}, members)

			result, err := test.client.ClientCredentials(t.Context())

			if tc.expected != "" {
				require.ErrorIs(t, err, ErrResponseInvalid)
				assert.Nil(t, result)
				assert.ErrorContains(t, err, "token_type of the token response is not "+tc.expected)
				assert.NotContains(t, err.Error(), "secret-mac")

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.stored, result.Token.TokenType)

			thumbprint, version := "", 1
			if tc.dpop {
				thumbprint, version = key.Thumbprint(), 2
			}

			assert.Equal(t, thumbprint, result.Token.DPoPThumbprint)
			assert.Equal(t, version, result.Version)
		})
	}
}

func testDPoPKeyFirst(t *testing.T) {
	key, _ := testDPoPKeys(t)
	failure := errors.New("the device is unplugged")

	testCases := []struct {
		name string

		configure   func(*testDPoPStore, *Config)
		target      error
		unavailable bool
	}{
		{name: "Error", configure: func(s *testDPoPStore, _ *Config) { s.err = failure }, target: failure, unavailable: true},
		{name: "Algorithm",
			configure: func(_ *testDPoPStore, c *Config) { c.Metadata.DPoPSigningAlgValuesSupported = []string{algRS256} },
			target:    ErrMetadataUnsupported,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestDPoPStore(key)
			decryption := &countingDecryptionKeys{}
			test := newDPoPFlow(t, func(c *Config) {
				c.DPoP = store
				c.RequirePAR = true
				c.Scopes = []string{ScopeOpenID}
				c.IDTokenEncryption = Encryption{Alg: algECDHES}
				c.DecryptionKeys = decryption
				tc.configure(store, c)
			}, dpopTokens(nil))

			result := test.boundResult(key)
			device := test.boundDevice(key)
			device.Scopes = []string{ScopeOpenID}
			state := newDPoPState(test.provider.URL, key)

			for operation, call := range map[string]func() error{
				"Authorize":       func() error { _, err := test.client.Authorize(t.Context(), testRedirectURI); return err },
				"DeviceAuthorize": func() error { _, err := test.client.DeviceAuthorize(t.Context()); return err },
				"Password":        func() error { _, err := test.client.Password(t.Context(), "john", "hunter2"); return err },
				"JWTBearer":       func() error { _, err := test.client.JWTBearer(t.Context(), "assertion"); return err },
				"ClientCredentials": func() error {
					_, err := test.client.ClientCredentials(t.Context(), WithScopes("a"))
					return err
				},
				"Refresh":    func() error { _, err := test.client.Refresh(t.Context(), result); return err },
				"DeviceWait": func() error { _, err := test.client.DeviceWait(t.Context(), device); return err },
				"Callback": func() error {
					_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, url.Values{paramCode: {testCode}, paramState: {state.State}})
					return err
				},
			} {
				err := call()
				require.ErrorIs(t, err, tc.target, operation)
				assert.Equal(t, tc.unavailable, errors.Is(err, ErrKeysUnavailable), operation)
			}

			assert.Zero(t, test.sent())
			assert.Zero(t, test.keys.count.Load())
			assert.Zero(t, decryption.count.Load())
		})
	}
}

func testDPoPNotStored(t *testing.T) {
	key, _ := testDPoPKeys(t)

	before := newCallbackTest(t, nil)
	state := before.authorize(t)
	before.respond(http.StatusOK, before.tokens(t, state, nil))

	store := newTestDPoPStore(key)
	config := before.client.config
	config.DPoP = store
	after := newTestClient(t, config)

	result, err := after.Callback(t.Context(), reload(t, state), ResponseModeQuery, url.Values{paramCode: {testCode}, paramState: {state.State}})
	require.NoError(t, err)
	assert.Equal(t, 1, result.Version)
	assert.Equal(t, tokenTypeBearer, result.Token.TokenType)
	assert.Empty(t, result.Token.DPoPThumbprint)

	refreshed, err := after.Refresh(t.Context(), reload(t, result))
	require.NoError(t, err)
	assert.Equal(t, 1, refreshed.Version)
	assert.Empty(t, refreshed.Token.DPoPThumbprint)

	for _, request := range before.token.requests {
		assert.Empty(t, request.header.Values(headerDPoP))
	}

	before.respond(http.StatusOK, dpopResponse(t, before, state))

	_, err = after.Refresh(t.Context(), result)
	require.ErrorIs(t, err, ErrResponseInvalid)
	assert.Empty(t, store.calls())

	device := newDPoPFlow(t, func(c *Config) { c.DPoP = store }, dpopTokens(map[string]any{paramTokenType: tokenTypeBearer}))
	stored := newTestDevice(device.provider.URL)
	stored.Interval = 1

	config = device.client.config
	config.Clock = func() time.Time { return testNow }

	waited, err := newTestClient(t, config).DeviceWait(t.Context(), reload(t, stored))
	require.NoError(t, err)
	assert.Empty(t, device.token.requests[0].header.Values(headerDPoP))
	assert.Equal(t, 1, waited.Version)
	assert.Empty(t, store.calls())
}

func testDPoPAuthorization(t *testing.T) {
	key, _ := testDPoPKeys(t)

	testCases := []struct {
		name string

		pushed, object bool
	}{
		{name: "Query"},
		{name: "Pushed", pushed: true},
		{name: "RequestObject", object: true},
		{name: "PushedRequestObject", pushed: true, object: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newDPoPFlow(t, func(c *Config) {
				c.DPoP = StaticDPoPKey(key)
				c.RequirePAR = tc.pushed

				if tc.object {
					c.RequestObjects = newTestRequestObjects(t)
				}
			}, dpopTokens(nil))

			request, err := test.client.Authorize(t.Context(), testRedirectURI)
			require.NoError(t, err)

			location, err := url.Parse(request.URL)
			require.NoError(t, err)

			sent := location.Query()

			if tc.pushed {
				assert.NotContains(t, sent, paramDPoPJKT)
				require.Len(t, test.par.requests, 1)
				assert.Empty(t, test.par.requests[0].header.Values(headerDPoP))

				sent = test.par.requests[0].form
			}

			if tc.object {
				assert.NotContains(t, sent, paramDPoPJKT)

				object, err := jose.ParseSignedCompact(sent.Get(paramRequest), []jose.SignatureAlgorithm{jose.ES256})
				require.NoError(t, err)

				var claims map[string]any

				payload, err := object.Verify(&newTestKeys(t).ecdsa.PublicKey)
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(payload, &claims))
				assert.Equal(t, key.Thumbprint(), claims[paramDPoPJKT])
			} else {
				assert.Equal(t, []string{key.Thumbprint()}, sent[paramDPoPJKT])
			}

			assert.Equal(t, key.Thumbprint(), request.State.DPoPThumbprint)
			assert.Equal(t, 2, request.State.Version)
		})
	}
}

func testDPoPLostThumbprint(t *testing.T) {
	key, _ := testDPoPKeys(t)

	for name, keys := range map[string]DPoPKeys{"Configured": StaticDPoPKey(key), "NotConfigured": nil} {
		t.Run(name, func(t *testing.T) {
			test := newDPoPFlow(t, func(c *Config) { c.DPoP = keys }, dpopTokens(nil))

			for _, tc := range []struct {
				tokenType string
				version   int
			}{{tokenTypeDPoP, 1}, {"dpop", 1}, {"DPOP", 2}} {
				result := test.client.ResultFromRefreshToken(testRefresh)
				result.Version = tc.version
				result.Token.AccessToken, result.Token.TokenType = testAccessToken, tc.tokenType
				result.IDToken = &IDToken{Claims: Claims{claimIssuer: test.provider.URL, ClaimSubject: "john", claimAudience: "client"}}
				result = reload(t, result)

				for operation, call := range map[string]func() error{
					"Refresh":  func() error { _, err := test.client.Refresh(t.Context(), result); return err },
					"UserInfo": func() error { _, err := test.client.UserInfo(t.Context(), result); return err },
					"TokenSource": func() error {
						_, err := test.client.TokenSource(result).Token(t.Context())
						return err
					},
					"GrantTokenSource": func() error {
						source := test.client.GrantTokenSource(func(context.Context) (*Result, error) { return result, nil })
						_, err := source.Token(t.Context())

						return err
					},
				} {
					err := call()
					require.ErrorIs(t, err, ErrResultInvalid, operation)
					assert.ErrorContains(t, err, "thumbprint", operation)
				}
			}

			assert.Zero(t, test.provider.calls.Load())
		})
	}
}

func testDPoPMetadataFirst(t *testing.T) {
	key, _ := testDPoPKeys(t)

	noTokenEndpoint := func(t *testing.T, openID bool) (dpopFlow, *testDPoPStore) {
		t.Helper()

		store := newTestDPoPStore(key)
		test := newDPoPFlow(t, func(c *Config) {
			c.DPoP = store

			if openID {
				c.Scopes = []string{ScopeOpenID}
			}
		}, dpopTokens(nil))

		document := test.provider.metadata()
		delete(document, metadataTokenEndpoint)
		test.provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))
		test.provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, document))

		return test, store
	}

	encryption := func(t *testing.T, _ bool) (dpopFlow, *testDPoPStore) {
		t.Helper()

		store := newTestDPoPStore(key)
		test := newDPoPFlow(t, func(c *Config) {
			c.DPoP = store
			c.Scopes = []string{ScopeOpenID}
			c.IDTokenEncryption = Encryption{Alg: algECDHES}
			c.DecryptionKeys = &countingDecryptionKeys{}
			c.Metadata.IDTokenEncryptionAlgValuesSupported = []string{algRSAOAEP}
		}, dpopTokens(nil))

		return test, store
	}

	testCases := []struct {
		name string

		setup  func(*testing.T, bool) (dpopFlow, *testDPoPStore)
		openID bool
		target error
	}{
		{name: "NoTokenEndpoint", setup: noTokenEndpoint, target: ErrEndpointMissing},
		{name: "NoTokenEndpointOpenID", setup: noTokenEndpoint, openID: true, target: ErrEndpointMissing},
		{name: "IDTokenEncryption", setup: encryption, openID: true, target: ErrMetadataUnsupported},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, store := tc.setup(t, tc.openID)

			result := test.boundResult(key)
			device := test.boundDevice(key)
			state := newDPoPState(test.provider.URL, key)

			if tc.openID {
				result.Scopes = []string{ScopeOpenID}
				device.Scopes = []string{ScopeOpenID}
			} else {
				state.Scopes, state.Nonce = []string{"a"}, ""
			}

			calls := map[string]func() error{
				"Password":  func() error { _, err := test.client.Password(t.Context(), "john", "hunter2"); return err },
				"JWTBearer": func() error { _, err := test.client.JWTBearer(t.Context(), "assertion"); return err },
				"Refresh":   func() error { _, err := test.client.Refresh(t.Context(), result); return err },
				"DeviceWait": func() error {
					_, err := test.client.DeviceWait(t.Context(), device)
					return err
				},
				"Callback": func() error {
					_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, url.Values{paramCode: {testCode}, paramState: {state.State}})
					return err
				},
			}

			if tc.name == "NoTokenEndpoint" {
				calls["ClientCredentials"] = func() error { _, err := test.client.ClientCredentials(t.Context()); return err }
			}

			for operation, call := range calls {
				require.ErrorIs(t, call(), tc.target, operation)
				assert.Empty(t, store.calls(), operation)
			}

			assert.Zero(t, test.sent())
		})
	}
}

type countingDecryptionKeys struct {
	count atomic.Int64
}

func (k *countingDecryptionKeys) DecryptionKeys(context.Context) (*jose.JSONWebKeySet, error) {
	k.count.Add(1)

	return nil, errors.New("there are none")
}

func newDPoPState(issuer string, key *DPoPKey) State {
	return State{
		Version:        2,
		Issuer:         issuer,
		ClientID:       "client",
		RedirectURI:    testRedirectURI,
		State:          "state",
		Nonce:          "nonce",
		CodeVerifier:   "verifier",
		Scopes:         []string{ScopeOpenID},
		ResponseMode:   ResponseModeQuery,
		CreatedAt:      testNow,
		ExpiresAt:      testNow.Add(time.Minute),
		DPoPThumbprint: key.Thumbprint(),
	}
}
