// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestState(t *testing.T) {
	t.Run("ShouldRoundTripThroughJSON", func(t *testing.T) {
		state := newTestState()

		data, err := json.Marshal(state)
		require.NoError(t, err)

		var decoded State

		require.NoError(t, json.Unmarshal(data, &decoded))
		assert.Equal(t, state, decoded)

		data, err = jsonv2.Marshal(state)
		require.NoError(t, err)

		decoded = State{}

		require.NoError(t, jsonv2.Unmarshal(data, &decoded))
		assert.Equal(t, state, decoded)
	})

	t.Run("ShouldUseTheStoredNames", func(t *testing.T) {
		data, err := json.Marshal(newTestState())
		require.NoError(t, err)

		var members map[string]any

		require.NoError(t, json.Unmarshal(data, &members))

		names := make([]string, 0, len(members))
		for name := range members {
			names = append(names, name)
		}

		assert.ElementsMatch(t, []string{
			"version", "issuer", paramClientID, paramRedirectURI, paramState, paramNonce, paramCodeVerifier, "scopes", "resources",
			paramResponseMode, "issuer_required", "required_acr", paramMaxAge, "auth_time_required", "required_subject", "created_at", "expires_at",
		}, names)
	})
}

func TestStateShouldRedact(t *testing.T) {
	state := newTestState()
	request := AuthorizationRequest{URL: "https://issuer.example.com/authorize?state=secret-state&nonce=secret-nonce&login_hint=private-hint", State: state}

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%t", "%f", "%10.2v"} {
		testCases := []struct {
			name string
			have any
		}{
			{name: "State", have: state}, {name: "StatePointer", have: &state}, {name: "StateSlice", have: []State{state}},
			{name: "Request", have: request}, {name: "RequestPointer", have: &request}, {name: "RequestSlice", have: []AuthorizationRequest{request}},
		}

		for _, tc := range testCases {
			t.Run("ShouldRedact"+tc.name+format, func(t *testing.T) {
				output := fmt.Sprintf(format, tc.have)

				assert.NotContains(t, output, "secret-")
				assert.NotContains(t, output, "private-")
				assert.Contains(t, output, "https://issuer.example.com")
			})
		}
	}
}

func TestStateShouldRedactFromLogs(t *testing.T) {
	state := newTestState()
	request := AuthorizationRequest{URL: "https://issuer.example.com/authorize?state=secret-state&login_hint=private-hint", State: state}

	testCases := []struct {
		name string
		have any
	}{{name: "State", have: state}, {name: "Request", have: request}}

	for _, tc := range testCases {
		for name, output := range logged(tc.have) {
			t.Run("ShouldRedact"+tc.name+name, func(t *testing.T) {
				assert.NotContains(t, output, "secret-")
				assert.NotContains(t, output, "private-")
				assert.Contains(t, output, "https://issuer.example.com")
			})
		}
	}
}

func TestFormatVersion(t *testing.T) {
	testCases := []struct {
		name     string
		have     int
		expected int
	}{
		{"ShouldBeOneForAState", State{ResponseMode: ResponseModeQuery}.formatVersion(), 1},
		{"ShouldCountASignedResponseMode", State{ResponseMode: ResponseModeQueryJWT}.formatVersion(), 3},
		{"ShouldCountTheThumbprintOfAState", State{DPoPThumbprint: "a"}.formatVersion(), 2},
		{"ShouldCountBothOfAState", State{ResponseMode: ResponseModeQueryJWT, DPoPThumbprint: "a"}.formatVersion(), 4},
		{"ShouldCountTheRequiredACROfAState", State{RequiredACR: []string{"a"}}.formatVersion(), 5},
		{"ShouldCountTheMaxAgeOfAState", State{MaxAge: new(int64(0))}.formatVersion(), 9},
		{"ShouldCountTheRequiredAuthTimeOfAState", State{AuthTimeRequired: true}.formatVersion(), 17},
		{"ShouldCountTheRequiredSubjectOfAState", State{RequiredSubject: "a"}.formatVersion(), 33},
		{"ShouldCountTheDisabledNonceOfAState", State{NonceDisabled: true}.formatVersion(), 129},
		{"ShouldCountTheRequestedLoginOfAState", State{LoginRequested: true}.formatVersion(), 257},
		{"ShouldCountTheRequestedLoginOfADeviceAuthorization", DeviceAuthorization{LoginRequested: true}.formatVersion(), 33},
		{"ShouldCountTheRequiredACROfADeviceAuthorization", DeviceAuthorization{RequiredACR: []string{"a"}}.formatVersion(), 3},
		{"ShouldCountTheMaxAgeOfADeviceAuthorization", DeviceAuthorization{MaxAge: new(int64(0))}.formatVersion(), 5},
		{"ShouldCountTheRequiredAuthTimeOfADeviceAuthorization", DeviceAuthorization{AuthTimeRequired: true}.formatVersion(), 9},
		{"ShouldCountTheRequiredSubjectOfADeviceAuthorization", DeviceAuthorization{RequiredSubject: "a"}.formatVersion(), 17},
		{"ShouldCountTheRequiredACROfAResult", Result{RequiredACR: []string{"a"}}.formatVersion(), 3},
		{"ShouldBeOneForADeviceAuthorization", DeviceAuthorization{}.formatVersion(), 1},
		{"ShouldCountTheThumbprintOfADeviceAuthorization", DeviceAuthorization{DPoPThumbprint: "a"}.formatVersion(), 2},
		{"ShouldBeOneForAResult", Result{}.formatVersion(), 1},
		{"ShouldCountTheThumbprintOfAResult", Result{Token: Token{DPoPThumbprint: "a"}}.formatVersion(), 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.have)
		})
	}
}

func TestStateShouldRefuseAFeatureWhichWasLostOrGained(t *testing.T) {
	key, _ := testDPoPKeys(t)

	both := func(c *Config) { c.DPoP, c.ResponseMode = StaticDPoPKey(key), ResponseModeQueryJWT }

	testCases := []struct {
		name      string
		configure func(*Config)
		version   int
		change    func(*State)
	}{
		{"ShouldRefuseALostThumbprint", both, 4, func(s *State) { s.DPoPThumbprint = "" }},
		{"ShouldRefuseALostSignedResponseMode", both, 4, func(s *State) { s.ResponseMode = ResponseModeQuery }},
		{"ShouldRefuseALostResponseMode", both, 4, func(s *State) { s.ResponseMode = "" }},
		{"ShouldRefuseBothLost", both, 4, func(s *State) { s.DPoPThumbprint, s.ResponseMode = "", ResponseModeQuery }},
		{"ShouldRefuseAGainedThumbprint", func(c *Config) { c.ResponseMode = ResponseModeQueryJWT }, 3, func(s *State) { s.DPoPThumbprint = key.Thumbprint() }},
		{"ShouldRefuseAGainedSignedResponseMode", func(c *Config) { c.DPoP = StaticDPoPKey(key) }, 2, func(s *State) { s.ResponseMode = ResponseModeQueryJWT }},
		{"ShouldRefuseALostThumbprintAndAGainedSignedResponseMode", func(c *Config) { c.DPoP = StaticDPoPKey(key) }, 2, func(s *State) { s.DPoPThumbprint, s.ResponseMode = "", ResponseModeQueryJWT }},
		{"ShouldRefuseALostSignedResponseModeAndAGainedThumbprint", func(c *Config) { c.ResponseMode = ResponseModeQueryJWT }, 3, func(s *State) { s.DPoPThumbprint, s.ResponseMode = key.Thumbprint(), ResponseModeQuery }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			before := newCallbackTest(t, tc.configure)
			state := reload(t, before.authorize(t))
			require.Equal(t, tc.version, state.Version)

			config := before.client.config
			both(&config)

			after := newTestClient(t, config)
			calls := before.provider.calls.Load()

			tc.change(&state)

			parameters := callbackValues(state)
			parameters.Set(paramResponse, before.response(t, state, nil))

			result, err := after.Callback(t.Context(), reload(t, state), ResponseModeQuery, parameters)

			require.ErrorIs(t, err, ErrStateInvalid)
			assert.Nil(t, result)
			assert.Equal(t, calls, before.provider.calls.Load())
		})
	}
}

func TestStoredValuesShouldRefuseVersionTwoWithoutItsFeature(t *testing.T) {
	provider := newTestProvider(t)
	client := newTestClient(t, provider.config())

	testCases := []struct {
		name     string
		check    func(version int) error
		expected error
	}{
		{
			name: "ShouldRefuseAState",
			check: func(version int) error {
				return client.checkState(State{
					Version: version, Issuer: provider.URL, ClientID: "client", RedirectURI: "https://rp.example.com",
					State: "state", Nonce: "nonce", CodeVerifier: "verifier", Scopes: []string{ScopeOpenID},
					ResponseMode: ResponseModeQuery, CreatedAt: testNow, ExpiresAt: testNow.Add(time.Minute),
				})
			},
			expected: ErrStateInvalid,
		},
		{
			name: "ShouldRefuseADeviceAuthorization",
			check: func(version int) error {
				return client.checkDevice(&DeviceAuthorization{
					Version: version, Issuer: provider.URL, ClientID: "client", DeviceCode: "code", Interval: 5,
					CreatedAt: testNow, ExpiresAt: testNow.Add(time.Minute),
				})
			},
			expected: ErrDeviceInvalid,
		},
		{
			name: "ShouldRefuseAResult",
			check: func(version int) error {
				return client.checkResult(&Result{Version: version, Issuer: provider.URL, ClientID: "client"})
			},
			expected: ErrResultInvalid,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, tc.check(1))

			err := tc.check(2)
			require.ErrorIs(t, err, tc.expected)
			assert.ErrorContains(t, err, reasonVersion)
		})
	}
}

func newTestState() State {
	maxAge := int64(0)

	return State{
		Version:        61,
		Issuer:         "https://issuer.example.com",
		ClientID:       "client",
		RedirectURI:    "https://client.example.com/cb?private=private-redirect",
		State:          "secret-state",
		Nonce:          "secret-nonce",
		CodeVerifier:   "secret-verifier",
		Scopes:         []string{ScopeOpenID, "profile"},
		Resources:      []string{"https://api.example.com/"},
		ResponseMode:   ResponseModeFormPost,
		IssuerRequired: true,
		RequiredACR:    []string{"mfa"},
		MaxAge:         &maxAge,

		AuthTimeRequired: true,
		RequiredSubject:  "private-subject",

		CreatedAt: testNow,
		ExpiresAt: testNow.Add(10 * time.Minute),
	}
}
