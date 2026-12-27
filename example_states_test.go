// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/client/oauth2"
)

func TestExampleOwnTarget(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "ShouldKeepAPage", have: "https://app.example.com/inbox?a=1#b", expected: "https://app.example.com/inbox?a=1#b"},
		{name: "ShouldKeepTheHostOfAPathWithTwoSlashes", have: "https://app.example.com//evil.example.com", expected: "https://app.example.com//evil.example.com"},
		{name: "ShouldRefuseNone", have: "", expected: "/"},
		{name: "ShouldRefuseAnotherHost", have: "https://evil.example.com/", expected: "/"},
		{name: "ShouldRefuseALongerHost", have: "https://app.example.com.evil.example.com/", expected: "/"},
		{name: "ShouldRefuseAnotherPort", have: "https://app.example.com:8443/", expected: "/"},
		{name: "ShouldRefuseUserInformation", have: "https://app.example.com@evil.example.com/", expected: "/"},
		{name: "ShouldRefuseUserInformationOfItsHost", have: "https://user@app.example.com/", expected: "/"},
		{name: "ShouldRefuseABackslash", have: `https://app.example.com\@evil.example.com/`, expected: "/"},
		{name: "ShouldRefuseAnotherScheme", have: "http://app.example.com/", expected: "/"},
		{name: "ShouldRefuseAScript", have: "javascript:alert(1)//app.example.com", expected: "/"},
		{name: "ShouldRefuseNoScheme", have: "//evil.example.com/", expected: "/"},
		{name: "ShouldRefuseAControlCharacter", have: "https://app.example.com/\r\nSet-Cookie: a=b", expected: "/"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, ownTarget("app.example.com", tc.have))
		})
	}
}

func TestExampleBrowserStates(t *testing.T) {
	bind := func(t *testing.T, states *browserStates, value string) *http.Cookie {
		t.Helper()

		recorder := httptest.NewRecorder()
		states.bind(recorder, oauth2.State{State: value, ExpiresAt: time.Now().Add(time.Minute)})

		cookies := recorder.Result().Cookies()
		require.Len(t, cookies, 1)

		return cookies[0]
	}

	take := func(states *browserStates, value string, cookies ...*http.Cookie) bool {
		request := httptest.NewRequest(http.MethodGet, "/callback", nil)
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}

		state, ok := states.take(httptest.NewRecorder(), request, value)

		return ok && state.State == value
	}

	t.Run("ShouldKeepTheFlowsOfTwoTabs", func(t *testing.T) {
		states := &browserStates{}
		first, second := bind(t, states, "first"), bind(t, states, "second")

		assert.True(t, take(states, "first", first, second))
		assert.True(t, take(states, "second", first, second))
	})

	t.Run("ShouldUseAFlowOnce", func(t *testing.T) {
		states := &browserStates{}
		cookie := bind(t, states, "first")

		assert.True(t, take(states, "first", cookie))
		assert.False(t, take(states, "first", cookie))
	})

	t.Run("ShouldRefuseTheFlowOfAnotherBrowser", func(t *testing.T) {
		states := &browserStates{}
		attacker, victim := bind(t, states, "attacker"), bind(t, states, "victim")
		forged := &http.Cookie{Name: attacker.Name, Value: victim.Value}

		assert.False(t, take(states, "attacker"))
		assert.False(t, take(states, "attacker", victim))
		assert.False(t, take(states, "attacker", forged))
		assert.True(t, take(states, "attacker", attacker))
		assert.True(t, take(states, "victim", victim))
	})
}
