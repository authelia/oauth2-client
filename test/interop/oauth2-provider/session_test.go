// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestSessionManagement(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name     string
		have     userAgentState
		flow     rp.AuthorizeOption
		expected bool
	}{
		{name: "ShouldWatchTheSession", have: "signed-in", expected: true},
		{name: "ShouldWatchTheSessionOfAHybridFlow", have: "signed-in", flow: rp.WithHybridFlow(rp.HybridCodeIDToken), expected: true},
		{name: "ShouldDoWithoutASessionState"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t)
			p.manageSessions(tc.have)

			var opts []rp.AuthorizeOption

			if tc.flow != nil {
				registered := p.registration(t)
				registered.ResponseTypes = append(registered.ResponseTypes, string(rp.HybridCodeIDToken))
				registered.GrantTypes = append(registered.GrantTypes, "implicit")
				opts = append(opts, tc.flow)
			}

			result := login(t, p, client, opts...)

			check, err := client.SessionCheck(t.Context(), result.SessionState)
			if !tc.expected {
				require.ErrorIs(t, err, rp.ErrSessionStateInvalid)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, p.server.URL+pathCheckSession, check.IframeURL)

			id, state, ok := strings.Cut(check.Message, " ")
			require.True(t, ok)
			assert.Equal(t, clientID, id)

			origin := strings.TrimSuffix(redirectURI, "/callback")
			assert.True(t, verifySessionState(id, origin, string(tc.have), state))
			assert.False(t, verifySessionState(id, origin, "signed-out", state))
		})
	}

	t.Run("ShouldShowAPageWhichWatches", func(t *testing.T) {
		p, client := newBasicProvider(t)
		p.manageSessions("signed-in")

		a := newApplication(t, p, client, applicationOptions{})
		signedIn := a.signIn(t, p)

		response, body := signedIn.send(t, http.MethodGet, a.server.URL+pathWatched, nil)
		require.Equal(t, http.StatusOK, response.StatusCode)
		assert.Contains(t, body, `src="`+p.server.URL+pathCheckSession+`"`)
		assert.Contains(t, body, `"message":"`+clientID+" "+signedIn.result.SessionState+`"`)
	})

	t.Run("ShouldShowAPageWhichDoesNotWatch", func(t *testing.T) {
		p, client := newBasicProvider(t)
		a := newApplication(t, p, client, applicationOptions{})
		signedIn := a.signIn(t, p)

		_ = captureLog(t)

		response, body := signedIn.send(t, http.MethodGet, a.server.URL+pathWatched, nil)
		require.Equal(t, http.StatusOK, response.StatusCode)
		assert.Contains(t, body, "You are signed in.")
		assert.NotContains(t, body, "<iframe")
		assert.NotContains(t, body, "<script")
	})
}
