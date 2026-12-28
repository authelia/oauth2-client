// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestFrontChannelLogout(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name            string
		query           string
		sessionRequired bool
		another         bool
		expected        int
		ended           bool
	}{
		{name: "ShouldEndTheSession", sessionRequired: true, expected: http.StatusOK, ended: true},
		{name: "ShouldEndTheSessionOfAURIWithAQuery", query: "?tenant=a", sessionRequired: true, expected: http.StatusOK, ended: true},
		{name: "ShouldSucceedWithoutTheSession", sessionRequired: true, another: true, expected: http.StatusOK},
		{name: "ShouldRefuseARequestWithoutASession", expected: http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t)
			a := newApplication(t, p, client, applicationOptions{})
			leaving, staying := a.signIn(t, p), a.signIn(t, p)

			registered := p.registration(t)
			registered.RedirectURIs = append(registered.RedirectURIs, a.server.URL+"/callback")
			registered.FrontChannelLogoutURI = a.server.URL + pathFrontChannelLogout + tc.query
			registered.FrontChannelLogoutSessionRequired = tc.sessionRequired

			sid := leaving.result.IDToken.Claims.String(claimSessionID)
			require.NotEmpty(t, sid)

			if tc.another {
				sid = "another"
			}

			results := p.provider.BuildFrontChannelLogout(t.Context(), oauth2.NewFrontChannelLogoutRequest(sid, []oauth2.Client{registered}))
			require.Len(t, results, 1)
			require.Empty(t, results[0].Reason)

			frame := &http.Client{Transport: a.server.Client().Transport}

			for range 2 {
				response, _ := browser{Client: frame}.send(t, http.MethodGet, results[0].URI, nil)
				assert.Equal(t, tc.expected, response.StatusCode)
				assert.Equal(t, "no-store", response.Header.Get("Cache-Control"))
				assert.Empty(t, response.Header.Get("X-Frame-Options"))
			}

			expected := []string{leaving.session, staying.session}
			if tc.ended {
				expected = expected[1:]
			}

			assert.ElementsMatch(t, expected, a.sessions.IDs())
		})
	}
}
