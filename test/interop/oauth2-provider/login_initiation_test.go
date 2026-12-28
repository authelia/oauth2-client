// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestLoginInitiation(t *testing.T) {
	interop.SkipShort(t)

	const target = "https://app.example.test/inbox"

	testCases := []struct {
		name   string
		method string
		have   url.Values
	}{
		{name: "ShouldSignInFromAGetWithOnlyTheIssuer", method: http.MethodGet, have: url.Values{}},
		{name: "ShouldSignInFromAGet", method: http.MethodGet, have: url.Values{paramLoginHint: {subject}, paramTargetLinkURI: {target}}},
		{name: "ShouldSignInFromAPost", method: http.MethodPost, have: url.Values{paramLoginHint: {subject}, paramTargetLinkURI: {target}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t)
			clients := map[string]*rp.Client{p.server.URL: client}

			tc.have.Set(paramIssuer, p.server.URL)

			query, body := "?"+tc.have.Encode(), io.Reader(nil)
			if tc.method == http.MethodPost {
				query, body = "", strings.NewReader(tc.have.Encode())
			}

			received := httptest.NewRequest(tc.method, "/initiate"+query, body)
			received.Header.Set(headerContentType, contentTypeForm)

			initiation, err := rp.LoginInitiationFromRequest(received)
			require.NoError(t, err)
			require.Contains(t, clients, initiation.Issuer)
			assert.Equal(t, tc.have.Get(paramTargetLinkURI), initiation.TargetLinkURI)

			request, err := clients[initiation.Issuer].Authorize(t.Context(), redirectURI, rp.WithLoginHint(initiation.LoginHint))
			require.NoError(t, err)

			authorization, err := url.Parse(request.URL)
			require.NoError(t, err)
			assert.Equal(t, tc.have[paramLoginHint], authorization.Query()[paramLoginHint])

			response, err := client.ReadCallback(browse(t, p, request.URL))
			require.NoError(t, err)

			result, err := response.Exchange(t.Context(), request.State)
			require.NoError(t, err)
			requireSignedIn(t, result)
		})
	}
}
