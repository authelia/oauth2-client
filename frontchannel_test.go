// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFrontChannelLogoutFromRequest(t *testing.T) {
	const both = "iss=https%3A%2F%2Fserver.example.com&sid=08a5019c-17e1-4977-8f42-65a12843ea02"

	complete := FrontChannelLogout{Issuer: "https://server.example.com", SessionID: "08a5019c-17e1-4977-8f42-65a12843ea02"}

	testCases := []struct {
		name     string
		method   string
		have     string
		expected FrontChannelLogout
		err      error
		message  string
	}{
		// OpenID Connect Front-Channel Logout 1.0 Section 3.1.
		{name: "ShouldReadTheExampleWithoutASession", method: http.MethodGet},
		{name: "ShouldReadTheExampleWithASession", method: http.MethodGet, have: both, expected: complete},

		// OpenID Connect Front-Channel Logout 1.0 Section 2: the query of the registered URI is retained.
		{name: "ShouldIgnoreOtherParameters", method: http.MethodGet, have: "tenant=a&tenant=b&" + both + "&ISS=x", expected: complete},

		// OpenID Connect Front-Channel Logout 1.0 Section 2: if either is included, both MUST be.
		{name: "ShouldRefuseOnlyAnIssuer", method: http.MethodGet, have: "iss=secret-issuer", err: ErrFrontChannelLogoutInvalid, message: "both"},
		{name: "ShouldRefuseOnlyASession", method: http.MethodGet, have: "sid=secret-sid", err: ErrFrontChannelLogoutInvalid, message: "both"},
		{name: "ShouldRefuseAnEmptyIssuer", method: http.MethodGet, have: "iss=&sid=secret-sid", err: ErrFrontChannelLogoutInvalid, message: "both"},
		{name: "ShouldRefuseAnEmptySession", method: http.MethodGet, have: "iss=secret-issuer&sid=", err: ErrFrontChannelLogoutInvalid, message: "both"},
		{name: "ShouldTakeEmptyParametersAsAbsent", method: http.MethodGet, have: "iss=&sid="},

		{name: "ShouldRefuseARepeatedIssuer", method: http.MethodGet, have: both + "&iss=secret-issuer", err: ErrParameterRepeated, message: "iss"},
		{name: "ShouldRefuseARepeatedSession", method: http.MethodGet, have: both + "&sid=", err: ErrParameterRepeated, message: "sid"},
		{name: "ShouldRefuseWhatCannotBeParsed", method: http.MethodGet, have: both + "&a=secret-value%zz", err: ErrFrontChannelLogoutInvalid, message: "parsed"},
		{name: "ShouldRefuseAPost", method: http.MethodPost, have: both, err: ErrFrontChannelLogoutInvalid, message: "GET"},
		{name: "ShouldRefuseAHead", method: http.MethodHead, have: both, err: ErrFrontChannelLogoutInvalid, message: "GET"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, "/frontchannel_logout", nil)
			request.URL.RawQuery = tc.have

			actual, err := FrontChannelLogoutFromRequest(request)
			assert.Equal(t, tc.expected, actual)

			if tc.err == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrFrontChannelLogoutInvalid)
			require.ErrorIs(t, err, tc.err)
			assert.ErrorContains(t, err, tc.message)
			assert.NotContains(t, err.Error(), "secret-")
		})
	}
}

func TestFrontChannelLogoutFromValues(t *testing.T) {
	testCases := []struct {
		name     string
		have     url.Values
		expected FrontChannelLogout
		err      error
	}{
		{name: "ShouldReadNoValues"},
		{name: "ShouldReadBoth", have: url.Values{"iss": {testIDTokenIssuer}, "sid": {"a b"}}, expected: FrontChannelLogout{Issuer: testIDTokenIssuer, SessionID: "a b"}},
		{name: "ShouldRefuseOne", have: url.Values{"sid": {"a"}}, err: ErrFrontChannelLogoutInvalid},
		{name: "ShouldRefuseARepetition", have: url.Values{"iss": {testIDTokenIssuer}, "sid": {"a", "a"}}, err: ErrParameterRepeated},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := FrontChannelLogoutFromValues(tc.have)
			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestFrontChannelLogoutRedaction(t *testing.T) {
	logout := FrontChannelLogout{Issuer: testIDTokenIssuer + "\n", SessionID: "secret-sid"}

	const expected = "FrontChannelLogout{iss: https://idp.example.com}"

	testCases := []struct {
		name string
		have any
	}{{name: "ShouldRedactAValue", have: logout}, {name: "ShouldRedactAPointer", have: &logout}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
				assert.Equal(t, expected, fmt.Sprintf(verb, tc.have), verb)
			}

			assert.Equal(t, expected, tc.have.(fmt.Stringer).String())
			assert.Equal(t, expected, tc.have.(fmt.GoStringer).GoString())

			for kind, output := range logged(tc.have) {
				assert.NotContains(t, output, "secret-", kind)
				assert.Contains(t, output, expected, kind)
			}
		})
	}
}
