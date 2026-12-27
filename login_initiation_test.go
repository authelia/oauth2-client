// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoginInitiationFromRequest(t *testing.T) {
	const (
		issuer = "iss=https%3A%2F%2Fidp.example.com"
		all    = issuer + "&login_hint=jane%40example.com&target_link_uri=https%3A%2F%2Fapp.example.com%2Finbox%3Fa%3D1"
	)

	body := func(size int) string {
		return issuer + "&other=" + strings.Repeat("a", size-len(issuer+"&other="))
	}

	only := LoginInitiation{Issuer: testIDTokenIssuer}
	complete := LoginInitiation{Issuer: testIDTokenIssuer, LoginHint: "jane@example.com", TargetLinkURI: "https://app.example.com/inbox?a=1"}

	testCases := []struct {
		name        string
		method      string
		query       string
		contentType string
		body        io.Reader
		expected    LoginInitiation
		err         error
	}{
		// OpenID Connect Core 1.0 Section 4: the parameters are those of the query of a GET, or of the form of a POST.
		{name: "ShouldReadTheQuery", method: http.MethodGet, query: all, expected: complete},
		{name: "ShouldReadTheForm", method: http.MethodPost, contentType: contentTypeForm, body: strings.NewReader(all), expected: complete},
		{name: "ShouldAcceptACharset", method: http.MethodPost, contentType: contentTypeForm + "; charset=UTF-8", body: strings.NewReader(all), expected: complete},
		{name: "ShouldIgnoreTheBodyOfAGet", method: http.MethodGet, query: issuer, contentType: contentTypeForm, body: strings.NewReader("login_hint=body"), expected: only},
		{name: "ShouldIgnoreTheQueryOfAPost", method: http.MethodPost, query: "iss=query&login_hint=query", contentType: contentTypeForm, body: strings.NewReader(issuer), expected: only},
		{name: "ShouldRefuseAnIssuerInTheQueryOfAPost", method: http.MethodPost, query: issuer, contentType: contentTypeForm, body: strings.NewReader("")},
		{name: "ShouldRefuseAHead", method: http.MethodHead, query: issuer},
		{name: "ShouldRefuseAPut", method: http.MethodPut, contentType: contentTypeForm, body: strings.NewReader(all)},
		{name: "ShouldRefuseAnotherContentType", method: http.MethodPost, contentType: contentTypeJSON, body: strings.NewReader(all)},
		{name: "ShouldRefuseNoContentType", method: http.MethodPost, body: strings.NewReader(all)},

		// OpenID Connect Core 1.0 Section 4: 'iss' is REQUIRED, 'login_hint' and 'target_link_uri' are OPTIONAL.
		{name: "ShouldOnlyRequireTheIssuer", method: http.MethodGet, query: issuer, expected: only},
		{name: "ShouldTakeEmptyOptionalParametersAsAbsent", method: http.MethodGet, query: issuer + "&login_hint=&target_link_uri=", expected: only},
		{name: "ShouldRefuseNoParameters", method: http.MethodGet},
		{name: "ShouldRefuseNoIssuer", method: http.MethodGet, query: "login_hint=secret-hint"},
		{name: "ShouldRefuseAnEmptyIssuer", method: http.MethodGet, query: "iss=&login_hint=secret-hint"},

		// OpenID Connect Core 1.0 Section 4: any parameters which are not understood MUST be ignored.
		{name: "ShouldIgnoreOtherParameters", method: http.MethodGet, query: issuer + "&other=1&other=2&client_id=x&ISS=x", expected: only},

		{name: "ShouldRefuseARepeatedIssuer", method: http.MethodGet, query: issuer + "&" + issuer, err: ErrParameterRepeated},
		{name: "ShouldRefuseAnEmptySecondIssuer", method: http.MethodGet, query: issuer + "&iss=", err: ErrParameterRepeated},
		{name: "ShouldRefuseARepeatedHint", method: http.MethodGet, query: issuer + "&login_hint=secret-a&login_hint=secret-b", err: ErrParameterRepeated},
		{name: "ShouldRefuseARepeatedTarget", method: http.MethodPost, contentType: contentTypeForm, body: strings.NewReader(issuer + "&target_link_uri=secret-a&target_link_uri=secret-b"), err: ErrParameterRepeated},

		{name: "ShouldReadABodyAtTheLimit", method: http.MethodPost, contentType: contentTypeForm, body: strings.NewReader(body(64 << 10)), expected: only},
		{name: "ShouldRefuseABodyOverTheLimit", method: http.MethodPost, contentType: contentTypeForm, body: strings.NewReader(body(64<<10 + 1)), err: ErrResponseTooLarge},
		{name: "ShouldRefuseAQueryWhichCannotBeParsed", method: http.MethodGet, query: issuer + "&login_hint=secret-hint%zz"},
		{name: "ShouldRefuseABodyWhichCannotBeParsed", method: http.MethodPost, contentType: contentTypeForm, body: strings.NewReader(issuer + "&login_hint=secret-hint%zz")},
		{name: "ShouldRefuseABodyWhichCannotBeRead", method: http.MethodPost, contentType: contentTypeForm, body: iotest.ErrReader(io.ErrUnexpectedEOF), err: io.ErrUnexpectedEOF},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, "/initiate", tc.body)
			request.URL.RawQuery = tc.query

			if tc.contentType != "" {
				request.Header.Set(headerContentType, tc.contentType)
			}

			actual, err := LoginInitiationFromRequest(request)

			if tc.expected != (LoginInitiation{}) {
				require.NoError(t, err)
				assert.True(t, tc.expected == actual)

				return
			}

			require.ErrorIs(t, err, ErrLoginInitiationInvalid)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			}

			assert.NotErrorIs(t, err, ErrResponseInvalid)
			assert.NotContains(t, err.Error(), "secret")
			assert.Empty(t, actual)
		})
	}

	t.Run("ShouldRefuseAPostWithoutABody", func(t *testing.T) {
		actual, err := LoginInitiationFromRequest(&http.Request{
			Method: http.MethodPost, URL: &url.URL{Path: "/initiate"}, Header: http.Header{headerContentType: {contentTypeForm}},
		})

		require.ErrorIs(t, err, ErrLoginInitiationInvalid)
		assert.Empty(t, actual)
	})
}

func TestLoginInitiationFromValues(t *testing.T) {
	testCases := []struct {
		name     string
		have     url.Values
		expected LoginInitiation
		err      error
	}{
		{
			name:     "ShouldReadAll",
			have:     url.Values{"iss": {testIDTokenIssuer}, "login_hint": {"jane"}, "target_link_uri": {"https://app.example.com/"}, "other": {"a", "b"}},
			expected: LoginInitiation{Issuer: testIDTokenIssuer, LoginHint: "jane", TargetLinkURI: "https://app.example.com/"},
		},
		{name: "ShouldReadOnlyTheIssuer", have: url.Values{"iss": {testIDTokenIssuer}}, expected: LoginInitiation{Issuer: testIDTokenIssuer}},
		{name: "ShouldRefuseNoValues", err: ErrLoginInitiationInvalid},
		{name: "ShouldRefuseARepetition", have: url.Values{"iss": {testIDTokenIssuer, testIDTokenIssuer}}, err: ErrParameterRepeated},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := LoginInitiationFromValues(tc.have)
			require.ErrorIs(t, err, tc.err)
			assert.True(t, tc.expected == actual)
		})
	}
}

func TestLoginInitiationRedaction(t *testing.T) {
	initiation := LoginInitiation{Issuer: testIDTokenIssuer + "\n", LoginHint: "secret-hint", TargetLinkURI: "https://app.example.com/secret-path"}

	const expected = "LoginInitiation{iss: https://idp.example.com}"

	testCases := []struct {
		name string
		have any
	}{{name: "ShouldRedactAValue", have: initiation}, {name: "ShouldRedactAPointer", have: &initiation}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%t", "%10.2v"} {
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
