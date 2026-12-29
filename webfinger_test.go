// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeIdentifier(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
		host     string
	}{
		// OpenID Connect Discovery 1.0 Section 2.1.2.
		{name: "ShouldReadAHost", have: "example.com", expected: "https://example.com", host: "example.com"},
		{name: "ShouldReadAnAccount", have: "joe@example.com", expected: "acct:joe@example.com", host: "example.com"},
		{name: "ShouldReadAHostWithAPath", have: "example.com/joe", expected: "https://example.com/joe", host: "example.com"},
		{name: "ShouldReadAHostWithAPort", have: "example.com:8080", expected: "https://example.com:8080", host: "example.com:8080"},
		{name: "ShouldReadAUserWithAPortAsAURL", have: "joe@example.com:8080", expected: "https://joe@example.com:8080", host: "example.com:8080"},
		{name: "ShouldReadAUserWithAPathAsAURL", have: "joe@example.com/a", expected: "https://joe@example.com/a", host: "example.com"},
		{name: "ShouldReadAURL", have: "https://example.com/joe?a=b", expected: "https://example.com/joe?a=b", host: "example.com"},
		{name: "ShouldReadAnAccountURI", have: "acct:joe@example.com", expected: "acct:joe@example.com", host: "example.com"},
		{name: "ShouldReadAnAccountURIWithAPort", have: "ACCT:joe@example.com:8443", expected: "acct:joe@example.com:8443", host: "example.com:8443"},
		{name: "ShouldRemoveTheFragment", have: "https://example.com/joe#a", expected: "https://example.com/joe", host: "example.com"},
		{name: "ShouldReadAUserWithAFragmentAsAURL", have: "joe@example.com#a", expected: "https://joe@example.com", host: "example.com"},
		{name: "ShouldReadAUserWithAnEmptyFragmentAsAURL", have: "joe@example.com#", expected: "https://joe@example.com", host: "example.com"},
		{name: "ShouldRemoveTheFragmentOfAnAccountURI", have: "acct:joe@example.com#a", expected: "acct:joe@example.com", host: "example.com"},
		{name: "ShouldReadAURLInTheQuery", have: "example.com/joe?a=https://other.example", expected: "https://example.com/joe?a=https://other.example", host: "example.com"},
		{name: "ShouldReadAURLInThePath", have: "example.com:8080/https://other.example", expected: "https://example.com:8080/https://other.example", host: "example.com:8080"},
		{name: "ShouldRemoveSpaceAroundIt", have: " joe@example.com\n", expected: "acct:joe@example.com", host: "example.com"},
		{name: "ShouldEncodeAnotherAtSign", have: "joe@mail.example@example.com", expected: "acct:joe%40mail.example@example.com", host: "example.com"},
		// OpenID Connect Discovery 1.0 Section 2.2.4.
		{name: "ShouldKeepAnEncodedAtSign", have: "acct:juliet%40capulet.example@shopping.example.com", expected: "acct:juliet%40capulet.example@shopping.example.com", host: "shopping.example.com"},
		{name: "ShouldKeepTheCharactersOfAnAccount", have: "a.b-c_d~1!$&'()*+,;=@example.com", expected: "acct:a.b-c_d~1!$&'()*+,;=@example.com", host: "example.com"},
		// RFC 7565 Section 6.
		{name: "ShouldEncodeOtherLetters", have: "jürgen@example.com", expected: "acct:j%C3%BCrgen@example.com", host: "example.com"},
		{name: "ShouldReadAHostInPunycode", have: "joe@xn--bcher-kva.example", expected: "acct:joe@xn--bcher-kva.example", host: "xn--bcher-kva.example"},
		{name: "ShouldEncodeOtherLettersInAURL", have: "example.com/jürgen?a=é", expected: "https://example.com/j%C3%BCrgen?a=%C3%A9", host: "example.com"},
		{name: "ShouldEncodeWhatAURICannotHave", have: "https://example.com/a|b?c={d}", expected: "https://example.com/a%7Cb?c=%7Bd%7D", host: "example.com"},
		{name: "ShouldKeepWhatIsEncoded", have: "example.com/a%2Fb%20c?d=%26", expected: "https://example.com/a%2Fb%20c?d=%26", host: "example.com"},
		{name: "ShouldReadAnIPv6Host", have: "https://[2001:db8::1]:8443/joe", expected: "https://[2001:db8::1]:8443/joe", host: "[2001:db8::1]:8443"},

		{name: "ShouldRefuseNothing"},
		{name: "ShouldRefuseOnlyAFragment", have: "#a"},
		{name: "ShouldRefuseAReservedIdentifier", have: "=joe"},
		{name: "ShouldRefuseNoUser", have: "@example.com"},
		{name: "ShouldRefuseNoHost", have: "joe@"},
		{name: "ShouldRefuseAnAccountURIWithoutAHost", have: "acct:joe"},
		{name: "ShouldRefuseAnAccountURIWithoutAUser", have: "acct:@example.com"},
		{name: "ShouldRefuseAnAccountURIWithAPath", have: "acct:joe@example.com/a"},
		{name: "ShouldRefuseAnAccountURIWithAPathInTheUser", have: "acct:joe/extra@example.com"},
		{name: "ShouldRefuseAnAccountURIWithAPassword", have: "acct:joe:secret@example.com"},
		{name: "ShouldRefuseAnAccountURIWithAQueryInTheUser", have: "acct:joe?a@example.com"},
		{name: "ShouldRefuseAnInvalidEncoding", have: "joe%4@example.com"},
		{name: "ShouldRefuseAnInvalidCharacter", have: "<joe@example.com"},
		{name: "ShouldRefuseAnInvalidEncodingInAQuery", have: "example.com/?a=%zz"},
		{name: "ShouldRefuseAnAccountWithAHostWhichIsNotASCII", have: "joe@bücher.example"},
		{name: "ShouldRefuseAURLWithAHostWhichIsNotASCII", have: "https://bücher.example/joe"},
		{name: "ShouldRefuseAHostWhichIsEncoded", have: "https://b%C3%BCcher.example/joe"},
		{name: "ShouldRefuseTextWhichIsNotUTF8", have: "joe\xff@example.com"},
		{name: "ShouldRefuseNoScheme", have: "://example.com"},
		{name: "ShouldRefuseAURLWithoutAHost", have: "https:///joe"},
		{name: "ShouldRefuseAnotherScheme", have: "ftp://example.com"},
		{name: "ShouldRefuseAMailURI", have: "mailto:joe@example.com"},
		{name: "ShouldRefuseAPassword", have: "https://joe:secret@example.com"},
		{name: "ShouldRefuseAnEmptyPort", have: "https://example.com:"},
		{name: "ShouldRefuseSpaceInside", have: "joe smith@example.com"},
		{name: "ShouldRefuseAControlCharacter", have: "joe@example.com\x00"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, host, err := normalizeIdentifier(tc.have)

			if tc.expected == "" {
				require.ErrorIs(t, err, ErrIdentifierInvalid)
				assert.NotContains(t, err.Error(), "secret")
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, tc.expected, actual)
			assert.Equal(t, tc.host, host)
		})
	}
}

func TestDiscoverIssuer(t *testing.T) {
	const issuer = "https://server.example.com/tenant"

	link := func(href string) string { return `{"links":[{"rel":"` + relIssuer + `","href":"` + href + `"}]}` }

	testCases := []struct {
		name   string
		status int
		have   string
		config IssuerDiscoveryConfig
		err    error
	}{
		{name: "ShouldReturnTheIssuer", have: link(issuer)},
		{name: "ShouldIgnoreOtherLinksAndMembers", have: `{"subject":"acct:other@example.com","properties":{"a":null},"links":[{"rel":"avatar","titles":{"und":"a"}},{"rel":"` +
			relIssuer + `","href":"` + issuer + `"},{"rel":"` + relIssuer + `","href":"https://second.example.com"}]}`},
		{name: "ShouldRefuseNoLinks", have: `{"subject":"acct:joe@example.com"}`, err: ErrDiscoveryFailed},
		{name: "ShouldRefuseALinkWithoutAURL", have: `{"links":[{"rel":"` + relIssuer + `"}]}`, err: ErrURLInsecure},
		{name: "ShouldRefuseAnInsecureIssuer", have: link("http://server.example.com"), err: ErrURLInsecure},
		{name: "ShouldRefuseAnInsecureLoopbackIssuer", have: link("http://127.0.0.1"), err: ErrURLInsecure},
		{name: "ShouldRefuseAnIssuerWithAQuery", have: link(issuer + "?a=b"), err: ErrResponseInvalid},
		{name: "ShouldRefuseAnIssuerWithAFragment", have: link(issuer + "#"), err: ErrResponseInvalid},
		{name: "ShouldRefuseAPage", have: `<html>`, err: ErrResponseInvalid},
		{name: "ShouldRefuseAnUnknownResource", status: http.StatusNotFound, have: link(issuer), err: ErrDiscoveryFailed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var requests []*http.Request

			server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r)

				w.Header().Set(headerContentType, contentTypeJRD)

				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}

				_, _ = io.WriteString(w, tc.have)
			})

			host := strings.TrimPrefix(server.URL, "https://")
			tc.config.FetchClient = server.Client()

			actual, err := DiscoverIssuer(t.Context(), tc.config, "acct:joe@"+host)

			require.Len(t, requests, 1)
			assert.Equal(t, "/.well-known/webfinger", requests[0].URL.Path)
			assert.Equal(t, []string{"acct:joe@" + host}, requests[0].URL.Query()["resource"])
			assert.Equal(t, []string{"http://openid.net/specs/connect/1.0/issuer"}, requests[0].URL.Query()["rel"])

			if tc.err != nil {
				require.ErrorIs(t, err, ErrDiscoveryFailed)
				require.ErrorIs(t, err, tc.err)
				assert.Empty(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, issuer, actual)
		})
	}
}

func TestDiscoverIssuerShouldFollowOnlySecureRedirects(t *testing.T) {
	target := newTLSTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"links":[{"rel":"`+relIssuer+`","href":"https://server.example.com"}]}`)
	})

	for location, expected := range map[string]error{target.URL: nil, "http://example.com/": ErrRedirectRefused} {
		server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, location, http.StatusFound)
		})

		_, err := DiscoverIssuer(t.Context(), IssuerDiscoveryConfig{FetchClient: server.Client()}, server.URL+"/joe")
		require.ErrorIs(t, err, expected)
	}
}

func TestDiscoverIssuerShouldEncodeTheRequest(t *testing.T) {
	const rel = "rel=http%3A%2F%2Fopenid.net%2Fspecs%2Fconnect%2F1.0%2Fissuer&resource="

	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		// OpenID Connect Discovery 1.0 Section 2.2, but with the resource of Section 2.1.2 for a host with a port: the example, which
		// is not normative, also adds a slash. The order of the parameters does not matter.
		{name: "ShouldEncodeAnAccount", have: "joe@example.com", expected: "https://example.com/.well-known/webfinger?" + rel + "acct%3Ajoe%40example.com"},
		{name: "ShouldEncodeAURL", have: "https://example.com/joe", expected: "https://example.com/.well-known/webfinger?" + rel + "https%3A%2F%2Fexample.com%2Fjoe"},
		{name: "ShouldEncodeAHostWithAPort", have: "example.com:8080", expected: "https://example.com:8080/.well-known/webfinger?" + rel + "https%3A%2F%2Fexample.com%3A8080"},
		{name: "ShouldEncodeAnEncodedAccount", have: "acct:juliet%40capulet.example@shopping.example.com", expected: "https://shopping.example.com/.well-known/webfinger?" + rel + "acct%3Ajuliet%2540capulet.example%40shopping.example.com"},
		{name: "ShouldEncodeOtherLetters", have: "jürgen+a@example.com", expected: "https://example.com/.well-known/webfinger?" + rel + "acct%3Aj%25C3%25BCrgen%2Ba%40example.com"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual string

			client := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				actual = r.URL.String()

				return nil, io.EOF
			})}

			_, err := DiscoverIssuer(t.Context(), IssuerDiscoveryConfig{FetchClient: client}, tc.have)
			require.ErrorIs(t, err, ErrDiscoveryFailed)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestDiscoverIssuerShouldNotAskAnInvalidHost(t *testing.T) {
	_, err := DiscoverIssuer(t.Context(), IssuerDiscoveryConfig{}, "@joe")

	require.ErrorIs(t, err, ErrIdentifierInvalid)
}
