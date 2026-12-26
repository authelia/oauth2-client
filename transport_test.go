// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPClientShouldSendTheToken(t *testing.T) {
	testCases := []struct {
		name      string
		tokenType string
	}{{name: "ShouldSendABearerToken", tokenType: tokenTypeBearer}, {name: "ShouldIgnoreTheCase", tokenType: "bEARER"}, {name: "ShouldAssumeBearer", tokenType: ""}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			headers := make(chan []string, 1)
			server := newTLSTestServer(t, func(_ http.ResponseWriter, r *http.Request) {
				headers <- r.Header.Values(headerAuthorization)
			})

			source := &countingSource{token: &Token{AccessToken: testAccessToken, TokenType: tc.tokenType}}
			client := NewHTTPClient(source, WithBaseHTTPClient(server.Client()))

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			req.Header.Set(headerAuthorization, "Basic caller")

			response, err := client.Do(req)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())

			assert.Equal(t, []string{"Bearer " + testAccessToken}, <-headers)
			assert.Equal(t, http.Header{headerAuthorization: {"Basic caller"}}, req.Header, "the request of the caller is unmodified")
		})
	}
}

func TestHTTPClientShouldAcceptARequestWithoutAHeader(t *testing.T) {
	server := newTLSTestServer(t, func(http.ResponseWriter, *http.Request) {})
	client := NewHTTPClient(bearerSource(), WithBaseHTTPClient(server.Client()))

	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	response, err := client.Transport.RoundTrip((&http.Request{Method: http.MethodGet, URL: target}).WithContext(t.Context()))
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	assert.Equal(t, int64(1), server.calls.Load())
}

func TestHTTPClientShouldRefuseBeforeTheRequest(t *testing.T) {
	test := newSourceTest(t)

	var missing *RefreshingTokenSource

	testCases := []struct {
		name   string
		source TokenSource
		err    error
	}{
		{name: "ShouldRefuseAnotherTokenType", source: &countingSource{token: &Token{AccessToken: testAccessToken, TokenType: "MAC"}}, err: ErrResultInvalid},
		{name: "ShouldRefuseADPoPTokenWithoutAKey", source: &countingSource{token: &Token{AccessToken: testAccessToken, TokenType: tokenTypeDPoP}}, err: ErrDPoPKeyMissing},
		{name: "ShouldRefuseAnEmptyAccessToken", source: &countingSource{token: &Token{}}, err: ErrResultInvalid},
		{name: "ShouldRefuseNoToken", source: &countingSource{}, err: ErrResultInvalid},
		{name: "ShouldReturnTheErrorOfTheSource", source: &countingSource{token: bearerSource().token, err: ErrRefreshTokenMissing}, err: ErrRefreshTokenMissing},
		{name: "ShouldRefuseANilSource", err: ErrResultInvalid},
		{name: "ShouldRefuseANilRefreshingSource", source: missing, err: ErrResultInvalid},
		{name: "ShouldRefuseASourceWithoutAResult", source: test.client.TokenSource(nil), err: ErrResultInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newTLSTestServer(t, func(http.ResponseWriter, *http.Request) {})
			client := NewHTTPClient(tc.source, WithBaseHTTPClient(server.Client()))
			body := &closeRecorder{Reader: strings.NewReader("body")}

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, body)
			require.NoError(t, err)

			response, err := client.Do(req)
			if err == nil {
				require.NoError(t, response.Body.Close())
			}

			require.ErrorIs(t, err, tc.err)
			assert.NotContains(t, err.Error(), testAccessToken)
			assert.True(t, body.closed)
			assert.Zero(t, server.calls.Load())
		})
	}
}

func TestHTTPClientShouldRequireASecureURL(t *testing.T) {
	testCases := []struct {
		name     string
		opts     []HTTPClientOption
		target   string
		requests int64
		err      error
	}{
		{name: "ShouldRefuseHTTP", err: ErrURLInsecure},
		{name: "ShouldPermitLoopbackWithTheOption", opts: []HTTPClientOption{WithInsecureLoopback()}, requests: 1},
		{name: "ShouldRefuseAnotherHostWithTheOption", opts: []HTTPClientOption{WithInsecureLoopback()}, target: "http://api.example/", err: ErrURLInsecure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newPlainTestServer(t, func(http.ResponseWriter, *http.Request) {})
			source := bearerSource()
			body := &closeRecorder{Reader: strings.NewReader("")}

			target := tc.target
			if target == "" {
				target = server.URL
			}

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, body)
			require.NoError(t, err)

			response, err := NewHTTPClient(source, tc.opts...).Do(req)
			if err == nil {
				require.NoError(t, response.Body.Close())
			}

			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.requests, server.calls.Load())
			assert.Equal(t, tc.requests, source.calls.Load())

			if tc.err != nil {
				assert.True(t, body.closed)
			}
		})
	}
}

func TestHTTPClientShouldFollowOnlyTheSameOrigin(t *testing.T) {
	ignore := func(http.ResponseWriter, *http.Request) {}

	testCases := []struct {
		name   string
		target func(t *testing.T) (location string, server *testServer)
	}{
		{name: "ShouldRefuseAnotherPort", target: func(t *testing.T) (string, *testServer) {
			other := newTLSTestServer(t, ignore)

			return other.URL, other
		}},
		{name: "ShouldRefuseAnotherScheme", target: func(t *testing.T) (string, *testServer) {
			other := newPlainTestServer(t, ignore)

			return other.URL, other
		}},
		{name: "ShouldRefuseAnotherHost", target: func(*testing.T) (string, *testServer) {
			return "localhost", nil
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				location string
				other    *testServer
				followed atomic.Int64
				asked    bool
			)

			server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/target" {
					followed.Add(1)

					return
				}

				http.Redirect(w, r, location, http.StatusFound)
			})

			location, other = tc.target(t)
			if other == nil {
				location = strings.Replace(server.URL, "127.0.0.1", location, 1) + "/target"
			}

			base := server.Client()
			base.CheckRedirect = func(*http.Request, []*http.Request) error {
				asked = true

				return nil
			}

			_, err := get(t, NewHTTPClient(bearerSource(), WithBaseHTTPClient(base), WithInsecureLoopback()), server.URL)

			require.ErrorIs(t, err, ErrRedirectRefused)
			assert.NotContains(t, err.Error(), testAccessToken)
			assert.False(t, asked, "the caller cannot permit it")
			assert.Zero(t, followed.Load())

			if other != nil {
				assert.Zero(t, other.calls.Load())
			}
		})
	}
}

func TestHTTPClientShouldFollowTheSameOrigin(t *testing.T) {
	errStop := errors.New("stop")

	testCases := []struct {
		name      string
		redirects int
		check     func(*http.Request, []*http.Request) error
		requests  int
		status    int
		err       error
	}{
		{name: "ShouldSendTheToken", redirects: 1, requests: 2, status: http.StatusOK},
		{name: "ShouldFollowTen", redirects: 10, requests: 11, status: http.StatusOK},
		{name: "ShouldRefuseTheEleventh", redirects: 11, requests: 11, err: ErrRedirectRefused},
		{
			name:      "ShouldAskTheBaseClient",
			redirects: 1,
			check:     func(*http.Request, []*http.Request) error { return errStop },
			requests:  1,
			err:       errStop,
		},
		{
			name:      "ShouldUseTheLastResponse",
			redirects: 1,
			check:     func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			requests:  1,
			status:    http.StatusFound,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var headers []string

			server := redirectingServer(t, tc.redirects, &headers)
			base := server.Client()
			base.CheckRedirect = tc.check

			status, err := get(t, NewHTTPClient(bearerSource(), WithBaseHTTPClient(base)), server.URL)

			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.status, status)
			require.Len(t, headers, tc.requests)

			for _, header := range headers {
				assert.Equal(t, "Bearer "+testAccessToken, header)
			}
		})
	}
}

func TestHTTPClientShouldCopyTheBaseClient(t *testing.T) {
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	transport := &http.Transport{}
	base := &http.Client{Transport: transport, Jar: jar, Timeout: time.Hour}

	client := NewHTTPClient(bearerSource(), WithBaseHTTPClient(base))

	assert.NotSame(t, base, client)
	assert.Same(t, jar, client.Jar)
	assert.Equal(t, time.Hour, client.Timeout)
	assert.Equal(t, &http.Client{Transport: transport, Jar: jar, Timeout: time.Hour}, base, "the base client is unmodified")

	testCases := []struct {
		name string
		opts []HTTPClientOption
	}{{name: "ShouldHaveADefault", opts: nil}, {name: "ShouldAcceptANilBase", opts: []HTTPClientOption{WithBaseHTTPClient(nil)}}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := NewHTTPClient(bearerSource(), tc.opts...)

			assert.Equal(t, defaultHTTPTimeout, client.Timeout)
			assert.NotNil(t, client.Transport)
		})
	}
}

func TestHTTPClientShouldNotHaveATokenInAnError(t *testing.T) {
	errTransport := errors.New("transport")

	base := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("%w: the header was %s", errTransport, req.Header.Get(headerAuthorization))
	})}

	_, err := get(t, NewHTTPClient(bearerSource(), WithBaseHTTPClient(base)), "https://api.example/")

	require.ErrorIs(t, err, errTransport)
	assert.NotContains(t, err.Error(), testAccessToken)
}

func TestSameOrigin(t *testing.T) {
	testCases := []struct {
		name     string
		a, b     string
		expected bool
	}{
		{name: "ShouldMatchTheSame", a: "https://api.example/a", b: "https://api.example/b", expected: true},
		{name: "ShouldIgnoreTheCaseOfTheHost", a: "https://api.example", b: "https://API.Example", expected: true},
		{name: "ShouldMatchTheDefaultPortOfHTTPS", a: "https://api.example", b: "https://api.example:443", expected: true},
		{name: "ShouldMatchTheDefaultPortOfHTTP", a: "http://localhost:80", b: "http://localhost", expected: true},
		{name: "ShouldNotMatchAnotherPort", a: "https://api.example", b: "https://api.example:80"},
		{name: "ShouldNotMatchAnotherScheme", a: "https://api.example:443", b: "http://api.example:443"},
		{name: "ShouldNotMatchAnotherHost", a: "https://api.example", b: "https://www.api.example"},
		{name: "ShouldNotFoldOtherThanASCII", a: "https://k.example", b: "https://\u212a.example"},
		{name: "ShouldMatchTheSameIPv6", a: "https://[2001:db8::a]/a", b: "https://[2001:DB8::A]:443/b", expected: true},
		{name: "ShouldNotMatchAnotherIPv6", a: "https://[2001:db8::1]", b: "https://[2001:db8::2]"},
		{name: "ShouldNotMatchAnotherPortOfIPv6", a: "https://[2001:db8::1]", b: "https://[2001:db8::1]:8443"},
		{name: "ShouldNotMatchATrailingDot", a: "https://api.example", b: "https://api.example."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := url.Parse(tc.a)
			require.NoError(t, err)

			b, err := url.Parse(tc.b)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, sameOrigin(a, b))
		})
	}
}

func TestHTTPClientShouldRefuseAnOpaqueURL(t *testing.T) {
	testCases := []struct {
		name   string
		target *url.URL
	}{
		{name: "ShouldNotTrustTheStringOfALoopbackURL", target: &url.URL{Scheme: schemeHTTP, Host: "evil.example", Opaque: "//127.0.0.1/x"}},
		{name: "ShouldRefuseItWithHTTPS", target: &url.URL{Scheme: schemeHTTPS, Host: "evil.example", Opaque: "//api.example/x"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var requests int

			base := &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
				requests++

				return nil, errors.New("the request must not be sent")
			})}

			source := bearerSource()
			body := &closeRecorder{Reader: strings.NewReader("")}
			client := NewHTTPClient(source, WithBaseHTTPClient(base), WithInsecureLoopback())

			req := (&http.Request{Method: http.MethodPost, URL: tc.target, Header: http.Header{}, Body: body}).WithContext(t.Context())

			response, err := client.Transport.RoundTrip(req)
			if err == nil {
				require.NoError(t, response.Body.Close())
			}

			require.ErrorIs(t, err, ErrURLInsecure)
			assert.Zero(t, source.calls.Load())
			assert.Zero(t, requests)
			assert.True(t, body.closed)
		})
	}
}

func TestHTTPClientShouldSendABodyOnlyToTheSameOrigin(t *testing.T) {
	testCases := []struct {
		name string
		same bool
	}{{name: "ShouldSendItAgain", same: true}, {name: "ShouldNotSendItElsewhere", same: false}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			received := make(chan string, 2)
			record := func(r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				received <- r.Header.Get(headerAuthorization) + " " + string(body)
			}

			other := newTLSTestServer(t, func(_ http.ResponseWriter, r *http.Request) { record(r) })

			location := "/target"
			if !tc.same {
				location = other.URL + "/target"
			}

			server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				record(r)

				if r.URL.Path != "/target" {
					http.Redirect(w, r, location, http.StatusTemporaryRedirect)
				}
			})

			client := NewHTTPClient(bearerSource(), WithBaseHTTPClient(server.Client()))

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, strings.NewReader("body"))
			require.NoError(t, err)

			response, err := client.Do(req)
			if err == nil {
				require.NoError(t, response.Body.Close())
			}

			expected := "Bearer " + testAccessToken + " body"
			assert.Equal(t, expected, <-received)

			if tc.same {
				require.NoError(t, err)
				assert.Equal(t, expected, <-received)
			} else {
				require.ErrorIs(t, err, ErrRedirectRefused)
			}

			assert.Empty(t, received)
			assert.Zero(t, other.calls.Load())
		})
	}
}

func TestHTTPClientShouldReplaceTheUserInfoOfAURL(t *testing.T) {
	withUser := func(target string) string { return strings.Replace(target, "https://", "https://user:password@", 1) }

	testCases := []struct {
		name     string
		redirect bool
	}{{name: "ShouldReplaceItInARequest", redirect: false}, {name: "ShouldReplaceItInARedirect", redirect: true}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				headers []string
				server  *testServer
			)

			server = newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				headers = append(headers, r.Header.Values(headerAuthorization)...)

				if tc.redirect && r.URL.Path != "/target" {
					http.Redirect(w, r, withUser(server.URL)+"/target", http.StatusFound)
				}
			})

			target, requests := withUser(server.URL), 1
			if tc.redirect {
				target, requests = server.URL, 2
			}

			status, err := get(t, NewHTTPClient(bearerSource(), WithBaseHTTPClient(server.Client())), target)

			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, status)
			require.Len(t, headers, requests)

			for _, header := range headers {
				assert.Equal(t, "Bearer "+testAccessToken, header)
			}
		})
	}
}

func TestHTTPClientShouldRefuseTheUserInfoOfAnotherOrigin(t *testing.T) {
	other := newTLSTestServer(t, func(http.ResponseWriter, *http.Request) {})
	server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "https://", "https://user:password@", 1), http.StatusFound)
	})

	_, err := get(t, NewHTTPClient(bearerSource(), WithBaseHTTPClient(server.Client())), server.URL)

	require.ErrorIs(t, err, ErrRedirectRefused)
	assert.NotContains(t, err.Error(), testAccessToken)
	assert.Zero(t, other.calls.Load())
}

type countingSource struct {
	calls atomic.Int64
	token *Token
	err   error
}

func (s *countingSource) Token(context.Context) (*Token, error) {
	s.calls.Add(1)

	return s.token, s.err
}

func bearerSource() *countingSource {
	return &countingSource{token: &Token{AccessToken: testAccessToken, TokenType: tokenTypeBearer}}
}

type closeRecorder struct {
	io.Reader

	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true

	return nil
}

func get(t *testing.T, client *http.Client, target string) (int, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	require.NoError(t, err)

	response, err := client.Do(req)
	if err != nil {
		return 0, err
	}

	require.NoError(t, response.Body.Close())

	return response.StatusCode, nil
}

func redirectingServer(t *testing.T, n int, headers *[]string) *testServer {
	t.Helper()

	return newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		*headers = append(*headers, r.Header.Get(headerAuthorization))

		if step := len(*headers); step <= n {
			http.Redirect(w, r, fmt.Sprintf("/%d", step), http.StatusFound)
		}
	})
}
