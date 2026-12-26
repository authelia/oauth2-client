// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCredentialedClient(t *testing.T) {
	testCases := []struct {
		name   string
		status int
	}{
		{name: "ShouldRefuseFound", status: http.StatusFound},
		{name: "ShouldRefuseTemporaryRedirect", status: http.StatusTemporaryRedirect},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			target := newTLSTestServer(t, func(http.ResponseWriter, *http.Request) {})
			server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+"/next?code="+testSecret, tc.status)
			})

			clients := newHTTPClients(server.Client(), false)

			req := newTestRequest(t, http.MethodPost, server.URL+"/token", strings.NewReader("client_secret="+testSecret))

			response, err := doRequest(clients.credentialed, req, limitToken, true)

			assert.Nil(t, response)
			require.ErrorIs(t, err, ErrRedirectRefused)
			assert.Contains(t, err.Error(), "the redirect was refused: redirects are not followed for requests which have credentials")
			assert.NotContains(t, err.Error(), testSecret)
			assert.Zero(t, target.calls.Load())
		})
	}
}

func TestFetchingClient(t *testing.T) {
	redirects := func(count int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			n, _ := strconv.Atoi(r.URL.Query().Get("n"))

			if n < count {
				http.Redirect(w, r, "/?n="+strconv.Itoa(n+1), http.StatusFound)

				return
			}

			_, _ = io.WriteString(w, "done")
		}
	}

	testCases := []struct {
		name  string
		count int
		calls int64
		err   error
	}{
		{name: "ShouldFollowHTTPSRedirect", count: 1, calls: 2},
		{name: "ShouldFollowTheMaximumRedirects", count: 10, calls: 11},
		{name: "ShouldRefuseOneMoreThanTheMaximumRedirects", count: 11, calls: 11, err: ErrRedirectRefused},
		{name: "ShouldRefuseAnEndlessLoop", count: 1000, calls: 11, err: ErrRedirectRefused},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newTLSTestServer(t, redirects(tc.count))

			clients := newHTTPClients(server.Client(), false)

			response, err := doRequest(clients.fetching, newTestRequest(t, http.MethodGet, server.URL, nil), limitDiscovery, false)

			assert.Equal(t, tc.calls, server.calls.Load())

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Contains(t, err.Error(), "the redirect was refused: there are more than 10 redirects")

				return
			}

			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, response.Status)
			assert.Equal(t, "done", string(response.Body))
		})
	}

	t.Run("ShouldRefuseRedirectToHTTP", func(t *testing.T) {
		target := newPlainTestServer(t, func(http.ResponseWriter, *http.Request) {})
		server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/?code="+testSecret, http.StatusFound)
		})

		clients := newHTTPClients(server.Client(), false)

		_, err := doRequest(clients.fetching, newTestRequest(t, http.MethodGet, server.URL, nil), limitJWKS, false)

		require.ErrorIs(t, err, ErrRedirectRefused)
		require.ErrorIs(t, err, ErrURLInsecure)
		assert.Contains(t, err.Error(), "the redirect was refused: the url is not secure: the redirect url must be an absolute url with the https scheme")
		assert.NotContains(t, err.Error(), testSecret)
		assert.Zero(t, target.calls.Load())
	})

	t.Run("ShouldFollowRedirectToHTTPLoopbackWhenAllowed", func(t *testing.T) {
		target := newPlainTestServer(t, func(http.ResponseWriter, *http.Request) {})
		server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		})

		clients := newHTTPClients(server.Client(), true)

		response, err := doRequest(clients.fetching, newTestRequest(t, http.MethodGet, server.URL, nil), limitJWKS, false)

		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, response.Status)
		assert.Equal(t, int64(1), target.calls.Load())
	})

	t.Run("ShouldCallTheBaseCheckRedirect", func(t *testing.T) {
		errBase := errors.New("base refused " + testSecret)

		server := newTLSTestServer(t, redirects(1))

		base := server.Client()
		base.CheckRedirect = func(*http.Request, []*http.Request) error { return errBase }

		clients := newHTTPClients(base, false)

		_, err := doRequest(clients.fetching, newTestRequest(t, http.MethodGet, server.URL, nil), limitDiscovery, false)

		require.ErrorIs(t, err, errBase)
		assert.Contains(t, err.Error(), "the CheckRedirect of the http client refused the redirect")
		assert.NotContains(t, err.Error(), testSecret)
		assert.Equal(t, int64(1), server.calls.Load())
	})

	t.Run("ShouldReturnTheResponseWhenTheBaseUsesTheLastResponse", func(t *testing.T) {
		server := newTLSTestServer(t, redirects(1))

		base := server.Client()
		base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

		clients := newHTTPClients(base, false)

		response, err := doRequest(clients.fetching, newTestRequest(t, http.MethodGet, server.URL, nil), limitDiscovery, false)

		require.NoError(t, err)
		assert.Equal(t, http.StatusFound, response.Status)
	})
}

func TestDoRequestShouldRefuseTransportRedirect(t *testing.T) {
	testCases := []struct {
		name    string
		sameURL bool
		err     error
	}{
		{name: "ShouldRefuseWithSameURL", sameURL: true, err: ErrRedirectRefused},
		{name: "ShouldAcceptWithoutSameURL", sameURL: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					http.Redirect(w, r, "/next", http.StatusTemporaryRedirect)
				}
			})

			inner := server.Client()

			base := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return inner.Do(req.Clone(req.Context()))
			})}

			clients := newHTTPClients(base, false)

			req := newTestRequest(t, http.MethodPost, server.URL+"/token", strings.NewReader("a=b"))

			response, err := doRequest(clients.credentialed, req, limitToken, tc.sameURL)

			if tc.err != nil {
				assert.Nil(t, response)
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, response.Status)
		})
	}
}

func TestDoRequestLimit(t *testing.T) {
	testCases := []struct {
		name     string
		limit    int64
		expected int64
	}{
		{name: "Discovery", limit: limitDiscovery, expected: 512 * 1024},
		{name: "JWKS", limit: limitJWKS, expected: 512 * 1024},
		{name: "UserInfo", limit: limitUserInfo, expected: 512 * 1024},
		{name: "Token", limit: limitToken, expected: 1024 * 1024},
		{name: "PAR", limit: limitPAR, expected: 64 * 1024},
	}

	for _, tc := range testCases {
		t.Run("ShouldEnforceThe"+tc.name+"Limit", func(t *testing.T) {
			require.Equal(t, tc.expected, tc.limit)

			server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				size, _ := strconv.Atoi(r.URL.Query().Get("size"))

				status, _ := strconv.Atoi(r.URL.Query().Get("status"))

				w.Header().Set("X-Test", "value")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, strings.Repeat("a", size))
			})

			clients := newHTTPClients(server.Client(), false)

			request := func(status int, size int64) (*httpResponse, error) {
				req := newTestRequest(t, http.MethodGet, fmt.Sprintf("%s?status=%d&size=%d", server.URL, status, size), nil)

				return doRequest(clients.fetching, req, tc.limit, true)
			}

			for _, status := range []int{http.StatusOK, http.StatusBadRequest} {
				response, err := request(status, tc.limit)

				require.NoError(t, err)
				assert.Equal(t, status, response.Status)
				assert.Equal(t, "value", response.Header.Get("X-Test"))
				assert.Len(t, response.Body, int(tc.limit))
			}

			response, err := request(http.StatusOK, tc.limit+1)

			assert.Nil(t, response)
			require.ErrorIs(t, err, ErrResponseTooLarge)

			response, err = request(http.StatusUnauthorized, tc.limit+1)

			require.NoError(t, err)
			assert.Equal(t, http.StatusUnauthorized, response.Status)
			assert.Equal(t, "value", response.Header.Get("X-Test"))
			assert.Empty(t, response.Body)
		})
	}
}

func TestDoRequestShouldKeepTheStatusOfAnUnreadableFailure(t *testing.T) {
	testCases := []struct {
		name   string
		status int
	}{{name: "ShouldRefuseASuccess", status: http.StatusOK}, {name: "ShouldKeepAFailure", status: http.StatusBadGateway}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newTLSTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "10")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "part")
			})

			clients := newHTTPClients(server.Client(), false)

			response, err := doRequest(clients.credentialed, newTestRequest(t, http.MethodGet, server.URL, nil), limitToken, true)

			if tc.status == http.StatusOK {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				assert.Nil(t, response)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.status, response.Status)
			assert.Empty(t, response.Body)
		})
	}
}

func TestDoRequestShouldNotExposeSecretsInErrors(t *testing.T) {
	const target = "https://user:" + testSecret + "@example.com/token?code=" + testSecret + "#" + testSecret

	errEcho := errors.New("giving up on " + target)

	testCases := []struct {
		name      string
		transport roundTripperFunc
		err       error
		contains  string
	}{
		{
			name:      "ShouldHideAnUnknownTransportError",
			transport: func(*http.Request) (*http.Response, error) { return nil, errEcho },
			err:       errEcho,
			contains:  `"https://example.com/token": the request failed with an error of type *errors.errorString`,
		},
		{
			name: "ShouldNameTheTypeOfTheRootCause",
			transport: func(*http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("giving up on %s: %w", target, &net.AddrError{Err: testSecret})
			},
			contains: "the request failed with an error of type *net.AddrError",
		},
		{
			name: "ShouldKeepEndOfFile",
			transport: func(*http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("giving up on %s: %w", target, io.EOF)
			},
			err:      io.EOF,
			contains: `"https://example.com/token": EOF`,
		},
		{
			name:      "ShouldKeepUnexpectedEndOfFile",
			transport: func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF },
			err:       io.ErrUnexpectedEOF,
			contains:  `"https://example.com/token": unexpected EOF`,
		},
		{
			name:      "ShouldKeepTheSchemeMismatch",
			transport: func(*http.Request) (*http.Response, error) { return nil, http.ErrSchemeMismatch },
			err:       http.ErrSchemeMismatch,
			contains:  http.ErrSchemeMismatch.Error(),
		},
		{
			name: "ShouldKeepTheReasonOfAResponseBodyError",
			transport: func(req *http.Request) (*http.Response, error) {
				body := io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))

				return &http.Response{StatusCode: http.StatusOK, Body: body, Request: req}, nil
			},
			err:      io.ErrUnexpectedEOF,
			contains: "failed to read the response body: unexpected EOF",
		},
		{
			name: "ShouldHideTheURLOfAnInnerClientError",
			transport: func(*http.Request) (*http.Response, error) {
				return nil, &url.Error{Op: "Post", URL: target, Err: context.Canceled}
			},
			err:      context.Canceled,
			contains: "context canceled",
		},
		{
			name: "ShouldKeepTheNetworkReason",
			transport: func(*http.Request) (*http.Response, error) {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
			},
			contains: "dial tcp: connection refused",
		},
		{
			name: "ShouldHideAResponseBodyError",
			transport: func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(errEcho)), Request: req}, nil
			},
			err:      errEcho,
			contains: "failed to read the response body",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			clients := newHTTPClients(&http.Client{Transport: tc.transport}, false)

			_, err := doRequest(clients.credentialed, newTestRequest(t, http.MethodPost, target, nil), limitToken, true)

			require.Error(t, err)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			}

			assert.Contains(t, err.Error(), tc.contains)
			assert.NotContains(t, err.Error(), testSecret)

			if urlError, ok := errors.AsType[*url.Error](err); ok {
				assert.NotContains(t, urlError.Error(), testSecret)
			}
		})
	}
}

func TestDoRequestShouldKeepContextCancellation(t *testing.T) {
	server := newTLSTestServer(t, func(http.ResponseWriter, *http.Request) {})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/?code="+testSecret, nil)
	require.NoError(t, err)

	clients := newHTTPClients(server.Client(), false)

	_, err = doRequest(clients.fetching, req, limitDiscovery, false)

	require.ErrorIs(t, err, context.Canceled)
	assert.NotContains(t, err.Error(), testSecret)

	var urlError *url.Error

	require.ErrorAs(t, err, &urlError)
	assert.Equal(t, server.URL+"/", urlError.URL)
}

func TestDoRequestShouldKeepTimeouts(t *testing.T) {
	clients := newHTTPClients(&http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}, false)

	_, err := doRequest(clients.fetching, newTestRequest(t, http.MethodGet, "https://example.com", nil), limitDiscovery, false)

	require.ErrorIs(t, err, context.DeadlineExceeded)

	var urlError *url.Error

	require.ErrorAs(t, err, &urlError)
	assert.True(t, urlError.Timeout())
}

func TestNewHTTPClientsShouldKeepTheCheckRedirectOfTheBase(t *testing.T) {
	server := newTLSTestServer(t, http.RedirectHandler("/next", http.StatusFound).ServeHTTP)

	errBase := errors.New("the first")

	base := server.Client()
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return errBase }

	clients := newHTTPClients(base, false)

	base.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("the second") }

	_, err := doRequest(clients.fetching, newTestRequest(t, http.MethodGet, server.URL, nil), limitDiscovery, false)

	require.ErrorIs(t, err, errBase)
}

func TestNewHTTPClientsShouldNotModifyBase(t *testing.T) {
	base := &http.Client{}

	clients := newHTTPClients(base, false)

	assert.Nil(t, base.CheckRedirect)
	assert.NotSame(t, base, clients.credentialed)
	assert.NotSame(t, base, clients.fetching)

	defaults := newHTTPClients(nil, false)

	assert.Equal(t, defaultHTTPTimeout, defaults.credentialed.Timeout)
	assert.Equal(t, defaultHTTPTimeout, defaults.fetching.Timeout)
	assert.Zero(t, http.DefaultClient.Timeout)
}

func TestCheckURL(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		strict   bool
		loopback bool
	}{
		{name: "ShouldAcceptHTTPS", have: "https://a", strict: true, loopback: true},
		{name: "ShouldRejectHTTP", have: "http://a"},
		{name: "ShouldRejectEmptyHost", have: "https://"},
		{name: "ShouldRejectPortWithoutHost", have: "https://:443"},
		{name: "ShouldRejectRelative", have: "/x"},
		{name: "ShouldRejectOtherScheme", have: "ftp://localhost"},
		{name: "ShouldRejectUnparsable", have: "https://a/%zz?code=" + testSecret},
		{name: "ShouldAcceptIPv4LoopbackWhenAllowed", have: "http://127.0.0.1:1", loopback: true},
		{name: "ShouldAcceptIPv6LoopbackWhenAllowed", have: "http://[::1]", loopback: true},
		{name: "ShouldAcceptLocalhostWhenAllowed", have: "http://localhost", loopback: true},
		{name: "ShouldRejectLocalhostSubdomain", have: "http://localhost.example.com"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for allow, valid := range map[bool]bool{false: tc.strict, true: tc.loopback} {
				err := checkURL("issuer", tc.have, allow)

				if valid {
					assert.NoError(t, err)

					continue
				}

				require.ErrorIs(t, err, ErrURLInsecure)
				assert.Contains(t, err.Error(), "issuer")
				assert.NotContains(t, err.Error(), testSecret)
			}
		})
	}
}

func newTestRequest(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	require.NoError(t, err)

	return req
}
