// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// HTTPClientOption changes the client of [NewHTTPClient].
type HTTPClientOption func(*httpClientOptions)

type httpClientOptions struct {
	base          *http.Client
	allowLoopback bool
	keys          DPoPKeys
	clock         func() time.Time
}

// WithBaseHTTPClient sets the client which is copied to make the requests. It is not modified, and its Transport, Jar,
// Timeout and CheckRedirect are kept, though CheckRedirect is only asked about a redirect to the same origin. A nil
// client is the default, one with a timeout of 10 seconds.
//
// A Transport which follows redirects itself bypasses the redirect rules, so its own redirects must be disabled.
func WithBaseHTTPClient(client *http.Client) HTTPClientOption {
	return func(o *httpClientOptions) {
		o.base = client
	}
}

// WithInsecureLoopback permits 'http' URLs whose host is a loopback address, for development and tests. A proxy which
// the Transport of the base client is explicitly set to use for such a host would see the token in clear text.
func WithInsecureLoopback() HTTPClientOption {
	return func(o *httpClientOptions) {
		o.allowLoopback = true
	}
}

// NewHTTPClient returns a client which sends the access token of the source in the 'Authorization' header of each
// request. It replaces a header which the request already has.
//
// A Bearer token, or one without a type, is sent as RFC 6750 Section 2.1 describes, without a proof. A response with
// status 401 is returned as it is, and the request is not tried again.
//
// A token of type 'DPoP' is sent with the 'DPoP' scheme and, in the 'DPoP' header, a proof of the method and URL of the
// request which has the hash of the token, RFC 9449 Section 7. It replaces both headers which the request already has.
// The key is that of Token.DPoPThumbprint, which [WithDPoPKeys] must provide. Without it, or when the token names none,
// the request is refused with [ErrDPoPKeyMissing], and with [ErrKeysUnavailable] when obtaining it fails: such a token is
// never sent as a Bearer one.
//
// A server may ask that the proof has a nonce of its own, with status 401, a 'DPoP' challenge whose 'error' is
// 'use_dpop_nonce' and a 'DPoP-Nonce' header (RFC 9449 Section 9). The request is then repeated once, with that nonce,
// a new proof and the same token, when it has no body or has GetBody, as [http.NewRequest] sets for a body which is in
// memory. Otherwise, and when GetBody fails, the response is returned as it is. An error of the second attempt is the
// error of the request. A cookie which comes with the 401 is not sent with the repeated request. Up to 64 KiB of that
// response are read first, which the timeout of the client or the context of the request limits. A request with
// trailers is not repeated either: its 401 is returned, and its nonce is kept for the next request.
//
// The newest nonce is kept for the next requests of this client, for each origin of a URL and, when the Host which is
// sent names another, for that too. The proof names the host which is sent, which is Request.Host when that is set. So
// a caller, a reverse proxy above all, must not pass on a Host which it does not trust.
//
// A Transport of the base client which repeats a request itself also repeats its proof, which a server may refuse as
// one which has been used. The [http.Transport] of Go does so with a request which it may repeat, such as a GET, when a
// kept connection fails, and a server which refuses the proof then answers with status 401.
//
// A URL which does not use 'https', or which is opaque, is [ErrURLInsecure]. A redirect to another scheme, host or port
// is [ErrRedirectRefused], so that the token is not sent to another origin. A token of another type, or a nil source,
// is [ErrResultInvalid]. The errors are wrapped in a [url.Error], and the request which is refused is not sent.
func NewHTTPClient(source TokenSource, opts ...HTTPClientOption) *http.Client {
	options := &httpClientOptions{}

	for _, opt := range opts {
		opt(options)
	}

	// OAuth 2.0 Bearer Section 5.3, OAuth 2.1 Section 7.1.3.2: the default client validates the certificate of the API.
	client := &http.Client{Timeout: defaultHTTPTimeout}

	if options.base != nil {
		*client = *options.base
	}

	next := client.CheckRedirect

	clock := options.clock
	if clock == nil {
		clock = time.Now
	}

	client.Transport = &tokenTransport{
		base:          cmp.Or(client.Transport, http.DefaultTransport),
		source:        source,
		allowLoopback: options.allowLoopback,
		keys:          options.keys,
		clock:         clock,
		nonces:        &dpopNonces{},
	}

	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		switch {
		// ASVS v5.0.0-10.1.1: a redirect cannot take the token to another origin.
		// OAuth 2.0 Bearer Section 5.3, OAuth 2.1 Section 7.1.3.1: a redirect cannot take the token to another origin.
		case !sameOrigin(via[0].URL, req.URL):
			return refuseRedirect("it is to another origin")
		case next != nil:
			return next(req, via)
		case len(via) > maxRedirects:
			return refuseRedirect("there are more than %d redirects", maxRedirects)
		default:
			return nil
		}
	}

	return client
}

type tokenTransport struct {
	redacted

	base          http.RoundTripper
	source        TokenSource
	allowLoopback bool

	keys   DPoPKeys
	clock  func() time.Time
	nonces *dpopNonces
}

// RoundTrip implements [http.RoundTripper].
func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	token, key, err := t.token(req)
	if err != nil {
		closeRequestBody(req)

		return nil, err
	}

	if key != nil {
		return t.roundTripDPoP(req, token.AccessToken, key)
	}

	authorized := cloneRequest(req)
	// OAuth 2.0 Bearer Section 2.1, OAuth 2.1 Section 5.1.1: the token is sent in the 'Authorization' header, and never
	// in the URL.
	authorized.Header.Set(headerAuthorization, tokenTypeBearer+" "+token.AccessToken)

	return t.send(authorized)
}

func (t *tokenTransport) send(req *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(req)
	if err != nil {
		// The message may have the headers of the request.
		return nil, &redactedError{err: err}
	}

	return response, nil
}

func cloneRequest(req *http.Request) *http.Request {
	cloned := req.Clone(req.Context())
	// Clone copies the trailers, but a caller sets their values in the map of its request while the body is read.
	cloned.Trailer = req.Trailer

	if cloned.Header == nil {
		cloned.Header = http.Header{}
	}

	return cloned
}

func closeRequestBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

func (t *tokenTransport) token(req *http.Request) (*Token, *DPoPKey, error) {
	// The string of an opaque URL, which is what is checked, need not name the host which the request is sent to.
	if req.URL.Opaque != "" {
		return nil, nil, fmt.Errorf("%w: the request url must not be opaque", ErrURLInsecure)
	}

	// ASVS v5.0.0-12.2.1: a token is only sent with TLS.
	// OAuth 2.0 Bearer Section 5.3, OAuth 2.1 Section 7.1.3.3: a token is only sent with TLS.
	if err := checkURL("request", req.URL.String(), t.allowLoopback); err != nil {
		return nil, nil, err
	}

	if t.source == nil {
		return nil, nil, fmt.Errorf("%w: there is no token source", ErrResultInvalid)
	}

	token, err := t.source.Token(req.Context())

	switch {
	case err != nil:
		return nil, nil, err
	case token == nil || token.AccessToken == "":
		return nil, nil, fmt.Errorf("%w: there is no access token", ErrResultInvalid)
	case token.TokenType == "" || strings.EqualFold(token.TokenType, tokenTypeBearer):
		// A Bearer token with a thumbprint is one which the server did not bind, see [Config.AllowUnboundTokens].
		return token, nil, nil
	// OAuth 2.0 Section 7.1: a token of a type which is not known is not used.
	case !strings.EqualFold(token.TokenType, tokenTypeDPoP):
		return nil, nil, fmt.Errorf("%w: the token type is not supported", ErrResultInvalid)
	}

	key, err := dpopKey(req.Context(), t.keys, settingWithDPoPKeys, token.DPoPThumbprint)
	if err != nil {
		return nil, nil, err
	}

	return token, key, nil
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && sameHost(a.Hostname(), b.Hostname()) && portOf(a) == portOf(b)
}

func portOf(u *url.URL) string {
	if u.Scheme == schemeHTTP {
		return cmp.Or(u.Port(), "80")
	}

	return cmp.Or(u.Port(), "443")
}

func sameHost(a, b string) bool {
	return a == b || (isASCII(a) && isASCII(b) && strings.EqualFold(a, b))
}

func isASCII(value string) bool {
	return strings.IndexFunc(value, func(r rune) bool { return r > unicode.MaxASCII }) < 0
}
