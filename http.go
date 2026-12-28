// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
)

// HTTPDoer makes HTTP requests. It is implemented by [http.Client], and by clients which add retries or a cache to one. It
// must be safe for concurrent use.
type HTTPDoer interface {
	// Do sends the request and returns the response, as [http.Client.Do] does.
	Do(req *http.Request) (*http.Response, error)
}

type httpClients struct {
	credentialed *http.Client

	fetching *http.Client
}

func newHTTPClients(base *http.Client, allowLoopback bool) httpClients {
	if base == nil {
		// ASVS v5.0.0-12.1.1, v5.0.0-12.3.2: the default transport uses TLS 1.2 or later and validates certificates.
		// OpenID Connect Core 1.0 Section 16.17: the default client checks the TLS certificate of the server.
		// OpenID Connect Discovery 1.0 Section 7.1: the default client checks the certificate of the server.
		// OAuth 2.0 Section 10.9, OAuth 2.1 Section 1.5: the default client validates the certificate of the server.
		base = &http.Client{Timeout: defaultHTTPTimeout}
	}

	credentialed, fetching := *base, *base

	// The caller may change its client later, so this is not read during a request.
	next := base.CheckRedirect

	// ASVS v5.0.0-15.3.2: a credential or token is never sent on by a redirect.
	credentialed.CheckRedirect = func(*http.Request, []*http.Request) error {
		// OAuth 2.0 Bearer Section 5.3, OAuth 2.1 Section 7.1.3.1: a redirect cannot take a token to another party.
		return refuseRedirect("redirects are not followed for requests which have credentials")
	}

	fetching.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return refuseRedirect("there are more than %d redirects", maxRedirects)
		}

		if err := checkURL("redirect", req.URL.String(), allowLoopback); err != nil {
			return refuseRedirect("%w", err)
		}

		if next == nil {
			return nil
		}

		err := next(req, via)

		// net/http compares ErrUseLastResponse by identity, so it must not be wrapped.
		if err == nil || err == http.ErrUseLastResponse {
			return err
		}

		return &baseRedirectError{err: err}
	}

	return httpClients{credentialed: &credentialed, fetching: &fetching}
}

func newFetchingClient(client HTTPDoer, allowLoopback bool) HTTPDoer {
	base, ok := client.(*http.Client)
	if client == nil || ok {
		return newHTTPClients(base, allowLoopback).fetching
	}

	return &checkedDoer{client: client, allowLoopback: allowLoopback}
}

type checkedDoer struct {
	client        HTTPDoer
	allowLoopback bool
}

// Do implements [HTTPDoer].
func (d *checkedDoer) Do(req *http.Request) (*http.Response, error) {
	response, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}

	if response.Request != nil && response.Request.URL != nil {
		if err = checkURL("redirect", response.Request.URL.String(), d.allowLoopback); err != nil {
			_ = response.Body.Close()

			return nil, refuseRedirect("%w", err)
		}
	}

	return response, nil
}

type redirectError struct {
	err error
}

func refuseRedirect(format string, args ...any) error {
	return &redirectError{err: fmt.Errorf("%w: "+format, append([]any{ErrRedirectRefused}, args...)...)}
}

// Error implements the error interface.
func (e *redirectError) Error() string {
	return e.err.Error()
}

// Unwrap returns the underlying errors.
func (e *redirectError) Unwrap() error {
	return e.err
}

type baseRedirectError struct {
	err error
}

// Error implements the error interface.
func (e *baseRedirectError) Error() string {
	return "the CheckRedirect of the http client refused the redirect"
}

// Unwrap returns the error of the CheckRedirect.
func (e *baseRedirectError) Unwrap() error {
	return e.err
}

func checkURL(name, value string, allowLoopback bool) error {
	parsed, err := url.Parse(value)
	if err == nil && parsed.Hostname() != "" {
		switch parsed.Scheme {
		// ASVS v5.0.0-12.2.1: only https is accepted, or http to a loopback host for tests.
		// OpenID Connect Core 1.0 Section 16.17: a URL must use https, or http to a loopback host when that is allowed.
		// OpenID Connect Discovery 1.0 Section 3: the URLs of the server must use the https scheme.
		// OAuth 2.0 Section 10.8, OAuth 2.1 Section 1.5: credentials and tokens are not sent in the clear.
		case schemeHTTPS:
			return nil
		case schemeHTTP:
			if allowLoopback && isLoopbackHost(parsed.Hostname()) {
				return nil
			}
		}
	}

	return fmt.Errorf("%w: the %s url must be an absolute url with the https scheme", ErrURLInsecure, name)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

type httpResponse struct {
	Status int
	Header http.Header
	Body   []byte

	unread error
}

func (r *httpResponse) mediaType() string {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get(headerContentType))

	return mediaType
}

type bodyError struct {
	status int
	err    error
}

// Error implements the error interface.
func (e *bodyError) Error() string {
	return e.err.Error()
}

// Unwrap returns the underlying error.
func (e *bodyError) Unwrap() error {
	return e.err
}

type unreadError struct {
	response error
	body     *bodyError
}

// Error implements the error interface.
func (e *unreadError) Error() string {
	return e.response.Error()
}

// Unwrap returns the error of the response and why its body was not read.
func (e *unreadError) Unwrap() []error {
	return []error{e.response, e.body}
}

func withUnread(err error, response *httpResponse) error {
	if response.unread == nil {
		return err
	}

	return &unreadError{response: err, body: &bodyError{status: response.Status, err: response.unread}}
}

func doRequest(client HTTPDoer, req *http.Request, limit int64, sameURL bool) (*httpResponse, error) {
	sent := req.URL.String()

	response, err := client.Do(req)
	if err != nil {
		return nil, redactRequestError(err)
	}

	defer response.Body.Close()

	if sameURL && response.Request != nil && response.Request.URL.String() != sent {
		return nil, fmt.Errorf("%w: the response is for a different url", ErrRedirectRefused)
	}

	var unread error

	body, err := readBody(response.Body, limit)
	if err != nil {
		if response.StatusCode/100 == 2 {
			return nil, &bodyError{status: response.StatusCode, err: err}
		}

		body = nil

		if !errors.Is(err, ErrResponseTooLarge) {
			unread = err
		}
	}

	return &httpResponse{Status: response.StatusCode, Header: response.Header, Body: body, unread: unread}, nil
}

func readBody(reader io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read the response body: %w", &redactedError{err: err})
	}

	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: the limit is %d bytes", ErrResponseTooLarge, limit)
	}

	return body, nil
}

func redactRequestError(err error) error {
	urlError, ok := errors.AsType[*url.Error](err)
	if !ok {
		return &redactedError{err: err}
	}

	return &url.Error{Op: urlError.Op, URL: redactURL(urlError.URL), Err: &redactedError{err: urlError.Err}}
}

func redactURL(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}

	parsed.User, parsed.Opaque = nil, ""
	parsed.RawQuery, parsed.ForceQuery = "", false
	parsed.Fragment, parsed.RawFragment = "", ""

	return parsed.String()
}

type redactedError struct {
	err error
}

// Error implements the error interface. Only messages which are known not to have a URL are included. Any other error
// is described by the type of its root cause.
func (e *redactedError) Error() string {
	var (
		refused          *redirectError
		baseRefused      *baseRedirectError
		opError          *net.OpError
		certificateError *tls.CertificateVerificationError
	)

	switch {
	case errors.As(e.err, &refused):
		return refused.Error()
	case errors.As(e.err, &baseRefused):
		return baseRefused.Error()
	}

	for _, known := range []error{
		context.Canceled,
		context.DeadlineExceeded,
		ErrRedirectRefused,
		io.ErrUnexpectedEOF,
		io.EOF,
		http.ErrSchemeMismatch,
	} {
		if errors.Is(e.err, known) {
			return known.Error()
		}
	}

	switch {
	case errors.As(e.err, &opError):
		return opError.Error()
	case errors.As(e.err, &certificateError):
		return certificateError.Error()
	default:
		return fmt.Sprintf("the request failed with an error of type %T", rootCause(e.err))
	}
}

func rootCause(err error) error {
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}

	return err
}

// Unwrap returns the error which was hidden.
func (e *redactedError) Unwrap() error {
	return e.err
}

// Timeout reports whether the hidden error is a timeout, which [url.Error] relies on.
func (e *redactedError) Timeout() bool {
	var timeout interface{ Timeout() bool }

	return errors.As(e.err, &timeout) && timeout.Timeout()
}
