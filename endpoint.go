// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

func (c *Client) postForm(ctx context.Context, resolved *resolvedMetadata, endpoint Endpoint, target string, form url.Values, limit int64, key *DPoPKey) (*httpResponse, error) {
	if err := c.checkClientAuth(resolved.metadata, endpoint); err != nil {
		return nil, err
	}

	remembered := c.methodFor(endpoint)

	if method := remembered.Load(); method != nil {
		response, err := c.sendForm(ctx, resolved, *method, endpoint, target, form, limit, key)

		// Another call may have remembered a method meanwhile, which is kept.
		if err == nil && rejectsClient(endpoint, response, key) {
			remembered.CompareAndSwap(method, nil)
		}

		return response, err
	}

	both, ok := c.config.Auth.(clientSecretTryBoth)
	if !ok {
		return c.sendForm(ctx, resolved, c.config.Auth, endpoint, target, form, limit, key)
	}

	var failures []error

	for _, method := range both.candidates() {
		response, err := c.sendForm(ctx, resolved, method, endpoint, target, form, limit, key)

		// A failure to get a response is not a rejection, so it ends the attempts.
		if err != nil {
			// The body of a successful revocation need not be read, so the method is proved all the same.
			if isRevoked(err) {
				remembered.Store(&method)
			}

			return nil, errors.Join(append(failures, err)...)
		}

		if !rejectsClient(endpoint, response, key) {
			if succeeded(endpoint, response) {
				remembered.Store(&method)
			}

			return response, nil
		}

		failures = append(failures, withUnread(newServerError(endpoint, response), response))
	}

	return nil, errors.Join(failures...)
}

func (c *Client) methodFor(endpoint Endpoint) *atomic.Pointer[ClientAuth] {
	switch endpoint {
	case EndpointRevocation:
		return &c.revocationMethod
	case EndpointIntrospection:
		return &c.introspectionMethod
	default:
		return &c.method
	}
}

func (c *Client) sendForm(ctx context.Context, resolved *resolvedMetadata, auth ClientAuth, endpoint Endpoint, target string, form url.Values, limit int64, key *DPoPKey) (*httpResponse, error) {
	response, err := c.attemptForm(ctx, resolved, auth, endpoint, target, form, limit, key, "")
	if err != nil || key == nil || !asksForNonce(response) {
		return response, err
	}

	// The retry has the nonce of this response. The one which is kept may be that of another request by now, and a server
	// may accept each nonce once.
	nonce := dpopNonceOf(response.Header)
	if nonce == "" {
		return response, nil
	}

	return c.attemptForm(ctx, resolved, auth, endpoint, target, form, limit, key, nonce)
}

func asksForNonce(response *httpResponse) bool {
	if response.Status/100 == 2 {
		return false
	}

	// A body which cannot be parsed has no members.
	members, _ := parseMembers(response)

	return members[paramError] == errorUseDPoPNonce
}

func (c *Client) attemptForm(ctx context.Context, resolved *resolvedMetadata, auth ClientAuth, endpoint Endpoint, target string, form url.Values, limit int64, key *DPoPKey, nonce string) (*httpResponse, error) {
	// The time of the authentication and of the proof of this attempt.
	now := c.config.Clock()

	// Each attempt has its own form and header, so that nothing of the authentication of one reaches another.
	// OAuth 2.0 Section 2.3, OAuth 2.1 Section 2.4: each request has only one method of client authentication.
	request := &AuthRequest{
		ClientID:      c.config.ClientID,
		Issuer:        c.config.Issuer,
		TokenEndpoint: resolved.endpoint(EndpointToken),
		Now:           now,
		Rand:          c.config.Rand,
		Header:        http.Header{headerAccept: {c.accept(endpoint)}, headerContentType: {contentTypeForm}},
		Form:          form.Clone(),
	}

	if request.Form == nil {
		request.Form = url.Values{}
	}

	// ASVS v5.0.0-10.4.10: the client authenticates in every request to the server.
	// OpenID Connect Core 1.0 Section 9: the client authenticates with the method which was configured.
	// OAuth 2.0 Section 3.2.1, OAuth 2.1 Section 3.2.1: the client authenticates in every token request.
	if err := auth.Authenticate(ctx, request); err != nil {
		return nil, &authenticationError{err: fmt.Errorf("failed to authenticate the %s endpoint request: %w", endpoint, err)}
	}

	// ASVS v5.0.0-14.2.1: tokens and secrets are sent in the body, and never in the URL.
	// OpenID Connect Core 1.0 Section 13.2: the parameters are sent form encoded in the body of a POST request.
	// OAuth 2.0 Section 3.2, OAuth 2.1 Section 3.2: a token request is a POST.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(request.Form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create the %s endpoint request: %w", endpoint, redactRequestError(err))
	}

	req.Header = request.Header

	if key != nil {
		if err = c.setProof(req, key, now, nonce); err != nil {
			return nil, &authenticationError{err: fmt.Errorf("failed to prove the %s endpoint request: %w", endpoint, err)}
		}
	}

	response, err := doRequest(c.http.credentialed, req, limit, true)
	if err != nil {
		return unreadBody(endpoint, err)
	}

	if key != nil {
		c.tokenNonces.keep(req.URL, response.Header)
	}

	return response, nil
}

func (c *Client) setProof(req *http.Request, key *DPoPKey, now time.Time, nonce string) error {
	if nonce == "" {
		nonce = c.tokenNonces.nonce(req.URL)
	}

	proof, err := key.proof(now, c.config.Rand, req.Method, req.URL, req.Host, "", nonce)
	if err != nil {
		return err
	}

	if req.Header == nil {
		req.Header = http.Header{}
	}

	replaceHeader(req.Header, headerDPoP, proof)

	return nil
}

func unreadBody(endpoint Endpoint, err error) (*httpResponse, error) {
	failure := fmt.Errorf("the %s endpoint request failed: %w", endpoint, err)
	body, unread := err.(*bodyError)

	switch {
	case !unread, endpoint != EndpointRevocation && endpoint != EndpointIntrospection:
		return nil, failure
	case body.status != http.StatusOK:
		response := &httpResponse{Status: body.status}

		if !errors.Is(err, ErrResponseTooLarge) {
			response.unread = body.err
		}

		return response, nil
	case endpoint == EndpointRevocation:
		return nil, &revokedError{err: failure}
	default:
		return nil, failure
	}
}

func (c *Client) accept(endpoint Endpoint) string {
	if endpoint == EndpointIntrospection && c.config.IntrospectionSigningAlg != "" {
		return contentTypeIntrospectionJWT
	}

	return contentTypeJSON
}

type authenticationError struct {
	err error
}

// Error implements the error interface.
func (e *authenticationError) Error() string {
	return e.err.Error()
}

// Unwrap returns the underlying error.
func (e *authenticationError) Unwrap() error {
	return e.err
}

func rejectsClient(endpoint Endpoint, response *httpResponse, key *DPoPKey) bool {
	if response.Status == http.StatusOK && endpoint == EndpointRevocation {
		return false
	}

	if key != nil && asksForNonce(response) {
		return false
	}

	if response.Status == http.StatusUnauthorized {
		return true
	}

	// A body which cannot be parsed has no members.
	members, _ := parseMembers(response)

	return members[paramError] == errorInvalidClient
}

func succeeded(endpoint Endpoint, response *httpResponse) bool {
	// These are decided without the body: RFC 7009 Section 2.2 gives it no meaning, and a signed response is not an object.
	if response.Status == http.StatusOK && (endpoint == EndpointRevocation ||
		endpoint == EndpointIntrospection && response.mediaType() == contentTypeIntrospectionJWT) {
		return true
	}

	members, err := parseMembers(response)
	if err != nil {
		return false
	}

	// This assumes that a server authenticates the client before it says that the end user has yet to answer, an order which
	// RFC 8628 Section 3.5 does not state. Without it each poll of a process which resumes the flow would try both methods.
	if code := members[paramError]; code != nil {
		return endpoint == EndpointToken && (code == errorAuthorizationPending || code == errorSlowDown)
	}

	return response.Status/100 == 2 && hasSuccessMember(endpoint, response.Status, members)
}

func hasSuccessMember(endpoint Endpoint, status int, members map[string]any) bool {
	text := func(name string) string {
		value, _ := members[name].(string)

		return value
	}

	switch endpoint {
	case EndpointDeviceAuthorization:
		return text(paramDeviceCode) != ""
	case EndpointIntrospection:
		_, ok := members[claimActive].(bool)

		return ok && status == http.StatusOK
	default:
		// The token and pushed authorization request endpoints.
		return text(paramAccessToken) != "" || text(paramRequestURI) != ""
	}
}
