// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// WithDPoPKeys sets the keys of the proofs of DPoP tokens, RFC 9449. Each request asks for the key which its token
// names with Token.DPoPThumbprint, with the Key method, and none for a new one. Without it, as with nil, a DPoP token is
// [ErrDPoPKeyMissing]. A Bearer token does not use it.
func WithDPoPKeys(keys DPoPKeys) HTTPClientOption {
	return func(o *httpClientOptions) {
		o.keys = keys
	}
}

// WithClock sets the clock of the time of DPoP proofs. It must be safe for concurrent use. A nil clock is the default,
// [time.Now].
func WithClock(clock func() time.Time) HTTPClientOption {
	return func(o *httpClientOptions) {
		o.clock = clock
	}
}

func (t *tokenTransport) roundTripDPoP(req *http.Request, accessToken string, key *DPoPKey) (*http.Response, error) {
	first, err := t.proven(req, accessToken, key, "")
	if err != nil {
		closeRequestBody(req)

		return nil, err
	}

	response, err := t.sendProven(first)
	if err != nil || response == nil {
		return response, err
	}

	// The retry has the nonce of this response. The one which is kept may be that of another request by now, and a
	// server may accept each nonce once.
	nonce := nonceToRepeatWith(response.StatusCode, response.Header)
	if nonce == "" || !repeatable(req) {
		return response, nil
	}

	second, err := t.proven(req, accessToken, key, nonce)
	if err != nil {
		drainAndClose(response)

		return nil, err
	}

	if hasBody(req) {
		body, bodyErr := req.GetBody()
		if bodyErr != nil {
			// The body cannot be sent again, so the response is the outcome.
			return response, nil //nolint:nilerr // See above.
		}

		second.Body = body
	}

	drainAndClose(response)

	return t.sendProven(second)
}

func hasBody(req *http.Request) bool {
	return req.Body != nil && req.Body != http.NoBody
}

func repeatable(req *http.Request) bool {
	return req.Trailer == nil && (!hasBody(req) || req.GetBody != nil)
}

func (t *tokenTransport) proven(req *http.Request, accessToken string, key *DPoPKey, nonce string) (*http.Request, error) {
	proven := cloneRequest(req)

	if err := proveRequest(proven, key, t.nonces, t.clock(), rand.Reader, accessToken, nonce); err != nil {
		return nil, fmt.Errorf("failed to prove the request: %w", err)
	}

	return proven, nil
}

func (t *tokenTransport) sendProven(req *http.Request) (*http.Response, error) {
	response, err := t.send(req)
	if err == nil && response != nil {
		t.nonces.keepAt(nonceKey(req), response.Header)
	}

	return response, err
}

func drainAndClose(response *http.Response) {
	if response.Body == nil {
		return
	}

	_, _ = io.CopyN(io.Discard, response.Body, maxDrain)
	_ = response.Body.Close()
}

func proveRequest(req *http.Request, key *DPoPKey, nonces *dpopNonces, now time.Time, random io.Reader, accessToken, nonce string) error {
	if nonce == "" {
		nonce = nonces.nonceAt(nonceKey(req))
	}

	proof, err := key.proof(now, random, req.Method, req.URL, req.Host, accessToken, nonce)
	if err != nil {
		return err
	}

	replaceHeader(req.Header, headerAuthorization, tokenTypeDPoP+" "+accessToken)
	replaceHeader(req.Header, headerDPoP, proof)

	return nil
}

func replaceHeader(header http.Header, name, value string) {
	for existing := range header {
		if strings.EqualFold(existing, name) {
			delete(header, existing)
		}
	}

	header.Set(name, value)
}

func nonceKey(req *http.Request) string {
	origin := originOf(req.URL)
	if req.Host == "" {
		return origin
	}

	sent := *req.URL
	sent.Host = req.Host

	if named := originOf(&sent); named != origin {
		return origin + " " + named
	}

	return origin
}

func nonceToRepeatWith(status int, header http.Header) string {
	if status != http.StatusUnauthorized || !dpopChallenge(header) {
		return ""
	}

	return dpopNonceOf(header)
}

func dpopChallenge(header http.Header) bool {
	return slices.ContainsFunc(header.Values(headerWWWAuthenticate), asksForDPoPNonce)
}

func asksForDPoPNonce(value string) bool {
	for _, challenge := range parseChallenges(value) {
		if strings.EqualFold(challenge.scheme, headerDPoP) && slices.Contains(challenge.params[paramError], errorUseDPoPNonce) {
			return true
		}
	}

	return false
}
