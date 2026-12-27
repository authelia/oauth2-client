// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

type testKeys struct {
	rsa     *rsa.PrivateKey
	ecdsa   *ecdsa.PrivateKey
	ed25519 ed25519.PrivateKey
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()

	keys, err := generateTestKeys()
	require.NoError(t, err, "failed to generate the test keys")

	return keys
}

func signIDToken(t *testing.T, key any, alg SigningAlg, claims any) string {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: key}, nil)
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	token, err := signed.CompactSerialize()
	require.NoError(t, err)

	return token
}

type testServer struct {
	*httptest.Server

	calls atomic.Int64
}

func newTLSTestServer(t *testing.T, handler http.HandlerFunc) *testServer {
	return startTestServer(t, httptest.NewTLSServer, handler)
}

func newPlainTestServer(t *testing.T, handler http.HandlerFunc) *testServer {
	return startTestServer(t, httptest.NewServer, handler)
}

func startTestServer(t *testing.T, start func(http.Handler) *httptest.Server, handler http.HandlerFunc) *testServer {
	t.Helper()

	server := &testServer{}

	server.Server = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.calls.Add(1)
		handler(w, r)
	}))

	t.Cleanup(server.Close)

	return server
}

type testProvider struct {
	*testServer

	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
}

func newTestProvider(t *testing.T) *testProvider {
	t.Helper()

	provider := &testProvider{handlers: map[string]http.HandlerFunc{}}

	provider.testServer = newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		provider.mu.Lock()
		handler, ok := provider.handlers[r.URL.Path]
		provider.mu.Unlock()

		if !ok {
			http.NotFound(w, r)

			return
		}

		handler(w, r)
	})

	discovery := serveJSON(http.StatusOK, provider.metadata())

	provider.handle(wellKnownOpenID, discovery)
	provider.handle(wellKnownOAuth2, discovery)

	return provider
}

func (p *testProvider) handle(path string, handler http.HandlerFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.handlers[path] = handler
}

func (p *testProvider) metadata() map[string]any {
	return map[string]any{
		metadataIssuer:                p.URL,
		metadataAuthorizationEndpoint: p.URL + "/authorize",
		metadataTokenEndpoint:         p.URL + "/token",
		metadataUserInfoEndpoint:      p.URL + "/userinfo",
		metadataJWKSURI:               p.URL + "/jwks",
	}
}

func (p *testProvider) config() Config {
	return Config{
		Issuer:     p.URL,
		ClientID:   "client",
		Auth:       ClientSecretBasic(testSecret),
		Scopes:     []string{ScopeOpenID},
		HTTPClient: p.Client(),

		AllowUndeclaredPKCE:         true,
		AllowMissingIssuerParameter: true,
		Clock:                       func() time.Time { return testNow },
	}
}

func serveJSON(status int, value any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(headerContentType, contentTypeJSON)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(value)
	}
}

type roundTripperFunc func(req *http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
