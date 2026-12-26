// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDPoPTransport(t *testing.T) {
	t.Run("ShouldSendTheTokenWithAProof", testDPoPTransportHeaders)
	t.Run("ShouldSendABearerTokenWithoutAProof", testDPoPTransportBearer)
	t.Run("ShouldRefuseWithoutTheKey", testDPoPTransportKey)
	t.Run("ShouldRepeatForANonce", testDPoPTransportRetry)
	t.Run("ShouldNotRepeat", testDPoPTransportNoRetry)
	t.Run("ShouldKeepTheNonceOfEachOrigin", testDPoPTransportNonces)
	t.Run("ShouldNotSendANonceToAnotherServer", testDPoPTransportNonceServers)
	t.Run("ShouldSendTheTrailers", testDPoPTransportTrailers)
	t.Run("ShouldProveEachRedirect", testDPoPTransportRedirect)
	t.Run("ShouldSucceedConcurrentlyWhenEachNonceIsAcceptedOnce", testDPoPTransportConcurrent)
	t.Run("ShouldNotHaveASecretInAnError", testDPoPTransportErrors)
}

func TestHTTPClientTransportShouldBeRedacted(t *testing.T) {
	key, _ := testDPoPKeys(t)

	server := newResourceServer(t, withNonce(func(http.ResponseWriter, *http.Request) {}, testNonceValue))
	client := NewHTTPClient(StaticTokenSource(dpopSource(key).token), WithBaseHTTPClient(server.Client()), WithDPoPKeys(StaticDPoPKey(key)))

	_, _, err := do(t, client, http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	transport, ok := client.Transport.(*tokenTransport)
	require.True(t, ok)
	require.Len(t, transport.nonces.origins, 1)

	var outputs []string

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%t"} {
		assert.Equal(t, redactedText, fmt.Sprintf(verb, client.Transport), verb)

		outputs = append(outputs, fmt.Sprintf(verb, client.Transport), fmt.Sprintf(verb, client), fmt.Sprintf(verb, *client),
			fmt.Sprintf(verb, []any{client.Transport}), fmt.Sprintf(verb, struct{ Transport http.RoundTripper }{client.Transport}),
			fmt.Sprintf(verb, struct{ transport http.RoundTripper }{client.Transport}))
	}

	for _, value := range []any{client.Transport, client, struct{ Transport http.RoundTripper }{client.Transport}} {
		for _, output := range logged(value) {
			outputs = append(outputs, output)
		}
	}

	for _, output := range outputs {
		for _, secret := range []string{testAccessToken, testNonceValue, key.Thumbprint()} {
			for _, form := range []string{secret, hex.EncodeToString([]byte(secret)), strings.ToUpper(hex.EncodeToString([]byte(secret)))} {
				assert.NotContains(t, output, form)
			}
		}
	}
}

func TestUserInfoDPoP(t *testing.T) {
	respondSubject := serveContent(http.StatusOK, contentTypeJSON, `{"sub":"john"}`)
	challenge := func(nonce string) http.HandlerFunc {
		return respondChallenge(http.StatusUnauthorized, testUseNonce, nonce)
	}

	t.Run("ShouldSendTheTokenWithAProof", func(t *testing.T) {
		test, key := newDPoPUserInfoTest(t, nil)
		test.result.Token.TokenType = "dpop"

		info, err := test.client.UserInfo(t.Context(), test.result)
		require.NoError(t, err)
		assert.Equal(t, "john", info.Claims.Subject())

		require.Len(t, test.userInfo.requests, 1)
		requireResourceProof(t, test.userInfo.requests[0].header, key, http.MethodGet, test.provider.URL+"/userinfo", "", testNow)
	})

	t.Run("ShouldProveTheAlias", func(t *testing.T) {
		alias := &testEndpoint{responses: []http.HandlerFunc{respondSubject}}
		test, key := newDPoPUserInfoTest(t, func(c *Config) {
			c.MutualTLS = true
			c.Metadata.MTLSEndpointAliases.UserInfoEndpoint = c.Issuer + "/mtls/userinfo"
		})
		test.provider.handle("/mtls/userinfo", alias.ServeHTTP)

		_, err := test.client.UserInfo(t.Context(), test.result)
		require.NoError(t, err)

		require.Len(t, alias.requests, 1)
		requireResourceProof(t, alias.requests[0].header, key, http.MethodGet, test.provider.URL+"/mtls/userinfo", "", testNow)
	})

	t.Run("ShouldRepeatOnceForANonce", func(t *testing.T) {
		test, key := newDPoPUserInfoTest(t, func(c *Config) { c.Clock = tickingClock() })
		test.userInfo.responses = []http.HandlerFunc{challenge("one"), withNonce(respondSubject, "two"), respondSubject}

		for range 2 {
			_, err := test.client.UserInfo(t.Context(), test.result)
			require.NoError(t, err)
		}

		require.Len(t, test.userInfo.requests, 3)

		ids := make([]string, 0, 3)

		for index, nonce := range []string{"", "one", "two"} {
			proof := requireResourceProof(t, test.userInfo.requests[index].header, key, http.MethodGet, test.provider.URL+"/userinfo", nonce, time.Time{})
			assert.Equal(t, contentTypeJSON, test.userInfo.requests[index].header.Get(headerAccept))

			ids = append(ids, proof.text(claimID))
		}

		slices.Sort(ids)
		assert.Len(t, slices.Compact(ids), 3)
	})

	t.Run("ShouldRepeatWithTheNonceOfItsOwnResponse", func(t *testing.T) {
		var (
			test  userInfoTest
			armed bool
			reads int
		)

		test, key := newDPoPUserInfoTest(t, func(c *Config) {
			c.Clock = func() time.Time {
				if armed {
					if reads++; reads == 2 {
						target, err := url.Parse(test.provider.URL)
						require.NoError(t, err)

						test.client.userInfoNonces.keep(target, http.Header{"Dpop-Nonce": {"of-another-request"}})
					}
				}

				return testNow
			}
		})
		test.userInfo.responses = []http.HandlerFunc{challenge("of-this-request"), respondSubject}

		_, err := test.client.Resolve(t.Context())
		require.NoError(t, err)

		armed = true
		_, err = test.client.UserInfo(t.Context(), test.result)
		require.NoError(t, err)

		require.Len(t, test.userInfo.requests, 2)
		requireResourceProof(t, test.userInfo.requests[1].header, key, http.MethodGet, test.provider.URL+"/userinfo", "of-this-request", testNow)
	})

	t.Run("ShouldReturnTheServerError", func(t *testing.T) {
		testCases := []struct {
			name string

			respond  http.HandlerFunc
			requests int
		}{
			{name: "SecondChallenge", respond: challenge("one"), requests: 2},
			{name: "AnotherStatus", respond: respondChallenge(http.StatusBadRequest, testUseNonce, "one"), requests: 1},
			{name: "AnotherScheme", respond: respondChallenge(http.StatusUnauthorized, `Bearer error="use_dpop_nonce"`, "one"), requests: 1},
			{name: "AnotherError", respond: respondChallenge(http.StatusUnauthorized, `DPoP error="invalid_token"`, "one"), requests: 1},
			{name: "NoNonce", respond: respondChallenge(http.StatusUnauthorized, testUseNonce), requests: 1},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test, _ := newDPoPUserInfoTest(t, nil)
				test.userInfo.responses = []http.HandlerFunc{tc.respond}

				_, err := test.client.UserInfo(t.Context(), test.result)

				var serverError *ServerError

				require.ErrorAs(t, err, &serverError)
				assert.Equal(t, EndpointUserInfo, serverError.Endpoint)
				assert.NotContains(t, err.Error(), testAccessToken)
				assert.Len(t, test.userInfo.requests, tc.requests)
			})
		}
	})

	t.Run("ShouldNotFollowARedirect", func(t *testing.T) {
		test, _ := newDPoPUserInfoTest(t, nil)
		test.userInfo.responses = []http.HandlerFunc{func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}}

		_, err := test.client.UserInfo(t.Context(), test.result)
		require.ErrorIs(t, err, ErrRedirectRefused)
		assert.Len(t, test.userInfo.requests, 1)
	})

	t.Run("ShouldNotShareNoncesWithTheTokenEndpoint", func(t *testing.T) {
		token := &testEndpoint{responses: []http.HandlerFunc{withNonce(serveJSON(http.StatusOK, dpopTokens(nil)), "of-the-token-endpoint")}}
		test, key := newDPoPUserInfoTest(t, func(c *Config) { c.Scopes = []string{"a"} })
		test.provider.handle("/token", token.ServeHTTP)
		test.userInfo.responses = []http.HandlerFunc{withNonce(respondSubject, "of-userinfo"), respondSubject}

		for range 2 {
			_, err := test.client.ClientCredentials(t.Context())
			require.NoError(t, err)

			_, err = test.client.UserInfo(t.Context(), test.result)
			require.NoError(t, err)
		}

		require.Len(t, token.requests, 2)
		assert.Equal(t, "of-the-token-endpoint", requireProof(t, token.requests[1], key, test.provider.URL+"/token").text(claimNonce))

		require.Len(t, test.userInfo.requests, 2)
		requireResourceProof(t, test.userInfo.requests[0].header, key, http.MethodGet, test.provider.URL+"/userinfo", "", testNow)
		requireResourceProof(t, test.userInfo.requests[1].header, key, http.MethodGet, test.provider.URL+"/userinfo", "of-userinfo", testNow)
	})

	t.Run("ShouldNotCheckTheAlgorithmsOfTheTokenEndpoint", func(t *testing.T) {
		test, _ := newDPoPUserInfoTest(t, func(c *Config) { c.Metadata.DPoPSigningAlgValuesSupported = []string{algPS256} })

		_, err := test.client.UserInfo(t.Context(), test.result)
		require.NoError(t, err)
	})

	t.Run("ShouldSendABearerTokenWithoutAProof", func(t *testing.T) {
		test, _ := newDPoPUserInfoTest(t, nil)
		store := newTestDPoPStore(newTestDPoPKey(t, newTestKeys(t).rsa, algRS256))
		test.client.config.DPoP = store
		test.result.Token.TokenType = tokenTypeBearer
		test.userInfo.responses = []http.HandlerFunc{challenge("one")}

		_, err := test.client.UserInfo(t.Context(), test.result)
		require.Error(t, err)

		require.Len(t, test.userInfo.requests, 1)
		assert.Equal(t, "Bearer "+testAccessToken, test.userInfo.requests[0].header.Get(headerAuthorization))
		assert.Empty(t, test.userInfo.requests[0].header.Values(headerDPoP))
		assert.Empty(t, store.calls())
	})

	t.Run("ShouldSendNothing", func(t *testing.T) {
		_, second := testDPoPKeys(t)
		errKeys := errors.New("keys")

		testCases := []struct {
			name string

			configure func(*Config)
			change    func(*Result)
			err       error
		}{
			{name: "WithoutKeys", configure: func(c *Config) { c.DPoP = nil }, err: ErrDPoPKeyMissing},
			{name: "WithAnotherKey", configure: func(c *Config) { c.DPoP = StaticDPoPKey(second) }, err: ErrDPoPKeyMissing},
			{name: "WithANilKey", configure: func(c *Config) { c.DPoP = StaticDPoPKey(nil) }, err: ErrDPoPKeyMissing},
			{name: "WithoutThumbprint", change: func(r *Result) { r.Token.DPoPThumbprint, r.Version = "", 1 }, err: ErrResultInvalid},
			{name: "WithoutAProof", configure: func(c *Config) { c.Rand = iotest.ErrReader(errKeys) }, err: errKeys},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test, _ := newDPoPUserInfoTest(t, tc.configure)

				if tc.change != nil {
					tc.change(test.result)
				}

				_, err := test.client.UserInfo(t.Context(), test.result)

				require.ErrorIs(t, err, tc.err)
				assert.NotContains(t, err.Error(), testAccessToken)
				assert.Empty(t, test.userInfo.requests)

				if tc.name == "WithoutKeys" {
					assert.ErrorContains(t, err, "Config.DPoP")
				}
			})
		}

		t.Run("NotEvenDiscovery", func(t *testing.T) {
			test, _ := newDPoPUserInfoTest(t, func(c *Config) { c.DPoP = nil })

			_, err := test.client.UserInfo(t.Context(), test.result)
			require.ErrorIs(t, err, ErrDPoPKeyMissing)
			assert.Zero(t, test.provider.calls.Load())
		})
	})

	t.Run("ShouldCheckInOrder", func(t *testing.T) {
		signed := func(c *Config) {
			c.UserInfoSigningAlg = algRS256
			c.UserInfoEncryption = Encryption{Alg: algRSAOAEP256}
			c.DecryptionKeys = &countingDecryptionKeys{}
		}

		t.Run("TheMetadataBeforeTheKey", func(t *testing.T) {
			store := newTestDPoPStore(second(t))
			test, _ := newDPoPUserInfoTest(t, func(c *Config) {
				signed(c)
				c.DPoP = store
				c.Metadata.UserInfoEncryptionAlgValuesSupported = []string{algECDHES}
			})

			_, err := test.client.UserInfo(t.Context(), test.result)
			require.ErrorIs(t, err, ErrMetadataUnsupported)
			assert.Empty(t, store.calls())
		})

		t.Run("TheKeyBeforeTheOtherKeys", func(t *testing.T) {
			decryption := &countingDecryptionKeys{}
			test, _ := newDPoPUserInfoTest(t, func(c *Config) {
				signed(c)
				c.DecryptionKeys = decryption
				c.DPoP = StaticDPoPKey(second(t))
				c.Keys = failingKeys{err: errors.New("keys")}
			})

			_, err := test.client.UserInfo(t.Context(), test.result)
			require.ErrorIs(t, err, ErrDPoPKeyMissing)
			assert.Zero(t, decryption.count.Load())
		})
	})
}

func TestDPoPChallenge(t *testing.T) {
	const useNonce = `DPoP error="use_dpop_nonce"`

	testCases := []struct {
		name string

		values   []string
		expected bool
	}{
		{name: "ShouldFindTheChallenge", values: []string{useNonce}, expected: true},
		{name: "ShouldIgnoreTheCaseOfNames", values: []string{`dpop ERROR=use_dpop_nonce`}, expected: true},
		{name: "ShouldFindItAfterOtherSchemes", values: []string{`Basic, Bearer realm="a, b=c", DPoP algs="ES256 RS256", error="use_dpop_nonce"`}, expected: true},
		{name: "ShouldFindItAfterAToken68", values: []string{`Negotiate abc+/==, ` + useNonce}, expected: true},
		{name: "ShouldFindItInASecondHeader", values: []string{`Bearer error="invalid_token"`, useNonce}, expected: true},
		{name: "ShouldReadEscapes", values: []string{`DPoP realm="a\"b\\", error="use\_dpop_nonce"`}, expected: true},
		{name: "ShouldAllowWhitespaceAndEmptyItems", values: []string{" ,DPoP ,, error \t= \"use_dpop_nonce\" , ,"}, expected: true},
		{name: "ShouldAllowAChallengeAfterIt", values: []string{useNonce + `, Bearer`}, expected: true},
		{name: "ShouldIgnoreAMalformedHeader", values: []string{`DPoP error="`, useNonce}, expected: true},
		{name: "ShouldRefuseNoHeader"},
		{name: "ShouldRefuseAnEmptyHeader", values: []string{""}},
		{name: "ShouldRefuseAnotherScheme", values: []string{`Bearer error="use_dpop_nonce"`}},
		{name: "ShouldRefuseTheSchemeAfter", values: []string{`DPoP, Bearer error="use_dpop_nonce"`}},
		{name: "ShouldCompareTheValueExactly", values: []string{`DPoP error="Use_DPoP_Nonce"`}},
		{name: "ShouldRefuseALongerValue", values: []string{`DPoP error="use_dpop_nonce "`}},
		{name: "ShouldRefuseAnotherError", values: []string{`DPoP error="invalid_token"`}},
		{name: "ShouldRefuseAnotherParameter", values: []string{`DPoP error_description="use_dpop_nonce"`}},
		{name: "ShouldNotReadAQuotedScheme", values: []string{`Bearer realm="DPoP error=\"use_dpop_nonce\""`}},
		{name: "ShouldNotReadAQuotedComma", values: []string{`Bearer realm=", DPoP error=use_dpop_nonce"`}},
		{name: "ShouldRefuseAnOpenString", values: []string{`DPoP error="use_dpop_nonce`}},
		{name: "ShouldRefuseAnOpenEscape", values: []string{`DPoP error="use_dpop_nonce\`}},
		{name: "ShouldRefuseAnEmptyValue", values: []string{`DPoP error=`}},
		{name: "ShouldRefuseNoName", values: []string{`="use_dpop_nonce"`}},
		{name: "ShouldRefuseNoScheme", values: []string{`error="use_dpop_nonce"`}},
		{name: "ShouldRefuseAMissingComma", values: []string{useNonce + ` realm="x"`}},
		{name: "ShouldRefuseAWordBeforeIt", values: []string{`DPoP foo error="use_dpop_nonce"`}},
		{name: "ShouldRefuseASchemeAfterAWord", values: []string{`Bearer foo DPoP error="use_dpop_nonce"`}},
		{name: "ShouldRefuseATabAfterTheScheme", values: []string{"DPoP\terror=use_dpop_nonce"}},
		{name: "ShouldRefuseNoSpace", values: []string{`DPoP"x", error="use_dpop_nonce"`}},
		{name: "ShouldRefuseParametersWithoutSpace", values: []string{`DPoP, error="use_dpop_nonce"`}},
		{name: "ShouldRefuseParametersAfterToken68", values: []string{`DPoP abc==, error="use_dpop_nonce"`}},
		{name: "ShouldRefuseGarbageAfterIt", values: []string{useNonce + `, @`}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, dpopChallenge(http.Header{"Www-Authenticate": tc.values}))
		})
	}
}

func FuzzDPoPChallenge(f *testing.F) {
	for _, seed := range []string{
		testUseNonce,
		`Basic, Bearer realm="a, b=c", DPoP algs="ES256 RS256", error="use_dpop_nonce"`,
		`Negotiate abc==, DPoP error=use_dpop_nonce`,
		`DPoP error="use\_dpop_nonce`,
		`DPoP =,"\`,
	} {
		f.Add(seed, "Bearer")
	}

	f.Fuzz(func(t *testing.T, first, second string) {
		if !dpopChallenge(http.Header{"Www-Authenticate": {first, second}}) {
			return
		}

		plain := strings.ToLower(strings.ReplaceAll(first+" "+second, `\`, ""))
		if !strings.Contains(plain, "dpop") || !strings.Contains(plain, errorUseDPoPNonce) {
			assert.Failf(t, "a challenge was found", "in %q and %q", first, second)
		}
	})
}

type resourceRequest struct {
	method string
	path   string
	host   string
	header http.Header
	body   string
}

type resourceServer struct {
	*testServer

	mu        sync.Mutex
	requests  []resourceRequest
	responses []http.HandlerFunc
}

func newResourceServer(t *testing.T, responses ...http.HandlerFunc) *resourceServer {
	t.Helper()

	server := &resourceServer{responses: responses}

	server.testServer = newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		server.mu.Lock()
		server.requests = append(server.requests, resourceRequest{method: r.Method, path: r.URL.EscapedPath(), host: r.Host, header: r.Header.Clone(), body: string(body)})

		var respond http.HandlerFunc
		if len(server.responses) > 0 {
			respond = server.responses[min(len(server.requests), len(server.responses))-1]
		}

		server.mu.Unlock()

		if respond != nil {
			respond(w, r)
		}
	})

	return server
}

func (s *resourceServer) received() []resourceRequest {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.requests)
}

func respondChallenge(status int, challenge string, nonces ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if challenge != "" {
			w.Header().Set(headerWWWAuthenticate, challenge)
		}

		for _, nonce := range nonces {
			w.Header().Add(headerDPoPNonce, nonce)
		}

		w.WriteHeader(status)
		_, _ = io.WriteString(w, "challenge body")
	}
}

type trackedBody struct {
	io.ReadCloser

	read   int
	closed bool
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read += n

	return n, err
}

func (b *trackedBody) Close() error {
	b.closed = true

	return b.ReadCloser.Close()
}

func trackingClient(server *testServer, bodies *[]*trackedBody) *http.Client {
	base := server.Client()
	next := base.Transport

	var mu sync.Mutex

	return &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		response, err := next.RoundTrip(req)
		if err == nil {
			body := &trackedBody{ReadCloser: response.Body}
			response.Body = body

			mu.Lock()

			*bodies = append(*bodies, body)
			mu.Unlock()
		}

		return response, err
	})}
}

type tokenSourceFunc func() (*Token, error)

func (f tokenSourceFunc) Token(context.Context) (*Token, error) {
	return f()
}

func dpopSource(key *DPoPKey) *countingSource {
	return &countingSource{token: &Token{AccessToken: testAccessToken, TokenType: tokenTypeDPoP, DPoPThumbprint: key.Thumbprint()}}
}

func fixedClock() time.Time { return testNow }

func requireResourceProof(t *testing.T, header http.Header, key *DPoPKey, method, target, nonce string, at time.Time) testProof {
	t.Helper()

	assert.Equal(t, []string{"DPoP " + testAccessToken}, header.Values(headerAuthorization))

	values := header.Values(headerDPoP)
	require.Len(t, values, 1)

	proof := verifyProof(t, values[0])
	assert.Equal(t, key.Thumbprint(), proof.thumbprint)
	assert.Equal(t, []string{"alg", "jwk", "typ"}, proof.headerNames())
	assert.Equal(t, "dpop+jwt", proof.header["typ"])

	digest := sha256.Sum256([]byte(testAccessToken))
	expected := map[string]any{
		claimHTTPMethod:          method,
		claimHTTPURI:             target,
		claimDPoPAccessTokenHash: base64.RawURLEncoding.EncodeToString(digest[:]),
		claimID:                  proof.claims[claimID],
		claimIssuedAt:            proof.claims[claimIssuedAt],
	}

	if !at.IsZero() {
		expected[claimIssuedAt] = float64(at.Unix())
	}

	if nonce != "" {
		expected[paramNonce] = nonce
	}

	assert.Equal(t, expected, proof.claims)
	assert.NotEmpty(t, proof.text(claimID))

	return proof
}

func do(t *testing.T, client *http.Client, method, target string, body io.Reader) (int, string, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	require.NoError(t, err)

	response, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}

	defer func() { require.NoError(t, response.Body.Close()) }()

	content, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	return response.StatusCode, string(content), nil
}

func newDPoPClient(source TokenSource, server *testServer, keys DPoPKeys, opts ...HTTPClientOption) *http.Client {
	return NewHTTPClient(source, append([]HTTPClientOption{WithBaseHTTPClient(server.Client()), WithDPoPKeys(keys), WithClock(fixedClock)}, opts...)...)
}

func testDPoPTransportHeaders(t *testing.T) {
	key, _ := testDPoPKeys(t)
	server := newResourceServer(t)

	testCases := []struct {
		name string

		method, tokenType, path, htu string
	}{
		{name: "Get", method: http.MethodGet, tokenType: tokenTypeDPoP, path: "/a%20b/c?d=e#f", htu: "/a%20b/c"},
		{name: "LowerCase", method: http.MethodDelete, tokenType: "dpop", path: "", htu: "/"},
		{name: "AnotherSpell", method: "PATCH", tokenType: "DPOP", path: "/", htu: "/"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			source := &countingSource{token: &Token{AccessToken: testAccessToken, TokenType: tc.tokenType, DPoPThumbprint: key.Thumbprint()}}
			client := newDPoPClient(source, server.testServer, StaticDPoPKey(key))
			before := len(server.received())

			req, err := http.NewRequestWithContext(t.Context(), tc.method, server.URL+tc.path, nil)
			require.NoError(t, err)

			req.Header.Set(headerAuthorization, "Basic caller")
			req.Header.Set(headerDPoP, "caller")
			req.Header["authorization"] = []string{"lower"}
			req.Header["dpop"] = []string{"lower"}
			original := req.Header.Clone()

			response, err := client.Do(req)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())

			requests := server.received()
			require.Len(t, requests, before+1)
			requireResourceProof(t, requests[before].header, key, tc.method, server.URL+tc.htu, "", testNow)
			assert.Equal(t, original, req.Header, "the request of the caller is unmodified")
		})
	}

	t.Run("ShouldAssumeGet", func(t *testing.T) {
		target, err := url.Parse(server.URL + "/x")
		require.NoError(t, err)

		client := newDPoPClient(dpopSource(key), server.testServer, StaticDPoPKey(key))
		req := (&http.Request{URL: target}).WithContext(t.Context())
		before := len(server.received())

		response, err := client.Transport.RoundTrip(req)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		assert.Nil(t, req.Header)
		requireResourceProof(t, server.received()[before].header, key, http.MethodGet, server.URL+"/x", "", testNow)
	})

	t.Run("ShouldUseTheTimeNowByDefault", func(t *testing.T) {
		client := NewHTTPClient(dpopSource(key), WithBaseHTTPClient(server.Client()), WithDPoPKeys(StaticDPoPKey(key)), WithClock(nil))
		before, start := len(server.received()), time.Now().Unix()

		_, _, err := do(t, client, http.MethodGet, server.URL, nil)
		require.NoError(t, err)

		proof := requireResourceProof(t, server.received()[before].header, key, http.MethodGet, server.URL+"/", "", time.Time{})
		assert.InDelta(t, float64(start), proof.claims[claimIssuedAt], 5)
	})

	t.Run("ShouldUseTheKeyWhichEachTokenNames", func(t *testing.T) {
		first, second := testDPoPKeys(t)

		var calls int

		source := tokenSourceFunc(func() (*Token, error) {
			calls++
			key := []*DPoPKey{first, second}[(calls-1)%2]

			return &Token{AccessToken: testAccessToken, TokenType: tokenTypeDPoP, DPoPThumbprint: key.Thumbprint()}, nil
		})

		store := newTestDPoPStore(first, second)
		client := newDPoPClient(source, server.testServer, store)
		before := len(server.received())

		for index, key := range []*DPoPKey{first, second, first} {
			_, _, err := do(t, client, http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			requireResourceProof(t, server.received()[before+index].header, key, http.MethodGet, server.URL+"/", "", testNow)
		}

		assert.Equal(t, []string{first.Thumbprint(), second.Thumbprint(), first.Thumbprint()}, store.calls())
	})
}

func testDPoPTransportBearer(t *testing.T) {
	key, _ := testDPoPKeys(t)

	testCases := []struct {
		name  string
		token Token
	}{
		{name: "Bearer", token: Token{TokenType: tokenTypeBearer}},
		{name: "BearerWithThumbprint", token: Token{TokenType: "bearer", DPoPThumbprint: key.Thumbprint()}},
		{name: "NoType", token: Token{DPoPThumbprint: "of-another-key"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.token.AccessToken = testAccessToken
			server := newResourceServer(t, respondChallenge(http.StatusUnauthorized, testUseNonce, testNonceValue))
			store := newTestDPoPStore(key)
			client := newDPoPClient(&countingSource{token: &tc.token}, server.testServer, store)

			status, _, err := do(t, client, http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			assert.Equal(t, http.StatusUnauthorized, status)

			requests := server.received()
			require.Len(t, requests, 1)
			assert.Equal(t, []string{"Bearer " + testAccessToken}, requests[0].header.Values(headerAuthorization))
			assert.Empty(t, requests[0].header.Values(headerDPoP))
			assert.Empty(t, store.calls())
		})
	}
}

func testDPoPTransportKey(t *testing.T) {
	first, second := testDPoPKeys(t)
	errKeys := errors.New("keys")

	failing := newTestDPoPStore(first)
	failing.err = errKeys

	signer := newTestOpaqueSigner(t)
	changed := newTestDPoPKey(t, signer, algES256)
	signer.set(nil)

	bound := func(key *DPoPKey) TokenSource { return dpopSource(key) }
	unnamed := &Token{AccessToken: testAccessToken, TokenType: tokenTypeDPoP}

	testCases := []struct {
		name string

		source  TokenSource
		opts    []HTTPClientOption
		err     error
		message string
	}{
		{name: "NoKeys", source: bound(first), err: ErrDPoPKeyMissing, message: "WithDPoPKeys"},
		{name: "NilKeys", source: bound(first), opts: []HTTPClientOption{WithDPoPKeys(nil)}, err: ErrDPoPKeyMissing, message: "WithDPoPKeys"},
		{name: "NilKey", source: bound(first), opts: []HTTPClientOption{WithDPoPKeys(StaticDPoPKey(nil))}, err: ErrDPoPKeyMissing},
		{name: "AnotherKey", source: bound(first), opts: []HTTPClientOption{WithDPoPKeys(StaticDPoPKey(second))}, err: ErrDPoPKeyMissing},
		{name: "UnknownKey", source: bound(first), opts: []HTTPClientOption{WithDPoPKeys(newTestDPoPStore(second))}, err: ErrDPoPKeyMissing},
		{name: "NoThumbprint", source: &countingSource{token: unnamed}, opts: []HTTPClientOption{WithDPoPKeys(StaticDPoPKey(first))}, err: ErrDPoPKeyMissing},
		{name: "NoThumbprintOfAStatic", source: StaticTokenSource(unnamed), opts: []HTTPClientOption{WithDPoPKeys(StaticDPoPKey(first))}, err: ErrDPoPKeyMissing},
		{name: "ErrorOfTheKeys", source: bound(first), opts: []HTTPClientOption{WithDPoPKeys(failing)}, err: errKeys, message: ErrKeysUnavailable.Error()},
		{name: "AProofWhichCannotBeMade", source: bound(changed), opts: []HTTPClientOption{WithDPoPKeys(StaticDPoPKey(changed))}, err: ErrDPoPKeyMissing},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newResourceServer(t)
			client := NewHTTPClient(tc.source, append([]HTTPClientOption{WithBaseHTTPClient(server.Client())}, tc.opts...)...)
			body := &closeRecorder{Reader: strings.NewReader("body")}

			_, _, err := do(t, client, http.MethodPost, server.URL, body)

			require.ErrorIs(t, err, tc.err)
			assert.ErrorContains(t, err, tc.message)
			assert.NotContains(t, err.Error(), testAccessToken)
			assert.True(t, body.closed)
			assert.Zero(t, server.calls.Load())
		})
	}

	t.Run("ShouldNotAskForAKeyWhenTheTokenNamesNone", func(t *testing.T) {
		store := newTestDPoPStore(first)
		client := NewHTTPClient(&countingSource{token: unnamed}, WithDPoPKeys(store))

		_, _, err := do(t, client, http.MethodGet, "https://api.example/", nil)
		require.ErrorIs(t, err, ErrDPoPKeyMissing)
		assert.Empty(t, store.calls())
	})
}

type onlyReader struct{ io.Reader }

func testDPoPTransportRetry(t *testing.T) {
	key, _ := testDPoPKeys(t)

	testCases := []struct {
		name string

		method string
		body   func() io.Reader
		sent   string
	}{
		{name: "Get", method: http.MethodGet, body: func() io.Reader { return nil }},
		{name: "NoBody", method: http.MethodPost, body: func() io.Reader { return http.NoBody }},
		{name: "Body", method: http.MethodPost, body: func() io.Reader { return strings.NewReader("payload") }, sent: "payload"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newResourceServer(t, respondChallenge(http.StatusUnauthorized, testUseNonce, testNonceValue), serveContent(http.StatusOK, contentTypeText, "done"))
			source := dpopSource(key)

			var bodies []*trackedBody

			client := NewHTTPClient(source, WithBaseHTTPClient(trackingClient(server.testServer, &bodies)), WithDPoPKeys(StaticDPoPKey(key)), WithClock(tickingClock()))

			status, content, err := do(t, client, tc.method, server.URL+"/x", tc.body())
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, status)
			assert.Equal(t, "done", content)

			requests := server.received()
			require.Len(t, requests, 2)

			first := requireResourceProof(t, requests[0].header, key, tc.method, server.URL+"/x", "", testNow.Add(time.Second))
			second := requireResourceProof(t, requests[1].header, key, tc.method, server.URL+"/x", testNonceValue, testNow.Add(2*time.Second))
			assert.NotEqual(t, first.text(claimID), second.text(claimID))
			assert.Equal(t, []string{tc.sent, tc.sent}, []string{requests[0].body, requests[1].body})
			assert.Equal(t, int64(1), source.calls.Load())

			require.Len(t, bodies, 2)
			assert.True(t, bodies[0].closed, "the first response is closed")
		})
	}

	t.Run("ShouldGiveTheBaseTransportANewBody", func(t *testing.T) {
		var sent []string

		base := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			content, err := io.ReadAll(req.Body)
			require.NoError(t, err)
			require.NoError(t, req.Body.Close())

			sent = append(sent, string(content))

			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     http.Header{"Www-Authenticate": {testUseNonce}, "Dpop-Nonce": {testNonceValue}},
				Body:       http.NoBody,
				Request:    req,
			}, nil
		})}

		client := NewHTTPClient(dpopSource(key), WithBaseHTTPClient(base), WithDPoPKeys(StaticDPoPKey(key)))

		status, _, err := do(t, client, http.MethodPost, "https://api.example/", strings.NewReader("payload"))
		require.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.Equal(t, []string{"payload", "payload"}, sent)
	})

	t.Run("ShouldDrainAtMostSixtyFourKibibytes", func(t *testing.T) {
		server := newResourceServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(headerWWWAuthenticate, testUseNonce)
			w.Header().Set(headerDPoPNonce, testNonceValue)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, strings.Repeat("a", 200<<10))
		}, serveContent(http.StatusOK, contentTypeText, "done"))

		var bodies []*trackedBody

		client := NewHTTPClient(dpopSource(key), WithBaseHTTPClient(trackingClient(server.testServer, &bodies)), WithDPoPKeys(StaticDPoPKey(key)))

		_, _, err := do(t, client, http.MethodGet, server.URL, nil)
		require.NoError(t, err)

		require.Len(t, bodies, 2)
		assert.Equal(t, 64<<10, bodies[0].read)
		assert.True(t, bodies[0].closed)
	})

	t.Run("ShouldRepeatWithTheNonceOfItsOwnResponse", func(t *testing.T) {
		server := newResourceServer(t,
			respondChallenge(http.StatusUnauthorized, testUseNonce, "of-this-request"),
			serveContent(http.StatusOK, contentTypeText, "done"),
		)

		var (
			client *http.Client
			reads  int
		)

		client = newDPoPClient(dpopSource(key), server.testServer, StaticDPoPKey(key), WithClock(func() time.Time {
			if reads++; reads == 2 {
				target, err := url.Parse(server.URL)
				require.NoError(t, err)

				transport, ok := client.Transport.(*tokenTransport)
				require.True(t, ok)

				transport.nonces.keep(target, http.Header{"Dpop-Nonce": {"of-another-request"}})
			}

			return testNow
		}))

		_, _, err := do(t, client, http.MethodGet, server.URL, nil)
		require.NoError(t, err)

		requests := server.received()
		require.Len(t, requests, 2)
		requireResourceProof(t, requests[1].header, key, http.MethodGet, server.URL+"/", "of-this-request", testNow)
	})

	t.Run("ShouldReturnTheSecondChallenge", func(t *testing.T) {
		server := newResourceServer(t,
			respondChallenge(http.StatusUnauthorized, testUseNonce, "one"),
			respondChallenge(http.StatusUnauthorized, testUseNonce, "two"),
		)
		client := newDPoPClient(dpopSource(key), server.testServer, StaticDPoPKey(key))

		status, content, err := do(t, client, http.MethodGet, server.URL, nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.Equal(t, "challenge body", content)
		assert.Len(t, server.received(), 2)

		_, _, err = do(t, client, http.MethodGet, server.URL, nil)
		require.NoError(t, err)
		requireResourceProof(t, server.received()[2].header, key, http.MethodGet, server.URL+"/", "two", testNow)
	})

	t.Run("ShouldReturnTheErrorOfTheSecondAttempt", func(t *testing.T) {
		errSecond := errors.New("second")
		body := &trackedBody{ReadCloser: io.NopCloser(strings.NewReader("first"))}

		var calls int

		base := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if calls++; calls == 2 {
				return nil, errSecond
			}

			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     http.Header{"Www-Authenticate": {testUseNonce}, "Dpop-Nonce": {testNonceValue}},
				Body:       body,
				Request:    req,
			}, nil
		})}

		client := NewHTTPClient(dpopSource(key), WithBaseHTTPClient(base), WithDPoPKeys(StaticDPoPKey(key)))

		_, _, err := do(t, client, http.MethodGet, "https://api.example/", nil)
		require.ErrorIs(t, err, errSecond)
		assert.True(t, body.closed)
		assert.Equal(t, 2, calls)
	})

	t.Run("ShouldCloseTheFirstResponseWhenTheSecondProofCannotBeMade", func(t *testing.T) {
		signer := newTestOpaqueSigner(t)
		opaque := newTestDPoPKey(t, signer, algES256)
		body := &trackedBody{ReadCloser: io.NopCloser(strings.NewReader("first"))}

		var calls int

		base := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			calls++

			signer.set(nil)

			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     http.Header{"Www-Authenticate": {testUseNonce}, "Dpop-Nonce": {testNonceValue}},
				Body:       body,
				Request:    req,
			}, nil
		})}

		client := NewHTTPClient(dpopSource(opaque), WithBaseHTTPClient(base), WithDPoPKeys(StaticDPoPKey(opaque)))

		_, _, err := do(t, client, http.MethodPost, "https://api.example/", strings.NewReader("payload"))
		require.ErrorIs(t, err, ErrDPoPKeyMissing)
		assert.True(t, body.closed)
		assert.Equal(t, 1, calls)
	})
}

func testDPoPTransportNoRetry(t *testing.T) {
	key, _ := testDPoPKeys(t)

	testCases := []struct {
		name    string
		respond http.HandlerFunc
	}{
		{name: "AnotherStatus", respond: respondChallenge(http.StatusBadRequest, testUseNonce, testNonceValue)},
		{name: "Forbidden", respond: respondChallenge(http.StatusForbidden, testUseNonce, testNonceValue)},
		{name: "AnotherScheme", respond: respondChallenge(http.StatusUnauthorized, `Bearer error="use_dpop_nonce"`, testNonceValue)},
		{name: "AnotherError", respond: respondChallenge(http.StatusUnauthorized, `DPoP error="invalid_token"`, testNonceValue)},
		{name: "NoChallenge", respond: respondChallenge(http.StatusUnauthorized, "", testNonceValue)},
		{name: "NoNonce", respond: respondChallenge(http.StatusUnauthorized, testUseNonce)},
		{name: "TwoNonces", respond: respondChallenge(http.StatusUnauthorized, testUseNonce, "one", "two")},
		{name: "ANonceOfNoSyntax", respond: respondChallenge(http.StatusUnauthorized, testUseNonce, "one two")},
		{name: "Success", respond: respondChallenge(http.StatusOK, testUseNonce, testNonceValue)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newResourceServer(t, tc.respond, serveContent(http.StatusOK, contentTypeText, "done"))
			client := newDPoPClient(dpopSource(key), server.testServer, StaticDPoPKey(key))

			status, content, err := do(t, client, http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			assert.NotEqual(t, "done", content)
			assert.NotZero(t, status)
			assert.Len(t, server.received(), 1)
		})
	}

	errBody := errors.New("no body")

	t.Run("ShouldNotRetry", func(t *testing.T) {
		testCases := []struct {
			name    string
			getBody func() (io.ReadCloser, error)
		}{
			{name: "ABodyWhichCannotBeSentAgain", getBody: nil},
			{name: "AGetBodyWhichFails", getBody: func() (io.ReadCloser, error) { return nil, errBody }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				server := newResourceServer(t, respondChallenge(http.StatusUnauthorized, testUseNonce, testNonceValue))

				var bodies []*trackedBody

				client := NewHTTPClient(dpopSource(key), WithBaseHTTPClient(trackingClient(server.testServer, &bodies)), WithDPoPKeys(StaticDPoPKey(key)))

				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, onlyReader{strings.NewReader("payload")})
				require.NoError(t, err)
				require.Nil(t, req.GetBody)
				req.GetBody = tc.getBody

				response, err := client.Transport.RoundTrip(req)
				require.NoError(t, err)

				defer func() { require.NoError(t, response.Body.Close()) }()

				require.Len(t, bodies, 1)
				assert.False(t, bodies[0].closed, "the response is returned as it is")
				assert.Zero(t, bodies[0].read)
				assert.Equal(t, http.StatusUnauthorized, response.StatusCode)

				content, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				assert.Equal(t, "challenge body", string(content))
				require.Len(t, server.received(), 1)
				assert.Equal(t, "payload", server.received()[0].body)
			})
		}
	})
}

func testDPoPTransportNonces(t *testing.T) {
	key, _ := testDPoPKeys(t)
	server := newResourceServer(t,
		respondChallenge(http.StatusOK, "", "of-a-success"),
		respondChallenge(http.StatusForbidden, "", "of-a-refusal"),
		respondChallenge(http.StatusOK, ""),
	)
	other := newResourceServer(t, respondChallenge(http.StatusOK, "", "of-the-other"))
	client := newDPoPClient(dpopSource(key), server.testServer, StaticDPoPKey(key))

	send := func(s *resourceServer, nonce string, host string) {
		t.Helper()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL, nil)
		require.NoError(t, err)

		req.Host = host

		response, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())

		requests := s.received()
		htu := s.URL + "/"

		if host != "" {
			htu = "https://" + host + "/"
		}

		requireResourceProof(t, requests[len(requests)-1].header, key, http.MethodGet, htu, nonce, testNow)
	}

	send(server, "", "")
	send(other, "", "")
	send(server, "of-a-success", "")
	send(server, "of-a-refusal", "")
	send(other, "of-the-other", "")
	send(server, "of-a-refusal", "")
	send(server, "", "example.com")

	client = newDPoPClient(dpopSource(key), server.testServer, StaticDPoPKey(key))
	send(server, "", "")
}

func testDPoPTransportNonceServers(t *testing.T) {
	key, _ := testDPoPKeys(t)
	first := newResourceServer(t, respondChallenge(http.StatusOK, "", "of-the-first"), respondChallenge(http.StatusOK, ""))
	other := newResourceServer(t)
	client := newDPoPClient(dpopSource(key), first.testServer, StaticDPoPKey(key))

	otherURL, err := url.Parse(other.URL)
	require.NoError(t, err)

	send := func(s *resourceServer, host, htu, nonce string) {
		t.Helper()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL, nil)
		require.NoError(t, err)

		req.Host = host

		response, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())

		requests := s.received()
		requireResourceProof(t, requests[len(requests)-1].header, key, http.MethodGet, htu, nonce, testNow)
	}

	send(first, otherURL.Host, other.URL+"/", "")
	send(other, "", other.URL+"/", "")
	send(first, "", first.URL+"/", "")
	send(first, otherURL.Host, other.URL+"/", "of-the-first")
}

type trailerBody struct {
	io.Reader

	trailer http.Header
}

func (b *trailerBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		b.trailer.Set("X-Checksum", "sum")
	}

	return n, err
}

func (b *trailerBody) Close() error {
	return nil
}

func testDPoPTransportTrailers(t *testing.T) {
	key, _ := testDPoPKeys(t)

	newRequest := func(t *testing.T, target string) *http.Request {
		t.Helper()

		body := &trailerBody{Reader: strings.NewReader("payload"), trailer: http.Header{"X-Checksum": nil}}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, body)
		require.NoError(t, err)

		req.Trailer = body.trailer

		return req
	}

	testCases := []struct {
		name   string
		source *countingSource
	}{{name: "Bearer", source: bearerSource()}, {name: "DPoP", source: dpopSource(key)}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			received := make(chan string, 1)
			server := newTLSTestServer(t, func(_ http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				received <- r.Trailer.Get("X-Checksum")
			})

			response, err := newDPoPClient(tc.source, server, StaticDPoPKey(key)).Do(newRequest(t, server.URL))
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())

			assert.Equal(t, "sum", <-received)
		})
	}

	t.Run("ShouldNotRepeatARequestWithThem", testDPoPTransportTrailersNotRepeated)
}

type trailingBody struct {
	trailer http.Header
	chunks  int
	read    int
	closed  chan struct{}
	once    sync.Once
}

func newTrailingBody(trailer http.Header) *trailingBody {
	return &trailingBody{trailer: trailer, chunks: 100, closed: make(chan struct{})}
}

func (b *trailingBody) Read(p []byte) (int, error) {
	if b.read == b.chunks {
		b.trailer.Set("X-Checksum", strconv.Itoa(b.read))

		return 0, io.EOF
	}

	time.Sleep(time.Millisecond)

	b.read++
	b.trailer.Set("X-Checksum", strconv.Itoa(b.read))

	return copy(p, strings.Repeat("a", 1024)), nil
}

func (b *trailingBody) Close() error {
	b.once.Do(func() { close(b.closed) })

	return nil
}

func testDPoPTransportTrailersNotRepeated(t *testing.T) {
	key, _ := testDPoPKeys(t)

	testCases := []struct {
		name  string
		http2 bool
	}{{name: "HTTP1", http2: false}, {name: "HTTP2", http2: true}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu       sync.Mutex
				nonces   []string
				trailers []string
			)

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nonce := verifyProof(t, r.Header.Get(headerDPoP)).text(claimNonce)

				mu.Lock()

				nonces = append(nonces, nonce)
				mu.Unlock()

				assert.Equal(t, tc.http2, r.ProtoMajor == 2)

				if nonce == "" {
					controller := http.NewResponseController(w)
					if !tc.http2 {
						assert.NoError(t, controller.EnableFullDuplex())
					}

					w.Header().Set("Content-Length", "0")
					w.Header().Set(headerWWWAuthenticate, testUseNonce)
					w.Header().Set(headerDPoPNonce, testNonceValue)
					w.WriteHeader(http.StatusUnauthorized)
					assert.NoError(t, controller.Flush())

					if !tc.http2 {
						_, _ = io.Copy(io.Discard, r.Body)
					}

					return
				}

				_, _ = io.Copy(io.Discard, r.Body)

				mu.Lock()

				trailers = append(trailers, r.Trailer.Get("X-Checksum"))
				mu.Unlock()
			}))
			server.EnableHTTP2 = tc.http2
			server.StartTLS()
			t.Cleanup(server.Close)

			client := NewHTTPClient(dpopSource(key), WithBaseHTTPClient(server.Client()), WithDPoPKeys(StaticDPoPKey(key)))

			send := func(expected int) {
				t.Helper()

				trailer := http.Header{"X-Checksum": nil}
				body := newTrailingBody(trailer)

				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, body)
				require.NoError(t, err)

				req.Trailer = trailer

				var again atomic.Int64

				req.GetBody = func() (io.ReadCloser, error) {
					again.Add(1)

					return newTrailingBody(trailer), nil
				}

				response, err := client.Do(req)
				require.NoError(t, err)

				assert.Equal(t, expected, response.StatusCode)
				require.NoError(t, response.Body.Close())
				<-body.closed
				assert.Zero(t, again.Load())
			}

			send(http.StatusUnauthorized)
			send(http.StatusOK)

			server.Close()

			mu.Lock()
			defer mu.Unlock()

			assert.Equal(t, []string{"", testNonceValue}, nonces)
			assert.Equal(t, []string{"100"}, trailers)
		})
	}
}

func testDPoPTransportRedirect(t *testing.T) {
	key, _ := testDPoPKeys(t)

	testCases := []struct {
		name   string
		status int
	}{{name: "Found", status: http.StatusFound}, {name: "TemporaryRedirect", status: http.StatusTemporaryRedirect}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newResourceServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(headerDPoPNonce, testNonceValue)
				http.Redirect(w, r, "/target?a=b", tc.status)
			}, serveContent(http.StatusOK, contentTypeText, "done"))
			client := newDPoPClient(dpopSource(key), server.testServer, StaticDPoPKey(key))

			_, content, err := do(t, client, http.MethodPost, server.URL+"/start", strings.NewReader("payload"))
			require.NoError(t, err)
			assert.Equal(t, "done", content)

			method, body := http.MethodPost, "payload"
			if tc.status == http.StatusFound {
				method, body = http.MethodGet, ""
			}

			requests := server.received()
			require.Len(t, requests, 2)
			first := requireResourceProof(t, requests[0].header, key, http.MethodPost, server.URL+"/start", "", testNow)
			second := requireResourceProof(t, requests[1].header, key, method, server.URL+"/target", testNonceValue, testNow)
			assert.NotEqual(t, first.text(claimID), second.text(claimID))
			assert.Equal(t, body, requests[1].body)
		})
	}

	t.Run("ShouldNotGoToAnotherOrigin", func(t *testing.T) {
		other := newResourceServer(t)
		server := newResourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		})
		client := newDPoPClient(dpopSource(key), server.testServer, StaticDPoPKey(key))

		_, _, err := do(t, client, http.MethodGet, server.URL, nil)
		require.ErrorIs(t, err, ErrRedirectRefused)
		assert.Zero(t, other.calls.Load())
	})
}

func testDPoPTransportConcurrent(t *testing.T) {
	const requests = 16

	key, _ := testDPoPKeys(t)

	var (
		mu                 sync.Mutex
		issued             int
		outstanding        = map[string]bool{}
		challenged, second sync.WaitGroup
		attempts           atomic.Int64
	)

	challenged.Add(requests)
	second.Add(requests)

	server := newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		proof := verifyProof(t, r.Header.Get(headerDPoP))
		nonce := proof.text(claimNonce)

		body, _ := io.ReadAll(r.Body)
		assert.Equal(t, "payload", string(body))

		mu.Lock()
		accepted := outstanding[nonce]
		delete(outstanding, nonce)
		mu.Unlock()

		if accepted {
			return
		}

		if nonce == "" {
			arrive(t, &challenged)
		}

		mu.Lock()
		issued++
		next := "nonce-" + strconv.Itoa(issued)
		outstanding[next] = true
		mu.Unlock()

		respondChallenge(http.StatusUnauthorized, testUseNonce, next)(w, r)
	})

	clock := func() time.Time {
		if attempts.Add(1) > requests {
			arrive(t, &second)
		}

		return testNow
	}

	client := newDPoPClient(dpopSource(key), server, StaticDPoPKey(key), WithClock(clock))

	var group sync.WaitGroup

	for range requests {
		group.Go(func() {
			status, _, err := do(t, client, http.MethodPost, server.URL, strings.NewReader("payload"))
			assert.NoError(t, err)
			assert.Equal(t, http.StatusOK, status)
		})
	}

	group.Wait()
	assert.Equal(t, int64(2*requests), server.calls.Load())
}

func testDPoPTransportErrors(t *testing.T) {
	key, _ := testDPoPKeys(t)
	errTransport := errors.New("transport")

	var secrets []string

	base := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		secrets = []string{testAccessToken, req.Header.Get(headerDPoP)}

		return nil, errors.Join(errTransport, errors.New(req.Header.Get(headerAuthorization)+" "+req.Header.Get(headerDPoP)))
	})}

	_, _, err := do(t, NewHTTPClient(dpopSource(key), WithBaseHTTPClient(base), WithDPoPKeys(StaticDPoPKey(key))), http.MethodGet, "https://api.example/", nil)
	require.ErrorIs(t, err, errTransport)

	for _, secret := range secrets {
		require.NotEmpty(t, secret)
		assert.NotContains(t, err.Error(), secret)
	}
}

func newDPoPUserInfoTest(t *testing.T, configure func(*Config)) (userInfoTest, *DPoPKey) {
	t.Helper()

	key, _ := testDPoPKeys(t)
	test := newUserInfoTest(t, func(c *Config) {
		c.DPoP = StaticDPoPKey(key)

		if configure != nil {
			configure(c)
		}
	})

	test.result.Token.TokenType = tokenTypeDPoP
	test.result.Token.DPoPThumbprint = key.Thumbprint()
	test.result.Version = 2

	return test, key
}

func second(t *testing.T) *DPoPKey {
	t.Helper()

	_, key := testDPoPKeys(t)

	return key
}
