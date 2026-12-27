// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMutualTLS(t *testing.T) {
	t.Run("ShouldUseEachAlias", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			t.Run(endpoint.name, func(t *testing.T) {
				test := newMTLSTest(t)

				require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, test.config(t))))

				test.assertUsed(t, mtlsPrefix+endpoint.path)
				test.assertCertificate(t)
			})
		}
	})

	t.Run("ShouldIgnoreTheAliasesWithoutMutualTLS", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			t.Run(endpoint.name, func(t *testing.T) {
				test := newMTLSTest(t)

				config := test.config(t)
				config.MutualTLS = false

				require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, config)))

				test.assertUsed(t, endpoint.path)
			})
		}
	})

	t.Run("ShouldNotNeedAnOrdinaryEndpoint", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			t.Run(endpoint.name, func(t *testing.T) {
				test := newMTLSTest(t)

				for _, other := range mtlsEndpoints {
					test.set(other.member, false, nil)
				}

				test.set(metadataRequirePushedAuthorizationRequests, false, true)

				require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, test.config(t))))

				test.assertUsed(t, mtlsPrefix+endpoint.path)
			})
		}
	})

	t.Run("ShouldCompleteALoginWithOnlyTheAliasOfTheTokenEndpoint", func(t *testing.T) {
		test := newMTLSTest(t)
		test.set(metadataTokenEndpoint, false, nil)

		client := newTestClient(t, test.config(t))

		authorization, err := client.Authorize(t.Context(), testRedirectURI)
		require.NoError(t, err)

		_, err = client.Callback(t.Context(), authorization.State, ResponseModeQuery,
			url.Values{paramCode: {testCode}, paramState: {authorization.State.State}})
		require.NoError(t, err)

		assert.Equal(t, testCode, test.assertUsed(t, mtlsPrefix+"/token").form.Get(paramCode))
		test.assertCertificate(t)
	})

	t.Run("ShouldUseTheOrdinaryEndpointWithoutAnAlias", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			testCases := []struct {
				name string
				have any
			}{{name: "ShouldTakeAnAbsentAlias", have: nil}, {name: "ShouldTakeAnEmptyAlias", have: ""}}

			for _, tc := range testCases {
				t.Run(endpoint.name+tc.name, func(t *testing.T) {
					test := newMTLSTest(t)
					test.set(endpoint.member, true, tc.have)

					require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, test.config(t))))

					test.assertUsed(t, endpoint.path)
				})
			}
		}
	})
}

func TestMutualTLSAuthentication(t *testing.T) {
	t.Run("ShouldAuthenticateWithTheCertificate", func(t *testing.T) {
		testCases := []struct {
			name   string
			auth   ClientAuth
			method string
		}{
			{"ShouldUseThePKIMethod", TLSClientAuth(), methodTLSClientAuth},
			{"ShouldUseTheSelfSignedMethod", SelfSignedTLSClientAuth(), methodSelfSignedTLSClientAuth},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				assert.Equal(t, []string{tc.method}, tc.auth.Methods())
				assert.Empty(t, tc.auth.SigningAlg())

				expected := map[string]url.Values{
					"/token":      {paramClientID: {testClientID}, paramGrantType: {grantTypeClientCredentials}, paramScope: {"a"}},
					"/revoke":     {paramClientID: {testClientID}, paramToken: {testToken}},
					"/introspect": {paramClientID: {testClientID}, paramToken: {testToken}},
					"/device":     {paramClientID: {testClientID}, paramScope: {"profile"}},
				}

				for _, endpoint := range mtlsEndpoints {
					if endpoint.path == "/userinfo" {
						continue
					}

					test := newMTLSTest(t)
					test.set(metadataTokenEndpointAuthMethodsSupported, false, []string{tc.method})

					config := test.config(t)
					config.Auth = tc.auth

					config.MutualTLS = false

					require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, config)), endpoint.name)

					request := test.assertUsed(t, mtlsPrefix+endpoint.path)
					assert.Empty(t, request.authorization, endpoint.name)
					test.assertCertificate(t)

					if form, ok := expected[endpoint.path]; ok {
						assert.Equal(t, form, request.form, endpoint.name)

						continue
					}

					names := []string{paramClientID, paramCodeChallenge, paramCodeChallengeMethod, paramRedirectURI, paramResponseType, paramScope, paramState}
					assert.ElementsMatch(t, names, mapKeys(request.form))
					assert.Equal(t, []string{testClientID}, request.form[paramClientID])
				}
			})
		}
	})

	t.Run("ShouldUseTheAliasAsTheAudience", func(t *testing.T) {
		keys := newTestKeys(t)

		auth, err := PrivateKeyJWT(keys.ecdsa, algES256, "kid", WithTokenEndpointAudience())
		require.NoError(t, err)

		for _, mutualTLS := range []bool{true, false} {
			for _, endpoint := range mtlsEndpoints {
				if endpoint.path == "/userinfo" {
					continue
				}

				test := newMTLSTest(t)

				config := test.config(t)
				config.Auth = auth
				config.MutualTLS = mutualTLS

				require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, config)), endpoint.name)

				expected, path := test.server.URL+"/token", endpoint.path
				if mutualTLS {
					expected, path = test.server.URL+mtlsPrefix+"/token", mtlsPrefix+endpoint.path
				}

				_, claims := parseAssertion(t, test.assertUsed(t, path).form, algES256, keys.ecdsa.Public())
				assert.Equal(t, expected, claims[claimAudience], endpoint.name)
			}
		}
	})

	t.Run("ShouldRequireAnHTTPClient", func(t *testing.T) {
		testCases := []struct {
			name      string
			configure func(*Config)
		}{
			{name: "ShouldRequireOneForTheConfiguration", configure: func(c *Config) { c.MutualTLS = true }},
			{name: "ShouldRequireOneForThePKIMethod", configure: func(c *Config) { c.Auth = TLSClientAuth() }},
			{name: "ShouldRequireOneForTheSelfSigned", configure: func(c *Config) { c.Auth = SelfSignedTLSClientAuth() }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				config := Config{Issuer: testIssuer, ClientID: testClientID, Auth: ClientSecretBasic(testSecret)}
				tc.configure(&config)

				client, err := NewClient(config)

				require.ErrorIs(t, err, ErrConfigInvalid)
				assert.Contains(t, err.Error(), "HTTPClientWithCertificate")
				assert.Nil(t, client)
			})
		}
	})
}

func TestMutualTLSInsecureAliases(t *testing.T) {
	t.Run("ShouldRefuseAnInsecureAlias", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			t.Run(endpoint.name, func(t *testing.T) {
				test := newMTLSTest(t)
				test.set(endpoint.member, true, "http://as.example.com/mtls"+endpoint.path)

				client := newTestClient(t, test.config(t))
				_, resolveErr := client.Resolve(t.Context())
				err := endpoint.call(t.Context(), test, client)

				require.ErrorIs(t, err, ErrURLInsecure)
				assert.Empty(t, test.received())

				if endpoint.atResolution {
					require.ErrorIs(t, resolveErr, ErrURLInsecure)
					require.ErrorIs(t, resolveErr, ErrDiscoveryFailed)
				} else {
					require.NoError(t, resolveErr)
				}
			})

			t.Run(endpoint.name+"ShouldIgnoreItWithoutMutualTLS", func(t *testing.T) {
				test := newMTLSTest(t)
				test.set(endpoint.member, true, "http://as.example.com/mtls"+endpoint.path)

				config := test.config(t)
				config.MutualTLS = false

				require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, config)))

				test.assertUsed(t, endpoint.path)
			})
		}
	})

	t.Run("ShouldRefuseAnAliasOfTheWrongType", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			testCases := []struct {
				name   string
				member any
			}{{name: "Alias", member: map[string]any{endpoint.member: 1}}, {name: "Aliases", member: "text"}}

			for _, tc := range testCases {
				t.Run(endpoint.name+tc.name, func(t *testing.T) {
					test := newMTLSTest(t)
					test.set(metadataMTLSEndpointAliases, false, tc.member)

					require.ErrorIs(t, endpoint.call(t.Context(), test, newTestClient(t, test.config(t))), ErrURLInsecure)
					assert.Empty(t, test.received())

					config := test.config(t)
					config.MutualTLS = false

					require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, config)))
				})
			}
		}
	})

	t.Run("ShouldRefuseAnInsecureConfiguredAlias", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			config := newMTLSTest(t).config(t)
			setAlias(t, &config.Metadata, endpoint.member, "http://as.example.com/token")

			client, err := NewClient(config)

			require.ErrorIs(t, err, ErrConfigInvalid, endpoint.name)
			require.ErrorIs(t, err, ErrURLInsecure, endpoint.name)
			assert.Contains(t, err.Error(), metadataMTLSEndpointAliases+"."+endpoint.member)
			assert.Nil(t, client)
		}
	})

	t.Run("ShouldIgnoreAnInsecureConfiguredAliasWithoutMutualTLS", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			test := newMTLSTest(t)

			config := test.config(t)
			config.MutualTLS = false
			setAlias(t, &config.Metadata, endpoint.member, "http://as.example.com/token")

			require.NoError(t, endpoint.call(t.Context(), test, newTestClient(t, config)), endpoint.name)

			test.assertUsed(t, endpoint.path)
		}
	})

	t.Run("ShouldTakeTheResolvedMetadataBackWithoutMutualTLS", func(t *testing.T) {
		test := newMTLSTest(t)

		for _, endpoint := range mtlsEndpoints {
			test.set(endpoint.member, true, "http://as.example.com/mtls"+endpoint.path)
		}

		config := test.config(t)
		config.MutualTLS = false

		metadata, err := newTestClient(t, config).Resolve(t.Context())
		require.NoError(t, err)

		config.Metadata = *metadata

		_, err = NewClient(config)
		require.NoError(t, err)
	})
}

func TestMutualTLSConfiguredAliases(t *testing.T) {
	t.Run("ShouldPreferAConfiguredAlias", func(t *testing.T) {
		for _, endpoint := range mtlsEndpoints {
			t.Run(endpoint.name, func(t *testing.T) {
				test := newMTLSTest(t)

				config := test.config(t)
				setAlias(t, &config.Metadata, endpoint.member, test.server.URL+mtlsPrefix+mtlsPrefix+endpoint.path)

				client := newTestClient(t, config)

				metadata, err := client.Resolve(t.Context())
				require.NoError(t, err)

				encoded, err := json.Marshal(metadata.MTLSEndpointAliases)
				require.NoError(t, err)

				var aliases map[string]string

				require.NoError(t, json.Unmarshal(encoded, &aliases))
				require.Len(t, aliases, len(mtlsEndpoints))

				for _, other := range mtlsEndpoints {
					expected := test.server.URL + mtlsPrefix + other.path
					if other.member == endpoint.member {
						expected = test.server.URL + mtlsPrefix + mtlsPrefix + other.path
					}

					assert.Equal(t, expected, aliases[other.member], other.name)
				}
			})
		}
	})

	t.Run("ShouldKeepTheDiscoveredAliasOfAConfiguredEndpoint", func(t *testing.T) {
		test := newMTLSTest(t)

		config := test.config(t)
		config.Metadata.TokenEndpoint = test.server.URL + "/configured/token"

		require.NoError(t, mtlsEndpoints[0].call(t.Context(), test, newTestClient(t, config)))

		test.assertUsed(t, mtlsPrefix+"/token")
	})
}

func TestHTTPClientWithCertificate(t *testing.T) {
	certificate := newClientCertificate(t)

	presented := func(t *testing.T, client *http.Client) *tls.Certificate {
		t.Helper()

		transport, ok := client.Transport.(*http.Transport)
		require.True(t, ok)
		require.NotNil(t, transport.TLSClientConfig)
		require.NotNil(t, transport.TLSClientConfig.GetClientCertificate)

		actual, err := transport.TLSClientConfig.GetClientCertificate(&tls.CertificateRequestInfo{})
		require.NoError(t, err)

		return actual
	}

	t.Run("ShouldUseTheDefaults", func(t *testing.T) {
		client, err := HTTPClientWithCertificate(nil, certificate)
		require.NoError(t, err)

		assert.Equal(t, defaultHTTPTimeout, client.Timeout)
		assert.Equal(t, &certificate, presented(t, client))
		assert.NotSame(t, http.DefaultTransport, client.Transport)
		assert.NotNil(t, client.Transport.(*http.Transport).Proxy)

		defaults := http.DefaultTransport.(*http.Transport).TLSClientConfig
		assert.True(t, defaults == nil || defaults.GetClientCertificate == nil)
	})

	t.Run("ShouldNotChangeTheBase", func(t *testing.T) {
		test := newMTLSTest(t)
		base := test.server.Client()
		base.Timeout = time.Minute

		transport := base.Transport.(*http.Transport)
		config := transport.TLSClientConfig

		client, err := HTTPClientWithCertificate(base, certificate)
		require.NoError(t, err)

		assert.Equal(t, time.Minute, client.Timeout)
		assert.NotSame(t, base, client)
		assert.Same(t, transport, base.Transport)
		assert.Same(t, config, transport.TLSClientConfig)
		assert.Nil(t, config.GetClientCertificate)
		assert.Empty(t, config.Certificates)
		assert.NotSame(t, transport, client.Transport)

		response, err := client.Get(test.server.URL + "/userinfo")
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())

		response, err = base.Get(test.server.URL + "/userinfo")
		if err == nil {
			_ = response.Body.Close()
		}

		require.Error(t, err)
	})

	t.Run("ShouldKeepHTTP2", func(t *testing.T) {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)

		client, err := HTTPClientWithCertificate(&http.Client{Transport: &http.Transport{}}, certificate)
		require.NoError(t, err)

		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots

		response, err := client.Get(server.URL)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())

		assert.Equal(t, 2, response.ProtoMajor)
	})

	t.Run("ShouldNotShareTheHTTP2OfTheBase", func(t *testing.T) {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)

		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())

		var given atomic.Bool

		upgrade := func(string, *tls.Conn) http.RoundTripper {
			given.Store(true)

			return roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("given to the base") })
		}
		base := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}},
			TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{"h2": upgrade},
		}

		client, err := HTTPClientWithCertificate(&http.Client{Transport: base}, certificate)
		require.NoError(t, err)

		response, err := client.Get(server.URL)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())

		assert.Equal(t, 2, response.ProtoMajor)
		assert.False(t, given.Load())
		assert.Contains(t, base.TLSNextProto, "h2")
	})

	t.Run("ShouldNotMoveABaseWithoutHTTP2ToIt", func(t *testing.T) {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)

		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())

		base := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots},
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{
				"h2": func(string, *tls.Conn) http.RoundTripper { return nil },
			},
		}

		client, err := HTTPClientWithCertificate(&http.Client{Transport: base}, certificate)
		require.NoError(t, err)

		response, err := client.Get(server.URL)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())

		assert.Equal(t, 1, response.ProtoMajor)
	})

	t.Run("ShouldRefuse", func(t *testing.T) {
		dial := func(context.Context, string, string) (net.Conn, error) { return nil, nil }

		testCases := []struct {
			name string

			transport   http.RoundTripper
			certificate tls.Certificate
		}{
			{name: "ShouldRefuseAnotherTransport",
				transport:   roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, nil }),
				certificate: certificate,
			},
			{name: "ShouldRefuseANilTransportPointer", transport: (*http.Transport)(nil), certificate: certificate},
			{name: "ShouldRefuseDialTLSContext", transport: &http.Transport{DialTLSContext: dial}, certificate: certificate},
			{name: "ShouldRefuseDialTLS",
				transport:   &http.Transport{DialTLS: func(string, string) (net.Conn, error) { return nil, nil }}, //nolint:staticcheck
				certificate: certificate,
			},
			{name: "ShouldRefuseNoChain", certificate: tls.Certificate{PrivateKey: certificate.PrivateKey}},
			{name: "ShouldRefuseNoPrivateKey", certificate: tls.Certificate{Certificate: certificate.Certificate}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				client, err := HTTPClientWithCertificate(&http.Client{Transport: tc.transport}, tc.certificate)

				require.ErrorIs(t, err, ErrConfigInvalid)
				assert.Nil(t, client)
			})
		}
	})
}

func TestHTTPClientWithCertificateShouldKeepTLSSessionsApart(t *testing.T) {
	first, second := newClientCertificate(t), newClientCertificate(t)

	testCases := []struct {
		name    string
		version uint16
	}{
		{"ShouldUseTLS12", tls.VersionTLS12},
		{"ShouldUseTLS13", tls.VersionTLS13},
	}

	for _, version := range testCases {
		t.Run(version.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen := seenConnection{resumed: r.TLS.DidResume}
				if len(r.TLS.PeerCertificates) > 0 {
					seen.certificate = r.TLS.PeerCertificates[0].Raw
				}

				serveJSON(http.StatusOK, []any{seen.resumed, seen.certificate})(w, r)
			}))
			server.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: version.version, MaxVersion: version.version}
			server.StartTLS()
			t.Cleanup(server.Close)

			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())

			newBase := func() *http.Client {
				return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
					RootCAs: roots, ClientSessionCache: tls.NewLRUClientSessionCache(0),
				}}}
			}

			withCertificate := func(t *testing.T, base *http.Client, certificate tls.Certificate) *http.Client {
				t.Helper()

				client, err := HTTPClientWithCertificate(base, certificate)
				require.NoError(t, err)

				return client
			}

			get := func(t *testing.T, client *http.Client) seenConnection {
				t.Helper()

				client.CloseIdleConnections()

				response, err := client.Get(server.URL)
				require.NoError(t, err)

				defer response.Body.Close()

				var (
					seen   seenConnection
					values = []any{&seen.resumed, &seen.certificate}
				)

				require.NoError(t, json.NewDecoder(response.Body).Decode(&values))

				return seen
			}

			twice := func(t *testing.T, client *http.Client, certificate []byte) {
				t.Helper()

				assert.Equal(t, seenConnection{certificate: certificate}, get(t, client))
				assert.Equal(t, seenConnection{resumed: true, certificate: certificate}, get(t, client))
			}

			t.Run("ShouldNotGiveTheCopyTheSessionOfTheBase", func(t *testing.T) {
				base := newBase()
				client := withCertificate(t, base, first)

				twice(t, base, nil)
				twice(t, client, first.Certificate[0])
			})

			t.Run("ShouldNotGiveTheBaseTheSessionOfTheCopy", func(t *testing.T) {
				base := newBase()
				client := withCertificate(t, base, first)

				twice(t, client, first.Certificate[0])
				twice(t, base, nil)
			})

			t.Run("ShouldNotShareASessionBetweenTwoCopies", func(t *testing.T) {
				base := newBase()
				one, other := withCertificate(t, base, first), withCertificate(t, base, second)

				twice(t, one, first.Certificate[0])
				twice(t, other, second.Certificate[0])
			})
		})
	}

	t.Run("ShouldNotAddASessionCache", func(t *testing.T) {
		client, err := HTTPClientWithCertificate(&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}, first)
		require.NoError(t, err)

		assert.Nil(t, client.Transport.(*http.Transport).TLSClientConfig.ClientSessionCache)
	})
}

type mtlsEndpoint struct {
	name   string
	member string
	path   string

	atResolution bool

	call func(ctx context.Context, test *mtlsTest, client *Client) error
}

type mtlsRequest struct {
	path          string
	certificates  []*x509.Certificate
	authorization string
	form          url.Values
}

type mtlsTest struct {
	server      *httptest.Server
	certificate tls.Certificate

	mu       sync.Mutex
	document map[string]any
	requests []mtlsRequest
}

func newClientCertificate(t *testing.T) tls.Certificate {
	t.Helper()

	key, der := newSelfSigned(t, "client", &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func newSelfSigned(t *testing.T, name string, template *x509.Certificate) (*ecdsa.PrivateKey, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template.SerialNumber = big.NewInt(1)
	template.Subject = pkix.Name{CommonName: name}
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(time.Hour)

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	return key, der
}

func newMTLSTest(t *testing.T) *mtlsTest {
	t.Helper()

	test := &mtlsTest{certificate: newClientCertificate(t)}

	_, der := newSelfSigned(t, "authority", &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})

	authority, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	authorities := x509.NewCertPool()
	authorities.AddCert(authority)

	test.server = httptest.NewUnstartedServer(http.HandlerFunc(test.serve))
	test.server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, ClientCAs: authorities}
	test.server.StartTLS()
	t.Cleanup(test.server.Close)

	test.document = map[string]any{
		metadataIssuer:                test.server.URL,
		metadataAuthorizationEndpoint: test.server.URL + "/authorize",
		metadataJWKSURI:               test.server.URL + "/jwks",
	}

	aliases := map[string]any{}

	for _, endpoint := range mtlsEndpoints {
		test.document[endpoint.member] = test.server.URL + endpoint.path
		aliases[endpoint.member] = test.server.URL + mtlsPrefix + endpoint.path
	}

	test.document[metadataMTLSEndpointAliases] = aliases

	return test
}

func (m *mtlsTest) serve(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()

	m.mu.Lock()
	m.requests = append(m.requests, mtlsRequest{
		path: r.URL.Path, certificates: r.TLS.PeerCertificates, authorization: r.Header.Get(headerAuthorization), form: r.PostForm,
	})
	document, err := json.Marshal(m.document)
	m.mu.Unlock()

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)

		return
	}

	path := r.URL.Path
	if len(path) > len(mtlsPrefix) && path[:len(mtlsPrefix)] == mtlsPrefix {
		path = path[len(mtlsPrefix):]
	}

	respond := func(status int, body string) { serveContent(status, contentTypeJSON, body)(w, r) }

	switch path {
	case wellKnownOAuth2:
		respond(http.StatusOK, string(document))
	case "/token":
		respond(http.StatusOK, `{"access_token":"access","token_type":"Bearer","expires_in":60}`)
	case "/par":
		respond(http.StatusCreated, `{"request_uri":"urn:example:request","expires_in":60}`)
	case "/userinfo":
		respond(http.StatusOK, `{"sub":"john"}`)
	case "/device":
		respond(http.StatusOK, `{"device_code":"device","user_code":"user","expires_in":60,`+
			`"verification_uri":"https://as.example.com/device"}`)
	case "/revoke":
		respond(http.StatusOK, `{}`)
	case "/introspect":
		respond(http.StatusOK, `{"active":false}`)
	default:
		http.NotFound(w, r)
	}
}

func (m *mtlsTest) set(member string, alias bool, value any) {
	m.mu.Lock()
	defer m.mu.Unlock()

	members := m.document
	if alias {
		members = m.document[metadataMTLSEndpointAliases].(map[string]any)
	}

	if value == nil {
		delete(members, member)
	} else {
		members[member] = value
	}
}

func (m *mtlsTest) received() (requests []mtlsRequest) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, request := range m.requests {
		if request.path != wellKnownOAuth2 {
			requests = append(requests, request)
		}
	}

	return requests
}

func (m *mtlsTest) config(t *testing.T) Config {
	t.Helper()

	client, err := HTTPClientWithCertificate(m.server.Client(), m.certificate)
	require.NoError(t, err)

	return Config{
		Issuer:     m.server.URL,
		ClientID:   testClientID,
		Auth:       ClientSecretBasic(testSecret),
		Scopes:     []string{"profile"},
		HTTPClient: client,
		MutualTLS:  true,
		Clock:      func() time.Time { return testNow },

		AllowUndeclaredPKCE:         true,
		AllowMissingIssuerParameter: true,
	}
}

func (m *mtlsTest) assertCertificate(t *testing.T) {
	t.Helper()

	m.mu.Lock()
	defer m.mu.Unlock()

	require.NotEmpty(t, m.requests)

	for _, request := range m.requests {
		require.Len(t, request.certificates, 1, request.path)
		assert.Equal(t, m.certificate.Certificate[0], request.certificates[0].Raw, request.path)
	}
}

func (m *mtlsTest) assertUsed(t *testing.T, path string) mtlsRequest {
	t.Helper()

	requests := m.received()
	require.Len(t, requests, 1)
	assert.Equal(t, path, requests[0].path)

	return requests[0]
}

func mapKeys(values url.Values) (keys []string) {
	for key := range values {
		keys = append(keys, key)
	}

	return keys
}

func setAlias(t *testing.T, metadata *Metadata, member, value string) {
	t.Helper()

	encoded, err := json.Marshal(map[string]string{member: value})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(encoded, &metadata.MTLSEndpointAliases))
}

type seenConnection struct {
	resumed bool

	certificate []byte
}
