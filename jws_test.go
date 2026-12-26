// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestVerifyJWS(t *testing.T) {
	keys := newTestKeys(t)

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	encoded, err := x509.MarshalPKIXPublicKey(keys.rsa.Public())
	require.NoError(t, err)

	claims := map[string]any{ClaimSubject: "john"}
	rs256 := signIDToken(t, keys.rsa, algRS256, claims)
	public := jose.JSONWebKey{Key: keys.rsa.Public()}
	with := func(modify func(key *jose.JSONWebKey)) []jose.JSONWebKey {
		key := public
		modify(&key)

		return []jose.JSONWebKey{key}
	}

	parts := strings.Split(rs256, ".")

	testCases := []struct {
		name  string
		token string
		alg   SigningAlg
		keys  []jose.JSONWebKey
		err   error
	}{
		{name: "ShouldPassRS256", token: rs256, alg: algRS256, keys: []jose.JSONWebKey{public}},
		{name: "ShouldPassES256", token: signIDToken(t, keys.ecdsa, algES256, claims), alg: algES256, keys: []jose.JSONWebKey{{Key: keys.ecdsa.Public()}}},
		{name: "ShouldPassEdDSA", token: signIDToken(t, keys.ed25519, algEdDSA, claims), alg: algEdDSA, keys: []jose.JSONWebKey{{Key: keys.ed25519.Public()}}},
		{name: "ShouldPassMatchingKeyMembers", token: signIDToken(t, jose.JSONWebKey{Key: keys.rsa, KeyID: "a"}, algRS256, claims), alg: algRS256, keys: with(func(k *jose.JSONWebKey) { k.KeyID, k.Use, k.Algorithm = "a", "sig", algRS256 })},
		{name: "ShouldPassKeyWithKidWhenTheTokenHasNone", token: rs256, alg: algRS256, keys: with(func(k *jose.JSONWebKey) { k.KeyID = "a" })},
		{name: "ShouldTryEveryCandidateWithoutKid", token: rs256, alg: algRS256, keys: []jose.JSONWebKey{{Key: keys.ecdsa.Public()}, {Key: other.Public()}, public}},
		{name: "ShouldRefuseNone", token: base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".", alg: algRS256, keys: []jose.JSONWebKey{public}, err: ErrSignatureInvalid},
		{name: "ShouldRefuseHS256WithThePublicKey", token: signIDToken(t, encoded, algHS256, claims), alg: algRS256, keys: []jose.JSONWebKey{public}, err: ErrSignatureInvalid},
		{name: "ShouldRefuseAnotherAlgorithm", token: signIDToken(t, keys.rsa, algPS256, claims), alg: algRS256, keys: []jose.JSONWebKey{public}, err: ErrSignatureInvalid},
		{name: "ShouldRefuseJSONSerialization", token: compactSign(t, keys.rsa, jose.RS256, nil).FullSerialize(), alg: algRS256, keys: []jose.JSONWebKey{public}, err: ErrSignatureInvalid},
		{name: "ShouldRefuseTamperedPayload", token: parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"jane"}`)) + "." + parts[2], alg: algRS256, keys: []jose.JSONWebKey{public}, err: ErrSignatureInvalid},
		{name: "ShouldRefuseUnknownCriticalHeader", token: serialize(t, compactSign(t, keys.rsa, jose.RS256, (&jose.SignerOptions{}).WithHeader("crit", []string{"x"}).WithHeader("x", 1))), alg: algRS256, keys: []jose.JSONWebKey{public}, err: ErrSignatureInvalid},
		{name: "ShouldRefuseEmbeddedKey", token: serialize(t, compactSign(t, other, jose.RS256, &jose.SignerOptions{EmbedJWK: true})), alg: algRS256, keys: []jose.JSONWebKey{public}, err: ErrSignatureInvalid},
		{name: "ShouldRefuseEncryptionKey", token: rs256, alg: algRS256, keys: with(func(k *jose.JSONWebKey) { k.Use = "enc" }), err: ErrKeyNotFound},
		{name: "ShouldRefuseKeyForAnotherAlgorithm", token: rs256, alg: algRS256, keys: with(func(k *jose.JSONWebKey) { k.Algorithm = algPS256 }), err: ErrKeyNotFound},
		{name: "ShouldRefuseKeyWithAnotherKid", token: signIDToken(t, jose.JSONWebKey{Key: keys.rsa, KeyID: "a"}, algRS256, claims), alg: algRS256, keys: with(func(k *jose.JSONWebKey) { k.KeyID = "A" }), err: ErrKeyNotFound},
		{name: "ShouldRefuseKeyWithoutKidWhenTheTokenHasOne", token: signIDToken(t, jose.JSONWebKey{Key: keys.rsa, KeyID: "a"}, algRS256, claims), alg: algRS256, keys: []jose.JSONWebKey{public}, err: ErrKeyNotFound},
		{name: "ShouldRefuseKeyWhichCannotVerify", token: rs256, alg: algRS256, keys: with(func(k *jose.JSONWebKey) { k.KeyOps = []string{"encrypt"} }), err: ErrSignatureInvalid},
		{name: "ShouldRefuseNoKeys", token: rs256, alg: algRS256, err: ErrKeyNotFound},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newVerifyClient(t, StaticKeys(&jose.JSONWebKeySet{Keys: tc.keys}))

			payload, typ, err := client.verifyJWS(t.Context(), "", tc.token, tc.alg)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, payload)
				assert.Empty(t, typ)

				for part := range strings.SplitSeq(tc.token, ".") {
					if len(part) > 8 {
						assert.NotContains(t, err.Error(), part)
					}
				}

				return
			}

			require.NoError(t, err)
			assert.JSONEq(t, `{"sub":"john"}`, string(payload))
			assert.Empty(t, typ)
		})
	}
}

func TestVerifyJWSShouldMatchTheEdDSANames(t *testing.T) {
	keys := newTestKeys(t)
	claims := map[string]any{ClaimSubject: "john"}

	testCases := []struct {
		name     string
		key      any
		public   any
		keyAlg   SigningAlg
		tokenAlg SigningAlg
		expected SigningAlg
		err      error
	}{
		{name: "ShouldPassEdDSATokenWithEd25519Key", key: keys.ed25519, public: keys.ed25519.Public(), keyAlg: algEd25519, tokenAlg: algEdDSA, expected: algEdDSA},
		{name: "ShouldPassEd25519TokenWithEdDSAKey", key: keys.ed25519, public: keys.ed25519.Public(), keyAlg: algEdDSA, tokenAlg: algEd25519, expected: algEd25519},
		{name: "ShouldRefuseEd25519TokenWhenEdDSAIsExpected", key: keys.ed25519, public: keys.ed25519.Public(), keyAlg: algEdDSA, tokenAlg: algEd25519, expected: algEdDSA, err: ErrSignatureInvalid},
		{name: "ShouldRefuseEdDSATokenWhenEd25519IsExpected", key: keys.ed25519, public: keys.ed25519.Public(), keyAlg: algEd25519, tokenAlg: algEdDSA, expected: algEd25519, err: ErrSignatureInvalid},
		{name: "ShouldRefuseRSAKeyWithEdDSAAlg", key: keys.rsa, public: keys.rsa.Public(), keyAlg: algEdDSA, tokenAlg: algRS256, expected: algRS256, err: ErrKeyNotFound},
		{name: "ShouldRefuseECKeyWithEd25519Alg", key: keys.ecdsa, public: keys.ecdsa.Public(), keyAlg: algEd25519, tokenAlg: algES256, expected: algES256, err: ErrKeyNotFound},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newVerifyClient(t, StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: tc.public, Algorithm: string(tc.keyAlg)}}}))

			payload, _, err := client.verifyJWS(t.Context(), "", signIDToken(t, tc.key, tc.tokenAlg, claims), tc.expected)
			require.ErrorIs(t, err, tc.err)

			if tc.err == nil {
				assert.JSONEq(t, `{"sub":"john"}`, string(payload))
			}
		})
	}
}

func TestVerifyJWSShouldNormalizeTheType(t *testing.T) {
	key := newTestKeys(t).ecdsa
	client := newVerifyClient(t, StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public()}}}))

	for header, expected := range map[string]string{
		"JWT":                "jwt",
		"at+JWT":             jwtTypeAccessToken,
		"Application/AT+jwt": jwtTypeAccessToken,
		"text/plain":         contentTypeText,
	} {
		token := serialize(t, compactSign(t, key, jose.ES256, (&jose.SignerOptions{}).WithType(jose.ContentType(header))))

		_, typ, err := client.verifyJWS(t.Context(), "", token, algES256)
		require.NoError(t, err)
		assert.Equal(t, expected, typ)
	}
}

func TestVerifyJWSShouldReturnKeySourceFailures(t *testing.T) {
	key := newTestKeys(t).rsa
	token := signIDToken(t, key, algRS256, map[string]any{})
	failure := errors.New("the source failed")

	testCases := []struct {
		name      string
		failFresh bool
	}{{name: "ShouldReturnCachedFailure", failFresh: false}, {name: "ShouldReturnFreshFailure", failFresh: true}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newVerifyClient(t, keySourceFunc(func(_ context.Context, _ string, fresh bool) (*jose.JSONWebKeySet, error) {
				if fresh == tc.failFresh {
					return nil, failure
				}

				return &jose.JSONWebKeySet{}, nil
			}))

			_, _, err := client.verifyJWS(t.Context(), "", token, algRS256)
			require.ErrorIs(t, err, failure)
			require.ErrorIs(t, err, ErrKeysUnavailable)
			assert.NotErrorIs(t, err, ErrKeyNotFound)
			assert.NotErrorIs(t, err, ErrSignatureInvalid)
		})
	}

	t.Run("ShouldRefuseNoSet", func(t *testing.T) {
		client := newVerifyClient(t, StaticKeys(nil))

		_, _, err := client.verifyJWS(t.Context(), "", token, algRS256)
		require.ErrorIs(t, err, ErrKeyNotFound)
	})
}

func TestPreloadKeys(t *testing.T) {
	first, second := jose.JSONWebKey{Key: newTestKeys(t).rsa.Public(), KeyID: "first"}, jose.JSONWebKey{Key: newTestKeys(t).rsa.Public(), KeyID: "second"}

	testCases := []struct {
		name     string
		interval time.Duration
		expected string
	}{
		{name: "ShouldLimitTheNextFetch", expected: "first"},
		{name: "ShouldNotLimitTheNextFetchWithANegativeInterval", interval: -1, expected: "second"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)
			provider.handle("/jwks", serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{first}}))

			config := provider.config()
			config.KeysMinimumFreshInterval = tc.interval

			client := newTestClient(t, config)

			require.NoError(t, client.PreloadKeys(t.Context()))

			provider.handle("/jwks", serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{second}}))
			require.NoError(t, client.PreloadKeys(t.Context()))

			assertKeyID(t, client.keys, provider.URL+"/jwks", false, "first")
			assertKeyID(t, client.keys, provider.URL+"/jwks", true, tc.expected)
		})
	}

	t.Run("ShouldReturnFailures", func(t *testing.T) {
		provider := newTestProvider(t)
		provider.handle("/jwks", serveBody(http.StatusInternalServerError, ""))

		require.ErrorIs(t, newTestClient(t, provider.config()).PreloadKeys(t.Context()), ErrKeysUnavailable)

		serveMetadata(provider, map[string]any{metadataJWKSURI: ""})

		config := provider.config()
		config.Scopes, config.Discovery = nil, DiscoveryOAuth2

		require.Error(t, newTestClient(t, config).PreloadKeys(t.Context()))
	})
}

func TestVerifyJWSShouldUseRotatedKeys(t *testing.T) {
	keys := newTestKeys(t)

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	testCases := []struct {
		name    string
		kid     string
		advance time.Duration
		err     error
		calls   int64
	}{
		{name: "ShouldFetchForAnUnknownKid", kid: "second", advance: 11 * time.Second, calls: 2},
		{name: "ShouldNotFetchForAnUnknownKidWithinTheInterval", kid: "second", err: ErrKeyNotFound, calls: 1},
		{name: "ShouldFetchForAReusedKid", kid: "first", advance: 11 * time.Second, calls: 2},
		{name: "ShouldNotFetchForAReusedKidWithinTheInterval", kid: "first", err: ErrSignatureInvalid, calls: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)
			clock := &testClock{}
			serve := func(key *rsa.PrivateKey, kid string) {
				provider.handle("/jwks", serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: kid}}}))
			}

			config := provider.config()
			config.Clock = clock.Now

			client, err := NewClient(config)
			require.NoError(t, err)

			serve(keys.rsa, "first")

			_, _, err = client.verifyJWS(t.Context(), provider.URL+"/jwks", signIDToken(t, jose.JSONWebKey{Key: keys.rsa, KeyID: "first"}, algRS256, map[string]any{}), algRS256)
			require.NoError(t, err)

			serve(rotated, tc.kid)
			clock.Advance(tc.advance)

			_, _, err = client.verifyJWS(t.Context(), provider.URL+"/jwks", signIDToken(t, jose.JSONWebKey{Key: rotated, KeyID: tc.kid}, algRS256, map[string]any{}), algRS256)
			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.calls, provider.calls.Load())
		})
	}
}

type keySourceFunc func(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error)

func (f keySourceFunc) Keys(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error) {
	return f(ctx, uri, fresh)
}

func newVerifyClient(t *testing.T, source KeySource) *Client {
	t.Helper()

	client, err := NewClient(Config{Issuer: "https://idp.example.com", ClientID: "client", Auth: NoClientSecret(), Keys: source})
	require.NoError(t, err)

	return client
}

func compactSign(t *testing.T, key any, alg jose.SignatureAlgorithm, options *jose.SignerOptions) *jose.JSONWebSignature {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, options)
	require.NoError(t, err)

	signed, err := signer.Sign([]byte(`{"sub":"john"}`))
	require.NoError(t, err)

	return signed
}

func serialize(t *testing.T, signed *jose.JSONWebSignature) string {
	t.Helper()

	token, err := signed.CompactSerialize()
	require.NoError(t, err)

	return token
}
