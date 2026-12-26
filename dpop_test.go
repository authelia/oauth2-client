// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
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

	"authelia.com/provider/jose"
)

func TestDPoPKey(t *testing.T) {
	keys := newTestKeys(t)

	t.Run("ShouldHaveTheThumbprintOfTheExampleOfRFC7638", func(t *testing.T) {
		n, err := base64.RawURLEncoding.DecodeString("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw")
		require.NoError(t, err)

		signer := &testOpaqueSigner{
			public: &jose.JSONWebKey{Key: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}, KeyID: "2011-04-29", Algorithm: algRS256},
			algs:   []jose.SignatureAlgorithm{jose.RS256},
		}

		assert.Equal(t, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", newTestDPoPKey(t, signer, algRS256).Thumbprint())
	})

	t.Run("ShouldHaveTheThumbprintOfTheExampleOfRFC9449", func(t *testing.T) {
		x, err := base64.RawURLEncoding.DecodeString("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs")
		require.NoError(t, err)

		y, err := base64.RawURLEncoding.DecodeString("9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA")
		require.NoError(t, err)

		public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
		require.NoError(t, err)

		signer := &testOpaqueSigner{public: &jose.JSONWebKey{Key: public}, algs: []jose.SignatureAlgorithm{jose.ES256}}

		assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", newTestDPoPKey(t, signer, algES256).Thumbprint())
	})

	t.Run("ShouldHaveTheThumbprintOfThePublicKey", func(t *testing.T) {
		for _, tc := range []struct {
			key    any
			alg    SigningAlg
			public any
		}{
			{keys.ecdsa, algES256, &keys.ecdsa.PublicKey},
			{keys.rsa, algRS256, &keys.rsa.PublicKey},
			{keys.rsa, algPS256, &keys.rsa.PublicKey},
			{keys.ed25519, algEdDSA, keys.ed25519.Public()},
			{jose.JSONWebKey{Key: keys.ecdsa, KeyID: "a"}, algES256, &keys.ecdsa.PublicKey},
		} {
			assert.Equal(t, testThumbprint(t, tc.public), newTestDPoPKey(t, tc.key, tc.alg).Thumbprint())
		}

		assert.Empty(t, (&DPoPKey{}).Thumbprint())
	})

	t.Run("ShouldRefuseAKeyOrAlgorithm", func(t *testing.T) {
		weak, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Log("a weak rsa key cannot be generated")
		}

		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)

		without := newTestOpaqueSigner(t)
		without.set(nil)

		private := newTestOpaqueSigner(t)
		private.set(&jose.JSONWebKey{Key: keys.ecdsa})

		empty := newTestOpaqueSigner(t)
		empty.set(&jose.JSONWebKey{})

		other := newTestOpaqueSigner(t)
		other.algs = []jose.SignatureAlgorithm{jose.ES384}

		secret := []byte(strings.Repeat("s", 64))

		testCases := []struct {
			name string
			key  any
			alg  SigningAlg
		}{
			{"ShouldRefuseHMAC", secret, algHS256},
			{"ShouldRefuseNone", keys.ecdsa, algNone},
			{"ShouldRefuseNoAlgorithm", keys.ecdsa, ""},
			{"ShouldRefuseAnUnknownAlgorithm", keys.ecdsa, "XS256"},
			{"ShouldRefuseASecret", secret, algES256},
			{"ShouldRefuseNil", nil, algES256},
			{"ShouldRefuseANilJWK", (*jose.JSONWebKey)(nil), algES256},
			{"ShouldRefuseANilPrivateKey", (*ecdsa.PrivateKey)(nil), algES256},
			{"ShouldRefuseAPublicKey", &keys.ecdsa.PublicKey, algES256},
			{"ShouldRefuseAnotherCurve", p384, algES256},
			{"ShouldRefuseAnotherKeyType", keys.rsa, algES256},
			{"ShouldRefuseAnEncryptionKey", jose.JSONWebKey{Key: keys.ecdsa, Use: "enc"}, algES256},
			{"ShouldRefuseAnotherKeyAlgorithm", jose.JSONWebKey{Key: keys.rsa, Algorithm: algPS256}, algRS256},
			{"ShouldRefuseOtherKeyOperations", &jose.JSONWebKey{Key: keys.ecdsa, KeyOps: []string{"verify"}}, algES256},
			{"ShouldRefuseAnOpaqueSignerWithoutAPublicKey", without, algES256},
			{"ShouldRefuseAWrappedSignerWithoutAPublicKey", jose.JSONWebKey{Key: without}, algES256},
			{"ShouldRefuseAnOpaqueSignerWithAPrivateKey", private, algES256},
			{"ShouldRefuseAnOpaqueSignerWithAnEmptyKey", empty, algES256},
			{"ShouldRefuseAnOpaqueSignerOfAnotherAlgorithm", other, algES256},
		}

		if weak != nil {
			testCases = append(testCases, struct {
				name string
				key  any
				alg  SigningAlg
			}{"ShouldRefuseAWeakKey", weak, algRS256})
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				key, err := NewDPoPKey(tc.key, tc.alg)

				require.ErrorIs(t, err, ErrConfigInvalid)
				assert.Nil(t, key)
			})
		}
	})

	t.Run("ShouldNotProveAfterAnOpaqueSignerChangesItsKey", func(t *testing.T) {
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		signer := newTestOpaqueSigner(t)
		first := signer.Public()
		key := newTestDPoPKey(t, signer, algES256)
		target := &url.URL{Scheme: schemeHTTPS, Host: "server.example.com", Path: "/token"}

		proof, err := key.proof(testNow, rand.Reader, http.MethodPost, target, "", "", "")
		require.NoError(t, err)
		assert.Equal(t, key.Thumbprint(), verifyProof(t, proof).thumbprint)

		for _, changed := range []*jose.JSONWebKey{{Key: &otherKey.PublicKey}, nil, {}} {
			signer.set(changed)

			proof, err = key.proof(testNow, rand.Reader, http.MethodPost, target, "", "", "")
			require.ErrorIs(t, err, ErrDPoPKeyMissing)
			assert.Empty(t, proof)
		}

		signer.set(&jose.JSONWebKey{Key: first.Key, KeyID: "rotated"})

		_, err = key.proof(testNow, rand.Reader, http.MethodPost, target, "", "", "")
		require.NoError(t, err)
	})

	t.Run("ShouldBeRedacted", func(t *testing.T) {
		key := newTestDPoPKey(t, keys.ecdsa, algES256)
		d, err := keys.ecdsa.Bytes()
		require.NoError(t, err)

		secrets := []string{new(big.Int).SetBytes(d).String(), hex.EncodeToString(d), base64.RawURLEncoding.EncodeToString(d)}

		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
			for _, value := range []any{key, *key} {
				assert.Equal(t, redactedText, fmt.Sprintf(verb, value), verb)
			}
		}

		var logged bytes.Buffer

		slog.New(slog.NewJSONHandler(&logged, nil)).Info("key", "key", key, "value", *key)
		assert.Equal(t, 2, strings.Count(logged.String(), redactedText))

		output := fmt.Sprintf("%+v %+v %+v", struct{ key DPoPKey }{*key}, struct{ keys DPoPKeys }{StaticDPoPKey(key)}, StaticDPoPKey(key))

		encoded, err := json.Marshal(map[string]any{"key": key})
		require.NoError(t, err)

		for _, secret := range secrets {
			assert.NotContains(t, output+logged.String()+string(encoded), secret)
		}

		assert.NotContains(t, output, "signer")
	})

	t.Run("ShouldGiveTheKeyWhichIsAskedFor", func(t *testing.T) {
		key := newTestDPoPKey(t, keys.ecdsa, algES256)
		other := newTestDPoPKey(t, keys.rsa, algRS256)
		static := StaticDPoPKey(key)

		actual, err := loginDPoPKey(t.Context(), static)
		require.NoError(t, err)
		assert.Same(t, key, actual)

		actual, err = dpopKey(t.Context(), static, settingConfigDPoP, key.Thumbprint())
		require.NoError(t, err)
		assert.Same(t, key, actual)

		actual, err = static.Key(t.Context(), other.Thumbprint())
		require.NoError(t, err)
		assert.Nil(t, actual)

		for name, given := range map[string]*DPoPKey{"Nil": nil, "Zero": {}} {
			_, err = loginDPoPKey(t.Context(), StaticDPoPKey(given))
			require.ErrorIs(t, err, ErrDPoPKeyMissing, name)
		}

		testCases := []struct {
			name string

			keys       DPoPKeys
			thumbprint string
		}{
			{"ShouldRefuseNoKeys", nil, key.Thumbprint()},
			{"ShouldRefuseANilKey", StaticDPoPKey(nil), key.Thumbprint()},
			{"ShouldRefuseAZeroKey", StaticDPoPKey(&DPoPKey{}), key.Thumbprint()},
			{"ShouldRefuseAnUnknownKey", static, other.Thumbprint()},
			{"ShouldRefuseAPartOfTheID", static, key.Thumbprint()[:10]},
			{"ShouldRefuseAnotherKey", mixedDPoPKeys{key: key}, other.Thumbprint()},
			{"ShouldRefuseNoThumbprint", mixedDPoPKeys{key: key}, ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				actual, err := dpopKey(t.Context(), tc.keys, settingConfigDPoP, tc.thumbprint)

				require.ErrorIs(t, err, ErrDPoPKeyMissing)
				assert.Nil(t, actual)
			})
		}
	})

	t.Run("ShouldNotAskForTheKeyOfNoThumbprint", func(t *testing.T) {
		store := newTestDPoPStore(newTestDPoPKey(t, keys.ecdsa, algES256))

		_, err := dpopKey(t.Context(), store, settingConfigDPoP, "")
		require.ErrorIs(t, err, ErrDPoPKeyMissing)
		assert.Empty(t, store.calls())
	})

	t.Run("ShouldReportAFailureOfTheKeys", func(t *testing.T) {
		failure := errors.New("the database is down")
		source := mixedDPoPKeys{key: newTestDPoPKey(t, keys.ecdsa, algES256), err: failure}

		_, newErr := loginDPoPKey(t.Context(), source)
		_, storedErr := dpopKey(t.Context(), source, settingConfigDPoP, "tp")

		for name, err := range map[string]error{"NewKey": newErr, "Key": storedErr} {
			require.ErrorIs(t, err, ErrKeysUnavailable, name)
			require.ErrorIs(t, err, failure, name)
			require.NotErrorIs(t, err, ErrDPoPKeyMissing, name)
			assert.ErrorContains(t, err, "the dpop key", name)
		}
	})
}

func TestDPoPProof(t *testing.T) {
	keys := newTestKeys(t)
	target := &url.URL{Scheme: schemeHTTPS, Host: "server.example.com", Path: "/token"}
	ec := []string{"crv", "kty", "x", "y"}
	decorated := jose.JSONWebKey{Key: keys.ecdsa, KeyID: "my-kid", Use: "sig", Algorithm: algES256, KeyOps: []string{"sign"}}

	testCases := []struct {
		name string
		key  any
		alg  SigningAlg
		jwk  []string
	}{
		{"ShouldSignWithECDSA", keys.ecdsa, algES256, ec},
		{"ShouldSignWithRSA", keys.rsa, algRS256, []string{"e", "kty", "n"}},
		{"ShouldSignWithRSAPSS", keys.rsa, algPS256, []string{"e", "kty", "n"}},
		{"ShouldSignWithEd25519", keys.ed25519, algEdDSA, []string{"crv", "kty", "x"}},
		{"ShouldOnlyEmbedTheKeyOfAJWK", decorated, algES256, ec},
		{"ShouldOnlyEmbedTheKeyOfAJWKPointer", &decorated, algES256, ec},
		{"ShouldOnlyEmbedTheKeyOfAnOpaqueSigner", newTestOpaqueSigner(t), algES256, ec},
		{"ShouldOnlyEmbedTheKeyOfAWrappedOpaqueSigner", &jose.JSONWebKey{Key: newTestOpaqueSigner(t), KeyID: "outer"}, algES256, ec},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := newTestDPoPKey(t, tc.key, tc.alg)

			proof, err := key.proof(testNow, bytes.NewReader(bytes.Repeat([]byte{7}, 32)), http.MethodPost, target, "", "", "")
			require.NoError(t, err)

			verified := verifyProof(t, proof)

			assert.Equal(t, []string{"alg", "jwk", "typ"}, verified.headerNames())
			assert.Equal(t, "dpop+jwt", verified.header["typ"])
			assert.Equal(t, string(tc.alg), verified.header["alg"])
			assert.Equal(t, tc.jwk, verified.jwkNames(), "no private member, kid, use, alg or key_ops")
			assert.Equal(t, key.Thumbprint(), verified.thumbprint)
			assert.Equal(t, []string{claimHTTPMethod, claimHTTPURI, claimIssuedAt, claimID}, verified.claimNames())
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), verified.text(claimID))
			assert.Equal(t, "POST", verified.text(claimHTTPMethod))
			assert.Equal(t, "https://server.example.com/token", verified.text(claimHTTPURI))
			assert.InDelta(t, testNow.Unix(), verified.claims[claimIssuedAt], 0)
		})
	}

	key := newTestDPoPKey(t, keys.ecdsa, algES256)

	t.Run("ShouldHaveTheAccessTokenHashOfTheExampleOfRFC9449", func(t *testing.T) {
		proof, err := key.proof(testNow, rand.Reader, http.MethodGet, target, "", "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU", "")
		require.NoError(t, err)

		assert.Equal(t, "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo", verifyProof(t, proof).text(claimDPoPAccessTokenHash))
	})

	t.Run("ShouldHaveTheHashOfTheAccessTokenAndTheNonce", func(t *testing.T) {
		proof, err := key.proof(testNow, rand.Reader, http.MethodGet, target, "", testAccessToken, testNonceValue)
		require.NoError(t, err)

		verified := verifyProof(t, proof)
		digest := sha256.Sum256([]byte(testAccessToken))

		assert.Equal(t, []string{claimDPoPAccessTokenHash, claimHTTPMethod, claimHTTPURI, claimIssuedAt, claimID, claimNonce}, verified.claimNames())
		assert.Equal(t, base64.RawURLEncoding.EncodeToString(digest[:]), verified.text(claimDPoPAccessTokenHash))
		assert.Equal(t, testNonceValue, verified.text(claimNonce))
		assert.Equal(t, "GET", verified.text(claimHTTPMethod))
	})

	t.Run("ShouldUseGetForAnEmptyMethod", func(t *testing.T) {
		proof, err := key.proof(testNow, rand.Reader, "", target, "", "", "")
		require.NoError(t, err)

		assert.Equal(t, "GET", verifyProof(t, proof).text(claimHTTPMethod))
	})

	t.Run("ShouldNormalizeTheTargetURI", func(t *testing.T) {
		testCases := []struct {
			name, target, host, htu string
		}{
			{"ShouldKeepThePort", "https://server.example.com:8443/token", "", "https://server.example.com:8443/token"},
			{"ShouldKeepTheEscapedPath", "https://server.example.com/a%2Fb%20c/token", "", "https://server.example.com/a%2Fb%20c/token"},
			{"ShouldUseASlashForAnEmptyPath", "https://server.example.com", "", "https://server.example.com/"},
			{"ShouldDropTheQueryAndFragment", "https://server.example.com/token?a=b#c", "", "https://server.example.com/token"},
			{"ShouldDropAnEmptyQuery", "https://server.example.com/token?", "", "https://server.example.com/token"},
			{"ShouldDropTheUserInformation", "https://user:password@server.example.com/token", "", "https://server.example.com/token"},
			{"ShouldUseTheHostOfTheRequest", "https://10.0.0.1:8443/token", "other.example.com", "https://other.example.com/token"},
			{"ShouldDropUserInformationFromTheHost", "https://10.0.0.1/token", "user@other.example.com", "https://other.example.com/token"},
			{"ShouldDropTheZoneOfAnAddress", "https://[fe80::1%25en0]/token", "", "https://[fe80::1]/token"},
			{"ShouldDropTheZoneOfAnAddressWithAPort", "https://[fe80::1%25en0]:8443/token", "", "https://[fe80::1]:8443/token"},
			{"ShouldDropTheZoneOfTheHostOfTheRequest", "https://10.0.0.1/token", "[fe80::1%en0]:8443", "https://[fe80::1]:8443/token"},
			{"ShouldKeepAnAddressWithoutAZone", "https://[2001:db8::1]:8443/token", "", "https://[2001:db8::1]:8443/token"},
			{"ShouldKeepTheCaseOfTheHost", "http://Server.Example.com/token", "", "http://Server.Example.com/token"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				parsed, err := url.Parse(tc.target)
				require.NoError(t, err)

				proof, err := key.proof(testNow, rand.Reader, http.MethodPost, parsed, tc.host, "", "")
				require.NoError(t, err)

				assert.Equal(t, tc.htu, verifyProof(t, proof).text(claimHTTPURI))
			})
		}
	})

	t.Run("ShouldReturnTheErrorOfTheSourceOfRandomness", func(t *testing.T) {
		failure := errors.New("no entropy")

		proof, err := key.proof(testNow, iotest.ErrReader(failure), http.MethodPost, target, "", "", testNonceValue)

		require.ErrorIs(t, err, failure)
		assert.Empty(t, proof)
		assert.NotContains(t, err.Error(), testNonceValue)
	})
}

func TestDPoPNonce(t *testing.T) {
	const useNonce = errorUseDPoPNonce

	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprintf("ShouldRepeatOnceWithTheNonceAfterStatus%d", status), func(t *testing.T) {
			test := newDPoPTest(t, testPrivateKeyJWT(t), respondNonce(status, useNonce, testNonceValue), respondToken)

			response, err := test.post(t, test.key)
			require.NoError(t, err)

			assert.Equal(t, http.StatusOK, response.Status)
			require.Len(t, test.endpoint.requests, 2)
			assert.Equal(t, []string{"", testNonceValue}, test.nonces(t))

			first, second := test.proof(t, 0), test.proof(t, 1)
			assert.NotEqual(t, first.text(claimID), second.text(claimID))
			assert.Greater(t, second.claims[claimIssuedAt], first.claims[claimIssuedAt])
			assert.Equal(t, []string{claimHTTPMethod, claimHTTPURI, claimIssuedAt, claimID, claimNonce}, second.claimNames())

			before, after := assertionClaims(t, test.endpoint.requests[0]), assertionClaims(t, test.endpoint.requests[1])
			assert.NotEqual(t, before[claimID], after[claimID])
			assert.Greater(t, after[claimIssuedAt], before[claimIssuedAt])
			assert.Equal(t, grantTypeClientCredentials, test.endpoint.requests[1].form.Get(paramGrantType))
		})

		t.Run(fmt.Sprintf("ShouldReturnASecondNonceErrorWithStatus%d", status), func(t *testing.T) {
			test := newDPoPTest(t, testPrivateKeyJWT(t),
				respondNonce(status, useNonce, "first"), respondNonce(status, useNonce, "second"), respondToken)

			response, err := test.post(t, test.key)
			require.NoError(t, err)

			assert.Equal(t, status, response.Status)
			assert.Equal(t, []string{"", "first"}, test.nonces(t))

			_, err = test.post(t, test.key)
			require.NoError(t, err)
			assert.Equal(t, []string{"", "first", "second"}, test.nonces(t))
		})
	}

	testCases := []struct {
		name    string
		respond http.HandlerFunc
	}{
		{"ShouldNotRepeatWithoutANonce", respondNonce(http.StatusBadRequest, useNonce)},
		{"ShouldNotRepeatWithTwoNonces", respondNonce(http.StatusBadRequest, useNonce, "a", "b")},
		{"ShouldNotRepeatWithTwoEqualNonces", respondNonce(http.StatusBadRequest, useNonce, "a", "a")},
		{"ShouldNotRepeatWithAnEmptyNonce", respondNonce(http.StatusBadRequest, useNonce, "")},
		{"ShouldNotRepeatWithASpace", respondNonce(http.StatusBadRequest, useNonce, "a b")},
		{"ShouldNotRepeatWithAQuote", respondNonce(http.StatusBadRequest, useNonce, `a"b`)},
		{"ShouldNotRepeatWithABackslash", respondNonce(http.StatusBadRequest, useNonce, `a\b`)},
		{"ShouldNotRepeatWithANonASCIICharacter", respondNonce(http.StatusBadRequest, useNonce, "a\u00e9")},
		{"ShouldNotRepeatWithANonceWhichIsTooLong", respondNonce(http.StatusBadRequest, useNonce, strings.Repeat("a", 1025))},
		{"ShouldNotRepeatAnotherError", respondNonce(http.StatusBadRequest, "invalid_dpop_proof", testNonceValue)},
		{"ShouldNotRepeatASuccessfulStatus", respondNonce(http.StatusOK, useNonce, testNonceValue)},
		{"ShouldNotRepeatASuccess", withNonce(respondToken, testNonceValue)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newDPoPTest(t, ClientSecretBasic(testSecret), tc.respond)

			_, err := test.post(t, test.key)
			require.NoError(t, err)

			assert.Len(t, test.endpoint.requests, 1)
		})
	}

	t.Run("ShouldAcceptTheLongestNonceAndEveryCharacter", func(t *testing.T) {
		var every strings.Builder

		for c := byte(0x21); c <= 0x7e; c++ {
			if c != '"' && c != '\\' {
				every.WriteByte(c)
			}
		}

		for _, nonce := range []string{strings.Repeat("a", 1024), every.String()} {
			test := newDPoPTest(t, ClientSecretBasic(testSecret), respondNonce(http.StatusBadRequest, useNonce, nonce), respondToken)

			_, err := test.post(t, test.key)
			require.NoError(t, err)

			assert.Equal(t, []string{"", nonce}, test.nonces(t))
		}
	})

	t.Run("ShouldUseTheNewestNonceOfAnyResponse", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretBasic(testSecret),
			withNonce(respondToken, "from-success"),
			respondNonce(http.StatusBadRequest, errorInvalidGrant, "from-error"),
			withNonce(respondToken, "a b"),
			withNonce(respondToken, "one", "two"),
			respondToken,
			withNonce(serveBody(http.StatusInternalServerError, strings.Repeat("a", int(limitToken)+1)), "from-large"),
			respondToken)

		for range 7 {
			_, err := test.post(t, test.key)
			require.NoError(t, err)
		}

		assert.Equal(t, []string{"", "from-success", "from-error", "from-error", "from-error", "from-error", "from-large"}, test.nonces(t))
	})

	t.Run("ShouldKeepTheNoncesOfEachOriginApart", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretBasic(testSecret), withNonce(respondToken, testNonceValue))
		other := &testEndpoint{responses: []http.HandlerFunc{respondToken}}
		server := newTLSTestServer(t, other.ServeHTTP)

		_, err := test.post(t, test.key)
		require.NoError(t, err)

		_, err = test.postTo(t, server.URL+"/token", test.key)
		require.NoError(t, err)

		require.Len(t, other.requests, 1)
		assert.NotContains(t, verifyProof(t, other.requests[0].header.Get(headerDPoP)).claims, claimNonce)
	})

	t.Run("ShouldSendNoProofWithoutAKey", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretBasic(testSecret),
			respondNonce(http.StatusBadRequest, useNonce, testNonceValue), withNonce(respondToken, testNonceValue), respondToken)

		response, err := test.post(t, nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, response.Status)

		_, err = test.post(t, nil)
		require.NoError(t, err)

		require.Len(t, test.endpoint.requests, 2)

		for _, request := range test.endpoint.requests {
			assert.Empty(t, request.header.Values(headerDPoP))
		}

		_, err = test.post(t, test.key)
		require.NoError(t, err)
		assert.Empty(t, test.proof(t, 2).text(claimNonce))
	})

	t.Run("ShouldReplaceTheHeaderOfTheAuthentication", func(t *testing.T) {
		auth := authFunc(func(req *AuthRequest) error {
			req.Header.Set(headerDPoP, "of-the-caller")
			req.Header[headerDPoP] = []string{"of-the-caller-too"}

			return nil
		})

		test := newDPoPTest(t, auth, respondToken)

		_, err := test.post(t, test.key)
		require.NoError(t, err)

		test.proof(t, 0)

		_, err = test.post(t, nil)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"of-the-caller", "of-the-caller-too"}, test.endpoint.requests[1].header.Values(headerDPoP))
	})

	t.Run("ShouldReplaceAHeaderWhichTheAuthenticationRemoved", func(t *testing.T) {
		test := newDPoPTest(t, authFunc(func(req *AuthRequest) error {
			req.Header = nil

			return nil
		}), respondToken)

		_, err := test.post(t, test.key)
		require.NoError(t, err)

		test.proof(t, 0)
	})

	t.Run("ShouldNotSendWithoutAProof", func(t *testing.T) {
		testCases := []struct {
			name   string
			random io.Reader
			key    func(t *testing.T) *DPoPKey
			cause  error
		}{
			{"ShouldNotSendWhenThereIsNoRandomness", iotest.ErrReader(io.ErrClosedPipe), nil, io.ErrClosedPipe},
			{"ShouldNotSendWhenTheSignerFails", nil, func(t *testing.T) *DPoPKey {
				signer := newTestOpaqueSigner(t)
				signer.err = &url.Error{Op: "Post", URL: "https://hsm.example.com", Err: io.ErrClosedPipe}

				return newTestDPoPKey(t, signer, algES256)
			}, io.ErrClosedPipe},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newDPoPTest(t, ClientSecretBasic(testSecret), respondToken)

				if tc.random != nil {
					test.client.config.Rand = tc.random
				}

				if tc.key != nil {
					test.key = tc.key(t)
				}

				_, err := test.post(t, test.key)

				require.ErrorIs(t, err, tc.cause)
				assert.Empty(t, test.endpoint.requests)

				failed, _ := sortPollError(err)
				assert.False(t, failed)
			})
		}
	})

	t.Run("ShouldReturnTheFailureOfTheSecondAuthentication", func(t *testing.T) {
		failure := errors.New("no key")

		var calls int

		test := newDPoPTest(t, authFunc(func(*AuthRequest) error {
			if calls++; calls > 1 {
				return failure
			}

			return nil
		}), respondNonce(http.StatusBadRequest, useNonce, testNonceValue))

		response, err := test.post(t, test.key)

		require.ErrorIs(t, err, failure)
		assert.Nil(t, response)
		assert.NotContains(t, err.Error(), testNonceValue)
		assert.Len(t, test.endpoint.requests, 1)
	})

	t.Run("ShouldReturnTheFailureOfTheSecondRequest", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretBasic(testSecret), respondNonce(http.StatusBadRequest, useNonce, testNonceValue),
			func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/par", http.StatusTemporaryRedirect)
			})

		response, err := test.post(t, test.key)

		require.ErrorIs(t, err, ErrRedirectRefused)
		assert.Nil(t, response)
		assert.NotContains(t, err.Error(), testNonceValue)
		assert.Len(t, test.endpoint.requests, 2)
	})

	t.Run("ShouldReturnTheSecondResponse", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretBasic(testSecret), respondNonce(http.StatusBadRequest, useNonce, testNonceValue), respondInvalidGrant)

		response, err := test.post(t, test.key)
		require.NoError(t, err)

		assert.Equal(t, errorInvalidGrant, newServerError(EndpointToken, response).Code)
	})

	t.Run("ShouldNotShowANonce", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretBasic(testSecret), withNonce(respondToken, testNonceValue))

		_, err := test.post(t, test.key)
		require.NoError(t, err)

		var logged bytes.Buffer

		slog.New(slog.NewJSONHandler(&logged, nil)).Info("nonces", "nonces", test.client.tokenNonces, "client", test.client)

		output := logged.String()
		for _, verb := range []string{"%v", "%+v", "%#v", "%d"} {
			output += fmt.Sprintf(verb, test.client.tokenNonces) + fmt.Sprintf(verb, test.client)
			output += fmt.Sprintf(verb, struct{ client *Client }{test.client})
		}

		assert.NotContains(t, output, testNonceValue)
	})
}

func TestDPoPNonceOfTheRetry(t *testing.T) {
	const useNonce = errorUseDPoPNonce

	t.Run("ShouldRepeatWithTheNonceOfItsOwnResponse", func(t *testing.T) {
		var (
			test  *dpopTest
			calls int
		)

		test = newDPoPTest(t, authFunc(func(*AuthRequest) error {
			if calls++; calls == 2 {
				target, err := url.Parse(test.provider.URL + "/token")
				require.NoError(t, err)

				test.client.tokenNonces.keep(target, http.Header{"Dpop-Nonce": {"of-another-request"}})
			}

			return nil
		}), respondNonce(http.StatusBadRequest, useNonce, testNonceValue), respondToken)

		_, err := test.post(t, test.key)
		require.NoError(t, err)

		assert.Equal(t, []string{"", testNonceValue}, test.nonces(t))

		_, err = test.post(t, test.key)
		require.NoError(t, err)
		assert.Equal(t, []string{"", testNonceValue, "of-another-request"}, test.nonces(t))
	})

	t.Run("ShouldSucceedConcurrentlyWhenEachNonceIsAcceptedOnce", func(t *testing.T) {
		const requests = 16

		var (
			mu                 sync.Mutex
			issued             int
			outstanding        = map[string]bool{}
			challenged, second sync.WaitGroup
			authentications    atomic.Int64
		)

		challenged.Add(requests)
		second.Add(requests)

		respond := func(w http.ResponseWriter, r *http.Request) {
			nonce := verifyProof(t, r.Header.Get(headerDPoP)).text(claimNonce)

			mu.Lock()
			accepted := outstanding[nonce]
			delete(outstanding, nonce)
			mu.Unlock()

			if accepted {
				respondToken(w, r)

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

			respondNonce(http.StatusBadRequest, useNonce, next)(w, r)
		}

		test := newDPoPTest(t, authFunc(func(*AuthRequest) error {
			if authentications.Add(1) > requests {
				arrive(t, &second)
			}

			return nil
		}), respond)

		var group sync.WaitGroup

		for range requests {
			group.Go(func() {
				response, err := test.post(t, test.key)
				if assert.NoError(t, err) {
					assert.Equal(t, http.StatusOK, response.Status)
				}
			})
		}

		group.Wait()
		assert.Equal(t, 2*requests, len(test.endpoint.requests))
	})
}

func TestDPoPNonceTryBoth(t *testing.T) {
	const useNonce = errorUseDPoPNonce

	basic, post := methodClientSecretBasic, methodClientSecretPost
	ask := respondNonce(http.StatusUnauthorized, useNonce, testNonceValue)

	t.Run("ShouldNotCountAsARejectionWhenTheSecondAttemptSucceeds", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretTryBoth(testSecret), ask, respondToken)

		response, err := test.post(t, test.key)
		require.NoError(t, err)

		assert.Equal(t, http.StatusOK, response.Status)
		assert.Equal(t, []string{basic, basic}, test.endpoint.used())
		require.NotNil(t, test.client.method.Load())
		assert.Equal(t, []string{basic}, (*test.client.method.Load()).Methods())
	})

	testCases := []struct {
		name string
		ask  http.HandlerFunc
		uses []string
	}{
		{"ShouldNotTakeASecondNonceErrorForARejection", ask, []string{basic, basic}},
		{"ShouldNotTakeANonceErrorWithoutANonceForARejection", respondNonce(http.StatusUnauthorized, useNonce), []string{basic}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newDPoPTest(t, ClientSecretTryBoth(testSecret), tc.ask)

			response, err := test.post(t, test.key)
			require.NoError(t, err)

			assert.Equal(t, http.StatusUnauthorized, response.Status)
			assert.Equal(t, tc.uses, test.endpoint.used())
			assert.Nil(t, test.client.method.Load())
		})

		t.Run(tc.name+"OfTheRememberedMethod", func(t *testing.T) {
			test := newDPoPTest(t, ClientSecretTryBoth(testSecret), respondToken, tc.ask)

			_, err := test.post(t, test.key)
			require.NoError(t, err)

			remembered := test.client.method.Load()
			require.NotNil(t, remembered)

			response, err := test.post(t, test.key)
			require.NoError(t, err)

			assert.Equal(t, http.StatusUnauthorized, response.Status)
			assert.Equal(t, append([]string{basic}, tc.uses...), test.endpoint.used())
			assert.Same(t, remembered, test.client.method.Load())
		})
	}

	t.Run("ShouldTryTheOtherMethodWhenTheSecondAttemptRejectsTheClient", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretTryBoth(testSecret), ask, respondUnauthorized, respondToken)

		response, err := test.post(t, test.key)
		require.NoError(t, err)

		assert.Equal(t, http.StatusOK, response.Status)
		assert.Equal(t, []string{basic, basic, post}, test.endpoint.used())
		assert.Equal(t, []string{"", testNonceValue, testNonceValue}, test.nonces(t))
	})

	t.Run("ShouldTreatANonceErrorWithoutAKeyAsBefore", func(t *testing.T) {
		test := newDPoPTest(t, ClientSecretTryBoth(testSecret), ask, respondToken)

		_, err := test.post(t, nil)
		require.NoError(t, err)

		assert.Equal(t, []string{basic, post}, test.endpoint.used())
	})
}

func TestDPoPNonces(t *testing.T) {
	parse := func(t *testing.T, value string) *url.URL {
		t.Helper()

		parsed, err := url.Parse(value)
		require.NoError(t, err)

		return parsed
	}

	header := func(nonce string) http.Header { return http.Header{"Dpop-Nonce": {nonce}} }

	testCases := []struct {
		name, kept, asked string
		same              bool
	}{
		{"ShouldIgnoreThePath", "https://a.example.com/token", "https://a.example.com/other?q", true},
		{"ShouldIgnoreTheCaseOfTheHost", "https://A.Example.com/", "https://a.example.COM/", true},
		{"ShouldAddThePortOfHTTPS", "https://a.example.com/", "https://a.example.com:443/", true},
		{"ShouldAddThePortOfHTTP", "http://a.example.com/", "http://a.example.com:80/", true},
		{"ShouldKeepPortsApart", "https://a.example.com/", "https://a.example.com:8443/", false},
		{"ShouldKeepSchemesApart", "https://a.example.com:80/", "http://a.example.com/", false},
		{"ShouldKeepHostsApart", "https://a.example.com/", "https://b.example.com/", false},
		{"ShouldNotFoldAnotherLetterToASCII", "https://\u212a.example.com/", "https://k.example.com/", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			nonces := &dpopNonces{}
			nonces.keep(parse(t, tc.kept), header("n"))

			assert.Equal(t, tc.same, nonces.nonce(parse(t, tc.asked)) == "n")
		})
	}

	t.Run("ShouldDropTheLeastRecentlyUsedOfMoreThan100Origins", func(t *testing.T) {
		nonces := &dpopNonces{}
		origin := func(i int) *url.URL { return &url.URL{Scheme: schemeHTTPS, Host: "h" + strconv.Itoa(i)} }

		for i := range 100 {
			nonces.keep(origin(i), header("n"))
		}

		assert.Equal(t, "n", nonces.nonce(origin(0)))
		nonces.keep(origin(1), header("new"))

		assert.Len(t, nonces.origins, 100)

		nonces.keep(origin(100), header("n"))

		assert.Len(t, nonces.origins, 100)
		assert.Empty(t, nonces.nonce(origin(2)))
		assert.Equal(t, "n", nonces.nonce(origin(0)))
		assert.Equal(t, "new", nonces.nonce(origin(1)))
		assert.Equal(t, "n", nonces.nonce(origin(100)))
	})

	t.Run("ShouldBeSafeForConcurrentUse", func(t *testing.T) {
		nonces := &dpopNonces{}

		var group sync.WaitGroup

		for i := range 8 {
			target := &url.URL{Scheme: schemeHTTPS, Host: "h" + strconv.Itoa(i%2)}

			group.Go(func() {
				for range 200 {
					nonces.keep(target, header("n"))
				}
			})

			group.Go(func() {
				for range 200 {
					nonces.nonce(target)
				}
			})
		}

		group.Wait()

		assert.Equal(t, "n", nonces.nonce(&url.URL{Scheme: schemeHTTPS, Host: "h0"}))
	})

	t.Run("ShouldSayWhatItKept", func(t *testing.T) {
		nonces := &dpopNonces{}
		target := parse(t, "https://a.example.com/")

		assert.Equal(t, "n", nonces.keep(target, header("n")))
		assert.Empty(t, nonces.keep(target, header("a b")))
		assert.Empty(t, nonces.keep(target, http.Header{}))
		assert.Equal(t, "n", nonces.nonce(target))
	})
}

type testOpaqueSigner struct {
	mu     sync.Mutex
	public *jose.JSONWebKey
	signer jose.OpaqueSigner
	algs   []jose.SignatureAlgorithm
	err    error
}

func (s *testOpaqueSigner) Public() *jose.JSONWebKey {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.public == nil {
		return nil
	}

	public := *s.public

	return &public
}

func (s *testOpaqueSigner) set(public *jose.JSONWebKey) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.public = public
}

func (s *testOpaqueSigner) Algs() []jose.SignatureAlgorithm { return s.algs }

func (s *testOpaqueSigner) SignPayload(payload []byte, alg jose.SignatureAlgorithm) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}

	return s.signer.SignPayload(payload, alg)
}

type ecOpaque struct{ key *ecdsa.PrivateKey }

func (e ecOpaque) Public() *jose.JSONWebKey { return nil }

func (e ecOpaque) Algs() []jose.SignatureAlgorithm { return []jose.SignatureAlgorithm{jose.ES256} }

func (e ecOpaque) SignPayload(payload []byte, _ jose.SignatureAlgorithm) ([]byte, error) {
	digest := sha256.Sum256(payload)

	r, s, err := ecdsa.Sign(rand.Reader, e.key, digest[:])
	if err != nil {
		return nil, err
	}

	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])

	return signature, nil
}

func newTestOpaqueSigner(t *testing.T) *testOpaqueSigner {
	t.Helper()

	key := newTestKeys(t).ecdsa

	return &testOpaqueSigner{
		public: &jose.JSONWebKey{Key: &key.PublicKey, KeyID: "opaque-kid", Use: "sig", Algorithm: algES256},
		signer: ecOpaque{key},
		algs:   []jose.SignatureAlgorithm{jose.ES256},
	}
}

func newTestDPoPKey(t *testing.T, key any, alg SigningAlg) *DPoPKey {
	t.Helper()

	dpop, err := NewDPoPKey(key, alg)
	require.NoError(t, err)

	return dpop
}

func testThumbprint(t *testing.T, public any) string {
	t.Helper()

	digest, err := (&jose.JSONWebKey{Key: public}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(digest)
}

type testProof struct {
	header     map[string]any
	jwk        map[string]any
	claims     map[string]any
	thumbprint string
}

func (p testProof) text(name string) string {
	value, _ := p.claims[name].(string)

	return value
}

func (p testProof) headerNames() []string { return slices.Sorted(maps.Keys(p.header)) }

func (p testProof) jwkNames() []string { return slices.Sorted(maps.Keys(p.jwk)) }

func (p testProof) claimNames() []string { return slices.Sorted(maps.Keys(p.claims)) }

func verifyProof(t *testing.T, proof string) testProof {
	t.Helper()

	object, err := jose.ParseSignedCompact(proof, []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.PS256, jose.EdDSA})
	require.NoError(t, err)
	require.Len(t, object.Signatures, 1)

	embedded := object.Signatures[0].Protected.JSONWebKey
	require.NotNil(t, embedded)
	require.True(t, embedded.IsPublic())

	payload, err := object.Verify(embedded)
	require.NoError(t, err)

	decoded := testProof{thumbprint: testThumbprint(t, embedded.Key)}

	header, err := base64.RawURLEncoding.DecodeString(strings.Split(proof, ".")[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(header, &decoded.header))
	require.NoError(t, json.Unmarshal(payload, &decoded.claims))

	decoded.jwk, _ = decoded.header["jwk"].(map[string]any)

	return decoded
}

type mixedDPoPKeys struct {
	key *DPoPKey
	err error
}

func (m mixedDPoPKeys) NewKey(context.Context) (*DPoPKey, error) { return m.key, m.err }

func (m mixedDPoPKeys) Key(context.Context, string) (*DPoPKey, error) { return m.key, m.err }

func tickingClock() func() time.Time {
	var ticks atomic.Int64

	return func() time.Time {
		return testNow.Add(time.Duration(ticks.Add(1)) * time.Second)
	}
}

func respondNonce(status int, code string, nonces ...string) http.HandlerFunc {
	return withNonce(serveJSON(status, map[string]any{paramError: code}), nonces...)
}

func withNonce(respond http.HandlerFunc, nonces ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, nonce := range nonces {
			w.Header().Add(headerDPoPNonce, nonce)
		}

		respond(w, r)
	}
}

type dpopTest struct {
	client   *Client
	provider *testProvider
	endpoint *testEndpoint
	key      *DPoPKey
}

func newDPoPTest(t *testing.T, auth ClientAuth, responses ...http.HandlerFunc) *dpopTest {
	t.Helper()

	provider := newTestProvider(t)
	endpoint := &testEndpoint{responses: responses}
	provider.handle("/token", endpoint.ServeHTTP)

	config := provider.config()
	config.Auth = auth
	config.Clock = tickingClock()

	client, err := NewClient(config)
	require.NoError(t, err)

	return &dpopTest{client: client, provider: provider, endpoint: endpoint, key: newTestDPoPKey(t, newTestKeys(t).ecdsa, algES256)}
}

func (d *dpopTest) post(t *testing.T, key *DPoPKey) (*httpResponse, error) {
	t.Helper()

	return d.postTo(t, d.provider.URL+"/token", key)
}

func (d *dpopTest) postTo(t *testing.T, target string, key *DPoPKey) (*httpResponse, error) {
	t.Helper()

	resolved, err := d.client.resolve(t.Context())
	require.NoError(t, err)

	return d.client.postForm(t.Context(), resolved, EndpointToken, target, url.Values{paramGrantType: {grantTypeClientCredentials}}, limitToken, key)
}

func (d *dpopTest) proof(t *testing.T, index int) testProof {
	t.Helper()

	require.Greater(t, len(d.endpoint.requests), index)

	values := d.endpoint.requests[index].header.Values(headerDPoP)
	require.Len(t, values, 1)

	verified := verifyProof(t, values[0])
	assert.Equal(t, d.key.Thumbprint(), verified.thumbprint)
	assert.Equal(t, "POST", verified.text(claimHTTPMethod))
	assert.Equal(t, d.provider.URL+"/token", verified.text(claimHTTPURI))

	return verified
}

func (d *dpopTest) nonces(t *testing.T) (nonces []string) {
	t.Helper()

	for index := range d.endpoint.requests {
		nonces = append(nonces, d.proof(t, index).text(claimNonce))
	}

	return nonces
}

func testPrivateKeyJWT(t *testing.T) ClientAuth {
	t.Helper()

	auth, err := PrivateKeyJWT(newTestKeys(t).rsa, algRS256, "")
	require.NoError(t, err)

	return auth
}

func assertionClaims(t *testing.T, request testRequest) map[string]any {
	t.Helper()

	object, err := jose.ParseSignedCompact(request.form.Get(paramClientAssertion), []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)

	var claims map[string]any

	require.NoError(t, json.Unmarshal(object.UnsafePayloadWithoutVerification(), &claims))

	return claims
}

func arrive(t *testing.T, barrier *sync.WaitGroup) {
	t.Helper()

	barrier.Done()

	complete := make(chan struct{})

	go func() {
		barrier.Wait()
		close(complete)
	}()

	select {
	case <-complete:
	case <-time.After(5 * time.Second):
		assert.Fail(t, "the other requests have not arrived in time")
	}
}
