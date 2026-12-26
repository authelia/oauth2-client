// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestEncryptionAlgs(t *testing.T) {
	signing := newTestKeys(t)

	for _, tc := range newEncryptionAlgCases(t) {
		t.Run("Should_"+string(tc.encryption.Alg)+"_"+tc.name, func(t *testing.T) {
			private := jose.JSONWebKey{Key: tc.private, KeyID: "key", Use: keyUseEncryption, Algorithm: string(tc.encryption.Alg)}
			public := jose.JSONWebKey{Key: tc.public, KeyID: "key", Use: keyUseEncryption, Algorithm: string(tc.encryption.Alg)}

			t.Run("ShouldDecryptAnIDToken", func(t *testing.T) {
				provider := newTestProvider(t)

				document := provider.metadata()
				document[metadataIDTokenEncryptionAlgValuesSupported] = []string{string(tc.encryption.Alg)}
				document[metadataIDTokenEncryptionEncValuesSupported] = []string{encA128CBCHS256}
				provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))

				config := provider.config()
				config.Keys = StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.rsa.Public()}}})
				config.IDTokenEncryption = Encryption{Alg: tc.encryption.Alg}
				config.DecryptionKeys = StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.rsa}, reparse(t, private)}})

				client := newTestClient(t, config)
				assert.Equal(t, tc.encryption, client.config.IDTokenEncryption)

				signed := signIDToken(t, signing.rsa, algRS256, testClaims(map[string]any{claimIssuer: provider.URL}))

				for _, kid := range []string{"key", ""} {
					raw := encryptTo(t, string(tc.encryption.Alg), string(tc.encryption.Enc), tc.public, kid, signed)

					token, err := client.ValidateIDToken(t.Context(), raw, IDTokenOptions{Nonce: testNonce})
					require.NoError(t, err)
					assert.Equal(t, signed, token.Raw)
				}

				_, err := client.ValidateIDToken(t.Context(), signed, IDTokenOptions{Nonce: testNonce})
				require.ErrorIs(t, err, ErrDecryptionFailed)
			})

			t.Run("ShouldEncryptARequestObject", func(t *testing.T) {
				test := newRequestObjectTest(t, nil, nil, WithRequestEncryption(Encryption{Alg: tc.encryption.Alg}))
				serveKeys(test, jose.JSONWebKey{Key: signing.rsa.Public(), KeyID: "sig", Use: keyUseSignature}, public)

				_, query := test.authorize(t)

				var encs []jose.ContentEncryption
				if tc.encryption.Enc != "" {
					encs = append(encs, jose.ContentEncryption(tc.encryption.Enc))
				}

				object, err := jose.ParseEncryptedCompact(query.Get(paramRequest), []jose.KeyAlgorithm{jose.KeyAlgorithm(tc.encryption.Alg)}, encs)
				require.NoError(t, err)
				assert.Equal(t, "key", object.Header.KeyID)

				_, err = object.Decrypt(private)
				require.NoError(t, err)
			})

			t.Run("ShouldNotUseAnotherKey", func(t *testing.T) {
				assert.False(t, fitsDecryption(jose.JSONWebKey{Key: signing.rsa}, tc.encryption.Alg))
				assert.False(t, fitsDecryption(jose.JSONWebKey{Key: tc.public}, tc.encryption.Alg))
				assert.False(t, fitsEncryption(jose.JSONWebKey{Key: signing.rsa.Public()}, tc.encryption.Alg))
				assert.False(t, fitsEncryption(private, tc.encryption.Alg))
				assert.False(t, fitsDecryption(private, algRSAOAEP))
				assert.False(t, fitsEncryption(public, algRSAOAEP))
			})
		})
	}
}

func TestIntegratedEncryptionShouldRefuseAnEnc(t *testing.T) {
	for _, alg := range []KeyManagementAlg{KeyManagementAlgHPKE0, KeyManagementAlgHPKE1, KeyManagementAlgHPKE2, KeyManagementAlgHPKE3, KeyManagementAlgHPKE4, KeyManagementAlgHPKE7} {
		config := newTestProvider(t).config()
		config.DecryptionKeys = StaticDecryptionKeys(newDecryptionKeys(t).set())
		config.IDTokenEncryption = Encryption{Alg: alg, Enc: encA256GCM}

		_, err := NewClient(config)
		require.ErrorIs(t, err, ErrConfigInvalid, alg)
		assert.ErrorContains(t, err, "has an enc which its alg does not use", alg)
	}
}

func TestEncryptionShouldRefuseTheOtherAlgs(t *testing.T) {
	for _, alg := range []KeyManagementAlg{
		"RSA1_5", "PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW", "HPKE-5", "HPKE-8", "hpke-0",
	} {
		assert.Equal(t, "has an alg which is not supported", unsupportedEncryption(defaultEncryption(Encryption{Alg: alg})), alg)
	}

	for _, alg := range []KeyManagementAlg{algDirect, algA128KW, algA192KW, algA256KW, algA128GCMKW, algA192GCMKW, algA256GCMKW} {
		assert.Contains(t, unsupportedEncryption(defaultEncryption(Encryption{Alg: alg})), "must be made by NewClientSecretEncryption", alg)
	}
}

func newEncryptionAlgCases(t *testing.T) (testCases []encryptionAlgCase) {
	t.Helper()

	add := func(name string, private, public any, enc ContentEncryptionAlg, algs ...KeyManagementAlg) {
		for _, alg := range algs {
			testCases = append(testCases, encryptionAlgCase{name: name, private: private, public: public, encryption: Encryption{Alg: alg, Enc: enc}})
		}
	}

	for _, ec := range []struct {
		name  string
		curve elliptic.Curve
		keyed []KeyManagementAlg
		whole []KeyManagementAlg
	}{
		{"P256", elliptic.P256(), []KeyManagementAlg{algECDHES, KeyManagementAlgHPKE0KE, KeyManagementAlgHPKE7KE}, []KeyManagementAlg{KeyManagementAlgHPKE0, KeyManagementAlgHPKE7}},
		{"P384", elliptic.P384(), []KeyManagementAlg{algECDHES, KeyManagementAlgHPKE1KE}, []KeyManagementAlg{KeyManagementAlgHPKE1}},
		{"P521", elliptic.P521(), []KeyManagementAlg{algECDHES, KeyManagementAlgHPKE2KE}, []KeyManagementAlg{KeyManagementAlgHPKE2}},
	} {
		key, err := ecdsa.GenerateKey(ec.curve, rand.Reader)
		require.NoError(t, err)

		add(ec.name, key, key.Public(), encA128CBCHS256, ec.keyed...)
		add(ec.name, key, key.Public(), "", ec.whole...)
	}

	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	add("X25519", x25519, x25519.PublicKey(), encA128CBCHS256, algECDHES, algECDHESA128KW, algECDHESA192KW, algECDHESA256KW, KeyManagementAlgHPKE3KE)
	add("X25519", x25519, x25519.PublicKey(), "", KeyManagementAlgHPKE3, KeyManagementAlgHPKE4)

	for alg, kem := range map[KeyManagementAlg]hpke.KEM{
		KeyManagementAlgHPKE8KE: hpke.MLKEM768P256(), KeyManagementAlgHPKE9KE: hpke.MLKEM768X25519(), KeyManagementAlgHPKE10KE: hpke.MLKEM1024P384(),
		KeyManagementAlgHPKE12KE: hpke.MLKEM768(), KeyManagementAlgHPKE13KE: hpke.MLKEM1024(),
	} {
		key, err := kem.GenerateKey()
		require.NoError(t, err)

		add("MLKEM", key, key.PublicKey(), encA128CBCHS256, alg)
	}

	return testCases
}

func reparse(t *testing.T, key jose.JSONWebKey) (parsed jose.JSONWebKey) {
	t.Helper()

	data, err := json.Marshal(key)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &parsed))

	return parsed
}

type encryptionAlgCase struct {
	name            string
	private, public any
	encryption      Encryption
}
