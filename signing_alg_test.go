// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/mldsa"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestSigningAlgs(t *testing.T) {
	assert.Equal(t,
		[]SigningAlg{
			"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519",
			"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "HS256", "HS384", "HS512",
		},
		[]SigningAlg{
			SigningAlgRS256, SigningAlgRS384, SigningAlgRS512, SigningAlgPS256, SigningAlgPS384, SigningAlgPS512,
			SigningAlgES256, SigningAlgES384, SigningAlgES512, SigningAlgEdDSA, SigningAlgEd25519,
			SigningAlgMLDSA44, SigningAlgMLDSA65, SigningAlgMLDSA87, SigningAlgHS256, SigningAlgHS384, SigningAlgHS512,
		})
}

func TestSigningAlgsOfTheClient(t *testing.T) {
	client := newTestClient(t, newTestProvider(t).config())

	sign := map[string]func(key any, alg SigningAlg) error{
		"PrivateKeyJWT": func(key any, alg SigningAlg) error {
			auth, err := PrivateKeyJWT(key, alg, "")
			if err == nil {
				assert.Equal(t, alg, auth.SigningAlg())
			}

			return err
		},
		"NewDPoPKey": func(key any, alg SigningAlg) error {
			_, err := NewDPoPKey(key, alg)

			return err
		},
		"NewRequestObjects": func(key any, alg SigningAlg) error {
			_, err := NewRequestObjects(key, alg, "")

			return err
		},
		"SignAssertion": func(key any, alg SigningAlg) error {
			_, err := client.SignAssertion(AssertionClaims{Subject: "john", Audience: "https://issuer.example"}, key, alg, "")

			return err
		},
	}

	for name, fn := range sign {
		for alg, parameters := range map[SigningAlg]mldsa.Parameters{
			SigningAlgMLDSA44: mldsa.MLDSA44(), SigningAlgMLDSA65: mldsa.MLDSA65(), SigningAlgMLDSA87: mldsa.MLDSA87(),
		} {
			t.Run("ShouldSign_"+name+"_"+string(alg), func(t *testing.T) {
				key, err := mldsa.GenerateKey(parameters)
				require.NoError(t, err)
				require.NoError(t, fn(key, alg))
			})
		}

		for _, alg := range []SigningAlg{"", "none", "secret-value", "rs256", SigningAlgHS256} {
			t.Run("ShouldRefuse_"+name+"_"+string(alg), func(t *testing.T) {
				err := fn(newTestKeys(t).rsa, alg)
				require.Error(t, err)
				assert.ErrorContains(t, err, "asymmetric signing algorithm")
			})
		}
	}
}

func TestVerifyMLDSA(t *testing.T) {
	parameters := map[SigningAlg]mldsa.Parameters{algMLDSA44: mldsa.MLDSA44(), algMLDSA65: mldsa.MLDSA65(), algMLDSA87: mldsa.MLDSA87()}

	for alg, parameter := range parameters {
		t.Run("Should"+string(alg), func(t *testing.T) {
			key, err := mldsa.GenerateKey(parameter)
			require.NoError(t, err)

			another, err := mldsa.GenerateKey(parameter)
			require.NoError(t, err)

			rsa := newTestKeys(t).rsa
			provider := newTestProvider(t)

			document := provider.metadata()
			document[metadataIDTokenSigningAlgValuesSupported] = []string{string(alg)}
			provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))
			provider.handle("/jwks", serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
				{Key: rsa.Public(), KeyID: "rsa"}, {Key: key.PublicKey(), KeyID: "pq", Algorithm: string(alg), Use: keyUseSignature},
			}}))

			client := newTestClient(t, provider.config())

			hash, ok := tokenHash(alg, testAccessToken)
			require.True(t, ok)

			claims := testClaims(map[string]any{claimIssuer: provider.URL, claimAccessTokenHash: hash})
			opts := IDTokenOptions{Nonce: testNonce, AccessToken: testAccessToken}

			token, err := client.ValidateIDToken(t.Context(), signIDToken(t, jose.JSONWebKey{Key: key, KeyID: "pq"}, alg, claims), opts)
			require.NoError(t, err)
			assert.Equal(t, "john", token.Claims.Subject())

			_, err = client.ValidateIDToken(t.Context(), signIDToken(t, jose.JSONWebKey{Key: another, KeyID: "pq"}, alg, claims), opts)
			require.ErrorIs(t, err, ErrSignatureInvalid)

			_, err = client.ValidateIDToken(t.Context(), signIDToken(t, jose.JSONWebKey{Key: rsa, KeyID: "rsa"}, algRS256, claims), opts)
			require.ErrorIs(t, err, ErrSignatureInvalid)

			claims[claimAccessTokenHash] = testAccessHash
			_, err = client.ValidateIDToken(t.Context(), signIDToken(t, jose.JSONWebKey{Key: key, KeyID: "pq"}, alg, claims), opts)
			require.ErrorIs(t, err, ErrClaimInvalid)
		})
	}
}
